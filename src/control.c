/* SPDX-License-Identifier: BSD-3-Clause
 * Control core: P_listen and session seeds via netlink sock_diag (Sec. 2.3, 2.4.3), event log,
 * statistics from both sides of the channel (rte_eth_stats_get() and /proc/net/dev for dtap0) for the metrics of
 * Sec. 2.6 and ε_exp (2.15); environment checks (Sec. 2.5).
 */
#include <errno.h>
#include <inttypes.h>
#include <math.h>
#include <stdlib.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <linux/inet_diag.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/sock_diag.h>
#include <rte_cycles.h>
#include <rte_eal.h>
#include <rte_lcore.h>
#include <rte_pause.h>
#if defined(RTE_ARCH_X86)
#include <cpuid.h>
#endif
#include "prefilter.h"

enum { S_ESTABLISHED = 1, S_SYN_SENT, S_SYN_RECV, S_CLOSE = 7, S_LISTEN = 10 }; /* Linux TCP states */

struct pf_control {
	const struct pf_config *cfg;
	struct pf_worker *w;
	struct pf_exc *x;
	struct pf_shared *sh;
	int diag_fd;
	bool running, diag_warned;
	uint64_t hz, t0, pt, epoch_pub, pkrx, pktx;
	FILE *csv, *evlog;
	struct pf_wstats pw; /* previous snapshots for deltas */
	struct pf_xstats px;
	struct rte_eth_stats pe;
};

/* ---- netlink sock_diag: binary records filtered by state instead of /proc/net/tcp ---- */
struct pf_sock { uint8_t family, state, v6only; uint16_t sport, dport; uint8_t src[16], dst[16]; };
typedef int (*pf_sock_cb)(void *arg, const struct pf_sock *s);

static int pf_diag_dump(int fd, int af, uint32_t states, pf_sock_cb cb, void *arg)
{
	static uint32_t seq;
	static long buf[8192];
	struct { struct nlmsghdr nlh; struct inet_diag_req_v2 r; } req = {
		.nlh = { .nlmsg_len = sizeof(req), .nlmsg_type = SOCK_DIAG_BY_FAMILY,
			 .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP, .nlmsg_seq = ++seq },
		.r = { .sdiag_family = (uint8_t)af, .sdiag_protocol = IPPROTO_TCP, .idiag_states = states } };
	struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
	bool stop = false;

	if (sendto(fd, &req, sizeof(req), 0, (struct sockaddr *)&sa, sizeof(sa)) < 0)
		return -errno;
	for (;;) {
		ssize_t len = recv(fd, buf, sizeof(buf), 0);
		if (len < 0 && errno == EINTR)
			continue;
		if (len <= 0)
			return len < 0 ? -errno : -EIO;
		int rem = (int)len;
		for (struct nlmsghdr *h = (void *)buf; NLMSG_OK(h, rem); h = NLMSG_NEXT(h, rem)) {
			if (h->nlmsg_seq != seq)
				continue;
			if (h->nlmsg_type == NLMSG_DONE)
				return 0;
			if (h->nlmsg_type == NLMSG_ERROR) {
				int e = ((const struct nlmsgerr *)NLMSG_DATA(h))->error;
				return e ? e : -EIO;
			}
			if (stop || h->nlmsg_type != SOCK_DIAG_BY_FAMILY ||
			    h->nlmsg_len < NLMSG_LENGTH(sizeof(struct inet_diag_msg)))
				continue;
			const struct inet_diag_msg *d = NLMSG_DATA(h);
			struct pf_sock s = { .family = d->idiag_family == AF_INET ? 4 : 6, .state = d->idiag_state,
				.v6only = 0xFF, .sport = ntohs(d->id.idiag_sport), .dport = ntohs(d->id.idiag_dport) };
			memcpy(s.src, d->id.idiag_src, s.family == 4 ? 4 : 16);
			memcpy(s.dst, d->id.idiag_dst, s.family == 4 ? 4 : 16);
			int alen = (int)(h->nlmsg_len - NLMSG_LENGTH(sizeof(*d)));
			for (struct rtattr *a = (void *)(d + 1); RTA_OK(a, alen); a = RTA_NEXT(a, alen))
				if (a->rta_type == INET_DIAG_SKV6ONLY && RTA_PAYLOAD(a) >= 1)
					s.v6only = *(const uint8_t *)RTA_DATA(a);
			stop = cb(arg, &s) < 0; /* the reply is drained up to NLMSG_DONE */
		}
	}
}

/* A port is listening if a socket accepts external connections; [::] without IPV6_V6ONLY accepts IPv4 too */
static int pf_listen_cb(void *arg, const struct pf_sock *s)
{
	struct pf_listen *L = arg;

	if (s->family == 4 || pf_addr_v4mapped(s->src)) {
		if (s->src[s->family == 4 ? 0 : 12] != 127)
			pf_listen_set(L, 4, s->sport);
	} else if (!pf_addr_loopback(6, s->src)) {
		pf_listen_set(L, 6, s->sport);
		if (pf_addr_zero(s->src, 16) && s->v6only != 1)
			pf_listen_set(L, 4, s->sport);
	}
	return 0;
}

static int pf_diag_listeners(int fd, struct pf_listen *L)
{
	int r;

	memset(L, 0, sizeof(*L));
	r = fd < 0 ? fd : pf_diag_dump(fd, AF_INET, 1u << S_LISTEN, pf_listen_cb, L);
	if (r == 0 && (r = pf_diag_dump(fd, AF_INET6, 1u << S_LISTEN, pf_listen_cb, L)) &&
	    (r == -ENOENT || r == -EAFNOSUPPORT || r == -EINVAL))
		r = 0; /* kernel without IPv6: the IPv4 set is valid */
	if (r < 0) {
		memset(L, 0, sizeof(*L));
		return r;
	}
	for (int i = 0; i < 1024; i++) {
		L->n4 += (uint32_t)__builtin_popcountll(L->v4[i]);
		L->n6 += (uint32_t)__builtin_popcountll(L->v6[i]);
	}
	L->valid = 1;
	return 0;
}

static void pf_print_ports(const char *tag, const uint64_t *b)
{
	unsigned total = 0;

	printf("%s", tag);
	for (unsigned p = 0; p < 65536; p++)
		if ((b[p >> 6] >> (p & 63)) & 1 && ++total <= 24)
			printf(" %u", p);
	if (total > 24)
		printf(" … (+%u)", total - 24);
	printf(total ? "\n" : " none\n");
}

/* P_listen is rebuilt in the inactive buffer and swapped atomically. A buffer the worker core may
 * still be using is overwritten only after it finishes the iteration started before the swap. */
static void pf_listen_refresh(struct pf_control *c)
{
	struct pf_shared *sh = c->sh;
	uint32_t cur = __atomic_load_n(&sh->listen_idx, __ATOMIC_ACQUIRE);
	struct pf_listen *L = &sh->listen[cur ^ 1], *O = &sh->listen[cur];
	uint64_t deadline = rte_rdtsc() + c->hz / 10;
	int r;

	while (c->running && __atomic_load_n(&sh->worker_epoch, __ATOMIC_ACQUIRE) <= c->epoch_pub)
		if (rte_rdtsc() > deadline)
			return; /* retry after diag_ms */
		else
			rte_pause();
	if ((r = pf_diag_listeners(c->diag_fd, L)) < 0 && !c->diag_warned)
		printf("[diag] sock_diag failed (%s): TRW and the closed-port rule are off until it recovers\n",
		       strerror(-r));
	else if (r == 0 && c->diag_warned)
		printf("[diag] sock_diag recovered\n");
	c->diag_warned = r < 0;
	bool changed = L->valid != O->valid || memcmp(L->v4, O->v4, sizeof(L->v4)) || memcmp(L->v6, O->v6, sizeof(L->v6));
	__atomic_store_n(&sh->listen_idx, cur ^ 1, __ATOMIC_RELEASE);
	c->epoch_pub = __atomic_load_n(&sh->worker_epoch, __ATOMIC_ACQUIRE);
	if (changed && L->valid && !c->cfg->quiet) {
		pf_print_ports("[diag] P_listen IPv4:", L->v4);
		pf_print_ports("[diag] P_listen IPv6:", L->v6);
	}
}

/* Session seeds from kernel socket state, for connections established before the module started */
static int pf_seed_cb(void *arg, const struct pf_sock *s)
{
	struct pf_control *c = arg;
	struct pf_seed sd = { .key = { .rport = s->dport, .lport = s->sport, .family = s->family },
		.closing = !(s->state == S_ESTABLISHED || s->state == S_SYN_SENT || s->state == S_SYN_RECV) };
	unsigned o = 0, n = 16;

	if (s->family == 6 && pf_addr_v4mapped(s->src))
		sd.key.family = 4, o = 12, n = 4;
	memcpy(sd.key.raddr, s->dst + o, n);
	memcpy(sd.key.laddr, s->src + o, n);
	if (pf_addr_loopback(sd.key.family, sd.key.laddr) || pf_addr_loopback(sd.key.family, sd.key.raddr))
		return 0;
	return rte_ring_sp_enqueue_elem(c->w->seeds, &sd, sizeof(sd)) ? -1 : 0;
}

static void pf_seed(struct pf_control *c)
{
	const uint32_t states = 0xFFEu & ~(1u << S_LISTEN | 1u << S_CLOSE);

	if (c->diag_fd >= 0 && !c->cfg->bypass && pf_diag_dump(c->diag_fd, AF_INET, states, pf_seed_cb, c) == 0)
		pf_diag_dump(c->diag_fd, AF_INET6, states, pf_seed_cb, c);
}

/* dtap0 counters on the kernel side: rx = received from the channel (our write()), tx = sent into it */
static void pf_netdev(const char *ifname, uint64_t *rx, uint64_t *tx)
{
	FILE *f = fopen("/proc/net/dev", "r");
	char line[512], *p;
	unsigned long long v[10];

	while (f && fgets(line, sizeof(line), f))
		if ((p = strstr(line, ifname)) && p[strlen(ifname)] == ':' && strspn(line, " ") == (size_t)(p - line)) {
			if (sscanf(p + strlen(ifname) + 1, "%llu %llu %llu %llu %llu %llu %llu %llu %llu %llu", &v[0], &v[1],
				   &v[2], &v[3], &v[4], &v[5], &v[6], &v[7], &v[8], &v[9]) == 10)
				*rx = v[1], *tx = v[9];
			break;
		}
	if (f)
		fclose(f);
}

static void pf_events(struct pf_control *c)
{
	struct pf_event ev[64];
	unsigned n;
	char a[INET6_ADDRSTRLEN];

	while ((n = rte_ring_sc_dequeue_burst_elem(c->w->events, ev, sizeof(ev[0]), 64, NULL)))
		for (unsigned i = 0; i < n; i++) {
			const struct pf_event *e = &ev[i];
			double t = (double)(e->tsc - c->t0) / (double)c->hz, llr = e->llr / PF_LLR_SCALE;
			inet_ntop(e->family == 4 ? AF_INET : AF_INET6, e->addr, a, sizeof(a));
			if (e->type == PF_EV_BLOCK)
				printf("[block] %s reason=%s n_obs=%u lnL=%.2f rate=%u fanout=%.1f (t=%.3f s)\n", a,
				       pf_reason_name[e->reason], e->n_obs, llr, e->rate_est, pf_fanout_estimate(e->zeros), t);
			else
				printf("[unblock] %s (t=%.3f s)\n", a, t);
			if (c->evlog)
				fprintf(c->evlog, "%.6f,%s,%s,%s,%u,%.3f,%u,%.2f\n", t,
					e->type == PF_EV_BLOCK ? "block" : "unblock", a, pf_reason_name[e->reason],
					e->n_obs, llr, e->rate_est, pf_fanout_estimate(e->zeros));
		}
	if (c->evlog)
		fflush(c->evlog);
}

static void pf_snap(void *dst, const void *src, size_t n)
{
	const volatile uint64_t *s = src;
	for (size_t i = 0; i < n / 8; i++)
		((uint64_t *)dst)[i] = s[i];
}

#define D(f) (w.f - c->pw.f)
static void pf_stats(struct pf_control *c, uint64_t now)
{
	struct pf_wstats w;
	struct pf_xstats x;
	struct rte_eth_stats es = { 0 };
	uint64_t krx = c->pkrx, ktx = c->pktx, wr = 0, probes = 0;
	unsigned i;

	pf_snap(&w, &c->w->st, sizeof(w));
	pf_snap(&x, &c->x->st, sizeof(x));
	rte_eth_stats_get(c->w->port, &es);
	pf_netdev(c->cfg->tap_name, &krx, &ktx);
	double cpf = D(rx) ? (double)D(cycles) / (double)D(rx) : 0;
	double wcyc = x.wr_n - c->px.wr_n ? (double)(x.wr_cyc - c->px.wr_cyc) / (double)(x.wr_n - c->px.wr_n) : 0;
	double mu = wcyc > 0 ? (double)c->hz / wcyc : 0; /* μ_TAP estimate from the write() cost */
	for (i = 0; i < PF_CLS_MAX; i++)
		wr += x.wr_ok[i] - c->px.wr_ok[i];
	for (i = PF_R_FLAGS; i <= PF_R_TRW; i++)
		probes += D(drop[i]);
	if (!c->cfg->quiet && (D(rx) || wr || x.rd_ok != c->px.rd_ok))
		printf("[stats] rx %" PRIu64 " (missed %" PRIu64 ") -> dtap0 %" PRIu64 " (kernel rx %" PRIu64
		       ") | dropped: probes %" PRIu64 ", policer %" PRIu64 ", queue %" PRIu64 ", foreign/malformed %"
		       PRIu64 " | %.0f cyc/frame | write() %.0f cyc, mu_TAP~%.0f pkt/s | src %" PRIu64 " sess %" PRIu64
		       " blocked %" PRIu64 "\n", D(rx), es.imissed - c->pe.imissed, wr, krx - c->pkrx, probes,
		       D(drop[PF_R_POLICER]), D(drop[PF_R_QUEUE]), D(drop[PF_R_FOREIGN]) + D(drop[PF_R_MALFORMED]),
		       cpf, wcyc, mu, w.src_count, w.sess_count, w.blocked_now);
	if (c->csv) {
		fprintf(c->csv, "%.3f,%.3f,%" PRIu64 ",%" PRIu64 ",%.1f", (double)(now - c->t0) / (double)c->hz,
			(double)(now - c->pt) / (double)c->hz, D(rx), es.imissed - c->pe.imissed, cpf);
		for (i = 0; i < PF_CYC_HIST; i++) fprintf(c->csv, ",%" PRIu64, D(hist[i]));
		for (i = 0; i < PF_CLS_MAX; i++) fprintf(c->csv, ",%" PRIu64, D(pass[i]));
		for (i = 0; i < PF_R_MAX; i++) fprintf(c->csv, ",%" PRIu64, D(drop[i]));
		for (i = 0; i < PF_CLS_MAX; i++) fprintf(c->csv, ",%" PRIu64, D(police[i]));
		for (i = 0; i < PF_CLS_MAX; i++) fprintf(c->csv, ",%" PRIu64, x.wr_ok[i] - c->px.wr_ok[i]);
		fprintf(c->csv, ",%" PRIu64 ",%.1f,%.0f,%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%"
			PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 "\n", x.wr_err - c->px.wr_err,
			wcyc, mu, x.rd_ok - c->px.rd_ok, D(tx), D(tx_drop), krx - c->pkrx, ktx - c->pktx, w.src_count,
			w.sess_count, w.blocked_now, D(src_evict), D(sess_evict), D(state_limited));
		fflush(c->csv);
	}
	c->pw = w, c->px = x, c->pe = es, c->pkrx = krx, c->pktx = ktx, c->pt = now;
}
#undef D

struct pf_control *pf_control_new(const struct pf_config *cfg, struct pf_worker *w, struct pf_exc *x,
				  struct pf_shared *sh)
{
	struct pf_control *c = aligned_alloc(_Alignof(struct pf_control), sizeof(*c));
	struct timeval tv = { .tv_sec = 1 };
	unsigned i;

	if (!c)
		return NULL;
	*c = (struct pf_control){ .cfg = cfg, .w = w, .x = x, .sh = sh, .hz = rte_get_tsc_hz() };
	c->t0 = c->pt = rte_rdtsc();
	if ((c->diag_fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_SOCK_DIAG)) < 0) {
		c->diag_fd = -errno;
		printf("[diag] cannot open NETLINK_SOCK_DIAG: %s\n", strerror(-c->diag_fd));
	} else
		setsockopt(c->diag_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	if (cfg->stats_csv[0]) {
		if (!(c->csv = fopen(cfg->stats_csv, "w")))
			return free(c), NULL;
		fprintf(c->csv, "t_s,dt_s,rx,rx_missed,cyc_per_frame");
		for (i = 0; i < PF_CYC_HIST; i++) fprintf(c->csv, ",hist%u", i);
		for (i = 0; i < PF_CLS_MAX; i++) fprintf(c->csv, ",pass_%s", pf_class_name[i]);
		for (i = 0; i < PF_R_MAX; i++) fprintf(c->csv, ",drop_%s", pf_reason_name[i]);
		for (i = 0; i < PF_CLS_MAX; i++) fprintf(c->csv, ",police_%s", pf_class_name[i]);
		for (i = 0; i < PF_CLS_MAX; i++) fprintf(c->csv, ",tap_write_%s", pf_class_name[i]);
		fprintf(c->csv, ",tap_write_err,write_cyc,mu_tap_est,tap_read,tx,tx_drop,kernel_rx,kernel_tx,"
			"src_entries,sess_entries,blocked_now,src_evict,sess_evict,state_limited\n");
	}
	if (cfg->event_log[0]) {
		if (!(c->evlog = fopen(cfg->event_log, "w")))
			return free(c), NULL;
		fprintf(c->evlog, "t_s,event,src,reason,n_obs,ln_lambda,rate_est,fanout_est\n");
	}
	pf_netdev(cfg->tap_name, &c->pkrx, &c->pktx);
	pf_listen_refresh(c); /* P_listen and seeds before the worker core starts */
	pf_seed(c);
	return c;
}

void pf_control_loop(struct pf_control *c)
{
	const uint64_t ms = c->hz / 1000;
	uint64_t now = rte_rdtsc(), next_diag = now + c->cfg->diag_ms * ms, next_seed = now + c->cfg->seed_ms * ms,
		 next_stats = now + c->cfg->stats_ms * ms;

	for (c->running = true; !pf_quit; usleep(1000)) {
		now = rte_rdtsc();
		if (now >= next_diag)
			pf_listen_refresh(c), next_diag = now + c->cfg->diag_ms * ms;
		if (now >= next_seed)
			pf_seed(c), next_seed = now + c->cfg->seed_ms * ms;
		pf_events(c);
		if (now >= next_stats)
			pf_stats(c, now), next_stats = now + c->cfg->stats_ms * ms;
	}
	pf_events(c);
}

void pf_control_final(struct pf_control *c)
{
	struct pf_wstats w;
	struct pf_xstats x;
	struct rte_eth_stats es = { 0 };
	uint64_t wr = 0;
	unsigned i;

	pf_stats(c, rte_rdtsc());
	pf_snap(&w, &c->w->st, sizeof(w));
	pf_snap(&x, &c->x->st, sizeof(x));
	rte_eth_stats_get(c->w->port, &es);
	for (i = 0; i < PF_CLS_MAX; i++)
		wr += x.wr_ok[i];
	printf("\n=== totals ===\nport: ipackets %" PRIu64 ", imissed %" PRIu64 ", opackets %" PRIu64 "\n"
	       "worker: rx %" PRIu64 ", %.1f cycles/frame\n  cycles/frame histogram: <50 %" PRIu64 ", <100 %" PRIu64
	       ", <200 %" PRIu64 ", <400 %" PRIu64 ", <800 %" PRIu64 ", >=800 %" PRIu64 "\n", es.ipackets, es.imissed,
	       es.opackets, w.rx, w.rx ? (double)w.cycles / (double)w.rx : 0.0, w.hist[0], w.hist[1], w.hist[2],
	       w.hist[3], w.hist[4], w.hist[5]);
	for (i = 0; i < PF_CLS_MAX; i++)
		printf("  class %-11s queued %" PRIu64 ", policed %" PRIu64 ", queue full %" PRIu64 ", written %" PRIu64
		       "\n", pf_class_name[i], w.pass[i], w.police[i], w.qfull[i], x.wr_ok[i]);
	printf("  dropped:");
	for (i = 0; i < PF_R_MAX; i++)
		if (w.drop[i])
			printf(" %s %" PRIu64, pf_reason_name[i], w.drop[i]);
	printf("\nexception: write() %" PRIu64 " ok, %" PRIu64 " errors, %.0f cycles each; read() %" PRIu64
	       "\ndetector: blocks %" PRIu64 ", unblocks %" PRIu64 ", evicted src %" PRIu64 " sess %" PRIu64
	       ", session seeds %" PRIu64 ", lost events %" PRIu64 "\n", wr, x.wr_err,
	       x.wr_n ? (double)x.wr_cyc / (double)x.wr_n : 0.0, x.rd_ok, w.blocks, w.unblocks, w.src_evict,
	       w.sess_evict, w.seeds, w.events_lost);
	if (c->csv)
		fclose(c->csv);
	if (c->evlog)
		fclose(c->evlog);
	if (c->diag_fd >= 0)
		close(c->diag_fd);
	free(c);
}

/* ---- Environment checks (Sec. 2.5): hypervisor (CPUID.1:ECX[31], DMI), invariant TSC
 * (CPUID.80000007h:EDX[8]), hugepages, isolcpus, NUMA locality of the pipeline cores ---- */
static void pf_read_line(const char *path, char *buf, int n)
{
	FILE *f = fopen(path, "r");

	if (!f || !fgets(buf, n, f))
		buf[0] = '\0';
	buf[strcspn(buf, "\n")] = '\0';
	if (f)
		fclose(f);
}

static bool pf_cpulist_has(const char *p, unsigned cpu) /* format "2-5,7" */
{
	for (char *e;; p = e + 1) {
		unsigned long a = strtoul(p, &e, 10), b = a;
		if (e == p)
			return false;
		if (*e == '-')
			b = strtoul(e + 1, &e, 10);
		if (cpu >= a && cpu <= b)
			return true;
		if (*e != ',')
			return false;
	}
}

void pf_env_check(unsigned worker_lcore, unsigned exc_lcore, int port_socket)
{
	char iso[256], v[128], prod[128];
	const unsigned lc[2] = { worker_lcore, exc_lcore };
	const char *role[2] = { "worker", "exception" };
#if defined(RTE_ARCH_X86)
	unsigned a, b, c, d, ext = 0;
	bool hv = __get_cpuid(1, &a, &b, &c, &d) && (c >> 31 & 1), inv = false;

	if (__get_cpuid(0x80000000u, &a, &b, &c, &d))
		ext = a;
	if (ext >= 0x80000007u && __get_cpuid(0x80000007u, &a, &b, &c, &d))
		inv = d >> 8 & 1;
	if (hv) {
		pf_read_line("/sys/class/dmi/id/sys_vendor", v, sizeof(v));
		pf_read_line("/sys/class/dmi/id/product_name", prod, sizeof(prod));
		printf("[env] hypervisor detected (CPUID.1:ECX[31]=1), DMI: \"%s\" \"%s\"\n"
		       "[env]   stage 1 (virtual bench): functional checks only, cycle counts are indicative\n",
		       v[0] ? v : "?", prod[0] ? prod : "?");
	} else {
		printf("[env] bare metal (CPUID.1:ECX[31]=0)\n");
	}
	printf("[env] invariant TSC (CPUID.80000007h:EDX[8]): %s\n", inv ? "yes" : "NO — windows and buckets drift "
	       "with CPU frequency");
#endif
	printf("[env] TSC frequency: %.3f GHz, hugepages: %s\n", (double)rte_get_tsc_hz() / 1e9,
	       rte_eal_has_hugepages() ? "yes" : "NO (--no-huge)");
	pf_read_line("/sys/devices/system/cpu/isolated", iso, sizeof(iso));
	for (int r = 0; r < 2; r++) {
		rte_cpuset_t cs = rte_lcore_cpuset(lc[r]);
		unsigned ncpu = 0, niso = 0;
		int sock = (int)rte_lcore_to_socket_id(lc[r]);
		for (unsigned cpu = 0; cpu < CPU_SETSIZE; cpu++)
			if (CPU_ISSET(cpu, &cs))
				ncpu++, niso += pf_cpulist_has(iso, cpu);
		printf("[env] %s lcore %u: socket %d, CPUs %u, isolated %u\n", role[r], lc[r], sock, ncpu, niso);
		if (niso < ncpu)
			printf("[env]   warning: %s lcore is not on isolated CPUs (isolcpus) — timings include "
			       "scheduler noise\n", role[r]);
		if (port_socket >= 0 && sock != port_socket)
			printf("[env]   warning: %s lcore is on NUMA node %d, the port on %d\n", role[r], sock, port_socket);
	}
}
