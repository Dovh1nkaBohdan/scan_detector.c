
#include <errno.h>
#include <getopt.h>
#include <math.h>
#include <stdlib.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <rte_cycles.h>
#include <rte_eal.h>
#include <rte_lcore.h>
#include <rte_malloc.h>
#include <rte_random.h>
#include "prefilter.h"

volatile sig_atomic_t pf_quit;
static void pf_on_signal(int sig) { (void)sig; pf_quit = 1; } /* flag only: printf is not async-signal-safe */

static int pf_parse_prefix(const char *s, struct pf_prefix *p) /* address[/length], IPv4 or IPv6 */
{
	char buf[64], *sl, *e;
	long d = -1, max;

	if (strlen(s) >= sizeof(buf))
		return -1;
	strcpy(buf, s);
	if ((sl = strchr(buf, '/')) && (*sl = '\0', (d = strtol(sl + 1, &e, 10)) < 1 || *e))
		return -1;
	*p = (struct pf_prefix){ 0 };
	p->family = inet_pton(AF_INET, buf, p->addr) == 1 ? 4 : inet_pton(AF_INET6, buf, p->addr) == 1 ? 6 : 0;
	if (!p->family || d > (max = p->family == 4 ? 32 : 128))
		return -1;
	p->depth = (uint8_t)(d < 0 ? max : d);
	return 0;
}

static int pf_parse_rate(const char *s, struct pf_config *c) /* class=R[:B[:K]] */
{
	char name[16];
	unsigned long r, b, k;
	int n, cls = -1;

	if (sscanf(s, "%15[a-z]=%lu%n", name, &r, &n) != 2)
		return -1;
	for (int i = 0; i < PF_CLS_MAX; i++)
		if (!strcmp(name, pf_class_name[i]))
			cls = i;
	if (cls < 0)
		return -1;
	b = c->cls[cls].burst, k = c->cls[cls].ring, s += n;
	if (*s == ':' && sscanf(s, ":%lu%n", &b, &n) == 1 && *(s += n) == ':' && sscanf(s, ":%lu%n", &k, &n) == 1)
		s += n;
	if (*s || k < 64 || k > 65536)
		return -1;
	c->cls[cls] = (struct pf_class_cfg){ (uint32_t)r, (uint32_t)b, rte_align32pow2((uint32_t)k) };
	return 0;
}

enum { T_FLAG, T_HELP, T_U16, T_U32, T_DBL, T_STR, T_CHOICE, T_EXCL, T_RATE, T_TRW };
struct pf_opt { const char *name; int chr, type; void *p; double lo, hi; const char *arg, *help; };

static void pf_usage(const char *prg, const struct pf_opt *o, unsigned n)
{
	char a[40];

	printf("Usage: %s [EAL options] -- [options]\n", prg);
	for (unsigned i = 0; i < n; i++, o++) {
		snprintf(a, sizeof(a), "--%s%s%s", o->name, o->arg ? " " : "", o->arg ? o->arg : "");
		printf("  %c%c%s %-28s %s\n", o->chr ? '-' : ' ', o->chr ? o->chr : ' ', o->chr ? "," : " ", a, o->help);
	}
}

static int pf_parse_args(struct pf_config *c, int argc, char **argv)
{
	const struct pf_opt opts[] = {
		{ "port", 'p', T_U16, &c->port_id, 0, RTE_MAX_ETHPORTS - 1, "N", "DPDK port (0)" },
		{ "tap", 0, T_STR, c->tap_name, IFNAMSIZ, 0, "NAME", "exception-path TAP interface (dtap0)" },
		{ "bypass", 0, T_FLAG, &c->bypass, 0, 0, NULL, "configuration B0: exception path without prefiltering" },
		{ "exclude", 0, T_EXCL, c, 0, 0, "CIDR", "exclusion list entry (critical peers), repeatable" },
		{ "mu-tap", 0, T_DBL, &c->mu_tap, 1, 1e9, "PPS", "exception-path service rate mu_TAP (100000)" },
		{ "rho-max", 0, T_DBL, &c->rho_max, 0.01, 0.99, "X", "admissible channel load rho_max (0.8)" },
		{ "rate", 0, T_RATE, c, 0, 0, "C=R[:B[:K]]", "class critical|established|new|service: rate pkt/s "
			"(0 = unlimited), bucket depth, queue size" },
		{ "window", 0, T_U32, &c->window_ms, 10, 3600000, "MS", "sliding window (1000)" },
		{ "syn-limit", 0, T_U32, &c->syn_limit, 0, 60000, "N", "new connections per source per window (20, 0 = off)" },
		{ "fanout", 0, T_U32, &c->fanout_limit, 0, 200, "N", "distinct ports per source per window (16, 0 = off)" },
		{ "trw", 0, T_TRW, c, 0, 0, "T0,T1,A,B", "TRW theta0, theta1, alpha, beta (0.8,0.2,0.01,0.99)" },
		{ "block", 0, T_U32, &c->block_s, 1, 604800, "SEC", "block time for new connections (600)" },
		{ "closed-syn", 0, T_CHOICE, &c->closed_syn_drop, 0, 0, "drop|pass", "SYN to closed ports (drop)" },
		{ "frag", 0, T_CHOICE, &c->frag_strict, 0, 0, "strict|rfc1858", "TCP fragment policy (strict)" },
		{ "src-entries", 0, T_U32, &c->src_entries, 64, 1 << 24, "N", "source table size (65536)" },
		{ "sess-entries", 0, T_U32, &c->sess_entries, 64, 1 << 24, "N", "session table size (65536)" },
		{ "src-idle", 0, T_U32, &c->src_idle_s, 1, 86400, "SEC", "source entry idle timeout (600)" },
		{ "sess-idle", 0, T_U32, &c->sess_idle_s, 10, 604800, "SEC", "session idle timeout (600)" },
		{ "diag-interval", 0, T_U32, &c->diag_ms, 10, 600000, "MS", "P_listen refresh period (1000)" },
		{ "seed-interval", 0, T_U32, &c->seed_ms, 100, 600000, "MS", "session seeding period (5000)" },
		{ "stats-interval", 0, T_U32, &c->stats_ms, 100, 600000, "MS", "statistics period (1000)" },
		{ "stats-csv", 0, T_STR, c->stats_csv, 256, 0, "FILE", "per-interval counters as CSV" },
		{ "event-log", 0, T_STR, c->event_log, 256, 0, "FILE", "block/unblock events as CSV" },
		{ "quiet", 'q', T_FLAG, &c->quiet, 0, 0, NULL, "no periodic output" },
		{ "help", 'h', T_HELP, NULL, 0, 0, NULL, "this help" },
	};
	const unsigned n = RTE_DIM(opts);
	struct option lo[RTE_DIM(opts) + 1] = { 0 };
	const struct pf_opt *o;
	char *e;
	double v;
	int opt;
	unsigned i;

	for (i = 0; i < n; i++)
		lo[i] = (struct option){ opts[i].name, opts[i].arg ? required_argument : no_argument, NULL, 256 + (int)i };
	while ((opt = getopt_long(argc, argv, "p:qh", lo, NULL)) != -1) {
		for (o = NULL, i = 0; i < n; i++)
			if (opt == 256 + (int)i || opt == opts[i].chr)
				o = &opts[i];
		if (!o)
			goto bad;
		switch (o->type) {
		case T_FLAG:
			*(bool *)o->p = true;
			break;
		case T_HELP:
			pf_usage(argv[0], opts, n);
			exit(EXIT_SUCCESS);
		case T_STR:
			if (!*optarg || strlen(optarg) >= o->lo)
				goto bad;
			strcpy(o->p, optarg);
			break;
		case T_U16: case T_U32: case T_DBL:
			errno = 0;
			v = strtod(optarg, &e);
			if (errno || e == optarg || *e || v < o->lo || v > o->hi || (o->type != T_DBL && v != floor(v)))
				goto bad;
			if (o->type == T_U16)
				*(uint16_t *)o->p = (uint16_t)v;
			else if (o->type == T_U32)
				*(uint32_t *)o->p = (uint32_t)v;
			else
				*(double *)o->p = v;
			break;
		case T_CHOICE: { /* "value1|value2": first sets true, second false */
			size_t l = strcspn(o->arg, "|");
			if (!strncmp(optarg, o->arg, l) && !optarg[l])
				*(bool *)o->p = true;
			else if (!strcmp(optarg, o->arg + l + 1))
				*(bool *)o->p = false;
			else
				goto bad;
			break;
		}
		case T_EXCL: case T_RATE: case T_TRW:
			if (o->type == T_EXCL ? c->n_excl >= PF_MAX_EXCL || pf_parse_prefix(optarg, &c->excl[c->n_excl++]) :
			    o->type == T_RATE ? pf_parse_rate(optarg, c) != 0 :
			    sscanf(optarg, "%lf,%lf,%lf,%lf", &c->trw_theta0, &c->trw_theta1, &c->trw_alpha, &c->trw_beta) != 4)
				goto bad;
			break;
		}
	}
	if (optind == argc)
		return 0;
bad:
	pf_usage(argv[0], opts, n);
	return -1;
}


 * full load of all classes */
static void pf_model_check(struct pf_config *c)
{
	double bound = c->rho_max * c->mu_tap, sum = 0, rho;
	unsigned i, K = 0, unlimited = 0;

	for (i = 0; i < PF_CLS_MAX; i++)
		unlimited |= !c->cls[i].rate, sum += c->cls[i].rate, K += c->cls[i].ring - 1;
	printf("[model] mu_TAP = %.0f pkt/s, rho_max = %.2f -> sum of class rates must not exceed %.0f pkt/s\n",
	       c->mu_tap, c->rho_max, bound);
	if (unlimited)
		printf("[model] warning: a class without a rate limit — the load bound (2.6) cannot be guaranteed\n");
	else if (sum > bound) {
		printf("[model] sum of rates %.0f exceeds the bound; all rates scaled by %.3f\n", sum, bound / sum);
		for (i = 0; i < PF_CLS_MAX; i++)
			c->cls[i].rate = RTE_MAX(1u, (uint32_t)floor(c->cls[i].rate * bound / sum));
	}
	for (i = 0, sum = 0; i < PF_CLS_MAX; i++) {
		sum += c->cls[i].rate;
		printf("[model]   class %-11s r = %6u pkt/s, b = %5u, queue %5u\n", pf_class_name[i], c->cls[i].rate,
		       c->cls[i].burst, c->cls[i].ring - 1);
	}
	if (!unlimited) {
		rho = sum / c->mu_tap;
		printf("[model] K = %u, rho = %.3f at full class rates -> P_loss = %.2e (M/M/1/K, 2.7)\n", K, rho,
		       fabs(rho - 1) < 1e-9 ? 1.0 / (K + 1) : (1 - rho) * pow(rho, K) / (1 - pow(rho, K + 1)));
	}
}

static void pf_print_detection(const struct pf_config *c, const struct pf_params *p)
{
	char a[INET6_ADDRSTRLEN];

	printf("[detect] window %u ms, SYN limit %u/window, fan-out limit %u ports/window (Z < %.1f of 64)\n"
	       "[detect] TRW: theta0 %.2f, theta1 %.2f, alpha %.3f, beta %.3f -> eta1 = %.1f, eta0 = %.4f; "
	       "a source with only failed attempts is classified after %u probes\n"
	       "[detect] closed-port SYN: %s, TCP fragments: %s, block %u s (new connections only)\n",
	       c->window_ms, c->syn_limit, c->fanout_limit, p->lc_zthr_q8 / 256.0, c->trw_theta0, c->trw_theta1,
	       c->trw_alpha, c->trw_beta, c->trw_beta / c->trw_alpha, (1 - c->trw_beta) / (1 - c->trw_alpha),
	       (unsigned)ceil((double)p->trw_hi / p->trw_fail), c->closed_syn_drop ? "drop" : "pass",
	       c->frag_strict ? "strict" : "RFC 1858", c->block_s);
	for (unsigned i = 0; i < c->n_excl; i++)
		printf("[detect] exclusion %s/%u\n", inet_ntop(c->excl[i].family == 4 ? AF_INET : AF_INET6,
		       c->excl[i].addr, a, sizeof(a)), c->excl[i].depth);
}

static struct rte_ring *pf_ring(const char *name, unsigned size, int sock, unsigned esize)
{
	const unsigned fl = RING_F_SP_ENQ | RING_F_SC_DEQ;
	struct rte_ring *r = esize ? rte_ring_create_elem(name, esize, size, sock, fl) : rte_ring_create(name, size, sock, fl);

	if (!r)
		rte_exit(EXIT_FAILURE, "cannot create ring %s: %s\n", name, rte_strerror(rte_errno));
	return r;
}

int main(int argc, char **argv)
{
	static struct pf_config cfg;
	struct rte_eth_conf conf = { .rxmode.mq_mode = RTE_ETH_MQ_RX_NONE, .txmode.mq_mode = RTE_ETH_MQ_TX_NONE };
	struct rte_eth_dev_info info;
	struct rte_eth_link link = { 0 };
	struct rte_ether_addr mac;
	struct sigaction sa = { .sa_handler = pf_on_signal };
	char nm[RTE_RING_NAMESIZE];
	uint16_t port, rxd = 1024, txd = 1024, mtu = RTE_ETHER_MTU;
	unsigned lw, lx, c, n_mbuf = 1024 + 3 * 256 + 8 * PF_BURST;
	int ret = rte_eal_init(argc, argv), sock, tap_fd;

	if (ret < 0)
		rte_exit(EXIT_FAILURE, "EAL initialisation failed\n");
	argc -= ret, argv += ret;
	setvbuf(stdout, NULL, _IOLBF, 0); /* line-buffered when logging to a file */
	pf_config_defaults(&cfg);
	if (pf_parse_args(&cfg, argc, argv) < 0)
		rte_exit(EXIT_FAILURE, "invalid arguments\n");
	printf("scan_prefilter %s, %s\n", PF_VERSION, rte_version());
	sigemptyset(&sa.sa_mask);
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);

	/* pipeline cores: the main lcore is control, then worker and exception */
	lw = rte_get_next_lcore(-1, 1, 0);
	if ((lx = rte_get_next_lcore(lw, 1, 0)) >= RTE_MAX_LCORE)
		rte_exit(EXIT_FAILURE, "three lcores are required (control, worker, exception), e.g. -l 0-2\n");
	if (!rte_eth_dev_is_valid_port(port = cfg.port_id))
		rte_exit(EXIT_FAILURE, "port %u is not available (%u ports found)\n", port, rte_eth_dev_count_avail());
	if ((sock = rte_eth_dev_socket_id(port)) < 0)
		sock = SOCKET_ID_ANY;
	pf_model_check(&cfg);

	/* port: one queue, no offloads (Sec. 2.5); mbuf pool on the NIC's NUMA node */
	if (rte_eth_dev_info_get(port, &info) || rte_eth_dev_configure(port, 1, 1, &conf) < 0 ||
	    rte_eth_dev_adjust_nb_rx_tx_desc(port, &rxd, &txd) < 0)
		rte_exit(EXIT_FAILURE, "cannot configure port %u\n", port);
	if (rte_eth_dev_get_mtu(port, &mtu))
		mtu = RTE_ETHER_MTU;
	if (mtu + RTE_ETHER_HDR_LEN + 8u > RTE_MBUF_DEFAULT_DATAROOM)
		rte_exit(EXIT_FAILURE, "MTU %u does not fit into a single mbuf\n", mtu);
	for (c = 0, n_mbuf += rxd + txd; c < PF_CLS_MAX; c++)
		n_mbuf += cfg.cls[c].ring;
	struct rte_mempool *pool = rte_pktmbuf_pool_create("pf_mbuf", RTE_MAX(rte_align32pow2(n_mbuf) - 1, 8191u),
							   256, 0, RTE_MBUF_DEFAULT_BUF_SIZE, sock);
	if (!pool || rte_eth_rx_queue_setup(port, 0, rxd, (unsigned)sock, NULL, pool) < 0 ||
	    rte_eth_tx_queue_setup(port, 0, txd, (unsigned)sock, NULL) < 0 || rte_eth_dev_start(port) < 0 ||
	    rte_eth_macaddr_get(port, &mac))
		rte_exit(EXIT_FAILURE, "cannot start port %u: %s\n", port, rte_strerror(rte_errno));
	rte_eth_promiscuous_disable(port); /* not needed: dtap0 gets the port MAC */
	if (rte_eth_allmulticast_enable(port))
		printf("[port] warning: all-multicast not supported — OSPF and IPv6 ND multicast may not arrive\n");
	for (int i = 0; i < 30 && (rte_eth_link_get_nowait(port, &link) || !link.link_status); i++)
		rte_delay_ms(100);
	printf("[port] %u: %s, " RTE_ETHER_ADDR_PRT_FMT ", MTU %u, link %s %u Mbit/s, rx/tx descriptors %u/%u, "
	       "socket %d\n", port, info.driver_name, RTE_ETHER_ADDR_BYTES(&mac), mtu, link.link_status ? "up" : "down",
	       link.link_speed, rxd, txd, sock);

	/* exception path */
	if ((tap_fd = pf_tap_open(cfg.tap_name)) < 0 || (ret = pf_tap_configure(cfg.tap_name, &mac, mtu)) < 0)
		rte_exit(EXIT_FAILURE, "cannot set up TAP %s: %s\n", cfg.tap_name, strerror(tap_fd < 0 ? -tap_fd : -ret));
	printf("[tap] %s up, MAC of port %u, MTU %u; assign addresses with: ip addr add <addr/len> dev %s\n",
	       cfg.tap_name, port, mtu, cfg.tap_name);

	/* core contexts and shared state on the NIC's NUMA node */
	struct pf_worker *w = rte_zmalloc_socket("pf_worker", sizeof(*w), RTE_CACHE_LINE_SIZE, sock);
	struct pf_exc *x = rte_zmalloc_socket("pf_exc", sizeof(*x), RTE_CACHE_LINE_SIZE, sock);
	struct pf_shared *sh = rte_zmalloc_socket("pf_shared", sizeof(*sh), RTE_CACHE_LINE_SIZE, sock);
	uint64_t hz = rte_get_tsc_hz(), now = rte_rdtsc();

	if (!w || !x || !sh)
		rte_exit(EXIT_FAILURE, "out of memory\n");
	if (pf_params_init(&w->p, &cfg, hz) < 0)
		rte_exit(EXIT_FAILURE, "TRW requires 0 < theta1 < theta0 < 1 and 0 < alpha < beta < 1\n");
	if (pf_tables_create(&w->t, &cfg, sock, (uint32_t)rte_rand()) < 0)
		rte_exit(EXIT_FAILURE, "cannot create state tables: %s\n", rte_strerror(rte_errno));
	for (c = 0; c < PF_CLS_MAX; c++) {
		pf_bucket_init(&w->bucket[c], cfg.cls[c].rate, cfg.cls[c].burst, hz, now);
		snprintf(nm, sizeof(nm), "pf_q_%s", pf_class_name[c]);
		w->to_kernel[c] = x->to_kernel[c] = pf_ring(nm, cfg.cls[c].ring, sock, 0);
	}
	pf_bucket_init(&w->state_bucket, cfg.cls[PF_CLS_NEW].rate, cfg.cls[PF_CLS_NEW].burst, hz, now);
	w->from_kernel = x->from_kernel = pf_ring("pf_from_kernel", 1024, sock, 0);
	w->events = pf_ring("pf_events", 1024, sock, sizeof(struct pf_event));
	w->seeds = pf_ring("pf_seeds", 4096, sock, sizeof(struct pf_seed));
	w->cfg = &cfg, w->sh = sh, w->mac = mac, w->port = port;
	x->tap_fd = tap_fd, x->pool = pool;

	if (cfg.bypass)
		printf("[mode] B0 bypass: prefiltering disabled, every frame goes to %s\n", cfg.tap_name);
	else
		pf_print_detection(&cfg, &w->p);
	printf("[tables] sources %u, sessions %u, memory %.1f MB (values) + rte_hash\n", cfg.src_entries,
	       cfg.sess_entries, (cfg.src_entries * sizeof(struct pf_src) + cfg.sess_entries * sizeof(struct pf_sess)) / 1048576.0);
	pf_env_check(lw, lx, sock);
	struct pf_control *ctl = pf_control_new(&cfg, w, x, sh); /* P_listen and seeds before the cores start */
	if (!ctl)
		rte_exit(EXIT_FAILURE, "cannot open output files\n");

	rte_eal_remote_launch(pf_worker_main, w, lw);
	rte_eal_remote_launch(pf_exception_main, x, lx);
	printf("[run] worker lcore %u, exception lcore %u, control lcore %u; Ctrl+C to stop\n", lw, lx, rte_lcore_id());
	pf_control_loop(ctl);
	rte_eal_mp_wait_lcore();
	pf_control_final(ctl);

	rte_eth_dev_stop(port);
	rte_eth_dev_close(port);
	close(tap_fd);
	pf_tables_free(&w->t);
	for (c = 0; c < PF_CLS_MAX; c++)
		rte_ring_free(w->to_kernel[c]);
	rte_ring_free(w->from_kernel);
	rte_ring_free(w->events);
	rte_ring_free(w->seeds);
	rte_free(w), rte_free(x), rte_free(sh);
	rte_mempool_free(pool);
	return rte_eal_cleanup();
}
