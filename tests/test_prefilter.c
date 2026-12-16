/* SPDX-License-Identifier: BSD-3-Clause
 *
 * Unit tests of the classifier. Frames are fed straight into pf_classify()
 * with a controlled TSC clock, so windows, buckets and timeouts are tested without
 * waiting and without a NIC.
 *
 * Run: ./test_prefilter --no-huge --no-pci -m 512 -l 0
 */
#include <math.h>
#include <stdlib.h>
#include <arpa/inet.h>

#include <rte_cycles.h>
#include <rte_eal.h>
#include <rte_ip.h>
#include <rte_malloc.h>
#include <rte_tcp.h>

#include "prefilter.h"

volatile sig_atomic_t pf_quit;

static struct rte_mempool *pool;
static unsigned n_ok, n_bad;
static uint64_t HZ, T0;
static const struct rte_ether_addr MAC = { { 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 } };
static const struct rte_ether_addr OTHER = { { 0x02, 0x00, 0x00, 0x00, 0x00, 0x77 } };
static const struct rte_ether_addr BCAST = { { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff } };
static const struct rte_ether_addr MCAST = { { 0x01, 0x00, 0x5e, 0x00, 0x00, 0x05 } };
static struct pf_listen LST, LST_NONE;

#define SEC(x) ((uint64_t)((x) * (double)HZ))

#define CHECK(cond, ...)                                                   \
	do {                                                               \
		if (cond) {                                                \
			n_ok++;                                            \
		} else {                                                   \
			n_bad++;                                           \
			printf("  FAIL (line %d): ", __LINE__);            \
			printf(__VA_ARGS__);                               \
			printf("\n");                                      \
		}                                                          \
	} while (0)

/* ------------------------------------------------------------------------ */
/* Frame builders                                                           */
/* ------------------------------------------------------------------------ */
struct fr {
	uint8_t fam;                      /* 4 (default) or 6 */
	const char *src, *dst;
	uint16_t sport, dport;
	uint32_t seq;                     /* 0 — 0x12000034 */
	uint8_t flags;                    /* full flags byte */
	uint16_t frag4;                   /* IPv4 Flags/Fragment Offset field */
	uint16_t frag6;                   /* non-zero: IPv6 fragment header with this value */
	bool hbh;                         /* IPv6 Hop-by-Hop header */
	uint8_t proto;                    /* 0 — TCP */
	uint8_t icmp6;                    /* ICMPv6 type */
	uint8_t ihl, doff;                /* 0 — 5 */
	int l4_bytes;                     /* >0: how many L4 bytes the packet really has */
	int ip_len_adj;                   /* adjustment to the IP length field */
	int frame_len;                    /* >0: truncate the frame to this length */
	uint8_t stale;                    /* "leftovers" in the buffer past the frame end */
	uint16_t vlan;
	uint16_t ethertype;               /* for non-IP frames */
	const struct rte_ether_addr *dmac;
};

static struct rte_mbuf *
build(const struct fr *f)
{
	uint8_t b[256];
	unsigned o, l3, l4, ihl, iphl, l4len;
	uint8_t fam = f->fam ? f->fam : 4, proto = f->proto ? f->proto : IPPROTO_TCP;
	uint16_t et = f->ethertype ? f->ethertype : (fam == 6 ? RTE_ETHER_TYPE_IPV6 : RTE_ETHER_TYPE_IPV4);
	struct rte_mbuf *m;
	char *p;
	unsigned len;

	memset(b, 0, sizeof(b));
	memcpy(b, f->dmac ? f->dmac : &MAC, 6);
	b[6] = 0x02; b[11] = 0x99;
	o = 12;
	if (f->vlan) {
		b[o] = 0x81; b[o + 2] = (uint8_t)(f->vlan >> 8); b[o + 3] = (uint8_t)f->vlan;
		o += 4;
	}
	b[o] = (uint8_t)(et >> 8); b[o + 1] = (uint8_t)et;
	o += 2;
	l3 = o;
	if (f->ethertype) {
		o += 46;
		goto out;
	}
	if (fam == 4) {
		ihl = f->ihl ? f->ihl : 5;
		iphl = ihl >= 5 ? ihl * 4 : 20;
		if (iphl > 20)
			iphl = 20; /* the header is physically 20 bytes even if IHL says more */
		b[l3] = (uint8_t)(0x40 | ihl);
		b[l3 + 6] = (uint8_t)(f->frag4 >> 8); b[l3 + 7] = (uint8_t)f->frag4;
		b[l3 + 8] = 64;
		b[l3 + 9] = proto;
		inet_pton(AF_INET, f->src ? f->src : "10.0.0.100", b + l3 + 12);
		inet_pton(AF_INET, f->dst ? f->dst : "10.0.0.1", b + l3 + 16);
		o = l3 + iphl;
	} else {
		uint8_t first = f->hbh ? IPPROTO_HOPOPTS : (f->frag6 ? IPPROTO_FRAGMENT : proto);

		b[l3] = 0x60;
		b[l3 + 6] = first;
		b[l3 + 7] = 64;
		inet_pton(AF_INET6, f->src ? f->src : "2001:db8::100", b + l3 + 8);
		inet_pton(AF_INET6, f->dst ? f->dst : "2001:db8::1", b + l3 + 24);
		o = l3 + 40;
		if (f->hbh) {
			b[o] = f->frag6 ? IPPROTO_FRAGMENT : proto;
			b[o + 2] = 1; b[o + 3] = 4; /* PadN */
			o += 8;
		}
		if (f->frag6) {
			b[o] = proto;
			b[o + 2] = (uint8_t)(f->frag6 >> 8); b[o + 3] = (uint8_t)f->frag6;
			b[o + 7] = 0x2a;
			o += 8;
		}
	}
	l4 = o;
	if (proto == IPPROTO_TCP) {
		b[l4] = (uint8_t)(f->sport >> 8); b[l4 + 1] = (uint8_t)f->sport;
		if (!f->sport) { b[l4] = 0xc3; b[l4 + 1] = 0x50; } /* 50000 */
		b[l4 + 2] = (uint8_t)(f->dport >> 8); b[l4 + 3] = (uint8_t)f->dport;
		b[l4 + 4] = 0x12; b[l4 + 7] = 0x34;
		if (f->seq) {
			b[l4 + 4] = (uint8_t)(f->seq >> 24); b[l4 + 5] = (uint8_t)(f->seq >> 16);
			b[l4 + 6] = (uint8_t)(f->seq >> 8); b[l4 + 7] = (uint8_t)f->seq;
		}
		b[l4 + 12] = (uint8_t)((f->doff ? f->doff : 5) << 4);
		b[l4 + 13] = f->flags;
		b[l4 + 14] = 0xff; b[l4 + 15] = 0xff;
		l4len = 20;
	} else if (proto == IPPROTO_ICMPV6) {
		b[l4] = f->icmp6;
		l4len = 24;
	} else {
		l4len = 8;
	}
	if (f->l4_bytes > 0)
		l4len = (unsigned)f->l4_bytes;
	o = l4 + l4len;
	if (fam == 4) {
		unsigned tot = o - l3 + (unsigned)f->ip_len_adj;

		b[l3 + 2] = (uint8_t)(tot >> 8); b[l3 + 3] = (uint8_t)tot;
	} else {
		unsigned pl = o - l3 - 40 + (unsigned)f->ip_len_adj;

		b[l3 + 4] = (uint8_t)(pl >> 8); b[l3 + 5] = (uint8_t)pl;
	}
out:
	len = o < 60 ? 60 : o; /* a minimum Ethernet frame is zero-padded */
	if (f->frame_len > 0)
		len = (unsigned)f->frame_len;
	m = rte_pktmbuf_alloc(pool);
	if (!m) {
		printf("mbuf pool exhausted\n");
		exit(2);
	}
	p = rte_pktmbuf_append(m, (uint16_t)len);
	memset(p, f->stale, len + rte_pktmbuf_tailroom(m));
	memcpy(p, b, RTE_MIN(len, (unsigned)sizeof(b)));
	return m;
}

static uint8_t
run(struct pf_worker *w, const struct fr *f, uint64_t now, const struct pf_listen *L)
{
	struct rte_mbuf *m = build(f);
	uint8_t v = pf_classify(w, m, now, L);

	rte_pktmbuf_free(m);
	return v;
}

static void
egress(struct pf_worker *w, const struct fr *f, uint64_t now)
{
	struct rte_mbuf *m = build(f);

	pf_observe_egress(w, m, now);
	rte_pktmbuf_free(m);
}

static const char *
vname(uint8_t v)
{
	static char buf[32];

	if (PF_V_IS_DROP(v))
		snprintf(buf, sizeof(buf), "drop:%s", pf_reason_name[PF_V_REASON(v)]);
	else
		snprintf(buf, sizeof(buf), "pass:%s", pf_class_name[v]);
	return buf;
}

#define PASS(c) ((uint8_t)(c))
#define DROP(r) ((uint8_t)(PF_V_DROP | (r)))

static void
test_cfg(struct pf_config *c)
{
	unsigned i;

	pf_config_defaults(c);
	for (i = 0; i < PF_CLS_MAX; i++)
		c->cls[i].rate = 0; /* unlimited: detector tests do not depend on buckets */
	c->src_entries = 4096;
	c->sess_entries = 4096;
}

static struct pf_worker *
mk_worker(const struct pf_config *cfg)
{
	static unsigned k;
	struct pf_worker *w = rte_zmalloc(NULL, sizeof(*w), RTE_CACHE_LINE_SIZE);
	char name[32];
	unsigned c;

	w->cfg = cfg;
	if (pf_params_init(&w->p, cfg, HZ) < 0 || pf_tables_create(&w->t, cfg, SOCKET_ID_ANY, 12345) < 0) {
		printf("worker init failed\n");
		exit(2);
	}
	for (c = 0; c < PF_CLS_MAX; c++)
		pf_bucket_init(&w->bucket[c], cfg->cls[c].rate, cfg->cls[c].burst, HZ, T0);
	pf_bucket_init(&w->state_bucket, cfg->cls[PF_CLS_NEW].rate, cfg->cls[PF_CLS_NEW].burst, HZ, T0);
	snprintf(name, sizeof(name), "ev%u", k++);
	w->events = rte_ring_create_elem(name, sizeof(struct pf_event), 8192, SOCKET_ID_ANY,
					 RING_F_SP_ENQ | RING_F_SC_DEQ);
	w->mac = MAC;
	return w;
}

static void
free_worker(struct pf_worker *w)
{
	pf_tables_free(&w->t);
	rte_ring_free(w->events);
	rte_free(w);
}

/* Last block event in the ring (the rest are discarded) */
static bool
last_block(struct pf_worker *w, struct pf_event *out)
{
	struct pf_event ev;
	bool found = false;

	while (rte_ring_sc_dequeue_elem(w->events, &ev, sizeof(ev)) == 0)
		if (ev.type == PF_EV_BLOCK) {
			*out = ev;
			found = true;
		}
	return found;
}

static void
section(const char *s)
{
	printf("\n### %s\n", s);
}

/* ------------------------------------------------------------------------ */
int
main(int argc, char **argv)
{
	struct pf_config cfg;
	struct pf_worker *w;
	struct pf_event ev;
	uint8_t v;
	unsigned i, cnt;
	uint64_t t;

	if (rte_eal_init(argc, argv) < 0) {
		printf("EAL init failed\n");
		return 2;
	}
	setvbuf(stdout, NULL, _IONBF, 0);
	pool = rte_pktmbuf_pool_create("tp", 4095, 0, 0, RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
	HZ = rte_get_tsc_hz();
	T0 = 1000 * HZ;
	memset(&LST, 0, sizeof(LST));
	LST.valid = 1;
	pf_listen_set(&LST, 4, 22);
	pf_listen_set(&LST, 4, 179);
	pf_listen_set(&LST, 6, 22);
	for (i = 1000; i < 1100; i++)
		pf_listen_set(&LST, 4, (uint16_t)i);
	memset(&LST_NONE, 0, sizeof(LST_NONE));

	/* ------------------------------------------------------------ T1 */
	section("T1. The new-connection limit is counted per source");
	test_cfg(&cfg);
	w = mk_worker(&cfg);
	t = T0;
	for (i = 1; i <= 10; i++) {
		char src[32];

		snprintf(src, sizeof(src), "10.0.0.%u", 100 + i);
		run(w, &(struct fr){ .src = src, .dport = 22, .flags = 0x02 }, t, &LST);
	}
	v = run(w, &(struct fr){ .src = "10.0.0.5", .sport = 40000, .dport = 22, .flags = 0x02 }, t, &LST);
	printf("  10 clients with 1 SYN each, then the 1st SYN from 10.0.0.5 -> %s\n", vname(v));
	CHECK(v == PASS(PF_CLS_NEW), "%s", vname(v));
	egress(w, &(struct fr){ .src = "10.0.0.1", .dst = "10.0.0.5", .sport = 22, .dport = 40000, .flags = 0x12 }, t);
	v = run(w, &(struct fr){ .src = "10.0.0.5", .sport = 40000, .dport = 22, .flags = 0x10 }, t, &LST);
	printf("  kernel replied SYN-ACK, then the client's ACK -> %s\n", vname(v));
	CHECK(v == PASS(PF_CLS_ESTABLISHED), "%s", vname(v));
	free_worker(w);

	/* ------------------------------------------------------------ T2 */
	section("T2. A SYN with ECN bits (ECE|CWR) counts like a plain SYN");
	{
		const uint8_t fl[2] = { 0x02 | 0x40 | 0x80, 0x02 };
		const char *nm[2] = { "SYN|ECE|CWR", "SYN" };
		unsigned k;

		for (k = 0; k < 2; k++) {
			unsigned passed = 0;

			test_cfg(&cfg);
			w = mk_worker(&cfg);
			for (i = 0; i < 1000; i++) {
				v = run(w, &(struct fr){ .src = "10.6.6.6", .sport = (uint16_t)(30000 + i),
							 .dport = 22, .flags = fl[k] }, T0 + i * 1000, &LST);
				passed += !PF_V_IS_DROP(v);
			}
			printf("  1000 × %-12s from one source -> passed %u, block: %s\n", nm[k], passed,
			       last_block(w, &ev) ? pf_reason_name[ev.reason] : "no");
			CHECK(passed == cfg.syn_limit, "passed %u", passed);
			free_worker(w);
		}
	}

	/* ------------------------------------------------------------ T3 */
	section("T3. Flag whitelist and stateful check");
	test_cfg(&cfg);
	w = mk_worker(&cfg);
	{
		struct { const char *n; uint8_t f; uint8_t exp; } tc[] = {
			{ "Null (0x00)",                  0x00, DROP(PF_R_FLAGS) },
			{ "FIN (0x01)",                   0x01, DROP(PF_R_FLAGS) },
			{ "Xmas FIN|PSH|URG (0x29)",      0x29, DROP(PF_R_FLAGS) },
			{ "SYN|FIN (0x03)",               0x03, DROP(PF_R_FLAGS) },
			{ "SYN|RST (0x06)",               0x06, DROP(PF_R_FLAGS) },
			{ "SYN|FIN|PSH|URG (0x2B)",       0x2B, DROP(PF_R_FLAGS) },
			{ "URG only (0x20)",              0x20, DROP(PF_R_FLAGS) },
			{ "PSH only (0x08)",              0x08, DROP(PF_R_FLAGS) },
			{ "ECE only (0x40)",              0x40, DROP(PF_R_FLAGS) },
			{ "ECE|CWR (0xC0)",               0xC0, DROP(PF_R_FLAGS) },
			{ "ACK/Window no session (0x10)", 0x10, DROP(PF_R_NO_SESSION) },
			{ "Maimon FIN|ACK no session",    0x11, DROP(PF_R_NO_SESSION) },
			{ "SYN|ACK without our SYN",      0x12, DROP(PF_R_NO_SESSION) },
			{ "RST, no session",              0x04, DROP(PF_R_NO_SESSION) },
			{ "SYN (0x02) to an open port",   0x02, PASS(PF_CLS_NEW) },
			{ "SYN|ECE|CWR (0xC2)",           0xC2, PASS(PF_CLS_NEW) },
		};

		for (i = 0; i < RTE_DIM(tc); i++) {
			char src[32];

			snprintf(src, sizeof(src), "10.3.%u.1", i);
			v = run(w, &(struct fr){ .src = src, .dport = 22, .flags = tc[i].f }, T0, &LST);
			printf("  %-32s -> %s\n", tc[i].n, vname(v));
			CHECK(v == tc[i].exp, "%s: %s", tc[i].n, vname(v));
		}
	}
	free_worker(w);

	/* ------------------------------------------------------------ T4 */
	section("T4. Fragments (RFC 1858): the decision does not depend on buffer bytes past the frame");
	{
		unsigned mode;

		for (mode = 0; mode < 2; mode++) {
			uint8_t stale;

			test_cfg(&cfg);
			cfg.frag_strict = mode == 0;
			w = mk_worker(&cfg);
			printf("  mode %s:\n", mode == 0 ? "strict" : "rfc1858");
			for (stale = 0; stale <= 0x10; stale += 0x10) {
				v = run(w, &(struct fr){ .src = "10.8.8.8", .dport = 22, .flags = 0x29, .frag4 = 0x2000,
							 .l4_bytes = 8, .stale = stale }, T0, &LST);
				printf("    1st Xmas fragment, 8 bytes of TCP (nmap -f), leftovers 0x%02X -> %s\n", stale, vname(v));
				CHECK(v == DROP(PF_R_FRAGMENT), "%s", vname(v));
			}
			v = run(w, &(struct fr){ .src = "10.8.8.8", .frag4 = 0x0001, .l4_bytes = 8 }, T0, &LST);
			printf("    next fragment at offset 1 (header overlap) -> %s\n", vname(v));
			CHECK(v == DROP(PF_R_FRAGMENT), "%s", vname(v));
			v = run(w, &(struct fr){ .src = "10.8.8.8", .frag4 = 0x0003, .l4_bytes = 16 }, T0, &LST);
			printf("    next fragment at offset 3 -> %s\n", vname(v));
			CHECK(v == (mode == 0 ? DROP(PF_R_FRAGMENT) : PASS(PF_CLS_SERVICE)), "%s", vname(v));
			v = run(w, &(struct fr){ .src = "10.8.8.9", .dport = 22, .flags = 0x02, .frag4 = 0x2000 }, T0, &LST);
			printf("    1st SYN fragment with a full TCP header -> %s\n", vname(v));
			CHECK(v == (mode == 0 ? DROP(PF_R_FRAGMENT) : PASS(PF_CLS_NEW)), "%s", vname(v));
			v = run(w, &(struct fr){ .fam = 6, .dport = 22, .flags = 0x02, .frag6 = 0x0001,
						 .l4_bytes = 8 }, T0, &LST);
			printf("    IPv6: 1st SYN fragment, 8 bytes of TCP -> %s\n", vname(v));
			CHECK(v == DROP(PF_R_FRAGMENT), "%s", vname(v));
			free_worker(w);
		}
	}

	/* ------------------------------------------------------------ T5 */
	section("T5. Buffer bounds checks (IHL, Total Length, Data Offset)");
	test_cfg(&cfg);
	w = mk_worker(&cfg);
	{
		uint8_t stale;

		for (stale = 0; stale <= 0x10; stale += 0x10) {
			v = run(w, &(struct fr){ .dport = 22, .flags = 0x02, .frame_len = 34, .stale = stale }, T0, &LST);
			printf("  34-byte frame without a TCP header, leftovers 0x%02X -> %s\n", stale, vname(v));
			CHECK(v == DROP(PF_R_MALFORMED), "%s", vname(v));
		}
		v = run(w, &(struct fr){ .dport = 22, .flags = 0x02, .ihl = 4 }, T0, &LST);
		printf("  IHL = 4 -> %s\n", vname(v));
		CHECK(v == DROP(PF_R_MALFORMED), "%s", vname(v));
		v = run(w, &(struct fr){ .dport = 22, .flags = 0x02, .ihl = 15 }, T0, &LST);
		printf("  IHL = 15 with a 20-byte header -> %s\n", vname(v));
		CHECK(v == DROP(PF_R_MALFORMED), "%s", vname(v));
		v = run(w, &(struct fr){ .dport = 22, .flags = 0x02, .doff = 4 }, T0, &LST);
		printf("  Data Offset = 4 -> %s\n", vname(v));
		CHECK(v == DROP(PF_R_MALFORMED), "%s", vname(v));
		v = run(w, &(struct fr){ .dport = 22, .flags = 0x02, .doff = 15 }, T0, &LST);
		printf("  Data Offset = 15 (60 bytes) with 20 bytes of TCP -> %s\n", vname(v));
		CHECK(v == DROP(PF_R_MALFORMED), "%s", vname(v));
		v = run(w, &(struct fr){ .dport = 22, .flags = 0x02, .ip_len_adj = 400 }, T0, &LST);
		printf("  Total Length larger than the frame -> %s\n", vname(v));
		CHECK(v == DROP(PF_R_MALFORMED), "%s", vname(v));
		v = run(w, &(struct fr){ .fam = 6, .dport = 22, .flags = 0x02, .ip_len_adj = 400 }, T0, &LST);
		printf("  IPv6 Payload Length larger than the frame -> %s\n", vname(v));
		CHECK(v == DROP(PF_R_MALFORMED), "%s", vname(v));
		v = run(w, &(struct fr){ .frame_len = 10 }, T0, &LST);
		printf("  10-byte frame -> %s\n", vname(v));
		CHECK(v == DROP(PF_R_MALFORMED), "%s", vname(v));
	}
	free_worker(w);

	/* ------------------------------------------------------------ T6 */
	section("T6. IPv6 and VLAN");
	test_cfg(&cfg);
	w = mk_worker(&cfg);
	v = run(w, &(struct fr){ .fam = 6, .src = "2001:db8::a", .dport = 22, .flags = 0x29 }, T0, &LST);
	printf("  Xmas over TCP/IPv6 -> %s\n", vname(v));
	CHECK(v == DROP(PF_R_FLAGS), "%s", vname(v));
	v = run(w, &(struct fr){ .fam = 6, .src = "2001:db8::b", .dport = 22, .flags = 0x29, .hbh = true }, T0, &LST);
	printf("  Xmas over IPv6 behind a Hop-by-Hop header -> %s\n", vname(v));
	CHECK(v == DROP(PF_R_FLAGS), "%s", vname(v));
	v = run(w, &(struct fr){ .fam = 6, .src = "2001:db8::c", .dport = 22, .flags = 0x02, .hbh = true }, T0, &LST);
	printf("  SYN over IPv6 behind Hop-by-Hop to an open port -> %s\n", vname(v));
	CHECK(v == PASS(PF_CLS_NEW), "%s", vname(v));
	v = run(w, &(struct fr){ .fam = 6, .src = "2001:db8::d", .dport = 22, .flags = 0x10 }, T0, &LST);
	printf("  ACK over IPv6 without a session -> %s\n", vname(v));
	CHECK(v == DROP(PF_R_NO_SESSION), "%s", vname(v));
	v = run(w, &(struct fr){ .src = "10.19.0.1", .dport = 22, .flags = 0x29, .vlan = 100 }, T0, &LST);
	printf("  Xmas in a frame with VLAN tag 100 -> %s\n", vname(v));
	CHECK(v == DROP(PF_R_FLAGS), "%s", vname(v));
	v = run(w, &(struct fr){ .src = "10.19.0.2", .dport = 22, .flags = 0x02, .vlan = 100 }, T0, &LST);
	printf("  SYN in a frame with VLAN tag 100 -> %s\n", vname(v));
	CHECK(v == PASS(PF_CLS_NEW), "%s", vname(v));
	free_worker(w);

	/* ------------------------------------------------------------ T7 */
	section("T7. Address spoofing: exclusion list and soft blocking");
	test_cfg(&cfg);
	cfg.n_excl = 1;
	cfg.excl[0] = (struct pf_prefix){ .family = 4, .depth = 32 };
	inet_pton(AF_INET, "192.168.1.1", cfg.excl[0].addr);
	w = mk_worker(&cfg);
	cnt = 0;
	for (i = 0; i < 100; i++) {
		v = run(w, &(struct fr){ .src = "192.168.1.1", .sport = (uint16_t)(20000 + i), .dport = 179,
					 .flags = 0x02 }, T0, &LST);
		cnt += v == PASS(PF_CLS_NEW);
	}
	printf("  100 SYNs from gateway address 192.168.1.1 (excluded) -> passed %u, block: %s\n",
	       cnt, last_block(w, &ev) ? "yes" : "no");
	CHECK(cnt == 100, "passed %u", cnt);
	v = run(w, &(struct fr){ .src = "192.168.1.1", .dport = 179, .flags = 0x29 }, T0, &LST);
	printf("  Xmas from the gateway address -> %s (dropped, but no block)\n", vname(v));
	CHECK(v == DROP(PF_R_FLAGS) && !last_block(w, &ev), "%s", vname(v));
	v = run(w, &(struct fr){ .src = "192.168.1.1", .sport = 33000, .dport = 179, .flags = 0x10 }, T0, &LST);
	printf("  spoofed ACK from the gateway address, no session -> %s (does not use the critical class)\n", vname(v));
	CHECK(v == DROP(PF_R_NO_SESSION), "%s", vname(v));
	egress(w, &(struct fr){ .src = "10.0.0.1", .dst = "192.168.1.1", .sport = 50179, .dport = 179,
				.flags = 0x02 }, T0);
	v = run(w, &(struct fr){ .src = "192.168.1.1", .sport = 179, .dport = 50179, .flags = 0x12 }, T0 + 1, &LST);
	printf("  BGP session with the gateway (kernel opened the connection) -> %s\n", vname(v));
	CHECK(v == PASS(PF_CLS_CRITICAL), "%s", vname(v));
	{
		struct pf_seed sd;

		memset(&sd, 0, sizeof(sd));
		inet_pton(AF_INET, "192.168.1.2", sd.key.raddr);
		inet_pton(AF_INET, "10.0.0.1", sd.key.laddr);
		sd.key.rport = 41000;
		sd.key.lport = 22;
		sd.key.family = 4;
		pf_apply_seed(w, &sd, T0);
	}
	for (i = 0; i < 25; i++)
		run(w, &(struct fr){ .src = "192.168.1.2", .sport = (uint16_t)(30000 + i), .dport = 22,
				     .flags = 0x02 }, T0 + i, &LST);
	printf("  25 SYNs with spoofed client address 192.168.1.2 -> block: %s\n",
	       last_block(w, &ev) ? pf_reason_name[ev.reason] : "no");
	v = run(w, &(struct fr){ .src = "192.168.1.2", .sport = 41000, .dport = 22, .flags = 0x18 }, T0 + 100, &LST);
	printf("  existing SSH session of client 192.168.1.2 (ACK|PSH) -> %s\n", vname(v));
	CHECK(v == PASS(PF_CLS_ESTABLISHED), "%s", vname(v));
	v = run(w, &(struct fr){ .src = "192.168.1.2", .sport = 41001, .dport = 22, .flags = 0x02 }, T0 + 100, &LST);
	printf("  new connection from 192.168.1.2 -> %s\n", vname(v));
	CHECK(v == DROP(PF_R_BLOCKED), "%s", vname(v));
	v = run(w, &(struct fr){ .src = "192.168.1.2", .sport = 41002, .dport = 22, .flags = 0x02 },
		T0 + SEC(cfg.block_s + 1), &LST);
	printf("  same after %u s (block expired) -> %s\n", cfg.block_s + 1, vname(v));
	CHECK(v == PASS(PF_CLS_NEW), "%s", vname(v));
	free_worker(w);

	/* ------------------------------------------------------------ T8 */
	section("T8. Source table overflow: approximate LRU keeps the blocks");
	test_cfg(&cfg);
	cfg.src_entries = 64;
	cfg.syn_limit = 1;
	w = mk_worker(&cfg);
	for (i = 0; i < 8; i++) {
		char src[32];

		snprintf(src, sizeof(src), "172.16.0.%u", i + 1);
		run(w, &(struct fr){ .src = src, .sport = 1, .dport = 22, .flags = 0x02 }, T0, &LST);
		run(w, &(struct fr){ .src = src, .sport = 2, .dport = 22, .flags = 0x02 }, T0, &LST);
	}
	for (i = 0; i < 2000; i++) {
		char src[32];

		snprintf(src, sizeof(src), "172.17.%u.%u", i / 250, i % 250 + 1);
		run(w, &(struct fr){ .src = src, .dport = 22, .flags = 0x02 }, T0 + 1000 + i, &LST);
	}
	cnt = 0;
	for (i = 0; i < 8; i++) {
		char src[32];

		snprintf(src, sizeof(src), "172.16.0.%u", i + 1);
		v = run(w, &(struct fr){ .src = src, .sport = 3, .dport = 22, .flags = 0x02 }, T0 + 5000, &LST);
		cnt += v == DROP(PF_R_BLOCKED);
	}
	printf("  capacity 64, 8 blocked + 2000 new sources -> entries %d, evictions %" PRIu64
	       ", failures %" PRIu64 ", blocks kept %u of 8\n",
	       rte_hash_count(w->t.src_h), w->st.src_evict, w->st.src_fail, cnt);
	CHECK(cnt == 8 && w->st.src_fail == 0 && rte_hash_count(w->t.src_h) <= 64, "kept %u fail %" PRIu64, cnt,
	      w->st.src_fail);
	free_worker(w);

	/* ------------------------------------------------------------ T9 */
	section("T9. Decision cost (TSC cycles per pf_classify call, indicative for this machine)");
	{
		struct rte_mbuf *ms[3];
		const char *nm[3] = { "ACK, established session", "SYN, new connection", "Xmas probe" };
		uint64_t sum[3] = { 0, 0, 0 };
		const unsigned N = 20000;
		unsigned k;

		test_cfg(&cfg);
		cfg.syn_limit = 0;
		cfg.fanout_limit = 0;
		w = mk_worker(&cfg);
		egress(w, &(struct fr){ .src = "10.0.0.1", .dst = "10.9.0.1", .sport = 22, .dport = 50000,
					.flags = 0x12 }, T0);
		ms[0] = build(&(struct fr){ .src = "10.9.0.1", .dport = 22, .flags = 0x10 });
		ms[1] = build(&(struct fr){ .src = "10.9.0.2", .dport = 22, .flags = 0x02 });
		ms[2] = build(&(struct fr){ .src = "10.9.0.3", .dport = 22, .flags = 0x29 });
		for (k = 0; k < 3; k++)
			for (i = 0; i < N; i++) {
				uint64_t c0 = rte_rdtsc();

				pf_classify(w, ms[k], T0 + i, &LST);
				sum[k] += rte_rdtsc() - c0;
			}
		for (k = 0; k < 3; k++) {
			printf("  %-24s ~%" PRIu64 " cycles\n", nm[k], sum[k] / N);
			rte_pktmbuf_free(ms[k]);
		}
		free_worker(w);
	}

	/* ------------------------------------------------------------ T10 */
	section("T10. Cost with full tables (65,536 sources and 65,536 sessions)");
	{
		struct rte_mbuf *m;
		uint64_t sum = 0;
		const unsigned N = 20000;

		test_cfg(&cfg);
		cfg.src_entries = 65536;
		cfg.sess_entries = 65536;
		cfg.syn_limit = 0;
		cfg.fanout_limit = 0;
		w = mk_worker(&cfg);
		for (i = 0; i < 65536; i++) {
			struct pf_addr_key ak;
			struct pf_seed sd;

			memset(&ak, 0, sizeof(ak));
			ak.family = 4;
			ak.addr[0] = 100; ak.addr[1] = (uint8_t)(i >> 16); ak.addr[2] = (uint8_t)(i >> 8); ak.addr[3] = (uint8_t)i;
			pf_src_add(&w->t, &ak, &w->st);
			memset(&sd, 0, sizeof(sd));
			memcpy(sd.key.raddr, ak.addr, 4);
			inet_pton(AF_INET, "10.0.0.1", sd.key.laddr);
			sd.key.rport = 40000;
			sd.key.lport = 22;
			sd.key.family = 4;
			pf_apply_seed(w, &sd, T0);
		}
		m = build(&(struct fr){ .src = "100.0.1.2", .sport = 40000, .dport = 22, .flags = 0x10 });
		v = pf_classify(w, m, T0 + 1, &LST);
		for (i = 0; i < N; i++) {
			uint64_t c0 = rte_rdtsc();

			pf_classify(w, m, T0 + i, &LST);
			sum += rte_rdtsc() - c0;
		}
		printf("  entries: sources %d, sessions %d; ACK of an established session -> %s, ~%" PRIu64 " cycles\n",
		       rte_hash_count(w->t.src_h), rte_hash_count(w->t.sess_h), vname(v), sum / N);
		CHECK(v == PASS(PF_CLS_ESTABLISHED), "%s", vname(v));
		rte_pktmbuf_free(m);
		free_worker(w);
	}

	/* ------------------------------------------------------------ T11 */
	section("T11. TRW: slow scan (-T1, one probe every 15 s) and a legitimate client");
	test_cfg(&cfg);
	w = mk_worker(&cfg);
	{
		unsigned blocked_at = 0;

		for (i = 1; i <= 10 && !blocked_at; i++) {
			v = run(w, &(struct fr){ .src = "10.11.0.1", .dport = (uint16_t)(5000 + i), .flags = 0x02 },
				T0 + SEC(15.0 * i), &LST);
			if (v == DROP(PF_R_TRW))
				blocked_at = i;
		}
		last_block(w, &ev);
		printf("  scanner, closed ports, 15 s between probes -> blocked at probe #%u (reason=%s, ln Λ=%.2f)\n",
		       blocked_at, pf_reason_name[ev.reason], ev.llr / PF_LLR_SCALE);
		CHECK(blocked_at == 4 && ev.reason == PF_R_TRW, "blocked at %u", blocked_at);
		v = run(w, &(struct fr){ .src = "10.11.0.1", .dport = 22, .flags = 0x02 }, T0 + SEC(80), &LST);
		printf("  after the block, scanner SYN to open port 22 -> %s\n", vname(v));
		CHECK(v == DROP(PF_R_BLOCKED), "%s", vname(v));

		cnt = 0;
		for (i = 0; i < 250; i++) {
			uint16_t port = (i % 5 == 4) ? 23 : 22; /* every fifth attempt goes to a closed port */

			v = run(w, &(struct fr){ .src = "10.11.0.2", .sport = (uint16_t)(40000 + i), .dport = port,
						 .flags = 0x02 }, T0 + SEC(15.0 * i), &LST);
			cnt += v == DROP(PF_R_BLOCKED) || v == DROP(PF_R_TRW);
		}
		printf("  legitimate client: 250 attempts, 20%% to a closed port -> attempts blocked: %u\n", cnt);
		CHECK(cnt == 0, "blocked %u", cnt);
		cnt = 0;
		for (i = 0; i < 3; i++)
			cnt += run(w, &(struct fr){ .src = "10.11.0.3", .dport = 23, .flags = 0x02 },
				   T0 + SEC(15.0 * i), &LST) == DROP(PF_R_TRW);
		v = run(w, &(struct fr){ .src = "10.11.0.3", .dport = 22, .flags = 0x02 }, T0 + SEC(60), &LST);
		printf("  client hit a wrong port three times, then connected -> %s (blocked before: %u)\n", vname(v), cnt);
		CHECK(v == PASS(PF_CLS_NEW) && cnt == 0, "%s", vname(v));

		/* The client kernel resends a SYN that a closed port leaves unanswered: 3 SYNs per attempt (0, 1, 3 s).
		 * Without handling retransmissions, two such attempts in a row give 6 TRW failures and a block */
		cnt = 0;
		for (i = 0; i < 2; i++)
			for (unsigned r = 0; r < 3; r++)
				cnt += run(w, &(struct fr){ .src = "10.11.0.4", .sport = (uint16_t)(41000 + i), .dport = 23,
							   .seq = 0x1000u + i, .flags = 0x02 },
					   T0 + SEC(10.0 * i + (r ? (1 << r) - 1 : 0)), &LST) == DROP(PF_R_TRW);
		v = run(w, &(struct fr){ .src = "10.11.0.4", .sport = 41010, .dport = 22, .flags = 0x02 }, T0 + SEC(30),
			&LST);
		printf("  two attempts to a closed port, each SYN resent twice, then connected -> %s "
		       "(blocked before: %u)\n", vname(v), cnt);
		CHECK(v == PASS(PF_CLS_NEW) && cnt == 0, "%s", vname(v));

		/* Retransmission does not help a scanner: probes to different ports count as before */
		blocked_at = 0;
		for (i = 1; i <= 10 && !blocked_at; i++)
			for (unsigned r = 0; r < 2 && !blocked_at; r++)
				if (run(w, &(struct fr){ .src = "10.11.0.5", .sport = 42000, .dport = (uint16_t)(6000 + i),
							 .seq = 0x2000u + i, .flags = 0x02 }, T0 + SEC(i + r), &LST) ==
				    DROP(PF_R_TRW))
					blocked_at = i;
		printf("  scanner, every probe resent -> blocked at port #%u\n", blocked_at);
		CHECK(blocked_at == 4, "blocked at %u", blocked_at);
	}
	free_worker(w);

	/* ------------------------------------------------------------ T12 */
	section("T12. The sliding window (2.9) prevents doubling at the window boundary");
	test_cfg(&cfg);
	cfg.syn_limit = 20;
	w = mk_worker(&cfg);
	{
		unsigned blocked_at = 0;

		run(w, &(struct fr){ .src = "10.12.0.1", .sport = 1, .dport = 22, .flags = 0x02 }, T0, &LST);
		for (i = 0; i < 14; i++)
			run(w, &(struct fr){ .src = "10.12.0.1", .sport = (uint16_t)(2 + i), .dport = 22, .flags = 0x02 },
			    T0 + SEC(0.90), &LST);
		for (i = 1; i <= 20 && !blocked_at; i++) {
			v = run(w, &(struct fr){ .src = "10.12.0.1", .sport = (uint16_t)(100 + i), .dport = 22,
						 .flags = 0x02 }, T0 + SEC(1.05), &LST);
			if (v == DROP(PF_R_RATE))
				blocked_at = i;
		}
		printf("  15 SYNs at the end of a window, then SYNs 0.05 s after the boundary -> block at #%u (a fixed window would pass 20)\n",
		       blocked_at);
		CHECK(blocked_at == 6, "blocked at %u", blocked_at);
	}
	free_worker(w);

	/* ------------------------------------------------------------ T13 */
	section("T13. Port fan-out (linear counting, 2.10)");
	test_cfg(&cfg);
	cfg.syn_limit = 0;
	cfg.fanout_limit = 16;
	w = mk_worker(&cfg);
	{
		unsigned blocked_at = 0;

		for (i = 0; i < 64 && !blocked_at; i++) {
			v = run(w, &(struct fr){ .src = "10.13.0.1", .dport = (uint16_t)(1000 + i), .flags = 0x02 },
				T0 + i, &LST);
			if (v == DROP(PF_R_FANOUT))
				blocked_at = i + 1;
		}
		last_block(w, &ev);
		printf("  SYNs to open ports 1000, 1001, ... -> block at distinct port #%u, n̂ = %.1f (threshold 16)\n",
		       blocked_at, pf_fanout_estimate(ev.zeros));
		CHECK(blocked_at >= 14 && blocked_at <= 22, "blocked at %u", blocked_at);
		cnt = 0;
		for (i = 0; i < 100; i++)
			cnt += PF_V_IS_DROP(run(w, &(struct fr){ .src = "10.13.0.2", .sport = (uint16_t)(40000 + i),
							      .dport = (uint16_t)(i % 2 ? 22 : 179), .flags = 0x02 },
					       T0 + SEC(0.5 * i), &LST));
		printf("  client, 100 connections to ports 22 and 179 -> dropped %u\n", cnt);
		CHECK(cnt == 0, "dropped %u", cnt);
	}
	free_worker(w);

	/* ------------------------------------------------------------ T14 */
	section("T14. The session table is filled from the reverse direction of the channel");
	test_cfg(&cfg);
	w = mk_worker(&cfg);
	v = run(w, &(struct fr){ .src = "10.14.0.1", .sport = 50000, .dport = 22, .flags = 0x02 }, T0, &LST);
	CHECK(v == PASS(PF_CLS_NEW), "%s", vname(v));
	egress(w, &(struct fr){ .src = "10.0.0.1", .dst = "10.14.0.1", .sport = 22, .dport = 50000, .flags = 0x12 }, T0);
	v = run(w, &(struct fr){ .src = "10.14.0.1", .sport = 50000, .dport = 22, .flags = 0x10 }, T0 + 10, &LST);
	printf("  SYN -> kernel SYN-ACK -> client ACK -> %s\n", vname(v));
	CHECK(v == PASS(PF_CLS_ESTABLISHED), "%s", vname(v));
	v = run(w, &(struct fr){ .src = "10.14.0.1", .sport = 50001, .dport = 22, .flags = 0x10 }, T0 + 10, &LST);
	printf("  ACK from another client port -> %s\n", vname(v));
	CHECK(v == DROP(PF_R_NO_SESSION), "%s", vname(v));
	egress(w, &(struct fr){ .src = "10.0.0.1", .dst = "10.14.0.1", .sport = 22, .dport = 50000, .flags = 0x11 }, T0 + 20);
	v = run(w, &(struct fr){ .src = "10.14.0.1", .sport = 50000, .dport = 22, .flags = 0x10 },
		T0 + SEC(cfg.sess_closing_s + 1), &LST);
	printf("  after kernel FIN and %u s of silence -> %s\n", cfg.sess_closing_s + 1, vname(v));
	CHECK(v == DROP(PF_R_NO_SESSION), "%s", vname(v));
	free_worker(w);

	test_cfg(&cfg);
	cfg.closed_syn_drop = false;
	w = mk_worker(&cfg);
	v = run(w, &(struct fr){ .src = "10.14.0.2", .sport = 50000, .dport = 23, .flags = 0x02 }, T0, &LST);
	egress(w, &(struct fr){ .src = "10.0.0.1", .dst = "10.14.0.2", .sport = 23, .dport = 50000, .flags = 0x14 }, T0);
	v = run(w, &(struct fr){ .src = "10.14.0.2", .sport = 50000, .dport = 23, .flags = 0x10 }, T0 + 10, &LST);
	printf("  kernel RST to a SYN on a closed port creates no session: next ACK -> %s\n", vname(v));
	CHECK(v == DROP(PF_R_NO_SESSION), "%s", vname(v));
	free_worker(w);

	/* ------------------------------------------------------------ T15 */
	section("T15. Seeding from kernel socket state (sock_diag)");
	test_cfg(&cfg);
	w = mk_worker(&cfg);
	v = run(w, &(struct fr){ .src = "10.15.0.1", .sport = 40001, .dport = 22, .flags = 0x18 }, T0, &LST);
	printf("  session established before module start, before seeding -> %s\n", vname(v));
	CHECK(v == DROP(PF_R_NO_SESSION), "%s", vname(v));
	{
		struct pf_seed sd;

		memset(&sd, 0, sizeof(sd));
		inet_pton(AF_INET, "10.15.0.1", sd.key.raddr);
		inet_pton(AF_INET, "10.0.0.1", sd.key.laddr);
		sd.key.rport = 40001;
		sd.key.lport = 22;
		sd.key.family = 4;
		pf_apply_seed(w, &sd, T0);
	}
	v = run(w, &(struct fr){ .src = "10.15.0.1", .sport = 40001, .dport = 22, .flags = 0x18 }, T0 + 1, &LST);
	printf("  same session after seeding -> %s\n", vname(v));
	CHECK(v == PASS(PF_CLS_ESTABLISHED), "%s", vname(v));
	free_worker(w);

	/* ------------------------------------------------------------ T16 */
	section("T16. Class token buckets (2.13) and the state creation limit");
	test_cfg(&cfg);
	cfg.cls[PF_CLS_NEW].rate = 100;
	cfg.cls[PF_CLS_NEW].burst = 10;
	w = mk_worker(&cfg);
	cnt = 0;
	for (i = 0; i < 50; i++) {
		char src[32];

		snprintf(src, sizeof(src), "10.16.0.%u", i + 1);
		cnt += run(w, &(struct fr){ .src = src, .dport = 22, .flags = 0x02 }, T0, &LST) == PASS(PF_CLS_NEW);
	}
	printf("  r = 100/s, b = 10: 50 simultaneous SYNs -> passed %u, source entries %d\n", cnt,
	       rte_hash_count(w->t.src_h));
	CHECK(cnt == 10, "passed %u", cnt);
	cnt = 0;
	for (i = 0; i < 50; i++) {
		char src[32];

		snprintf(src, sizeof(src), "10.16.1.%u", i + 1);
		cnt += run(w, &(struct fr){ .src = src, .dport = 22, .flags = 0x02 }, T0 + SEC(0.1), &LST) ==
		       PASS(PF_CLS_NEW);
	}
	printf("  50 more SYNs 0.1 s later -> passed %u\n", cnt);
	CHECK(cnt == 10, "passed %u", cnt);
	free_worker(w);

	/* ------------------------------------------------------------ T17 */
	section("T17. RFC 6192 classes for non-TCP traffic");
	test_cfg(&cfg);
	w = mk_worker(&cfg);
	{
		struct { const char *n; struct fr f; uint8_t exp; } tc[] = {
			{ "unicast to a foreign MAC address", { .dmac = &OTHER, .dport = 22, .flags = 0x02 }, DROP(PF_R_FOREIGN) },
			{ "ARP (broadcast)", { .dmac = &BCAST, .ethertype = RTE_ETHER_TYPE_ARP }, PASS(PF_CLS_CRITICAL) },
			{ "LLDP", { .dmac = &MCAST, .ethertype = RTE_ETHER_TYPE_LLDP }, PASS(PF_CLS_CRITICAL) },
			{ "OSPF to 224.0.0.5", { .dmac = &MCAST, .proto = 89, .dst = "224.0.0.5" }, PASS(PF_CLS_CRITICAL) },
			{ "ICMPv6 Neighbor Solicitation", { .fam = 6, .proto = IPPROTO_ICMPV6, .icmp6 = 135 }, PASS(PF_CLS_CRITICAL) },
			{ "ICMPv6 Echo Request", { .fam = 6, .proto = IPPROTO_ICMPV6, .icmp6 = 128 }, PASS(PF_CLS_SERVICE) },
			{ "ICMP Echo", { .proto = IPPROTO_ICMP }, PASS(PF_CLS_SERVICE) },
			{ "UDP", { .proto = IPPROTO_UDP }, PASS(PF_CLS_SERVICE) },
			{ "unknown EtherType 0x88B5", { .ethertype = 0x88B5 }, PASS(PF_CLS_SERVICE) },
		};

		for (i = 0; i < RTE_DIM(tc); i++) {
			v = run(w, &tc[i].f, T0, &LST);
			printf("  %-30s -> %s\n", tc[i].n, vname(v));
			CHECK(v == tc[i].exp, "%s: %s", tc[i].n, vname(v));
		}
	}
	free_worker(w);

	/* ------------------------------------------------------------ T18 */
	section("T18. SYN to a closed port, unknown socket state, B0 mode");
	test_cfg(&cfg);
	w = mk_worker(&cfg);
	v = run(w, &(struct fr){ .src = "10.18.0.1", .dport = 23, .flags = 0x02 }, T0, &LST);
	printf("  SYN to closed port 23 (--closed-syn drop) -> %s\n", vname(v));
	CHECK(v == DROP(PF_R_CLOSED_PORT), "%s", vname(v));
	v = run(w, &(struct fr){ .src = "10.18.0.2", .dport = 23, .flags = 0x02 }, T0, &LST_NONE);
	printf("  same, but sock_diag unavailable (TRW off) -> %s\n", vname(v));
	CHECK(v == PASS(PF_CLS_NEW), "%s", vname(v));
	free_worker(w);
	test_cfg(&cfg);
	cfg.closed_syn_drop = false;
	w = mk_worker(&cfg);
	v = run(w, &(struct fr){ .src = "10.18.0.3", .dport = 23, .flags = 0x02 }, T0, &LST);
	printf("  SYN to closed port 23 (--closed-syn pass) -> %s\n", vname(v));
	CHECK(v == PASS(PF_CLS_NEW), "%s", vname(v));
	free_worker(w);
	test_cfg(&cfg);
	cfg.bypass = true;
	w = mk_worker(&cfg);
	v = run(w, &(struct fr){ .src = "10.18.0.4", .dport = 22, .flags = 0x29 }, T0, &LST);
	printf("  configuration B0 (--bypass): Xmas -> %s\n", vname(v));
	CHECK(v == PASS(PF_CLS_SERVICE), "%s", vname(v));
	free_worker(w);

	printf("\n=== %u checks passed, %u failed ===\n", n_ok, n_bad);
	rte_eal_cleanup();
	return n_bad ? 1 : 0;
}
