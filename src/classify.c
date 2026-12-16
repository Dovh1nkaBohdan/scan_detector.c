#include <errno.h>
#include <math.h>
#include <rte_hash_crc.h>
#include <rte_ip.h>
#include <rte_malloc.h>
#include <rte_tcp.h>
#include "prefilter.h"

enum { F_FIN = 1, F_SYN = 2, F_RST = 4, F_PSH = 8, F_ACK = 16, F_URG = 32 };
#define WL(f) (UINT64_C(1) << (f))

 * RST is allowed alone and with ACK. The rest of the 64 combinations (Null, FIN, Xmas, SYN|FIN, ...) are probes. */
static const uint64_t pf_whitelist = WL(F_SYN) | WL(F_SYN | F_ACK) | WL(F_RST) | WL(F_RST | F_ACK) |
	WL(F_ACK) | WL(F_ACK | F_PSH) | WL(F_ACK | F_FIN) | WL(F_ACK | F_FIN | F_PSH) | WL(F_ACK | F_URG) |
	WL(F_ACK | F_URG | F_PSH) | WL(F_ACK | F_URG | F_FIN) | WL(F_ACK | F_URG | F_FIN | F_PSH);

const char *const pf_class_name[PF_CLS_MAX] = { "critical", "established", "new", "service" };
const char *const pf_reason_name[PF_R_MAX] = { "foreign", "malformed", "flags", "fragment", "no_session",
	"closed_port", "blocked", "rate", "fanout", "trw", "policer", "queue" };

void pf_config_defaults(struct pf_config *c)
{
	*c = (struct pf_config){ .tap_name = "dtap0", .mu_tap = 1e5, .rho_max = 0.8,
		.cls = { { 5000, 500, 512 }, { 50000, 5000, 2048 }, { 5000, 200, 512 }, { 5000, 500, 512 } },
		.frag_strict = true, .closed_syn_drop = true, .window_ms = 1000, .syn_limit = 20,
		.fanout_limit = 16, .block_s = 600, /* θ0, θ1, α, β after Jung et al., 2004 */
		.trw_theta0 = 0.8, .trw_theta1 = 0.2, .trw_alpha = 0.01, .trw_beta = 0.99,
		.src_entries = 65536, .sess_entries = 65536, .src_idle_s = 600, .sess_idle_s = 600,
		.sess_closing_s = 120, .diag_ms = 1000, .seed_ms = 5000, .stats_ms = 1000 };
}

int pf_params_init(struct pf_params *p, const struct pf_config *c, uint64_t hz)
{
	if (!hz || !c->window_ms || !(c->trw_theta1 > 0 && c->trw_theta1 < c->trw_theta0 && c->trw_theta0 < 1) ||
	    !(c->trw_alpha > 0 && c->trw_alpha < c->trw_beta && c->trw_beta < 1))
		return -EINVAL;
	*p = (struct pf_params){ .hz = hz, .win_cyc = (uint64_t)c->window_ms * hz / 1000,
		.block_cyc = c->block_s * hz, .src_idle_cyc = c->src_idle_s * hz, .sess_idle_cyc = c->sess_idle_s * hz,
		.sess_closing_cyc = c->sess_closing_s * hz, .whitelist = pf_whitelist, .syn_limit = c->syn_limit,
		.frag_strict = c->frag_strict, .closed_syn_drop = c->closed_syn_drop, .bypass = c->bypass };
	/* (2.10): n̂ = −m·ln(Z/m) > F ⇔ Z < m·e^(−F/m); per frame only POPCNT and a compare */
	p->lc_zthr_q8 = c->fanout_limit ? (uint32_t)(64.0 * exp(-(double)c->fanout_limit / 64.0) * 256.0) : 0;
	/* (2.11)–(2.12) in logs: product of ratios → sum, η1 = β/α, η0 = (1−β)/(1−α) */
	p->trw_succ = (int32_t)lround(log(c->trw_theta1 / c->trw_theta0) * PF_LLR_SCALE);
	p->trw_fail = (int32_t)lround(log((1 - c->trw_theta1) / (1 - c->trw_theta0)) * PF_LLR_SCALE);
	p->trw_hi = (int32_t)lround(log(c->trw_beta / c->trw_alpha) * PF_LLR_SCALE);
	p->trw_lo = (int32_t)lround(log((1 - c->trw_beta) / (1 - c->trw_alpha)) * PF_LLR_SCALE);
	return 0;
}

double pf_fanout_estimate(unsigned zeros)
{
	return zeros == 0 ? INFINITY : zeros >= 64 ? 0.0 : -64.0 * log(zeros / 64.0);
}

/* ---- Token bucket (2.13): n_tok = min(b, n_tok' + r·Δt/f_TSC) ---- */
void pf_bucket_init(struct pf_bucket *b, uint32_t rate, uint32_t burst, uint64_t hz, uint64_t now)
{
	b->cost = rate ? hz / rate : 0; /* 0: unlimited class */
	b->credit = b->depth = b->cost * (burst ? burst : 1);
	b->last = now;
}
static inline bool pf_bucket_take(struct pf_bucket *b, uint64_t now)
{
	if (now > b->last) {
		b->credit = RTE_MIN(b->depth, b->credit + (now - b->last));
		b->last = now;
	}
	if (b->credit < b->cost)
		return false;
	b->credit -= b->cost;
	return true;
}
static inline uint8_t pf_drop(enum pf_reason r) { return (uint8_t)(PF_V_DROP | r); }
static inline uint8_t pf_police(struct pf_worker *w, enum pf_class c, uint64_t now)
{
	if (likely(pf_bucket_take(&w->bucket[c], now)))
		return (uint8_t)c;
	w->st.police[c]++;
	return pf_drop(PF_R_POLICER);
}

/* ---- Header parsing with buffer bounds checks (Sec. 2.4.2) ---- */
struct pf_pkt {
	const uint8_t *l4;
	uint32_t l4len;            /* L4 bytes within both the IP length and the frame */
	uint16_t ethertype, frag_off;
	uint8_t family, proto, frag; /* family 0 = not IP; frag: 0 = none, 1 = first, 2 = subsequent */
	uint8_t src[16], dst[16];
};
static inline uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }

static int pf_parse_ipv4(const uint8_t *ip, uint32_t rem, struct pf_pkt *k)
{
	const struct rte_ipv4_hdr *h = (const void *)ip;
	uint32_t ihl, tot;
	uint16_t fo;

	if (rem < 20 || (h->version_ihl >> 4) != 4 || (ihl = (h->version_ihl & 0x0fu) << 2) < 20 ||
	    (tot = rte_be_to_cpu_16(h->total_length)) < ihl || tot > rem)
		return -1;
	fo = rte_be_to_cpu_16(h->fragment_offset);
	k->frag_off = fo & RTE_IPV4_HDR_OFFSET_MASK;
	k->frag = k->frag_off ? 2 : (fo & RTE_IPV4_HDR_MF_FLAG) ? 1 : 0;
	k->family = 4;
	k->proto = h->next_proto_id;
	memset(k->src, 0, sizeof(k->src));
	memset(k->dst, 0, sizeof(k->dst));
	memcpy(k->src, &h->src_addr, 4);
	memcpy(k->dst, &h->dst_addr, 4);
	k->l4 = ip + ihl;
	k->l4len = tot - ihl;
	return 0;
}

static int pf_parse_ipv6(const uint8_t *ip, uint32_t rem, struct pf_pkt *k)
{
	uint32_t off = 40, end, hl;
	uint8_t nh;

	if (rem < 40 || (ip[0] >> 4) != 6 || (end = 40u + rd16(ip + 4)) > rem)
		return -1;
	nh = ip[6];
	memcpy(k->src, ip + 8, 16);
	memcpy(k->dst, ip + 24, 16);
	k->family = 6;
	for (int i = 0; i < 6; i++) { /* bounded chain of extension headers */
		switch (nh) {
		case IPPROTO_HOPOPTS: case IPPROTO_ROUTING: case IPPROTO_DSTOPTS: case IPPROTO_AH:
			if (off + 8 > end)
				return -1;
			hl = nh == IPPROTO_AH ? (ip[off + 1] + 2u) << 2 : (ip[off + 1] + 1u) << 3;
			if (off + hl > end)
				return -1;
			nh = ip[off];
			off += hl;
			continue;
		case IPPROTO_FRAGMENT:
			if (off + 8 > end)
				return -1;
			k->frag_off = rd16(ip + off + 2) >> 3; /* an atomic fragment is a normal packet */
			k->frag = k->frag_off ? 2 : (ip[off + 3] & 1) ? 1 : 0;
			nh = ip[off];
			off += 8;
			if (k->frag == 2)
				break;    /* subsequent fragments carry no L4 header */
			continue;
		}
		k->proto = nh;
		k->l4 = ip + off;
		k->l4len = end - off;
		return 0;
	}
	return -1;
}

static int pf_parse(const uint8_t *d, uint32_t len, struct pf_pkt *k)
{
	uint32_t off = RTE_ETHER_HDR_LEN;
	uint16_t et;

	k->family = k->frag = 0;
	k->frag_off = 0;
	if (len < off)
		return -1;
	et = rd16(d + 12);
	for (int i = 0; i < 2 && (et == RTE_ETHER_TYPE_VLAN || et == RTE_ETHER_TYPE_QINQ); i++, off += 4) {
		if (len < off + 4)
			return -1;
		et = rd16(d + off + 2);
	}
	k->ethertype = et;
	return et == RTE_ETHER_TYPE_IPV4 ? pf_parse_ipv4(d + off, len - off, k) :
	       et == RTE_ETHER_TYPE_IPV6 ? pf_parse_ipv6(d + off, len - off, k) : 0;
}

/* RFC 6192 classes for non-TCP traffic: ARP, LLDP, LACP, OSPF, VRRP and IPv6 ND are critical */
static inline enum pf_class pf_other_class(const struct pf_pkt *k)
{
	if (k->family == 0)
		return k->ethertype == RTE_ETHER_TYPE_ARP || k->ethertype == RTE_ETHER_TYPE_LLDP ||
		       k->ethertype == RTE_ETHER_TYPE_SLOW ? PF_CLS_CRITICAL : PF_CLS_SERVICE;
	if (k->proto == 89 || k->proto == 112 ||
	    (k->proto == IPPROTO_ICMPV6 && k->frag != 2 && k->l4len >= 1 && k->l4[0] >= 133 && k->l4[0] <= 137))
		return PF_CLS_CRITICAL;
	return PF_CLS_SERVICE;
}

/* ---- State tables (Sec. 2.4.4): fixed-size rte_hash (Cuckoo, CRC32c) ----
 * The rte_hash API does not expose the candidate buckets of a new key, so approximate LRU
 * samples PF_LRU_SAMPLE occupied slots: the size of one bucket, O(1) cost.
 * Values live in separate arrays indexed by the key slot returned by rte_hash_add_key(). */
static inline uint64_t pf_rng(struct pf_tables *t)
{
	uint64_t x = t->rng; /* xorshift64* */
	x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
	return (t->rng = x) * UINT64_C(0x2545F4914F6CDD1D);
}

static struct rte_hash *pf_hash(const char *name, uint32_t n, uint32_t klen, int sock, uint32_t seed)
{
	struct rte_hash_parameters hp = { .name = name, .entries = n, .key_len = klen, .hash_func = rte_hash_crc,
		.hash_func_init_val = seed, .socket_id = sock }; /* single writer, lock-free */
	return rte_hash_create(&hp);
}

int pf_tables_create(struct pf_tables *t, const struct pf_config *c, int sock, uint32_t seed)
{
	static unsigned inst;
	char nm[RTE_HASH_NAMESIZE];
	unsigned i, n4 = 0;

	*t = (struct pf_tables){ .src_cap = c->src_entries, .sess_cap = c->sess_entries,
		.rng = (uint64_t)seed << 32 | 0x9E3779B9u };
	snprintf(nm, sizeof(nm), "pf_src%u", inst);
	t->src_h = pf_hash(nm, t->src_cap, sizeof(struct pf_addr_key), sock, seed);
	snprintf(nm, sizeof(nm), "pf_sess%u", inst);
	t->sess_h = pf_hash(nm, t->sess_cap, sizeof(struct pf_flow_key), sock, seed ^ 0x5bd1e995u);
	t->src = rte_zmalloc_socket("pf_src", sizeof(*t->src) * t->src_cap, RTE_CACHE_LINE_SIZE, sock);
	t->sess = rte_zmalloc_socket("pf_sess", sizeof(*t->sess) * t->sess_cap, RTE_CACHE_LINE_SIZE, sock);
	if (!t->src_h || !t->sess_h || !t->src || !t->sess)
		goto fail;
	for (i = 0; i < c->n_excl; i++)
		n4 += c->excl[i].family == 4;
	if (n4) { /* exclusion list: longest-prefix match in constant time */
		struct rte_lpm_config lc = { .max_rules = 256, .number_tbl8s = 256 };
		snprintf(nm, sizeof(nm), "pf_excl4_%u", inst);
		if (!(t->excl4 = rte_lpm_create(nm, sock, &lc)))
			goto fail;
	}
	if (n4 < c->n_excl) {
		struct rte_lpm6_config lc6 = { .max_rules = 256, .number_tbl8s = 1024 };
		snprintf(nm, sizeof(nm), "pf_excl6_%u", inst);
		if (!(t->excl6 = rte_lpm6_create(nm, sock, &lc6)))
			goto fail;
	}
	for (i = 0; i < c->n_excl; i++) {
		const struct pf_prefix *p = &c->excl[i];
		uint32_t a;
		memcpy(&a, p->addr, 4);
		if ((p->family == 4 ? rte_lpm_add(t->excl4, rte_be_to_cpu_32(a), p->depth, 1) :
				      rte_lpm6_add(t->excl6, PF_LPM6_ADDR(p->addr), p->depth, 1)) < 0)
			goto fail;
	}
	inst++;
	return 0;
fail:
	pf_tables_free(t);
	return -ENOMEM;
}

void pf_tables_free(struct pf_tables *t)
{
	rte_hash_free(t->src_h);
	rte_hash_free(t->sess_h);
	rte_free(t->src);
	rte_free(t->sess);
	rte_lpm_free(t->excl4);
	rte_lpm6_free(t->excl6);
	memset(t, 0, sizeof(*t));
}

static inline bool pf_excluded(const struct pf_tables *t, uint8_t fam, const uint8_t *a)
{
	uint32_t nh, v4;
	if (fam == 6)
		return t->excl6 && rte_lpm6_lookup(t->excl6, PF_LPM6_ADDR(a), &nh) == 0;
	memcpy(&v4, a, 4);
	return t->excl4 && rte_lpm_lookup(t->excl4, rte_be_to_cpu_32(v4), &nh) == 0;
}

/* Deletion: the key is taken from the rte_hash store by slot */
static void pf_del(struct pf_tables *t, bool src, int32_t pos)
{
	struct rte_hash *h = src ? t->src_h : t->sess_h;
	uint8_t kc[sizeof(struct pf_flow_key)];
	void *key;

	if (rte_hash_get_key_with_position(h, pos, &key) == 0) {
		memcpy(kc, key, src ? sizeof(struct pf_addr_key) : sizeof(struct pf_flow_key));
		rte_hash_del_key(h, kc);
	}
	if (src)
		t->src[pos].used = 0;
	else
		t->sess[pos].used = 0;
}

/* Victim choice: lower "tier" first, then the oldest entry. Sources: blocked ones go last
 * (otherwise a scanner could lift blocks with spoofed addresses). Sessions: half-open first, then
 * closing, then established, so a SYN flood does not evict BGP and SSH sessions. */
static int32_t pf_victim(struct pf_tables *t, bool src)
{
	uint32_t cap = src ? t->src_cap : t->sess_cap, found = 0;
	unsigned best_tier = 3, tier;
	uint64_t best_ts = UINT64_MAX, ts;
	int32_t best = -1;

	for (unsigned i = 0; i < PF_LRU_SAMPLE * 4 && found < PF_LRU_SAMPLE; i++) {
		uint32_t p = (uint32_t)(pf_rng(t) % cap);
		if (src ? !t->src[p].used : !t->sess[p].used)
			continue;
		found++;
		tier = src ? t->src[p].state == PF_SRC_BLOCKED : !t->sess[p].confirmed ? 0 : t->sess[p].closing ? 1 : 2;
		ts = src ? t->src[p].last_seen : t->sess[p].last_seen;
		if (tier < best_tier || (tier == best_tier && ts < best_ts))
			best = (int32_t)p, best_tier = tier, best_ts = ts;
	}
	return best;
}

/* Insert with eviction; up to 4 attempts, since rte_hash may refuse before it is full */
static int32_t pf_add(struct pf_tables *t, bool src, const void *k, struct pf_wstats *st)
{
	for (int a = 0; a < 4; a++) {
		int32_t pos = rte_hash_add_key(src ? t->src_h : t->sess_h, k), v;
		if (pos >= 0) {
			if (src)
				t->src[pos] = (struct pf_src){ .used = 1 };
			else
				t->sess[pos] = (struct pf_sess){ .used = 1 };
			return pos;
		}
		if (pos != -ENOSPC || (v = pf_victim(t, src)) < 0)
			break;
		if (src && t->src[v].state == PF_SRC_BLOCKED && st->blocked_now)
			st->blocked_now--;
		pf_del(t, src, v);
		*(src ? &st->src_evict : &st->sess_evict) += 1;
	}
	*(src ? &st->src_fail : &st->sess_fail) += 1;
	return -1;
}

int32_t pf_src_add(struct pf_tables *t, const struct pf_addr_key *k, struct pf_wstats *st)
{
	return pf_add(t, true, k, st);
}

/* ---- Source state and the detectors of Sec. 2.4.3 ---- */
static inline void pf_src_reset(struct pf_src *s, uint64_t now)
{
	*s = (struct pf_src){ .last_seen = now, .win_start = now, .used = 1 };
}

/* Finds or creates a source entry. Creation is limited by a separate bucket: under address spoofing
 * (scenario S4) eviction cannot happen on every frame and exceed the budget (2.4). */
static int32_t pf_src_get(struct pf_worker *w, const struct pf_addr_key *ak, uint64_t now)
{
	int32_t pos = rte_hash_lookup(w->t.src_h, ak);

	if (pos >= 0) {
		struct pf_src *s = &w->t.src[pos];
		if (s->state != PF_SRC_BLOCKED && now - s->last_seen > w->p.src_idle_cyc)
			pf_src_reset(s, now);
		return pos;
	}
	if (!pf_bucket_take(&w->state_bucket, now)) {
		w->st.state_limited++;
		return -1;
	}
	if ((pos = pf_add(&w->t, true, ak, &w->st)) >= 0)
		pf_src_reset(&w->t.src[pos], now);
	return pos;
}

static inline uint16_t pf_rate_estimate(const struct pf_src *s, uint64_t now, uint64_t N)
{
	uint64_t el = now - s->win_start, e = (el < N ? s->c_prev * (N - el) / N : 0) + s->c_cur;
	return e > UINT16_MAX ? UINT16_MAX : (uint16_t)e;
}

static void pf_event(struct pf_worker *w, uint8_t type, const struct pf_addr_key *ak, const struct pf_src *s,
		     uint64_t now)
{
	struct pf_event ev = { .tsc = now, .type = type, .reason = s->reason, .family = ak->family,
		.llr = s->llr, .n_obs = s->n_obs, .rate_est = pf_rate_estimate(s, now, w->p.win_cyc),
		.zeros = (uint8_t)__builtin_popcountll(~s->ports) };
	memcpy(ev.addr, ak->addr, 16);
	if (rte_ring_sp_enqueue_elem(w->events, &ev, sizeof(ev)) != 0)
		w->st.events_lost++;
}

/* Soft blocking: only new connections from the source are blocked; segments of established sessions
 * pass, so spoofing a client's address does not break its existing sessions */
static void pf_block(struct pf_worker *w, const struct pf_addr_key *ak, struct pf_src *s, uint8_t reason,
		     uint64_t now)
{
	s->state = PF_SRC_BLOCKED;
	s->reason = reason;
	s->blocked_until = now + w->p.block_cyc;
	w->st.blocks++;
	w->st.blocked_now++;
	pf_event(w, PF_EV_BLOCK, ak, s, now);
}

static void pf_unblock(struct pf_worker *w, const struct pf_addr_key *ak, struct pf_src *s, uint64_t now)
{
	pf_event(w, PF_EV_UNBLOCK, ak, s, now);
	pf_src_reset(s, now);
	w->st.unblocks++;
	if (w->st.blocked_now)
		w->st.blocked_now--;
}

/* Whether a block is active; an expired one is lifted. true: new connections are dropped. */
static inline bool pf_blocked(struct pf_worker *w, const struct pf_addr_key *ak, struct pf_src *s, uint64_t now)
{
	if (s->state != PF_SRC_BLOCKED)
		return false;
	if ((int64_t)(now - s->blocked_until) < 0)
		return true;
	pf_unblock(w, ak, s, now);
	return false;
}

/* TRW observation (2.11): Y = 1 is a successful attempt, Y = 0 an inactive service or an anomalous probe */
static inline uint8_t pf_trw(const struct pf_params *p, struct pf_src *s, bool success)
{
	s->llr += success ? p->trw_succ : p->trw_fail;
	if (s->n_obs < UINT16_MAX)
		s->n_obs++;
	if (s->llr >= p->trw_hi)
		return PF_R_TRW;   /* Λ_n ≥ η1: accept H1 "scanner" */
	if (s->llr <= p->trw_lo)
		s->llr = s->n_obs = 0; /* Λ_n ≤ η0: accept H0, the test restarts */
	return 0;
}

static inline void pf_addr_key_make(struct pf_addr_key *a, const struct pf_pkt *k)
{
	*a = (struct pf_addr_key){ .family = k->family };
	memcpy(a->addr, k->src, 16);
}

/* Anomalous probe (flags outside the whitelist) counts as an observation Y = 0 */
static void pf_anomaly(struct pf_worker *w, const struct pf_pkt *k, uint64_t now)
{
	struct pf_addr_key ak;
	int32_t pos;

	pf_addr_key_make(&ak, k);
	if ((pos = pf_src_get(w, &ak, now)) < 0 || pf_blocked(w, &ak, &w->t.src[pos], now))
		return;
	w->t.src[pos].last_seen = now;
	if (pf_trw(&w->p, &w->t.src[pos], false))
		pf_block(w, &ak, &w->t.src[pos], PF_R_TRW, now);
}

/* New connection: a pure SYN with no session entry */
static uint8_t pf_new_conn(struct pf_worker *w, const struct pf_pkt *k, uint16_t dport, uint64_t now,
			   const struct pf_listen *L)
{
	const struct pf_params *p = &w->p;
	const struct rte_tcp_hdr *th = (const void *)k->l4;
	bool listening = L->valid ? pf_listen_test(L, k->family, dport) : true;
	uint16_t sport = rte_be_to_cpu_16(th->src_port);
	uint64_t N = p->win_cyc, el;
	struct pf_addr_key ak;
	struct pf_src *s;
	uint8_t reason = 0, r;
	int32_t pos;

	pf_addr_key_make(&ak, k);
	if ((pos = pf_src_get(w, &ak, now)) < 0) /* no state created: stateless decision */
		return !listening && p->closed_syn_drop ? pf_drop(PF_R_CLOSED_PORT) : pf_police(w, PF_CLS_NEW, now);
	s = &w->t.src[pos];
	if (pf_blocked(w, &ak, s, now))
		return pf_drop(PF_R_BLOCKED);
	s->last_seen = now;
	/* A SYN retransmitted with the same ports and sequence number is the same connection attempt: the
	 * client kernel resends a SYN that a closed port leaves unanswered (--closed-syn drop). TRW counts one
	 * observation per attempt, so a retransmission updates neither the detectors nor Λ_n */
	if (!listening && s->fail_dport == dport && s->fail_sport == sport && s->fail_seq == th->sent_seq)
		return p->closed_syn_drop ? pf_drop(PF_R_CLOSED_PORT) : pf_police(w, PF_CLS_NEW, now);
	/* (2.9) sliding window: ĉ = c_prev·(1 − Δ/N) + c_cur > limit ⇔ c_prev·(N − Δ) + c_cur·N > limit·N */
	if ((el = now - s->win_start) >= N) {
		s->c_prev = el < 2 * N ? s->c_cur : 0;
		s->win_start = el < 2 * N ? s->win_start + N : now;
		s->c_cur = 0;
		s->ports = 0; /* the linear counting bitmap covers the current window */
	}
	if (s->c_cur < UINT16_MAX)
		s->c_cur++;
	el = now - s->win_start;
	if (p->syn_limit && (uint64_t)s->c_prev * (N - el) + (uint64_t)s->c_cur * N > (uint64_t)p->syn_limit * N)
		reason = PF_R_RATE;
	/* (2.10) linear counting of distinct ports: port → one of 64 bits (multiplicative hash) */
	s->ports |= UINT64_C(1) << ((dport * 0x9E3779B1u) >> 26);
	if (!reason && ((uint32_t)__builtin_popcountll(~s->ports) << 8) < p->lc_zthr_q8)
		reason = PF_R_FANOUT;
	/* (2.11)–(2.12) TRW: the attempt outcome is known from kernel socket state before the exception path */
	if (L->valid && (r = pf_trw(p, s, listening)) && !reason)
		reason = r;
	if (!listening)
		s->fail_sport = sport, s->fail_dport = dport, s->fail_seq = th->sent_seq;
	if (reason) {
		pf_block(w, &ak, s, reason, now);
		return pf_drop((enum pf_reason)reason);
	}
	return !listening && p->closed_syn_drop ? pf_drop(PF_R_CLOSED_PORT) : pf_police(w, PF_CLS_NEW, now);
}

static inline void pf_flow_key_make(struct pf_flow_key *f, uint8_t fam, const uint8_t *raddr,
				    const uint8_t *laddr, uint16_t rport, uint16_t lport)
{
	*f = (struct pf_flow_key){ .rport = rport, .lport = lport, .family = fam };
	memcpy(f->raddr, raddr, 16);
	memcpy(f->laddr, laddr, 16);
}

static uint8_t pf_tcp(struct pf_worker *w, const struct pf_pkt *k, bool excl, uint64_t now,
		      const struct pf_listen *L)
{
	const struct pf_params *p = &w->p;
	const struct rte_tcp_hdr *th = (const void *)k->l4;
	struct pf_flow_key fk;
	uint32_t doff;
	uint16_t sport, dport;
	uint8_t fl;
	int32_t sp;

	/* Fragments (RFC 1858): control-plane TCP sets DF, so strict drops any of them */
	if (unlikely(k->frag)) {
		if (p->frag_strict || (k->frag == 2 && k->family == 4 && k->frag_off == 1) ||
		    (k->frag == 1 && k->l4len < sizeof(*th)))
			return pf_drop(PF_R_FRAGMENT); /* header overlap; "tiny" first fragment */
		if (k->frag == 2)
			return pf_police(w, excl ? PF_CLS_CRITICAL : PF_CLS_SERVICE, now);
	}
	if (unlikely(k->l4len < sizeof(*th) || (doff = (th->data_off >> 4u) << 2) < sizeof(*th) || doff > k->l4len))
		return pf_drop(PF_R_MALFORMED); /* bounds check on Data Offset */
	fl = th->tcp_flags & PF_TCP_FLAGS6;
	sport = rte_be_to_cpu_16(th->src_port);
	dport = rte_be_to_cpu_16(th->dst_port);
	if (unlikely(!((p->whitelist >> fl) & 1))) { /* whitelist: a single bit test */
		if (!excl)
			pf_anomaly(w, k, now);
		return pf_drop(PF_R_FLAGS);
	}
	/* Stateful check against the session table */
	pf_flow_key_make(&fk, k->family, k->src, k->dst, sport, dport);
	if ((sp = rte_hash_lookup(w->t.sess_h, &fk)) >= 0) {
		struct pf_sess *s = &w->t.sess[sp];
		if (now - s->last_seen <= (s->closing ? p->sess_closing_cyc : p->sess_idle_cyc)) {
			s->last_seen = now;
			s->closing |= (fl & (F_FIN | F_RST)) != 0;
			s->confirmed |= fl != F_SYN;
			return pf_police(w, excl ? PF_CLS_CRITICAL : PF_CLS_ESTABLISHED, now);
		}
		pf_del(&w->t, false, sp); /* stale entry */
	}
	if (fl != F_SYN)
		return pf_drop(PF_R_NO_SESSION); /* ACK, Window, Maimon, SYN-ACK, RST without a session */
	/* Excluded sources bypass detectors and blocking (no self-blocking), but their new
	 * connections go to the "new" class, so spoofed segments with the BGP peer's address cannot drain
	 * the bucket of the critical class that carries its real session */
	if (excl)
		return L->valid && p->closed_syn_drop && !pf_listen_test(L, k->family, dport) ?
			pf_drop(PF_R_CLOSED_PORT) : pf_police(w, PF_CLS_NEW, now);
	return pf_new_conn(w, k, dport, now, L);
}

uint8_t pf_classify(struct pf_worker *w, struct rte_mbuf *m, uint64_t now, const struct pf_listen *L)
{
	const uint8_t *d = rte_pktmbuf_mtod(m, const uint8_t *);
	const struct rte_ether_addr *dst = (const void *)d;
	uint32_t len = rte_pktmbuf_data_len(m);
	struct pf_pkt k;
	bool excl;

	if (unlikely(w->p.bypass))
		return PF_CLS_SERVICE; /* configuration B0: everything goes to the channel unanalysed */
	if (len >= RTE_ETHER_HDR_LEN && rte_is_unicast_ether_addr(dst) && !rte_is_same_ether_addr(dst, &w->mac))
		return pf_drop(PF_R_FOREIGN); /* unicast to a foreign MAC is data-plane traffic */
	if (unlikely(pf_parse(d, len, &k) < 0))
		return pf_drop(PF_R_MALFORMED);
	excl = k.family && pf_excluded(&w->t, k.family, k.src);
	if (k.family && k.proto == IPPROTO_TCP)
		return pf_tcp(w, &k, excl, now, L);
	return pf_police(w, excl ? PF_CLS_CRITICAL : pf_other_class(&k), now);
}

/* Reverse direction of the channel: kernel replies fill the session table. A kernel RST creates no session:
 * it answers a probe to a closed port. */
void pf_observe_egress(struct pf_worker *w, struct rte_mbuf *m, uint64_t now)
{
	struct pf_flow_key fk;
	struct pf_pkt k;
	int32_t pos;
	uint8_t fl;

	if (pf_parse(rte_pktmbuf_mtod(m, const uint8_t *), rte_pktmbuf_data_len(m), &k) < 0 || !k.family ||
	    k.proto != IPPROTO_TCP || k.frag == 2 || k.l4len < sizeof(struct rte_tcp_hdr))
		return;
	const struct rte_tcp_hdr *th = (const void *)k.l4;
	fl = th->tcp_flags & PF_TCP_FLAGS6;
	w->st.egress_tcp++;
	pf_flow_key_make(&fk, k.family, k.dst, k.src, rte_be_to_cpu_16(th->dst_port), rte_be_to_cpu_16(th->src_port));
	pos = rte_hash_lookup(w->t.sess_h, &fk);
	if (pos < 0 && ((fl & F_RST) || (pos = pf_add(&w->t, false, &fk, &w->st)) < 0))
		return;
	w->t.sess[pos].last_seen = now;
	w->t.sess[pos].closing |= (fl & (F_FIN | F_RST)) != 0;
}

/* Seed from kernel socket state: restores sessions established before start-up or evicted */
void pf_apply_seed(struct pf_worker *w, const struct pf_seed *sd, uint64_t now)
{
	int32_t pos = rte_hash_lookup(w->t.sess_h, &sd->key);

	if (pos < 0 && (pos = pf_add(&w->t, false, &sd->key, &w->st)) < 0)
		return;
	w->t.sess[pos] = (struct pf_sess){ .last_seen = now, .used = 1, .closing = sd->closing, .confirmed = 1 };
	w->st.seeds++;
}

/* Incremental ageing: a fixed number of slots per iteration, O(1) cost */
void pf_sweep(struct pf_worker *w, uint64_t now)
{
	struct pf_tables *t = &w->t;
	void *key;

	for (int i = 0; i < PF_SWEEP; i++) {
		uint32_t pos = t->sweep_src;
		struct pf_src *s = &t->src[pos];
		t->sweep_src = pos + 1 < t->src_cap ? pos + 1 : 0;
		if (!s->used)
			continue;
		if (s->state == PF_SRC_BLOCKED) {
			if ((int64_t)(now - s->blocked_until) >= 0 &&
			    rte_hash_get_key_with_position(t->src_h, (int32_t)pos, &key) == 0)
				pf_unblock(w, key, s, now);
		} else if (now - s->last_seen > w->p.src_idle_cyc) {
			pf_del(t, true, (int32_t)pos);
		}
	}
	for (int i = 0; i < PF_SWEEP; i++) {
		uint32_t pos = t->sweep_sess;
		struct pf_sess *s = &t->sess[pos];
		t->sweep_sess = pos + 1 < t->sess_cap ? pos + 1 : 0;
		if (s->used && now - s->last_seen > (s->closing ? w->p.sess_closing_cyc : w->p.sess_idle_cyc))
			pf_del(t, false, (int32_t)pos);
	}
}
