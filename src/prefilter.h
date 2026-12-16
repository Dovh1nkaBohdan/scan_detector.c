
#ifndef PREFILTER_H
#define PREFILTER_H
#include <assert.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <net/if.h>
#include <rte_ethdev.h>
#include <rte_hash.h>
#include <rte_lpm.h>
#include <rte_lpm6.h>
#include <rte_ring.h>
#include <rte_version.h>

#define PF_VERSION    "6.1"
#define PF_BURST      32     /* Burst API (Sec. 2.3) */
#define PF_EXC_BUDGET 64     /* TAP writes per exception-core iteration */
#define PF_TCP_FLAGS6 0x3F   /* flags without ECE and CWR (Sec. 2.4.2) */
#define PF_LRU_SAMPLE 8      /* eviction candidates (Sec. 2.4.4) */
#define PF_SWEEP      2      /* slots of each table checked for ageing per iteration */
#define PF_MAX_EXCL   64
#define PF_LLR_SCALE  1024.0 /* fixed point for ln Λ_n (TRW) */
#define PF_CYC_HIST   6      /* histogram of cycles per frame: <50, <100, <200, <400, <800, ≥800 */

#if RTE_VERSION >= RTE_VERSION_NUM(24, 11, 0, 0) /* since 24.11 rte_lpm6 takes struct rte_ipv6_addr */
#define PF_LPM6_ADDR(p) ((const struct rte_ipv6_addr *)(const void *)(p))
#else
#define PF_LPM6_ADDR(p) ((const uint8_t *)(p))
#endif

extern volatile sig_atomic_t pf_quit;

/* RFC 6192 classes in queue priority order (Sec. 2.4.4) */
enum pf_class { PF_CLS_CRITICAL, PF_CLS_ESTABLISHED, PF_CLS_NEW, PF_CLS_SERVICE, PF_CLS_MAX };
/* Drop reasons before the exception path */
enum pf_reason { PF_R_FOREIGN, PF_R_MALFORMED, PF_R_FLAGS, PF_R_FRAGMENT, PF_R_NO_SESSION, PF_R_CLOSED_PORT,
	PF_R_BLOCKED, PF_R_RATE, PF_R_FANOUT, PF_R_TRW, PF_R_POLICER, PF_R_QUEUE, PF_R_MAX };
#define PF_V_DROP       0x80u /* verdict: class (0..3) or PF_V_DROP | reason */
#define PF_V_IS_DROP(v) (((v) & PF_V_DROP) != 0)
#define PF_V_REASON(v)  ((v) & 0x7Fu)
extern const char *const pf_class_name[PF_CLS_MAX], *const pf_reason_name[PF_R_MAX];

/* Table keys; 32- and 48-byte keys get vectorised comparison in rte_hash */
struct pf_addr_key { uint8_t addr[16]; uint8_t family; uint8_t pad[15]; };
struct pf_flow_key { uint8_t raddr[16], laddr[16]; uint16_t rport, lport; uint8_t family, pad[11]; };
static_assert(sizeof(struct pf_addr_key) == 32 && sizeof(struct pf_flow_key) == 48, "key size");

enum { PF_SRC_NORMAL, PF_SRC_BLOCKED };
struct pf_src {                    /* source: detectors of Sec. 2.4.3 and blocking */
	uint64_t last_seen, win_start, blocked_until;
	uint64_t ports;                /* linear counting bitmap, m = 64 (2.10) */
	int32_t llr;                   /* ln Λ_n × PF_LLR_SCALE (2.11) */
	uint16_t c_prev, c_cur, n_obs; /* window counters (2.9); TRW observations */
	uint8_t state, reason, used;
	uint16_t fail_sport, fail_dport; /* last failed attempt: a retransmitted SYN is the same attempt */
	uint32_t fail_seq;
};
struct pf_sess { uint64_t last_seen; uint8_t used, closing, confirmed; }; /* session (Sec. 2.4.2) */

struct pf_listen { uint64_t v4[1024], v6[1024]; uint32_t valid, n4, n6; }; /* P_listen from sock_diag */
static inline bool pf_listen_test(const struct pf_listen *L, uint8_t f, uint16_t p) { return ((f == 4 ? L->v4 : L->v6)[p >> 6] >> (p & 63)) & 1; }
static inline void pf_listen_set(struct pf_listen *L, uint8_t f, uint16_t p) { (f == 4 ? L->v4 : L->v6)[p >> 6] |= UINT64_C(1) << (p & 63); }
static inline bool pf_addr_zero(const uint8_t *a, size_t n) { while (n--) if (a[n]) return false; return true; }
static inline bool pf_addr_v4mapped(const uint8_t *a) { return pf_addr_zero(a, 10) && a[10] == 0xff && a[11] == 0xff; }
static inline bool pf_addr_loopback(uint8_t f, const uint8_t *a) { return f == 4 ? a[0] == 127 : pf_addr_zero(a, 15) && a[15] == 1; }

enum { PF_EV_BLOCK = 1, PF_EV_UNBLOCK = 2 };
struct pf_event {                  /* worker core → control core */
	uint64_t tsc; uint8_t addr[16]; int32_t llr; uint16_t n_obs, rate_est;
	uint8_t type, reason, family, zeros; uint32_t pad;
};
struct pf_seed { struct pf_flow_key key; uint8_t closing, pad[3]; }; /* control core → worker core */
static_assert(sizeof(struct pf_event) % 4 == 0 && sizeof(struct pf_seed) % 4 == 0, "ring element size");

struct pf_class_cfg { uint32_t rate, burst, ring; }; /* r, pkt/s (0 = unlimited); b; queue size */
struct pf_prefix { uint8_t family, depth, addr[16]; };
struct pf_config {
	uint16_t port_id;
	char tap_name[IFNAMSIZ];
	bool bypass;                         /* configuration B0 */
	double mu_tap, rho_max;              /* Sec. 2.4.1 */
	struct pf_class_cfg cls[PF_CLS_MAX];
	bool frag_strict, closed_syn_drop;   /* Sec. 2.4.2–2.4.3 */
	uint32_t window_ms, syn_limit, fanout_limit, block_s;
	double trw_theta0, trw_theta1, trw_alpha, trw_beta;
	uint32_t src_entries, sess_entries, src_idle_s, sess_idle_s, sess_closing_s; /* Sec. 2.4.4 */
	struct pf_prefix excl[PF_MAX_EXCL];
	unsigned n_excl;
	uint32_t diag_ms, seed_ms, stats_ms; /* Sec. 2.6 */
	char stats_csv[256], event_log[256];
	bool quiet;
};
struct pf_params {                       /* parameters in TSC cycles and fixed point */
	uint64_t hz, win_cyc, block_cyc, src_idle_cyc, sess_idle_cyc, sess_closing_cyc, whitelist;
	uint32_t syn_limit, lc_zthr_q8;      /* threshold on the number of zero bits, Z × 256 */
	int32_t trw_succ, trw_fail, trw_hi, trw_lo;
	bool frag_strict, closed_syn_drop, bypass;
};
struct pf_bucket { uint64_t credit, last, cost, depth; }; /* (2.13) in cycles: n_tok = credit / cost */
struct pf_tables {
	struct rte_hash *src_h, *sess_h;
	struct pf_src *src;
	struct pf_sess *sess;
	uint32_t src_cap, sess_cap, sweep_src, sweep_sess;
	struct rte_lpm *excl4;
	struct rte_lpm6 *excl6;
	uint64_t rng;
};

/* Statistics: each structure has a single writer core; the control core reads snapshots */
struct __rte_cache_aligned pf_wstats {
	uint64_t rx, cycles, hist[PF_CYC_HIST], pass[PF_CLS_MAX], drop[PF_R_MAX], police[PF_CLS_MAX], qfull[PF_CLS_MAX];
	uint64_t tx, tx_drop, egress_tcp, blocks, unblocks, blocked_now, src_evict, sess_evict, src_fail, sess_fail;
	uint64_t state_limited, seeds, events_lost, src_count, sess_count;
};
struct __rte_cache_aligned pf_xstats {
	uint64_t wr_ok[PF_CLS_MAX], wr_err, wr_cyc, wr_n, multiseg, rd_ok, rd_short, rd_nombuf, rd_ringfull;
};
struct pf_shared {                       /* double-buffered P_listen and the worker iteration counter */
	struct pf_listen listen[2];
	uint32_t listen_idx;
	uint64_t worker_epoch;
};
struct pf_worker {
	struct pf_wstats st;
	const struct pf_config *cfg;
	struct pf_params p;
	struct pf_tables t;
	struct pf_bucket bucket[PF_CLS_MAX], state_bucket; /* state_bucket limits creation of source entries */
	struct rte_ring *to_kernel[PF_CLS_MAX], *from_kernel, *events, *seeds;
	struct pf_shared *sh;
	struct rte_ether_addr mac;
	uint16_t port;
};
struct pf_exc {
	struct pf_xstats st;
	int tap_fd;
	struct rte_ring *to_kernel[PF_CLS_MAX], *from_kernel;
	struct rte_mempool *pool;
};

/* classify.c: classification and state tables */
void pf_config_defaults(struct pf_config *c);
int pf_params_init(struct pf_params *p, const struct pf_config *c, uint64_t hz);
void pf_bucket_init(struct pf_bucket *b, uint32_t rate, uint32_t burst, uint64_t hz, uint64_t now);
uint8_t pf_classify(struct pf_worker *w, struct rte_mbuf *m, uint64_t now, const struct pf_listen *L);
void pf_observe_egress(struct pf_worker *w, struct rte_mbuf *m, uint64_t now);
void pf_apply_seed(struct pf_worker *w, const struct pf_seed *s, uint64_t now);
void pf_sweep(struct pf_worker *w, uint64_t now);
double pf_fanout_estimate(unsigned zeros);
int pf_tables_create(struct pf_tables *t, const struct pf_config *c, int socket, uint32_t seed);
void pf_tables_free(struct pf_tables *t);
int32_t pf_src_add(struct pf_tables *t, const struct pf_addr_key *k, struct pf_wstats *st);
/* datapath.c: worker core and exception path */
int pf_worker_main(void *arg);
int pf_exception_main(void *arg);
int pf_tap_open(char name[IFNAMSIZ]);
int pf_tap_configure(const char *name, const struct rte_ether_addr *mac, uint16_t mtu);
/* control.c: control core, sock_diag, environment checks */
struct pf_control;
struct pf_control *pf_control_new(const struct pf_config *cfg, struct pf_worker *w, struct pf_exc *x,
				  struct pf_shared *sh);
void pf_control_loop(struct pf_control *c);
void pf_control_final(struct pf_control *c);
void pf_env_check(unsigned worker_lcore, unsigned exc_lcore, int port_socket);
#endif
