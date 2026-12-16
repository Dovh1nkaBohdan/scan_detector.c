
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <net/if_arp.h>
#include <linux/if_tun.h>
#include <rte_cycles.h>
#include <rte_pause.h>
#include <rte_prefetch.h>
#include "prefilter.h"

int pf_tap_open(char name[IFNAMSIZ])
{
	struct ifreq ifr = { .ifr_flags = IFF_TAP | IFF_NO_PI };
	int fd = open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC), e;

	if (fd < 0)
		return -errno;
	memcpy(ifr.ifr_name, name, IFNAMSIZ - 1);
	if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
		e = errno;
		close(fd);
		return -e;
	}
	memcpy(name, ifr.ifr_name, IFNAMSIZ);
	return fd;
}

/* dtap0 gets the port MAC: kernel ARP replies point to an address the NIC accepts without
 * promiscuous mode, so other hosts' traffic on the segment never enters the exception path */
int pf_tap_configure(const char *name, const struct rte_ether_addr *mac, uint16_t mtu)
{
	struct ifreq ifr = { .ifr_hwaddr.sa_family = ARPHRD_ETHER };
	int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), ret = 0;

	if (s < 0)
		return -errno;
	snprintf(ifr.ifr_name, IFNAMSIZ, "%s", name);
	memcpy(ifr.ifr_hwaddr.sa_data, mac->addr_bytes, RTE_ETHER_ADDR_LEN);
	if (ioctl(s, SIOCSIFHWADDR, &ifr) < 0 || (ifr.ifr_mtu = mtu, ioctl(s, SIOCSIFMTU, &ifr)) < 0 ||
	    ioctl(s, SIOCGIFFLAGS, &ifr) < 0 || (ifr.ifr_flags |= IFF_UP, ioctl(s, SIOCSIFFLAGS, &ifr)) < 0)
		ret = -errno;
	close(s);
	return ret;
}

/* Worker core: receive, classify, enqueue per class; Linux kernel replies go out to the port */
int pf_worker_main(void *arg)
{
	struct pf_worker *w = arg;
	struct rte_mbuf *rx[PF_BURST], *q[PF_CLS_MAX][PF_BURST], *drop[PF_BURST], *tx[PF_BURST];
	struct pf_seed seeds[PF_BURST];
	uint64_t epoch = 0;
	unsigned iter = 0, nq[PF_CLS_MAX], i, c, n, nd;

	while (!pf_quit) {
		/* the P_listen buffer is pinned for the whole iteration */
		const struct pf_listen *L = &w->sh->listen[__atomic_load_n(&w->sh->listen_idx, __ATOMIC_ACQUIRE)];
		uint64_t now, t0;

		if ((n = rte_eth_rx_burst(w->port, 0, rx, PF_BURST))) {
			now = t0 = rte_rdtsc(); /* cycles from rx_burst to the queues: decision cost without the PMD */
			memset(nq, 0, sizeof(nq));
			for (i = nd = 0; i < n; i++) {
				if (i + 1 < n)
					rte_prefetch0(rte_pktmbuf_mtod(rx[i + 1], void *));
				uint8_t v = pf_classify(w, rx[i], now, L);
				if (PF_V_IS_DROP(v)) {
					w->st.drop[PF_V_REASON(v)]++;
					drop[nd++] = rx[i];
				} else {
					q[v][nq[v]++] = rx[i];
				}
			}
			for (c = 0; c < PF_CLS_MAX; c++) {
				unsigned k = nq[c] ? rte_ring_sp_enqueue_burst(w->to_kernel[c], (void **)q[c], nq[c], NULL) : 0;
				w->st.pass[c] += k;
				if (k < nq[c]) { /* queue in front of the exception path is full: an M/M/1/K loss */
					w->st.qfull[c] += nq[c] - k;
					w->st.drop[PF_R_QUEUE] += nq[c] - k;
					rte_pktmbuf_free_bulk(&q[c][k], nq[c] - k);
				}
			}
			if (nd)
				rte_pktmbuf_free_bulk(drop, nd);
			uint64_t cyc = rte_rdtsc() - t0, per = cyc / n;
			w->st.rx += n;
			w->st.cycles += cyc;
			w->st.hist[per < 50 ? 0 : per < 100 ? 1 : per < 200 ? 2 : per < 400 ? 3 : per < 800 ? 4 : 5] += n;
		}
		if ((n = rte_ring_sc_dequeue_burst(w->from_kernel, (void **)tx, PF_BURST, NULL))) {
			now = rte_rdtsc();
			for (i = 0; i < n && !w->p.bypass; i++)
				pf_observe_egress(w, tx[i], now);
			uint16_t sent = rte_eth_tx_burst(w->port, 0, tx, (uint16_t)n);
			w->st.tx += sent;
			if (sent < n) {
				w->st.tx_drop += n - sent;
				rte_pktmbuf_free_bulk(&tx[sent], n - sent);
			}
		}
		n = rte_ring_sc_dequeue_burst_elem(w->seeds, seeds, sizeof(seeds[0]), PF_BURST, NULL);
		for (i = 0, now = rte_rdtsc(); i < n; i++)
			pf_apply_seed(w, &seeds[i], now);
		if (!w->p.bypass)
			pf_sweep(w, rte_rdtsc());
		if ((++iter & 1023) == 0) {
			w->st.src_count = (uint64_t)rte_hash_count(w->t.src_h);
			w->st.sess_count = (uint64_t)rte_hash_count(w->t.sess_h);
		}
		rte_compiler_barrier();
		__atomic_store_n(&w->sh->worker_epoch, ++epoch, __ATOMIC_RELEASE); /* the old P_listen buffer is free */
	}
	return 0;
}

/* Exception core: class queues → write() in RFC 6192 priority order; read() → ring to the worker core */
int pf_exception_main(void *arg)
{
	struct pf_exc *x = arg;
	struct rte_mbuf *objs[PF_BURST], *out[PF_BURST], *stash[PF_BURST];
	unsigned nstash = 0, budget, got, c, i, n;

	while (!pf_quit) {
		bool busy = false;

		for (c = 0, budget = PF_EXC_BUDGET; c < PF_CLS_MAX && budget; c++) {
			if (!(n = rte_ring_sc_dequeue_burst(x->to_kernel[c], (void **)objs, RTE_MIN(budget, (unsigned)PF_BURST), NULL)))
				continue;
			busy = true;
			budget -= n;
			for (i = 0; i < n; i++) {
				uint16_t len = rte_pktmbuf_data_len(objs[i]);
				if (unlikely(objs[i]->nb_segs != 1)) {
					x->st.multiseg++;
					continue;
				}
				uint64_t t0 = rte_rdtsc();
				ssize_t r = write(x->tap_fd, rte_pktmbuf_mtod(objs[i], void *), len);
				x->st.wr_cyc += rte_rdtsc() - t0; /* the write() cost determines μ_TAP (2.6) */
				x->st.wr_n++;
				if (likely(r == (ssize_t)len))
					x->st.wr_ok[c]++;
				else
					x->st.wr_err++;
			}
			rte_pktmbuf_free_bulk(objs, n);
		}
		for (got = 0; got < PF_BURST;) { /* the frame is read straight into an mbuf, no copy */
			if (!nstash) {
				if (rte_pktmbuf_alloc_bulk(x->pool, stash, PF_BURST)) {
					x->st.rd_nombuf++;
					break;
				}
				nstash = PF_BURST;
			}
			struct rte_mbuf *m = stash[nstash - 1];
			ssize_t r = read(x->tap_fd, rte_pktmbuf_mtod(m, void *), rte_pktmbuf_tailroom(m));
			if (r <= 0)
				break; /* EAGAIN: no frames */
			nstash--;
			if (r < RTE_ETHER_HDR_LEN) {
				rte_pktmbuf_free(m);
				x->st.rd_short++;
				continue;
			}
			m->data_len = (uint16_t)r;
			m->pkt_len = (uint32_t)r;
			out[got++] = m;
		}
		if (got) {
			unsigned k = rte_ring_sp_enqueue_burst(x->from_kernel, (void **)out, got, NULL);
			busy = true;
			x->st.rd_ok += got;
			if (k < got) {
				x->st.rd_ringfull += got - k;
				rte_pktmbuf_free_bulk(&out[k], got - k);
			}
		}
		rte_compiler_barrier();
		for (i = 0; !busy && i < 64; i++)
			rte_pause();
	}
	if (nstash)
		rte_pktmbuf_free_bulk(stash, nstash);
	return 0;
}
