# scan_prefilter 6.1

A DPDK module that prefilters stealth TCP scans on the DPDK–TAP exception path, protecting the Linux control plane.

This is version 6.1 with three fixes made after the pilot runs on the hardware testbed (see below). The main experimental series in Chapter 4 of the thesis was run with this version. The source is 1827 lines in 5 files, covered by 87 unit checks.

## Fixes after the pilot runs

| Symptom | Cause | Fix |
|---|---|---|
| the DPDK 24.11.3 build crashed with SIGSEGV at start-up | `struct pf_control` is 64-byte aligned but was allocated with `calloc` (16-byte alignment); DPDK 24.11 built with `-march=native` lets the compiler emit AVX2 stores that need 32-byte alignment | `aligned_alloc(_Alignof(struct pf_control), ...)` in `src/control.c` |
| the exception core ran on non-isolated CPU 0 | `nproc` does not count cores listed in `isolcpus`, so the script picked the two-CPU layout | `nproc --all` in `scripts/server.sh` and `scripts/prefilter.sh` |
| the pilot S1 runs blocked 5–6 of 10 legitimate clients | each retransmitted SYN to a closed port counted as a separate TRW failure | `struct pf_src` remembers the ports and sequence number of the last failed attempt, and a retransmitted SYN no longer updates the detectors (`src/prefilter.h`, `src/classify.c`); two new T11 checks |

## Files

| File | Lines | Contents |
|---|---|---|
| `src/prefilter.h` | 178 | structures, configuration, RFC 6192 classes, drop reasons |
| `src/classify.c` | 649 | header parsing, flag whitelist, stateful check, fragments, detectors (sliding window, linear counting, TRW), token buckets, `rte_hash` tables with approximate LRU, `rte_lpm` exclusions |
| `src/datapath.c` | 192 | worker core and exception core, TAP via `/dev/net/tun` |
| `src/control.c` | 461 | control core: `sock_diag`, event log, statistics, environment checks |
| `src/main.c` | 347 | options, port, rings, the Σr ≤ ρ_max·μ_TAP check, core launch |
| `tests/test_prefilter.c` | — | 87 unit checks of the classifier |
| `tests/e2e_netns.sh` | — | end-to-end test with nmap in two network namespaces |
| `scripts/prefilter.sh` | — | runs the module on a physical NIC in the background: `up`, `status`, `down` |
| `scripts/server.sh`, `scripts/attacker.sh` | — | two-machine testbed: server and attacker |

Comments refer to the thesis as "Sec. 2.x" (sections) and "(2.x)" (equations of Chapter 2).

## Architecture

```
port ─rx─► [worker core] ─rte_ring SP/SC × 4 classes─► [exception core] ─write()─► dtap0 ─► Linux kernel
port ◄tx── [worker core] ◄─rte_ring SP/SC───────────── [exception core] ◄─read()── dtap0
[control core]: sock_diag (P_listen, session seeds), event log, statistics
```

The worker core makes no system calls. Only it modifies the state tables, so no locks are needed.

## Mapping to Chapter 2

| Section | Implementation | File |
|---|---|---|
| 2.1 | O(1) decision with no system calls or `malloc`; the event log goes through a ring | `classify.c`, `datapath.c` |
| 2.2 | prefilter in front of the channel; TAP `IFF_TAP \| IFF_NO_PI`, `O_NONBLOCK`; dtap0 gets the port MAC | `datapath.c` |
| 2.3 | DPDK 24.11 LTS (also 21.11 and 23.11), NUMA-local pools, `rte_ring` SP/SC, `rte_hash` CRC32c, `rte_lpm`, TSC, `sock_diag`, C11; three-core pipeline | all |
| 2.4.1 | the Σr ≤ ρ_max·μ_TAP and P_loss (2.7) check at start-up; μ_TAP estimated from the `write()` cost | `main.c`, `control.c` |
| 2.4.2 | flag whitelist with ECE/CWR masked; stateful check; RFC 1858; IHL and Data Offset bounds checks; IPv6, VLAN | `classify.c` |
| 2.4.3 | sliding window (2.9), linear counting (2.10), TRW (2.11)–(2.12) with the attempt outcome taken from P_listen | `classify.c` |
| 2.4.4 | 4 RFC 6192 classes, token buckets (2.13), priority queues; `rte_hash` with approximate LRU; `rte_lpm` exclusions; soft blocking | `classify.c`, `datapath.c` |
| 2.5 | CPUID, DMI, invariant TSC, isolcpus; `--bypass` is configuration B0 | `control.c`, `main.c` |
| 2.6 | CSV counters on both sides of the channel, event log for DR/FPR/N_det | `control.c` |

The `rte_hash` API does not expose the candidate buckets of a new key, so approximate LRU (Sec. 2.4.4) samples 8 occupied slots. That is the size of one `rte_hash` bucket at the same O(1) cost.

## Build and run

Requires DPDK 21.11, 23.11 or 24.11, `pkg-config`, GCC. On Ubuntu 24.04 with the packaged DPDK 23.11:

```sh
sudo apt install -y build-essential meson ninja-build pkg-config libdpdk-dev dpdk nmap python3
make && make test                        # or: meson setup build && ninja -C build && meson test -C build
sudo bash tests/e2e_netns.sh e2e_out     # end-to-end test, about 8 min
```

`make test` should end with `=== 87 checks passed, 0 failed ===`.

On the hardware testbed (Ubuntu 22.04, DPDK 24.11.3 built from source into `/usr/local`) plain `make` is enough: pkg-config finds `/usr/local` before the packaged DPDK. `pkg-config --modversion libdpdk` shows which branch is used. To build against another branch: `make PKGCONF="pkg-config --with-path=<directory of libdpdk.pc>"`.

To build DPDK 24.11.3 from source:

```sh
sudo apt install -y build-essential meson ninja-build pkg-config python3-pyelftools libnuma-dev
wget https://fast.dpdk.org/rel/dpdk-24.11.3.tar.xz
tar xf dpdk-24.11.3.tar.xz && cd dpdk-stable-24.11.3
meson setup build && ninja -C build && sudo ninja -C build install && sudo ldconfig
```

The easiest way to run the module on a server is `scripts/prefilter.sh`. It allocates hugepages, binds the NIC to vfio-pci, moves the addresses and routes to dtap0, and `down` puts everything back:

```sh
sudo scripts/prefilter.sh up -f eno1 -- --exclude 192.168.0.7    # B4, with the prefilter
sudo scripts/prefilter.sh status
sudo scripts/prefilter.sh down
```

`-f` is needed when the default route goes through the NIC. The kernel command line should contain `isolcpus=1-3` and `intel_iommu=on`. The log, `stats.csv` and `events.csv` are written to `/var/log/scan_prefilter/<time>/`. For configuration B0 (no prefilter), pass `-- --bypass`.

Running the binary by hand:

```sh
sudo dpdk-hugepages.py -p 2M --setup 1G
sudo dpdk-devbind.py -b vfio-pci 0000:03:00.0
sudo ./build/scan_prefilter -l 1-3 -a 0000:03:00.0 -- --exclude 192.0.2.254 --stats-csv stats.csv --event-log events.csv
sudo ip addr add 192.0.2.1/24 dev dtap0   # in another terminal
```

`./build/scan_prefilter -- --help` lists all options.

| Option | Default | Meaning |
|---|---|---|
| `--bypass` | — | configuration B0: every frame goes to the channel unanalysed |
| `--exclude CIDR` | — | critical peers: no detectors or blocking; segments of their sessions go to the critical class |
| `--mu-tap`, `--rho-max` | 100000, 0.8 | μ_TAP and ρ_max for the Σr ≤ ρ_max·μ_TAP check |
| `--rate C=R:B:K` | — | class C: rate, bucket depth, queue size |
| `--window`, `--syn-limit`, `--fanout` | 1000 ms, 20, 16 | sliding window and linear counting |
| `--trw θ0,θ1,α,β` | 0.8,0.2,0.01,0.99 | TRW; a source with only failed attempts is classified after 4 probes |
| `--block` | 600 s | how long new connections from a blocked source are refused |
| `--closed-syn`, `--frag` | drop, strict | SYNs to closed ports; TCP fragment policy |
| `--stats-csv`, `--event-log` | — | output files |

## Two-machine testbed (`scripts/`)

The machines share a separate lab network, for example a VirtualBox internal network. The server has a second NIC on that network, which DPDK takes over. The first NIC stays with the kernel for SSH and management: the out-of-band path from Sec. 2.5.

| Script | Machine | What it does |
|---|---|---|
| `scripts/server.sh <nic>` | server | binds the NIC to `vfio-pci` or `uio_pci_generic`, sets up hugepages, starts the module, brings up dtap0 with 10.99.0.1, an echo service on port 179 and a counter of frames that reached the kernel (port 9999). On Ctrl+C stops the module and returns the NIC to the kernel |
| `scripts/attacker.sh <nic> 10.99.0.1 <label>` | attacker | adds addresses .2, .3, .10–.18, .30; keeps a legitimate session to port 179; runs the technique set from Table 2.6, each from its own address. Prints the nmap result, N_scan, N_TAP and ε (2.15), checks soft blocking and cleans up |

```sh
# server: module built with make; lab-network NIC is enp0s8
sudo scripts/server.sh enp0s8            # B4, with the prefilter
sudo scripts/server.sh -b enp0s8         # B0, without the prefilter
sudo scripts/server.sh enp0s8 -- --block 60 --exclude 10.99.0.254   # module options after --
# attacker: needs nmap, python3, ethtool (sudo apt install nmap ethtool); no need to build the module
sudo scripts/attacker.sh enp0s8 10.99.0.1 B4
sudo scripts/attacker.sh -q enp0s8 10.99.0.1 B0      # -q skips the slow scan
```

- **Safety checks.** `server.sh` refuses a NIC that carries the default route or your SSH session.
- **If the NIC cannot be handed to DPDK** (no `uio_pci_generic`, or not a PCI NIC), `server.sh -a` leaves it with the kernel and the module reads it through the `net_af_packet` driver. To keep the kernel from answering frames itself, the NIC's addresses are removed, strict `rp_filter` and `arp_ignore=8` are set, and IPv6, GRO and rx offloads are turned off; everything is restored on exit. In this mode the kernel reassembles IP fragments before the module (`net_af_packet` sets `PACKET_FANOUT_FLAG_DEFRAG`), so `-sS -f` arrives as plain SYNs and is stopped by TRW; the RFC 1858 rule is tested only in the main mode.
- **Checksums.** `attacker.sh` turns off TX checksum offload on its NIC while it runs. Between VMs on one host, packets may otherwise carry a partial TCP checksum, and the server kernel drops them.
- **The legitimate client's address.** The last scan comes from .2, the address that holds the legitimate session. N_TAP and ε are not computed for it, because they would include that session's frames. The point of this row is to show that the existing session survives the block.
- **Blocks between runs.** Source blocks last 600 s, so restart `server.sh` before every `attacker.sh` run.
- **Results.** Each machine writes to `results/server_*` and `results/attacker_*`: the module log, CSV statistics, block log, nmap output and a `summary.txt` table.

## Results (`results/`)

- `unit_tests_dpdk-23.11.7.txt`: build with `-Werror` and the 87 unit checks, all passed. On the hardware testbed with DPDK 24.11.3 the same 87 checks also pass.

Cycle counts measured in a virtual machine are only indicative. The cycle counts in Chapter 4 were measured on the hardware testbed (30 runs of the unit tests on isolated core 1).
