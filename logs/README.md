# scan_prefilter 6.1: experiment logs

Raw logs of every experiment in Chapter 4 of the thesis, in the order the thesis presents them. Text that the bench scripts printed in Ukrainian (`run_all.log`, `env_info.txt`, the end-to-end summaries and the unit-test output recorded before the fixes) is translated line by line; numbers, addresses, times and column layout are unchanged. Module logs, CSV counters and Nmap reports were already in English and are copied byte for byte.

Paths inside the logs (`/home/mrhacker/bench/...` on the attacker, `/home/bohdan/...` on the laptop) are the original paths on the test machines.

The per-run folders of the pilot runs and of the main series are packed into zip archives, one per scenario, so the whole set fits into a single GitHub web upload. Unpacking an archive in its own folder restores the run folders described below. The summary files (`metrics.csv`, `eps.csv`, `run_all.log`, `env_info.txt`), the unit tests and the virtual testbed stay as plain files.

## Folders

| Folder | What it holds | Thesis |
|---|---|---|
| `1_unit_tests/` | unit tests of the classifier and the decision cost measured on the hardware testbed | Sec. 4.2.1, Tables 4.5 and 4.10 |
| `2_virtual_testbed/` | end-to-end checks in Linux network namespaces | Sec. 4.2.2 |
| `3_pilot_runs/` | pilot runs on the hardware testbed that exposed three module defects | Sec. 4.2.3, Table 4.6 |
| `4_main_series/` | main series: 10 repetitions of scenarios BASE and S1–S4 | Sec. 4.3–4.5, Tables 4.7–4.9, Figures 4.1–4.2 |

### 1_unit_tests

- `unit_tests_dpdk-23.11.7.txt`: build and `make test` of version 6.1 with the fixes, 87 checks passed. Run in the development VM (Ubuntu 24.04, GCC 13.3, DPDK 23.11.7), as the first line of the file says.
- `before_fixes/`: the same tests of version 6.1 before the pilot-run fixes, with DPDK 23.11.7 and 24.11.3, 85 checks passed. Translated from Ukrainian.
- `testbed_cycles_30_runs.csv`: TSC cycles per classifier decision on the laptop (DPDK 24.11.3, GCC 11, isolated core 1), 30 runs of tests T9 and T10. Columns are the four cases: an ACK of an established session, a SYN that opens a new session, a Xmas probe, and an ACK with full tables (65,536 sources and 65,536 sessions).
- `testbed_cycles_summary.csv`: mean, standard deviation, 95 % confidence interval (`lo`, `hi`), median, minimum and maximum per case; `ns` is the time at 2.494 GHz, and `share10G`, `share1G` are the shares of the per-frame budget at 10 and 1 Gbit/s (67.2 ns and 672 ns).

### 2_virtual_testbed

- `one_node_netns/`: `tests/e2e_netns.sh` on one machine (DPDK 23.11.7, Nmap 7.94SVN). `e2e_summary.txt` gives the result of every Nmap technique for B0 and B4 with N_scan, N_TAP and ε, the soft-blocking checks, the block log and the module totals. The CSV and `.log` files are the raw counters and module output behind it.
- `two_node_netns/`: `scripts/server.sh` and `scripts/attacker.sh` with two network namespaces joined by a veth pair; the module reads the interface through `net_af_packet`. `attacker_*/summary.txt` is the summary table, the `.txt` and `.gnmap` files are Nmap output per source address, `client.txt` is the legitimate session to port 179: replies, failures and the longest gap in seconds. `server_*` holds the module log and counters.

### 3_pilot_runs

Runs of 7 December 2026 before the main series. The first ones (`s1_1207_1852`, `s1_1207_1903`, `s3_*`, `s4_1207_1849/1859/1913`) used DPDK 21.11.9, the later ones DPDK 24.11.3. `check_*` folders are the configuration checks that `run_all.sh` performs before the main runs. File formats are the same as in the main series. The run folders are in `pilot_runs.zip`; `metrics.csv` and `eps.csv` of the pilot runs are next to it.

### 4_main_series

Hardware testbed (Table 4.1 of the thesis):

- server (DUT): Dell laptop, Intel Core i5-4300U, TSC 2.494 GHz, cores 1–3 isolated, 512 × 2 MB hugepages, Turbo Boost off; Ubuntu Server 22.04 LTS, kernel 5.15.0-204-generic; Intel I218-LM bound to vfio-pci, DPDK PMD `net_e1000_em`, 1 Gbit/s; DPDK 24.11.3;
- attacker and clients: Kali Linux in VirtualBox on another computer, bridged to the LAN; kernel 6.8.11, Nmap 7.991, Masscan 1.3.2.

Addresses: 192.168.0.50 is the server (dtap0), 192.168.0.7 the BGP neighbour (AS 65002) that drives the bench and sits in the module's exclusion list, 192.168.0.240 the SSH/HTTP client for availability, .210–.218 the S2 scanners (one per technique), .220–.229 the S1 clients, .250 Masscan in S3.

Configurations:

| Code | Server setup |
|---|---|
| K0 | kernel e1000e driver, no DPDK and no module |
| B0 | module with `--bypass`: every frame goes to dtap0 without analysis |
| B1 | B0 plus nftables on dtap0 |
| B2 | B0 plus an XDP program on dtap0 that passes only the 12 valid TCP flag combinations |
| B4 | module with default settings, blocking for 600 s, 192.168.0.7 excluded |

B3 (Snort 3) was not measured: Snort 3 is not installed on the laptop.

Scenarios:

| Scenario | Configurations | What happens |
|---|---|---|
| BASE | K0, B0, B4 | 60 s without scanning: ping, SSH login, BGP |
| S1 | B0, B4 | 10 clients for 300 s, an action every 2–4 s: SSH login (40 %), HTTP request (40 %) or a connection attempt to closed port 23 (20 %) |
| S2 | B0, B1, B2, B4 | Nmap SYN, Null, FIN, Xmas, ACK, Window, Maimon and fragmented SYN on ports 1–1024 and 8080 (-T4); slow SYN (-T1) on ports 20–29 |
| S3 | B0, B1, B2, B4 | Masscan on all 65,536 ports for 60 s at 15,000, 50,000 and 150,000 pkt/s |
| S4 | B0, B4 | 10 Null, 10 Xmas and 20 SYN probes to closed ports from each spoofed source, .7 and .240 (40 per address), while .240 keeps an SSH session open |

Top-level files:

- `run_all.log`: console log of the whole night run, from the machine checks to the archive step.
- `env_info.txt`: environment written at each start of `run_all.sh`.
- `metrics.csv`: one row per measured value: `scen,cfg,rep,level,metric,value`. `level` is the Masscan rate in S3 and 0 elsewhere. Metrics: `bgp_drops` in every scenario; `ping_loss_pct`, `ping_rtt_ms`, `ssh_s` (SSH login time) and `ssh_fail` in BASE, S1 and S3; `fpr`, `legit_actions`, `legit_ssh_fail`, `legit_http_fail` in S1; `bgp_peer_blocked`, `ssh_client_blocked`, `session_alive`, `new_ssh_ok` in S4.
- `eps.csv`: one row per S2 technique and run: N_scan (probes sent by Nmap), N_TAP (frames from that source that reached the kernel through dtap0), the port states Nmap reported, the open ports it saw, whether and why the source was blocked, TRW observations and scan duration.

The run folders are in `base_runs.zip`, `s1_runs.zip`, `s2_runs.zip`, `s3_runs.zip` and `s4_runs.zip`. They are named `<scenario>_<MMDD>_<HHMM>_r<repetition>[_<Masscan rate>]`, with one subfolder per configuration. Files in a configuration subfolder:

| File | Content |
|---|---|
| `module.log` | module output: EAL start, port, model check, settings, final totals |
| `stats.csv` | module counters once a second (columns are named in the header) |
| `events.csv` | blocking events: time, source, reason, TRW observations, ln Λ, rate and fan-out estimates |
| `iface_counters.txt` | `/proc/net/dev` before and after the run for the interface that hands frames to the kernel (dtap0, or the NIC in K0): label, received bytes, received frames, dropped |
| `ntap.csv` | frames per source address that reached the kernel through dtap0 (tcpdump) |
| `xdp.log` | B2 only: attaching the XDP program |
| `sS.txt` … `slow.txt`, `.xml` | S2 only: Nmap output per technique, normal and XML |
| `clients.csv` | S1 only: `src,ssh_ok,ssh_fail,http_ok,http_fail,closed` per client |
| `session.log` | S4 only: one Unix timestamp per second from the open SSH session of .240; a gap means the session stalled |

## Not included

- `.done` marker files that `run_all.sh` uses to resume after an interruption; they are empty.
- Copies of the helper scripts (`lib.py`, `helper.py`) that `server.sh` and `attacker.sh` drop into their output folders; they are part of the code, not logs.
