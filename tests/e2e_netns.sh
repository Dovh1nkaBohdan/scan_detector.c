#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
#
# End-to-end functional test (stage 1: virtual testbed, Sec. 2.5).
#
#   namespace scan                         namespace dut
#   ┌──────────────────┐   net_tap   ┌───────────────────────────────────────┐
#   │ nmap, SSH client │──wire0──────│ DPDK port → scan_prefilter → dtap0 →  │
#   │ 10.99.0.2, .1x   │             │ kernel: services, ports 22, 179, 8080 │
#   └──────────────────┘             └───────────────────────────────────────┘
#
# The DPDK port is the virtual net_tap driver; its interface wire0 is moved into
# namespace scan and plays the role of a "cable". Each scan technique runs
# from its own address, so blocking the previous scanner does not affect the next.
# Configurations B0 (--bypass) and B4 (prefilter) are compared. For each run
# ε_exp = N_TAP / N_scan (2.15) is computed: N_scan is the number of probes sent by nmap,
# N_TAP the number of frames from the scanner address that reached the kernel via dtap0.
#
# Requires root, nmap, python3. Run: sudo tests/e2e_netns.sh [results directory]
set -uo pipefail

BIN=${BIN:-$(dirname "$0")/../build/scan_prefilter}
OUT=${1:-e2e_out}
PORTS=${PORTS:-1-1024,8080}
NMAP="nmap -n -Pn -T4 --max-retries 1 -e wire0"
mkdir -p "$OUT"
SNIFF=""
TAPJSON=""

cleanup() {
	[ -n "$SNIFF" ] && kill "$SNIFF" 2>/dev/null
	pkill -INT -f "scan_prefilter.*file-prefix pfe2e" 2>/dev/null
	sleep 2
	for ns in dut scan; do
		ip netns pids $ns 2>/dev/null | xargs -r kill 2>/dev/null
		ip netns del $ns 2>/dev/null
	done
}
trap cleanup EXIT
cleanup
ip netns add dut
ip netns add scan
ip netns exec dut ip link set lo up
ip netns exec scan ip link set lo up

# Control-plane services in dut: SSH (22), BGP (179), a service on [::]:8080
cat >"$OUT/services.py" <<'PY'
import socket, threading
def serve(fam, addr, port):
    try:
        s = socket.socket(fam, socket.SOCK_STREAM)
    except OSError:  # kernel without IPv6: the same service on IPv4
        fam, addr = socket.AF_INET, "0.0.0.0"
        s = socket.socket(fam, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if fam == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.bind((addr, port)); s.listen(128)
    while True:
        c, _ = s.accept()
        threading.Thread(target=echo, args=(c,), daemon=True).start()
def echo(c):
    try:
        while True:
            d = c.recv(4096)
            if not d: break
            c.sendall(d)
    except OSError:
        pass
for fam, a, p in [(socket.AF_INET, "0.0.0.0", 22), (socket.AF_INET, "0.0.0.0", 179), (socket.AF_INET6, "::", 8080)]:
    threading.Thread(target=serve, args=(fam, a, p), daemon=True).start()
threading.Event().wait()
PY
ip netns exec dut python3 "$OUT/services.py" &
sleep 0.5

# Legitimate client: a long-lived session, echo every 0.2 s; records the longest gap
cat >"$OUT/client.py" <<'PY'
import socket, sys, time
src, dur, out = sys.argv[1], float(sys.argv[2]), sys.argv[3]
s = socket.create_connection(("10.99.0.1", 22), timeout=3, source_address=(src, 0))
ok = fail = 0; gap = 0.0; last = time.time(); end = time.time() + dur
while time.time() < end:
    try:
        s.sendall(b"ping\n"); d = s.recv(64)
        if d == b"ping\n":
            ok += 1; now = time.time(); gap = max(gap, now - last); last = now
        else:
            fail += 1
    except OSError:
        fail += 1
    time.sleep(0.2)
open(out, "w").write(f"{ok} {fail} {gap:.2f}\n")
PY

# Kernel-side counter: frames that reached the kernel via dtap0, per source address
cat >"$OUT/sniff.py" <<'PY'
import json, os, socket, sys, time
ifname, out = sys.argv[1], sys.argv[2]
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
s.setsockopt(socket.SOL_SOCKET, getattr(socket, "SO_RCVBUFFORCE", 33), 64 << 20)  # absorb nmap bursts without loss
s.bind((ifname, 0)); s.settimeout(0.2)
cnt = {}; last = 0.0
while True:
    try:
        d, a = s.recvfrom(65535)
        if a[2] != socket.PACKET_OUTGOING and len(d) >= 34 and d[12:14] == b"\x08\x00":
            src = socket.inet_ntoa(d[26:30]); cnt[src] = cnt.get(src, 0) + 1
    except socket.timeout:
        pass
    if time.time() - last > 0.2:
        with open(out + ".tmp", "w") as f: json.dump(cnt, f)
        os.replace(out + ".tmp", out); last = time.time()
PY

# Summary of one nmap run
cat >"$OUT/summary.py" <<'PY'
import json, re, sys, collections
gn, label, dur, args, txt, tapjson, src, before = sys.argv[1:9]
st = collections.Counter(); opened = []
try:
    g = open(gn).read()
except OSError:
    g = ""
m = re.search(r"Ports: ([^\t\n]*)", g)
if m:
    for p in filter(None, (x.strip() for x in m.group(1).split(","))):
        f = p.split("/")
        st[f[1]] += 1
        if f[1] == "open": opened.append(f[0])
ign = re.search(r"Ignored State: ([\w|]+) \((\d+)\)", g)
if ign: st[ign.group(1)] += int(ign.group(2))
sent = re.search(r"Raw packets sent: (\d+)", open(txt).read())
n_scan = int(sent.group(1)) if sent else 0
try:
    n_tap = json.load(open(tapjson)).get(src, 0) - int(before)
except (OSError, ValueError):
    n_tap = 0
eps = f"{n_tap / n_scan:.3f}" if n_scan else "-"
res = ", ".join(f"{k} {v}" for k, v in sorted(st.items())) + (f"; open {','.join(opened)}" if opened else "")
cfg = "B0" if label.startswith("b0") else "B4"
print(f"  {cfg:<4} {args:<52} {res:<38} {n_scan:>6} {n_tap:>6} {eps:>6} {dur:>4}")
PY

start_module() { # $1: label, then module options
	local label=$1 i
	shift
	ip netns exec dut "$BIN" --no-huge -m 256 --no-pci --file-prefix pfe2e \
		--vdev=net_tap0,iface=wire0 --lcores '0@0,1@1,2@0' --log-level=lib.eal:error -- \
		--stats-interval 1000 --stats-csv "$OUT/stats_$label.csv" \
		--event-log "$OUT/events_$label.csv" "$@" >"$OUT/module_$label.log" 2>&1 &
	for i in $(seq 100); do
		ip netns exec dut ip link show dtap0 >/dev/null 2>&1 &&
			ip netns exec dut ip link show wire0 >/dev/null 2>&1 && break
		sleep 0.1
	done
	ip netns exec dut ip link set wire0 netns scan
	ip netns exec scan ip link set wire0 up
	ip netns exec scan ip addr add 10.99.0.2/24 dev wire0
	for i in $(seq 10 30); do ip netns exec scan ip addr add 10.99.0.$i/24 dev wire0; done
	ip netns exec dut ip addr add 10.99.0.1/24 dev dtap0
	TAPJSON="$OUT/tap_$label.json"
	ip netns exec dut python3 "$OUT/sniff.py" dtap0 "$TAPJSON" &
	SNIFF=$!
	sleep 2
}

stop_module() {
	kill "$SNIFF" 2>/dev/null
	SNIFF=""
	pkill -INT -f "scan_prefilter.*file-prefix pfe2e"
	for i in $(seq 50); do pgrep -f "scan_prefilter.*file-prefix pfe2e" >/dev/null || break; sleep 0.2; done
}

tap_count() { # frames from address $1 that reached the kernel via dtap0 since module start
	python3 -c "import json,sys; print(json.load(open(sys.argv[1])).get(sys.argv[2],0))" "$TAPJSON" "$1" 2>/dev/null || echo 0
}

scan() { # $1: label, $2: source address, then nmap options
	local label=$1 src=$2 t0=$SECONDS before
	shift 2
	before=$(tap_count "$src")
	ip netns exec scan $NMAP -v -S "$src" "$@" 10.99.0.1 -oG "$OUT/nmap_$label.gnmap" >"$OUT/nmap_$label.txt" 2>&1
	sleep 1
	python3 "$OUT/summary.py" "$OUT/nmap_$label.gnmap" "$label" "$((SECONDS - t0))" "$*" \
		"$OUT/nmap_$label.txt" "$TAPJSON" "$src" "$before"
}

SLOW="-sS -p 20-30 --max-retries 0 --scan-delay 3s --max-scan-delay 3s"
printf "  %-4s %-52s %-38s %6s %6s %6s %4s\n" "" "nmap technique" "result" "N_scan" "N_TAP" "ε" "s"

echo "=== B0: exception path without prefilter (--bypass)"
start_module b0 --bypass
scan b0_sS 10.99.0.10 -sS -p "$PORTS"
scan b0_sN 10.99.0.11 -sN -p "$PORTS"
scan b0_sA 10.99.0.12 -sA -p "$PORTS"
scan b0_sM 10.99.0.13 -sM -p "$PORTS"
scan b0_slow 10.99.0.14 $SLOW
stop_module

echo "=== B4: prefilter"
start_module b4
ip netns exec scan python3 "$OUT/client.py" 10.99.0.2 170 "$OUT/client_b4.txt" &
CLIENT=$!
sleep 1
scan b4_sS 10.99.0.10 -sS -p "$PORTS"
scan b4_sN 10.99.0.11 -sN -p "$PORTS"
scan b4_sF 10.99.0.12 -sF -p "$PORTS"
scan b4_sX 10.99.0.13 -sX -p "$PORTS"
scan b4_sA 10.99.0.14 -sA -p "$PORTS"
scan b4_sW 10.99.0.15 -sW -p "$PORTS"
scan b4_sM 10.99.0.16 -sM -p "$PORTS"
scan b4_sSf 10.99.0.17 -sS -f -p "$PORTS"
scan b4_slow 10.99.0.18 $SLOW
scan b4_sS2 10.99.0.2 -sS -p "$PORTS"
# after 10.99.0.2 is blocked, a new session from it does not open, the existing one keeps working
if ip netns exec scan timeout 4 python3 -c "import socket; socket.create_connection(('10.99.0.1',22),timeout=3,source_address=('10.99.0.2',0))" 2>/dev/null; then
	echo "  new connection from blocked 10.99.0.2: established"
else
	echo "  new connection from blocked 10.99.0.2: not established (soft block)"
fi
ip netns exec scan timeout 4 python3 -c "import socket; socket.create_connection(('10.99.0.1',22),timeout=3,source_address=('10.99.0.30',0))" 2>/dev/null &&
	echo "  new connection from clean address 10.99.0.30: established"
wait $CLIENT
read -r ok fail gap <"$OUT/client_b4.txt"
echo "  existing session 10.99.0.2 → :22 during all scans: replies $ok, failures $fail, longest gap $gap s"
stop_module
sleep 1
echo "=== B4 block log"
cat "$OUT/events_b4.csv"
echo "=== B4 module summary"
sed -n '/=== totals ===/,$p' "$OUT/module_b4.log"
