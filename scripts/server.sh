#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
# Server of the two-machine testbed (Sec. 2.5). Hands the lab-network NIC to DPDK, starts scan_prefilter,
# brings up dtap0 with the server address, a service on port 179 (echo) and a counter of frames that reached the kernel via
# dtap0 (port 9999, for ε = N_TAP / N_scan). On Ctrl+C returns the NIC to the kernel.
#
#   sudo scripts/server.sh [-b] [-a] [-s IP/mask] <interface> [-- module options]
#     -b  configuration B0 (no prefilter)     -s  server address, default 10.99.0.1/24
#     -a  do not hand the NIC to DPDK, read it with the net_af_packet driver instead (if binding fails)
#   NIC driver: DRV=vfio-pci|uio_pci_generic (default vfio-pci with an IOMMU, otherwise uio_pci_generic).
#   Example: sudo scripts/server.sh enp0s8 -- --block 60
set -euo pipefail
cd "$(dirname "$0")/.."
B0='' AFP='' ADDR=10.99.0.1/24
while getopts "bas:h" o; do case $o in b) B0=1 ;; a) AFP=1 ;; s) ADDR=$OPTARG ;; *) sed -n 3,12p "$0"; exit 1 ;; esac; done
shift $((OPTIND - 1))
IF=${1:?"specify the lab-network interface (-h for help)"} && shift
[ "${1:-}" = -- ] && shift
die() { echo "server.sh: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run with sudo"
ip link show "$IF" >/dev/null 2>&1 || die "no interface $IF"
ip route show default | grep -qw "dev $IF" && die "the default route goes through $IF; a lab-network NIC is required"
for a in $(ss -Htn state established '( sport = :22 )' | awk '{sub(/:[0-9]+$/, "", $3); gsub(/[][]|::ffff:/, "", $3); print $3}'); do
	ip -o addr show dev "$IF" | grep -qwF "$a" && die "your SSH session goes through $IF; another NIC is required"
done
[ -x build/scan_prefilter ] || make build/scan_prefilter
OUT=results/server_$(date +%Y%m%d_%H%M%S)${B0:+_B0} && mkdir -p "$OUT"

# Cores: control, worker, exception. 2 MB hugepages (512 MB); without them, --no-huge.
N=$(nproc --all) # without --all, nproc does not count isolcpus cores
if ((N >= 4)); then CORES=(-l 1-3); elif ((N == 3)); then CORES=(-l 0-2); else CORES=(--lcores '0@0,1@1,2@0'); fi
HP=/sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages MEM=()
{ (($(cat $HP) >= 256)) || echo 256 >$HP; mkdir -p /dev/hugepages; mountpoint -q /dev/hugepages || mount -t hugetlbfs nodev /dev/hugepages; } 2>/dev/null || true
if (($(cat $HP 2>/dev/null || echo 0) < 128)) || ! mountpoint -q /dev/hugepages; then
	MEM=(--no-huge -m 1024) && echo "hugepages unavailable; the module will run with --no-huge"
fi

cleanup() {
	trap - EXIT INT TERM
	set +eu
	kill "$HELPER" 2>/dev/null
	[ -n "${MOD:-}" ] && kill -INT "$MOD" 2>/dev/null && wait "$MOD" 2>/dev/null
	if [ -n "$AFP" ]; then
		sysctl -qw "net.ipv4.conf.$IF.rp_filter=$RPF" "net.ipv4.conf.$IF.arp_ignore=$ARPI" "net.ipv6.conf.$IF.disable_ipv6=$V6" 2>/dev/null
		ethtool -K "$IF" $OFFL >/dev/null 2>&1
		while read -r a; do [ -n "$a" ] && ip addr add "$a" dev "$IF"; done <<<"$SAVED"
	elif [ -n "${PCI:-}" ]; then
		echo >"$DEV/driver_override"
		[ -e "$DEV/driver" ] && echo "$PCI" >"$DEV/driver/unbind"
		echo "$PCI" >/sys/bus/pci/drivers_probe && sleep 1
		ip link set "$IF" up 2>/dev/null && echo "NIC $PCI returned to driver $ORIG"
	fi
	echo "results: $OUT"
}
HELPER= && trap cleanup EXIT INT TERM

if [ -n "$AFP" ]; then
	# The kernel sees the NIC's frames alongside DPDK. To stop it answering them itself, the NIC's addresses are removed,
	# strict rp_filter drops IPv4 (the reverse route is via dtap0), and arp_ignore=8 disables ARP replies.
	# GRO and rx offloads are turned off: DPDK must get frames as they are on the wire, with full checksums.
	# The kernel reassembles fragments before the module (net_af_packet sets PACKET_FANOUT_FLAG_DEFRAG), so RFC 1858 does not apply here.
	RPF=$(sysctl -n "net.ipv4.conf.$IF.rp_filter") ARPI=$(sysctl -n "net.ipv4.conf.$IF.arp_ignore")
	V6=$(sysctl -n "net.ipv6.conf.$IF.disable_ipv6" 2>/dev/null || echo 0)
	OFFL=$(ethtool -k "$IF" 2>/dev/null | awk -F': ' '/^(rx-checksumming|generic-receive-offload):/ {
		print ($1 == "rx-checksumming" ? "rx" : "gro"), ($2 ~ /^on/ ? "on" : "off")}' | xargs)
	SAVED=$(ip -o addr show dev "$IF" scope global | awk '{print $4}')
	ip addr flush dev "$IF" scope global
	sysctl -qw "net.ipv4.conf.$IF.rp_filter=1" "net.ipv4.conf.$IF.arp_ignore=8"
	sysctl -qw "net.ipv6.conf.$IF.disable_ipv6=1" 2>/dev/null || true
	ethtool -K "$IF" rx off gro off >/dev/null 2>&1 || echo "warning: could not disable rx offload/GRO on $IF (ethtool)"
	ip link set "$IF" up
	EAL=(--no-pci "--vdev=net_af_packet0,iface=$IF")
else
	DEV=$(readlink -f "/sys/class/net/$IF/device" 2>/dev/null) || die "$IF is not a physical NIC; try -a"
	while [ "$(basename "$(readlink -f "$DEV/subsystem")")" != pci ]; do # with virtio-net it is a child device of virtioN
		DEV=$(dirname "$DEV") && [ "$DEV" != / ] || die "$IF is not a PCI device; try -a"
	done
	PCI=$(basename "$DEV") ORIG=$(basename "$(readlink -f "$DEV/driver")")
	[ -n "$(ls /sys/kernel/iommu_groups 2>/dev/null)" ] && DEF=vfio-pci || DEF=uio_pci_generic
	DRV=${DRV:-$DEF}
	modprobe "$DRV" || die "failed to load kernel module $DRV"
	[ "$DRV" = vfio-pci ] && [ "$DEF" != vfio-pci ] && echo 1 >/sys/module/vfio/parameters/enable_unsafe_noiommu_mode
	ip link set "$IF" down
	echo "$DRV" >"$DEV/driver_override" && echo "$PCI" >"$DEV/driver/unbind" && echo "$PCI" >/sys/bus/pci/drivers_probe
	[ "$(basename "$(readlink -f "$DEV/driver")")" = "$DRV" ] || die "failed to bind $PCI to $DRV (try -a)"
	echo "NIC $IF ($PCI) bound to $DRV"
	EAL=(-a "$PCI")
fi

./build/scan_prefilter "${CORES[@]}" "${MEM[@]}" --file-prefix pfsrv "${EAL[@]}" -- --stats-csv "$OUT/stats.csv" \
	--event-log "$OUT/events.csv" ${B0:+--bypass} "$@" > >(trap '' INT; exec tee "$OUT/module.log") 2>&1 &
MOD=$!
for _ in $(seq 100); do
	ip link show dtap0 >/dev/null 2>&1 && break
	kill -0 $MOD 2>/dev/null || die "the module did not start, see $OUT/module.log"
	sleep 0.1
done
ip addr add "$ADDR" dev dtap0

cat >"$OUT/helper.py" <<'PY'
import json, socket, sys, threading
tap, addr, cnt = sys.argv[1], sys.argv[2], {}
def sniff():  # IPv4 frames the kernel received via dtap0, per source address (N_TAP)
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    s.setsockopt(socket.SOL_SOCKET, 33, 64 << 20)  # SO_RCVBUFFORCE: absorb bursts without loss
    s.bind((tap, 0))
    while True:
        d, a = s.recvfrom(65535)
        if a[2] != socket.PACKET_OUTGOING and len(d) >= 34 and d[12:14] == b"\x08\x00":
            k = socket.inet_ntoa(d[26:30]); cnt[k] = cnt.get(k, 0) + 1
def echo(c):
    try:
        while (d := c.recv(4096)): c.sendall(d)
    except OSError: pass
def counter(c):
    c.recv(1024); c.sendall(b"HTTP/1.0 200 OK\r\n\r\n" + json.dumps(cnt).encode()); c.close()
def serve(port, fn):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((addr, port)); s.listen(128)
    while True: threading.Thread(target=fn, args=(s.accept()[0],), daemon=True).start()
threading.Thread(target=sniff, daemon=True).start()
threading.Thread(target=serve, args=(179, echo), daemon=True).start()
serve(9999, counter)
PY
python3 "$OUT/helper.py" dtap0 "${ADDR%/*}" &
HELPER=$!
echo -e "\n=== Server ready: ${ADDR%/*} on dtap0${B0:+ (B0)}; services 179 (echo), 9999 (counter). Stop: Ctrl+C"
echo "=== On the attacking machine: sudo scripts/attacker.sh <interface> ${ADDR%/*}"
wait $MOD
