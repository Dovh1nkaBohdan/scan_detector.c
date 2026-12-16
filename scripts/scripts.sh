#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
# Brings scan_prefilter up on a physical NIC in the background and restores the system afterwards.
#
#   sudo scripts/prefilter.sh up [-A address/mask]... [-m MB] [-d driver] [-l cores] [-t TAP] [-f]
#                                <interface|PCI> [-- module options]
#   sudo scripts/prefilter.sh status
#   sudo scripts/prefilter.sh down
#
# up allocates hugepages on the NIC's NUMA node, hands the NIC to a DPDK driver, creates a persistent TAP,
# moves the NIC's addresses and routes onto it and starts the module. The log, stats.csv and events.csv
# go to /var/log/scan_prefilter/<time>/. down stops the module and puts everything back.
#   -A  address for the TAP, may be repeated; default: the addresses the NIC had
#   -m  hugepage memory in MB (2 MB pages), default 1024
#   -d  vfio-pci or uio_pci_generic; default vfio-pci, or uio_pci_generic without an IOMMU
#   -l  EAL cores (control, worker, exception), default 1-3
#   -t  TAP name, default dtap0
#   -f  do not stop if the default route or an SSH session goes through the NIC
set -euo pipefail
cd "$(dirname "$0")/.."

STATE=/run/scan_prefilter.state
PREFIX=scan_prefilter
TAP=dtap0

die() { echo "prefilter.sh: $*" >&2; exit 1; }
usage() { awk 'NR > 2 && /^#/ { sub(/^# ?/, ""); print; next } NR > 2 { exit }' "$0"; }

# State is written right after each system change: down and the rollback after a failure read it
state() { for v; do printf '%s=%q\n' "$v" "${!v}" >>"$STATE"; done; }

pci_of() { # with virtio-net the net device is a child of virtioN, so walk up to the PCI device
	local d
	[ -e "/sys/class/net/$1/device" ] || return 1
	d=$(readlink -f "/sys/class/net/$1/device")
	while [ "$(basename "$(readlink -f "$d/subsystem")")" != pci ]; do
		d=$(dirname "$d")
		[ "$d" != / ] || return 1
	done
	basename "$d"
}

netdev_of() {
	local n
	for n in "/sys/bus/pci/devices/$1"/net/* "/sys/bus/pci/devices/$1"/virtio*/net/*; do
		if [ -e "$n" ]; then basename "$n"; return; fi
	done
}

driver_of() {
	if [ -e "/sys/bus/pci/devices/$1/driver" ]; then basename "$(readlink -f "/sys/bus/pci/devices/$1/driver")"; fi
}

module_alive() { [ -n "${PID:-}" ] && grep -qa scan_prefilter "/proc/$PID/cmdline" 2>/dev/null; }

# Routes the kernel will not recreate by itself: static and DHCP ones. Connected and RA routes come back with the addresses.
routes_of() {
	local f
	for f in 4 6; do ip -$f route show dev "$1" | sed -E "/proto (kernel|ra)/d; s/ linkdown//; s/^/-$f /"; done
}

# without brd + an IPv4 address gets no broadcast; iproute2 does not accept brd for IPv6
add_addr() {
	case $1 in
	*:*) ip addr add "$1" dev "$2" ;;
	*) ip addr add "$1" brd + dev "$2" ;;
	esac
}

add_routes() {
	local fam r
	while read -r fam r; do
		[ -z "$r" ] || ip "$fam" route add $r dev "$1" 2>/dev/null || echo "warning: route not moved to $1: $r" >&2
	done <<<"${ROUTES:-}"
}

teardown() {
	trap - EXIT
	set +eu
	if module_alive; then
		kill -TERM "$PID"
		for _ in $(seq 100); do module_alive || break; sleep 0.1; done
		module_alive && kill -KILL "$PID" && sleep 0.5
	fi
	# after a crash EAL leaves page files behind and the memory is not returned to the system
	rm -f /dev/hugepages/"$PREFIX"map_*
	[ -n "${TAP_NEW:-}" ] && ip tuntap del dev "$TAP" mode tap

	if [ -n "${BOUND_DRV:-}" ]; then
		local dev=/sys/bus/pci/devices/$PCI
		echo >"$dev/driver_override"
		[ -e "$dev/driver" ] && echo "$PCI" >"$dev/driver/unbind"
		echo "$PCI" >/sys/bus/pci/drivers_probe
		[ -n "${NOIOMMU:-}" ] && echo 0 >/sys/module/vfio/parameters/enable_unsafe_noiommu_mode
		# udev renames the interface with a delay
		for _ in $(seq 50); do [ -n "$IF" ] && [ -e "/sys/class/net/$IF" ] && break; sleep 0.1; done
		[ -n "$IF" ] && [ -e "/sys/class/net/$IF" ] || IF=$(netdev_of "$PCI")
		echo "NIC $PCI returned to driver $(driver_of "$PCI")${IF:+, interface $IF}"
	fi
	if [ -n "${IF:-}" ] && [ -e "/sys/class/net/$IF" ] && [ -n "${BOUND_DRV:-}${FLUSHED:-}" ]; then
		ip link set "$IF" up
		while read -r a; do [ -z "$a" ] || add_addr "$a" "$IF" 2>/dev/null; done <<<"${ADDRS:-}"
		add_routes "$IF"
	fi

	[ -n "${HP_PREV:-}" ] && echo "$HP_PREV" >"$HP_FILE"
	[ -n "${HP_MOUNTED:-}" ] && umount /dev/hugepages
	rm -f "$STATE"
}

cmd_up() {
	local o drv='' cores='' force='' node have pages a mb=1024 addrs=() eal_cores
	while getopts "A:m:d:l:t:fh" o; do
		case $o in
		A) addrs+=("$OPTARG") ;;
		m) mb=$OPTARG ;;
		d) drv=$OPTARG ;;
		l) cores=$OPTARG ;;
		t) TAP=$OPTARG ;;
		f) force=1 ;;
		h) usage; exit 0 ;;
		*) usage; exit 1 ;;
		esac
	done
	shift $((OPTIND - 1))
	(($#)) || die "specify the interface or the NIC's PCI address (-h for help)"
	local target=$1
	shift
	[ "${1:-}" = -- ] && shift
	[[ $mb =~ ^[0-9]+$ ]] && ((mb >= 2)) || die "-m: a number of megabytes is required"
	[ -e "$STATE" ] && die "the system is already up ($STATE); first run: $0 down"

	if [[ $target =~ ^([0-9a-fA-F]{4}:)?[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]$ ]]; then
		PCI=${target,,}
		[[ $PCI == ????:* ]] || PCI=0000:$PCI
		[ -e "/sys/bus/pci/devices/$PCI" ] || die "no PCI device $PCI"
		IF=$(netdev_of "$PCI")
	else
		IF=$target
		[ -e "/sys/class/net/$IF" ] || die "no interface $IF"
		PCI=$(pci_of "$IF") || die "$IF is not a PCI NIC"
	fi
	if [ -n "$IF" ] && [ -z "$force" ]; then
		{ ip route show default; ip -6 route show default; } | grep -qw "dev $IF" &&
			die "the default route goes through $IF; use another NIC or add -f"
		for a in $(ss -Htn state established '( sport = :22 )' | awk '{sub(/:[0-9]+$/, "", $3); gsub(/[][]|::ffff:/, "", $3); print $3}'); do
			ip -o addr show dev "$IF" | grep -qwF "$a" && die "your SSH session goes through $IF; use another NIC or add -f"
		done
	fi
	[ -e "/sys/class/net/$TAP" ] && [ ! -e "/sys/class/net/$TAP/tun_flags" ] && die "$TAP already exists and is not a TAP"
	[ -x build/scan_prefilter ] || make build/scan_prefilter

	if [ -n "$cores" ]; then
		eal_cores=(-l "$cores")
	elif (($(nproc --all) >= 4)); then
		eal_cores=(-l 1-3)
	elif (($(nproc --all) == 3)); then
		eal_cores=(-l 0-2)
	else # two CPUs: the exception core shares a CPU with control
		eal_cores=(--lcores '0@0,1@1,2@0')
	fi

	: >"$STATE"
	trap '[ -n "${UP_OK:-}" ] || { teardown; echo "prefilter.sh: changes rolled back" >&2; }' EXIT
	trap 'exit 130' INT TERM HUP
	state PCI IF TAP

	# hugepages come from the NIC's node: the module places the mbuf pool and tables there too
	pages=$(((mb + 1) / 2))
	node=$(cat "/sys/bus/pci/devices/$PCI/numa_node" 2>/dev/null || echo -1)
	HP_FILE=/sys/devices/system/node/node$node/hugepages/hugepages-2048kB/nr_hugepages
	[ -e "$HP_FILE" ] || HP_FILE=/sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages node=''
	have=$(<"$HP_FILE")
	if ((have < pages)); then
		HP_PREV=$have
		state HP_FILE HP_PREV
		echo "$pages" >"$HP_FILE"
		have=$(<"$HP_FILE")
		((have >= pages)) || die "only $((have * 2)) MB of hugepages allocated out of $mb: memory is fragmented, reduce -m or set hugepages on the kernel command line"
	fi
	if ! mountpoint -q /dev/hugepages; then
		mkdir -p /dev/hugepages
		mount -t hugetlbfs nodev /dev/hugepages
		HP_MOUNTED=1
		state HP_MOUNTED
	fi
	echo "hugepages: $((have * 2)) MB${node:+ on NUMA node $node}"

	if [ -n "$IF" ]; then
		ADDRS=$(ip -o addr show dev "$IF" scope global | awk '{print $4}')
		ROUTES=$(routes_of "$IF")
		state ADDRS ROUTES
	fi
	((${#addrs[@]})) || mapfile -t addrs <<<"${ADDRS:-}"

	local orig dev=/sys/bus/pci/devices/$PCI
	orig=$(driver_of "$PCI")
	case $orig in
	vfio-pci | uio_pci_generic | igb_uio)
		echo "NIC $PCI is already bound to $orig"
		;;
	mlx4_core | mlx5_core)
		# The mlx PMD runs on top of the kernel driver, so no rebinding is needed. But the NIC's addresses
		# must be removed, or the kernel will answer on them directly, bypassing the prefilter.
		[ -n "$IF" ] || die "NIC $PCI has no network interface"
		FLUSHED=1
		state FLUSHED
		ip addr flush dev "$IF" scope global
		ip link set "$IF" up
		echo "NIC $IF ($PCI, $orig): bifurcated driver, stays with the kernel"
		;;
	*)
		if [ -z "$drv" ]; then
			if [ -n "$(ls /sys/kernel/iommu_groups)" ]; then
				drv=vfio-pci
			elif grep -qs '\[\(integrity\|confidentiality\)\]' /sys/kernel/security/lockdown; then
				# lockdown forbids writes to PCI config space via sysfs, and uio does not work without them
				die "the kernel is in lockdown mode (Secure Boot), so uio_pci_generic will not work, and the IOMMU is off. Enable VT-d in the BIOS and intel_iommu=on on the kernel command line, or disable Secure Boot; you can also try -d vfio-pci (no-IOMMU mode)"
			else
				drv=uio_pci_generic
			fi
		fi
		modprobe "$drv" || die "failed to load kernel module $drv"
		if [ "$drv" = vfio-pci ] && [ -z "$(ls /sys/kernel/iommu_groups)" ] &&
			[ "$(cat /sys/module/vfio/parameters/enable_unsafe_noiommu_mode 2>/dev/null)" = N ]; then
			NOIOMMU=1
			state NOIOMMU
			echo 1 >/sys/module/vfio/parameters/enable_unsafe_noiommu_mode
		fi
		BOUND_DRV=$drv
		state BOUND_DRV
		[ -z "$IF" ] || ip link set "$IF" down
		echo "$drv" >"$dev/driver_override"
		[ -z "$orig" ] || echo "$PCI" >"$dev/driver/unbind"
		echo "$PCI" >/sys/bus/pci/drivers_probe
		[ "$(driver_of "$PCI")" = "$drv" ] || die "failed to bind $PCI to $drv, see dmesg"
		echo "NIC ${IF:+$IF }($PCI) bound to $drv"
		;;
	esac

	# A persistent TAP survives module restarts together with its addresses. The module attaches to it
	# via TUNSETIFF and sets the port MAC and MTU itself.
	if [ ! -e "/sys/class/net/$TAP" ]; then
		ip tuntap add dev "$TAP" mode tap
		TAP_NEW=1
		state TAP_NEW
	fi
	ip link set "$TAP" up
	for a in "${addrs[@]}"; do [ -z "$a" ] || add_addr "$a" "$TAP"; done

	LOG=/var/log/scan_prefilter/$(date +%Y%m%d_%H%M%S)
	mkdir -p "$LOG"
	setsid ./build/scan_prefilter "${eal_cores[@]}" --file-prefix "$PREFIX" -a "$PCI" -- --tap "$TAP" \
		--stats-csv "$LOG/stats.csv" --event-log "$LOG/events.csv" "$@" >"$LOG/module.log" 2>&1 </dev/null &
	PID=$!
	state LOG PID
	for _ in $(seq 300); do
		grep -q '^\[run\]' "$LOG/module.log" && break
		module_alive || { tail -n 15 "$LOG/module.log" >&2; die "the module exited during start-up, log: $LOG/module.log"; }
		sleep 0.1
	done
	grep -q '^\[run\]' "$LOG/module.log" || die "the module did not start within 30 s, log: $LOG/module.log"
	add_routes "$TAP"

	UP_OK=1
	echo "scan_prefilter is running, PID $PID"
	ip -br addr show dev "$TAP"
	[ -n "$(ip -o -4 addr show dev "$TAP")" ] || echo "warning: $TAP has no IPv4 address; add one: ip addr add <address/mask> dev $TAP"
	echo "log: $LOG/module.log; state: sudo $0 status; stop: sudo $0 down"
}

cmd_status() {
	[ -e "$STATE" ] || { echo "the system is not up"; return; }
	. "$STATE"
	if module_alive; then echo "module: running, PID $PID"; else echo "module: not running"; fi
	echo "NIC: $PCI, driver $(driver_of "$PCI")"
	ip -br addr show dev "$TAP" 2>/dev/null || echo "$TAP: absent"
	grep -E '^HugePages_(Total|Free)' /proc/meminfo | xargs
	[ -f "${LOG:-}/module.log" ] || return 0
	grep -E '^\[(stats|block)\]' "$LOG/module.log" | tail -n 3 || true
	echo "log: $LOG/module.log"
}

case ${1:-} in -h | --help | '') usage; exit 0 ;; esac
[ "$(id -u)" = 0 ] || die "run with sudo"
case $1 in
up) shift; cmd_up "$@" ;;
status) cmd_status ;;
down)
	[ -e "$STATE" ] || die "the system is not up: no $STATE"
	. "$STATE"
	teardown
	echo "the system is restored${LOG:+, log: $LOG/module.log}"
	;;
*) usage; exit 1 ;;
esac
