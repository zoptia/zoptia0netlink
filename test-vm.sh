#!/usr/bin/env bash
# Run the whole test suite, including the tests that need root, as root inside
# a throwaway QEMU virtual machine. Nothing on the host network is touched.
#
# Usage: ./test-vm.sh [debug|safe]
#
# The VM boots the host's kernel version with an initramfs holding the test
# binary, busybox and the kernel modules the tests need.
#
# Environment:
#   KERNEL   kernel image to boot (default: /boot/vmlinuz-$(uname -r); when
#            that is not readable, the matching Ubuntu/Debian kernel package
#            is downloaded with apt-get and unpacked, without installing it)
#   MODULES  module directory of that kernel, named <root>/lib/modules/<version>
#            (default: /lib/modules/$(uname -r))
#   TIMEOUT  seconds before the VM is killed (default: 600)
#   TESTS    root source file of the tests to run (default: src/tests.zig),
#            for example TESTS=src/tests_qdisc.zig
#   EXTRA_MODULES  further kernel modules to load, space separated
#   TEST_VM_DIR    work directory (default: .zig-cache/test-vm); give each
#                  concurrent run its own
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"

MODE="${1:-debug}"
case "$MODE" in
    debug) ZIG_OPT=() ;;
    safe) ZIG_OPT=(-OReleaseSafe) ;;
    *) echo "Usage: $0 [debug|safe]" >&2; exit 2 ;;
esac

KVER="$(uname -r)"
MODULES="${MODULES:-/lib/modules/$KVER}"
TIMEOUT="${TIMEOUT:-600}"
TESTS="${TESTS:-src/tests.zig}"
WORK="${TEST_VM_DIR:-$SCRIPT_DIR/.zig-cache/test-vm}"
ROOT="$WORK/root"

die() { echo "test-vm: $*" >&2; exit 2; }

for tool in zig qemu-system-x86_64 busybox cpio gzip modprobe; do
    command -v "$tool" >/dev/null || [ -x "/sbin/$tool" ] || die "missing required tool: $tool"
done
MODPROBE="$(command -v modprobe || echo /sbin/modprobe)"
BUSYBOX="$(command -v busybox)"
# The initramfs has no shared libraries.
if command -v ldd >/dev/null && ldd "$BUSYBOX" >/dev/null 2>&1; then
    die "busybox must be statically linked (on Debian/Ubuntu: busybox-static)"
fi
[ "$(uname -m)" = x86_64 ] || die "only x86_64 hosts are supported"
[ -d "$MODULES" ] || die "no kernel modules in $MODULES"
# modprobe takes the root and the version separately.
MODULES="$(cd "$MODULES" && pwd)"
MOD_VER="$(basename "$MODULES")"
case "$MODULES" in
    */lib/modules/"$MOD_VER") MOD_ROOT="${MODULES%/lib/modules/"$MOD_VER"}" ;;
    *) die "MODULES must have the form <root>/lib/modules/<version>" ;;
esac

mkdir -p "$WORK"

# --- Kernel image -----------------------------------------------------------
if [ -z "${KERNEL:-}" ]; then
    if [ -r "/boot/vmlinuz-$KVER" ]; then
        KERNEL="/boot/vmlinuz-$KVER"
    else
        KERNEL="$WORK/vmlinuz-$KVER"
        if [ ! -r "$KERNEL" ]; then
            command -v apt-get >/dev/null && command -v dpkg-deb >/dev/null ||
                die "/boot/vmlinuz-$KVER is not readable; set KERNEL to a readable kernel image"
            echo "test-vm: /boot/vmlinuz-$KVER is not readable, downloading linux-image-$KVER"
            rm -rf "$WORK/deb" && mkdir -p "$WORK/deb"
            (cd "$WORK/deb" && apt-get download "linux-image-$KVER" >/dev/null) ||
                die "could not download linux-image-$KVER; set KERNEL to a readable kernel image"
            dpkg-deb -x "$WORK"/deb/*.deb "$WORK/deb/x"
            cp "$WORK/deb/x/boot/vmlinuz-$KVER" "$KERNEL"
            rm -rf "$WORK/deb"
        fi
    fi
fi
[ -r "$KERNEL" ] || die "kernel image $KERNEL is not readable"

# --- Initramfs --------------------------------------------------------------
rm -rf "$ROOT"
mkdir -p "$ROOT"/{bin,proc,sys,dev,mods,tmp}
cp "$BUSYBOX" "$ROOT/bin/busybox"

echo "test-vm: building tests ($MODE)"
zig test "$TESTS" "${ZIG_OPT[@]}" --test-no-exec -femit-bin="$ROOT/bin/tests"

# Link types, netfilter subsystems, and every qdisc, classifier, action and
# ipset type the kernel ships. Modules that do not exist (or are built in)
# are skipped.
MODS="dummy veth ifb bridge 8021q vxlan macvlan macvtap ipvlan bonding geneve
ip_gre ip6_gre ipip ip6_tunnel sit ip_vti vrf wireguard netkit tun
fou fou6 gtp netdevsim bareudp hsr ip6_vti ipvtap nlmon br_netfilter
rdma_rxe siw vdpa vdpa_sim vdpa_sim_net virtio_vdpa
inet_diag tcp_diag udp_diag unix_diag xsk_diag raw_diag tcp_bbr cn
mpls_router mpls_iptunnel
xfrm_user xfrm_algo esp4 esp6 ah4 ah6 ipcomp ipcomp6 xfrm_ipcomp xfrm_interface
authenc authencesn echainiv xfrm4_tunnel xfrm6_tunnel tunnel4 tunnel6 deflate
nfnetlink nf_conntrack nf_conntrack_netlink ip_set ${EXTRA_MODULES:-}"
for dir in net/sched net/netfilter/ipset; do
    for f in "$MODULES/kernel/$dir"/*.ko*; do
        [ -e "$f" ] || continue
        b="$(basename "$f")"
        MODS="$MODS ${b%%.ko*}"
    done
done

# Copy each module and its dependencies, uncompressed, in load order.
: >"$ROOT/mods/order"
for m in $MODS; do
    "$MODPROBE" -d "${MOD_ROOT:-/}" -S "$MOD_VER" --show-depends "$m" 2>/dev/null | while read -r kind path _; do
        [ "$kind" = insmod ] || continue
        b="$(basename "$path")"
        b="${b%.zst}"; b="${b%.xz}"; b="${b%.gz}"
        [ -f "$ROOT/mods/$b" ] && continue
        case "$path" in
            *.zst) zstd -dqc "$path" >"$ROOT/mods/$b" ;;
            *.xz) xz -dc "$path" >"$ROOT/mods/$b" ;;
            *.gz) gzip -dc "$path" >"$ROOT/mods/$b" ;;
            *) cp "$path" "$ROOT/mods/$b" ;;
        esac
        echo "$b" >>"$ROOT/mods/order"
    done || true # modprobe fails for a module this kernel does not have
done

cat >"$ROOT/init" <<'INIT'
#!/bin/busybox sh
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sys /sys
/bin/busybox mount -t devtmpfs dev /dev
/bin/busybox mkdir -p /dev/net
[ -e /dev/net/tun ] || /bin/busybox mknod /dev/net/tun c 10 200
while read -r m; do /bin/busybox insmod "/mods/$m" 2>/dev/null; done </mods/order
/bin/busybox ip link set lo up
echo "=== TESTS START ==="
/bin/tests 2>&1
echo "=== TESTS EXIT $? ==="
/bin/busybox poweroff -f
INIT
chmod +x "$ROOT/init"
(cd "$ROOT" && find . | cpio -o -H newc 2>/dev/null | gzip -1 >"$WORK/initrd.gz")

# --- Run --------------------------------------------------------------------
if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
    ACCEL=(-enable-kvm -cpu host)
else
    echo "test-vm: /dev/kvm is not accessible, falling back to slow emulation"
    ACCEL=(-cpu max)
fi

LOG="$WORK/run.log"
echo "test-vm: booting $(basename "$KERNEL") with $(wc -l <"$ROOT/mods/order") modules"
timeout "$TIMEOUT" qemu-system-x86_64 "${ACCEL[@]}" -m 2G -smp 2 \
    -display none -serial stdio -monitor none -no-reboot \
    -kernel "$KERNEL" -initrd "$WORK/initrd.gz" \
    -append "console=ttyS0 quiet loglevel=3 panic=-1" </dev/null >"$LOG" 2>&1 || true

tr -d '\r' <"$LOG" | sed -n '/^=== TESTS START ===$/,/^=== TESTS EXIT /p' |
    grep -av '\.\.\.OK$' || true

status="$(tr -d '\r' <"$LOG" | sed -n 's/^=== TESTS EXIT \([0-9]*\) ===$/\1/p' | tail -n 1)"
if [ -z "$status" ]; then
    echo "test-vm: the VM did not finish the tests; full log: $LOG" >&2
    exit 2
fi
[ "$status" -eq 0 ] || echo "test-vm: full log: $LOG" >&2
exit "$status"
