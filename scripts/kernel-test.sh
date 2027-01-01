#!/usr/bin/env bash
# Run the kernel-behaviour suite on other Linux kernels than this machine's: Alpine's, each booted in
# QEMU for about a minute. They have the etf and fq qdiscs, so launch times are tested as well.
#
#   scripts/kernel-test.sh              # Linux 5.4, 5.15, 6.6 and the newest Alpine has
#   scripts/kernel-test.sh 3.19 edge    # the kernels of these Alpine releases
#
# Needs Docker, and QEMU for this machine's architecture.
set -euo pipefail
cd "$(dirname "$0")/.."

releases=("$@")
[[ $# -gt 0 ]] || releases=(3.12 3.15 3.19 latest)

arch=$(uname -m)
accel=tcg cpu=max
if [[ "$(uname -s)" == Darwin ]]; then accel=hvf cpu=host; elif [[ -w /dev/kvm ]]; then accel=kvm cpu=host; fi
case "$arch" in
    arm64 | aarch64) qemu=(qemu-system-aarch64 -M virt) console=ttyAMA0 target=aarch64-unknown-linux-musl ;;
    x86_64) qemu=(qemu-system-x86_64 -M q35) console=ttyS0 target=x86_64-unknown-linux-musl ;;
    *) echo "no kernel tests for $arch" >&2; exit 1 ;;
esac
command -v "${qemu[0]}" >/dev/null || { echo "${qemu[0]} is not installed" >&2; exit 1; }

out=$(mktemp -d "$PWD/target/kernel-test.XXXXXX")
trap 'rm -rf "$out"' EXIT

echo "==> building the tests for $target"
docker run --rm -v "$PWD":/src:ro -w /src -v "$out":/out \
    -v rawether-cargo:/usr/local/cargo/registry -v rawether-vm-target:/target -e CARGO_TARGET_DIR=/target \
    -e "CARGO_TARGET_$(tr 'a-z-' 'A-Z_' <<<"$target")_LINKER=rust-lld" rust:latest bash -euo pipefail -c '
        rustup -q target add "$1" 2>/dev/null
        for t in veth bpf_kernel drop_capabilities; do
            bin=$(cargo test -q --locked --no-run --target "$1" --test "$t" --message-format=json \
                | sed -n "s/.*\"executable\":\"\([^\"]*\)\".*/\1/p" | tail -1)
            cp "$bin" "/out/$t"
        done' - "$target"

# What the machine does after booting, as its only process.
cat > "$out/init" <<'INIT'
#!/bin/sh
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mkdir -p /proc /sys /dev /tmp
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev; mount -t tmpfs tmp /tmp
date -s "@$(sed 's/.*now=\([0-9]*\).*/\1/' /proc/cmdline)" >/dev/null
for m in af_packet veth sch_etf sch_fq; do modprobe "$m"; done
ip link set lo up
ip link add rawether0 type veth peer name rawether1
ip link set rawether0 up; ip link set rawether1 up
export RAWETHER_TEST_IFACE=rawether0 RAWETHER_TEST_PEER=rawether1 RAWETHER_REQUIRE_ETF=1
status=passed
for rx in frame block plain; do
    echo "==> veth suite, receive path: $rx"
    RAWETHER_RX=$rx /tests/veth --test-threads=1 || status=failed
done
echo "==> filters against the kernel"; /tests/bpf_kernel || status=failed
echo "==> capability drop"; /tests/drop_capabilities || status=failed
echo "kernel-test: $status"
poweroff -f
INIT
chmod +x "$out/init"

failed=0
for release in "${releases[@]}"; do
    docker run --rm -v "$out":/out "alpine:$release" sh -euc '
        apk add -q --no-cache linux-lts linux-firmware-none iproute2 kmod >/dev/null
        cp /boot/vmlinuz-lts /out/vmlinuz
        k=$(ls /lib/modules); echo "==> Linux $k"
        # Networking only: the rest makes the image ten times as large.
        find "/lib/modules/$k/kernel" -name "*.ko*" | grep -vE "/net/|/lib/" | xargs rm -f; depmod "$k"
        mkdir /tests; cp /out/veth /out/bpf_kernel /out/drop_capabilities /tests/; cp /out/init /init
        cd /; find . -xdev \( -path ./proc -o -path ./sys -o -path ./dev -o -path ./out -o -path ./boot \) -prune -o -print \
            | cpio -o -H newc 2>/dev/null | gzip -1 > /out/initrd'
    "${qemu[@]}" -accel "$accel" -cpu "$cpu" -smp 4 -m 2048 -nographic -no-reboot -nic none \
        -kernel "$out/vmlinuz" -initrd "$out/initrd" \
        -append "console=$console rdinit=/init quiet panic=1 now=$(date +%s)" </dev/null >"$out/log" 2>&1 &
    vm=$!
    # A machine that hangs is stopped after five minutes.
    for ((i = 0; i < 300; i++)); do kill -0 "$vm" 2>/dev/null || break; sleep 1; done
    kill "$vm" 2>/dev/null || true
    wait "$vm" 2>/dev/null || true
    if grep -q '^kernel-test: passed' "$out/log"; then
        grep -E '^(==> |test result)' "$out/log"
    else
        cat "$out/log"; echo "the suite failed on Alpine $release's kernel" >&2; failed=1
    fi
done
exit "$failed"
