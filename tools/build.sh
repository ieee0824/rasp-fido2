#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
profile=${1:-es256}
mode=${2:-usb}
case "$profile" in
  es256) features="" ;;
  ml-dsa-44) features="pq" ;;
  *) echo 'Expected es256 or ml-dsa-44' >&2; exit 2 ;;
esac
case "$mode" in
  usb) dir="dist/$profile"; image=kernel.img ;;
  touch) dir="dist/touch-$profile"; image=kernel.img; features="${features:+$features,}touch" ;;
  sd) dir="dist/sd-$profile"; image=kernel.img; features="${features:+$features,}touch,persist" ;;
  otp|otp-migrate) dir="dist/$mode-$profile"; image=kernel.img; features="${features:+$features,}$mode" ;;
  qemu-otp|qemu-otp-migrate) dir="target/$mode"; image="$profile.img"; features="${features:+$features,}qemu-test,${mode#qemu-}" ;;
  qemu-wrong-otp|qemu-empty-otp) dir="target/$mode"; image="$profile.img"; features="${features:+$features,}$mode" ;;
  bound) dir="dist/bound-$profile"; image=kernel.img; features="${features:+$features,}bound" ;;
  qemu-bound) dir="target/qemu-bound"; image="$profile.img"; features="${features:+$features,}qemu-test,bound" ;;
  qemu-other) dir="target/qemu-other"; image="$profile.img"; features="${features:+$features,}qemu-other" ;;
  qemu-sd) dir="target/qemu-sd"; image="$profile.img"; features="${features:+$features,}qemu-test,touch,persist" ;;
  qemu-test) dir="target/qemu"; image="$profile.img"; features="${features:+$features,}qemu-test" ;;
  qemu-touch) dir="target/qemu-touch"; image="$profile.img"; features="${features:+$features,}qemu-test,touch" ;;
  *) echo 'Expected usb, touch, sd, bound, otp, otp-migrate, qemu-otp, qemu-otp-migrate, qemu-wrong-otp, qemu-empty-otp, qemu-bound, qemu-other, qemu-sd, qemu-test or qemu-touch' >&2; exit 2 ;;
esac
mkdir -p "$dir"
export CARGO_TARGET_DIR="$PWD/target/arm-$mode-$profile"
# Keep the test artifact and its automatic gesture out of the deployment folder.
cargo +nightly-2026-02-12 build --locked -Zbuild-std=core --release \
    --target armv6-none-eabi -p zero-w --features "$features"
elf="$CARGO_TARGET_DIR/armv6-none-eabi/release/zero-w"
"${OBJCOPY:-llvm-objcopy}" -O binary "$elf" "$dir/$image"
case "$mode" in usb|touch|sd|bound|otp|otp-migrate) cp firmware/config.txt "$dir/" ;; esac
wc -c "$dir/$image"
