#!/bin/sh
# Boot the edge_twin_qemu_aarch64 image. Extra kernel arguments go in
# KERNEL_ARGS (CI passes edgetest=<store> to run the boot-time test).
#   board/qemu-aarch64/start-qemu.sh output/images
IMAGES=${1:-output/images}
exec qemu-system-aarch64 -M virt -cpu cortex-a72 -smp 2 -m 1024 -nographic \
    -kernel "$IMAGES/Image" \
    -append "rootwait root=/dev/vda console=ttyAMA0 ${KERNEL_ARGS:-}" \
    -drive file="$IMAGES/rootfs.ext4",if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0 \
    -netdev user,id=eth0 -device virtio-net-device,netdev=eth0 \
    -no-reboot
