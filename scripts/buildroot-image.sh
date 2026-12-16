#!/usr/bin/env bash
# Build the edge_twin_qemu_aarch64 Buildroot image with the agent compiled
# from this checkout (Buildroot's cargo infrastructure, host-rust 1.99).
#
#   PROBES=probes/target/bpfel-unknown-none/release/edge-probes scripts/buildroot-image.sh
#
# PROBES is the eBPF object built for aarch64 (EDGE_BPF_TARGET_ARCH=aarch64
# scripts/build-probes.sh). Buildroot is cloned into build/buildroot unless
# BUILDROOT points at a tree. The image ends up in build/br-aarch64/images;
# boot it with deploy/buildroot/board/qemu-aarch64/start-qemu.sh or test it
# with scripts/image-test.sh buildroot build/br-aarch64/images.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
BR_BRANCH=${BR_BRANCH:-2026.11.x}
BUILD=${BUILD:-$ROOT/build}
BUILDROOT=${BUILDROOT:-$BUILD/buildroot}
OUT=${OUT:-$BUILD/br-aarch64}
PROBES=$(realpath "${PROBES:?path to the aarch64 edge-probes object}")
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)

[ -d "$BUILDROOT" ] || git clone --depth 1 -b "$BR_BRANCH" https://gitlab.com/buildroot.org/buildroot.git "$BUILDROOT"

# The agent's source: this checkout, as the tarball the package would
# otherwise download from the GitHub release. Drop any earlier copy from the
# download cache, since every commit has the same file name.
SRC=$BUILD/br-src
mkdir -p "$SRC"
git archive --format=tar.gz --prefix="edge-agent-$VERSION/" -o "$SRC/edge-agent-$VERSION.tar.gz" HEAD
rm -rf "$BUILDROOT/dl/edge-agent"

# Boot-time test hook: inert unless the kernel command line has edgetest=.
OVERLAY=$BUILD/br-overlay
mkdir -p "$OVERLAY/etc/init.d"
install -m 0755 scripts/image-test-guest.sh "$OVERLAY/etc/init.d/S99edgetest"

make -C "$BUILDROOT" O="$OUT" BR2_EXTERNAL="$ROOT/deploy/buildroot" edge_twin_qemu_aarch64_defconfig
"$BUILDROOT/utils/config" --file "$OUT/.config" --set-str BR2_PACKAGE_EDGE_AGENT_PROBES_FILE "$PROBES"
"$BUILDROOT/utils/config" --file "$OUT/.config" --set-str BR2_ROOTFS_OVERLAY "$OVERLAY"
make -C "$BUILDROOT" O="$OUT" olddefconfig
make -C "$BUILDROOT" O="$OUT" EDGE_AGENT_SITE="file://$SRC"
ls -la "$OUT/images"
