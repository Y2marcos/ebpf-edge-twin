#!/usr/bin/env bash
# Build the eBPF object (probes/target/bpfel-unknown-none/release/edge-probes).
#
# Needs: rustup nightly with rust-src, and bpf-linker on PATH
#   rustup toolchain install nightly --component rust-src
#   cargo install bpf-linker   (or a release tarball from github.com/aya-rs/bpf-linker)
#
# Cross-building for an aarch64 gateway on an x86_64 host: the probe object is
# the same BPF bytecode, only pt_regs offsets and syscall numbers differ, so set
#   EDGE_BPF_TARGET_ARCH=aarch64 scripts/build-probes.sh
set -euo pipefail
cd "$(dirname "$0")/../probes"
cargo +nightly build --release "$@"
obj=target/bpfel-unknown-none/release/edge-probes
echo "built $obj ($(stat -c %s "$obj") bytes)"
