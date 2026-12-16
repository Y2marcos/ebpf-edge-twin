#!/usr/bin/env bash
# Release tarballs for gateways and stores.
#
#   scripts/build-release.sh                 # aarch64 and x86_64
#   TARGETS=aarch64 scripts/build-release.sh
#
# aarch64 covers the Raspberry Pi CM4 (Cortex-A72) and the i.MX8M Plus
# (Cortex-A53): one generic ARMv8-A build runs on both. Binaries are linked
# with cargo-zigbuild against glibc 2.31, so they run on Raspberry Pi OS
# (bookworm, glibc 2.36), Debian 11+, Ubuntu 20.04+, and Yocto kirkstone or
# newer. Each tarball holds the agent, the store, the eBPF object built for
# that architecture, configuration and systemd units.
#
# Needs: cargo-zigbuild and zig (pip install ziglang cargo-zigbuild),
# rustup targets, nightly with rust-src and bpf-linker for the probes.
set -euo pipefail
cd "$(dirname "$0")/.."

TARGETS=${TARGETS:-"aarch64 x86_64"}
GLIBC=${GLIBC:-2.31}
VERSION=${VERSION:-$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)}
DIST=${DIST:-dist}
mkdir -p "$DIST"

for arch in $TARGETS; do
  triple="$arch-unknown-linux-gnu"
  rustup target add "$triple" >/dev/null
  echo "== $arch: agent and store"
  cargo zigbuild --release --locked --target "$triple.$GLIBC" -p edge-agent -p edge-store
  echo "== $arch: eBPF probes"
  EDGE_BPF_TARGET_ARCH=$arch scripts/build-probes.sh

  name="edge-twin-$VERSION-$arch-linux-gnu"
  stage="$DIST/$name"
  rm -rf "$stage"
  mkdir -p "$stage/bin" "$stage/lib/edge-agent" "$stage/etc/edge-agent" "$stage/etc/edge-twin" "$stage/systemd"
  cp "target/$triple/release/edge-agent" "target/$triple/release/edge-store" "target/$triple/release/edge-ota" "target/$triple/release/edge-auth" "$stage/bin/"
  cp probes/target/bpfel-unknown-none/release/edge-probes "$stage/lib/edge-agent/edge-probes"
  cp deploy/agent.toml "$stage/etc/edge-agent/agent.toml"
  cp deploy/twin/gateway.dbc deploy/twin/rules.json deploy/alerts.example.toml deploy/auth.example.toml "$stage/etc/edge-twin/"
  cp deploy/systemd/*.service "$stage/systemd/"
  cp deploy/kernel/bpf.config LICENSE "$stage/"
  cat > "$stage/INSTALL.txt" <<EOF
edge-twin $VERSION for $arch Linux (glibc $GLIBC or newer)

Gateway:
  install -m 755 bin/edge-agent /usr/bin/
  install -D -m 644 lib/edge-agent/edge-probes /usr/lib/edge-agent/edge-probes
  install -D -m 644 etc/edge-agent/agent.toml /etc/edge-agent/agent.toml   # then edit it
  install -m 644 systemd/edge-agent.service /etc/systemd/system/
  systemctl enable --now edge-agent

The kernel needs the options in bpf.config (BTF, BPF syscall and JIT, TC
classifiers, CAN). The eBPF object is built for $arch: syscall numbers and
pt_regs layout differ between architectures.

Store:
  install -m 755 bin/edge-store bin/edge-auth bin/edge-ota /usr/bin/
  install -m 644 systemd/edge-store.service /etc/systemd/system/

Sign-in for the web UI and API: create users with "edge-auth user <name>
--role operator", collect them in a file like etc/edge-twin/auth.example.toml
and start the store with --auth <file> (behind TLS: --tls-cert/--tls-key).
EOF
  tar -C "$DIST" -czf "$DIST/$name.tar.gz" "$name"
  rm -rf "$stage"
  echo "built $DIST/$name.tar.gz"
done
(cd "$DIST" && sha256sum ./*.tar.gz > SHA256SUMS && cat SHA256SUMS)
