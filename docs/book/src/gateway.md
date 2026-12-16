# Running on a real gateway

**1. Kernel.** Merge `deploy/kernel/bpf.config` into the board's kernel configuration. The important options are `CONFIG_BPF_SYSCALL`, `CONFIG_BPF_JIT` (needed on ARM64 for near-native probe speed), `CONFIG_DEBUG_INFO_BTF` (provides `/sys/kernel/btf/vmlinux`), `CONFIG_NET_CLS_BPF` and `CONFIG_CAN_VCAN`. Minimum kernel version is 5.17.

**2. Build the probes** (on the build host, not the gateway):

```sh
rustup toolchain install nightly --component rust-src
cargo install bpf-linker            # or unpack a release tarball from github.com/aya-rs/bpf-linker
scripts/build-probes.sh             # -> probes/target/bpfel-unknown-none/release/edge-probes
EDGE_BPF_TARGET_ARCH=aarch64 scripts/build-probes.sh   # for an arm64 gateway
```

**3. Build the agent** for the gateway: `scripts/build-release.sh` (see [Release builds](release.md)) produces a tarball with the agent, the store and the probe object for the target, or download one from the repository's releases.

**4. Install** `edge-agent` to `/usr/bin`, the probe object to `/usr/lib/edge-agent/edge-probes`, `deploy/agent.toml` to `/etc/edge-agent/agent.toml` (set `gateway_id`, `store_url`, the token, interfaces and policies), and `deploy/systemd/edge-agent.service`.

**5. Try it on `vcan0` first.** `scripts/kernel-test.sh` is the automated version of this (it is what CI runs):

```sh
sudo scripts/vcan-setup.sh vcan0
sudo ./target/release/edge-agent -c deploy/agent.toml --can vcan0 --store-url ws://<store>:7070/ingest
scripts/can-traffic.sh vcan0 10000      # about 10,000 frames/s with can-utils
```

**6. Pick the transport** with the scheme of `store_url`:

| `store_url` | Transport | Use it for |
|---|---|---|
| `ws://host:7070/ingest` | WebSocket over TCP | Trusted networks, development |
| `wss://host:7070/ingest` | WebSocket over TLS | Ethernet or Wi-Fi backhaul over untrusted networks |
| `mqttsn://host:1884` | MQTT-SN over UDP | Lossy cellular links (LTE, NB-IoT) where TCP stalls; batches are sized to one datagram (`uplink.mqttsn_max_datagram`, default 1,400 bytes) |
| `mqttsn+dtls://host:1885` | MQTT-SN inside DTLS 1.2 | The same links when the traffic must not be readable; needs an uplink token (the DTLS key is derived from it) |

**7. Impair the network** to test partition tolerance: `sudo scripts/netem.sh eth0 partition`, then `sudo scripts/netem.sh eth0 clear`.

`edge-agent --list-drop-reasons` prints the running kernel's `enum skb_drop_reason`, which is how to read the numeric reasons in the UI (the numbering differs between kernel versions).
