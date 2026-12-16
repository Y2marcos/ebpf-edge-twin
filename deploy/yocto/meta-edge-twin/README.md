# meta-edge-twin

Yocto layer for the edge-twin gateway agent.

| Recipe | What it does |
|---|---|
| `edge-agent-bin` | Installs the release tarball built by CI (agent binary, eBPF object for the machine's architecture, configuration, systemd unit). No Rust toolchain needed. Fill in the two checksums from the release's `SHA256SUMS`. |
| `edge-agent` | Builds the agent from source with [meta-rust-bin](https://github.com/rust-embedded/meta-rust-bin) (Rust 1.98 or newer); the recipe is in `dynamic-layers/rust-bin-layer` and is only parsed when meta-rust-bin is in `bblayers.conf`. The eBPF object still comes from the release tarball, because it needs nightly Rust and bpf-linker. |
| `linux-%.bbappend` | Adds `edge-bpf.cfg` (the options from `deploy/kernel/bpf.config`) to kernels that take configuration fragments. |

```
bitbake-layers add-layer ../meta-edge-twin
# local.conf
IMAGE_INSTALL:append = " edge-agent-bin"
```

Raspberry Pi CM4 (`meta-raspberrypi`, `MACHINE = "raspberrypi4-64"`) and i.MX8M Plus (`meta-imx` / `meta-freescale`, `MACHINE = "imx8mp-lpddr4-evk"`) are both aarch64 and use the same tarball.

These recipes follow the documented BitBake syntax but have not been run through a full Yocto build yet.
