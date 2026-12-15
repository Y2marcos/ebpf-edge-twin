# Buildroot external tree for edge-twin

```
make BR2_EXTERNAL=/path/to/ebpf-edge-twin/deploy/buildroot raspberrypicm4io_64_defconfig
make menuconfig     # External options -> edge-agent
```

and add `$(BR2_EXTERNAL_EDGE_TWIN_PATH)/board/linux-bpf.fragment` to `BR2_LINUX_KERNEL_CONFIG_FRAGMENT_FILES` (BTF also needs `BR2_LINUX_KERNEL_NEEDS_HOST_PAHOLE=y`).

The package builds the agent from source with Buildroot's cargo infrastructure (host-rust 1.98 or newer), and installs the eBPF object from the release tarball of the same version, because the probes need nightly Rust and bpf-linker. For i.MX8M Plus use `imx8mpevk_defconfig`.

Fill in `edge-agent.hash` after the first download. This tree follows Buildroot's package conventions but has not been run through a full Buildroot build yet.
