# Release builds, Yocto and Buildroot

```sh
pip install ziglang cargo-zigbuild          # once
scripts/build-release.sh                    # dist/edge-twin-<version>-{aarch64,x86_64}-linux-gnu.tar.gz + SHA256SUMS
TARGETS=aarch64 scripts/build-release.sh    # only the arm64 tarball
```

One generic ARMv8-A build covers the Raspberry Pi CM4 (Cortex-A72) and the i.MX8M Plus (Cortex-A53). The binaries are linked with `cargo zigbuild` against glibc 2.31, so they run on Raspberry Pi OS bookworm, Debian 11 and newer, Ubuntu 20.04 and newer, and Yocto kirkstone and newer, regardless of the build host's glibc. Each tarball holds `bin/edge-agent`, `bin/edge-store`, `lib/edge-agent/edge-probes` (the eBPF object built for that architecture, with its `pt_regs` layout and syscall numbers), the sample configuration, DBC and rules, the systemd units and the kernel config fragment.

The `.github/workflows/release.yml` release workflow builds both tarballs, runs the arm64 agent under `qemu-aarch64` against a store on the runner, verifies the checksums and publishes the files to GitHub Releases. Push a `v*` tag to publish automatically, or run **Actions -> Release -> Run workflow** for a selected ref and release tag.

**Yocto** (`deploy/yocto/meta-edge-twin`). `edge-agent-bin` installs the release tarball (no Rust toolchain in the build); `edge-agent` builds the agent from source with meta-rust-bin and takes only the eBPF object from the tarball; a `linux-%.bbappend` adds the BPF and BTF kernel options. Add the layer and `IMAGE_INSTALL:append = " edge-agent-bin"`; `MACHINE = "raspberrypi4-64"` (meta-raspberrypi) and `MACHINE = "imx8mp-lpddr4-evk"` (meta-imx) use the same tarball.

**Buildroot** (`deploy/buildroot`). An external tree with an `edge-agent` package built through Buildroot's cargo infrastructure, plus a kernel config fragment: `make BR2_EXTERNAL=.../deploy/buildroot raspberrypicm4io_64_defconfig` (or `imx8mpevk_defconfig`), enable the package under External options, and add `board/linux-bpf.fragment` to the kernel config fragments.

Both follow the documented recipe and package conventions, but neither has been run through a full image build yet; the checksums are filled in once the first tagged release exists.
