# Development and CI

```sh
cargo test --workspace                     # 71 tests; one reads /sys/kernel/btf/vmlinux if present
cargo clippy --workspace --all-targets
scripts/build-probes.sh                    # needs nightly + rust-src + bpf-linker
cargo build --release && sudo scripts/kernel-test.sh   # loads the probes; needs vcan and can-utils
sudo scripts/kernel-ota-test.sh            # over-the-air rules and probe switch on a real kernel
SKIP_CAN=1 sudo scripts/kernel-test.sh     # kernels without CONFIG_CAN
cargo run --release -p edge-twin --example seek_bench
cargo run --release -p edge-store --example seek_bench_file   # plain and LZ4-packed segments
sudo scripts/bench-overhead.sh             # CPU overhead at 10,000 CAN frames/s on vcan0
scripts/build-release.sh                   # release tarballs (needs zig and cargo-zigbuild)
mdbook serve docs/book                     # this documentation, with live reload
```

Toolchains: stable Rust 1.98 or newer for the workspace (aya 0.16), nightly with `rust-src` for `probes/` (pinned by `probes/rust-toolchain.toml`).

## Continuous integration

GitHub Actions (`.github/workflows/ci.yml`) runs on every push and pull request:

| Job | What it checks |
|---|---|
| `workspace` | `cargo clippy -D warnings`, all tests, and the seek benchmarks |
| `probes` | Builds the eBPF object with nightly and bpf-linker |
| `kernel` | Loads the probes into the runner's kernel (Linux 7.0) and checks CAN, drop and syscall capture end to end (`scripts/kernel-test.sh`), then over-the-air rule updates, a probe switch and a broken probe bundle (`scripts/kernel-ota-test.sh`) |
| `docker` | Starts the Compose demo and checks that every gateway streams, that the fleet API reports their health, that signed alert notifications reach the webhook receiver, and that over-the-air rule and probe bundles are applied by every gateway |
| `overhead` | Measures the gateway's CPU overhead at 10,000 CAN frames/s and fails above 3% |
| `release` | Builds the x86_64 and arm64 release tarballs, runs the arm64 agent under qemu against a store, and publishes a GitHub release for `v*` tags |
| `docs` | Builds this book and the rustdoc API documentation, checks internal links, and uploads the site as an artifact |

On pushes to `main`, the `pages` job deploys the same site to GitHub Pages once Pages is enabled with GitHub Actions as its source (Settings, Pages, Source: GitHub Actions). Until then the job is skipped and the site is only available as the `github-pages` artifact of each run.

## Working on the documentation

The book's sources are in `docs/book/src`, written in Markdown for [mdBook](https://rust-lang.github.io/mdBook/). Configuration samples are included from `deploy/` rather than copied, so they cannot drift. To preview:

```sh
cargo install mdbook        # or download a release binary
mdbook serve docs/book      # http://localhost:3000, reloads on save
scripts/build-docs.sh       # the full site with rustdoc under api/, link-checked
```
