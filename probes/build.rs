//! Select the architecture whose `pt_regs` layout and syscall numbers the
//! syscall probe uses. Defaults to the build host; for a cross build set
//! `EDGE_BPF_TARGET_ARCH=aarch64` (or pass `--cfg bpf_target_arch="aarch64"`
//! in RUSTFLAGS, which aya-ebpf also honours).
fn main() {
    println!("cargo:rerun-if-env-changed=EDGE_BPF_TARGET_ARCH");
    if std::env::var_os("CARGO_CFG_BPF_TARGET_ARCH").is_some() {
        return;
    }
    let arch = std::env::var("EDGE_BPF_TARGET_ARCH").unwrap_or_else(|_| {
        let host = std::env::var("HOST").unwrap();
        host.split('-').next().unwrap().to_string()
    });
    println!("cargo:rustc-cfg=bpf_target_arch=\"{arch}\"");
}
