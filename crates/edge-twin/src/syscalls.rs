//! Syscall names for the architectures gateways run on. Numbers differ per
//! architecture, so the twin records the gateway's architecture from the
//! agent's stats markers and names syscalls with the matching table.

use edge_common::arch;

/// Name of syscall `nr` on `arch`, if known.
pub fn syscall_name(arch: u8, nr: u32) -> Option<&'static str> {
    match arch {
        arch::X86_64 => syscalls::x86_64::Sysno::new(nr as usize).map(|s| s.name()),
        arch::AARCH64 => syscalls::aarch64::Sysno::new(nr as usize).map(|s| s.name()),
        _ => None,
    }
}

pub fn arch_name(arch: u8) -> &'static str {
    match arch {
        arch::X86_64 => "x86_64",
        arch::AARCH64 => "aarch64",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_differ_per_architecture() {
        assert_eq!(syscall_name(arch::X86_64, 59), Some("execve"));
        assert_eq!(syscall_name(arch::X86_64, 42), Some("connect"));
        assert_eq!(syscall_name(arch::AARCH64, 221), Some("execve"));
        assert_eq!(syscall_name(arch::AARCH64, 203), Some("connect"));
        assert_eq!(syscall_name(arch::UNKNOWN, 59), None);
        assert_eq!(syscall_name(arch::X86_64, 100_000), None);
    }
}
