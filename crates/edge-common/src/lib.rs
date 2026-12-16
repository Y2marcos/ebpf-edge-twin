//! Types shared across the kernel probes, the edge agent, the event store and the
//! digital twin.
//!
//! Everything in the crate root is `no_std` and `#[repr(C)]` so the very same
//! definitions are compiled into the eBPF object and the user-space binaries.
//! Host-only helpers (wire codec, ordering keys) live behind the `std` feature.
#![cfg_attr(not(feature = "std"), no_std)]

/// Bytes of frame / header data carried by every event. 64 bytes holds a full
/// CAN-FD frame or an IPv4/IPv6 header plus the first L4 bytes.
pub const PAYLOAD_LEN: usize = 64;

/// Size of one [`TelemetryEvent`] in bytes (no implicit padding).
pub const EVENT_SIZE: usize = core::mem::size_of::<TelemetryEvent>();

/// `TelemetryEvent::kind` values.
pub mod kind {
    pub const CAN_FRAME: u8 = 1;
    pub const SKB_DROP: u8 = 2;
    pub const SYSCALL_ALERT: u8 = 3;
    /// Synthesised by the agent at the end of every batch (never by the kernel):
    /// cumulative loss counters, so the twin can tell explained sequence gaps
    /// (load shedding, WAL overflow) from unexplained ones. Payload layout in
    /// [`super::agent_stats`]; `seq_id` has [`super::SYNTHETIC_SEQ`] set.
    pub const AGENT_STATS: u8 = 4;
}

/// Bit set in `seq_id` of events created in user space. Such events sort after
/// kernel events with the same timestamp and are ignored by gap detection.
pub const SYNTHETIC_SEQ: u64 = 1 << 63;

/// Payload of a [`kind::AGENT_STATS`] event: three little-endian u64 counters,
/// cumulative for the epoch.
pub mod agent_stats {
    /// Ring-buffer reserve failures in the kernel (no sequence id consumed).
    pub const KERNEL_LOST: usize = 0;
    /// CAN frames suppressed by edge delta compression.
    pub const SHED: usize = 8;
    /// Events lost because the WAL ring overwrote unsent segments.
    pub const WAL_DROPPED: usize = 16;
    /// The gateway's CPU architecture ([`crate::arch`]), one byte, so the twin
    /// can name syscall numbers.
    pub const ARCH: usize = 24;
    pub const LEN: usize = 32;
}

/// CPU architecture codes. Syscall numbers differ between architectures.
pub mod arch {
    pub const UNKNOWN: u8 = 0;
    pub const X86_64: u8 = 1;
    pub const AARCH64: u8 = 2;

    /// Architecture this code was compiled for.
    pub const fn current() -> u8 {
        if cfg!(target_arch = "x86_64") {
            X86_64
        } else if cfg!(target_arch = "aarch64") {
            AARCH64
        } else {
            UNKNOWN
        }
    }
}

/// `TelemetryEvent::flags` bits for [`kind::CAN_FRAME`].
pub mod can_flags {
    /// 29-bit extended frame format.
    pub const EFF: u8 = 1 << 0;
    /// Remote transmission request.
    pub const RTR: u8 = 1 << 1;
    /// Error frame.
    pub const ERR: u8 = 1 << 2;
    /// CAN-FD frame (`ETH_P_CANFD`).
    pub const FD: u8 = 1 << 3;
    /// Captured on TC egress rather than ingress.
    pub const EGRESS: u8 = 1 << 4;
}

/// `TelemetryEvent::flags` bits for [`kind::SYSCALL_ALERT`].
pub mod alert_flags {
    /// Syscall number is not in the comm's allowed bitmask.
    pub const SYSCALL_NOT_ALLOWED: u8 = 1 << 0;
    /// The comm matched a policy, but it runs under a different UID.
    pub const UID_MISMATCH: u8 = 1 << 1;
    /// `connect()` to an IPv4 or IPv6 address outside the allowlist.
    /// The payload then holds the raw `sockaddr_in` / `sockaddr_in6`.
    pub const CONNECT_DENIED: u8 = 1 << 2;
    /// Alert raised for a security-sensitive syscall (execve, ptrace, ...).
    pub const HIGH_PRIORITY: u8 = 1 << 7;
}

/// Payload layout of a [`kind::SYSCALL_ALERT`] event.
pub mod alert_payload {
    /// Task comm, NUL padded.
    pub const COMM: usize = 0;
    pub const COMM_LEN: usize = 16;
    /// Real UID, u32 native endian.
    pub const UID: usize = 16;
    /// The user `sockaddr` of `connect()` alerts: 16 bytes of `sockaddr_in`
    /// or all 28 bytes of `sockaddr_in6`.
    pub const SOCKADDR: usize = 24;
    pub const SOCKADDR_LEN: usize = 28;
    /// `payload_len` of every alert.
    pub const LEN: usize = SOCKADDR + SOCKADDR_LEN;
}

/// `TelemetryEvent::flags` bits for [`kind::SKB_DROP`].
pub mod drop_flags {
    /// `ifindex` came from `skb->skb_iif` because `skb->dev` was NULL.
    pub const IIF_FALLBACK: u8 = 1 << 0;
    /// Payload holds the L3 header (from `skb->head + skb->network_header`).
    pub const L3_PAYLOAD: u8 = 1 << 1;
}

/// The single fixed-size record pushed through the shared `BPF_MAP_TYPE_RINGBUF`.
///
/// Field order differs slightly from the original spec sketch: `flags` and
/// `payload_len` sit next to `kind` so the struct has **no implicit padding**
/// (96 bytes, 8-byte aligned). Uninitialised padding would otherwise leak kernel
/// stack bytes and make byte-wise hashing of events non-deterministic.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "std", derive(Debug))]
pub struct TelemetryEvent {
    /// `bpf_ktime_get_ns()` (CLOCK_MONOTONIC, ns since boot).
    pub timestamp_ns: u64,
    /// Per-gateway sequence number from an atomic add on a 1-slot array map.
    pub seq_id: u64,
    /// One of [`kind`].
    pub kind: u8,
    /// Kind-specific bit flags ([`can_flags`], [`drop_flags`], [`alert_flags`]).
    pub flags: u8,
    /// Valid bytes in `payload`.
    pub payload_len: u16,
    pub ifindex: u32,
    /// Thread-group id (user-space "pid"); 0 for softirq context.
    pub pid: u32,
    /// CAN ID (masked, see `flags`), `enum skb_drop_reason`, or syscall NR.
    pub code: u32,
    pub payload: [u8; PAYLOAD_LEN],
}

const _: () = assert!(core::mem::size_of::<TelemetryEvent>() == 96);
const _: () = assert!(core::mem::align_of::<TelemetryEvent>() == 8);

impl TelemetryEvent {
    pub const fn zeroed() -> Self {
        Self {
            timestamp_ns: 0,
            seq_id: 0,
            kind: 0,
            flags: 0,
            payload_len: 0,
            ifindex: 0,
            pid: 0,
            code: 0,
            payload: [0; PAYLOAD_LEN],
        }
    }

    /// The valid part of the payload.
    pub fn data(&self) -> &[u8] {
        let n = (self.payload_len as usize).min(PAYLOAD_LEN);
        &self.payload[..n]
    }

    /// Decode a record exactly as the kernel wrote it (native endianness).
    pub fn from_ne_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < EVENT_SIZE {
            return None;
        }
        // SAFETY: TelemetryEvent is repr(C), has no padding and every bit pattern
        // is a valid value; read_unaligned copes with any alignment of `buf`.
        Some(unsafe { core::ptr::read_unaligned(buf.as_ptr().cast::<Self>()) })
    }

    /// Build an [`kind::AGENT_STATS`] marker (`marker` is a per-epoch counter).
    pub fn agent_stats(timestamp_ns: u64, marker: u64, kernel_lost: u64, shed: u64, wal_dropped: u64) -> Self {
        let mut e = Self::zeroed();
        e.timestamp_ns = timestamp_ns;
        e.seq_id = SYNTHETIC_SEQ | marker;
        e.kind = kind::AGENT_STATS;
        e.payload_len = agent_stats::LEN as u16;
        e.payload[agent_stats::KERNEL_LOST..agent_stats::KERNEL_LOST + 8].copy_from_slice(&kernel_lost.to_le_bytes());
        e.payload[agent_stats::SHED..agent_stats::SHED + 8].copy_from_slice(&shed.to_le_bytes());
        e.payload[agent_stats::WAL_DROPPED..agent_stats::WAL_DROPPED + 8].copy_from_slice(&wal_dropped.to_le_bytes());
        e.payload[agent_stats::ARCH] = arch::current();
        e
    }

    pub fn is_synthetic(&self) -> bool {
        self.seq_id & SYNTHETIC_SEQ != 0
    }

    /// Read a little-endian u64 from the payload.
    pub fn payload_u64(&self, offset: usize) -> u64 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&self.payload[offset..offset + 8]);
        u64::from_le_bytes(b)
    }

    /// CAN identifier key used by the twin and the DBC decoder: the masked ID,
    /// with bit 31 set for extended (29-bit) frames, matching DBC conventions.
    pub fn can_key(&self) -> u32 {
        if self.flags & can_flags::EFF != 0 {
            self.code | 0x8000_0000
        } else {
            self.code
        }
    }
}

/// Hash-map key for the syscall allowlist: the task `comm` (NUL padded).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "std", derive(Debug))]
pub struct CommKey {
    pub comm: [u8; 16],
}

impl CommKey {
    pub fn new(name: &str) -> Self {
        let mut comm = [0u8; 16];
        let b = name.as_bytes();
        let n = b.len().min(15); // TASK_COMM_LEN - 1, kernel keeps a trailing NUL
        comm[..n].copy_from_slice(&b[..n]);
        Self { comm }
    }
}

/// Number of syscall numbers covered by [`SyscallPolicy::mask`].
pub const SYSCALL_MASK_BITS: usize = 512;

/// Wildcard for [`SyscallPolicy::uid`].
pub const ANY_UID: u32 = u32::MAX;

/// `SyscallPolicy::flags` bits.
pub mod policy_flags {
    /// Check `connect()` destinations against the `CONNECT_ALLOW` map.
    pub const CHECK_CONNECT: u32 = 1 << 0;
}

/// Hash-map value: which syscalls a service (by comm) may make, and as which UID.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "std", derive(Debug))]
pub struct SyscallPolicy {
    /// Expected UID, or [`ANY_UID`].
    pub uid: u32,
    pub flags: u32,
    /// Bit `n` set = syscall `n` allowed. Covers NR 0..512 (x86_64 and aarch64).
    pub mask: [u64; SYSCALL_MASK_BITS / 64],
}

impl SyscallPolicy {
    pub const fn empty(uid: u32) -> Self {
        Self { uid, flags: 0, mask: [0; SYSCALL_MASK_BITS / 64] }
    }

    pub fn allow(&mut self, nr: u32) {
        if (nr as usize) < SYSCALL_MASK_BITS {
            self.mask[nr as usize / 64] |= 1 << (nr % 64);
        }
    }

    pub fn allows(&self, nr: u32) -> bool {
        (nr as usize) < SYSCALL_MASK_BITS && self.mask[nr as usize / 64] & (1 << (nr % 64)) != 0
    }
}

/// Indices into the `STATS` array map (u64 counters written by the probes).
pub mod stat {
    /// `bpf_ringbuf_reserve()` returned NULL: event lost in the kernel.
    pub const RINGBUF_RESERVE_FAILED: u32 = 0;
    /// Last sampled `BPF_RB_AVAIL_DATA` (bytes waiting in the ring buffer).
    pub const RINGBUF_AVAIL_BYTES: u32 = 1;
    /// Last sampled `BPF_RB_RING_SIZE`.
    pub const RINGBUF_SIZE_BYTES: u32 = 2;
    /// Events submitted.
    pub const EVENTS_SUBMITTED: u32 = 3;
    pub const COUNT: u32 = 4;
}

/// Kernel struct member offsets resolved by the agent from `/sys/kernel/btf/vmlinux`
/// and written into the `SKB_LAYOUT` array map. The Rust eBPF toolchain does not
/// emit CO-RE field relocations for hand-written structs, so the agent does the
/// relocation at load time instead; this keeps one probe binary portable across
/// kernel builds.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "std", derive(Debug))]
pub struct SkbLayout {
    /// Non-zero once the agent has filled the struct; probes do nothing until then.
    pub valid: u32,
    /// `offsetof(struct sk_buff, dev)` (pointer).
    pub skb_dev: u32,
    /// `offsetof(struct sk_buff, skb_iif)` (int).
    pub skb_iif: u32,
    /// `offsetof(struct sk_buff, protocol)` (__be16).
    pub skb_protocol: u32,
    /// `offsetof(struct sk_buff, head)` (pointer).
    pub skb_head: u32,
    /// `offsetof(struct sk_buff, network_header)` (u16).
    pub skb_network_header: u32,
    /// `offsetof(struct sk_buff, len)` (unsigned int).
    pub skb_len: u32,
    /// `offsetof(struct net_device, ifindex)` (int).
    pub netdev_ifindex: u32,
}

#[cfg(feature = "aya")]
mod pod {
    // SAFETY: all are repr(C), padding-free, and valid for any bit pattern.
    unsafe impl aya::Pod for super::TelemetryEvent {}
    unsafe impl aya::Pod for super::CommKey {}
    unsafe impl aya::Pod for super::SyscallPolicy {}
    unsafe impl aya::Pod for super::SkbLayout {}
}

#[cfg(feature = "std")]
pub mod wire;
#[cfg(feature = "std")]
pub mod mqttsn;

#[cfg(feature = "std")]
pub mod synth;

#[cfg(feature = "ota")]
pub mod ota;

#[cfg(feature = "std")]
pub use wire::{Batch, BatchHeader, EventKey, StoredEvent};

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};

    #[test]
    fn layout_is_padding_free_and_stable() {
        assert_eq!(size_of::<TelemetryEvent>(), 96);
        assert_eq!(offset_of!(TelemetryEvent, timestamp_ns), 0);
        assert_eq!(offset_of!(TelemetryEvent, seq_id), 8);
        assert_eq!(offset_of!(TelemetryEvent, kind), 16);
        assert_eq!(offset_of!(TelemetryEvent, flags), 17);
        assert_eq!(offset_of!(TelemetryEvent, payload_len), 18);
        assert_eq!(offset_of!(TelemetryEvent, ifindex), 20);
        assert_eq!(offset_of!(TelemetryEvent, pid), 24);
        assert_eq!(offset_of!(TelemetryEvent, code), 28);
        assert_eq!(offset_of!(TelemetryEvent, payload), 32);
        // Sum of field sizes == struct size  <=>  no padding anywhere.
        assert_eq!(8 + 8 + 1 + 1 + 2 + 4 + 4 + 4 + 64, size_of::<TelemetryEvent>());
        assert_eq!(size_of::<SyscallPolicy>(), 8 + 64);
        assert_eq!(size_of::<CommKey>(), 16);
        assert_eq!(size_of::<SkbLayout>(), 32);
    }

    #[test]
    fn ne_bytes_round_trip() {
        let mut e = TelemetryEvent::zeroed();
        e.timestamp_ns = 123;
        e.seq_id = 7;
        e.kind = kind::CAN_FRAME;
        e.code = 0x1ABCDE;
        e.flags = can_flags::EFF;
        e.payload_len = 3;
        e.payload[..3].copy_from_slice(&[1, 2, 3]);
        let bytes: [u8; 96] = unsafe { core::mem::transmute(e) };
        let back = TelemetryEvent::from_ne_bytes(&bytes[..]).unwrap();
        assert_eq!(back, e);
        assert_eq!(back.data(), &[1, 2, 3]);
        assert_eq!(back.can_key(), 0x801A_BCDE);
        assert!(TelemetryEvent::from_ne_bytes(&bytes[..95]).is_none());
    }

    #[test]
    fn syscall_mask() {
        let mut p = SyscallPolicy::empty(ANY_UID);
        p.allow(0);
        p.allow(63);
        p.allow(64);
        p.allow(511);
        p.allow(512); // ignored, out of range
        assert!(p.allows(0) && p.allows(63) && p.allows(64) && p.allows(511));
        assert!(!p.allows(1) && !p.allows(512) && !p.allows(u32::MAX));
    }

    #[test]
    fn comm_key_truncates_to_15() {
        let k = CommKey::new("a-very-long-daemon-name");
        assert_eq!(&k.comm[..15], b"a-very-long-dae");
        assert_eq!(k.comm[15], 0);
    }
}
