//! Kernel-side probes for the edge gateway.
//!
//! * `can_ingress` / `can_egress` (TC classifier): SocketCAN frames on can0
//!   (or vcan0) straight from the data path, no extra socket queue.
//! * `kfree_skb` (BTF tracepoint): packets the kernel drops, with the exact
//!   `enum skb_drop_reason`, interface and L3 header.
//! * `sys_enter` (raw tracepoint): syscalls by allowlisted services that fall
//!   outside their policy, plus `connect()` to unapproved IPv4 or IPv6 addresses.
//!
//! Every program emits one fixed-size [`TelemetryEvent`] into a single shared
//! `BPF_MAP_TYPE_RINGBUF`. Stack use stays far below 512 bytes because the
//! event is built directly inside the reserved ring-buffer slot.
#![no_std]
#![no_main]
// The BPF target has no `core::sync::atomic::AtomicU64`; the intrinsic lowers
// to a BPF_ATOMIC add (with BPF_FETCH when the old value is used).
#![feature(core_intrinsics)]
#![allow(internal_features)]

use aya_ebpf::bindings::{__sk_buff, BPF_RB_AVAIL_DATA, BPF_RB_NO_WAKEUP, BPF_RB_RING_SIZE};
use aya_ebpf::helpers::{
    bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid, bpf_ktime_get_ns, bpf_probe_read_kernel,
    bpf_probe_read_kernel_buf, bpf_probe_read_user,
};
use aya_ebpf::macros::{btf_tracepoint, classifier, map, raw_tracepoint};
use aya_ebpf::maps::{Array, HashMap, LruHashMap, RingBuf};
use aya_ebpf::programs::{BtfTracePointContext, RawTracePointContext, TcContext};
use aya_ebpf::EbpfContext;
use core::intrinsics::{atomic_xadd, AtomicOrdering};
use edge_common::{
    alert_flags, alert_payload, can_flags, drop_flags, kind, policy_flags, stat, CommKey, SkbLayout, SyscallPolicy,
    TelemetryEvent, ANY_UID, PAYLOAD_LEN,
};

// ---------------------------------------------------------------------------
// Maps

/// The single shared ring buffer (size must be a power-of-two multiple of the
/// page size; the agent can resize it before load).
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(1 << 20, 0);

/// Slot 0: per-gateway sequence counter (atomic fetch-add).
#[map]
static SEQ: Array<u64> = Array::with_max_entries(1, 0);

/// Counters, see `edge_common::stat`.
#[map]
static STATS: Array<u64> = Array::with_max_entries(stat::COUNT, 0);

/// Kernel struct offsets resolved by the agent from BTF.
#[map]
static SKB_LAYOUT: Array<SkbLayout> = Array::with_max_entries(1, 0);

/// comm -> syscall policy. Processes not listed are ignored entirely.
#[map]
static POLICY: HashMap<CommKey, SyscallPolicy> = HashMap::with_max_entries(64, 0);

/// Allowed IPv4 destinations for `connect()` (network byte order) -> 1.
#[map]
static CONNECT_ALLOW: HashMap<u32, u8> = HashMap::with_max_entries(256, 0);

/// Allowed IPv6 destinations for `connect()` -> 1. IPv4-mapped addresses
/// (::ffff:a.b.c.d) are checked against `CONNECT_ALLOW` instead.
#[map]
static CONNECT_ALLOW6: HashMap<[u8; 16], u8> = HashMap::with_max_entries(256, 0);

/// (pid, nr, dest) -> last alert time; rate-limits repeated identical alerts.
#[map]
static ALERT_SEEN: LruHashMap<u64, u64> = LruHashMap::with_max_entries(4096, 0);

const ALERT_REPEAT_NS: u64 = 1_000_000_000;

// ---------------------------------------------------------------------------
// Ring-buffer helpers

#[inline(always)]
fn stat_add(idx: u32, v: u64) {
    if let Some(p) = STATS.get_ptr_mut(idx) {
        // SAFETY: map value pointer is valid for the program's lifetime.
        unsafe { atomic_xadd::<u64, u64, { AtomicOrdering::Relaxed }>(p, v) };
    }
}

#[inline(always)]
fn next_seq() -> u64 {
    match SEQ.get_ptr_mut(0) {
        // SeqCst, not Relaxed: LLVM's BPF backend lowers a relaxed atomicrmw
        // to a plain XADD without BPF_FETCH even when the old value is used,
        // which silently returns garbage. SeqCst forces atomic_fetch_add.
        Some(p) => unsafe { atomic_xadd::<u64, u64, { AtomicOrdering::SeqCst }>(p, 1) },
        None => 0,
    }
}

/// Stamp time + sequence (only once the slot is reserved, so events lost in
/// the kernel do not consume sequence ids), sample ring fill, and submit.
#[inline(always)]
fn finish(entry: aya_ebpf::maps::ring_buf::RingBufEntry<TelemetryEvent>, ev: *mut TelemetryEvent) {
    let seq = next_seq();
    unsafe {
        (*ev).seq_id = seq;
        (*ev).timestamp_ns = bpf_ktime_get_ns();
    }
    // CAN frames do not wake the agent (it drains the ring on its own tick,
    // every 20 ms at most), except every 256th, which bounds the backlog at
    // high rates. Drops and alerts wake it at once. At 10k frames/s this turns
    // 10,000 epoll wakeups per second into about 90.
    let quiet = unsafe { (*ev).kind } == kind::CAN_FRAME && seq & 255 != 0;
    entry.submit(if quiet { BPF_RB_NO_WAKEUP as u64 } else { 0 });
    stat_add(stat::EVENTS_SUBMITTED, 1);
    if seq & 63 == 0 {
        let avail = EVENTS.query(BPF_RB_AVAIL_DATA as u64);
        let size = EVENTS.query(BPF_RB_RING_SIZE as u64);
        if let Some(p) = STATS.get_ptr_mut(stat::RINGBUF_AVAIL_BYTES) {
            unsafe { *p = avail };
        }
        if let Some(p) = STATS.get_ptr_mut(stat::RINGBUF_SIZE_BYTES) {
            unsafe { *p = size };
        }
    }
}

/// Reserve a zeroed event. On failure count the loss and return None.
#[inline(always)]
fn reserve(kind: u8) -> Option<(aya_ebpf::maps::ring_buf::RingBufEntry<TelemetryEvent>, *mut TelemetryEvent)> {
    let Some(mut entry) = EVENTS.reserve::<TelemetryEvent>(0) else {
        stat_add(stat::RINGBUF_RESERVE_FAILED, 1);
        return None;
    };
    let ev = entry.as_mut_ptr();
    unsafe {
        (*ev).timestamp_ns = 0;
        (*ev).seq_id = 0;
        (*ev).kind = kind;
        (*ev).flags = 0;
        (*ev).payload_len = 0;
        (*ev).ifindex = 0;
        (*ev).pid = 0;
        (*ev).code = 0;
        (*ev).payload = [0; PAYLOAD_LEN];
    }
    Some((entry, ev))
}

// ---------------------------------------------------------------------------
// 1. SocketCAN capture on TC ingress/egress

const ETH_P_CAN: u16 = 0x000C;
const ETH_P_CANFD: u16 = 0x000D;
const CAN_EFF_FLAG: u32 = 0x8000_0000;
const CAN_RTR_FLAG: u32 = 0x4000_0000;
const CAN_ERR_FLAG: u32 = 0x2000_0000;
const CAN_EFF_MASK: u32 = 0x1FFF_FFFF;
const CAN_SFF_MASK: u32 = 0x0000_07FF;
/// `struct can_frame` / `struct canfd_frame`: data starts at byte 8.
const CAN_DATA_OFF: usize = 8;
/// TC_ACT_UNSPEC / TCX_NEXT: observe only, let the packet continue.
const TC_NEXT: i32 = -1;

#[classifier]
pub fn can_ingress(ctx: TcContext) -> i32 {
    capture_can(&ctx, 0);
    TC_NEXT
}

#[classifier]
pub fn can_egress(ctx: TcContext) -> i32 {
    capture_can(&ctx, can_flags::EGRESS);
    TC_NEXT
}

#[inline(always)]
fn capture_can(ctx: &TcContext, dir_flag: u8) {
    let proto = u16::from_be(ctx.skb.protocol() as u16);
    let fd = match proto {
        ETH_P_CAN => false,
        ETH_P_CANFD => true,
        _ => return,
    };
    // can_id is host-endian in SocketCAN skbs.
    let Ok(can_id) = ctx.load::<u32>(0) else { return };
    let Ok(len) = ctx.load::<u8>(4) else { return };
    let Some((entry, ev)) = reserve(kind::CAN_FRAME) else { return };

    let mut flags = dir_flag;
    if can_id & CAN_EFF_FLAG != 0 {
        flags |= can_flags::EFF;
    }
    if can_id & CAN_RTR_FLAG != 0 {
        flags |= can_flags::RTR;
    }
    if can_id & CAN_ERR_FLAG != 0 {
        flags |= can_flags::ERR;
    }
    let id = if can_id & CAN_EFF_FLAG != 0 { can_id & CAN_EFF_MASK } else { can_id & CAN_SFF_MASK };
    let skb = ctx.as_ptr() as *const __sk_buff;
    unsafe {
        (*ev).code = id;
        (*ev).ifindex = (*skb).ifindex;
        if fd {
            flags |= can_flags::FD;
            // Constant-size loads: the verifier rejects a helper read whose
            // length might be zero, which a length clamp to skb->len allows.
            if let Ok(d) = ctx.load::<[u8; 64]>(CAN_DATA_OFF) {
                (*ev).payload = d;
            }
            (*ev).payload_len = if len > 64 { 64 } else { len as u16 };
        } else {
            if let Ok(d) = ctx.load::<[u8; 8]>(CAN_DATA_OFF) {
                (&mut (*ev).payload)[..8].copy_from_slice(&d);
            }
            (*ev).payload_len = if len > 8 { 8 } else { len as u16 };
        }
        (*ev).flags = flags;
    }
    finish(entry, ev);
}

// ---------------------------------------------------------------------------
// 2. Silent drop tracking: tp_btf/kfree_skb(skb, location, reason[, rx_sk])

#[btf_tracepoint(function = "kfree_skb")]
pub fn kfree_skb(ctx: BtfTracePointContext) -> i32 {
    let _ = try_kfree_skb(&ctx);
    0
}

#[inline(always)]
fn try_kfree_skb(ctx: &BtfTracePointContext) -> Result<(), i32> {
    let Some(layout) = SKB_LAYOUT.get(0) else { return Ok(()) };
    if layout.valid == 0 {
        return Ok(());
    }
    let skb: u64 = ctx.arg(0);
    let reason: u32 = ctx.arg(2);
    // SKB_CONSUMED (1) is the normal "packet delivered" path, not a drop.
    // SKB_NOT_DROPPED_YET (0) is never passed here on current kernels.
    if reason <= 1 {
        return Ok(());
    }
    let Some((entry, ev)) = reserve(kind::SKB_DROP) else { return Ok(()) };
    let mut flags = 0u8;
    unsafe {
        let dev: u64 = bpf_probe_read_kernel((skb + layout.skb_dev as u64) as *const u64).unwrap_or(0);
        let mut ifindex: u32 = 0;
        if dev != 0 {
            ifindex = bpf_probe_read_kernel((dev + layout.netdev_ifindex as u64) as *const u32).unwrap_or(0);
        }
        if ifindex == 0 {
            ifindex = bpf_probe_read_kernel((skb + layout.skb_iif as u64) as *const u32).unwrap_or(0);
            flags |= drop_flags::IIF_FALLBACK;
        }
        let head: u64 = bpf_probe_read_kernel((skb + layout.skb_head as u64) as *const u64).unwrap_or(0);
        let nh: u16 = bpf_probe_read_kernel((skb + layout.skb_network_header as u64) as *const u16).unwrap_or(0xFFFF);
        if head != 0 && nh != 0xFFFF {
            if bpf_probe_read_kernel_buf((head + nh as u64) as *const u8, &mut (*ev).payload).is_ok() {
                flags |= drop_flags::L3_PAYLOAD;
                (*ev).payload_len = PAYLOAD_LEN as u16;
            }
        }
        (*ev).ifindex = ifindex;
        (*ev).code = reason;
        (*ev).pid = (bpf_get_current_pid_tgid() >> 32) as u32;
        (*ev).flags = flags;
    }
    finish(entry, ev);
    Ok(())
}

// ---------------------------------------------------------------------------
// 3. Behavioural syscall auditing: raw_tp/sys_enter(struct pt_regs *, long id)

const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

#[cfg(bpf_target_arch = "x86_64")]
mod arch {
    pub const NR_CONNECT: u32 = 42;
    pub const HIGH_PRIORITY: [u32; 7] = [59 /* execve */, 322 /* execveat */, 101 /* ptrace */, 175, 313 /* (f)init_module */, 321 /* bpf */, 272 /* unshare */];
    /// offsetof(struct pt_regs, si): second syscall argument.
    pub const PT_REGS_ARG1: usize = 13 * 8;
}

#[cfg(bpf_target_arch = "aarch64")]
mod arch {
    pub const NR_CONNECT: u32 = 203;
    pub const HIGH_PRIORITY: [u32; 7] = [221 /* execve */, 281 /* execveat */, 117 /* ptrace */, 105, 273 /* (f)init_module */, 280 /* bpf */, 97 /* unshare */];
    /// offsetof(struct pt_regs, regs[1]).
    pub const PT_REGS_ARG1: usize = 8;
}

#[raw_tracepoint(tracepoint = "sys_enter")]
pub fn sys_enter(ctx: RawTracePointContext) -> i32 {
    let _ = try_sys_enter(&ctx);
    0
}

#[inline(always)]
fn try_sys_enter(ctx: &RawTracePointContext) -> Result<(), i32> {
    // Fast path for every process that is not a policed service: one helper
    // call and one hash lookup.
    let comm = bpf_get_current_comm()?;
    let key = CommKey { comm };
    let Some(policy) = (unsafe { POLICY.get(&key) }) else { return Ok(()) };

    let nr = ctx.arg::<u64>(1) as u32;
    let uid = bpf_get_current_uid_gid() as u32;
    let mut flags = 0u8;
    if policy.uid != ANY_UID && policy.uid != uid {
        flags |= alert_flags::UID_MISMATCH;
    }
    if !policy.allows(nr) {
        flags |= alert_flags::SYSCALL_NOT_ALLOWED;
    }

    let mut sockaddr = [0u8; alert_payload::SOCKADDR_LEN];
    // Folded destination address, only used to tell rate-limited alerts apart.
    let mut dest_ip: u32 = 0;
    if nr == arch::NR_CONNECT && policy.flags & policy_flags::CHECK_CONNECT != 0 {
        let regs: u64 = ctx.arg(0);
        let uaddr: u64 = unsafe { bpf_probe_read_kernel((regs + arch::PT_REGS_ARG1 as u64) as *const u64) }?;
        // Read sockaddr_in first: a 16-byte buffer may end right at a page
        // boundary, so the 28-byte sockaddr_in6 is only read when it is one.
        let sin: [u8; 16] = unsafe { bpf_probe_read_user(uaddr as *const [u8; 16]) }?;
        let family = u16::from_ne_bytes([sin[0], sin[1]]);
        if family == AF_INET {
            let mut j = 0;
            while j < 16 {
                sockaddr[j] = sin[j];
                j += 1;
            }
            // sin_addr at offset 4, network byte order.
            dest_ip = u32::from_ne_bytes([sin[4], sin[5], sin[6], sin[7]]);
            if unsafe { CONNECT_ALLOW.get(&dest_ip) }.is_none() {
                flags |= alert_flags::CONNECT_DENIED;
            }
        } else if family == AF_INET6 {
            sockaddr = unsafe { bpf_probe_read_user(uaddr as *const [u8; 28]) }?;
            // sin6_addr at offset 8.
            let mut a = [0u8; 16];
            let mut j = 0;
            while j < 16 {
                a[j] = sockaddr[8 + j];
                j += 1;
            }
            let w = |i: usize| u32::from_ne_bytes([a[i], a[i + 1], a[i + 2], a[i + 3]]);
            let mapped = w(0) == 0 && w(4) == 0 && a[8] == 0 && a[9] == 0 && a[10] == 0xff && a[11] == 0xff;
            let allowed = if mapped {
                dest_ip = w(12);
                unsafe { CONNECT_ALLOW.get(&dest_ip) }.is_some()
            } else {
                dest_ip = w(0) ^ w(4) ^ w(8) ^ w(12);
                unsafe { CONNECT_ALLOW6.get(&a) }.is_some()
            };
            if !allowed {
                flags |= alert_flags::CONNECT_DENIED;
            }
        }
    }
    if flags == 0 {
        return Ok(());
    }
    let mut i = 0;
    while i < arch::HIGH_PRIORITY.len() {
        if arch::HIGH_PRIORITY[i] == nr {
            flags |= alert_flags::HIGH_PRIORITY;
        }
        i += 1;
    }

    // Rate-limit identical alerts (same pid, syscall and destination).
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let now = unsafe { bpf_ktime_get_ns() };
    let seen_key = ((pid as u64) << 32) | (nr ^ dest_ip) as u64;
    if let Some(last) = unsafe { ALERT_SEEN.get(&seen_key) } {
        if now.wrapping_sub(*last) < ALERT_REPEAT_NS {
            return Ok(());
        }
    }
    let _ = ALERT_SEEN.insert(&seen_key, &now, 0);

    let Some((entry, ev)) = reserve(kind::SYSCALL_ALERT) else { return Ok(()) };
    unsafe {
        (*ev).flags = flags;
        (*ev).pid = pid;
        (*ev).code = nr;
        let p = &mut (*ev).payload;
        let mut j = 0;
        while j < alert_payload::COMM_LEN {
            p[alert_payload::COMM + j] = comm[j];
            j += 1;
        }
        let u = uid.to_le_bytes();
        p[alert_payload::UID] = u[0];
        p[alert_payload::UID + 1] = u[1];
        p[alert_payload::UID + 2] = u[2];
        p[alert_payload::UID + 3] = u[3];
        let mut j = 0;
        while j < alert_payload::SOCKADDR_LEN {
            p[alert_payload::SOCKADDR + j] = sockaddr[j];
            j += 1;
        }
        (*ev).payload_len = alert_payload::LEN as u16;
    }
    finish(entry, ev);
    Ok(())
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
