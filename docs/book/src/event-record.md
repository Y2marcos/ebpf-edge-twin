# The event record and wire format

One fixed-size record flows from the kernel to the twin unchanged:

```rust
#[repr(C)]
pub struct TelemetryEvent {
    pub timestamp_ns: u64,      // bpf_ktime_get_ns() (CLOCK_MONOTONIC)
    pub seq_id: u64,            // per-gateway atomic counter (bit 63 set = agent-generated)
    pub kind: u8,               // 1 CAN frame, 2 skb drop, 3 syscall alert, 4 agent stats
    pub flags: u8,              // kind-specific bits (EFF/RTR/ERR/FD/EGRESS, ...)
    pub payload_len: u16,
    pub ifindex: u32,
    pub pid: u32,
    pub code: u32,              // CAN id, skb_drop_reason, or syscall NR
    pub payload: [u8; 64],      // CAN FD data, L3 header, or comm/uid/sockaddr
}                               // 96 bytes, 8-byte aligned, no padding
```

| `kind` | `code` | `flags` | `payload` |
|---|---|---|---|
| 1 CAN frame | 11-bit or 29-bit id (masked) | `EFF`, `RTR`, `ERR`, `FD`, `EGRESS` | up to 8 (CAN) or 64 (CAN FD) data bytes |
| 2 skb drop | `enum skb_drop_reason` | `L3_PAYLOAD`, `IIF_FALLBACK` | first 64 bytes from the network header |
| 3 syscall alert | syscall number | `SYSCALL_NOT_ALLOWED`, `UID_MISMATCH`, `CONNECT_DENIED`, `HIGH_PRIORITY` | comm (16), uid (4), `sockaddr_in` or `sockaddr_in6` (28) |
| 4 agent stats | 0 | 0 | cumulative kernel losses, shed frames, WAL drops (3 x u64), gateway CPU architecture |

## Batches on the wire

Everything that leaves the gateway is re-encoded field by field in little-endian (`crates/edge-common/src/wire.rs`), so an aarch64 gateway and an x86_64 store always agree on the bytes. A batch is a 72-byte header (gateway, epoch, batch id, clock offset, send time, loss counters, id of the previous batch), the events, a CRC32 and, when signed, the 32-byte HMAC.

The header fields, in order:

| Field | Size | Meaning |
|---|---|---|
| magic, version | 4 + 2 | `EGB1` and the format version |
| flags | 2 | Bit 0: the batch is signed |
| gateway id | 8 | The sending gateway |
| epoch | 4 | Probe load epoch of the events |
| event count | 4 | Number of 96-byte events that follow |
| batch id | 8 | Strictly increasing per gateway, also across agent restarts |
| clock offset | 8 | `CLOCK_REALTIME - CLOCK_MONOTONIC` on the gateway, for converting kernel time to wall time |
| send time | 8 | Wall-clock send time, for the twin sync latency |
| kernel lost, shed | 8 + 8 | Ring-buffer reserve failures and events shed at the edge so far in this epoch |
| previous batch id | 8 | The batch the agent sent before this one, so the store can apply batches in send order on any transport |

The events follow the header, then a CRC32 over everything before it, then, when signed, an HMAC-SHA256 over everything before it, keyed with the gateway's token. The authoritative definition, with round-trip tests, is `crates/edge-common/src/wire.rs`; the [Rust API documentation](rustdoc.md) has every field.
