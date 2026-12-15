//! Portable (little-endian, explicitly laid out) encodings used by the WAL, the
//! agent→store uplink and the store's append-only log.
//!
//! The kernel writes events in native byte order; everything that leaves the
//! gateway is re-encoded field by field here so an aarch64 gateway and an x86_64
//! store agree on the bytes, and so the format does not silently change if the
//! Rust struct layout ever does.

use crate::{TelemetryEvent, EVENT_SIZE, PAYLOAD_LEN};
use serde::{Deserialize, Serialize};

/// Total order of events inside one gateway's stream.
///
/// `epoch` increments every time the agent (re)loads the probes, because both
/// `bpf_ktime_get_ns()` (on reboot) and the in-kernel sequence counter (on map
/// re-creation) restart from zero. Within an epoch the spec's ordering applies:
/// kernel monotonic time first, sequence id as the tie breaker.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default)]
pub struct EventKey {
    pub epoch: u32,
    pub timestamp_ns: u64,
    pub seq_id: u64,
}

impl EventKey {
    pub const MIN: EventKey = EventKey { epoch: 0, timestamp_ns: 0, seq_id: 0 };
    pub const MAX: EventKey = EventKey { epoch: u32::MAX, timestamp_ns: u64::MAX, seq_id: u64::MAX };

    /// Upper bound that sorts after every event at `timestamp_ns` in `epoch`.
    pub fn end_of(epoch: u32, timestamp_ns: u64) -> Self {
        Self { epoch, timestamp_ns, seq_id: u64::MAX }
    }
}

/// An event as persisted by the store: the kernel record plus its epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoredEvent {
    pub epoch: u32,
    pub ev: TelemetryEvent,
}

impl StoredEvent {
    pub const ENCODED_LEN: usize = 4 + EVENT_SIZE;

    pub fn key(&self) -> EventKey {
        EventKey { epoch: self.epoch, timestamp_ns: self.ev.timestamp_ns, seq_id: self.ev.seq_id }
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.epoch.to_le_bytes());
        encode_event(&self.ev, out);
    }

    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() < Self::ENCODED_LEN {
            return Err(WireError::Truncated);
        }
        let epoch = u32::from_le_bytes(buf[0..4].try_into().unwrap());
        Ok(Self { epoch, ev: decode_event(&buf[4..4 + EVENT_SIZE])? })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    Truncated,
    BadMagic,
    UnsupportedVersion(u16),
    BadChecksum,
    LengthMismatch,
    Unsigned,
    BadSignature,
}

impl core::fmt::Display for WireError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            WireError::Truncated => write!(f, "buffer truncated"),
            WireError::BadMagic => write!(f, "bad magic"),
            WireError::UnsupportedVersion(v) => write!(f, "unsupported wire version {v}"),
            WireError::BadChecksum => write!(f, "checksum mismatch"),
            WireError::Unsigned => write!(f, "batch is not signed"),
            WireError::BadSignature => write!(f, "batch signature does not match the gateway's token"),
            WireError::LengthMismatch => write!(f, "event count does not match length"),
        }
    }
}

impl std::error::Error for WireError {}

/// Encode one event: 96 bytes, little endian, same field order as the struct.
pub fn encode_event(e: &TelemetryEvent, out: &mut Vec<u8>) {
    out.extend_from_slice(&e.timestamp_ns.to_le_bytes());
    out.extend_from_slice(&e.seq_id.to_le_bytes());
    out.push(e.kind);
    out.push(e.flags);
    out.extend_from_slice(&e.payload_len.to_le_bytes());
    out.extend_from_slice(&e.ifindex.to_le_bytes());
    out.extend_from_slice(&e.pid.to_le_bytes());
    out.extend_from_slice(&e.code.to_le_bytes());
    out.extend_from_slice(&e.payload);
}

pub fn decode_event(b: &[u8]) -> Result<TelemetryEvent, WireError> {
    if b.len() < EVENT_SIZE {
        return Err(WireError::Truncated);
    }
    let u64_at = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
    let u32_at = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
    let mut payload = [0u8; PAYLOAD_LEN];
    payload.copy_from_slice(&b[32..32 + PAYLOAD_LEN]);
    Ok(TelemetryEvent {
        timestamp_ns: u64_at(0),
        seq_id: u64_at(8),
        kind: b[16],
        flags: b[17],
        payload_len: u16::from_le_bytes([b[18], b[19]]),
        ifindex: u32_at(20),
        pid: u32_at(24),
        code: u32_at(28),
        payload,
    })
}

/// Metadata for a batch of events sent from one gateway.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BatchHeader {
    pub gateway_id: u64,
    pub epoch: u32,
    /// Strictly increasing per gateway (persisted by the WAL across restarts);
    /// the store uses it for idempotent, exactly-once application.
    pub batch_id: u64,
    /// CLOCK_REALTIME - CLOCK_MONOTONIC at batch creation; add to an event's
    /// `timestamp_ns` to get Unix wall-clock ns.
    pub mono_to_wall_ns: i64,
    /// Wall-clock ns when the batch was put on the wire (patched on every send);
    /// the store subtracts it from its receive time for twin sync latency.
    pub sent_wall_ns: u64,
    /// Kernel ring-buffer reserve failures (cumulative for this epoch).
    pub kernel_lost: u64,
    /// Events suppressed by edge load shedding (cumulative for this epoch).
    pub shed: u64,
    /// Id of the batch the uplink sent before this one (patched on every
    /// send; 0 = none). The store applies a batch only when it already holds
    /// `prev_batch_id`, so transports that can reorder or lose datagrams
    /// (MQTT-SN over UDP) still deliver every batch exactly once and in order.
    pub prev_batch_id: u64,
}

/// `flags` bits in the batch header.
pub mod batch_flags {
    /// A 32-byte HMAC-SHA256 over the whole encoded batch (CRC included)
    /// follows the CRC, keyed with the gateway's secret token.
    pub const SIGNED: u16 = 1 << 0;
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Batch {
    pub header: BatchHeader,
    pub events: Vec<TelemetryEvent>,
}

const MAGIC: u32 = u32::from_le_bytes(*b"EGB1");
const VERSION: u16 = 2;
/// magic(4) version(2) flags(2) gateway(8) epoch(4) count(4) batch_id(8)
/// offset(8) sent(8) lost(8) shed(8) prev(8)
pub const BATCH_HEADER_LEN: usize = 72;
const FLAGS_OFFSET: usize = 6;
const SENT_WALL_OFFSET: usize = 40;
const PREV_OFFSET: usize = 64;
/// Trailing CRC32 over everything before it.
const CRC_LEN: usize = 4;
/// HMAC-SHA256 trailer of signed batches.
pub const MAC_LEN: usize = 32;

type HmacSha256 = hmac::Hmac<sha2::Sha256>;

fn mac(key: &[u8]) -> HmacSha256 {
    use hmac::Mac;
    HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any length")
}

impl Batch {
    pub fn encoded_len(n_events: usize) -> usize {
        BATCH_HEADER_LEN + n_events * EVENT_SIZE + CRC_LEN
    }

    pub fn encode(&self) -> Vec<u8> {
        let h = &self.header;
        let mut out = Vec::with_capacity(Self::encoded_len(self.events.len()));
        out.extend_from_slice(&MAGIC.to_le_bytes());
        out.extend_from_slice(&VERSION.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&h.gateway_id.to_le_bytes());
        out.extend_from_slice(&h.epoch.to_le_bytes());
        out.extend_from_slice(&(self.events.len() as u32).to_le_bytes());
        out.extend_from_slice(&h.batch_id.to_le_bytes());
        out.extend_from_slice(&h.mono_to_wall_ns.to_le_bytes());
        debug_assert_eq!(out.len(), SENT_WALL_OFFSET);
        out.extend_from_slice(&h.sent_wall_ns.to_le_bytes());
        out.extend_from_slice(&h.kernel_lost.to_le_bytes());
        out.extend_from_slice(&h.shed.to_le_bytes());
        debug_assert_eq!(out.len(), PREV_OFFSET);
        out.extend_from_slice(&h.prev_batch_id.to_le_bytes());
        debug_assert_eq!(out.len(), BATCH_HEADER_LEN);
        for e in &self.events {
            encode_event(e, &mut out);
        }
        let crc = crc32fast::hash(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        out
    }

    /// Rewrite `sent_wall_ns` in an already encoded, unsigned batch (and fix
    /// the CRC), so a batch replayed from the WAL carries its real send time.
    pub fn patch_sent_wall_ns(buf: &mut [u8], sent_wall_ns: u64) -> Result<(), WireError> {
        Self::patch_for_send(buf, sent_wall_ns, None)
    }

    /// Stamp the send-time fields (`sent_wall_ns` and, if given,
    /// `prev_batch_id`) into an unsigned encoded batch and fix its CRC.
    pub fn patch_for_send(buf: &mut [u8], sent_wall_ns: u64, prev_batch_id: Option<u64>) -> Result<(), WireError> {
        if buf.len() < BATCH_HEADER_LEN + CRC_LEN {
            return Err(WireError::Truncated);
        }
        buf[SENT_WALL_OFFSET..SENT_WALL_OFFSET + 8].copy_from_slice(&sent_wall_ns.to_le_bytes());
        if let Some(p) = prev_batch_id {
            buf[PREV_OFFSET..PREV_OFFSET + 8].copy_from_slice(&p.to_le_bytes());
        }
        let body = buf.len() - CRC_LEN;
        let crc = crc32fast::hash(&buf[..body]);
        buf[body..].copy_from_slice(&crc.to_le_bytes());
        Ok(())
    }

    /// Sign an unsigned encoded batch with the gateway's secret: sets the
    /// SIGNED flag, fixes the CRC and appends HMAC-SHA256 over all of it.
    pub fn sign(buf: &mut Vec<u8>, key: &[u8]) -> Result<(), WireError> {
        use hmac::Mac;
        if buf.len() < BATCH_HEADER_LEN + CRC_LEN {
            return Err(WireError::Truncated);
        }
        let flags = u16::from_le_bytes([buf[FLAGS_OFFSET], buf[FLAGS_OFFSET + 1]]) | batch_flags::SIGNED;
        buf[FLAGS_OFFSET..FLAGS_OFFSET + 2].copy_from_slice(&flags.to_le_bytes());
        let body = buf.len() - CRC_LEN;
        let crc = crc32fast::hash(&buf[..body]);
        buf[body..].copy_from_slice(&crc.to_le_bytes());
        let mut m = mac(key);
        m.update(buf);
        buf.extend_from_slice(&m.finalize().into_bytes());
        Ok(())
    }

    /// True if the batch carries an HMAC trailer.
    pub fn is_signed(buf: &[u8]) -> bool {
        buf.len() > FLAGS_OFFSET + 1
            && u16::from_le_bytes([buf[FLAGS_OFFSET], buf[FLAGS_OFFSET + 1]]) & batch_flags::SIGNED != 0
    }

    /// Check the HMAC of a signed batch in constant time.
    pub fn verify(buf: &[u8], key: &[u8]) -> Result<(), WireError> {
        use hmac::Mac;
        if !Self::is_signed(buf) {
            return Err(WireError::Unsigned);
        }
        if buf.len() < BATCH_HEADER_LEN + CRC_LEN + MAC_LEN {
            return Err(WireError::Truncated);
        }
        let (data, tag) = buf.split_at(buf.len() - MAC_LEN);
        let mut m = mac(key);
        m.update(data);
        m.verify_slice(tag).map_err(|_| WireError::BadSignature)
    }

    /// Read just the header (after validating magic, version, length and CRC).
    pub fn decode_header(buf: &[u8]) -> Result<(BatchHeader, usize), WireError> {
        if buf.len() < BATCH_HEADER_LEN + CRC_LEN {
            return Err(WireError::Truncated);
        }
        let u64_at = |o: usize| u64::from_le_bytes(buf[o..o + 8].try_into().unwrap());
        let u32_at = |o: usize| u32::from_le_bytes(buf[o..o + 4].try_into().unwrap());
        if u32_at(0) != MAGIC {
            return Err(WireError::BadMagic);
        }
        let version = u16::from_le_bytes([buf[4], buf[5]]);
        if version != VERSION {
            return Err(WireError::UnsupportedVersion(version));
        }
        let count = u32_at(20) as usize;
        let signed = Self::is_signed(buf);
        let len = Self::encoded_len(count);
        if buf.len() != len + if signed { MAC_LEN } else { 0 } {
            return Err(WireError::LengthMismatch);
        }
        let body = len - CRC_LEN;
        if crc32fast::hash(&buf[..body]) != u32_at(body) {
            return Err(WireError::BadChecksum);
        }
        let header = BatchHeader {
            gateway_id: u64_at(8),
            epoch: u32_at(16),
            batch_id: u64_at(24),
            mono_to_wall_ns: u64_at(32) as i64,
            sent_wall_ns: u64_at(40),
            kernel_lost: u64_at(48),
            shed: u64_at(56),
            prev_batch_id: u64_at(PREV_OFFSET),
        };
        Ok((header, count))
    }

    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        let (header, count) = Self::decode_header(buf)?;
        let mut events = Vec::with_capacity(count);
        for i in 0..count {
            let o = BATCH_HEADER_LEN + i * EVENT_SIZE;
            events.push(decode_event(&buf[o..o + EVENT_SIZE])?);
        }
        Ok(Self { header, events })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kind;

    fn ev(seq: u64) -> TelemetryEvent {
        let mut e = TelemetryEvent::zeroed();
        e.timestamp_ns = 1_000 + seq * 10;
        e.seq_id = seq;
        e.kind = kind::SKB_DROP;
        e.flags = 0xA5;
        e.ifindex = 3;
        e.pid = 42;
        e.code = 2;
        e.payload_len = 64;
        for (i, b) in e.payload.iter_mut().enumerate() {
            *b = i as u8 ^ seq as u8;
        }
        e
    }

    fn batch(n: u64) -> Batch {
        Batch {
            header: BatchHeader {
                gateway_id: 0xDEAD_BEEF,
                epoch: 3,
                batch_id: 99,
                mono_to_wall_ns: -5,
                sent_wall_ns: 0,
                kernel_lost: 1,
                shed: 2,
                prev_batch_id: 98,
            },
            events: (0..n).map(ev).collect(),
        }
    }

    #[test]
    fn batch_round_trip() {
        let b = batch(17);
        let enc = b.encode();
        assert_eq!(enc.len(), Batch::encoded_len(17));
        assert_eq!(Batch::decode(&enc).unwrap(), b);
    }

    #[test]
    fn empty_batch_round_trip() {
        let b = batch(0);
        assert_eq!(Batch::decode(&b.encode()).unwrap(), b);
    }

    #[test]
    fn corruption_is_detected() {
        let mut enc = batch(4).encode();
        enc[BATCH_HEADER_LEN + 5] ^= 1;
        assert_eq!(Batch::decode(&enc), Err(WireError::BadChecksum));
        let enc = batch(4).encode();
        assert_eq!(Batch::decode(&enc[..enc.len() - 1]), Err(WireError::LengthMismatch));
        let mut enc = batch(1).encode();
        enc[0] = b'X';
        assert_eq!(Batch::decode(&enc), Err(WireError::BadMagic));
    }

    #[test]
    fn patch_sent_time_keeps_crc_valid() {
        let mut enc = batch(2).encode();
        Batch::patch_sent_wall_ns(&mut enc, 1_700_000_000_000_000_000).unwrap();
        let d = Batch::decode(&enc).unwrap();
        assert_eq!(d.header.sent_wall_ns, 1_700_000_000_000_000_000);
        assert_eq!(d.events, batch(2).events);
    }

    #[test]
    fn signed_batches_verify_only_with_the_right_key() {
        let mut enc = batch(3).encode();
        Batch::patch_for_send(&mut enc, 42, Some(97)).unwrap();
        Batch::sign(&mut enc, b"gateway secret").unwrap();
        assert!(Batch::is_signed(&enc));
        assert_eq!(enc.len(), Batch::encoded_len(3) + MAC_LEN);
        Batch::verify(&enc, b"gateway secret").unwrap();
        assert_eq!(Batch::verify(&enc, b"other secret"), Err(WireError::BadSignature));
        let d = Batch::decode(&enc).unwrap();
        assert_eq!((d.header.sent_wall_ns, d.header.prev_batch_id), (42, 97));
        // Tampering with any byte breaks the signature (and usually the CRC).
        let mut bad = enc.clone();
        bad[BATCH_HEADER_LEN + 1] ^= 1;
        assert_eq!(Batch::verify(&bad, b"gateway secret"), Err(WireError::BadSignature));
        assert_eq!(Batch::verify(&batch(1).encode(), b"gateway secret"), Err(WireError::Unsigned));
    }

    #[test]
    fn stored_event_round_trip_and_ordering() {
        let s = StoredEvent { epoch: 2, ev: ev(5) };
        let mut buf = Vec::new();
        s.encode_into(&mut buf);
        assert_eq!(buf.len(), StoredEvent::ENCODED_LEN);
        assert_eq!(StoredEvent::decode(&buf).unwrap(), s);

        let k = |e, t, s| EventKey { epoch: e, timestamp_ns: t, seq_id: s };
        // epoch dominates, then time, then seq
        assert!(k(1, 999, 999) < k(2, 0, 0));
        assert!(k(1, 5, 9) < k(1, 6, 0));
        assert!(k(1, 5, 1) < k(1, 5, 2));
        assert!(k(1, 5, 7) <= EventKey::end_of(1, 5));
        assert!(EventKey::end_of(1, 5) < k(1, 6, 0));
    }
}
