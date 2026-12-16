//! Adaptive load shedding.
//!
//! Normal operation forwards every frame. When the kernel ring buffer passes
//! `fill_enter` (75%), non-critical CAN ids switch to delta compression: a
//! frame is forwarded only if its payload changed since the last forwarded
//! frame of that id, or if `keepalive_ns` passed (so the twin's CAN timeout
//! detector does not mistake compression for a silent ECU). Drops, security
//! alerts, critical ids and RTR/error frames are never shed. Shedding stops
//! once fill falls below `fill_exit` (hysteresis), or optionally while the bus
//! rate exceeds `shed_above_rate_hz`.

use edge_common::{can_flags, kind, TelemetryEvent, PAYLOAD_LEN};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ShedConfig {
    pub fill_enter: f64,
    pub fill_exit: f64,
    /// Also shed while the CAN rate is above this many frames/s (None = only fill-driven).
    pub shed_above_rate_hz: Option<u64>,
    /// Forward an unchanged frame at least this often per id.
    pub keepalive_ns: u64,
    /// CAN keys (bit 31 = extended) that are always forwarded.
    pub critical_can_ids: BTreeSet<u32>,
}

impl Default for ShedConfig {
    fn default() -> Self {
        Self {
            fill_enter: 0.75,
            fill_exit: 0.50,
            shed_above_rate_hz: None,
            keepalive_ns: 100_000_000,
            critical_can_ids: BTreeSet::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Mode {
    Normal,
    DeltaCompress,
}

struct Last {
    data: [u8; PAYLOAD_LEN],
    len: u16,
    ts: u64,
}

pub struct Shedder {
    cfg: ShedConfig,
    fill_high: bool,
    window_start: Option<u64>,
    window_frames: u64,
    rate_hz: u64,
    last: HashMap<(u32, u32), Last>,
    /// Frames suppressed (cumulative).
    pub shed: u64,
}

impl Shedder {
    /// Replace the CAN keys that are never shed (OTA rules).
    pub fn set_critical(&mut self, ids: impl IntoIterator<Item = u32>) {
        self.cfg.critical_can_ids = ids.into_iter().collect();
    }

    pub fn new(cfg: ShedConfig) -> Self {
        Self { cfg, fill_high: false, window_start: None, window_frames: 0, rate_hz: 0, last: HashMap::new(), shed: 0 }
    }

    /// Feed the latest ring-buffer fill ratio (0.0 to 1.0).
    pub fn set_fill(&mut self, fill: f64) {
        if !self.fill_high && fill >= self.cfg.fill_enter {
            self.fill_high = true;
            tracing::warn!(fill, "ring buffer above threshold: delta-compressing non-critical CAN ids");
        } else if self.fill_high && fill <= self.cfg.fill_exit {
            self.fill_high = false;
            tracing::info!(fill, "ring buffer drained: forwarding every frame again");
        }
    }

    pub fn mode(&self) -> Mode {
        let rate_high = self.cfg.shed_above_rate_hz.is_some_and(|r| self.rate_hz > r);
        if self.fill_high || rate_high {
            Mode::DeltaCompress
        } else {
            Mode::Normal
        }
    }

    /// CAN frames/s over the last complete one-second window (kernel time).
    pub fn rate_hz(&self) -> u64 {
        self.rate_hz
    }

    /// Decide whether to forward `ev`.
    pub fn admit(&mut self, ev: &TelemetryEvent) -> bool {
        if ev.kind != kind::CAN_FRAME {
            return true;
        }
        let ts = ev.timestamp_ns;
        match self.window_start {
            Some(start) if ts >= start && ts - start < 1_000_000_000 => {}
            Some(start) if ts >= start => {
                self.rate_hz = self.window_frames * 1_000_000_000 / (ts - start);
                self.window_start = Some(ts);
                self.window_frames = 0;
            }
            _ => {
                self.window_start = Some(ts);
                self.window_frames = 0;
            }
        }
        self.window_frames += 1;

        let key = (ev.ifindex, ev.can_key());
        let critical = self.cfg.critical_can_ids.contains(&key.1) || ev.flags & (can_flags::RTR | can_flags::ERR) != 0;
        let compress = self.mode() == Mode::DeltaCompress && !critical;
        let data = ev.data();
        let forward = match self.last.get(&key) {
            Some(l) if compress => {
                l.len as usize != data.len() || &l.data[..data.len()] != data || ts.saturating_sub(l.ts) >= self.cfg.keepalive_ns
            }
            _ => true,
        };
        if forward {
            let l = self.last.entry(key).or_insert(Last { data: [0; PAYLOAD_LEN], len: 0, ts });
            l.data = ev.payload;
            l.len = ev.payload_len;
            l.ts = ts;
        } else {
            self.shed += 1;
        }
        forward
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(id: u32, ts: u64, b0: u8) -> TelemetryEvent {
        let mut e = TelemetryEvent::zeroed();
        e.kind = kind::CAN_FRAME;
        e.code = id;
        e.timestamp_ns = ts;
        e.payload_len = 8;
        e.payload[0] = b0;
        e
    }

    #[test]
    fn forwards_everything_when_ring_is_healthy() {
        let mut s = Shedder::new(ShedConfig::default());
        s.set_fill(0.7);
        assert!((0..100).all(|i| s.admit(&frame(0x100, i * 1_000, 1))));
        assert_eq!(s.shed, 0);
    }

    #[test]
    fn delta_compresses_with_hysteresis_and_keepalive() {
        let cfg = ShedConfig { critical_can_ids: [0x7FF].into(), ..Default::default() };
        let mut s = Shedder::new(cfg);
        assert!(s.admit(&frame(0x100, 0, 1)));
        s.set_fill(0.8);
        assert_eq!(s.mode(), Mode::DeltaCompress);
        assert!(!s.admit(&frame(0x100, 1_000, 1)), "unchanged payload is shed");
        assert!(s.admit(&frame(0x100, 2_000, 2)), "changed payload is forwarded");
        assert!(!s.admit(&frame(0x100, 3_000, 2)));
        assert!(s.admit(&frame(0x100, 2_000 + 100_000_000, 2)), "keepalive after 100 ms");
        assert!(s.admit(&frame(0x7FF, 4_000, 9)) && s.admit(&frame(0x7FF, 5_000, 9)), "critical ids never shed");
        let mut drop = frame(0, 6_000, 0);
        drop.kind = kind::SKB_DROP;
        assert!(s.admit(&drop));
        s.set_fill(0.6);
        assert_eq!(s.mode(), Mode::DeltaCompress, "hysteresis: still shedding at 60%");
        s.set_fill(0.5);
        assert_eq!(s.mode(), Mode::Normal);
        assert!(s.admit(&frame(0x100, 7_000, 2)));
        assert_eq!(s.shed, 2);
    }

    #[test]
    fn optional_rate_trigger() {
        let cfg = ShedConfig { shed_above_rate_hz: Some(5_000), ..Default::default() };
        let mut s = Shedder::new(cfg);
        // 8 kHz for just over two seconds of kernel time.
        for i in 0..17_000u64 {
            s.admit(&frame(0x100, 1 + i * 125_000, 1));
        }
        assert!(s.rate_hz() >= 7_900 && s.rate_hz() <= 8_100, "{}", s.rate_hz());
        assert_eq!(s.mode(), Mode::DeltaCompress);
        assert!(s.shed > 0);
    }
}
