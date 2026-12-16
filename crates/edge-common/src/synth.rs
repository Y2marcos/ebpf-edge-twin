//! Deterministic synthetic telemetry: a CAN bus with a few periodic messages,
//! background kernel drops, and a scripted incident. Used by the agent's
//! `--simulate` mode, the twin's tests and the seek benchmark, so the whole
//! pipeline can be exercised without a kernel, vcan0 or root.

use crate::{alert_flags, alert_payload, can_flags, drop_flags, kind, TelemetryEvent};

/// Small, fast, seedable PRNG (xorshift64*), so every run is reproducible.
#[derive(Clone, Debug)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n.max(1)
    }
}

/// Scripted incident, relative to the start of the trace.
#[derive(Clone, Debug)]
pub struct Incident {
    /// Coolant temperature starts rising past its DBC limit at this time.
    pub overheat_at_ns: u64,
    /// CAN id 0x1A0 (wheel speeds) goes silent for `silence_ns` from this time.
    pub silence_at_ns: u64,
    pub silence_ns: u64,
    /// Burst of RX drops on ifindex 2 starting here.
    pub drop_burst_at_ns: u64,
    pub drop_burst_len: u32,
    /// The `can-bridge` daemon calls execve() and connects to 203.0.113.7:4444.
    pub intrusion_at_ns: u64,
    /// Someone injects spoofed EngineData frames (7,900 rpm) on top of the
    /// real ones, one per CAN slot, for `spoof_ns`.
    pub spoof_at_ns: u64,
    pub spoof_ns: u64,
    /// The rear-right wheel speed sensor sticks at its last reading from
    /// here on, while the other three keep following the vehicle.
    pub stuck_wheel_at_ns: u64,
}

impl Incident {
    /// An incident spread over a trace of `span_ns`.
    pub fn spread_over(span_ns: u64) -> Self {
        Self {
            overheat_at_ns: span_ns / 2,
            silence_at_ns: span_ns / 3,
            silence_ns: 2_000_000_000,
            drop_burst_at_ns: span_ns * 3 / 5,
            drop_burst_len: 400,
            intrusion_at_ns: span_ns * 7 / 10,
            spoof_at_ns: span_ns * 4 / 5,
            spoof_ns: 1_000_000_000,
            stuck_wheel_at_ns: span_ns * 9 / 10,
        }
    }
}

pub struct SynthConfig {
    pub seed: u64,
    /// Total CAN frames per second across all ids.
    pub can_rate_hz: u64,
    /// Kernel time of the first event.
    pub start_ns: u64,
    pub can_ifindex: u32,
    pub net_ifindex: u32,
    /// Background drop probability per CAN frame, in 1/1_000_000.
    pub drop_ppm: u64,
    pub incident: Option<Incident>,
    /// x86_64 or aarch64 numbering for the scripted execve/connect alerts.
    pub execve_nr: u32,
    pub connect_nr: u32,
}

impl Default for SynthConfig {
    fn default() -> Self {
        let (execve_nr, connect_nr) = if cfg!(target_arch = "aarch64") { (221, 203) } else { (59, 42) };
        Self {
            seed: 0x5EED,
            can_rate_hz: 10_000,
            start_ns: 1_000_000_000,
            can_ifindex: 3,
            net_ifindex: 2,
            drop_ppm: 500,
            incident: None,
            execve_nr,
            connect_nr,
        }
    }
}

/// Infinite, deterministic event stream.
pub struct Synth {
    cfg: SynthConfig,
    rng: Rng,
    t: u64,
    seq: u64,
    frame: u64,
    pending: Vec<TelemetryEvent>,
    burst_left: u32,
    burst_fired: bool,
    intrusion_done: bool,
    /// Payload of the last genuine EngineData frame (the spoofer copies it).
    last_engine: [u8; 8],
    /// Raw reading the stuck rear-right wheel sensor repeats.
    stuck_rr: Option<u16>,
}

/// CAN ids used by the generator (match `deploy/twin/gateway.dbc`).
pub const ID_ENGINE: u32 = 0x123;
pub const ID_WHEELS: u32 = 0x1A0;
pub const ID_BMS_EXT: u32 = 0x18FF_00FE;
pub const ID_NOISE_BASE: u32 = 0x600;

impl Synth {
    pub fn new(cfg: SynthConfig) -> Self {
        let rng = Rng::new(cfg.seed);
        let t = cfg.start_ns;
        Self {
            cfg,
            rng,
            t,
            seq: 0,
            frame: 0,
            pending: Vec::new(),
            burst_left: 0,
            burst_fired: false,
            intrusion_done: false,
            last_engine: [0; 8],
            stuck_rr: None,
        }
    }

    fn rel(&self) -> u64 {
        self.t - self.cfg.start_ns
    }

    fn stamp(&mut self, mut e: TelemetryEvent) -> TelemetryEvent {
        e.timestamp_ns = self.t;
        e.seq_id = self.seq;
        self.seq += 1;
        e
    }

    fn can_frame(&mut self) -> Option<TelemetryEvent> {
        let rel = self.rel();
        let n = self.frame;
        self.frame += 1;
        let mut e = TelemetryEvent::zeroed();
        e.kind = kind::CAN_FRAME;
        e.ifindex = self.cfg.can_ifindex;
        e.payload_len = 8;
        // Mix: 40% engine, 30% wheels, 10% BMS, 20% noise ids.
        match n % 10 {
            0..=3 => {
                e.code = ID_ENGINE;
                let rpm = 3000.0 + 800.0 * ((n as f64) / 5000.0).sin();
                let raw_rpm = (rpm / 0.25) as u16;
                let mut temp: i32 = 85 + (self.rng.below(3) as i32) - 1;
                if let Some(inc) = &self.cfg.incident {
                    if rel >= inc.overheat_at_ns {
                        // +1 degC per 100 ms after the fault, capped at 215
                        temp = (temp + ((rel - inc.overheat_at_ns) / 100_000_000) as i32).min(215);
                    }
                }
                e.payload[0..2].copy_from_slice(&raw_rpm.to_le_bytes());
                e.payload[2] = (temp + 40) as u8;
                e.payload[3] = 0;
                e.payload[4] = (self.rng.below(100)) as u8;
                // Gear: Drive, or Neutral once the engine protects itself.
                e.payload[5] = if temp > 120 { 2 } else { 3 };
                self.last_engine.copy_from_slice(&e.payload[..8]);
            }
            4..=6 => {
                if let Some(inc) = &self.cfg.incident {
                    if rel >= inc.silence_at_ns && rel < inc.silence_at_ns + inc.silence_ns {
                        return None;
                    }
                }
                e.code = ID_WHEELS;
                // Vehicle speed follows engine speed (fixed gear): 40 km/h
                // at 3,000 rpm, so the four wheels move together.
                let rpm = 3000.0 + 800.0 * ((n as f64) / 5000.0).sin();
                let base = (rpm * 4000.0 / 3000.0) as u16 - 10; // 0.01 km/h
                let stuck = self.cfg.incident.as_ref().is_some_and(|inc| rel >= inc.stuck_wheel_at_ns);
                for w in 0..4 {
                    let mut v = base + self.rng.below(20) as u16;
                    if w == 3 && stuck {
                        v = *self.stuck_rr.get_or_insert(v);
                    }
                    e.payload[w * 2..w * 2 + 2].copy_from_slice(&v.to_le_bytes());
                }
            }
            7 => {
                e.code = ID_BMS_EXT;
                e.flags = can_flags::EFF;
                let page = (n / 10 % 2) as u8;
                e.payload[0] = page;
                let v: u16 = if page == 0 { 3650 + self.rng.below(50) as u16 } else { (-1200i16) as u16 };
                e.payload[1..3].copy_from_slice(&v.to_le_bytes());
            }
            _ => {
                e.code = ID_NOISE_BASE + (self.rng.below(16) as u32);
                for b in &mut e.payload[..8] {
                    *b = self.rng.below(256) as u8;
                }
            }
        }
        Some(e)
    }

    fn drop_event(&self, ifindex: u32, reason: u32) -> TelemetryEvent {
        let mut e = TelemetryEvent::zeroed();
        e.kind = kind::SKB_DROP;
        e.flags = drop_flags::L3_PAYLOAD;
        e.ifindex = ifindex;
        e.code = reason;
        e.payload_len = 20;
        e.payload[0] = 0x45; // IPv4, IHL 5
        e.payload[9] = 17; // UDP
        e.payload[12..16].copy_from_slice(&[10, 0, 0, 2]);
        e.payload[16..20].copy_from_slice(&[10, 0, 0, 1]);
        e
    }

    fn alert(&self, pid: u32, comm: &str, nr: u32, flags: u8, sockaddr: Option<[u8; 16]>) -> TelemetryEvent {
        let mut e = TelemetryEvent::zeroed();
        e.kind = kind::SYSCALL_ALERT;
        e.flags = flags;
        e.pid = pid;
        e.code = nr;
        e.payload_len = alert_payload::LEN as u16;
        let c = comm.as_bytes();
        e.payload[..c.len().min(15)].copy_from_slice(&c[..c.len().min(15)]);
        e.payload[alert_payload::UID..alert_payload::UID + 4].copy_from_slice(&1001u32.to_le_bytes());
        if let Some(sa) = sockaddr {
            e.payload[alert_payload::SOCKADDR..alert_payload::SOCKADDR + 16].copy_from_slice(&sa);
        }
        e
    }
}

impl Iterator for Synth {
    type Item = TelemetryEvent;

    fn next(&mut self) -> Option<TelemetryEvent> {
        loop {
            if let Some(e) = self.pending.pop() {
                return Some(self.stamp(e));
            }
            // Advance time by one CAN slot (with +-10% jitter).
            let slot = 1_000_000_000 / self.cfg.can_rate_hz.max(1);
            self.t += slot - slot / 10 + self.rng.below(slot / 5 + 1);
            let rel = self.rel();

            if let Some(inc) = self.cfg.incident.clone() {
                if rel >= inc.drop_burst_at_ns && !self.burst_fired {
                    self.burst_fired = true;
                    self.burst_left = inc.drop_burst_len;
                }
                if rel >= inc.intrusion_at_ns && !self.intrusion_done {
                    self.intrusion_done = true;
                    let (execve, connect) = (self.cfg.execve_nr, self.cfg.connect_nr);
                    let mut sa = [0u8; 16];
                    sa[0..2].copy_from_slice(&2u16.to_le_bytes()); // AF_INET
                    sa[2..4].copy_from_slice(&4444u16.to_be_bytes());
                    sa[4..8].copy_from_slice(&[203, 0, 113, 7]);
                    // pending is a stack: push in reverse order of emission
                    self.pending.push(self.alert(4242, "can-bridge", connect, alert_flags::CONNECT_DENIED, Some(sa)));
                    self.pending.push(self.alert(
                        4242,
                        "can-bridge",
                        execve,
                        alert_flags::SYSCALL_NOT_ALLOWED | alert_flags::HIGH_PRIORITY,
                        None,
                    ));
                }
            }
            if self.burst_left > 0 {
                self.burst_left -= 1;
                let ifx = self.cfg.net_ifindex;
                self.pending.push(self.drop_event(ifx, 2 /* SKB_DROP_REASON_NOT_SPECIFIED */));
            } else if self.rng.below(1_000_000) < self.cfg.drop_ppm {
                let ifx = self.cfg.net_ifindex;
                let reason = [2u32, 3, 5, 6][self.rng.below(4) as usize];
                self.pending.push(self.drop_event(ifx, reason));
            }
            if let Some(e) = self.can_frame() {
                self.pending.insert(0, e);
            }
            if let Some(inc) = &self.cfg.incident {
                if rel >= inc.spoof_at_ns && rel < inc.spoof_at_ns + inc.spoof_ns {
                    let mut e = TelemetryEvent::zeroed();
                    e.kind = kind::CAN_FRAME;
                    e.ifindex = self.cfg.can_ifindex;
                    e.code = ID_ENGINE;
                    e.payload_len = 8;
                    e.payload[..8].copy_from_slice(&self.last_engine);
                    e.payload[0..2].copy_from_slice(&((7_900.0f64 / 0.25) as u16).to_le_bytes());
                    self.pending.insert(0, e);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_and_ordered() {
        let mk =
            || Synth::new(SynthConfig { incident: Some(Incident::spread_over(2_000_000_000)), ..Default::default() });
        let a: Vec<_> = mk().take(30_000).collect();
        let b: Vec<_> = mk().take(30_000).collect();
        assert_eq!(a, b);
        for w in a.windows(2) {
            assert!(w[0].timestamp_ns <= w[1].timestamp_ns);
            assert_eq!(w[0].seq_id + 1, w[1].seq_id);
        }
        assert!(a.iter().any(|e| e.kind == kind::SYSCALL_ALERT));
        assert!(a.iter().filter(|e| e.kind == kind::SKB_DROP).count() >= 400);
    }
}
