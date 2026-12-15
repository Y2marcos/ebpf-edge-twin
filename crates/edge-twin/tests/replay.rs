use edge_common::synth::{Incident, Synth, SynthConfig, Rng};
use edge_common::{EventKey, StoredEvent};
use edge_twin::*;

fn twin() -> Twin {
    let rules: Rules = serde_json::from_str(SAMPLE_RULES).unwrap();
    Twin::new(Dbc::parse(SAMPLE_DBC).unwrap(), rules)
}

/// `n` events of synthetic traffic spanning ~`span_s` seconds, with an incident,
/// split into two epochs to exercise epoch handling.
fn build(n: usize, span_s: u64, policy: SnapshotPolicy) -> (MemLog, MemSnapshots, Twin) {
    let rate = (n as u64 / span_s).max(1);
    let cfg = SynthConfig {
        can_rate_hz: rate,
        incident: Some(Incident::spread_over(span_s * 1_000_000_000)),
        ..Default::default()
    };
    let twin = twin();
    let mut log = MemLog::new();
    let mut snaps = MemSnapshots::new();
    let mut b = SnapshotBuilder::new(twin.clone(), policy);
    for (i, ev) in Synth::new(cfg).take(n).enumerate() {
        let epoch = if i < n * 9 / 10 { 1 } else { 2 };
        let mut ev = ev;
        if epoch == 2 {
            // ktime and seq restart after the reload
            ev.timestamp_ns -= 900_000_000;
            ev.seq_id -= (n * 9 / 10) as u64;
        }
        let se = StoredEvent { epoch, ev };
        log.push(se).unwrap();
        b.push(&se, &mut snaps).unwrap();
    }
    (log, snaps, twin)
}

#[test]
fn snapshot_seek_equals_genesis_replay() {
    let (log, snaps, twin) = build(60_000, 6, SnapshotPolicy { every_events: 2_000, every_ns: u64::MAX });
    assert!(snaps.indices().len() >= 30);
    let mut rng = Rng::new(7);
    let mut cursor = Replayer::new(twin.clone(), &log, &snaps);
    for _ in 0..40 {
        let n = rng.below(log.len() + 1);
        let stats = cursor.seek_index(n).unwrap();
        assert_eq!(stats.index, n);
        let reference = replay_from_genesis(&twin, &log, n).unwrap();
        assert_eq!(cursor.state().digest(), reference.digest(), "diverged at index {n}");
        assert_eq!(cursor.state(), &reference);
        // A cold replayer must agree with the warm cursor.
        let mut cold = Replayer::new(twin.clone(), &log, &snaps);
        cold.seek_index(n).unwrap();
        assert_eq!(cold.state().digest(), reference.digest());
        assert!(stats.replayed <= 2_000 || stats.snapshot.is_none());
    }
}

#[test]
fn seek_by_time_lands_after_last_event_at_t() {
    let (log, snaps, twin) = build(20_000, 4, SnapshotPolicy::default());
    let mut r = Replayer::new(twin, &log, &snaps);
    let k = log.key_at(12_345).unwrap().unwrap();
    r.seek_time(k.epoch, k.timestamp_ns).unwrap();
    let last = r.state().last_key.unwrap();
    assert!(last.timestamp_ns == k.timestamp_ns && last.epoch == k.epoch);
    let next = log.key_at(r.position()).unwrap();
    assert!(next.is_none_or(|n| n > EventKey::end_of(k.epoch, k.timestamp_ns)));
    // Before the very first event: empty state.
    r.seek_key(&EventKey::MIN).unwrap();
    assert_eq!(r.position(), 0);
    assert_eq!(r.state(), &TwinState::default());
}

#[test]
fn scrubbing_back_and_forth_is_consistent() {
    let (log, snaps, twin) = build(30_000, 5, SnapshotPolicy { every_events: 1_000, every_ns: u64::MAX });
    let mut r = Replayer::new(twin.clone(), &log, &snaps);
    r.seek_index(15_000).unwrap();
    let mid = r.state().digest();
    r.step(500).unwrap();
    r.step(-1_700).unwrap();
    r.step(1_200).unwrap();
    assert_eq!(r.position(), 15_000);
    assert_eq!(r.state().digest(), mid);
    // Stepping past either end clamps.
    r.step(i64::MAX / 2).unwrap();
    assert_eq!(r.position(), log.len());
    r.step(-(i64::MAX / 2)).unwrap();
    assert_eq!(r.position(), 0);
}

#[test]
fn incident_is_reconstructed() {
    let (log, snaps, twin) = build(80_000, 8, SnapshotPolicy::default());
    let mut r = Replayer::new(twin, &log, &snaps);
    r.seek_index(log.len() * 9 / 10).unwrap(); // end of epoch 1
    let s = r.state();
    let tags: Vec<_> = s.derived.alerts.iter().map(|a| a.kind.tag()).collect();
    for want in ["can_timeout", "signal_out_of_range", "drop_burst", "syscall", "connect_denied"] {
        assert!(tags.contains(&want), "missing {want} in {tags:?}");
    }
    assert!(s.signals["EngineData.CoolantTemp"].value > 110.0);
    assert!(s.drops[&2].total >= 400);
    let p = &s.processes[&4242];
    assert_eq!(p.comm, "can-bridge");
    assert_eq!(p.uid, 1001);
    assert!(s.sockets[&4242].contains_key("203.0.113.7:4444"));
    // The BMS extended-id frame decodes through the multiplexer.
    let cv = s.signals["BMS_Status.CellVoltage"].value;
    assert!((3.6..3.8).contains(&cv), "{cv}");
    assert_eq!(s.signals["BMS_Status.PackCurrent"].value, -120.0);
}

#[test]
fn counterfactual_shows_what_new_rules_change() {
    let (log, snaps, twin) = build(80_000, 8, SnapshotPolicy::default());
    let execve = SynthConfig::default().execve_nr;
    let mut rules = (*twin.rules).clone();
    rules.ignore_syscalls.push(execve);
    rules.drop_burst.as_mut().unwrap().max_drops = 1_000;
    rules.signal_limits.insert("EngineData.CoolantTemp".into(), Limit { min: -40.0, max: 95.0 });
    let candidate = twin.with_rules(rules);

    let start = log.len() / 4;
    let rep = counterfactual(&log, &snaps, start..log.len(), 5_000, &twin, &candidate).unwrap();
    let only_b: Vec<_> = rep.only_baseline.iter().map(|a| a.kind.tag()).collect();
    let only_c: Vec<_> = rep.only_candidate.iter().map(|a| a.kind.tag()).collect();
    assert!(only_b.contains(&"syscall"), "{only_b:?}");
    assert!(only_b.contains(&"drop_burst"), "{only_b:?}");
    assert!(!only_b.contains(&"connect_denied"));
    // Tighter coolant limit fires earlier: different triggering event.
    assert!(only_c.contains(&"signal_out_of_range"), "{only_c:?}");
    assert!(rep.baseline_alerts.iter().all(|a| a.index >= start));
    // Same rules on both sides => no diff.
    let same = counterfactual(&log, &snaps, start..log.len(), 0, &twin, &twin).unwrap();
    assert!(same.only_baseline.is_empty() && same.only_candidate.is_empty());
    assert_eq!(same.baseline_digest, same.candidate_digest);
}

#[test]
fn epoch_change_resets_time_detectors() {
    let (log, snaps, twin) = build(20_000, 4, SnapshotPolicy::default());
    let mut r = Replayer::new(twin, &log, &snaps);
    r.seek_index(log.len()).unwrap();
    let s = r.state();
    assert_eq!(s.epoch, 2);
    assert_eq!(s.seq.missing(), 0);
    assert_eq!(s.seq.first, Some(0));
}

#[test]
fn sequence_gaps_are_judged_against_agent_counters() {
    use edge_common::TelemetryEvent;
    let twin = twin();
    let mut s = TwinState::default();
    let mut ev = TelemetryEvent::zeroed();
    ev.kind = edge_common::kind::CAN_FRAME;
    for (i, seq) in [0u64, 1, 2, 7, 8].into_iter().enumerate() {
        ev.seq_id = seq;
        ev.timestamp_ns = 1_000 + i as u64;
        twin.apply(&mut s, &StoredEvent { epoch: 1, ev });
    }
    assert_eq!(s.seq.missing(), 4);
    let gaps = |s: &TwinState| s.derived.alerts.iter().filter(|a| a.kind.tag() == "sequence_gap").count();
    assert_eq!(gaps(&s), 0, "gaps are only judged at agent markers");
    // Agent says it shed all 4: explained, no alert.
    twin.apply(&mut s, &StoredEvent { epoch: 1, ev: TelemetryEvent::agent_stats(1_010, 0, 0, 4, 0) });
    assert_eq!(gaps(&s), 0);
    assert_eq!(s.seq.missing(), 4, "synthetic markers do not count as kernel events");
    // Two more ids vanish without explanation: alert.
    ev.seq_id = 11;
    ev.timestamp_ns = 1_020;
    twin.apply(&mut s, &StoredEvent { epoch: 1, ev });
    twin.apply(&mut s, &StoredEvent { epoch: 1, ev: TelemetryEvent::agent_stats(1_030, 1, 3, 4, 0) });
    assert_eq!(gaps(&s), 1);
    let kinds: Vec<_> = s.derived.alerts.iter().map(|a| a.kind.clone()).collect();
    assert!(kinds.contains(&AlertKind::SequenceGap { missing: 6, explained: 4 }));
    assert!(kinds.contains(&AlertKind::KernelLoss { lost: 3 }));
    assert_eq!(s.edge.kernel_lost, 3);
}

#[test]
fn corrupted_snapshot_is_rejected() {
    let s = TwinState { applied: 5, ..Default::default() };
    let mut b = edge_twin::replay::encode_snapshot(&s);
    assert_eq!(edge_twin::replay::decode_snapshot(&b).unwrap(), s);
    let last = b.len() - 1;
    b[last] ^= 0xFF;
    assert!(edge_twin::replay::decode_snapshot(&b).is_err());
}

#[test]
fn unordered_logs_are_refused() {
    let mut log = MemLog::new();
    let mut e = edge_common::TelemetryEvent::zeroed();
    e.timestamp_ns = 10;
    log.push(StoredEvent { epoch: 1, ev: e }).unwrap();
    e.timestamp_ns = 9;
    assert!(log.push(StoredEvent { epoch: 1, ev: e }).is_err());
}
