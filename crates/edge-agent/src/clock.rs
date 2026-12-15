//! Mapping kernel monotonic time (what `bpf_ktime_get_ns()` returns) to wall
//! clock time. The offset is sampled per batch so NTP slews are tracked.

fn now(clock: libc::clockid_t) -> i128 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: valid clock id and out pointer.
    unsafe { libc::clock_gettime(clock, &mut ts) };
    ts.tv_sec as i128 * 1_000_000_000 + ts.tv_nsec as i128
}

/// CLOCK_MONOTONIC in ns: the same clock as `bpf_ktime_get_ns()`.
pub fn monotonic_ns() -> u64 {
    now(libc::CLOCK_MONOTONIC) as u64
}

pub fn wall_ns() -> u64 {
    now(libc::CLOCK_REALTIME) as u64
}

/// `CLOCK_REALTIME - CLOCK_MONOTONIC`, read between two monotonic samples and
/// taking the tightest of a few tries, so the error is bounded by half the
/// best bracket (typically well under a microsecond).
pub fn mono_to_wall_offset_ns() -> i64 {
    let mut best: Option<(i128, i128)> = None;
    for _ in 0..5 {
        let m1 = now(libc::CLOCK_MONOTONIC);
        let r = now(libc::CLOCK_REALTIME);
        let m2 = now(libc::CLOCK_MONOTONIC);
        let width = m2 - m1;
        let off = r - (m1 + m2) / 2;
        if best.is_none_or(|(w, _)| width < w) {
            best = Some((width, off));
        }
    }
    best.unwrap().1 as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offset_maps_monotonic_to_wall() {
        let off = mono_to_wall_offset_ns();
        let mapped = monotonic_ns() as i128 + off as i128;
        let wall = wall_ns() as i128;
        assert!((mapped - wall).abs() < 5_000_000, "mapped {mapped} vs wall {wall}");
    }
}
