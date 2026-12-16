# Anomaly detection

Fixed limits need someone to know the limits. The `anomaly` section of the rules adds detectors that learn what is normal for each gateway from its own traffic and flag large departures. They are part of the deterministic transition function like every other rule: integer bucket boundaries in kernel time, IEEE-754 arithmetic only (add, multiply, divide, square root), ordered maps, so replays and counterfactual runs give identical results on any machine.

| Detector | Learns | Flags | Alert |
|---|---|---|---|
| Signal value | Running mean and standard deviation of every decoded numeric signal (an exact mean for the first `signal_memory` samples, then an exponentially weighted one) | A value more than `signal_z` (6) standard deviations from the mean, once the signal has been watched for `signal_warmup` samples and `signal_warmup_ns` (10 s) | `SignalAnomaly` |
| Correlated signals | For every message with three or more plain numeric signals of the same unit (the four `WheelSpeeds`), how far each signal usually sits from the median of the others: mean and standard deviation of that residual | A residual more than `correlation_z` (6) standard deviations from its usual value, with a floor of `correlation_min_std_fraction` (0.4% of the DBC range); same warm-up as signal values | `CorrelationBreak` |
| CAN frame rate | Frames per CAN id per `rate_window_ns` (1 s) bucket | More than `can_rate_factor` (2) times the usual count in a bucket (flooding, frame injection) or less than the usual count divided by it (an id going quiet), for ids that usually send at least `can_min_frames` (50) per bucket | `CanRate` |
| Drop rate | Kernel drops per interface per bucket, counting quiet buckets as zero | More than the usual count plus `drop_z` (6) standard deviations, and at least `drop_min` (20) | `DropSpike` |

Details that keep false alarms down: signals with `VAL_` descriptions (gears, modes) and multiplexer selectors are not judged; a lower bound on the standard deviation (`min_std_fraction`, 1% of the DBC range) keeps a nearly constant signal from alerting on a tiny step; anomalous samples and buckets are not learned, so a fault does not become the new normal; partial buckets (start of an epoch, first appearance of an id) are not learned; time-based state is reset at an epoch change.

## Faults only visible across signals

A wheel speed sensor that sticks, or a cell sensor that freezes, keeps reporting a plausible value: inside the DBC range and inside the spread the signal has shown all day, so neither a fixed limit nor the single-signal detector can see it. What changes is the relation to its peers. The correlation detector compares each signal of a group with the median of the other signals of the same frame (the median, so one broken sensor cannot drag its peers' reference along), learns the usual distance (a constant offset, such as a slightly smaller tyre, is learned, not flagged), and flags the signal whose distance leaves that band. The alert names the signal, its value, what the peers say it should read and which peers were compared:

```text
Signals disagree: WheelSpeeds.RR = 34.0, its peers (FL, FR, RL) say 40.1 +- 1.00 (6.0 sigma)
```

![A stuck rear-right wheel sensor caught by the correlation detector, with its root-cause hint](screenshots/15-stuck-wheel-correlation.png)

A flagged signal is re-armed only after it has agreed with its peers for `correlation_rearm_ns` (30 s): a stuck sensor matches the others whenever the real value passes the stuck one, and that is not a recovery. Its root-cause onset is the first frame where the distance passed `onset_z` (2) standard deviations, and its subject is `<signal> vs peers`, so it can be filtered, folded and explained like any other alert. Groups are formed per message and unit, from the DBC alone: no configuration is needed, and messages whose signals have different units (rpm, degC, %) are not grouped.

The simulator's scripted incident exercises all of them. In `tests/replay.rs` (30 s at 10,000 events/s), the coolant temperature, normally 85 degC plus or minus 1, is flagged at about 95 degC, about 1.5 s before the fixed DBC limit of 110 degC fires; spoofed `EngineData` frames are flagged both as flooding (the spoofer adds 10,000 frames a second to the usual 4,000) and by their 7,900 rpm value; the wheel-speed id going silent is flagged at the end of its first silent second; a 400-drop burst is flagged within milliseconds; and when the rear-right wheel sensor sticks while the vehicle speed keeps sweeping between 30 and 50 km/h, only the correlation detector notices, within a second, and only for that wheel. The test also checks that nothing else is flagged and that each episode raises exactly one alert.

On the timeline the alerts sit in five lanes (security, signals, CAN bus, drops, data loss); fixed-rule alerts are drawn as bars and learned-baseline anomalies as diamonds.
