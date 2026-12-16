# Anomaly detection

Fixed limits need someone to know the limits. The `anomaly` section of the rules adds detectors that learn what is normal for each gateway from its own traffic and flag large departures. They are part of the deterministic transition function like every other rule: integer bucket boundaries in kernel time, IEEE-754 arithmetic only (add, multiply, divide, square root), ordered maps, so replays and counterfactual runs give identical results on any machine.

| Detector | Learns | Flags | Alert |
|---|---|---|---|
| Signal value | Running mean and standard deviation of every decoded numeric signal (an exact mean for the first `signal_memory` samples, then an exponentially weighted one) | A value more than `signal_z` (6) standard deviations from the mean, once the signal has been watched for `signal_warmup` samples and `signal_warmup_ns` (10 s) | `SignalAnomaly` |
| CAN frame rate | Frames per CAN id per `rate_window_ns` (1 s) bucket | More than `can_rate_factor` (2) times the usual count in a bucket (flooding, frame injection) or less than the usual count divided by it (an id going quiet), for ids that usually send at least `can_min_frames` (50) per bucket | `CanRate` |
| Drop rate | Kernel drops per interface per bucket, counting quiet buckets as zero | More than the usual count plus `drop_z` (6) standard deviations, and at least `drop_min` (20) | `DropSpike` |

Details that keep false alarms down: signals with `VAL_` descriptions (gears, modes) and multiplexer selectors are not judged; a lower bound on the standard deviation (`min_std_fraction`, 1% of the DBC range) keeps a nearly constant signal from alerting on a tiny step; anomalous samples and buckets are not learned, so a fault does not become the new normal; partial buckets (start of an epoch, first appearance of an id) are not learned; time-based state is reset at an epoch change.

The simulator's scripted incident exercises all of them. In `tests/replay.rs` (30 s at 10,000 events/s), the coolant temperature, normally 85 degC plus or minus 1, is flagged at about 95 degC, about 1.5 s before the fixed DBC limit of 110 degC fires; spoofed `EngineData` frames are flagged both as flooding (the spoofer adds 10,000 frames a second to the usual 4,000) and by their 7,900 rpm value; the wheel-speed id going silent is flagged at the end of its first silent second; a 400-drop burst is flagged within milliseconds. The test also checks that nothing else is flagged and that each episode raises exactly one alert.

On the timeline the alerts sit in five lanes (security, signals, CAN bus, drops, data loss); fixed-rule alerts are drawn as bars and learned-baseline anomalies as diamonds.
