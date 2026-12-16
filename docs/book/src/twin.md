# Digital twin

Source: `crates/edge-twin/src/`.

The twin is the transition function `S_t = f(S_{t-1}, E_t)` in `engine.rs`. `Twin::apply` reads only the state, the event, the DBC and the rules: no clock, no I/O, no randomness, and only ordered containers, so two replays of the same log produce byte-identical states on any machine (checked by a 64-bit digest in the tests and the benchmark).

**State (`state.rs`).** Last frame, count and inter-arrival period per interface and CAN id; decoded signal values (`Message.Signal`) through the DBC, with their value-table label; per-interface drop counters by reason and protocol; processes and outbound connections seen in security events; sequence tracking; the gateway's architecture and agent loss counters; and the rule-dependent part (alert history and detector windows) kept separately in `Derived`.

**DBC decoding (`dbc.rs`).** `BO_`/`SG_` with Intel and Motorola byte order, signed values, factor and offset, ranges, units, multiplexed signals (`M`/`mN`), and `VAL_` value descriptions, so `EngineData.Gear` shows as "Drive" rather than 3. Extended ids use the DBC convention of bit 31 set.

**Syscall names (`syscalls.rs`).** Syscall numbers differ between x86_64 and aarch64. The agent reports its architecture in the stats markers and the twin records it, so the API and the UI show `execve (59)` on an x86_64 gateway and `execve (221)` on an arm64 one.

**Rules (`Rules`, loaded from JSON, sample in `deploy/twin/rules.json`).** Fixed-limit rules: drop bursts per interface (N drops in a sliding window), signal ranges (explicit limits or DBC ranges), CAN id timeouts, syscall alerts with an accept list, unexplained sequence gaps, and ring-buffer losses. A flagged signal is re-armed only after it has been back inside its range for `signal_rearm_ns` (1 s), so good and bad frames interleaving, as with a spoofer on the bus, raise one alert per episode. The learned-baseline detectors are described below.

**Seeking (`replay.rs`).** A snapshot at index `n` is the state after events `[0, n)`. To show time `T`, the replayer finds `n` = number of events with key `<= T` (binary search), loads the nearest snapshot at or before `n`, and applies the remaining events. A scrubbing cursor continues forward from its current position when that is closer than reloading. Worst case is one snapshot decode plus fewer than 10,000 events.

**Counterfactual replay.** `counterfactual()` replays a log range under the production rules and under candidate rules side by side and returns both alert lists plus the alerts raised only by one of them. Snapshots contain production detector state, so both runs start from the snapshot's rule-independent state with cold detectors; a warm-up range lets windowed detectors fill before the compared range begins. The UI shows the two runs next to each other on aligned timelines (hovering one draws a guide line on both), lists every alert of each run with the ones the other run did not raise highlighted, and totals the change per alert type. Preset buttons apply common edits (accept `execve`, tighten the coolant limit, raise the drop-burst threshold, turn off the learned detectors) to the rules being edited.
