# Limitations and next steps

- Run on real CAN hardware (a CM4 with an MCP2518FD, an i.MX8M Plus with FlexCAN) and run `scripts/bench-overhead.sh` there; measure LTE latency with the MQTT-SN uplink.
- Build a Yocto and a Buildroot image with the provided layer and external tree.
- The learned detectors are univariate (one signal, one id, one interface at a time); correlations between signals are not modelled.
- MQTT-SN traffic is signed but not encrypted (DTLS is not implemented). Use `wss://` where confidentiality matters.
- The read API and the UI have no authentication of their own.
- The store holds a gateway's lock during a seek and runs on one machine; very large fleets would want sharding across stores.
- Retention removes whole segments, so a gateway's disk use moves in steps of one packed segment; a budget should be several segments large.
- Root-cause hints are heuristics over the alert history: they link alerts by subject and timing, not by a causal model of the vehicle, and list unrelated alerts that began shortly before as context rather than deciding between them.
- Over-the-air probe updates in `--simulate` mode only start a new epoch; the probe switch and rollback on a real kernel are tested in CI but not yet on an arm64 board.
- Notifications are sent at most once per attempt with three retries; there is no persistent outbox, so alerts raised while a sink is down for longer than the retries are counted as failed, not delivered later.
- The probe object is built per architecture because `pt_regs` layout and syscall numbers differ.
