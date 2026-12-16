//! Deterministic digital twin of an edge gateway.
//!
//! * [`engine::Twin::apply`] is the pure transition `S_t = f(S_{t-1}, E_t)`.
//! * [`replay`] adds snapshots, sub-second seeking, scrubbing and
//!   counterfactual replay against modified rules.
//! * [`dbc`] decodes CAN signals from a DBC file.
//! * [`explain()`] turns the onsets recorded with every alert into root-cause
//!   hints.
//!
//! The crate does no I/O and never reads a clock; storage is behind the
//! [`replay::EventLog`] and [`replay::SnapshotStore`] traits.

pub mod dbc;
pub mod engine;
pub mod explain;
pub mod replay;
pub mod state;
pub mod syscalls;
pub mod text;

pub use dbc::Dbc;
pub use engine::{Limit, Rules, Twin};
pub use replay::{
    counterfactual, replay_from_genesis, CounterfactualReport, EventLog, MemLog, MemSnapshots, Replayer,
    SeekStats, SnapshotBuilder, SnapshotPolicy, SnapshotSink, SnapshotStore,
};
pub use explain::{explain, Explanation};
pub use state::{Alert, AlertKind, Onset, TwinState};
pub use text::{describe, onset_text};
pub use syscalls::{arch_name, syscall_name};

/// The sample DBC shipped in `deploy/twin/gateway.dbc` (matches the synthetic
/// traffic generator in `edge_common::synth`).
pub const SAMPLE_DBC: &str = include_str!("../../../deploy/twin/gateway.dbc");
/// The sample rules shipped in `deploy/twin/rules.json`.
pub const SAMPLE_RULES: &str = include_str!("../../../deploy/twin/rules.json");
