//! Event store: append-only per-gateway logs, snapshots and the twin API.
pub mod log;
pub mod partition;
pub mod server;
pub mod snapshots;

pub use partition::{IngestOutcome, Partition, PartitionConfig, PartitionMeta};
pub use server::{router, Ack, Store};
