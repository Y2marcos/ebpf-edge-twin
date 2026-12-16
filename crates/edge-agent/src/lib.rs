//! Edge agent library: everything except the binary's wiring, so it can be
//! tested without a kernel.
pub mod btf;
pub mod clock;
pub mod config;
pub mod http;
pub mod mqttsn;
pub mod ota;
pub mod pipeline;
#[cfg(feature = "ebpf")]
pub mod probes;
pub mod shed;
pub mod sim;
pub mod uplink;
pub mod wal;
