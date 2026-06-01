//! Generated IP address range catalog (`IpAddressRanges`).
//!
//! The actual constants are emitted by `build.rs` from `config/IPAddressRanges.json`.
//! See the General spec §5 for the authoritative list and rationale.

include!(concat!(env!("OUT_DIR"), "/ip_ranges_generated.rs"));
