#![allow(unknown_lints, clippy::chunks_exact_to_as_chunks)]

#[path = "virtio/cow3/mod.rs"]
pub mod cow3;
pub mod capabilities;
pub mod cow_io;
pub mod cpu_topology;
pub mod crypto;
pub mod power_profile;
pub mod snapshot_codec;
pub mod thp_policy;
pub mod web_display;
