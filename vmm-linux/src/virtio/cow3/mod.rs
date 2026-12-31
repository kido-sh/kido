pub mod cli;
pub mod config;
pub mod delta;
pub mod disk;
pub mod format;
pub mod gc;
pub mod manifest;
pub mod radix;
pub mod segment;
#[cfg(test)]
mod tests;

pub use crate::crypto::ZeroizingKey;
pub use cli::{resolve_cow3_cli_config, resolve_cow3_cli_patch, run_cow3_cli};
pub use config::{Cow3Config, Cow3ConfigPatch, Cow3Profile};
pub use delta::{
    inspect_delta_file, DeltaExportStats, DeltaHeader, DeltaImportStats, DELTA_FLAG_BASE_SPARSE_HASH,
    DELTA_FLAG_INCREMENTAL, DELTA_HDR_BYTES, DELTA_KIND_DATA, DELTA_KIND_TOMBSTONE, DELTA_MAGIC,
    DELTA_TRAILER_BYTES, DELTA_TRAILER_MAGIC, DELTA_VERSION,
};
pub use disk::{
    generate_strict_key_file, read_strict_key_file, write_tip_file_atomic,
    write_tip_file_atomic_typed, zeroize_and_unlink_key_file, CompactStats, Cow3Arena, Cow3Disk,
    Cow3InspectInfo, Cow3ReadSink, Cow3RoExportHandle, Cow3SnapSummary, DirectReadExtent,
    DirectReadPlan, DirtyBlock, EpochLease, PreparedSharedFlushTip, TipWriteError,
    HEADER_FILE_NAME, MANIFEST_FILE_NAME,
};
pub use format::{
    constant_time_eq32, Cow3Descriptor, Cow3VolumeHeader, PhysAddr, COW3_HDR_BYTES, COW3_MAGIC,
};
pub use gc::GcStats;
pub use manifest::SnapRecord;
pub use radix::{Leaf16Entry, RadixGeometry};
