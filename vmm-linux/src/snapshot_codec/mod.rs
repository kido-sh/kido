//! Parallel SIMD zero-page scanner, pure-Rust LZ4 block codec, GF(2) Castagnoli
//! CRC32C combiner, per-chip codec policy, RAII atomic file publication, and
//! scoped multi-core `KLSN0001` archive engine.

pub mod atomic_io;
pub mod chunked;
pub mod cli;
pub mod crc32c_combine;
pub mod lz4_block;
pub mod parallel;
pub mod policy;
pub mod zero_scan;

#[cfg(test)]
mod tests;

pub use atomic_io::{with_atomic_output_file, AtomicTarget, AtomicTempFile, FilePathKey};
pub use chunked::{
    EncodedStateRef, KlsnArchiveStats, KlsnDirEntry, KlsnHeader, CHUNK_CODEC_LZ4,
    CHUNK_CODEC_RAW, CHUNK_CODEC_ZERO, KLSN_DIR_ENTRY_BYTES, KLSN_FLAG_HAS_STATE,
    KLSN_HEADER_BYTES, KLSN_MAGIC, KLSN_VERSION, MAX_ARCHIVE_RAM_BYTES, MAX_CHUNKS,
    MAX_CHUNK_PAGES, MAX_PAGE_SIZE, MAX_STATE_BYTES, MIN_PAGE_SIZE, STATE_CODEC_LZ4,
    STATE_CODEC_RAW,
};
pub use crc32c_combine::{
    crc32c, crc32c_combine, crc32c_combine_zeros, crc32c_update, crc32c_zeros,
};
pub use lz4_block::{
    compress_alloc, compress_if_smaller_with_scratch, compress_into, compress_into_with_scratch,
    decompress_into, max_compressed_len, Lz4Error, Lz4Scratch,
};
pub use parallel::{
    archive_ram_file, decode_file_to_ram_slice, decode_slice_to_ram_slice,
    encode_ram_slice_to_file, encode_ram_slice_to_vec, extract_ram_file,
    extract_ram_file_with_stats, KlsnExtractResult,
};
pub use policy::{
    ChipClass, HardwareProfile, SnapshotCodecMode, SnapshotCodecPolicy, TransferTarget,
};
pub use zero_scan::{
    active_scanner, is_all_zero, is_all_zero_scalar, scan_nonzero_pages_bitmap, SimdScannerKind,
};
