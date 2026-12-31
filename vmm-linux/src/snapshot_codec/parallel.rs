//! Scoped multi-core parallel engine for `KLSN0001` chunked sparse-LZ4 archives.
//!
//! Uses fallible `std::thread::Builder::spawn_scoped` exclusively with RAII
//! cancellation guards, zeroizing guest-RAM scratch buffers, bounded reorder
//! memory, and RAII atomic publication so thread exhaustion, I/O errors, or
//! unwinds never deadlock or leak temporary files.

use std::collections::BTreeMap;
use std::fs::File;
use std::io;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};

use crate::cow_io::{
    open_regular_nofollow, read_exact_at_retry, sync_all_retry, write_all_at_retry,
};
use crate::crypto::ZeroizingBytes;
use crate::snapshot_codec::atomic_io::{
    probe_input_key, stat_open_file_stamp, AtomicTarget,
};
use crate::snapshot_codec::chunked::{
    decode_chunk_into, decode_chunk_packed, decode_state_blob, encode_chunk_into,
    encode_state_blob, finalize_header_and_directory, max_encoded_chunk_len, pages_in_chunk_at,
    parse_and_validate_directory, resolve_chunk_geometry, EncodedStateRef, KlsnArchiveStats,
    KlsnDirEntry, KlsnHeader, ValidatedChunkPlan, CHUNK_CODEC_ZERO, KLSN_DIR_ENTRY_BYTES,
    KLSN_HEADER_BYTES, MAX_CHUNK_PAGES, MAX_STATE_BYTES,
};
use crate::snapshot_codec::lz4_block::Lz4Scratch;
use crate::snapshot_codec::policy::SnapshotCodecPolicy;

struct CompletedChunk {
    entry: KlsnDirEntry,
    data: ZeroizingBytes,
}

struct ReorderState {
    next_dispatch: usize,
    next_write: usize,
    ready: BTreeMap<usize, CompletedChunk>,
    free_bufs: Vec<ZeroizingBytes>,
    first_err: Option<String>,
}

impl ReorderState {
    fn set_err(&mut self, msg: String) {
        if self.first_err.is_none() {
            self.first_err = Some(msg);
        }
    }
}

/// RAII guard ensuring any worker panic or early abort marks `cancelled`, records
/// an error, and wakes blocked sibling workers / writer thread via `Condvar`.
struct StreamCancelGuard<'a> {
    cancelled: &'a AtomicBool,
    state: &'a Mutex<ReorderState>,
    cv: &'a Condvar,
    disarmed: bool,
}

impl<'a> StreamCancelGuard<'a> {
    fn new(cancelled: &'a AtomicBool, state: &'a Mutex<ReorderState>, cv: &'a Condvar) -> Self {
        Self {
            cancelled,
            state,
            cv,
            disarmed: false,
        }
    }

    fn disarm(&mut self) {
        self.disarmed = true;
    }
}

impl Drop for StreamCancelGuard<'_> {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        self.cancelled.store(true, Ordering::Release);
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.set_err("parallel snapshot codec worker aborted unexpectedly".to_string());
        self.cv.notify_all();
    }
}

/// RAII guard for lock-free decode/extract worker pools ensuring an unexpected
/// worker unwind immediately cancels sibling workers and records an error.
struct ParallelCancelGuard<'a> {
    cancelled: &'a AtomicBool,
    first_err: &'a Mutex<Option<String>>,
    disarmed: bool,
}

impl<'a> ParallelCancelGuard<'a> {
    fn new(cancelled: &'a AtomicBool, first_err: &'a Mutex<Option<String>>) -> Self {
        Self {
            cancelled,
            first_err,
            disarmed: false,
        }
    }

    fn disarm(&mut self) {
        self.disarmed = true;
    }
}

impl Drop for ParallelCancelGuard<'_> {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        record_parallel_err(
            self.cancelled,
            self.first_err,
            "parallel snapshot codec worker aborted unexpectedly".to_string(),
        );
    }
}

#[inline]
fn record_parallel_err(cancelled: &AtomicBool, first_err: &Mutex<Option<String>>, msg: String) {
    cancelled.store(true, Ordering::Release);
    let mut guard = first_err.lock().unwrap_or_else(|e| e.into_inner());
    if guard.is_none() {
        *guard = Some(msg);
    }
}

fn reject_o_append(fd: libc::c_int, label: &str) -> Result<(), String> {
    // SAFETY: `F_GETFL` takes no extra arguments and only queries status flags on `fd`.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(format!(
            "fcntl(F_GETFL) on {label}: {}",
            io::Error::last_os_error()
        ));
    }
    if (flags & libc::O_APPEND) != 0 {
        return Err(format!(
            "{label} destination file descriptor must not be opened with O_APPEND"
        ));
    }
    Ok(())
}

/// Sizing parameters for `run_parallel_chunk_stream`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ParallelStreamConfig {
    pub num_chunks: usize,
    pub read_buf_len: usize,
    pub pack_buf_len: usize,
    pub max_chunk_out: usize,
    pub workers: usize,
}

/// Runs a parallel chunked encode using fallible scoped threads and a bounded reorder
/// window so peak extra RAM stays O(workers * chunk_bytes) for arbitrarily large guests.
pub(crate) fn run_parallel_chunk_stream<FRead, FWrite>(
    cfg: ParallelStreamConfig,
    cancelled: &AtomicBool,
    produce_chunk: FRead,
    mut write_chunk_ordered: FWrite,
) -> Result<Vec<KlsnDirEntry>, String>
where
    FRead: Fn(
            usize,
            &mut ZeroizingBytes,
            &mut ZeroizingBytes,
            &mut Lz4Scratch,
            &mut ZeroizingBytes,
        ) -> Result<KlsnDirEntry, String>
        + Sync,
    FWrite: FnMut(usize, &KlsnDirEntry, &[u8]) -> Result<(), String>,
{
    let ParallelStreamConfig {
        num_chunks,
        read_buf_len,
        pack_buf_len,
        max_chunk_out,
        workers,
    } = cfg;
    let effective_workers = workers.min(num_chunks).max(1);
    let mut entries = vec![KlsnDirEntry::zero_chunk(); num_chunks];

    if effective_workers == 1 || num_chunks <= 1 {
        let mut read_buf = ZeroizingBytes::with_len(read_buf_len);
        let mut pack_buf = ZeroizingBytes::with_len(pack_buf_len);
        let mut out_buf = ZeroizingBytes::with_len(max_chunk_out);
        let mut lz4 = Lz4Scratch::new();
        for (idx, entry_slot) in entries.iter_mut().enumerate() {
            if cancelled.load(Ordering::Acquire) {
                return Err("snapshot archive encode cancelled".to_string());
            }
            let entry = produce_chunk(idx, &mut read_buf, &mut pack_buf, &mut lz4, &mut out_buf)?;
            write_chunk_ordered(idx, &entry, &out_buf.0[..entry.stored_len as usize])?;
            *entry_slot = entry;
        }
        return Ok(entries);
    }

    let window = effective_workers * 2;
    let state = Mutex::new(ReorderState {
        next_dispatch: 0,
        next_write: 0,
        ready: BTreeMap::new(),
        free_bufs: Vec::with_capacity(window + effective_workers),
        first_err: None,
    });
    let cv = Condvar::new();

    std::thread::scope(|scope| {
        for worker_id in 0..effective_workers {
            let spawn_res = std::thread::Builder::new()
                .name(format!("kido-klsn-enc-{worker_id}"))
                .spawn_scoped(scope, || {
                    let mut guard = StreamCancelGuard::new(cancelled, &state, &cv);
                    let mut read_buf = ZeroizingBytes::with_len(read_buf_len);
                    let mut pack_buf = ZeroizingBytes::with_len(pack_buf_len);
                    let mut lz4 = Lz4Scratch::new();
                    loop {
                        let (chunk_idx, recycled_buf) = {
                            let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                            loop {
                                if cancelled.load(Ordering::Acquire) || st.first_err.is_some() {
                                    guard.disarm();
                                    return;
                                }
                                if st.next_dispatch >= num_chunks {
                                    guard.disarm();
                                    return;
                                }
                                if st.next_dispatch < st.next_write + window {
                                    let idx = st.next_dispatch;
                                    st.next_dispatch += 1;
                                    let buf = st.free_bufs.pop();
                                    break (idx, buf);
                                }
                                st = cv.wait(st).unwrap_or_else(|e| e.into_inner());
                            }
                        };

                        if cancelled.load(Ordering::Acquire) {
                            guard.disarm();
                            return;
                        }

                        // Allocate outside `state.lock()` so other workers and writer do not stall.
                        let mut out_buf = recycled_buf
                            .unwrap_or_else(|| ZeroizingBytes::with_len(max_chunk_out));
                        if out_buf.0.len() < max_chunk_out {
                            out_buf.resize_zeroized(max_chunk_out);
                        }

                        match produce_chunk(
                            chunk_idx,
                            &mut read_buf,
                            &mut pack_buf,
                            &mut lz4,
                            &mut out_buf,
                        ) {
                            Ok(entry) => {
                                let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                                if entry.stored_len == 0 {
                                    st.free_bufs.push(out_buf);
                                    st.ready.insert(
                                        chunk_idx,
                                        CompletedChunk {
                                            entry,
                                            data: ZeroizingBytes::new(),
                                        },
                                    );
                                } else {
                                    st.ready.insert(
                                        chunk_idx,
                                        CompletedChunk {
                                            entry,
                                            data: out_buf,
                                        },
                                    );
                                }
                                cv.notify_all();
                            }
                            Err(err) => {
                                cancelled.store(true, Ordering::Release);
                                let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                                st.set_err(err);
                                cv.notify_all();
                                guard.disarm();
                                return;
                            }
                        }
                    }
                });

            if let Err(e) = spawn_res {
                let msg = format!("spawn KLSN0001 encode worker {worker_id}: {e}");
                cancelled.store(true, Ordering::Release);
                let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                st.set_err(msg.clone());
                cv.notify_all();
                return Err(msg);
            }
        }

        // Main thread writes completed chunks sequentially in deterministic order 0..num_chunks.
        let mut writer_guard = StreamCancelGuard::new(cancelled, &state, &cv);
        let res = loop {
            let completed = {
                let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                loop {
                    if let Some(err) = st.first_err.clone() {
                        cancelled.store(true, Ordering::Release);
                        cv.notify_all();
                        break Err(err);
                    }
                    if st.next_write >= num_chunks {
                        break Ok(None);
                    }
                    let want = st.next_write;
                    if let Some(item) = st.ready.remove(&want) {
                        break Ok(Some((want, item)));
                    }
                    st = cv.wait(st).unwrap_or_else(|e| e.into_inner());
                }
            };

            let (idx, mut item) = match completed {
                Ok(Some(pair)) => pair,
                Ok(None) => break Ok(()),
                Err(err) => break Err(err),
            };

            let write_res = write_chunk_ordered(
                idx,
                &item.entry,
                &item.data.0[..item.entry.stored_len as usize],
            );

            let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
            if item.data.0.capacity() >= max_chunk_out {
                st.free_bufs.push(std::mem::take(&mut item.data));
            }
            if let Err(err) = write_res {
                cancelled.store(true, Ordering::Release);
                st.set_err(err.clone());
                cv.notify_all();
                break Err(err);
            }
            entries[idx] = item.entry;
            st.next_write += 1;
            cv.notify_all();
        };
        writer_guard.disarm();
        res
    })?;

    Ok(entries)
}

/// Shared parallel encode helper backing both `encode_ram_slice_to_file` and `encode_ram_slice_to_vec`.
fn encode_ram_slice_with_sink<FWrite>(
    ram: &[u8],
    state_blob: Option<&[u8]>,
    page_size: usize,
    policy: &SnapshotCodecPolicy,
    mut write_chunk_ordered: FWrite,
) -> Result<(Vec<u8>, KlsnArchiveStats), String>
where
    FWrite: FnMut(usize, &KlsnDirEntry, &[u8], usize) -> Result<(), String>,
{
    let ram_size = ram.len() as u64;
    let (chunk_pages, num_chunks) = resolve_chunk_geometry(ram_size, page_size, policy.chunk_bytes)?;
    let chunk_pages_usize = chunk_pages as usize;
    let num_chunks_usize = num_chunks as usize;
    let chunk_bytes = chunk_pages_usize * page_size;
    let max_chunk_out = max_encoded_chunk_len(chunk_pages_usize, page_size)
        .ok_or_else(|| "KLSN0001 chunk output bound overflow".to_string())?;

    let (state_codec, state_stored, state_uncomp_crc) = match state_blob {
        Some(s) if !s.is_empty() => encode_state_blob(s)?,
        _ => (0, Vec::new(), 0),
    };
    let state_uncomp_len = state_blob.map_or(0u32, |s| s.len() as u32);
    let prefix_len =
        KLSN_HEADER_BYTES + num_chunks_usize * KLSN_DIR_ENTRY_BYTES + state_stored.len();

    let cancelled = AtomicBool::new(false);
    let entries = run_parallel_chunk_stream(
        ParallelStreamConfig {
            num_chunks: num_chunks_usize,
            read_buf_len: 0,
            pack_buf_len: chunk_bytes,
            max_chunk_out,
            workers: policy.worker_threads,
        },
        &cancelled,
        |chunk_idx, _read_buf, pack_buf, lz4, out_buf| {
            let start = chunk_idx * chunk_bytes;
            let end = (start + chunk_bytes).min(ram.len());
            encode_chunk_into(
                &ram[start..end],
                page_size,
                policy.incompressible_bailout,
                &mut pack_buf.0[..end - start],
                &mut out_buf.0,
                lz4,
            )
        },
        |idx, entry, payload| write_chunk_ordered(idx, entry, payload, prefix_len),
    )?;

    let (_hdr, raw_hdr, dir_bytes, stats) = finalize_header_and_directory(
        ram_size,
        page_size as u32,
        chunk_pages,
        EncodedStateRef {
            codec: state_codec,
            uncompressed_len: state_uncomp_len,
            uncompressed_crc32c: state_uncomp_crc,
            stored: &state_stored,
        },
        &entries,
    )?;

    let mut prefix = Vec::with_capacity(KLSN_HEADER_BYTES + dir_bytes.len() + state_stored.len());
    prefix.extend_from_slice(&raw_hdr);
    prefix.extend_from_slice(&dir_bytes);
    prefix.extend_from_slice(&state_stored);
    Ok((prefix, stats))
}

/// Encodes a guest RAM byte slice (and optional state blob) into a `KLSN0001` archive file
/// using parallel scoped worker threads and bounded zeroizing scratch memory.
/// Rejects file descriptors opened with `O_APPEND`.
pub fn encode_ram_slice_to_file(
    ram: &[u8],
    state_blob: Option<&[u8]>,
    page_size: usize,
    policy: &SnapshotCodecPolicy,
    dst_file: &File,
    sync: bool,
) -> Result<KlsnArchiveStats, String> {
    reject_o_append(dst_file.as_raw_fd(), "KLSN0001 archive")?;
    let mut write_pos: Option<u64> = None;
    let (prefix, stats) = encode_ram_slice_with_sink(
        ram,
        state_blob,
        page_size,
        policy,
        |_idx, entry, payload, prefix_len| {
            let pos = write_pos.get_or_insert(prefix_len as u64);
            if !payload.is_empty() {
                debug_assert_eq!(payload.len(), entry.stored_len as usize);
                write_all_at_retry(dst_file, payload, *pos)
                    .map_err(|e| format!("write KLSN0001 chunk payload at {:#x}: {e}", *pos))?;
                *pos += payload.len() as u64;
            }
            Ok(())
        },
    )?;

    let final_len = write_pos.unwrap_or(prefix.len() as u64);
    write_all_at_retry(dst_file, &prefix, 0)
        .map_err(|e| format!("write KLSN0001 header/directory: {e}"))?;
    dst_file
        .set_len(final_len)
        .map_err(|e| format!("set KLSN0001 archive length: {e}"))?;
    if sync {
        sync_all_retry(dst_file).map_err(|e| format!("sync KLSN0001 archive: {e}"))?;
    }
    Ok(stats)
}

/// Encodes a guest RAM byte slice (and optional state blob) into an in-memory `Vec<u8>`
/// `KLSN0001` archive using parallel scoped worker threads.
pub fn encode_ram_slice_to_vec(
    ram: &[u8],
    state_blob: Option<&[u8]>,
    page_size: usize,
    policy: &SnapshotCodecPolicy,
) -> Result<(Vec<u8>, KlsnArchiveStats), String> {
    let mut out = Vec::with_capacity((ram.len() / 8).min(64 * 1024 * 1024));
    let mut initialized = false;
    let (prefix, stats) = encode_ram_slice_with_sink(
        ram,
        state_blob,
        page_size,
        policy,
        |_idx, _entry, payload, prefix_len| {
            if !initialized {
                out.resize(prefix_len, 0);
                initialized = true;
            }
            if !payload.is_empty() {
                out.extend_from_slice(payload);
            }
            Ok(())
        },
    )?;
    if !initialized {
        out.resize(prefix.len(), 0);
    }
    out[0..prefix.len()].copy_from_slice(&prefix);
    Ok((out, stats))
}

/// Validated `KLSN0001` archive prefix returned by `read_and_validate_file_prefix`.
pub struct ValidatedArchivePrefix {
    pub header: KlsnHeader,
    pub plans: Vec<ValidatedChunkPlan>,
    pub state: Option<Vec<u8>>,
}

/// Reads and validates the `KLSN0001` header, contiguous directory, and optional state blob
/// from `src_file`.
pub fn read_and_validate_file_prefix(
    src_file: &File,
    file_len: u64,
) -> Result<ValidatedArchivePrefix, String> {
    if file_len < KLSN_HEADER_BYTES as u64 {
        return Err(format!(
            "KLSN0001 archive too small ({file_len} bytes, need >= {KLSN_HEADER_BYTES})"
        ));
    }
    let mut raw_hdr = [0u8; KLSN_HEADER_BYTES];
    read_exact_at_retry(src_file, 0, &mut raw_hdr)
        .map_err(|e| format!("read KLSN0001 header: {e}"))?;
    let header = KlsnHeader::decode(&raw_hdr)?;

    let dir_len = header.dir_bytes();
    let state_len = header.state_stored_len as usize;
    let prefix_end = header.chunks_offset();
    if prefix_end > file_len {
        return Err(format!(
            "KLSN0001 archive truncated before chunk data: need >= {prefix_end}, file has {file_len}"
        ));
    }

    let mut dir_bytes = vec![0u8; dir_len];
    read_exact_at_retry(src_file, KLSN_HEADER_BYTES as u64, &mut dir_bytes)
        .map_err(|e| format!("read KLSN0001 directory: {e}"))?;

    let mut state_stored = vec![0u8; state_len];
    if state_len > 0 {
        read_exact_at_retry(src_file, header.state_offset(), &mut state_stored)
            .map_err(|e| format!("read KLSN0001 state blob: {e}"))?;
    }

    let plans = parse_and_validate_directory(&header, &dir_bytes, &state_stored, file_len)?;
    let state = decode_state_blob(&state_stored, &header)?;
    Ok(ValidatedArchivePrefix {
        header,
        plans,
        state,
    })
}

/// Shared parallel chunk decoder backing both `decode_file_to_ram_slice` and `decode_slice_to_ram_slice`.
fn decode_ram_chunks_parallel<FLoad>(
    hdr: &KlsnHeader,
    plans: &[ValidatedChunkPlan],
    dst_ram: &mut [u8],
    dst_is_zeroed: bool,
    max_in_buf: usize,
    policy: &SnapshotCodecPolicy,
    load_and_decode: FLoad,
) -> Result<(), String>
where
    FLoad: Fn(
            usize,
            &ValidatedChunkPlan,
            &mut [u8],
            &mut ZeroizingBytes,
            &mut ZeroizingBytes,
        ) -> Result<(), String>
        + Sync,
{
    if dst_ram.len() as u64 != hdr.ram_size {
        return Err(format!(
            "destination RAM size {} != KLSN0001 ram_size {}",
            dst_ram.len(),
            hdr.ram_size
        ));
    }
    let chunk_bytes = hdr.chunk_bytes();
    let max_stored = plans
        .iter()
        .map(|p| p.entry.stored_len as usize)
        .max()
        .unwrap_or(0);
    // All-zero archive into fresh zeroed memory needs no work or threads.
    if max_stored == 0 && dst_is_zeroed {
        return Ok(());
    }
    let workers = policy.worker_threads.min(plans.len()).max(1);

    if workers == 1 || plans.len() <= 1 {
        let mut in_buf = ZeroizingBytes::with_len(max_in_buf);
        let mut unpack_buf = ZeroizingBytes::with_len(chunk_bytes);
        for (idx, dst_chunk) in dst_ram.chunks_mut(chunk_bytes).enumerate() {
            load_and_decode(idx, &plans[idx], dst_chunk, &mut in_buf, &mut unpack_buf)?;
        }
        return Ok(());
    }

    let cancelled = AtomicBool::new(false);
    let first_err: Mutex<Option<String>> = Mutex::new(None);
    let work = Mutex::new(dst_ram.chunks_mut(chunk_bytes).enumerate());

    std::thread::scope(|scope| {
        for worker_id in 0..workers {
            let spawn_res = std::thread::Builder::new()
                .name(format!("kido-klsn-dec-{worker_id}"))
                .spawn_scoped(scope, || {
                    let mut guard = ParallelCancelGuard::new(&cancelled, &first_err);
                    let mut in_buf = ZeroizingBytes::with_len(max_in_buf);
                    let mut unpack_buf = ZeroizingBytes::with_len(chunk_bytes);
                    loop {
                        if cancelled.load(Ordering::Acquire) {
                            guard.disarm();
                            return;
                        }
                        let next = {
                            let mut wguard = work.lock().unwrap_or_else(|e| e.into_inner());
                            if cancelled.load(Ordering::Acquire) {
                                guard.disarm();
                                return;
                            }
                            wguard.next()
                        };
                        let Some((idx, dst_chunk)) = next else {
                            guard.disarm();
                            return;
                        };
                        if let Err(e) = load_and_decode(
                            idx,
                            &plans[idx],
                            dst_chunk,
                            &mut in_buf,
                            &mut unpack_buf,
                        ) {
                            record_parallel_err(&cancelled, &first_err, e);
                            guard.disarm();
                            return;
                        }
                    }
                });
            if let Err(e) = spawn_res {
                record_parallel_err(
                    &cancelled,
                    &first_err,
                    format!("spawn KLSN0001 decode worker {worker_id}: {e}"),
                );
                break;
            }
        }
    });

    if let Some(err) = first_err.into_inner().unwrap_or_else(|e| e.into_inner()) {
        return Err(err);
    }
    Ok(())
}

/// Decodes a `KLSN0001` archive file directly into `dst_ram` in parallel using `pread`
/// and fallible scoped threads. Cancels cleanly and joins all workers on any error.
pub fn decode_file_to_ram_slice(
    src_file: &File,
    file_len: u64,
    dst_ram: &mut [u8],
    dst_is_zeroed: bool,
    policy: &SnapshotCodecPolicy,
) -> Result<(KlsnHeader, Option<Vec<u8>>), String> {
    let ValidatedArchivePrefix {
        header: hdr,
        plans,
        state,
    } = read_and_validate_file_prefix(src_file, file_len)?;
    let page_size = hdr.page_size as usize;
    let max_stored = plans
        .iter()
        .map(|p| p.entry.stored_len as usize)
        .max()
        .unwrap_or(0);

    decode_ram_chunks_parallel(
        &hdr,
        &plans,
        dst_ram,
        dst_is_zeroed,
        max_stored,
        policy,
        |idx, plan, dst_chunk, in_buf, unpack_buf| {
            let slen = plan.entry.stored_len as usize;
            if slen > 0 {
                read_exact_at_retry(src_file, plan.file_offset, &mut in_buf.0[..slen])
                    .map_err(|e| format!("read KLSN0001 chunk {idx}: {e}"))?;
            }
            decode_chunk_into(
                &in_buf.0[..slen],
                page_size,
                &plan.entry,
                dst_is_zeroed,
                dst_chunk,
                &mut unpack_buf.0,
            )
            .map_err(|e| format!("decode KLSN0001 chunk {idx}: {e}"))
        },
    )?;

    Ok((hdr, state))
}

/// Decodes an in-memory `KLSN0001` archive slice into `dst_ram` in parallel using fallible scoped threads.
pub fn decode_slice_to_ram_slice(
    archive: &[u8],
    dst_ram: &mut [u8],
    dst_is_zeroed: bool,
    policy: &SnapshotCodecPolicy,
) -> Result<(KlsnHeader, Option<Vec<u8>>), String> {
    if archive.len() < KLSN_HEADER_BYTES {
        return Err(format!(
            "KLSN0001 archive too small ({} bytes, need >= {KLSN_HEADER_BYTES})",
            archive.len()
        ));
    }
    let raw_hdr: &[u8; KLSN_HEADER_BYTES] = archive[0..KLSN_HEADER_BYTES].try_into().unwrap();
    let hdr = KlsnHeader::decode(raw_hdr)?;

    let dir_end = KLSN_HEADER_BYTES + hdr.dir_bytes();
    let state_end = dir_end + hdr.state_stored_len as usize;
    if state_end > archive.len() {
        return Err("KLSN0001 archive truncated in directory/state prefix".to_string());
    }
    let dir_bytes = &archive[KLSN_HEADER_BYTES..dir_end];
    let state_stored = &archive[dir_end..state_end];
    let plans = parse_and_validate_directory(&hdr, dir_bytes, state_stored, archive.len() as u64)?;
    let state = decode_state_blob(state_stored, &hdr)?;
    let page_size = hdr.page_size as usize;

    decode_ram_chunks_parallel(
        &hdr,
        &plans,
        dst_ram,
        dst_is_zeroed,
        0,
        policy,
        |idx, plan, dst_chunk, _in_buf, unpack_buf| {
            let start = usize::try_from(plan.file_offset)
                .map_err(|_| format!("KLSN0001 chunk {idx} offset overflows usize"))?;
            let end = start
                .checked_add(plan.entry.stored_len as usize)
                .ok_or_else(|| format!("KLSN0001 chunk {idx} end overflows usize"))?;
            decode_chunk_into(
                &archive[start..end],
                page_size,
                &plan.entry,
                dst_is_zeroed,
                dst_chunk,
                &mut unpack_buf.0,
            )
            .map_err(|e| format!("decode KLSN0001 chunk {idx}: {e}"))
        },
    )?;

    Ok((hdr, state))
}

/// Builds a per-chunk boolean vector marking which chunks overlap `SEEK_DATA` extents
/// in a sparse `ram.bin` file. Returns `None` if the filesystem does not support
/// `SEEK_DATA` or returns a non-monotonic offset.
fn probe_sparse_chunk_has_data(
    file: &File,
    total_len: u64,
    chunk_bytes: u64,
    num_chunks: usize,
) -> Result<Option<Vec<bool>>, String> {
    let fd = file.as_raw_fd();
    let mut has_data = vec![false; num_chunks];
    let mut pos = 0u64;

    while pos < total_len {
        let pos_off = libc::off_t::try_from(pos)
            .map_err(|_| format!("source RAM offset {pos:#x} overflows off_t"))?;
        // SAFETY: `fd` is a valid open regular file descriptor.
        let data_start = unsafe { libc::lseek(fd, pos_off, libc::SEEK_DATA) };
        if data_start < 0 {
            let errno = io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO);
            if errno == libc::ENXIO {
                break;
            }
            if matches!(errno, libc::EINVAL | libc::EOPNOTSUPP | libc::ENOSYS) {
                return Ok(None);
            }
            return Err(format!("lseek(SEEK_DATA) at {pos:#x}: errno={errno}"));
        }
        let d_start = (data_start as u64).min(total_len);
        if d_start >= total_len {
            break;
        }
        if d_start < pos {
            // Non-monotonic SEEK_DATA from buggy filesystem; fall back to full sequential pread.
            return Ok(None);
        }
        // SAFETY: `fd` is a valid open regular file descriptor.
        let hole_start = unsafe { libc::lseek(fd, d_start as libc::off_t, libc::SEEK_HOLE) };
        let d_end = if hole_start < 0 {
            let errno = io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO);
            if errno == libc::ENXIO {
                total_len
            } else if matches!(errno, libc::EINVAL | libc::EOPNOTSUPP | libc::ENOSYS) {
                return Ok(None);
            } else {
                return Err(format!("lseek(SEEK_HOLE) at {d_start:#x}: errno={errno}"));
            }
        } else {
            (hole_start as u64).min(total_len)
        };
        if d_end <= d_start || d_end <= pos {
            return Ok(None);
        }

        let first_chunk = (d_start / chunk_bytes) as usize;
        let last_chunk = ((d_end - 1) / chunk_bytes) as usize;
        for slot in has_data
            .iter_mut()
            .take((last_chunk + 1).min(num_chunks))
            .skip(first_chunk)
        {
            *slot = true;
        }
        pos = d_end;
    }

    Ok(Some(has_data))
}

/// Archives a sparse `ram.bin` file (plus optional `state.bin`) into a `KLSN0001` archive
/// atomically using `SEEK_DATA`/`SEEK_HOLE` sparse hole skipping + parallel `pread`/LZ4/CRC32C.
/// Fails closed if `dst_archive_path` aliases any input path or if the source RAM changes mid-read.
pub fn archive_ram_file(
    src_ram_path: &Path,
    dst_archive_path: &Path,
    state_path: Option<&Path>,
    page_size: usize,
    policy: &SnapshotCodecPolicy,
    sync: bool,
) -> Result<KlsnArchiveStats, String> {
    let (src_file, ram_size) = open_regular_nofollow(src_ram_path, false, false, "source RAM")?;
    let src_ram_key = probe_input_key(src_ram_path, &src_file, "source RAM")?;
    let src_ram_stamp = stat_open_file_stamp(&src_file, "source RAM")?;
    let (chunk_pages, num_chunks) = resolve_chunk_geometry(ram_size, page_size, policy.chunk_bytes)?;
    let chunk_pages_usize = chunk_pages as usize;
    let num_chunks_usize = num_chunks as usize;
    let chunk_bytes = chunk_pages_usize * page_size;
    let max_chunk_out = max_encoded_chunk_len(chunk_pages_usize, page_size)
        .ok_or_else(|| "KLSN0001 chunk output bound overflow".to_string())?;

    let dst_target = AtomicTarget::open(dst_archive_path, "KLSN0001 archive")?;
    if dst_target.aliases_input(&src_ram_key) {
        return Err(format!(
            "KLSN0001 archive output '{}' aliases source RAM '{}'",
            dst_archive_path.display(),
            src_ram_path.display()
        ));
    }

    let state_raw: Option<Vec<u8>> = match state_path {
        Some(p) => {
            let (sf, slen) = open_regular_nofollow(p, false, false, "snapshot state")?;
            let state_key = probe_input_key(p, &sf, "snapshot state")?;
            if dst_target.aliases_input(&state_key) {
                return Err(format!(
                    "KLSN0001 archive output '{}' aliases source state '{}'",
                    dst_archive_path.display(),
                    p.display()
                ));
            }
            if slen == 0 || slen > MAX_STATE_BYTES as u64 {
                return Err(format!(
                    "snapshot state size {slen} out of bounds (1..={MAX_STATE_BYTES})"
                ));
            }
            let slen_usize = usize::try_from(slen)
                .map_err(|_| "snapshot state size overflows usize".to_string())?;
            let mut buf = vec![0u8; slen_usize];
            read_exact_at_retry(&sf, 0, &mut buf)
                .map_err(|e| format!("read snapshot state '{}': {e}", p.display()))?;
            Some(buf)
        }
        None => None,
    };

    let (state_codec, state_stored, state_uncomp_crc) = match state_raw.as_deref() {
        Some(s) => encode_state_blob(s)?,
        None => (0, Vec::new(), 0),
    };
    let state_uncomp_len = state_raw.as_ref().map_or(0u32, |s| s.len() as u32);

    let chunk_has_data =
        probe_sparse_chunk_has_data(&src_file, ram_size, chunk_bytes as u64, num_chunks_usize)?;

    let dst_tmp = dst_target.create_temp("klsn")?;
    let dst_file = dst_tmp.file();
    let dir_bytes_len = num_chunks_usize * KLSN_DIR_ENTRY_BYTES;
    let data_start = (KLSN_HEADER_BYTES + dir_bytes_len + state_stored.len()) as u64;
    let mut write_pos = data_start;
    let cancelled = AtomicBool::new(false);

    let entries = run_parallel_chunk_stream(
        ParallelStreamConfig {
            num_chunks: num_chunks_usize,
            read_buf_len: chunk_bytes,
            pack_buf_len: chunk_bytes,
            max_chunk_out,
            workers: policy.worker_threads,
        },
        &cancelled,
        |chunk_idx, read_buf, pack_buf, lz4, out_buf| {
            if chunk_has_data.as_ref().is_some_and(|bm| !bm[chunk_idx]) {
                return Ok(KlsnDirEntry::zero_chunk());
            }
            let pages = pages_in_chunk_at(ram_size, page_size, chunk_pages_usize, chunk_idx);
            let byte_len = pages * page_size;
            let file_off = (chunk_idx as u64) * (chunk_bytes as u64);
            read_exact_at_retry(&src_file, file_off, &mut read_buf.0[..byte_len])
                .map_err(|e| format!("read source RAM chunk {chunk_idx}: {e}"))?;
            encode_chunk_into(
                &read_buf.0[..byte_len],
                page_size,
                policy.incompressible_bailout,
                &mut pack_buf.0[..byte_len],
                &mut out_buf.0,
                lz4,
            )
        },
        |_idx, entry, payload| {
            if !payload.is_empty() {
                debug_assert_eq!(payload.len(), entry.stored_len as usize);
                write_all_at_retry(dst_file, payload, write_pos)
                    .map_err(|e| format!("write KLSN0001 chunk payload at {write_pos:#x}: {e}"))?;
                write_pos += payload.len() as u64;
            }
            Ok(())
        },
    )?;

    // Re-stat source RAM before committing to detect concurrent modification.
    let after_stamp = stat_open_file_stamp(&src_file, "source RAM")?;
    if after_stamp != src_ram_stamp {
        return Err("source RAM file was modified concurrently during KLSN0001 archiving".to_string());
    }

    let (_hdr, raw_hdr, dir_bytes, stats) = finalize_header_and_directory(
        ram_size,
        page_size as u32,
        chunk_pages,
        EncodedStateRef {
            codec: state_codec,
            uncompressed_len: state_uncomp_len,
            uncompressed_crc32c: state_uncomp_crc,
            stored: &state_stored,
        },
        &entries,
    )?;

    let mut prefix = Vec::with_capacity(KLSN_HEADER_BYTES + dir_bytes.len() + state_stored.len());
    prefix.extend_from_slice(&raw_hdr);
    prefix.extend_from_slice(&dir_bytes);
    prefix.extend_from_slice(&state_stored);
    write_all_at_retry(dst_file, &prefix, 0)
        .map_err(|e| format!("write KLSN0001 header/directory: {e}"))?;
    dst_file
        .set_len(write_pos)
        .map_err(|e| format!("set KLSN0001 archive length: {e}"))?;
    if sync {
        dst_tmp.sync_file()?;
    }
    dst_tmp.commit(sync)?;
    Ok(stats)
}

/// Result returned by `extract_ram_file_with_stats`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KlsnExtractResult {
    pub header: KlsnHeader,
    pub workers_used: usize,
}

/// Extracts and CRC32C-verifies a `KLSN0001` archive into a sparse `ram.bin` file (and optional
/// `state.bin`) atomically in parallel, preserving filesystem sparse holes for all zero pages.
///
/// Rejects any input/output or RAM/state path aliasing upfront, stages and syncs both temp
/// files before committing either, and skips worker spawning on all-zero archives.
pub fn extract_ram_file_with_stats(
    src_archive_path: &Path,
    dst_ram_path: &Path,
    state_out_path: Option<&Path>,
    policy: &SnapshotCodecPolicy,
    sync: bool,
) -> Result<KlsnExtractResult, String> {
    let (src_file, file_len) =
        open_regular_nofollow(src_archive_path, false, false, "KLSN0001 archive")?;
    let src_key = probe_input_key(src_archive_path, &src_file, "KLSN0001 archive")?;
    let ValidatedArchivePrefix {
        header: hdr,
        plans,
        state,
    } = read_and_validate_file_prefix(&src_file, file_len)?;

    if state_out_path.is_some() && state.is_none() {
        return Err("KLSN0001 archive does not contain an embedded state blob".to_string());
    }

    // Open all destination parent directories upfront and reject any aliasing before writing.
    let ram_target = AtomicTarget::open(dst_ram_path, "extracted sparse RAM")?;
    if ram_target.aliases_input(&src_key) {
        return Err(format!(
            "extracted RAM output '{}' aliases source archive '{}'",
            dst_ram_path.display(),
            src_archive_path.display()
        ));
    }
    let state_target = match state_out_path {
        Some(p) => {
            let st_target = AtomicTarget::open(p, "extracted snapshot state")?;
            if st_target.aliases_input(&src_key) {
                return Err(format!(
                    "extracted state output '{}' aliases source archive '{}'",
                    p.display(),
                    src_archive_path.display()
                ));
            }
            if st_target.aliases_target(&ram_target) {
                return Err(format!(
                    "extracted state output '{}' aliases extracted RAM output '{}'",
                    p.display(),
                    dst_ram_path.display()
                ));
            }
            Some(st_target)
        }
        None => None,
    };

    // Stage both temp files before committing either so missing/unwritable state paths
    // never leave a newly published RAM file paired with an old state file.
    let ram_tmp = ram_target.create_temp("klsn")?;
    let state_tmp = match state_target {
        Some(t) => Some(t.create_temp("klsn")?),
        None => None,
    };

    let page_size = hdr.page_size as usize;
    let chunk_bytes = hdr.chunk_bytes();
    let max_stored = plans
        .iter()
        .map(|p| p.entry.stored_len as usize)
        .max()
        .unwrap_or(0);

    // Minimum zero-run length preserved as an intra-chunk filesystem sparse hole.
    // Coalescing tiny 4K-60K intra-chunk zero gaps into one `pwrite` eliminates extent
    // fragmentation on APFS/ext4 while keeping all zero chunks and >= 64 KiB spans sparse.
    const SPARSE_HOLE_MIN_BYTES: usize = 64 * 1024;
    let hole_min_pages = SPARSE_HOLE_MIN_BYTES.div_ceil(page_size).max(1);

    let write_chunk_sparse = |dst_file: &File,
                              chunk_idx: usize,
                              plan: &ValidatedChunkPlan,
                              in_buf: &mut ZeroizingBytes,
                              unpack_buf: &mut ZeroizingBytes,
                              scatter_buf: &mut ZeroizingBytes|
     -> Result<(), String> {
        if plan.entry.codec == CHUNK_CODEC_ZERO {
            return Ok(());
        }
        let slen = plan.entry.stored_len as usize;
        read_exact_at_retry(&src_file, plan.file_offset, &mut in_buf.0[..slen])
            .map_err(|e| format!("read KLSN0001 chunk {chunk_idx}: {e}"))?;

        let mut bitmap_buf = [0u8; MAX_CHUNK_PAGES / 8];
        let (bitmap_len, raw_len) = decode_chunk_packed(
            &in_buf.0[..slen],
            plan.pages_in_chunk,
            page_size,
            &plan.entry,
            &mut bitmap_buf,
            &mut unpack_buf.0,
        )
        .map_err(|e| format!("decode KLSN0001 chunk {chunk_idx}: {e}"))?;

        let bitmap = &bitmap_buf[..bitmap_len];
        let packed = &unpack_buf.0[..raw_len];
        let chunk_file_base = (chunk_idx as u64) * (chunk_bytes as u64);

        let mut src_page = 0usize;
        let mut p = 0usize;
        while p < plan.pages_in_chunk {
            if (bitmap[p / 8] & (1u8 << (p % 8))) == 0 {
                p += 1;
                continue;
            }
            let span_start = p;
            let mut span_end = p;
            let mut span_end_src = src_page;
            let mut cur = p;
            let mut cur_src = src_page;
            let mut zero_gap = 0usize;
            while cur < plan.pages_in_chunk {
                if (bitmap[cur / 8] & (1u8 << (cur % 8))) != 0 {
                    cur_src += 1;
                    span_end = cur + 1;
                    span_end_src = cur_src;
                    zero_gap = 0;
                } else {
                    zero_gap += 1;
                    if zero_gap >= hole_min_pages {
                        break;
                    }
                }
                cur += 1;
            }

            let span_pages = span_end - span_start;
            let dst_off = chunk_file_base + (span_start as u64) * (page_size as u64);
            let byte_len = span_pages * page_size;

            if span_end_src - src_page == span_pages {
                let src_off = src_page * page_size;
                write_all_at_retry(dst_file, &packed[src_off..src_off + byte_len], dst_off)
                    .map_err(|e| format!("write extracted sparse RAM at {dst_off:#x}: {e}"))?;
            } else {
                let mut sp = src_page;
                for rel in 0..span_pages {
                    let abs_p = span_start + rel;
                    let out_off = rel * page_size;
                    if (bitmap[abs_p / 8] & (1u8 << (abs_p % 8))) != 0 {
                        let s_off = sp * page_size;
                        scatter_buf.0[out_off..out_off + page_size]
                            .copy_from_slice(&packed[s_off..s_off + page_size]);
                        sp += 1;
                    } else {
                        scatter_buf.0[out_off..out_off + page_size].fill(0);
                    }
                }
                write_all_at_retry(dst_file, &scatter_buf.0[..byte_len], dst_off)
                    .map_err(|e| format!("write extracted sparse RAM at {dst_off:#x}: {e}"))?;
            }

            src_page = span_end_src;
            p = span_end;
        }
        Ok(())
    };

    let dst_file = ram_tmp.file();
    dst_file
        .set_len(hdr.ram_size)
        .map_err(|e| format!("resize extracted RAM to {}: {e}", hdr.ram_size))?;

    let workers_used = if max_stored == 0 {
        // All-zero archive: sparse `set_len` already represents the complete RAM image.
        1
    } else {
        let workers = policy.worker_threads.min(plans.len()).max(1);
        if workers == 1 || plans.len() <= 1 {
            let mut in_buf = ZeroizingBytes::with_len(max_stored);
            let mut unpack_buf = ZeroizingBytes::with_len(chunk_bytes);
            let mut scatter_buf = ZeroizingBytes::with_len(chunk_bytes);
            for (idx, plan) in plans.iter().enumerate() {
                write_chunk_sparse(
                    dst_file,
                    idx,
                    plan,
                    &mut in_buf,
                    &mut unpack_buf,
                    &mut scatter_buf,
                )?;
            }
            1
        } else {
            let cancelled = AtomicBool::new(false);
            let first_err: Mutex<Option<String>> = Mutex::new(None);
            let next_idx = AtomicUsize::new(0);

            std::thread::scope(|scope| {
                for worker_id in 0..workers {
                    let spawn_res = std::thread::Builder::new()
                        .name(format!("kido-klsn-ext-{worker_id}"))
                        .spawn_scoped(scope, || {
                            let mut guard = ParallelCancelGuard::new(&cancelled, &first_err);
                            let mut in_buf = ZeroizingBytes::with_len(max_stored);
                            let mut unpack_buf = ZeroizingBytes::with_len(chunk_bytes);
                            let mut scatter_buf = ZeroizingBytes::with_len(chunk_bytes);
                            loop {
                                if cancelled.load(Ordering::Acquire) {
                                    guard.disarm();
                                    return;
                                }
                                let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                                if idx >= plans.len() {
                                    guard.disarm();
                                    return;
                                }
                                if let Err(e) = write_chunk_sparse(
                                    dst_file,
                                    idx,
                                    &plans[idx],
                                    &mut in_buf,
                                    &mut unpack_buf,
                                    &mut scatter_buf,
                                ) {
                                    record_parallel_err(&cancelled, &first_err, e);
                                    guard.disarm();
                                    return;
                                }
                            }
                        });
                    if let Err(e) = spawn_res {
                        record_parallel_err(
                            &cancelled,
                            &first_err,
                            format!("spawn KLSN0001 extract worker {worker_id}: {e}"),
                        );
                        break;
                    }
                }
            });

            if let Some(err) = first_err.into_inner().unwrap_or_else(|e| e.into_inner()) {
                return Err(err);
            }
            workers
        }
    };

    if let (Some(ref st_tmp), Some(ref raw_state)) = (&state_tmp, &state) {
        write_all_at_retry(st_tmp.file(), raw_state, 0)
            .map_err(|e| format!("write extracted state: {e}"))?;
    }
    if sync {
        ram_tmp.sync_file()?;
        if let Some(ref st_tmp) = state_tmp {
            st_tmp.sync_file()?;
        }
    }

    // Both files are fully staged and synced; publish back-to-back.
    ram_tmp.commit(sync)?;
    if let Some(st_tmp) = state_tmp {
        if let Err(e) = st_tmp.commit(sync) {
            return Err(format!(
                "partial publication: extracted RAM committed to '{}' but committing state to '{}' failed: {e}",
                dst_ram_path.display(),
                state_out_path.map_or("", |p| p.to_str().unwrap_or("")),
            ));
        }
    }

    Ok(KlsnExtractResult {
        header: hdr,
        workers_used,
    })
}

/// Convenience wrapper around `extract_ram_file_with_stats` returning the verified `KlsnHeader`.
pub fn extract_ram_file(
    src_archive_path: &Path,
    dst_ram_path: &Path,
    state_out_path: Option<&Path>,
    policy: &SnapshotCodecPolicy,
    sync: bool,
) -> Result<KlsnHeader, String> {
    extract_ram_file_with_stats(src_archive_path, dst_ram_path, state_out_path, policy, sync)
        .map(|r| r.header)
}
