//! Sound, lock-free, cache-line-aligned shared-memory SPSC audio rings backed by
//! size-sealed Linux `memfd`s (with portable anonymous shm fallback for non-Linux hosts).
//!
//! Safety architecture:
//! - Split into owned `!Sync` [`RingProducer`] and [`RingConsumer`] endpoints taking
//!   `&mut self` so safe Rust cannot create concurrent multi-producer or multi-consumer
//!   races on the same SPSC endpoint.
//! - Every field in peer-writable `MAP_SHARED` memory is accessed strictly via atomics
//!   (`AtomicU32`/`AtomicU64`/`AtomicU8`); immutable stream metadata is loaded once via
//!   atomic loads, validated against the negotiated IPC response, and stored in process-
//!   local [`RingMeta`]. No plain `&T` reference to peer-writable metadata is ever exposed.
//! - Data bytes are transferred via relaxed `AtomicU8`/`AtomicU64` operations bracketed by
//!   `Acquire`/`Release` on monotonic `write_pos`/`read_pos`, preventing data-race UB even
//!   if an adversarial peer concurrently mutates shared memory.

use std::io;
use std::marker::PhantomData;
use std::mem::size_of;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicU8, Ordering};

use crate::protocol::{SampleFormat, StreamDirection, AUDIO_IPC_VERSION};

/// Ring header magic: ASCII `"KARG"`.
pub const AUDIO_RING_MAGIC: u32 = 0x4B41_5247;

/// Fixed size of the shared ring header in bytes (4 x 128-byte cache-line groups).
pub const RING_HEADER_SIZE: usize = 512;

/// Minimum ring data capacity in bytes (power of 2).
pub const MIN_RING_BYTES: usize = 4 * 1024;
/// Default ring data capacity in bytes (~170 ms at 48 kHz stereo F32).
pub const DEFAULT_RING_BYTES: usize = 64 * 1024;
/// Maximum ring data capacity in bytes (hard DoS bound).
pub const MAX_RING_BYTES: usize = 4 * 1024 * 1024;

// Atomic status flags in `AudioRingHeaderRaw::flags`.
pub const RING_FLAG_ACTIVE: u32 = 1 << 0;
pub const RING_FLAG_PEER_CLOSED: u32 = 1 << 1;
pub const RING_FLAG_MUTED: u32 = 1 << 2;
pub const RING_FLAG_REBINDING: u32 = 1 << 3;

#[cfg(target_os = "linux")]
pub const REQUIRED_MEMFD_SEALS: libc::c_int =
    libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;

/// Parameters describing a newly created audio ring stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RingConfig {
    pub direction: StreamDirection,
    pub sample_rate: u32,
    pub channels: u8,
    pub format: SampleFormat,
    pub period_bytes: u32,
    pub capacity: usize,
    pub generation: u64,
}

impl RingConfig {
    pub const fn frame_bytes(self) -> usize {
        (self.channels as usize) * self.format.sample_bytes()
    }
}

/// Expected stream metadata verified against a peer-supplied shared-memory ring header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpectedRingMeta {
    pub direction: StreamDirection,
    pub sample_rate: u32,
    pub channels: u8,
    pub format: SampleFormat,
    pub generation: u64,
    pub capacity: usize,
}

/// Process-local validated snapshot of immutable ring stream metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RingMeta {
    pub direction: StreamDirection,
    pub sample_rate: u32,
    pub channels: u8,
    pub format: SampleFormat,
    pub period_bytes: u32,
    pub capacity: usize,
    pub generation: u64,
}

impl RingMeta {
    pub const fn frame_bytes(self) -> usize {
        (self.channels as usize) * self.format.sample_bytes()
    }
}

/// Raw all-atomic shared-memory ring header layout (512 bytes, 128-byte cache-line groups).
/// Never exposed publicly as `&AudioRingHeaderRaw`.
#[repr(C, align(64))]
struct AudioRingHeaderRaw {
    // Group 0 (0..128): metadata written once at init + atomic state flags.
    magic: AtomicU32,
    version_dir_ch: AtomicU32, // u16 version | (u8 direction << 16) | (u8 channels << 24)
    sample_rate: AtomicU32,
    format: AtomicU32,
    capacity: AtomicU32,
    period_bytes: AtomicU32,
    generation: AtomicU64,
    flags: AtomicU32,
    policy_epoch: AtomicU32,
    _pad0: [AtomicU32; 22],

    // Group 1 (128..256): producer-owned monotonic byte position + drop counters.
    write_pos: AtomicU64,
    drop_count: AtomicU64,
    overrun_events: AtomicU64,
    _pad1: [AtomicU64; 13],

    // Group 2 (256..384): consumer-owned monotonic byte position + underrun counter.
    read_pos: AtomicU64,
    underrun_count: AtomicU64,
    _pad2: [AtomicU64; 14],

    // Group 3 (384..512): telemetry / reserved.
    last_active_ns: AtomicU64,
    _pad3: [AtomicU64; 15],
}

const _: () = assert!(size_of::<AudioRingHeaderRaw>() == RING_HEADER_SIZE);

/// Validates that `capacity` is a power of two within `[MIN_RING_BYTES, MAX_RING_BYTES]`.
pub fn validate_ring_capacity(capacity: usize) -> Result<usize, String> {
    if !(MIN_RING_BYTES..=MAX_RING_BYTES).contains(&capacity) || !capacity.is_power_of_two() {
        return Err(format!(
            "invalid audio ring capacity {capacity} (must be power of two in {MIN_RING_BYTES}..={MAX_RING_BYTES})"
        ));
    }
    Ok(capacity)
}

/// Validates an untrusted shared-memory FD received over `SCM_RIGHTS`.
///
/// On Linux, verifies `F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL` strictly BEFORE
/// calling `fstat(fd)` so `st_size` is permanently immutable when read (preventing a
/// shrink-then-seal TOCTOU `SIGBUS`). Rejects non-regular FDs and out-of-bounds or
/// non-power-of-two capacities.
pub fn validate_sealed_memfd(fd: RawFd, expected_capacity: Option<usize>) -> Result<usize, String> {
    #[cfg(target_os = "linux")]
    {
        let seals = unsafe { libc::fcntl(fd, libc::F_GET_SEALS) };
        if seals < 0 {
            return Err(format!(
                "received audio ring fd rejected: F_GET_SEALS failed ({})",
                io::Error::last_os_error()
            ));
        }
        if (seals & REQUIRED_MEMFD_SEALS) != REQUIRED_MEMFD_SEALS {
            return Err(format!(
                "received audio ring fd rejected: missing required seals (got {seals:#x}, need {REQUIRED_MEMFD_SEALS:#x})"
            ));
        }
    }

    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(format!(
            "fstat on received audio ring fd failed: {}",
            io::Error::last_os_error()
        ));
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err("received audio ring fd is not a regular file / memfd".to_string());
    }
    let total_size = usize::try_from(st.st_size)
        .map_err(|_| format!("invalid negative audio ring size {}", st.st_size))?;
    let min_total = RING_HEADER_SIZE + MIN_RING_BYTES;
    let max_total = RING_HEADER_SIZE + MAX_RING_BYTES;
    if total_size < min_total || total_size > max_total {
        return Err(format!(
            "received audio ring size {total_size} out of bounds ({min_total}..={max_total})"
        ));
    }
    let capacity = total_size - RING_HEADER_SIZE;
    validate_ring_capacity(capacity)?;
    if let Some(exp) = expected_capacity {
        if capacity != exp {
            return Err(format!(
                "received audio ring capacity {capacity} does not match expected {exp}"
            ));
        }
    }

    Ok(capacity)
}

#[cfg(target_os = "linux")]
fn create_unsealed_shm_fd(total_size: usize) -> Result<OwnedFd, String> {
    let name = b"kido-audio-ring\0";
    let flags = (libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) as libc::c_uint;
    let fd = unsafe { libc::syscall(libc::SYS_memfd_create, name.as_ptr(), flags) as RawFd };
    if fd < 0 {
        return Err(format!(
            "memfd_create audio ring failed: {}",
            io::Error::last_os_error()
        ));
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    if unsafe { libc::ftruncate(owned.as_raw_fd(), total_size as libc::off_t) } != 0 {
        return Err(format!(
            "ftruncate audio ring ({total_size} bytes) failed: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(owned)
}

#[cfg(not(target_os = "linux"))]
fn create_unsealed_shm_fd(total_size: usize) -> Result<OwnedFd, String> {
    use std::ffi::CString;
    let tmpl = std::env::temp_dir().join("kido-audio-ring-XXXXXX");
    let cstr = CString::new(tmpl.to_string_lossy().as_bytes())
        .map_err(|_| "invalid temp path for audio ring".to_string())?;
    let mut buf = cstr.into_bytes_with_nul();
    let fd = unsafe { libc::mkstemp(buf.as_mut_ptr().cast()) };
    if fd < 0 {
        return Err(format!(
            "mkstemp audio ring failed: {}",
            io::Error::last_os_error()
        ));
    }
    unsafe {
        libc::unlink(buf.as_ptr().cast());
        let fl = libc::fcntl(fd, libc::F_GETFD);
        if fl >= 0 {
            libc::fcntl(fd, libc::F_SETFD, fl | libc::FD_CLOEXEC);
        }
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    if unsafe { libc::ftruncate(owned.as_raw_fd(), total_size as libc::off_t) } != 0 {
        return Err(format!(
            "ftruncate audio ring ({total_size} bytes) failed: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(owned)
}

fn create_sealed_ring_inner(cfg: RingConfig) -> Result<(RingInner, OwnedFd), String> {
    validate_ring_capacity(cfg.capacity)?;
    if cfg.channels == 0 || cfg.channels > 2 {
        return Err(format!("unsupported channel count {}", cfg.channels));
    }
    if cfg.sample_rate == 0 {
        return Err("sample_rate must be non-zero".to_string());
    }
    let total_size = RING_HEADER_SIZE + cfg.capacity;
    let fd = create_unsealed_shm_fd(total_size)?;

    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_ADD_SEALS, REQUIRED_MEMFD_SEALS) } != 0 {
            return Err(format!(
                "F_ADD_SEALS on audio ring memfd failed: {}",
                io::Error::last_os_error()
            ));
        }
    }

    let inner = map_ring_inner(fd.as_raw_fd(), cfg.capacity, Some(cfg), None)?;
    Ok((inner, fd))
}

/// Creates a size-sealed playback ring: worker owns [`RingConsumer`], peer maps [`RingProducer`].
pub fn create_sealed_playback_ring(cfg: RingConfig) -> Result<(RingConsumer, OwnedFd), String> {
    if cfg.direction != StreamDirection::Playback {
        return Err("create_sealed_playback_ring requires Playback direction".to_string());
    }
    let (inner, fd) = create_sealed_ring_inner(cfg)?;
    Ok((
        RingConsumer {
            inner,
            local_read_pos: 0,
            _not_sync: PhantomData,
        },
        fd,
    ))
}

/// Creates a size-sealed capture ring: worker owns [`RingProducer`], peer maps [`RingConsumer`].
pub fn create_sealed_capture_ring(cfg: RingConfig) -> Result<(RingProducer, OwnedFd), String> {
    if cfg.direction != StreamDirection::Capture {
        return Err("create_sealed_capture_ring requires Capture direction".to_string());
    }
    let (inner, fd) = create_sealed_ring_inner(cfg)?;
    Ok((
        RingProducer {
            inner,
            local_write_pos: 0,
            _not_sync: PhantomData,
        },
        fd,
    ))
}

fn map_ring_inner(
    fd: RawFd,
    capacity: usize,
    init_cfg: Option<RingConfig>,
    expected: Option<ExpectedRingMeta>,
) -> Result<RingInner, String> {
    let total_size = RING_HEADER_SIZE + capacity;
    let ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            total_size,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            fd,
            0,
        )
    };
    if ptr == libc::MAP_FAILED || ptr.is_null() {
        return Err(format!(
            "mmap audio ring ({total_size} bytes) failed: {}",
            io::Error::last_os_error()
        ));
    }
    let base = NonNull::new(ptr.cast::<u8>()).unwrap();

    if let Some(cfg) = init_cfg {
        unsafe {
            let hdr = &*(base.as_ptr().cast::<AudioRingHeaderRaw>());
            // Zero data region via atomic byte stores.
            let data = std::slice::from_raw_parts(
                base.as_ptr().add(RING_HEADER_SIZE).cast::<AtomicU8>(),
                capacity,
            );
            for b in data {
                b.store(0, Ordering::Relaxed);
            }
            let packed = (AUDIO_IPC_VERSION as u32)
                | ((cfg.direction as u32) << 16)
                | ((cfg.channels as u32) << 24);
            hdr.magic.store(AUDIO_RING_MAGIC, Ordering::Relaxed);
            hdr.version_dir_ch.store(packed, Ordering::Relaxed);
            hdr.sample_rate.store(cfg.sample_rate, Ordering::Relaxed);
            hdr.format.store(cfg.format as u32, Ordering::Relaxed);
            hdr.capacity.store(cfg.capacity as u32, Ordering::Relaxed);
            hdr.period_bytes.store(cfg.period_bytes, Ordering::Relaxed);
            hdr.generation.store(cfg.generation, Ordering::Relaxed);
            hdr.write_pos.store(0, Ordering::Relaxed);
            hdr.drop_count.store(0, Ordering::Relaxed);
            hdr.overrun_events.store(0, Ordering::Relaxed);
            hdr.read_pos.store(0, Ordering::Relaxed);
            hdr.underrun_count.store(0, Ordering::Relaxed);
            hdr.last_active_ns.store(0, Ordering::Relaxed);
            hdr.policy_epoch.store(0, Ordering::Relaxed);
            hdr.flags.store(RING_FLAG_ACTIVE, Ordering::Release);
        }
        return Ok(RingInner {
            base,
            total_size,
            meta: RingMeta {
                direction: cfg.direction,
                sample_rate: cfg.sample_rate,
                channels: cfg.channels,
                format: cfg.format,
                period_bytes: cfg.period_bytes,
                capacity: cfg.capacity,
                generation: cfg.generation,
            },
        });
    }

    // Peer-supplied ring: read every header field strictly via Acquire atomic loads once
    // and validate against negotiated expectations before storing in process-local RingMeta.
    let meta_res = (|| -> Result<RingMeta, String> {
        let hdr = unsafe { &*(base.as_ptr().cast::<AudioRingHeaderRaw>()) };
        let _flags = hdr.flags.load(Ordering::Acquire);
        let magic = hdr.magic.load(Ordering::Acquire);
        if magic != AUDIO_RING_MAGIC {
            return Err(format!("invalid audio ring magic {magic:#010x}"));
        }
        let packed = hdr.version_dir_ch.load(Ordering::Acquire);
        let version = (packed & 0xFFFF) as u16;
        if version != AUDIO_IPC_VERSION {
            return Err(format!(
                "unsupported audio ring version {version} (expected {AUDIO_IPC_VERSION})"
            ));
        }
        let dir_raw = ((packed >> 16) & 0xFF) as u8;
        let channels = ((packed >> 24) & 0xFF) as u8;
        let direction = StreamDirection::from_u8(dir_raw)
            .ok_or_else(|| format!("invalid audio ring direction {dir_raw}"))?;
        if channels != 1 && channels != 2 {
            return Err(format!("invalid audio ring channels {channels}"));
        }
        let sample_rate = hdr.sample_rate.load(Ordering::Acquire);
        if sample_rate == 0 {
            return Err("audio ring sample_rate is zero".to_string());
        }
        let fmt_u32 = hdr.format.load(Ordering::Acquire);
        let fmt_u8 = u8::try_from(fmt_u32)
            .map_err(|_| format!("audio ring format {fmt_u32:#x} out of range"))?;
        let format = SampleFormat::from_u8(fmt_u8)
            .ok_or_else(|| format!("invalid audio ring format {fmt_u32:#x}"))?;
        let hdr_cap = hdr.capacity.load(Ordering::Acquire) as usize;
        if hdr_cap != capacity {
            return Err(format!(
                "audio ring header capacity {hdr_cap} does not match memfd capacity {capacity}"
            ));
        }
        let period_bytes = hdr.period_bytes.load(Ordering::Acquire);
        let generation = hdr.generation.load(Ordering::Acquire);

        if let Some(exp) = expected {
            if direction != exp.direction
                || sample_rate != exp.sample_rate
                || channels != exp.channels
                || format != exp.format
                || generation != exp.generation
                || capacity != exp.capacity
            {
                return Err(format!(
                    "audio ring header mismatch (got dir={direction:?} rate={sample_rate} ch={channels} fmt={format:?} gen={generation} cap={capacity})"
                ));
            }
        }

        Ok(RingMeta {
            direction,
            sample_rate,
            channels,
            format,
            period_bytes,
            capacity,
            generation,
        })
    })();

    match meta_res {
        Ok(meta) => Ok(RingInner {
            base,
            total_size,
            meta,
        }),
        Err(e) => {
            unsafe {
                let _ = libc::munmap(base.as_ptr().cast(), total_size);
            }
            Err(e)
        }
    }
}

struct RingInner {
    base: NonNull<u8>,
    total_size: usize,
    meta: RingMeta,
}

unsafe impl Send for RingInner {}

impl RingInner {
    #[inline]
    fn header(&self) -> &AudioRingHeaderRaw {
        unsafe { &*(self.base.as_ptr().cast::<AudioRingHeaderRaw>()) }
    }

    #[inline]
    fn data_atomics(&self) -> &[AtomicU8] {
        unsafe {
            std::slice::from_raw_parts(
                self.base.as_ptr().add(RING_HEADER_SIZE).cast::<AtomicU8>(),
                self.meta.capacity,
            )
        }
    }

    #[inline]
    fn meta(&self) -> RingMeta {
        self.meta
    }

    #[inline]
    fn flags(&self) -> u32 {
        self.header().flags.load(Ordering::Acquire)
    }

    #[inline]
    fn policy_epoch(&self) -> u32 {
        self.header().policy_epoch.load(Ordering::Acquire)
    }

    fn bump_policy_epoch(&self) -> u32 {
        self.header()
            .policy_epoch
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1)
    }

    #[inline]
    fn is_peer_closed(&self) -> bool {
        (self.flags() & RING_FLAG_PEER_CLOSED) != 0
    }

    fn mark_peer_closed(&self) {
        self.header()
            .flags
            .fetch_or(RING_FLAG_PEER_CLOSED, Ordering::AcqRel);
    }

    fn set_muted_flag(&self, muted: bool) {
        if muted {
            self.header()
                .flags
                .fetch_or(RING_FLAG_MUTED, Ordering::AcqRel);
        } else {
            self.header()
                .flags
                .fetch_and(!RING_FLAG_MUTED, Ordering::AcqRel);
        }
    }

    #[inline]
    fn write_pos(&self) -> u64 {
        self.header().write_pos.load(Ordering::Acquire)
    }

    #[inline]
    fn read_pos(&self) -> u64 {
        self.header().read_pos.load(Ordering::Acquire)
    }

    #[inline]
    fn drop_count(&self) -> u64 {
        self.header().drop_count.load(Ordering::Acquire)
    }

    #[inline]
    fn overrun_events(&self) -> u64 {
        self.header().overrun_events.load(Ordering::Acquire)
    }

    #[inline]
    fn underrun_count(&self) -> u64 {
        self.header().underrun_count.load(Ordering::Acquire)
    }

    fn available_read(&self) -> usize {
        let w = self.write_pos();
        let r = self.read_pos();
        let used = w.wrapping_sub(r);
        if used > self.meta.capacity as u64 {
            0
        } else {
            used as usize
        }
    }

    fn available_write(&self) -> usize {
        let w = self.write_pos();
        let r = self.read_pos();
        let used = w.wrapping_sub(r);
        if used > self.meta.capacity as u64 {
            0
        } else {
            self.meta.capacity - (used as usize)
        }
    }
}

impl Drop for RingInner {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::munmap(self.base.as_ptr().cast(), self.total_size);
        }
    }
}

/// Atomic byte copy into `MAP_SHARED` memory (data-race free even against rogue peers).
#[inline]
fn atomic_write_slice(dst: &[AtomicU8], src: &[u8]) {
    debug_assert_eq!(dst.len(), src.len());
    for (d, &s) in dst.iter().zip(src.iter()) {
        d.store(s, Ordering::Relaxed);
    }
}

/// Atomic byte copy out of `MAP_SHARED` memory (data-race free even against rogue peers).
#[inline]
fn atomic_read_slice(src: &[AtomicU8], dst: &mut [u8]) {
    debug_assert_eq!(src.len(), dst.len());
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        *d = s.load(Ordering::Relaxed);
    }
}

/// Owned SPSC producer endpoint (`Send`, intentionally `!Sync`).
pub struct RingProducer {
    inner: RingInner,
    local_write_pos: u64,
    _not_sync: PhantomData<std::cell::Cell<()>>,
}

impl RingProducer {
    /// Validates and maps an untrusted peer `memfd` received via `SCM_RIGHTS`.
    pub fn from_received_fd(fd: &OwnedFd, expected: ExpectedRingMeta) -> Result<Self, String> {
        let cap = validate_sealed_memfd(fd.as_raw_fd(), Some(expected.capacity))?;
        let inner = map_ring_inner(fd.as_raw_fd(), cap, None, Some(expected))?;
        let initial_w = inner.write_pos();
        Ok(Self {
            inner,
            local_write_pos: initial_w,
            _not_sync: PhantomData,
        })
    }

    pub fn meta(&self) -> RingMeta {
        self.inner.meta()
    }

    pub fn capacity(&self) -> usize {
        self.inner.meta.capacity
    }

    pub fn generation(&self) -> u64 {
        self.inner.meta.generation
    }

    pub fn frame_bytes(&self) -> usize {
        self.inner.meta.frame_bytes()
    }

    pub fn is_peer_closed(&self) -> bool {
        self.inner.is_peer_closed()
    }

    pub fn is_muted(&self) -> bool {
        (self.inner.flags() & RING_FLAG_MUTED) != 0
    }

    pub fn policy_epoch(&self) -> u32 {
        self.inner.policy_epoch()
    }

    pub fn mark_peer_closed(&self) {
        self.inner.mark_peer_closed();
    }

    pub fn set_muted_flag(&self, muted: bool) {
        self.inner.set_muted_flag(muted);
    }

    pub fn bump_policy_epoch(&self) -> u32 {
        self.inner.bump_policy_epoch()
    }

    pub fn read_pos(&self) -> u64 {
        self.inner.read_pos()
    }

    pub fn drop_count(&self) -> u64 {
        self.inner.drop_count()
    }

    pub fn overrun_events(&self) -> u64 {
        self.inner.overrun_events()
    }

    pub fn available_read(&self) -> usize {
        self.inner.available_read()
    }

    pub fn available_write(&self) -> usize {
        self.inner.available_write()
    }

    /// Non-blocking SPSC write. Writes up to available capacity (rounded down to `align`
    /// when `align > 1`). Returns bytes written.
    pub fn write_bytes(&mut self, src: &[u8], align: usize) -> usize {
        if src.is_empty() {
            return 0;
        }
        let cap = self.inner.meta.capacity;
        let w = self.local_write_pos;
        let r = self.inner.header().read_pos.load(Ordering::Acquire);
        let used = w.wrapping_sub(r);
        if used > cap as u64 {
            return 0;
        }
        let free = cap - (used as usize);
        let mut to_write = src.len().min(free);
        if align > 1 {
            to_write -= to_write % align;
        }
        if to_write == 0 {
            return 0;
        }
        let mask = cap - 1;
        let start = (w as usize) & mask;
        let first = to_write.min(cap - start);
        let second = to_write - first;
        let data = self.inner.data_atomics();
        atomic_write_slice(&data[start..start + first], &src[..first]);
        if second > 0 {
            atomic_write_slice(&data[0..second], &src[first..to_write]);
        }
        let next_w = w.wrapping_add(to_write as u64);
        self.local_write_pos = next_w;
        self.inner
            .header()
            .write_pos
            .store(next_w, Ordering::Release);
        to_write
    }

    /// Non-blocking producer write used by fan-out dispatchers.
    ///
    /// Writes as many whole frames as fit without blocking; drops any overflow tail
    /// and atomically increments `drop_count` (in frames) and `overrun_events`.
    pub fn write_frames_or_drop(&mut self, src: &[u8], frame_bytes: usize) -> (usize, u64) {
        let fb = frame_bytes.max(1);
        let aligned_len = src.len() - (src.len() % fb);
        if aligned_len == 0 {
            return (0, 0);
        }
        let wrote = self.write_bytes(&src[..aligned_len], fb);
        let dropped_bytes = aligned_len.saturating_sub(wrote);
        if dropped_bytes > 0 {
            let dropped_frames = (dropped_bytes / fb) as u64;
            let hdr = self.inner.header();
            hdr.drop_count.fetch_add(dropped_frames, Ordering::Release);
            hdr.overrun_events.fetch_add(1, Ordering::Release);
            (wrote, dropped_frames)
        } else {
            (wrote, 0)
        }
    }
}

/// Owned SPSC consumer endpoint (`Send`, intentionally `!Sync`).
pub struct RingConsumer {
    inner: RingInner,
    local_read_pos: u64,
    _not_sync: PhantomData<std::cell::Cell<()>>,
}

impl RingConsumer {
    /// Validates and maps an untrusted peer `memfd` received via `SCM_RIGHTS`.
    pub fn from_received_fd(fd: &OwnedFd, expected: ExpectedRingMeta) -> Result<Self, String> {
        let cap = validate_sealed_memfd(fd.as_raw_fd(), Some(expected.capacity))?;
        let inner = map_ring_inner(fd.as_raw_fd(), cap, None, Some(expected))?;
        let initial_r = inner.read_pos();
        Ok(Self {
            inner,
            local_read_pos: initial_r,
            _not_sync: PhantomData,
        })
    }

    pub fn meta(&self) -> RingMeta {
        self.inner.meta()
    }

    pub fn capacity(&self) -> usize {
        self.inner.meta.capacity
    }

    pub fn generation(&self) -> u64 {
        self.inner.meta.generation
    }

    pub fn frame_bytes(&self) -> usize {
        self.inner.meta.frame_bytes()
    }

    pub fn is_peer_closed(&self) -> bool {
        self.inner.is_peer_closed()
    }

    pub fn is_muted(&self) -> bool {
        (self.inner.flags() & RING_FLAG_MUTED) != 0
    }

    pub fn policy_epoch(&self) -> u32 {
        self.inner.policy_epoch()
    }

    pub fn mark_peer_closed(&self) {
        self.inner.mark_peer_closed();
    }

    pub fn set_muted_flag(&self, muted: bool) {
        self.inner.set_muted_flag(muted);
    }

    pub fn drop_count(&self) -> u64 {
        self.inner.drop_count()
    }

    pub fn underrun_count(&self) -> u64 {
        self.inner.underrun_count()
    }

    pub fn available_read(&self) -> usize {
        self.inner.available_read()
    }

    /// Non-blocking SPSC read. Reads up to `dst.len()` bytes (rounded down to `align`
    /// when `align > 1`). Returns bytes read.
    pub fn read_bytes(&mut self, dst: &mut [u8], align: usize) -> usize {
        if dst.is_empty() {
            return 0;
        }
        let cap = self.inner.meta.capacity;
        let hdr = self.inner.header();
        let r = self.local_read_pos;
        let w = hdr.write_pos.load(Ordering::Acquire);
        let avail = w.wrapping_sub(r);
        if avail > cap as u64 {
            // Peer corrupted write_pos; resynchronize safely without out-of-bounds reads.
            self.local_read_pos = w;
            hdr.read_pos.store(w, Ordering::Release);
            hdr.underrun_count.fetch_add(1, Ordering::Release);
            return 0;
        }
        let mut to_read = (avail as usize).min(dst.len());
        if align > 1 {
            to_read -= to_read % align;
        }
        if to_read == 0 {
            hdr.underrun_count.fetch_add(1, Ordering::Release);
            return 0;
        }
        let mask = cap - 1;
        let start = (r as usize) & mask;
        let first = to_read.min(cap - start);
        let second = to_read - first;
        let data = self.inner.data_atomics();
        atomic_read_slice(&data[start..start + first], &mut dst[..first]);
        if second > 0 {
            atomic_read_slice(&data[0..second], &mut dst[first..to_read]);
        }
        let next_r = r.wrapping_add(to_read as u64);
        self.local_read_pos = next_r;
        hdr.read_pos.store(next_r, Ordering::Release);
        to_read
    }

    /// Discards all currently queued unread bytes without copying (used on mic policy switches).
    pub fn discard_pending(&mut self) {
        let hdr = self.inner.header();
        let w = hdr.write_pos.load(Ordering::Acquire);
        self.local_read_pos = w;
        hdr.read_pos.store(w, Ordering::Release);
    }
}

/// Validated non-blocking wakeup channel backed by an `AF_UNIX` `SOCK_DGRAM` socketpair.
///
/// Using two distinct socketpair endpoints with per-syscall `MSG_DONTWAIT | MSG_NOSIGNAL`
/// guarantees that an untrusted peer cannot strip `O_NONBLOCK` from the worker's open file
/// description or block either side's `signal()` / `drain()` call.
pub struct WakeupFd {
    fd: OwnedFd,
}

impl WakeupFd {
    /// Creates a connected `(local_wakeup, peer_fd_for_scm_rights)` datagram pair.
    pub fn new_pair() -> Result<(Self, OwnedFd), String> {
        let mut fds = [-1i32; 2];
        #[cfg(target_os = "linux")]
        let ty = libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
        #[cfg(not(target_os = "linux"))]
        let ty = libc::SOCK_DGRAM;

        if unsafe { libc::socketpair(libc::AF_UNIX, ty, 0, fds.as_mut_ptr()) } != 0 {
            return Err(format!(
                "socketpair(AF_UNIX, SOCK_DGRAM) failed: {}",
                io::Error::last_os_error()
            ));
        }
        let local = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let peer = unsafe { OwnedFd::from_raw_fd(fds[1]) };

        #[cfg(not(target_os = "linux"))]
        for fd in [local.as_raw_fd(), peer.as_raw_fd()] {
            unsafe {
                let fl = libc::fcntl(fd, libc::F_GETFD);
                if fl >= 0 {
                    let _ = libc::fcntl(fd, libc::F_SETFD, fl | libc::FD_CLOEXEC);
                }
                let st = libc::fcntl(fd, libc::F_GETFL);
                if st >= 0 {
                    let _ = libc::fcntl(fd, libc::F_SETFL, st | libc::O_NONBLOCK);
                }
                let one: libc::c_int = 1;
                let _ = libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_NOSIGPIPE,
                    (&one as *const libc::c_int).cast::<libc::c_void>(),
                    size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
        Ok((Self { fd: local }, peer))
    }

    /// Validates an untrusted wakeup FD received via `SCM_RIGHTS`:
    /// requires a `SOCK_DGRAM` socket (`fstat` `S_IFSOCK` + `SO_TYPE == SOCK_DGRAM`),
    /// enforces `FD_CLOEXEC` and `O_NONBLOCK`, and uses per-call `MSG_DONTWAIT`.
    pub fn from_received_fd(fd: OwnedFd) -> Result<Self, String> {
        let raw = fd.as_raw_fd();
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(raw, &mut st) } != 0 {
            return Err(format!(
                "fstat on received wakeup fd failed: {}",
                io::Error::last_os_error()
            ));
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
            return Err(format!(
                "rejected non-socket wakeup fd type {:#o}",
                st.st_mode & libc::S_IFMT
            ));
        }
        let mut sock_type: libc::c_int = 0;
        let mut opt_len = size_of::<libc::c_int>() as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                raw,
                libc::SOL_SOCKET,
                libc::SO_TYPE,
                (&mut sock_type as *mut libc::c_int).cast::<libc::c_void>(),
                &mut opt_len,
            )
        } != 0
            || sock_type != libc::SOCK_DGRAM
        {
            return Err(format!(
                "rejected wakeup socket type {sock_type} (expected SOCK_DGRAM)"
            ));
        }
        let fd_flags = unsafe { libc::fcntl(raw, libc::F_GETFD) };
        if fd_flags < 0
            || unsafe { libc::fcntl(raw, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) } != 0
        {
            return Err(format!(
                "failed to set FD_CLOEXEC on wakeup fd: {}",
                io::Error::last_os_error()
            ));
        }
        let fl = unsafe { libc::fcntl(raw, libc::F_GETFL) };
        if fl < 0 || unsafe { libc::fcntl(raw, libc::F_SETFL, fl | libc::O_NONBLOCK) } != 0 {
            return Err(format!(
                "failed to force O_NONBLOCK on wakeup fd: {}",
                io::Error::last_os_error()
            ));
        }
        #[cfg(not(target_os = "linux"))]
        unsafe {
            let one: libc::c_int = 1;
            let _ = libc::setsockopt(
                raw,
                libc::SOL_SOCKET,
                libc::SO_NOSIGPIPE,
                (&one as *const libc::c_int).cast::<libc::c_void>(),
                size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        Ok(Self { fd })
    }

    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Signals a non-blocking wakeup using per-syscall `MSG_DONTWAIT`. Never blocks.
    pub fn signal(&self) {
        let byte: u8 = 1;
        #[cfg(target_os = "linux")]
        let flags = libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL;
        #[cfg(not(target_os = "linux"))]
        let flags = libc::MSG_DONTWAIT;
        let _ = unsafe {
            libc::send(
                self.fd.as_raw_fd(),
                (&byte as *const u8).cast::<libc::c_void>(),
                1,
                flags,
            )
        };
    }

    /// Drains pending wakeups non-blockingly using per-syscall `MSG_DONTWAIT` (bounded loop).
    pub fn drain(&self) {
        let mut buf = [0u8; 64];
        for _ in 0..16 {
            let n = unsafe {
                libc::recv(
                    self.fd.as_raw_fd(),
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if n <= 0 {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_cfg(dir: StreamDirection, cap: usize) -> RingConfig {
        RingConfig {
            direction: dir,
            sample_rate: 48_000,
            channels: 2,
            format: SampleFormat::S16Le,
            period_bytes: 1_920,
            capacity: cap,
            generation: 1,
        }
    }

    #[test]
    fn ring_wraparound_partial_reads_and_overflow_drops() {
        let cfg = test_cfg(StreamDirection::Capture, 4096);
        let (mut prod, fd) = create_sealed_capture_ring(cfg).unwrap();
        let mut cons = RingConsumer::from_received_fd(
            &fd,
            ExpectedRingMeta {
                direction: StreamDirection::Capture,
                sample_rate: 48_000,
                channels: 2,
                format: SampleFormat::S16Le,
                generation: 1,
                capacity: 4096,
            },
        )
        .unwrap();
        assert_eq!(cons.capacity(), 4096);
        assert_eq!(cons.generation(), 1);
        assert_eq!(cons.frame_bytes(), 4);

        // Write 3000 bytes, read 2000 bytes, write 3000 bytes (wraps around end of 4096 buffer).
        let chunk_a: Vec<u8> = (0..3000).map(|i| (i % 251) as u8).collect();
        let chunk_b: Vec<u8> = (0..3000).map(|i| ((i * 7 + 3) % 251) as u8).collect();
        assert_eq!(prod.write_bytes(&chunk_a, 4), 3000);
        let mut out_a1 = vec![0u8; 2000];
        assert_eq!(cons.read_bytes(&mut out_a1, 4), 2000);
        assert_eq!(out_a1, chunk_a[..2000]);

        assert_eq!(prod.available_write(), 3096);
        assert_eq!(prod.write_bytes(&chunk_b, 4), 3000);
        assert_eq!(cons.available_read(), 4000);

        let mut out_rest = vec![0u8; 4000];
        assert_eq!(cons.read_bytes(&mut out_rest, 4), 4000);
        assert_eq!(&out_rest[..1000], &chunk_a[2000..]);
        assert_eq!(&out_rest[1000..], &chunk_b[..]);

        // Overflow drops without blocking and counts exact dropped frames.
        let big = vec![0x5Au8; 6000];
        let (wrote, dropped) = prod.write_frames_or_drop(&big, 4);
        assert_eq!(wrote, 4096);
        assert_eq!(dropped, (6000 - 4096) / 4);
        assert_eq!(prod.drop_count(), dropped);
        assert_eq!(prod.overrun_events(), 1);

        let (wrote2, dropped2) = prod.write_frames_or_drop(&[0x11u8; 400], 4);
        assert_eq!(wrote2, 0);
        assert_eq!(dropped2, 100);
        assert_eq!(prod.drop_count(), dropped + 100);
        assert_eq!(prod.overrun_events(), 2);
    }

    #[test]
    fn ring_header_mismatch_and_format_truncation_rejected() {
        let cfg = test_cfg(StreamDirection::Playback, 4096);
        let (cons, fd) = create_sealed_playback_ring(cfg).unwrap();

        // Wrong direction or generation rejected!
        assert!(RingProducer::from_received_fd(
            &fd,
            ExpectedRingMeta {
                direction: StreamDirection::Capture,
                sample_rate: 48_000,
                channels: 2,
                format: SampleFormat::S16Le,
                generation: 1,
                capacity: 4096,
            }
        )
        .is_err());

        // High-bits format corruption (0x101) must NOT alias S16Le (1).
        cons.inner.header().format.store(0x101, Ordering::Release);
        assert!(RingProducer::from_received_fd(
            &fd,
            ExpectedRingMeta {
                direction: StreamDirection::Playback,
                sample_rate: 48_000,
                channels: 2,
                format: SampleFormat::S16Le,
                generation: 1,
                capacity: 4096,
            }
        )
        .is_err());
    }

    #[test]
    fn wakeup_fd_validation_rejects_regular_files_and_pipes_and_never_blocks_if_peer_clears_nonblock() {
        // Regular file FD rejected.
        let reg = create_unsealed_shm_fd(64).unwrap();
        assert!(WakeupFd::from_received_fd(reg).is_err());

        // Pipe FD rejected (must be AF_UNIX SOCK_DGRAM).
        let mut pfds = [-1i32; 2];
        assert_eq!(unsafe { libc::pipe(pfds.as_mut_ptr()) }, 0);
        let rfd = unsafe { OwnedFd::from_raw_fd(pfds[0]) };
        let _wfd = unsafe { OwnedFd::from_raw_fd(pfds[1]) };
        assert!(WakeupFd::from_received_fd(rfd).is_err());

        // Valid SOCK_DGRAM pair accepted; even if peer clears O_NONBLOCK, drain/signal never block!
        let (local, peer_raw) = WakeupFd::new_pair().unwrap();
        let peer = WakeupFd::from_received_fd(peer_raw).unwrap();
        unsafe {
            let fl = libc::fcntl(peer.as_raw_fd(), libc::F_GETFL);
            assert!((fl & libc::O_NONBLOCK) != 0);
            // Simulate malicious peer stripping O_NONBLOCK on its FD.
            let _ = libc::fcntl(peer.as_raw_fd(), libc::F_SETFL, fl & !libc::O_NONBLOCK);
        }
        // Empty drain on both ends must return immediately without blocking.
        local.drain();
        peer.drain();
        peer.signal();
        local.drain();
    }

    #[test]
    fn ring_validation_rejects_undersized_oversized_and_non_power_of_two() {
        let under_fd = create_unsealed_shm_fd(RING_HEADER_SIZE + 1024).unwrap();
        assert!(validate_sealed_memfd(under_fd.as_raw_fd(), None).is_err());

        let over_fd = create_unsealed_shm_fd(RING_HEADER_SIZE + MAX_RING_BYTES + 4096).unwrap();
        assert!(validate_sealed_memfd(over_fd.as_raw_fd(), None).is_err());

        let odd_fd = create_unsealed_shm_fd(RING_HEADER_SIZE + 6000).unwrap();
        assert!(validate_sealed_memfd(odd_fd.as_raw_fd(), None).is_err());

        let mut pfds = [-1i32; 2];
        assert_eq!(unsafe { libc::pipe(pfds.as_mut_ptr()) }, 0);
        let rfd = unsafe { OwnedFd::from_raw_fd(pfds[0]) };
        let _wfd = unsafe { OwnedFd::from_raw_fd(pfds[1]) };
        assert!(validate_sealed_memfd(rfd.as_raw_fd(), None).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_sealed_memfd_rejects_unsealed_and_partial_seals() {
        let total = RING_HEADER_SIZE + 4096;

        let unsealed = create_unsealed_shm_fd(total).unwrap();
        assert!(validate_sealed_memfd(unsealed.as_raw_fd(), Some(4096)).is_err());

        let partial = create_unsealed_shm_fd(total).unwrap();
        assert_eq!(
            unsafe {
                libc::fcntl(
                    partial.as_raw_fd(),
                    libc::F_ADD_SEALS,
                    libc::F_SEAL_SHRINK | libc::F_SEAL_GROW,
                )
            },
            0
        );
        assert!(validate_sealed_memfd(partial.as_raw_fd(), Some(4096)).is_err());

        let (_cons, sealed) =
            create_sealed_playback_ring(test_cfg(StreamDirection::Playback, 4096)).unwrap();
        assert_eq!(
            validate_sealed_memfd(sealed.as_raw_fd(), Some(4096)).unwrap(),
            4096
        );
        assert!(validate_sealed_memfd(sealed.as_raw_fd(), Some(8192)).is_err());
    }
}
