//! macOS host audio backend via runtime `dlopen` of `AudioToolbox.framework` `AudioQueue`.
//!
//! Zero link-time framework dependencies. Uses a bounded PCM ring buffer drained by the
//! `AudioQueueOutputCallback` and falls back gracefully to `NullAudioBackend` if AudioToolbox
//! or an output device is unavailable.

use std::collections::VecDeque;
use std::ffi::c_void;
use std::mem::MaybeUninit;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use super::backend::{
    AudioBackend, AudioInputStream, AudioOutputStream, NullInputStream, PcmFormat, PcmParams,
};

type OSStatus = i32;
type AudioQueueRef = *mut c_void;
type CFRunLoopRef = *mut c_void;
type CFStringRef = *const c_void;
type AudioTimeStampPtr = *const c_void;
type AudioStreamPacketDescriptionPtr = *const c_void;

const K_AUDIO_FORMAT_LINEAR_PCM: u32 = u32::from_be_bytes(*b"lpcm");
const K_AUDIO_FORMAT_FLAG_IS_FLOAT: u32 = 1 << 0;
const K_AUDIO_FORMAT_FLAG_IS_SIGNED_INTEGER: u32 = 1 << 2;
const K_AUDIO_FORMAT_FLAG_IS_PACKED: u32 = 1 << 3;

const AQ_BUFFER_COUNT: usize = 3;
const AQ_BUFFER_MS: u64 = 20;
const AQ_RING_MS: u64 = 250;
const AQ_MAX_RING_BYTES: usize = 4 * 1024 * 1024;

#[repr(C)]
#[derive(Clone, Copy)]
struct AudioStreamBasicDescription {
    m_sample_rate: f64,
    m_format_id: u32,
    m_format_flags: u32,
    m_bytes_per_packet: u32,
    m_frames_per_packet: u32,
    m_bytes_per_frame: u32,
    m_channels_per_frame: u32,
    m_bits_per_channel: u32,
    m_reserved: u32,
}

#[repr(C)]
struct AudioQueueBuffer {
    m_audio_data_bytes_capacity: u32,
    m_audio_data: *mut c_void,
    m_audio_data_byte_size: u32,
    m_user_data: *mut c_void,
    m_packet_description_capacity: u32,
    m_packet_descriptions: AudioStreamPacketDescriptionPtr,
    m_packet_description_count: u32,
}

type AudioQueueBufferRef = *mut AudioQueueBuffer;
type AudioQueueOutputCallback =
    unsafe extern "C" fn(*mut c_void, AudioQueueRef, AudioQueueBufferRef);

type FnAudioQueueNewOutput = unsafe extern "C" fn(
    *const AudioStreamBasicDescription,
    AudioQueueOutputCallback,
    *mut c_void,
    CFRunLoopRef,
    CFStringRef,
    u32,
    *mut AudioQueueRef,
) -> OSStatus;
type FnAudioQueueDispose = unsafe extern "C" fn(AudioQueueRef, u8) -> OSStatus;
type FnAudioQueueAllocateBuffer =
    unsafe extern "C" fn(AudioQueueRef, u32, *mut AudioQueueBufferRef) -> OSStatus;
type FnAudioQueueEnqueueBuffer = unsafe extern "C" fn(
    AudioQueueRef,
    AudioQueueBufferRef,
    u32,
    AudioStreamPacketDescriptionPtr,
) -> OSStatus;
type FnAudioQueueStart = unsafe extern "C" fn(AudioQueueRef, AudioTimeStampPtr) -> OSStatus;
type FnAudioQueueStop = unsafe extern "C" fn(AudioQueueRef, u8) -> OSStatus;
type FnAudioQueueReset = unsafe extern "C" fn(AudioQueueRef) -> OSStatus;

struct AudioToolboxSymbols {
    new_output: FnAudioQueueNewOutput,
    dispose: FnAudioQueueDispose,
    alloc_buffer: FnAudioQueueAllocateBuffer,
    enqueue_buffer: FnAudioQueueEnqueueBuffer,
    start: FnAudioQueueStart,
    stop: FnAudioQueueStop,
    reset: FnAudioQueueReset,
}

static AT_SYMS: OnceLock<Option<AudioToolboxSymbols>> = OnceLock::new();

fn load_symbols() -> Option<&'static AudioToolboxSymbols> {
    AT_SYMS
        .get_or_init(|| unsafe {
            let handle = libc::dlopen(
                c"/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox".as_ptr(),
                libc::RTLD_LAZY | libc::RTLD_LOCAL,
            );
            if handle.is_null() {
                return None;
            }
            let p_new = libc::dlsym(handle, c"AudioQueueNewOutput".as_ptr());
            let p_disp = libc::dlsym(handle, c"AudioQueueDispose".as_ptr());
            let p_alloc = libc::dlsym(handle, c"AudioQueueAllocateBuffer".as_ptr());
            let p_enq = libc::dlsym(handle, c"AudioQueueEnqueueBuffer".as_ptr());
            let p_start = libc::dlsym(handle, c"AudioQueueStart".as_ptr());
            let p_stop = libc::dlsym(handle, c"AudioQueueStop".as_ptr());
            let p_reset = libc::dlsym(handle, c"AudioQueueReset".as_ptr());
            if p_new.is_null()
                || p_disp.is_null()
                || p_alloc.is_null()
                || p_enq.is_null()
                || p_start.is_null()
                || p_stop.is_null()
                || p_reset.is_null()
            {
                let _ = libc::dlclose(handle);
                return None;
            }
            Some(AudioToolboxSymbols {
                new_output: std::mem::transmute::<*mut c_void, FnAudioQueueNewOutput>(p_new),
                dispose: std::mem::transmute::<*mut c_void, FnAudioQueueDispose>(p_disp),
                alloc_buffer: std::mem::transmute::<*mut c_void, FnAudioQueueAllocateBuffer>(
                    p_alloc,
                ),
                enqueue_buffer: std::mem::transmute::<*mut c_void, FnAudioQueueEnqueueBuffer>(
                    p_enq,
                ),
                start: std::mem::transmute::<*mut c_void, FnAudioQueueStart>(p_start),
                stop: std::mem::transmute::<*mut c_void, FnAudioQueueStop>(p_stop),
                reset: std::mem::transmute::<*mut c_void, FnAudioQueueReset>(p_reset),
            })
        })
        .as_ref()
}

fn build_asbd(params: PcmParams) -> AudioStreamBasicDescription {
    let sample_bytes = params.format.sample_bytes() as u32;
    let frame_bytes = (params.channels as u32) * sample_bytes;
    let format_flags = match params.format {
        PcmFormat::Float32 => K_AUDIO_FORMAT_FLAG_IS_FLOAT | K_AUDIO_FORMAT_FLAG_IS_PACKED,
        PcmFormat::S16 | PcmFormat::S32 => {
            K_AUDIO_FORMAT_FLAG_IS_SIGNED_INTEGER | K_AUDIO_FORMAT_FLAG_IS_PACKED
        }
    };
    AudioStreamBasicDescription {
        m_sample_rate: params.sample_rate as f64,
        m_format_id: K_AUDIO_FORMAT_LINEAR_PCM,
        m_format_flags: format_flags,
        m_bytes_per_packet: frame_bytes,
        m_frames_per_packet: 1,
        m_bytes_per_frame: frame_bytes,
        m_channels_per_frame: params.channels as u32,
        m_bits_per_channel: sample_bytes * 8,
        m_reserved: 0,
    }
}

struct SharedRing {
    syms: Option<&'static AudioToolboxSymbols>,
    stopping: AtomicBool,
    max_bytes: usize,
    frame_bytes: usize,
    buf: Mutex<VecDeque<u8>>,
}

impl SharedRing {
    fn lock_buf(&self) -> MutexGuard<'_, VecDeque<u8>> {
        self.buf.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn push(&self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let mut q = self.lock_buf();
        let excess = q
            .len()
            .saturating_add(data.len())
            .saturating_sub(self.max_bytes);
        if excess > 0 {
            let align = self.frame_bytes.max(1);
            let drop_bytes = excess.div_ceil(align).saturating_mul(align).min(q.len());
            q.drain(..drop_bytes);
        }
        let take = data.len().min(self.max_bytes);
        q.extend(&data[data.len() - take..]);
    }

    /// Initializes every byte of `dst` with queued PCM data followed by zero silence.
    /// Operates directly on `MaybeUninit<u8>` so uninitialized FFI buffers never form `&mut [u8]`.
    fn pull_into_uninit(&self, dst: &mut [MaybeUninit<u8>]) {
        if dst.is_empty() {
            return;
        }
        let mut q = self.lock_buf();
        let avail = q.len().min(dst.len());
        let (s1, s2) = q.as_slices();
        let n1 = avail.min(s1.len());
        let base = dst.as_mut_ptr().cast::<u8>();
        if n1 > 0 {
            // SAFETY: `dst` has length >= `n1` and `s1` has length >= `n1`, non-overlapping.
            unsafe {
                ptr::copy_nonoverlapping(s1.as_ptr(), base, n1);
            }
        }
        let n2 = avail - n1;
        if n2 > 0 {
            // SAFETY: `dst` has length >= `avail == n1 + n2` and `s2` has length >= `n2`.
            unsafe {
                ptr::copy_nonoverlapping(s2.as_ptr(), base.add(n1), n2);
            }
        }
        q.drain(..avail);
        if avail < dst.len() {
            // SAFETY: `[avail..dst.len()]` is within `dst` allocation.
            unsafe {
                ptr::write_bytes(base.add(avail), 0, dst.len() - avail);
            }
        }
    }

    /// Pulls queued PCM (and zero-fills remainder) into a raw AudioQueue buffer without
    /// ever constructing `&mut [u8]` over uninitialized FFI memory.
    ///
    /// # Safety
    /// `dst` must be non-null and valid for writes of `len` bytes.
    unsafe fn pull_into_raw(&self, dst: *mut u8, len: usize) {
        if dst.is_null() || len == 0 {
            return;
        }
        let uninit = std::slice::from_raw_parts_mut(dst.cast::<MaybeUninit<u8>>(), len);
        self.pull_into_uninit(uninit);
    }

    fn queued_bytes(&self) -> usize {
        self.lock_buf().len()
    }

    fn clear(&self) {
        self.lock_buf().clear();
    }
}

unsafe extern "C" fn aq_output_callback(
    user_data: *mut c_void,
    aq: AudioQueueRef,
    buf_ref: AudioQueueBufferRef,
) {
    if user_data.is_null() || buf_ref.is_null() {
        return;
    }
    let shared = &*(user_data as *const SharedRing);
    if shared.stopping.load(Ordering::Acquire) {
        return;
    }
    let cap = (*buf_ref).m_audio_data_bytes_capacity as usize;
    let data_ptr = (*buf_ref).m_audio_data as *mut u8;
    if cap == 0 || data_ptr.is_null() {
        return;
    }
    shared.pull_into_raw(data_ptr, cap);
    (*buf_ref).m_audio_data_byte_size = cap as u32;
    if let Some(syms) = shared.syms {
        let _ = (syms.enqueue_buffer)(aq, buf_ref, 0, ptr::null());
    }
}

pub struct CoreAudioBackend {
    syms: &'static AudioToolboxSymbols,
}

impl CoreAudioBackend {
    pub fn try_new() -> Option<Self> {
        let syms = load_symbols()?;
        Some(Self { syms })
    }
}

impl AudioBackend for CoreAudioBackend {
    fn name(&self) -> &'static str {
        "coreaudio"
    }

    fn open_output(&self, params: PcmParams) -> Result<Box<dyn AudioOutputStream>, String> {
        let frame_bytes = params.frame_bytes().max(1);
        let bytes_per_sec = (params.sample_rate as u64).saturating_mul(frame_bytes as u64);
        let raw_buf = ((bytes_per_sec * AQ_BUFFER_MS) / 1000) as usize;
        let buf_bytes = raw_buf.max(frame_bytes * 64).min(64 * 1024) / frame_bytes * frame_bytes;
        let ring_bytes = (((bytes_per_sec * AQ_RING_MS) / 1000) as usize)
            .max(params.buffer_bytes as usize)
            .max(buf_bytes * 4)
            .min(AQ_MAX_RING_BYTES)
            / frame_bytes
            * frame_bytes;
        let ring_bytes = ring_bytes.max(buf_bytes);

        let shared = Arc::new(SharedRing {
            syms: Some(self.syms),
            stopping: AtomicBool::new(false),
            max_bytes: ring_bytes,
            frame_bytes,
            buf: Mutex::new(VecDeque::with_capacity(ring_bytes.min(65536))),
        });
        let user_data = Arc::as_ptr(&shared) as *mut c_void;
        let asbd = build_asbd(params);
        let mut aq: AudioQueueRef = ptr::null_mut();
        let status = unsafe {
            (self.syms.new_output)(
                &asbd,
                aq_output_callback,
                user_data,
                ptr::null_mut(),
                ptr::null(),
                0,
                &mut aq,
            )
        };
        if status != 0 || aq.is_null() {
            return Err(format!("AudioQueueNewOutput failed with OSStatus {status}"));
        }

        let mut buffers = Vec::with_capacity(AQ_BUFFER_COUNT);
        for _ in 0..AQ_BUFFER_COUNT {
            let mut b: AudioQueueBufferRef = ptr::null_mut();
            let rc = unsafe { (self.syms.alloc_buffer)(aq, buf_bytes as u32, &mut b) };
            if rc != 0 || b.is_null() {
                shared.stopping.store(true, Ordering::Release);
                unsafe {
                    let _ = (self.syms.dispose)(aq, 1);
                }
                return Err(format!(
                    "AudioQueueAllocateBuffer failed with OSStatus {rc}"
                ));
            }
            // Zero-initialize allocated AudioQueue buffer memory immediately.
            unsafe {
                let cap = (*b).m_audio_data_bytes_capacity as usize;
                if !(*b).m_audio_data.is_null() && cap > 0 {
                    ptr::write_bytes((*b).m_audio_data as *mut u8, 0, cap);
                }
                (*b).m_audio_data_byte_size = 0;
            }
            buffers.push(b);
        }

        Ok(Box::new(CoreAudioOutputStream {
            syms: self.syms,
            aq,
            buffers,
            buf_bytes: buf_bytes as u32,
            running: false,
            shared,
        }))
    }

    fn open_input(&self, params: PcmParams) -> Result<Box<dyn AudioInputStream>, String> {
        Ok(Box::new(NullInputStream::new(params)))
    }
}

struct CoreAudioOutputStream {
    syms: &'static AudioToolboxSymbols,
    aq: AudioQueueRef,
    buffers: Vec<AudioQueueBufferRef>,
    buf_bytes: u32,
    running: bool,
    shared: Arc<SharedRing>,
}

// SAFETY: `CoreAudioOutputStream` owns `aq` and `buffers` exclusively; `AudioQueueDispose(aq, 1)`
// terminates callbacks synchronously before `shared` is dropped.
unsafe impl Send for CoreAudioOutputStream {}

impl AudioOutputStream for CoreAudioOutputStream {
    fn start(&mut self) {
        if self.running {
            return;
        }
        self.shared.stopping.store(false, Ordering::Release);
        for &b in &self.buffers {
            unsafe {
                let cap = (*b).m_audio_data_bytes_capacity as usize;
                let data_ptr = (*b).m_audio_data as *mut u8;
                if !data_ptr.is_null() && cap > 0 {
                    self.shared.pull_into_raw(data_ptr, cap);
                    (*b).m_audio_data_byte_size = cap as u32;
                    let _ = (self.syms.enqueue_buffer)(self.aq, b, 0, ptr::null());
                }
            }
        }
        let rc = unsafe { (self.syms.start)(self.aq, ptr::null()) };
        if rc == 0 {
            self.running = true;
        }
    }

    fn stop(&mut self) {
        if !self.running {
            return;
        }
        self.shared.stopping.store(true, Ordering::Release);
        unsafe {
            let _ = (self.syms.stop)(self.aq, 1);
            let _ = (self.syms.reset)(self.aq);
        }
        self.shared.clear();
        self.running = false;
    }

    fn write_pcm(&mut self, data: &[u8]) -> usize {
        self.shared.push(data);
        data.len()
    }

    fn latency_bytes(&self) -> u32 {
        let queued = self.shared.queued_bytes() as u64;
        let hw = (self.buf_bytes as u64).saturating_mul(AQ_BUFFER_COUNT as u64);
        queued.saturating_add(hw).min(u32::MAX as u64) as u32
    }
}

impl Drop for CoreAudioOutputStream {
    fn drop(&mut self) {
        self.shared.stopping.store(true, Ordering::Release);
        if !self.aq.is_null() {
            unsafe {
                let _ = (self.syms.stop)(self.aq, 1);
                let _ = (self.syms.dispose)(self.aq, 1);
            }
            self.aq = ptr::null_mut();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_ring_initializes_uninit_buffer_and_recovers_from_poisoned_mutex() {
        let ring = Arc::new(SharedRing {
            syms: None,
            stopping: AtomicBool::new(false),
            max_bytes: 64,
            frame_bytes: 4,
            buf: Mutex::new(VecDeque::new()),
        });
        ring.push(&[1, 2, 3, 4, 5, 6, 7, 8]);

        // Uninitialized destination must be completely initialized (PCM + trailing silence).
        let mut uninit = [MaybeUninit::<u8>::uninit(); 12];
        ring.pull_into_uninit(&mut uninit);
        let init: [u8; 12] = unsafe { std::mem::transmute(uninit) };
        assert_eq!(init, [1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0]);

        // Poison the mutex deliberately on another thread and verify callback path never panics.
        let ring_clone = Arc::clone(&ring);
        let _ = std::thread::spawn(move || {
            let mut g = ring_clone.buf.lock().unwrap();
            g.extend([0xaa, 0xbb, 0xcc, 0xdd]);
            panic!("deliberate mutex poison");
        })
        .join();
        assert!(ring.buf.is_poisoned());

        let mut raw_buf = [MaybeUninit::<u8>::uninit(); 8];
        let mut aq_buf = AudioQueueBuffer {
            m_audio_data_bytes_capacity: raw_buf.len() as u32,
            m_audio_data: raw_buf.as_mut_ptr().cast::<c_void>(),
            m_audio_data_byte_size: 0,
            m_user_data: ptr::null_mut(),
            m_packet_description_capacity: 0,
            m_packet_descriptions: ptr::null(),
            m_packet_description_count: 0,
        };
        unsafe {
            aq_output_callback(
                Arc::as_ptr(&ring) as *mut c_void,
                ptr::null_mut(),
                &mut aq_buf,
            );
        }
        assert_eq!(aq_buf.m_audio_data_byte_size, 8);
        let out: [u8; 8] = unsafe { std::mem::transmute(raw_buf) };
        assert_eq!(out, [0xaa, 0xbb, 0xcc, 0xdd, 0, 0, 0, 0]);

        ring.push(&[9, 10, 11, 12]);
        assert_eq!(ring.queued_bytes(), 4);
        ring.clear();
        assert_eq!(ring.queued_bytes(), 0);
    }
}
