//! KDSP v1 wire constants, capability flags, shared display bounds, and little-endian codecs.

/// Wire magic `"KDSP"` for the Kido Display Sink Protocol.
pub const KDSP_MAGIC: u32 = 0x4B44_5350;
pub const KDSP_VERSION: u16 = 1;
pub const KDSP_ABI_VERSION: u32 = 1;
pub const KDSP_HEADER_LEN: usize = 32;
pub const KDSP_MAX_PAYLOAD: usize = 4096;

/// Shared display dimension bounds enforced identically by `kido-vmm` and `kido-wl-sink`.
pub const MIN_DISPLAY_DIM: u32 = 64;
pub const MAX_DISPLAY_DIM: u32 = 8192;

/// DRM fourcc `XR24` (`DRM_FORMAT_XRGB8888`, opaque little-endian BGRX8888).
pub const DRM_FORMAT_XRGB8888: u32 = 0x3432_5258;
/// DRM fourcc `AR24` (`DRM_FORMAT_ARGB8888`, premultiplied little-endian BGRA8888).
pub const DRM_FORMAT_ARGB8888: u32 = 0x3432_5241;
/// Linear DRM format modifier (`DRM_FORMAT_MOD_LINEAR`).
pub const DRM_FORMAT_MOD_LINEAR: u64 = 0;
/// Invalid/implicit DRM format modifier (`DRM_FORMAT_MOD_INVALID`).
pub const DRM_FORMAT_MOD_INVALID: u64 = 0x00FF_FFFF_FFFF_FFFF;

// VMM -> Sink message types.
pub const KDSP_MSG_HELLO: u16 = 1;
pub const KDSP_MSG_REGISTER_SHM_SLOT: u16 = 2;
pub const KDSP_MSG_REGISTER_DMABUF_SLOT: u16 = 3;
pub const KDSP_MSG_PRESENT: u16 = 4;
pub const KDSP_MSG_SET_MODE: u16 = 5;
pub const KDSP_MSG_QUIESCE_REQ: u16 = 6;
pub const KDSP_MSG_REBIND_EPOCH: u16 = 7;
pub const KDSP_MSG_SHUTDOWN: u16 = 8;

// Sink -> VMM message types.
pub const KDSP_MSG_HELLO_ACK: u16 = 101;
pub const KDSP_MSG_FRAME_RELEASE: u16 = 102;
pub const KDSP_MSG_QUIESCE_ACK: u16 = 103;
pub const KDSP_MSG_RESIZE_REQUEST: u16 = 104;
pub const KDSP_MSG_INPUT_EVENT: u16 = 105;
pub const KDSP_MSG_OUTPUT_INFO: u16 = 106;

// Hello / capability bitmasks (shared between VMM and sink).
pub const KDSP_HELLO_FLAG_FULLSCREEN: u32 = 1 << 0;
pub const KDSP_HELLO_FLAG_COHERENCE_ALPHA: u32 = 1 << 1;
pub const KDSP_HELLO_FLAG_SHM_CAP: u32 = 1 << 2;
pub const KDSP_HELLO_FLAG_DMABUF_CAP: u32 = 1 << 3;

pub const KDSP_CAP_SHM: u32 = 1 << 0;
pub const KDSP_CAP_DMABUF_XRGB8888: u32 = 1 << 1;
pub const KDSP_CAP_DMABUF_ARGB8888: u32 = 1 << 2;
pub const KDSP_CAP_FRACTIONAL_SCALE: u32 = 1 << 3;
pub const KDSP_CAP_SHORTCUTS_INHIBIT: u32 = 1 << 4;
pub const KDSP_CAP_POINTER_CONSTRAINTS: u32 = 1 << 5;
pub const KDSP_CAP_RELATIVE_POINTER: u32 = 1 << 6;
pub const KDSP_CAP_POINTER_GESTURES: u32 = 1 << 7;
pub const KDSP_CAP_DRM_LEASE: u32 = 1 << 8;

// Present flags.
pub const KDSP_PRESENT_FLAG_SHM: u32 = 1 << 0;
pub const KDSP_PRESENT_FLAG_DMABUF: u32 = 1 << 1;
pub const KDSP_PRESENT_FLAG_OPAQUE: u32 = 1 << 2;
pub const KDSP_PRESENT_FLAG_ALPHA: u32 = 1 << 3;
pub const KDSP_PRESENT_FLAG_HAS_ACQUIRE_FENCE: u32 = 1 << 4;

// FrameRelease flags.
pub const KDSP_RELEASE_FLAG_FALLBACK: u32 = 1 << 0;

// Input event kinds sent from sink to VMM.
pub const KDSP_INPUT_KEY: u16 = 1;
pub const KDSP_INPUT_POINTER_ABS: u16 = 2;
pub const KDSP_INPUT_POINTER_REL: u16 = 3;
pub const KDSP_INPUT_POINTER_BTN: u16 = 4;
pub const KDSP_INPUT_SCROLL: u16 = 5;
pub const KDSP_INPUT_GESTURE_PINCH: u16 = 6;
pub const KDSP_INPUT_GESTURE_SWIPE: u16 = 7;
pub const KDSP_INPUT_FOCUS: u16 = 8;

pub const KDSP_INPUT_FLAG_REPEAT: u32 = 1 << 0;
pub const KDSP_INPUT_FLAG_PRECISE: u32 = 1 << 1;
/// Set on `KDSP_INPUT_POINTER_BTN` while pointer lock is active so VMM routes clicks to
/// the relative pointer device rather than the absolute tablet.
pub const KDSP_INPUT_FLAG_RELATIVE: u32 = 1 << 2;

// KMTL modifier mask bits matching `vmm/kmtl_proto.h`.
pub const KMTL_INPUT_MOD_SHIFT: u32 = 1 << 16;
pub const KMTL_INPUT_MOD_CTRL: u32 = 1 << 17;
pub const KMTL_INPUT_MOD_ALT: u32 = 1 << 18;
pub const KMTL_INPUT_MOD_META: u32 = 1 << 19;
pub const KMTL_INPUT_MOD_CAPS: u32 = 1 << 20;

// Triple-buffered SHM staging (`0..3`) and bounded host-owned DMA-BUF swapchain (`16..24`).
pub const SHM_STAGING_SLOTS: usize = 3;
pub const MAX_SHM_SLOTS: u32 = 4;
pub const DMABUF_SLOT_BASE: u32 = 16;
pub const MAX_DMABUF_SLOTS: usize = 8;

/// 32-byte little-endian envelope carried on every KDSP packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisplayIpcHeader {
    pub magic: u32,
    pub version: u16,
    pub msg_type: u16,
    pub flags: u32,
    pub payload_len: u32,
    pub vm_id: u64,
    pub generation: u64,
}

impl DisplayIpcHeader {
    pub fn new(msg_type: u16, payload_len: u32, vm_id: u64, generation: u64) -> Self {
        Self {
            magic: KDSP_MAGIC,
            version: KDSP_VERSION,
            msg_type,
            flags: 0,
            payload_len,
            vm_id,
            generation,
        }
    }

    pub fn encode(&self) -> [u8; KDSP_HEADER_LEN] {
        let mut buf = [0u8; KDSP_HEADER_LEN];
        buf[0..4].copy_from_slice(&self.magic.to_le_bytes());
        buf[4..6].copy_from_slice(&self.version.to_le_bytes());
        buf[6..8].copy_from_slice(&self.msg_type.to_le_bytes());
        buf[8..12].copy_from_slice(&self.flags.to_le_bytes());
        buf[12..16].copy_from_slice(&self.payload_len.to_le_bytes());
        buf[16..24].copy_from_slice(&self.vm_id.to_le_bytes());
        buf[24..32].copy_from_slice(&self.generation.to_le_bytes());
        buf
    }

    pub fn decode(raw: &[u8]) -> Result<Self, String> {
        if raw.len() < KDSP_HEADER_LEN {
            return Err(format!(
                "short KDSP header ({} < {KDSP_HEADER_LEN})",
                raw.len()
            ));
        }
        let magic = u32::from_le_bytes(raw[0..4].try_into().unwrap());
        let version = u16::from_le_bytes(raw[4..6].try_into().unwrap());
        if magic != KDSP_MAGIC {
            return Err(format!("invalid KDSP magic {magic:#010x}"));
        }
        if version != KDSP_VERSION {
            return Err(format!("unsupported KDSP version {version}"));
        }
        let msg_type = u16::from_le_bytes(raw[6..8].try_into().unwrap());
        let flags = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        let payload_len = u32::from_le_bytes(raw[12..16].try_into().unwrap());
        if (payload_len as usize) > KDSP_MAX_PAYLOAD {
            return Err(format!(
                "KDSP payload_len {payload_len} exceeds {KDSP_MAX_PAYLOAD}"
            ));
        }
        let vm_id = u64::from_le_bytes(raw[16..24].try_into().unwrap());
        let generation = u64::from_le_bytes(raw[24..32].try_into().unwrap());
        Ok(Self {
            magic,
            version,
            msg_type,
            flags,
            payload_len,
            vm_id,
            generation,
        })
    }
}

/// Rectangular damage region in buffer pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DamageRect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

impl DamageRect {
    pub const fn full(width: u32, height: u32) -> Self {
        Self {
            x: 0,
            y: 0,
            w: width,
            h: height,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HelloPayload {
    pub width: u32,
    pub height: u32,
    pub scale_120: u32,
    pub refresh_hz: u32,
    pub hello_flags: u32,
}

impl HelloPayload {
    pub const LEN: usize = 24;

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0..4].copy_from_slice(&self.width.to_le_bytes());
        out[4..8].copy_from_slice(&self.height.to_le_bytes());
        out[8..12].copy_from_slice(&self.scale_120.to_le_bytes());
        out[12..16].copy_from_slice(&self.refresh_hz.to_le_bytes());
        out[16..20].copy_from_slice(&self.hello_flags.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Result<Self, String> {
        if raw.len() < Self::LEN {
            return Err("short KDSP HelloPayload".to_string());
        }
        Ok(Self {
            width: u32::from_le_bytes(raw[0..4].try_into().unwrap()),
            height: u32::from_le_bytes(raw[4..8].try_into().unwrap()),
            scale_120: u32::from_le_bytes(raw[8..12].try_into().unwrap()),
            refresh_hz: u32::from_le_bytes(raw[12..16].try_into().unwrap()),
            hello_flags: u32::from_le_bytes(raw[16..20].try_into().unwrap()),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HelloAckPayload {
    pub abi_version: u32,
    pub cap_flags: u32,
    pub width: u32,
    pub height: u32,
    pub scale_120: u32,
    pub refresh_hz: u32,
    pub dmabuf_formats_mask: u32,
}

impl HelloAckPayload {
    pub const LEN: usize = 32;

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0..4].copy_from_slice(&self.abi_version.to_le_bytes());
        out[4..8].copy_from_slice(&self.cap_flags.to_le_bytes());
        out[8..12].copy_from_slice(&self.width.to_le_bytes());
        out[12..16].copy_from_slice(&self.height.to_le_bytes());
        out[16..20].copy_from_slice(&self.scale_120.to_le_bytes());
        out[20..24].copy_from_slice(&self.refresh_hz.to_le_bytes());
        out[24..28].copy_from_slice(&self.dmabuf_formats_mask.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Result<Self, String> {
        if raw.len() < Self::LEN {
            return Err("short KDSP HelloAckPayload".to_string());
        }
        Ok(Self {
            abi_version: u32::from_le_bytes(raw[0..4].try_into().unwrap()),
            cap_flags: u32::from_le_bytes(raw[4..8].try_into().unwrap()),
            width: u32::from_le_bytes(raw[8..12].try_into().unwrap()),
            height: u32::from_le_bytes(raw[12..16].try_into().unwrap()),
            scale_120: u32::from_le_bytes(raw[16..20].try_into().unwrap()),
            refresh_hz: u32::from_le_bytes(raw[20..24].try_into().unwrap()),
            dmabuf_formats_mask: u32::from_le_bytes(raw[24..28].try_into().unwrap()),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegisterShmSlotPayload {
    pub slot_id: u32,
    pub drm_fourcc: u32,
    pub size_bytes: u64,
    pub cap_width: u32,
    pub cap_height: u32,
}

impl RegisterShmSlotPayload {
    pub const LEN: usize = 24;

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0..4].copy_from_slice(&self.slot_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.drm_fourcc.to_le_bytes());
        out[8..16].copy_from_slice(&self.size_bytes.to_le_bytes());
        out[16..20].copy_from_slice(&self.cap_width.to_le_bytes());
        out[20..24].copy_from_slice(&self.cap_height.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Result<Self, String> {
        if raw.len() < Self::LEN {
            return Err("short KDSP RegisterShmSlotPayload".to_string());
        }
        Ok(Self {
            slot_id: u32::from_le_bytes(raw[0..4].try_into().unwrap()),
            drm_fourcc: u32::from_le_bytes(raw[4..8].try_into().unwrap()),
            size_bytes: u64::from_le_bytes(raw[8..16].try_into().unwrap()),
            cap_width: u32::from_le_bytes(raw[16..20].try_into().unwrap()),
            cap_height: u32::from_le_bytes(raw[20..24].try_into().unwrap()),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegisterDmabufSlotPayload {
    pub slot_id: u32,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub offset: u32,
    pub drm_fourcc: u32,
    pub modifier: u64,
    pub dmabuf_flags: u32,
}

impl RegisterDmabufSlotPayload {
    pub const LEN: usize = 40;

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0..4].copy_from_slice(&self.slot_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.width.to_le_bytes());
        out[8..12].copy_from_slice(&self.height.to_le_bytes());
        out[12..16].copy_from_slice(&self.stride.to_le_bytes());
        out[16..20].copy_from_slice(&self.offset.to_le_bytes());
        out[20..24].copy_from_slice(&self.drm_fourcc.to_le_bytes());
        out[24..32].copy_from_slice(&self.modifier.to_le_bytes());
        out[32..36].copy_from_slice(&self.dmabuf_flags.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Result<Self, String> {
        if raw.len() < Self::LEN {
            return Err("short KDSP RegisterDmabufSlotPayload".to_string());
        }
        Ok(Self {
            slot_id: u32::from_le_bytes(raw[0..4].try_into().unwrap()),
            width: u32::from_le_bytes(raw[4..8].try_into().unwrap()),
            height: u32::from_le_bytes(raw[8..12].try_into().unwrap()),
            stride: u32::from_le_bytes(raw[12..16].try_into().unwrap()),
            offset: u32::from_le_bytes(raw[16..20].try_into().unwrap()),
            drm_fourcc: u32::from_le_bytes(raw[20..24].try_into().unwrap()),
            modifier: u64::from_le_bytes(raw[24..32].try_into().unwrap()),
            dmabuf_flags: u32::from_le_bytes(raw[32..36].try_into().unwrap()),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresentPayload {
    pub slot_id: u32,
    pub present_flags: u32,
    pub frame_seq: u64,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub drm_fourcc: u32,
    pub damage: DamageRect,
    pub scale_120: u32,
}

impl PresentPayload {
    pub const LEN: usize = 56;

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0..4].copy_from_slice(&self.slot_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.present_flags.to_le_bytes());
        out[8..16].copy_from_slice(&self.frame_seq.to_le_bytes());
        out[16..20].copy_from_slice(&self.width.to_le_bytes());
        out[20..24].copy_from_slice(&self.height.to_le_bytes());
        out[24..28].copy_from_slice(&self.stride.to_le_bytes());
        out[28..32].copy_from_slice(&self.drm_fourcc.to_le_bytes());
        out[32..36].copy_from_slice(&self.damage.x.to_le_bytes());
        out[36..40].copy_from_slice(&self.damage.y.to_le_bytes());
        out[40..44].copy_from_slice(&self.damage.w.to_le_bytes());
        out[44..48].copy_from_slice(&self.damage.h.to_le_bytes());
        out[48..52].copy_from_slice(&self.scale_120.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Result<Self, String> {
        if raw.len() < Self::LEN {
            return Err("short KDSP PresentPayload".to_string());
        }
        Ok(Self {
            slot_id: u32::from_le_bytes(raw[0..4].try_into().unwrap()),
            present_flags: u32::from_le_bytes(raw[4..8].try_into().unwrap()),
            frame_seq: u64::from_le_bytes(raw[8..16].try_into().unwrap()),
            width: u32::from_le_bytes(raw[16..20].try_into().unwrap()),
            height: u32::from_le_bytes(raw[20..24].try_into().unwrap()),
            stride: u32::from_le_bytes(raw[24..28].try_into().unwrap()),
            drm_fourcc: u32::from_le_bytes(raw[28..32].try_into().unwrap()),
            damage: DamageRect {
                x: u32::from_le_bytes(raw[32..36].try_into().unwrap()),
                y: u32::from_le_bytes(raw[36..40].try_into().unwrap()),
                w: u32::from_le_bytes(raw[40..44].try_into().unwrap()),
                h: u32::from_le_bytes(raw[44..48].try_into().unwrap()),
            },
            scale_120: u32::from_le_bytes(raw[48..52].try_into().unwrap()),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameReleasePayload {
    pub slot_id: u32,
    pub release_flags: u32,
    pub frame_seq: u64,
}

impl FrameReleasePayload {
    pub const LEN: usize = 16;

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0..4].copy_from_slice(&self.slot_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.release_flags.to_le_bytes());
        out[8..16].copy_from_slice(&self.frame_seq.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Result<Self, String> {
        if raw.len() < Self::LEN {
            return Err("short KDSP FrameReleasePayload".to_string());
        }
        Ok(Self {
            slot_id: u32::from_le_bytes(raw[0..4].try_into().unwrap()),
            release_flags: u32::from_le_bytes(raw[4..8].try_into().unwrap()),
            frame_seq: u64::from_le_bytes(raw[8..16].try_into().unwrap()),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModePayload {
    pub width: u32,
    pub height: u32,
    pub scale_120: u32,
    pub refresh_hz: u32,
    pub flags: u32,
}

impl ModePayload {
    pub const LEN: usize = 20;

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0..4].copy_from_slice(&self.width.to_le_bytes());
        out[4..8].copy_from_slice(&self.height.to_le_bytes());
        out[8..12].copy_from_slice(&self.scale_120.to_le_bytes());
        out[12..16].copy_from_slice(&self.refresh_hz.to_le_bytes());
        out[16..20].copy_from_slice(&self.flags.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Result<Self, String> {
        if raw.len() < Self::LEN {
            return Err("short KDSP ModePayload".to_string());
        }
        Ok(Self {
            width: u32::from_le_bytes(raw[0..4].try_into().unwrap()),
            height: u32::from_le_bytes(raw[4..8].try_into().unwrap()),
            scale_120: u32::from_le_bytes(raw[8..12].try_into().unwrap()),
            refresh_hz: u32::from_le_bytes(raw[12..16].try_into().unwrap()),
            flags: u32::from_le_bytes(raw[16..20].try_into().unwrap()),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuiesceReqPayload {
    pub quiesce_seq: u64,
    pub flags: u32,
}

impl QuiesceReqPayload {
    pub const LEN: usize = 16;

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0..8].copy_from_slice(&self.quiesce_seq.to_le_bytes());
        out[8..12].copy_from_slice(&self.flags.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Result<Self, String> {
        if raw.len() < Self::LEN {
            return Err("short KDSP QuiesceReqPayload".to_string());
        }
        Ok(Self {
            quiesce_seq: u64::from_le_bytes(raw[0..8].try_into().unwrap()),
            flags: u32::from_le_bytes(raw[8..12].try_into().unwrap()),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuiesceAckPayload {
    pub quiesce_seq: u64,
    pub status: i32,
    pub released_slots: u32,
}

impl QuiesceAckPayload {
    pub const LEN: usize = 16;

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0..8].copy_from_slice(&self.quiesce_seq.to_le_bytes());
        out[8..12].copy_from_slice(&self.status.to_le_bytes());
        out[12..16].copy_from_slice(&self.released_slots.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Result<Self, String> {
        if raw.len() < Self::LEN {
            return Err("short KDSP QuiesceAckPayload".to_string());
        }
        Ok(Self {
            quiesce_seq: u64::from_le_bytes(raw[0..8].try_into().unwrap()),
            status: i32::from_le_bytes(raw[8..12].try_into().unwrap()),
            released_slots: u32::from_le_bytes(raw[12..16].try_into().unwrap()),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RebindEpochPayload {
    pub new_vm_id: u64,
    pub new_generation: u64,
    pub flags: u32,
}

impl RebindEpochPayload {
    pub const LEN: usize = 24;

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0..8].copy_from_slice(&self.new_vm_id.to_le_bytes());
        out[8..16].copy_from_slice(&self.new_generation.to_le_bytes());
        out[16..20].copy_from_slice(&self.flags.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Result<Self, String> {
        if raw.len() < Self::LEN {
            return Err("short KDSP RebindEpochPayload".to_string());
        }
        Ok(Self {
            new_vm_id: u64::from_le_bytes(raw[0..8].try_into().unwrap()),
            new_generation: u64::from_le_bytes(raw[8..16].try_into().unwrap()),
            flags: u32::from_le_bytes(raw[16..20].try_into().unwrap()),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisplayInputPayload {
    pub timestamp_ns: u64,
    pub kind: u16,
    pub code: u16,
    pub value: i32,
    pub flags: u32,
    pub modifiers: u32,
    pub x_q16: i32,
    pub y_q16: i32,
    pub dx_q16: i32,
    pub dy_q16: i32,
    pub aux0_q16: i32,
    pub aux1_q16: i32,
}

impl DisplayInputPayload {
    pub const LEN: usize = 48;

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0..8].copy_from_slice(&self.timestamp_ns.to_le_bytes());
        out[8..10].copy_from_slice(&self.kind.to_le_bytes());
        out[10..12].copy_from_slice(&self.code.to_le_bytes());
        out[12..16].copy_from_slice(&self.value.to_le_bytes());
        out[16..20].copy_from_slice(&self.flags.to_le_bytes());
        out[20..24].copy_from_slice(&self.modifiers.to_le_bytes());
        out[24..28].copy_from_slice(&self.x_q16.to_le_bytes());
        out[28..32].copy_from_slice(&self.y_q16.to_le_bytes());
        out[32..36].copy_from_slice(&self.dx_q16.to_le_bytes());
        out[36..40].copy_from_slice(&self.dy_q16.to_le_bytes());
        out[40..44].copy_from_slice(&self.aux0_q16.to_le_bytes());
        out[44..48].copy_from_slice(&self.aux1_q16.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Result<Self, String> {
        if raw.len() < Self::LEN {
            return Err("short KDSP DisplayInputPayload".to_string());
        }
        Ok(Self {
            timestamp_ns: u64::from_le_bytes(raw[0..8].try_into().unwrap()),
            kind: u16::from_le_bytes(raw[8..10].try_into().unwrap()),
            code: u16::from_le_bytes(raw[10..12].try_into().unwrap()),
            value: i32::from_le_bytes(raw[12..16].try_into().unwrap()),
            flags: u32::from_le_bytes(raw[16..20].try_into().unwrap()),
            modifiers: u32::from_le_bytes(raw[20..24].try_into().unwrap()),
            x_q16: i32::from_le_bytes(raw[24..28].try_into().unwrap()),
            y_q16: i32::from_le_bytes(raw[28..32].try_into().unwrap()),
            dx_q16: i32::from_le_bytes(raw[32..36].try_into().unwrap()),
            dy_q16: i32::from_le_bytes(raw[36..40].try_into().unwrap()),
            aux0_q16: i32::from_le_bytes(raw[40..44].try_into().unwrap()),
            aux1_q16: i32::from_le_bytes(raw[44..48].try_into().unwrap()),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputInfoPayload {
    pub output_id: u32,
    pub width: u32,
    pub height: u32,
    pub refresh_mhz: u32,
    pub scale_120: u32,
    pub flags: u32,
    pub name: String,
}

impl OutputInfoPayload {
    pub const LEN: usize = 56;

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0..4].copy_from_slice(&self.output_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.width.to_le_bytes());
        out[8..12].copy_from_slice(&self.height.to_le_bytes());
        out[12..16].copy_from_slice(&self.refresh_mhz.to_le_bytes());
        out[16..20].copy_from_slice(&self.scale_120.to_le_bytes());
        out[20..24].copy_from_slice(&self.flags.to_le_bytes());
        let bytes = self.name.as_bytes();
        let copy_len = bytes.len().min(31);
        out[24..24 + copy_len].copy_from_slice(&bytes[..copy_len]);
        out
    }

    pub fn decode(raw: &[u8]) -> Result<Self, String> {
        if raw.len() < Self::LEN {
            return Err("short KDSP OutputInfoPayload".to_string());
        }
        let name_raw = &raw[24..56];
        let nul = name_raw.iter().position(|&b| b == 0).unwrap_or(name_raw.len());
        let name = String::from_utf8_lossy(&name_raw[..nul]).into_owned();
        Ok(Self {
            output_id: u32::from_le_bytes(raw[0..4].try_into().unwrap()),
            width: u32::from_le_bytes(raw[4..8].try_into().unwrap()),
            height: u32::from_le_bytes(raw[8..12].try_into().unwrap()),
            refresh_mhz: u32::from_le_bytes(raw[12..16].try_into().unwrap()),
            scale_120: u32::from_le_bytes(raw[16..20].try_into().unwrap()),
            flags: u32::from_le_bytes(raw[20..24].try_into().unwrap()),
            name,
        })
    }
}
