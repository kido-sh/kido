//! Shared binary and JSON wire codecs for Kido Seamless Mode.
//!
//! Implements the exact little-endian wire formats shared between:
//! 1. `kido-vk-worker` (`--seamless-sock`, `AF_UNIX` `SOCK_SEQPACKET` + `SCM_RIGHTS`):
//!    72-byte request and 32-byte response.
//! 2. Guest `kido-seamless-agent` (`AF_VSOCK` / TCP / Unix stream):
//!    12-byte frame header followed by JSON (`HELLO`, `WINDOW_LIST`), binary
//!    (`FRAME_READY` 52B, `FRAME_ACK` 12B, `INPUT_EVENT` 32B, `WINDOW_POS_SYNC` 16B),
//!    or raw PNG/JPEG backdrop payload (`SET_WALLPAPER_BACKDROP`).

use crate::json::{parse_json, JsonValue};

// ---------------------------------------------------------------------------
// DRM FourCC and modifier constants
// ---------------------------------------------------------------------------

pub const DRM_FORMAT_ARGB8888: u32 = 0x3432_5241; // 'A','R','2','4'
pub const DRM_FORMAT_XRGB8888: u32 = 0x3432_5258; // 'X','R','2','4'
pub const DRM_FORMAT_MOD_LINEAR: u64 = 0;
pub const DRM_FORMAT_MOD_INVALID: u64 = 0x00FF_FFFF_FFFF_FFFF;

// ---------------------------------------------------------------------------
// Protocol 1: kido-vk-worker Seamless DMA-BUF socket (SOCK_SEQPACKET)
// ---------------------------------------------------------------------------

pub const VK_SEAMLESS_MAGIC: u32 = 0x4348_4F4B; // "KOHC" LE
pub const VK_SEAMLESS_VERSION: u16 = 1;

pub const VK_OP_BLIT_IOSURFACE: u16 = 1;
pub const VK_OP_EVICT_DMABUF: u16 = 2;
pub const VK_OP_PING: u16 = 3;
pub const VK_OP_POLL_DISPLAY: u16 = 4;
pub const VK_OP_BLIT_MATTE: u16 = 5;
pub const VK_OP_REGISTER_DMABUF: u16 = 6;

pub const VK_MATTE_FLAG_CONTINUOUS_CORNER: u32 = 1 << 1;
pub const VK_MATTE_FLAG_SRC_A_IS_SHADOW: u32 = 1 << 3;
pub const VK_SEAMLESS_MATTE_REQ_SIZE: usize = 128;

pub const VK_REQ_FLAG_HAS_CROP_RECT: u32 = 1 << 0;
pub const VK_REQ_FLAG_SRC_DISPLAY: u32 = 1 << 1;
pub const VK_REQ_FLAG_ROUNDED_MASK: u32 = 1 << 2;
pub const VK_REQ_CORNER_RADIUS_SHIFT: u32 = 16;
pub const VK_MAX_CORNER_RADIUS: u16 = 512;

pub const VK_RESP_FLAG_HAS_SYNC_FD: u32 = 1 << 0;
pub const VK_RESP_FLAG_HAS_DISPLAY_SEQ: u32 = 1 << 1;

pub const fn pack_vk_corner_radius(radius_px: u16) -> u32 {
    (radius_px as u32) << VK_REQ_CORNER_RADIUS_SHIFT
}

pub const fn unpack_vk_corner_radius(flags: u32) -> u16 {
    (flags >> VK_REQ_CORNER_RADIUS_SHIFT) as u16
}

pub const VK_SEAMLESS_REQ_SIZE: usize = 72;
pub const VK_SEAMLESS_RESP_SIZE: usize = 32;

/// 72-byte little-endian request sent to `kido-vk-worker --seamless-sock`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VkSeamlessRequest {
    pub magic: u32,
    pub version: u16,
    pub op: u16,
    pub seq: u32,
    pub flags: u32,
    pub iosurface_token: [u8; 16],
    pub dmabuf_cookie: u64,
    pub dst_width: u32,
    pub dst_height: u32,
    pub dst_stride: u32,
    pub drm_fourcc: u32,
    pub drm_modifier: u64,
    pub src_x: u16,
    pub src_y: u16,
    pub src_w: u16,
    pub src_h: u16,
}

impl VkSeamlessRequest {
    pub fn ping(seq: u32) -> Self {
        Self {
            magic: VK_SEAMLESS_MAGIC,
            version: VK_SEAMLESS_VERSION,
            op: VK_OP_PING,
            seq,
            flags: 0,
            iosurface_token: [0u8; 16],
            dmabuf_cookie: 0,
            dst_width: 0,
            dst_height: 0,
            dst_stride: 0,
            drm_fourcc: 0,
            drm_modifier: 0,
            src_x: 0,
            src_y: 0,
            src_w: 0,
            src_h: 0,
        }
    }

    pub fn poll_display(seq: u32) -> Self {
        Self {
            magic: VK_SEAMLESS_MAGIC,
            version: VK_SEAMLESS_VERSION,
            op: VK_OP_POLL_DISPLAY,
            seq,
            flags: 0,
            iosurface_token: [0u8; 16],
            dmabuf_cookie: 0,
            dst_width: 0,
            dst_height: 0,
            dst_stride: 0,
            drm_fourcc: 0,
            drm_modifier: 0,
            src_x: 0,
            src_y: 0,
            src_w: 0,
            src_h: 0,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn blit_display_crop(
        seq: u32,
        dmabuf_cookie: u64,
        dst_width: u32,
        dst_height: u32,
        dst_stride: u32,
        drm_fourcc: u32,
        drm_modifier: u64,
        crop: (u16, u16, u16, u16),
        corner_radius_px: u16,
    ) -> Self {
        let clamped_radius = corner_radius_px.min(VK_MAX_CORNER_RADIUS);
        let flags = VK_REQ_FLAG_HAS_CROP_RECT
            | VK_REQ_FLAG_SRC_DISPLAY
            | VK_REQ_FLAG_ROUNDED_MASK
            | pack_vk_corner_radius(clamped_radius);
        Self {
            magic: VK_SEAMLESS_MAGIC,
            version: VK_SEAMLESS_VERSION,
            op: VK_OP_BLIT_IOSURFACE,
            seq,
            flags,
            iosurface_token: [0u8; 16],
            dmabuf_cookie,
            dst_width,
            dst_height,
            dst_stride,
            drm_fourcc,
            drm_modifier,
            src_x: crop.0,
            src_y: crop.1,
            src_w: crop.2,
            src_h: crop.3,
        }
    }

    pub fn evict_dmabuf(seq: u32, dmabuf_cookie: u64) -> Self {
        Self {
            magic: VK_SEAMLESS_MAGIC,
            version: VK_SEAMLESS_VERSION,
            op: VK_OP_EVICT_DMABUF,
            seq,
            flags: 0,
            iosurface_token: [0u8; 16],
            dmabuf_cookie,
            dst_width: 0,
            dst_height: 0,
            dst_stride: 0,
            drm_fourcc: 0,
            drm_modifier: 0,
            src_x: 0,
            src_y: 0,
            src_w: 0,
            src_h: 0,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_dmabuf(
        seq: u32,
        dmabuf_cookie: u64,
        dst_width: u32,
        dst_height: u32,
        dst_stride: u32,
        drm_fourcc: u32,
        drm_modifier: u64,
    ) -> Self {
        Self {
            magic: VK_SEAMLESS_MAGIC,
            version: VK_SEAMLESS_VERSION,
            op: VK_OP_REGISTER_DMABUF,
            seq,
            flags: 0,
            iosurface_token: [0u8; 16],
            dmabuf_cookie,
            dst_width,
            dst_height,
            dst_stride,
            drm_fourcc,
            drm_modifier,
            src_x: 0,
            src_y: 0,
            src_w: 0,
            src_h: 0,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn blit_iosurface(
        seq: u32,
        iosurface_token: [u8; 16],
        dmabuf_cookie: u64,
        dst_width: u32,
        dst_height: u32,
        dst_stride: u32,
        drm_fourcc: u32,
        drm_modifier: u64,
        crop: Option<(u16, u16, u16, u16)>,
    ) -> Self {
        let (flags, src_x, src_y, src_w, src_h) = match crop {
            Some((x, y, w, h)) if w > 0 && h > 0 => (VK_REQ_FLAG_HAS_CROP_RECT, x, y, w, h),
            _ => (0, 0, 0, 0, 0),
        };
        Self {
            magic: VK_SEAMLESS_MAGIC,
            version: VK_SEAMLESS_VERSION,
            op: VK_OP_BLIT_IOSURFACE,
            seq,
            flags,
            iosurface_token,
            dmabuf_cookie,
            dst_width,
            dst_height,
            dst_stride,
            drm_fourcc,
            drm_modifier,
            src_x,
            src_y,
            src_w,
            src_h,
        }
    }

    pub fn encode(&self) -> [u8; VK_SEAMLESS_REQ_SIZE] {
        let mut out = [0u8; VK_SEAMLESS_REQ_SIZE];
        out[0..4].copy_from_slice(&self.magic.to_le_bytes());
        out[4..6].copy_from_slice(&self.version.to_le_bytes());
        out[6..8].copy_from_slice(&self.op.to_le_bytes());
        out[8..12].copy_from_slice(&self.seq.to_le_bytes());
        out[12..16].copy_from_slice(&self.flags.to_le_bytes());
        out[16..32].copy_from_slice(&self.iosurface_token);
        out[32..40].copy_from_slice(&self.dmabuf_cookie.to_le_bytes());
        out[40..44].copy_from_slice(&self.dst_width.to_le_bytes());
        out[44..48].copy_from_slice(&self.dst_height.to_le_bytes());
        out[48..52].copy_from_slice(&self.dst_stride.to_le_bytes());
        out[52..56].copy_from_slice(&self.drm_fourcc.to_le_bytes());
        out[56..64].copy_from_slice(&self.drm_modifier.to_le_bytes());
        out[64..66].copy_from_slice(&self.src_x.to_le_bytes());
        out[66..68].copy_from_slice(&self.src_y.to_le_bytes());
        out[68..70].copy_from_slice(&self.src_w.to_le_bytes());
        out[70..72].copy_from_slice(&self.src_h.to_le_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, String> {
        if buf.len() != VK_SEAMLESS_REQ_SIZE {
            return Err(format!(
                "invalid vk seamless request size {} (expected {VK_SEAMLESS_REQ_SIZE})",
                buf.len()
            ));
        }
        let magic = u32::from_le_bytes(buf[0..4].try_into().unwrap());
        if magic != VK_SEAMLESS_MAGIC {
            return Err(format!(
                "invalid vk seamless request magic 0x{magic:08x} (expected 0x{VK_SEAMLESS_MAGIC:08x})"
            ));
        }
        let version = u16::from_le_bytes(buf[4..6].try_into().unwrap());
        if version != VK_SEAMLESS_VERSION {
            return Err(format!("unsupported vk seamless request version {version}"));
        }
        let mut iosurface_token = [0u8; 16];
        iosurface_token.copy_from_slice(&buf[16..32]);
        Ok(Self {
            magic,
            version,
            op: u16::from_le_bytes(buf[6..8].try_into().unwrap()),
            seq: u32::from_le_bytes(buf[8..12].try_into().unwrap()),
            flags: u32::from_le_bytes(buf[12..16].try_into().unwrap()),
            iosurface_token,
            dmabuf_cookie: u64::from_le_bytes(buf[32..40].try_into().unwrap()),
            dst_width: u32::from_le_bytes(buf[40..44].try_into().unwrap()),
            dst_height: u32::from_le_bytes(buf[44..48].try_into().unwrap()),
            dst_stride: u32::from_le_bytes(buf[48..52].try_into().unwrap()),
            drm_fourcc: u32::from_le_bytes(buf[52..56].try_into().unwrap()),
            drm_modifier: u64::from_le_bytes(buf[56..64].try_into().unwrap()),
            src_x: u16::from_le_bytes(buf[64..66].try_into().unwrap()),
            src_y: u16::from_le_bytes(buf[66..68].try_into().unwrap()),
            src_w: u16::from_le_bytes(buf[68..70].try_into().unwrap()),
            src_h: u16::from_le_bytes(buf[70..72].try_into().unwrap()),
        })
    }
}

/// 128-byte little-endian request for `KIDO_SEAMLESS_OP_BLIT_MATTE`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VkSeamlessMatteRequest {
    pub base: VkSeamlessRequest,
    pub body_x: u32,
    pub body_y: u32,
    pub body_w: u32,
    pub body_h: u32,
    pub r_tl: f32,
    pub r_tr: f32,
    pub r_br: f32,
    pub r_bl: f32,
    pub apron_r: f32,
    pub apron_g: f32,
    pub apron_b: f32,
    pub matte_flags: u32,
}

impl VkSeamlessMatteRequest {
    pub fn encode(&self) -> [u8; VK_SEAMLESS_MATTE_REQ_SIZE] {
        let mut out = [0u8; VK_SEAMLESS_MATTE_REQ_SIZE];
        let mut base = self.base;
        base.op = VK_OP_BLIT_MATTE;
        out[0..72].copy_from_slice(&base.encode());
        out[72..76].copy_from_slice(&self.body_x.to_le_bytes());
        out[76..80].copy_from_slice(&self.body_y.to_le_bytes());
        out[80..84].copy_from_slice(&self.body_w.to_le_bytes());
        out[84..88].copy_from_slice(&self.body_h.to_le_bytes());
        out[88..92].copy_from_slice(&self.r_tl.to_le_bytes());
        out[92..96].copy_from_slice(&self.r_tr.to_le_bytes());
        out[96..100].copy_from_slice(&self.r_br.to_le_bytes());
        out[100..104].copy_from_slice(&self.r_bl.to_le_bytes());
        out[104..108].copy_from_slice(&self.apron_r.to_le_bytes());
        out[108..112].copy_from_slice(&self.apron_g.to_le_bytes());
        out[112..116].copy_from_slice(&self.apron_b.to_le_bytes());
        out[116..120].copy_from_slice(&self.matte_flags.to_le_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, String> {
        if buf.len() != VK_SEAMLESS_MATTE_REQ_SIZE {
            return Err(format!(
                "invalid vk seamless matte request size {} (expected {VK_SEAMLESS_MATTE_REQ_SIZE})",
                buf.len()
            ));
        }
        let base = VkSeamlessRequest::decode(&buf[0..72])?;
        if base.op != VK_OP_BLIT_MATTE {
            return Err(format!("expected VK_OP_BLIT_MATTE, got op={}", base.op));
        }
        Ok(Self {
            base,
            body_x: u32::from_le_bytes(buf[72..76].try_into().unwrap()),
            body_y: u32::from_le_bytes(buf[76..80].try_into().unwrap()),
            body_w: u32::from_le_bytes(buf[80..84].try_into().unwrap()),
            body_h: u32::from_le_bytes(buf[84..88].try_into().unwrap()),
            r_tl: f32::from_le_bytes(buf[88..92].try_into().unwrap()),
            r_tr: f32::from_le_bytes(buf[92..96].try_into().unwrap()),
            r_br: f32::from_le_bytes(buf[96..100].try_into().unwrap()),
            r_bl: f32::from_le_bytes(buf[100..104].try_into().unwrap()),
            apron_r: f32::from_le_bytes(buf[104..108].try_into().unwrap()),
            apron_g: f32::from_le_bytes(buf[108..112].try_into().unwrap()),
            apron_b: f32::from_le_bytes(buf[112..116].try_into().unwrap()),
            matte_flags: u32::from_le_bytes(buf[116..120].try_into().unwrap()),
        })
    }
}

/// 32-byte little-endian response received from `kido-vk-worker --seamless-sock`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VkSeamlessResponse {
    pub magic: u32,
    pub version: u16,
    pub op: u16,
    pub seq: u32,
    pub status: i32,
    pub src_width: u32,
    pub src_height: u32,
    pub blit_us: u32,
    pub flags: u32,
}

impl VkSeamlessResponse {
    pub fn has_sync_fd(&self) -> bool {
        (self.flags & VK_RESP_FLAG_HAS_SYNC_FD) != 0
    }

    pub fn has_display_seq(&self) -> bool {
        (self.flags & VK_RESP_FLAG_HAS_DISPLAY_SEQ) != 0
    }

    pub fn display_present_seq(&self) -> Option<u32> {
        if self.has_display_seq() && self.blit_us != 0 {
            Some(self.blit_us)
        } else {
            None
        }
    }

    pub fn encode(&self) -> [u8; VK_SEAMLESS_RESP_SIZE] {
        let mut out = [0u8; VK_SEAMLESS_RESP_SIZE];
        out[0..4].copy_from_slice(&self.magic.to_le_bytes());
        out[4..6].copy_from_slice(&self.version.to_le_bytes());
        out[6..8].copy_from_slice(&self.op.to_le_bytes());
        out[8..12].copy_from_slice(&self.seq.to_le_bytes());
        out[12..16].copy_from_slice(&self.status.to_le_bytes());
        out[16..20].copy_from_slice(&self.src_width.to_le_bytes());
        out[20..24].copy_from_slice(&self.src_height.to_le_bytes());
        out[24..28].copy_from_slice(&self.blit_us.to_le_bytes());
        out[28..32].copy_from_slice(&self.flags.to_le_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, String> {
        if buf.len() != VK_SEAMLESS_RESP_SIZE {
            return Err(format!(
                "invalid vk seamless response size {} (expected {VK_SEAMLESS_RESP_SIZE})",
                buf.len()
            ));
        }
        let magic = u32::from_le_bytes(buf[0..4].try_into().unwrap());
        if magic != VK_SEAMLESS_MAGIC {
            return Err(format!(
                "invalid vk seamless response magic 0x{magic:08x} (expected 0x{VK_SEAMLESS_MAGIC:08x})"
            ));
        }
        let version = u16::from_le_bytes(buf[4..6].try_into().unwrap());
        if version != VK_SEAMLESS_VERSION {
            return Err(format!("unsupported vk seamless response version {version}"));
        }
        Ok(Self {
            magic,
            version,
            op: u16::from_le_bytes(buf[6..8].try_into().unwrap()),
            seq: u32::from_le_bytes(buf[8..12].try_into().unwrap()),
            status: i32::from_le_bytes(buf[12..16].try_into().unwrap()),
            src_width: u32::from_le_bytes(buf[16..20].try_into().unwrap()),
            src_height: u32::from_le_bytes(buf[20..24].try_into().unwrap()),
            blit_us: u32::from_le_bytes(buf[24..28].try_into().unwrap()),
            flags: u32::from_le_bytes(buf[28..32].try_into().unwrap()),
        })
    }
}

// ---------------------------------------------------------------------------
// Protocol 2: Guest kido-seamless-agent framed stream
// ---------------------------------------------------------------------------

pub const AGENT_MAGIC: u32 = 0x4B43_4F48; // "KCOH"
pub const AGENT_HDR_SIZE: usize = 12;

pub const AGENT_MSG_HELLO: u16 = 1;
pub const AGENT_MSG_WINDOW_LIST: u16 = 2;
pub const AGENT_MSG_FRAME_READY: u16 = 3;
pub const AGENT_MSG_FRAME_ACK: u16 = 4;
pub const AGENT_MSG_INPUT_EVENT: u16 = 5;
pub const AGENT_MSG_SET_WALLPAPER_BACKDROP: u16 = 6;
pub const AGENT_MSG_WINDOW_POS_SYNC: u16 = 7;

pub const FRAME_READY_SIZE: usize = 52;
pub const FRAME_ACK_SIZE: usize = 12;
pub const INPUT_EVENT_SIZE: usize = 32;
pub const SET_WALLPAPER_HDR_SIZE: usize = 12;
pub const WINDOW_POS_SYNC_SIZE: usize = 16;

pub const MAX_AGENT_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_FRAME_DIM: u32 = 16_384;
pub const MAX_FRAME_IMAGE_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_WL_META_STR_BYTES: usize = 1024;
pub const MAX_WINDOWS_PER_LIST: usize = 256;
pub const MAX_RECTS_PER_WINDOW: usize = 64;

/// Validates pixel dimensions against per-axis (`1..=16384`) and image byte (`<= 256 MiB`) limits.
pub fn validate_frame_dims(width: u32, height: u32) -> Result<(), String> {
    if width == 0 || height == 0 || width > MAX_FRAME_DIM || height > MAX_FRAME_DIM {
        return Err(format!("invalid frame dimensions {width}x{height}"));
    }
    let bytes = u64::from(width)
        .saturating_mul(u64::from(height))
        .saturating_mul(4);
    if bytes > MAX_FRAME_IMAGE_BYTES {
        return Err(format!(
            "frame {width}x{height} ({bytes} bytes) exceeds 256 MiB image limit"
        ));
    }
    Ok(())
}

/// Strips embedded NUL bytes and truncates cleanly on a UTF-8 char boundary to `<= max_bytes`.
pub fn sanitize_wl_string(input: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(input.len().min(max_bytes));
    for ch in input.chars() {
        if ch == '\0' {
            continue;
        }
        if out.len() + ch.len_utf8() > max_bytes {
            break;
        }
        out.push(ch);
    }
    out
}

pub const FRAME_READY_FLAG_HAS_SHADOW: u32 = 1 << 0;
pub const FRAME_READY_FLAG_PATH_A_LITE: u32 = 1 << 1;

pub const WALLPAPER_FMT_NONE: u8 = 0;
pub const WALLPAPER_FMT_PNG: u8 = 1;
pub const WALLPAPER_FMT_JPEG: u8 = 2;
pub const WALLPAPER_FMT_BGRA: u8 = 3;

pub const INPUT_KIND_PTR_MOVE: u16 = 1;
pub const INPUT_KIND_PTR_BTN: u16 = 2;
pub const INPUT_KIND_SCROLL: u16 = 3;
pub const INPUT_KIND_KEY: u16 = 4;
pub const INPUT_KIND_FOCUS: u16 = 5;
pub const INPUT_KIND_CLOSE: u16 = 6;
pub const INPUT_KIND_RESIZE: u16 = 7;
pub const INPUT_KIND_RAISE: u16 = 8;

/// 12-byte little-endian frame header for guest `kido-seamless-agent` messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentFrameHeader {
    pub magic: u32,
    pub msg_type: u16,
    pub flags: u16,
    pub payload_len: u32,
}

impl AgentFrameHeader {
    pub fn new(msg_type: u16, flags: u16, payload_len: u32) -> Self {
        Self {
            magic: AGENT_MAGIC,
            msg_type,
            flags,
            payload_len,
        }
    }

    pub fn encode(&self) -> [u8; AGENT_HDR_SIZE] {
        let mut out = [0u8; AGENT_HDR_SIZE];
        out[0..4].copy_from_slice(&self.magic.to_le_bytes());
        out[4..6].copy_from_slice(&self.msg_type.to_le_bytes());
        out[6..8].copy_from_slice(&self.flags.to_le_bytes());
        out[8..12].copy_from_slice(&self.payload_len.to_le_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, String> {
        if buf.len() != AGENT_HDR_SIZE {
            return Err(format!(
                "invalid agent frame header size {} (expected {AGENT_HDR_SIZE})",
                buf.len()
            ));
        }
        let magic = u32::from_le_bytes(buf[0..4].try_into().unwrap());
        if magic != AGENT_MAGIC {
            return Err(format!(
                "invalid agent frame magic 0x{magic:08x} (expected 0x{AGENT_MAGIC:08x})"
            ));
        }
        let payload_len = u32::from_le_bytes(buf[8..12].try_into().unwrap());
        if (payload_len as usize) > MAX_AGENT_PAYLOAD_BYTES {
            return Err(format!(
                "agent frame payload_len {payload_len} exceeds max {MAX_AGENT_PAYLOAD_BYTES}"
            ));
        }
        Ok(Self {
            magic,
            msg_type: u16::from_le_bytes(buf[4..6].try_into().unwrap()),
            flags: u16::from_le_bytes(buf[6..8].try_into().unwrap()),
            payload_len,
        })
    }
}

/// 52-byte little-endian `FRAME_READY` (`msg_type = 3`) payload from guest agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameReadyPayload {
    pub wid: u32,
    pub seq: u32,
    pub width: u32,
    pub height: u32,
    pub scale_120: u32,
    pub flags: u32,
    pub iosurface_token: [u8; 16],
    pub crop_x: u16,
    pub crop_y: u16,
    pub crop_w: u16,
    pub crop_h: u16,
    pub reserved: u32,
}

impl FrameReadyPayload {
    pub const fn layout_generation(&self) -> u32 {
        self.reserved
    }

    pub fn crop_rect(&self) -> Option<(u16, u16, u16, u16)> {
        if self.crop_w > 0 && self.crop_h > 0 {
            Some((self.crop_x, self.crop_y, self.crop_w, self.crop_h))
        } else {
            None
        }
    }

    pub fn encode(&self) -> [u8; FRAME_READY_SIZE] {
        let mut out = [0u8; FRAME_READY_SIZE];
        out[0..4].copy_from_slice(&self.wid.to_le_bytes());
        out[4..8].copy_from_slice(&self.seq.to_le_bytes());
        out[8..12].copy_from_slice(&self.width.to_le_bytes());
        out[12..16].copy_from_slice(&self.height.to_le_bytes());
        out[16..20].copy_from_slice(&self.scale_120.to_le_bytes());
        out[20..24].copy_from_slice(&self.flags.to_le_bytes());
        out[24..40].copy_from_slice(&self.iosurface_token);
        out[40..42].copy_from_slice(&self.crop_x.to_le_bytes());
        out[42..44].copy_from_slice(&self.crop_y.to_le_bytes());
        out[44..46].copy_from_slice(&self.crop_w.to_le_bytes());
        out[46..48].copy_from_slice(&self.crop_h.to_le_bytes());
        out[48..52].copy_from_slice(&self.reserved.to_le_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, String> {
        if buf.len() != FRAME_READY_SIZE {
            return Err(format!(
                "invalid FRAME_READY size {} (expected {FRAME_READY_SIZE})",
                buf.len()
            ));
        }
        let mut iosurface_token = [0u8; 16];
        iosurface_token.copy_from_slice(&buf[24..40]);
        Ok(Self {
            wid: u32::from_le_bytes(buf[0..4].try_into().unwrap()),
            seq: u32::from_le_bytes(buf[4..8].try_into().unwrap()),
            width: u32::from_le_bytes(buf[8..12].try_into().unwrap()),
            height: u32::from_le_bytes(buf[12..16].try_into().unwrap()),
            scale_120: u32::from_le_bytes(buf[16..20].try_into().unwrap()),
            flags: u32::from_le_bytes(buf[20..24].try_into().unwrap()),
            iosurface_token,
            crop_x: u16::from_le_bytes(buf[40..42].try_into().unwrap()),
            crop_y: u16::from_le_bytes(buf[42..44].try_into().unwrap()),
            crop_w: u16::from_le_bytes(buf[44..46].try_into().unwrap()),
            crop_h: u16::from_le_bytes(buf[46..48].try_into().unwrap()),
            reserved: u32::from_le_bytes(buf[48..52].try_into().unwrap()),
        })
    }
}

/// 12-byte little-endian `FRAME_ACK` (`msg_type = 4`) payload sent to guest agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameAckPayload {
    pub wid: u32,
    pub seq: u32,
    pub status: u32,
}

impl FrameAckPayload {
    pub fn encode(&self) -> [u8; FRAME_ACK_SIZE] {
        let mut out = [0u8; FRAME_ACK_SIZE];
        out[0..4].copy_from_slice(&self.wid.to_le_bytes());
        out[4..8].copy_from_slice(&self.seq.to_le_bytes());
        out[8..12].copy_from_slice(&self.status.to_le_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, String> {
        if buf.len() != FRAME_ACK_SIZE {
            return Err(format!(
                "invalid FRAME_ACK size {} (expected {FRAME_ACK_SIZE})",
                buf.len()
            ));
        }
        Ok(Self {
            wid: u32::from_le_bytes(buf[0..4].try_into().unwrap()),
            seq: u32::from_le_bytes(buf[4..8].try_into().unwrap()),
            status: u32::from_le_bytes(buf[8..12].try_into().unwrap()),
        })
    }
}

/// 32-byte little-endian `INPUT_EVENT` (`msg_type = 5`) payload sent to guest agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputEventPayload {
    pub wid: u32,
    pub kind: u16,
    pub flags: u16,
    pub a: i32,
    pub b: i32,
    pub c: i32,
    pub d: i32,
    pub ts_ms: u64,
}

impl InputEventPayload {
    pub fn ptr_move(wid: u32, x: i32, y: i32, ts_ms: u64) -> Self {
        Self {
            wid,
            kind: INPUT_KIND_PTR_MOVE,
            flags: 0,
            a: x,
            b: y,
            c: 0,
            d: 0,
            ts_ms,
        }
    }

    pub fn ptr_btn(wid: u32, x: i32, y: i32, button: u32, pressed: bool, ts_ms: u64) -> Self {
        Self {
            wid,
            kind: INPUT_KIND_PTR_BTN,
            flags: 0,
            a: x,
            b: y,
            c: button as i32,
            d: i32::from(pressed),
            ts_ms,
        }
    }

    pub fn scroll(wid: u32, x: i32, y: i32, dx: i32, dy: i32, ts_ms: u64) -> Self {
        Self {
            wid,
            kind: INPUT_KIND_SCROLL,
            flags: 0,
            a: x,
            b: y,
            c: dx,
            d: dy,
            ts_ms,
        }
    }

    pub fn key(
        wid: u32,
        keycode: u32,
        pressed: bool,
        mods_depressed: u32,
        mods_locked: u32,
        ts_ms: u64,
    ) -> Self {
        Self {
            wid,
            kind: INPUT_KIND_KEY,
            flags: 0,
            a: keycode as i32,
            b: i32::from(pressed),
            c: mods_depressed as i32,
            d: mods_locked as i32,
            ts_ms,
        }
    }

    pub fn focus(wid: u32, focused: bool, ts_ms: u64) -> Self {
        Self {
            wid,
            kind: INPUT_KIND_FOCUS,
            flags: 0,
            a: i32::from(focused),
            b: 0,
            c: 0,
            d: 0,
            ts_ms,
        }
    }

    pub fn close(wid: u32, ts_ms: u64) -> Self {
        Self {
            wid,
            kind: INPUT_KIND_CLOSE,
            flags: 0,
            a: 0,
            b: 0,
            c: 0,
            d: 0,
            ts_ms,
        }
    }

    pub fn resize(wid: u32, width: u32, height: u32, scale_120: u32, ts_ms: u64) -> Self {
        Self::resize_with_generation(wid, width, height, scale_120, 0, ts_ms)
    }

    pub fn resize_with_generation(
        wid: u32,
        width: u32,
        height: u32,
        scale_120: u32,
        layout_generation: u32,
        ts_ms: u64,
    ) -> Self {
        Self {
            wid,
            kind: INPUT_KIND_RESIZE,
            flags: 0,
            a: width as i32,
            b: height as i32,
            c: scale_120 as i32,
            d: layout_generation as i32,
            ts_ms,
        }
    }

    pub const fn resize_generation(&self) -> u32 {
        self.d as u32
    }

    pub fn raise(wid: u32, ts_ms: u64) -> Self {
        Self {
            wid,
            kind: INPUT_KIND_RAISE,
            flags: 0,
            a: 0,
            b: 0,
            c: 0,
            d: 0,
            ts_ms,
        }
    }

    pub fn encode(&self) -> [u8; INPUT_EVENT_SIZE] {
        let mut out = [0u8; INPUT_EVENT_SIZE];
        out[0..4].copy_from_slice(&self.wid.to_le_bytes());
        out[4..6].copy_from_slice(&self.kind.to_le_bytes());
        out[6..8].copy_from_slice(&self.flags.to_le_bytes());
        out[8..12].copy_from_slice(&self.a.to_le_bytes());
        out[12..16].copy_from_slice(&self.b.to_le_bytes());
        out[16..20].copy_from_slice(&self.c.to_le_bytes());
        out[20..24].copy_from_slice(&self.d.to_le_bytes());
        out[24..32].copy_from_slice(&self.ts_ms.to_le_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, String> {
        if buf.len() != INPUT_EVENT_SIZE {
            return Err(format!(
                "invalid INPUT_EVENT size {} (expected {INPUT_EVENT_SIZE})",
                buf.len()
            ));
        }
        Ok(Self {
            wid: u32::from_le_bytes(buf[0..4].try_into().unwrap()),
            kind: u16::from_le_bytes(buf[4..6].try_into().unwrap()),
            flags: u16::from_le_bytes(buf[6..8].try_into().unwrap()),
            a: i32::from_le_bytes(buf[8..12].try_into().unwrap()),
            b: i32::from_le_bytes(buf[12..16].try_into().unwrap()),
            c: i32::from_le_bytes(buf[16..20].try_into().unwrap()),
            d: i32::from_le_bytes(buf[20..24].try_into().unwrap()),
            ts_ms: u64::from_le_bytes(buf[24..32].try_into().unwrap()),
        })
    }
}

/// 12-byte little-endian header plus image bytes for `SET_WALLPAPER_BACKDROP` (`msg_type = 6`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetWallpaperBackdropPayload {
    pub enable: bool,
    pub format: u8,
    pub reserved: u16,
    pub width: u32,
    pub height: u32,
    pub image_bytes: Vec<u8>,
}

impl SetWallpaperBackdropPayload {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SET_WALLPAPER_HDR_SIZE + self.image_bytes.len());
        out.push(u8::from(self.enable));
        out.push(self.format);
        out.extend_from_slice(&self.reserved.to_le_bytes());
        out.extend_from_slice(&self.width.to_le_bytes());
        out.extend_from_slice(&self.height.to_le_bytes());
        out.extend_from_slice(&self.image_bytes);
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, String> {
        if buf.len() < SET_WALLPAPER_HDR_SIZE {
            return Err(format!(
                "truncated SET_WALLPAPER_BACKDROP payload ({} < {SET_WALLPAPER_HDR_SIZE})",
                buf.len()
            ));
        }
        Ok(Self {
            enable: buf[0] != 0,
            format: buf[1],
            reserved: u16::from_le_bytes(buf[2..4].try_into().unwrap()),
            width: u32::from_le_bytes(buf[4..8].try_into().unwrap()),
            height: u32::from_le_bytes(buf[8..12].try_into().unwrap()),
            image_bytes: buf[12..].to_vec(),
        })
    }
}

/// 16-byte little-endian `WINDOW_POS_SYNC` (`msg_type = 7`) payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowPosSyncPayload {
    pub wid: u32,
    pub x: i32,
    pub y: i32,
    pub flags: u32,
}

impl WindowPosSyncPayload {
    pub fn encode(&self) -> [u8; WINDOW_POS_SYNC_SIZE] {
        let mut out = [0u8; WINDOW_POS_SYNC_SIZE];
        out[0..4].copy_from_slice(&self.wid.to_le_bytes());
        out[4..8].copy_from_slice(&self.x.to_le_bytes());
        out[8..12].copy_from_slice(&self.y.to_le_bytes());
        out[12..16].copy_from_slice(&self.flags.to_le_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, String> {
        if buf.len() != WINDOW_POS_SYNC_SIZE {
            return Err(format!(
                "invalid WINDOW_POS_SYNC size {} (expected {WINDOW_POS_SYNC_SIZE})",
                buf.len()
            ));
        }
        Ok(Self {
            wid: u32::from_le_bytes(buf[0..4].try_into().unwrap()),
            x: i32::from_le_bytes(buf[4..8].try_into().unwrap()),
            y: i32::from_le_bytes(buf[8..12].try_into().unwrap()),
            flags: u32::from_le_bytes(buf[12..16].try_into().unwrap()),
        })
    }
}

// ---------------------------------------------------------------------------
// Namespaced window key and JSON metadata types (HELLO, WINDOW_LIST)
// ---------------------------------------------------------------------------

/// Multi-VM-safe window identifier `(vm_id, wid)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WindowKey {
    pub vm_id: u32,
    pub wid: u32,
}

impl WindowKey {
    pub const fn new(vm_id: u32, wid: u32) -> Self {
        Self { vm_id, wid }
    }
}

/// Integer rectangle in logical window-surface coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

impl Rect {
    pub const fn new(x: i32, y: i32, w: i32, h: i32) -> Self {
        Self { x, y, w, h }
    }

    pub const fn is_empty(&self) -> bool {
        self.w <= 0 || self.h <= 0
    }

    pub fn contains_f64(&self, px: f64, py: f64) -> bool {
        if self.is_empty() || !px.is_finite() || !py.is_finite() {
            return false;
        }
        let x0 = f64::from(self.x);
        let y0 = f64::from(self.y);
        let x1 = f64::from(self.x.saturating_add(self.w));
        let y1 = f64::from(self.y.saturating_add(self.h));
        px >= x0 && px < x1 && py >= y0 && py < y1
    }

    pub fn from_json(v: &JsonValue) -> Option<Self> {
        let x = v.get_any(&["x", "X"])?.as_i32()?;
        let y = v.get_any(&["y", "Y"])?.as_i32()?;
        let w = v.get_any(&["w", "width", "W"])?.as_i32()?;
        let h = v.get_any(&["h", "height", "H"])?.as_i32()?;
        Some(Self { x, y, w, h })
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::Object(vec![
            ("x".to_string(), JsonValue::Number(f64::from(self.x))),
            ("y".to_string(), JsonValue::Number(f64::from(self.y))),
            ("w".to_string(), JsonValue::Number(f64::from(self.w))),
            ("h".to_string(), JsonValue::Number(f64::from(self.h))),
        ])
    }
}

/// Optional drop-shadow margins surrounding the visible window body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ShadowInsets {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

/// Monotonic non-zero `layout_generation` increment (skips `0`, reserved for legacy untagged).
pub const fn next_generation(cur: u32) -> u32 {
    let next = cur.wrapping_add(1);
    if next == 0 {
        1
    } else {
        next
    }
}

/// Returns `true` when `frame_gen` is current (`>= expected_gen` in modular
/// `u32` arithmetic) or either side is untagged (`0`).
pub const fn generation_accepted(frame_gen: u32, expected_gen: u32) -> bool {
    if frame_gen == 0 || expected_gen == 0 {
        return true;
    }
    frame_gen.wrapping_sub(expected_gen) < 0x8000_0000
}

/// Semantic window role for multi-window apps, modal dialogs, and transient popups.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum WindowRoleKind {
    /// Independent top-level window (multiple per PID allowed).
    #[default]
    Toplevel = 0,
    /// Owned modal dialog, Open/Save panel, or floating inspector palette.
    ModalChild = 1,
    /// Transient sheet, popover, context menu, dropdown, or tooltip.
    PopupSubsurface = 2,
}

impl WindowRoleKind {
    pub fn from_fields(role: Option<&str>, is_popup: Option<bool>, layer: i32) -> Self {
        match role {
            Some("toplevel") => Self::Toplevel,
            Some("dialog" | "modal_child") => Self::ModalChild,
            Some("popup_subsurface") => Self::PopupSubsurface,
            _ => match is_popup {
                Some(true) => Self::PopupSubsurface,
                Some(false) => Self::Toplevel,
                None if matches!(layer, 101 | 103) => Self::PopupSubsurface,
                None => Self::Toplevel,
            },
        }
    }
}

/// Per-corner pixel radii `(tl, tr, br, bl)` for rounded window corners.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CornerRadii {
    pub tl: u16,
    pub tr: u16,
    pub br: u16,
    pub bl: u16,
}

impl Default for CornerRadii {
    fn default() -> Self {
        Self::uniform(12)
    }
}

impl CornerRadii {
    pub const fn uniform(radius: u16) -> Self {
        Self {
            tl: radius,
            tr: radius,
            br: radius,
            bl: radius,
        }
    }

    pub const fn max_radius(&self) -> u16 {
        let a = if self.tl > self.tr { self.tl } else { self.tr };
        let b = if self.br > self.bl { self.br } else { self.bl };
        if a > b { a } else { b }
    }

    pub fn from_json(radii_val: Option<&JsonValue>, fallback_radius: u32) -> Self {
        let fb = u16::try_from(fallback_radius.min(u32::from(u16::MAX))).unwrap_or(u16::MAX);
        let parse_u16 = |v: Option<&JsonValue>| -> u16 {
            v.and_then(JsonValue::as_u32)
                .map(|n| n.min(u32::from(u16::MAX)) as u16)
                .unwrap_or(fb)
        };
        if let Some(arr) = radii_val.and_then(JsonValue::as_array) {
            return Self {
                tl: parse_u16(arr.first()),
                tr: parse_u16(arr.get(1)),
                br: parse_u16(arr.get(2)),
                bl: parse_u16(arr.get(3)),
            };
        }
        Self::uniform(fb)
    }
}

/// Guest window descriptor carried in `WINDOW_LIST` (`msg_type = 2`) JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowMeta {
    pub wid: u32,
    pub pid: i32,
    pub title: String,
    pub app_id: String,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub scale_120: u32,
    pub layer: i32,
    pub parent_wid: Option<u32>,
    pub role: WindowRoleKind,
    pub resizable: bool,
    pub corner_radii: CornerRadii,
    pub layout_generation: u32,
    pub has_translucent_glass: bool,
    pub crop_rect_px: Option<(u16, u16, u16, u16)>,
    pub min_width: u32,
    pub min_height: u32,
    pub body_rect: Option<Rect>,
    pub shadow_insets: ShadowInsets,
    pub drag_rects: Vec<Rect>,
    pub exclude_rects: Vec<Rect>,
}

impl Default for WindowMeta {
    fn default() -> Self {
        Self {
            wid: 0,
            pid: 0,
            title: String::from("macOS Window"),
            app_id: String::from("sh.kido.seamless"),
            x: 0,
            y: 0,
            width: 640,
            height: 480,
            scale_120: 120,
            layer: 0,
            parent_wid: None,
            role: WindowRoleKind::Toplevel,
            resizable: true,
            corner_radii: CornerRadii::uniform(12),
            layout_generation: 0,
            has_translucent_glass: true,
            crop_rect_px: None,
            min_width: 0,
            min_height: 0,
            body_rect: None,
            shadow_insets: ShadowInsets::default(),
            drag_rects: Vec::new(),
            exclude_rects: Vec::new(),
        }
    }
}

impl WindowMeta {
    pub const fn is_popup(&self) -> bool {
        matches!(self.role, WindowRoleKind::PopupSubsurface)
    }

    pub const fn corner_radius(&self) -> u32 {
        self.corner_radii.max_radius() as u32
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, String> {
        let wid = v
            .get_any(&["wid", "window_id", "id"])
            .and_then(JsonValue::as_u32)
            .ok_or_else(|| "WINDOW_LIST entry missing numeric 'wid'".to_string())?;
        let pid = v
            .get_any(&["app_pid", "pid"])
            .and_then(JsonValue::as_i32)
            .unwrap_or(0);
        let title = sanitize_wl_string(
            v.get("title")
                .and_then(JsonValue::as_str)
                .unwrap_or("macOS Window"),
            MAX_WL_META_STR_BYTES,
        );
        let app_id = sanitize_wl_string(
            v.get_any(&["app_id", "bundle_id", "app_name"])
                .and_then(JsonValue::as_str)
                .unwrap_or("sh.kido.seamless"),
            MAX_WL_META_STR_BYTES,
        );
        let x = v.get("x").and_then(JsonValue::as_i32).unwrap_or(0);
        let y = v.get("y").and_then(JsonValue::as_i32).unwrap_or(0);
        let width = v
            .get_any(&["width", "w"])
            .and_then(JsonValue::as_u32)
            .unwrap_or(640)
            .clamp(1, 16384);
        let height = v
            .get_any(&["height", "h"])
            .and_then(JsonValue::as_u32)
            .unwrap_or(480)
            .clamp(1, 16384);
        let scale_120 = if let Some(s120) = v.get("scale_120").and_then(JsonValue::as_u32) {
            s120.clamp(30, 960)
        } else if let Some(sf) = v.get("scale").and_then(JsonValue::as_f64) {
            ((sf * 120.0).round() as u32).clamp(30, 960)
        } else {
            120
        };
        let layer = v.get("layer").and_then(JsonValue::as_i32).unwrap_or(0);
        let parent_wid = v
            .get_any(&["parent_wid", "parent_id"])
            .and_then(JsonValue::as_u32)
            .filter(|&p| p != 0);
        let is_popup_opt = v.get("is_popup").and_then(JsonValue::as_bool);
        let role = WindowRoleKind::from_fields(
            v.get("window_role").and_then(JsonValue::as_str),
            is_popup_opt,
            layer,
        );
        let resizable = v
            .get("resizable")
            .and_then(JsonValue::as_bool)
            .unwrap_or(role != WindowRoleKind::PopupSubsurface);
        let corner_radius = v
            .get("corner_radius")
            .and_then(JsonValue::as_u32)
            .unwrap_or(12);
        let corner_radii = CornerRadii::from_json(v.get("corner_radii"), corner_radius);
        let layout_generation = v
            .get("layout_generation")
            .and_then(JsonValue::as_u32)
            .unwrap_or(0);
        let has_translucent_glass = v
            .get("has_translucent_glass")
            .and_then(JsonValue::as_bool)
            .unwrap_or(true);
        let crop_rect_px = match (
            v.get("crop_x").and_then(JsonValue::as_u32),
            v.get("crop_y").and_then(JsonValue::as_u32),
            v.get("crop_w").and_then(JsonValue::as_u32),
            v.get("crop_h").and_then(JsonValue::as_u32),
        ) {
            (Some(cx), Some(cy), Some(cw), Some(ch))
                if cw > 0
                    && ch > 0
                    && cx <= u32::from(u16::MAX)
                    && cy <= u32::from(u16::MAX)
                    && cw <= u32::from(u16::MAX)
                    && ch <= u32::from(u16::MAX) =>
            {
                Some((cx as u16, cy as u16, cw as u16, ch as u16))
            }
            _ => None,
        };
        let min_width = v.get("min_width").and_then(JsonValue::as_u32).unwrap_or(0);
        let min_height = v.get("min_height").and_then(JsonValue::as_u32).unwrap_or(0);
        let body_rect = v
            .get_any(&["body_rect", "content_rect", "window_geometry"])
            .and_then(Rect::from_json);
        let shadow_insets = if let Some(s) = v.get("shadow_insets") {
            ShadowInsets {
                left: s.get("left").and_then(JsonValue::as_i32).unwrap_or(0).max(0),
                top: s.get("top").and_then(JsonValue::as_i32).unwrap_or(0).max(0),
                right: s
                    .get("right")
                    .and_then(JsonValue::as_i32)
                    .unwrap_or(0)
                    .max(0),
                bottom: s
                    .get("bottom")
                    .and_then(JsonValue::as_i32)
                    .unwrap_or(0)
                    .max(0),
            }
        } else {
            ShadowInsets {
                left: v
                    .get("shadow_left")
                    .and_then(JsonValue::as_i32)
                    .unwrap_or(0)
                    .max(0),
                top: v
                    .get("shadow_top")
                    .and_then(JsonValue::as_i32)
                    .unwrap_or(0)
                    .max(0),
                right: v
                    .get("shadow_right")
                    .and_then(JsonValue::as_i32)
                    .unwrap_or(0)
                    .max(0),
                bottom: v
                    .get("shadow_bottom")
                    .and_then(JsonValue::as_i32)
                    .unwrap_or(0)
                    .max(0),
            }
        };
        let drag_rects = parse_rect_array(v.get("drag_rects"));
        let exclude_rects = parse_rect_array(v.get("exclude_rects"));

        Ok(Self {
            wid,
            pid,
            title,
            app_id,
            x,
            y,
            width,
            height,
            scale_120,
            layer,
            parent_wid,
            role,
            resizable,
            corner_radii,
            layout_generation,
            has_translucent_glass,
            crop_rect_px,
            min_width,
            min_height,
            body_rect,
            shadow_insets,
            drag_rects,
            exclude_rects,
        })
    }
}

fn parse_rect_array(v: Option<&JsonValue>) -> Vec<Rect> {
    let Some(arr) = v.and_then(JsonValue::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(Rect::from_json)
        .take(MAX_RECTS_PER_WINDOW)
        .collect()
}

/// Parsed `WINDOW_LIST` (`msg_type = 2`) payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowListMessage {
    pub vm_id: Option<u32>,
    pub windows: Vec<WindowMeta>,
}

impl WindowListMessage {
    pub fn decode_json(bytes: &[u8]) -> Result<Self, String> {
        let root = parse_json(bytes)?;
        let vm_id = root.get("vm_id").and_then(JsonValue::as_u32);
        let list_val = if let Some(arr) = root.get("windows").and_then(JsonValue::as_array) {
            arr
        } else if let Some(arr) = root.as_array() {
            arr
        } else {
            return Err("WINDOW_LIST JSON missing 'windows' array".to_string());
        };
        let count = list_val.len().min(MAX_WINDOWS_PER_LIST);
        let mut windows = Vec::with_capacity(count);
        for entry in list_val.iter().take(count) {
            windows.push(WindowMeta::from_json(entry)?);
        }
        Ok(Self { vm_id, windows })
    }
}

/// Handshake `HELLO` (`msg_type = 1`) JSON payload.
#[derive(Debug, Clone, PartialEq)]
pub struct HelloMessage {
    pub protocol_version: u32,
    pub role: String,
    pub mode: String,
    pub vm_id: u32,
    pub vm_label: String,
    pub scale: f64,
    pub supports_path_a_lite: bool,
    pub ax_trusted: Option<bool>,
    pub capabilities: Vec<String>,
}

impl HelloMessage {
    pub fn is_vmm_native(&self) -> bool {
        self.mode == "vmm-native"
    }

    pub fn host_default(vm_id: u32, dmabuf_enabled: bool, wallpaper_sync: bool) -> Self {
        let mut capabilities = vec![
            "xdg-toplevel".to_string(),
            "xdg-popup".to_string(),
            "local-titlebar-drag".to_string(),
        ];
        if dmabuf_enabled {
            capabilities.push("dmabuf-ar24-linear".to_string());
            capabilities.push("vmm-native".to_string());
        }
        if wallpaper_sync {
            capabilities.push("wallpaper-backdrop".to_string());
        }
        Self {
            protocol_version: 1,
            role: "host-wayland".to_string(),
            mode: "scstream".to_string(),
            vm_id,
            vm_label: format!("{vm_id}"),
            scale: 1.0,
            supports_path_a_lite: wallpaper_sync,
            ax_trusted: None,
            capabilities,
        }
    }

    pub fn encode_json(&self) -> Vec<u8> {
        let caps = self
            .capabilities
            .iter()
            .map(|c| JsonValue::String(c.clone()))
            .collect();
        let obj = JsonValue::Object(vec![
            (
                "version".to_string(),
                JsonValue::Number(f64::from(self.protocol_version)),
            ),
            ("vm_id".to_string(), JsonValue::String(self.vm_label.clone())),
            ("scale".to_string(), JsonValue::Number(self.scale)),
            (
                "supports_path_a_lite".to_string(),
                JsonValue::Bool(self.supports_path_a_lite),
            ),
            ("role".to_string(), JsonValue::String(self.role.clone())),
            ("mode".to_string(), JsonValue::String(self.mode.clone())),
            ("capabilities".to_string(), JsonValue::Array(caps)),
        ]);
        obj.to_json_string().into_bytes()
    }

    pub fn decode_json(bytes: &[u8]) -> Result<Self, String> {
        let root = parse_json(bytes)?;
        let protocol_version = root
            .get_any(&["version", "protocol_version"])
            .and_then(JsonValue::as_u32)
            .unwrap_or(1);
        let role = root
            .get("role")
            .and_then(JsonValue::as_str)
            .unwrap_or("guest-agent")
            .to_string();
        let mode = root
            .get("mode")
            .and_then(JsonValue::as_str)
            .unwrap_or("scstream")
            .to_string();
        let (vm_id, vm_label) = match root.get("vm_id") {
            Some(JsonValue::String(s)) => {
                let parsed = s
                    .trim_start_matches("vm-")
                    .parse::<u32>()
                    .unwrap_or(0);
                (parsed, s.clone())
            }
            Some(v) => {
                let id = v.as_u32().unwrap_or(0);
                (id, format!("{id}"))
            }
            None => (0, "0".to_string()),
        };
        let scale = root
            .get("scale")
            .and_then(JsonValue::as_f64)
            .unwrap_or(1.0);
        let supports_path_a_lite = root
            .get("supports_path_a_lite")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        let ax_trusted = root.get("ax_trusted").and_then(JsonValue::as_bool);
        let capabilities = root
            .get("capabilities")
            .and_then(JsonValue::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(JsonValue::as_str)
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        Ok(Self {
            protocol_version,
            role,
            mode,
            vm_id,
            vm_label,
            scale,
            supports_path_a_lite,
            ax_trusted,
            capabilities,
        })
    }
}

/// Monotonic millisecond timestamp for `INPUT_EVENT.ts_ms`.
pub fn monotonic_time_ms() -> u64 {
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    #[cfg(target_os = "linux")]
    let clock_id = libc::CLOCK_MONOTONIC;
    #[cfg(not(target_os = "linux"))]
    let clock_id = libc::CLOCK_MONOTONIC;
    if unsafe { libc::clock_gettime(clock_id, &mut ts) } == 0 {
        let sec = u64::try_from(ts.tv_sec).unwrap_or(0);
        let nsec = u64::try_from(ts.tv_nsec).unwrap_or(0);
        sec.saturating_mul(1_000).saturating_add(nsec / 1_000_000)
    } else {
        0
    }
}
