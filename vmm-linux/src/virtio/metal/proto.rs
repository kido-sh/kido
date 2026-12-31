use std::io::{self, Read, Write};
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;

use crate::memory::GuestMemory;

pub const KMTL_MAGIC: u32 = 0x4B4D_544C;
pub const KMTL_PROTO_VERSION: u32 = 1;
pub const KMTL_VIRTIO_DEVICE_ID: u16 = 0x0050;
pub const KMTL_PCI_CLASS_CODE: u32 = 0x030200;

pub const KMTL_OP_GET_DEVICE_INFO: u32 = 1;
pub const KMTL_OP_CLIENT_OPEN: u32 = 2;
pub const KMTL_OP_CLIENT_CLOSE: u32 = 3;
pub const KMTL_OP_LIST_DEVICES: u32 = 4;
pub const KMTL_OP_GET_COMPLETION_PAGE: u32 = 5;
pub const KMTL_COMP_SLOT_BYTES: u64 = 64;
pub const KMTL_MAX_COMP_SLOTS: u32 = 64;
pub const KMTL_OP_CREATE_BUFFER: u32 = 10;
pub const KMTL_OP_DESTROY_BUFFER: u32 = 11;
#[allow(dead_code)]
pub const KMTL_OP_WRITE_BUFFER: u32 = 12;
#[allow(dead_code)]
pub const KMTL_OP_READ_BUFFER: u32 = 13;
#[allow(dead_code)]
pub const KMTL_OP_DIFF_BUFFER: u32 = 14;
pub const KMTL_OP_CREATE_BUFFER_GUEST_PAGES: u32 = 15;
pub const KMTL_OP_CREATE_QUEUE: u32 = 30;
pub const KMTL_OP_DESTROY_QUEUE: u32 = 31;
pub const KMTL_OP_COMMIT_COMMAND_BUFFER: u32 = 40;
#[allow(dead_code)]
pub const KMTL_OP_WAIT_QUEUE: u32 = 41;
#[allow(dead_code)]
pub const KMTL_OP_CREATE_TEXTURE: u32 = 50;
#[allow(dead_code)]
pub const KMTL_OP_DESTROY_TEXTURE: u32 = 51;
#[allow(dead_code)]
pub const KMTL_OP_TEXTURE_REPLACE_REGION: u32 = 52;
#[allow(dead_code)]
pub const KMTL_OP_TEXTURE_GET_BYTES: u32 = 53;
#[allow(dead_code)]
pub const KMTL_OP_CREATE_SAMPLER: u32 = 54;
#[allow(dead_code)]
pub const KMTL_OP_DESTROY_SAMPLER: u32 = 55;
#[allow(dead_code)]
pub const KMTL_OP_CREATE_DEPTH_STENCIL: u32 = 56;
#[allow(dead_code)]
pub const KMTL_OP_DESTROY_DEPTH_STENCIL: u32 = 57;
#[allow(dead_code)]
pub const KMTL_OP_CREATE_RENDER_PIPELINE: u32 = 58;
#[allow(dead_code)]
pub const KMTL_OP_DESTROY_RENDER_PIPELINE: u32 = 59;
#[allow(dead_code)]
pub const KMTL_OP_CREATE_SURFACE: u32 = 60;
#[allow(dead_code)]
pub const KMTL_OP_DESTROY_SURFACE: u32 = 61;
#[allow(dead_code)]
pub const KMTL_OP_CONFIGURE_SURFACE: u32 = 62;
#[allow(dead_code)]
pub const KMTL_OP_ACQUIRE_DRAWABLE: u32 = 63;
#[allow(dead_code)]
pub const KMTL_OP_PRESENT_DRAWABLE: u32 = 64;
#[allow(dead_code)]
pub const KMTL_OP_EXPORT_IOSURFACE: u32 = 81;
#[allow(dead_code)]
pub const KMTL_OP_IMPORT_IOSURFACE: u32 = 82;
pub const KMTL_OP_POLL_INPUT: u32 = 83;

pub const KMTL_CMD_END_ENCODER: u16 = 2;
pub const KMTL_CMD_COMP_TEX: u16 = 12;
pub const KMTL_CMD_COMP_SAMP: u16 = 13;
pub const KMTL_CMD_BEGIN_BLIT: u16 = 20;
pub const KMTL_CMD_BLIT_FILL_BUFFER: u16 = 22;
pub(super) const KMTL_BLIT_FILL_FLAG_VRAM_ZEROIZE: u16 = 1 << 0;
pub const KMTL_CMD_BLIT_BUF2TEX: u16 = 23;
pub const KMTL_CMD_BLIT_GEN_MIPS: u16 = 26;
pub const KMTL_CMD_BEGIN_RENDER: u16 = 40;
pub const KMTL_CMD_BLEND_COLOR: u16 = 53;
pub const KMTL_CMD_VTX_BUF: u16 = 60;
pub const KMTL_CMD_FRAG_SAMP: u16 = 69;
pub const KMTL_CMD_DRAW: u16 = 70;
pub const KMTL_CMD_DRAW_IDX_IND: u16 = 73;
#[allow(dead_code)]
pub const KMTL_CMD_PRESENT_DRAWABLE: u16 = 80;
#[allow(dead_code)]
pub const KMTL_CMD_USE_RESOURCE: u16 = 100;
#[allow(dead_code)]
pub const KMTL_CMD_USE_HEAP: u16 = 101;

pub(super) const SHM_PAGE_SIZE: u64 = 16384;
pub(super) const SHM_PAGE_MASK: u64 = SHM_PAGE_SIZE - 1;
pub(super) const DARWIN_PAGE_SIZE: u32 = 16384;

pub(super) const INFO_OFF_REGID: usize = 128;
pub(super) const INFO_OFF_MAXBUF: usize = 136;
pub(super) const INFO_OFF_REC_WS: usize = 144;
pub(super) const INFO_OFF_TG_X: usize = 168;
pub(super) const INFO_OFF_TG_Y: usize = 172;
pub(super) const INFO_OFF_TG_Z: usize = 176;
pub(super) const INFO_OFF_TG: usize = 180;
pub(super) const INFO_OFF_PAGE: usize = 184;
pub(super) const INFO_OFF_FLAGS: usize = 188;
pub(super) const INFO_OFF_DMABUF_GUARD: usize = 192;

pub const KMTL_COMMIT_WAIT_COMPLETED: u64 = 1 << 0;

#[allow(dead_code)]
pub const KMTL_FEAT_UNIFIED_MEMORY: u32 = 1 << 0;
#[allow(dead_code)]
pub const KMTL_FEAT_NATIVE_METALLIB: u32 = 1 << 1;
pub const KMTL_FEAT_BFLOAT16: u32 = 1 << 2;
pub const KMTL_FEAT_SIMDGROUP_MATRIX: u32 = 1 << 3;
pub const KMTL_FEAT_DMA_COHERENT: u32 = 1 << 4;
pub const KMTL_FEAT_MULTI_DEVICE: u32 = 1 << 5;
#[allow(dead_code)]
pub const KMTL_FEAT_GRAPHICS: u32 = 1 << 6;
#[allow(dead_code)]
pub const KMTL_FEAT_COMPLETION_PAGE: u32 = 1 << 7;
/// Display presentation bit (enabled when `--web-display` or `--kms-display` is active).
#[allow(dead_code)]
pub const KMTL_FEAT_DISPLAY: u32 = 1 << 8;
/// Cross-process zero-copy IOSurface sharing bit.
#[allow(dead_code)]
pub const KMTL_FEAT_IOSURFACE: u32 = 1 << 9;
/// Event-driven host->guest input queue bit (enabled when `--web-display` is active).
#[allow(dead_code)]
pub const KMTL_FEAT_INPUT: u32 = 1 << 10;
#[allow(dead_code)]
pub const KMTL_FEAT_RAYTRACING: u32 = 1 << 11;
pub const KMTL_FEAT_GUEST_DMABUF: u32 = 1 << 12;
#[allow(dead_code)]
pub const KMTL_FEAT_SHARED_OVERFLOW: u32 = 1 << 13;
#[allow(dead_code)]
pub const KMTL_FEAT_GPU_ADDRESS: u32 = 1 << 14;

#[allow(dead_code)]
pub const KMTL_CLIENT_CAP_SHARED_OVERFLOW: u64 = 1 << 0;
pub const KMTL_CLIENT_CAP_GUEST_DMABUF: u64 = 1 << 1;
#[allow(dead_code)]
pub const KMTL_CLIENT_CAP_GPU_ADDRESS: u64 = 1 << 2;

pub const KMTL_MAX_GUEST_DMABUF_EXTENTS: u32 = 65536;
pub const KMTL_CREATE_GUEST_PAGES_HDR_LEN: usize = 32;
pub const KMTL_GPA_EXTENT_LEN: usize = 16;

pub const KMTL_FAM_APPLE1: u64 = 1 << 0;
pub const KMTL_FAM_APPLE2: u64 = 1 << 1;
pub const KMTL_FAM_APPLE3: u64 = 1 << 2;
pub const KMTL_FAM_APPLE4: u64 = 1 << 3;
pub const KMTL_FAM_APPLE5: u64 = 1 << 4;
pub const KMTL_FAM_APPLE6: u64 = 1 << 5;
pub const KMTL_FAM_APPLE7: u64 = 1 << 6;
pub const KMTL_FAM_APPLE8: u64 = 1 << 7;
pub const KMTL_FAM_APPLE9: u64 = 1 << 8;
pub const KMTL_FAM_APPLE10: u64 = 1 << 9;
pub const KMTL_FAM_COMMON1: u64 = 1 << 16;
pub const KMTL_FAM_COMMON2: u64 = 1 << 17;
pub const KMTL_FAM_COMMON3: u64 = 1 << 18;
pub const KMTL_FAM_MAC2: u64 = 1 << 20;
pub const KMTL_FAM_METAL3: u64 = 1 << 24;
pub const KMTL_FAM_METAL4: u64 = 1 << 25;

pub(super) const KMTL_ALL_APPLE_FAMILY_MASK: u64 = KMTL_FAM_APPLE1
    | KMTL_FAM_APPLE2
    | KMTL_FAM_APPLE3
    | KMTL_FAM_APPLE4
    | KMTL_FAM_APPLE5
    | KMTL_FAM_APPLE6
    | KMTL_FAM_APPLE7
    | KMTL_FAM_APPLE8
    | KMTL_FAM_APPLE9
    | KMTL_FAM_APPLE10;

pub(super) fn is_graphics_opcode(opcode: u32) -> bool {
    (KMTL_OP_CREATE_TEXTURE..=KMTL_OP_DESTROY_RENDER_PIPELINE).contains(&opcode)
        || opcode == KMTL_OP_EXPORT_IOSURFACE
        || opcode == KMTL_OP_IMPORT_IOSURFACE
}

pub(super) fn is_display_opcode(opcode: u32) -> bool {
    (KMTL_OP_CREATE_SURFACE..=KMTL_OP_PRESENT_DRAWABLE).contains(&opcode)
}

pub(super) fn is_graphics_cmd_op(op: u16) -> bool {
    matches!(
        op,
        KMTL_CMD_COMP_TEX..=KMTL_CMD_COMP_SAMP
            | KMTL_CMD_BLIT_BUF2TEX..=KMTL_CMD_BLIT_GEN_MIPS
            | KMTL_CMD_BEGIN_RENDER..=KMTL_CMD_BLEND_COLOR
            | KMTL_CMD_VTX_BUF..=KMTL_CMD_FRAG_SAMP
            | KMTL_CMD_DRAW..=KMTL_CMD_DRAW_IDX_IND
    )
}

pub(super) fn cmd_stream_has_cmd<F: Fn(u16) -> bool>(payload: &[u8], pred: F) -> bool {
    let mut off = 0usize;
    while off + 8 <= payload.len() {
        let op = u16::from_le_bytes(payload[off..off + 2].try_into().unwrap());
        let sz = u32::from_le_bytes(payload[off + 4..off + 8].try_into().unwrap()) as usize;
        if pred(op) {
            return true;
        }
        // Fail closed on malformed/truncated/misaligned command framing so restricted
        // compute-only or no-display policies cannot be bypassed by a bad prefix.
        if sz < 8 || (sz & 7) != 0 || sz > payload.len() - off {
            return true;
        }
        off += sz;
    }
    off != payload.len()
}

pub(super) fn cmd_stream_has_graphics_cmd(payload: &[u8]) -> bool {
    cmd_stream_has_cmd(payload, is_graphics_cmd_op)
}

pub(super) fn cmd_stream_has_display_cmd(payload: &[u8]) -> bool {
    cmd_stream_has_cmd(payload, |op| op == KMTL_CMD_PRESENT_DRAWABLE)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GpuMode {
    #[default]
    Auto,
    Compute,
    Graphics,
}

impl GpuMode {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Ok(Self::Auto),
            "compute" => Ok(Self::Compute),
            "graphics" => Ok(Self::Graphics),
            _ => Err(format!(
                "invalid GPU mode '{raw}' (expected auto, compute, or graphics)"
            )),
        }
    }

    #[allow(dead_code)]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Compute => "compute",
            Self::Graphics => "graphics",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GpuFamily {
    Apple(u8),  // 1..=10
    Common(u8), // 1..=3
    Mac2,
}

impl GpuFamily {
    pub fn parse(raw: &str) -> Result<Option<Self>, String> {
        let s = raw.trim().to_ascii_lowercase();
        if s.is_empty() {
            return Ok(None);
        }
        match s.as_str() {
            "apple1" => Ok(Some(Self::Apple(1))),
            "apple2" => Ok(Some(Self::Apple(2))),
            "apple3" => Ok(Some(Self::Apple(3))),
            "apple4" => Ok(Some(Self::Apple(4))),
            "apple5" => Ok(Some(Self::Apple(5))),
            "apple6" => Ok(Some(Self::Apple(6))),
            "apple7" => Ok(Some(Self::Apple(7))),
            "apple8" => Ok(Some(Self::Apple(8))),
            "apple9" => Ok(Some(Self::Apple(9))),
            "apple10" => Ok(Some(Self::Apple(10))),
            "common1" => Ok(Some(Self::Common(1))),
            "common2" => Ok(Some(Self::Common(2))),
            "common3" => Ok(Some(Self::Common(3))),
            "mac2" => Ok(Some(Self::Mac2)),
            _ => Err(format!(
                "invalid GPU family '{raw}' (expected apple1..apple10, common1..common3, or mac2)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Apple(1) => "apple1",
            Self::Apple(2) => "apple2",
            Self::Apple(3) => "apple3",
            Self::Apple(4) => "apple4",
            Self::Apple(5) => "apple5",
            Self::Apple(6) => "apple6",
            Self::Apple(7) => "apple7",
            Self::Apple(8) => "apple8",
            Self::Apple(9) => "apple9",
            Self::Apple(10) => "apple10",
            Self::Common(1) => "common1",
            Self::Common(2) => "common2",
            Self::Common(3) => "common3",
            Self::Mac2 => "mac2",
            _ => "unknown",
        }
    }

    pub fn bit(self) -> u64 {
        match self {
            Self::Apple(n) if (1..=10).contains(&n) => 1u64 << (n - 1),
            Self::Common(n) if (1..=3).contains(&n) => 1u64 << (16 + (n - 1)),
            Self::Mac2 => KMTL_FAM_MAC2,
            _ => 0,
        }
    }
}

pub fn parse_metal_api_level(raw: &str) -> Result<Option<u8>, String> {
    let s = raw.trim().to_ascii_lowercase();
    match s.as_str() {
        "" => Ok(None),
        "2" | "metal2" => Ok(Some(2)),
        "3" | "metal3" => Ok(Some(3)),
        "4" | "metal4" => Ok(Some(4)),
        _ => Err(format!(
            "invalid Metal API level '{raw}' (expected 2, 3, 4, metal2, metal3, or metal4)"
        )),
    }
}

pub fn format_metal_api_level(level: u8) -> &'static str {
    match level {
        2 => "metal2",
        3 => "metal3",
        4 => "metal4",
        _ => "",
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GpuProfile {
    pub mode: GpuMode,
    pub min_metal: Option<u8>,
    pub max_metal: Option<u8>,
    pub min_family: Option<GpuFamily>,
    pub max_family: Option<GpuFamily>,
}

impl GpuProfile {
    pub fn validate_config(&self) -> Result<(), String> {
        if let Some(min_m) = self.min_metal {
            if !matches!(min_m, 2..=4) {
                return Err(format!("invalid min_metal {min_m} (expected 2, 3, or 4)"));
            }
        }
        if let Some(max_m) = self.max_metal {
            if !matches!(max_m, 2..=4) {
                return Err(format!("invalid max_metal {max_m} (expected 2, 3, or 4)"));
            }
        }
        if let (Some(min_m), Some(max_m)) = (self.min_metal, self.max_metal) {
            if min_m > max_m {
                return Err(format!(
                    "min_metal {} exceeds max_metal {}",
                    format_metal_api_level(min_m),
                    format_metal_api_level(max_m)
                ));
            }
        }

        let all_fam = KMTL_ALL_APPLE_FAMILY_MASK
            | KMTL_FAM_COMMON1
            | KMTL_FAM_COMMON2
            | KMTL_FAM_COMMON3
            | KMTL_FAM_MAC2
            | KMTL_FAM_METAL3
            | KMTL_FAM_METAL4;
        let all_feat =
            (KMTL_FEAT_GRAPHICS | KMTL_FEAT_BFLOAT16 | KMTL_FEAT_SIMDGROUP_MATRIX) as u64;

        if let (Some(min_f), Some(max_f)) = (self.min_family, self.max_family) {
            match (min_f, max_f) {
                (GpuFamily::Apple(a), GpuFamily::Apple(b)) if a > b => {
                    return Err(format!(
                        "min_family {} exceeds max_family {}",
                        min_f.as_str(),
                        max_f.as_str()
                    ));
                }
                (GpuFamily::Common(a), GpuFamily::Common(b)) if a > b => {
                    return Err(format!(
                        "min_family {} exceeds max_family {}",
                        min_f.as_str(),
                        max_f.as_str()
                    ));
                }
                _ => {}
            }
            let (_, capped_fam) = self.apply(all_feat, all_fam);
            if (capped_fam & min_f.bit()) == 0 {
                return Err(format!(
                    "min_family {} is incompatible with max_family {}",
                    min_f.as_str(),
                    max_f.as_str()
                ));
            }
        }

        if let (Some(min_m), Some(max_f)) = (self.min_metal, self.max_family) {
            let (_, capped_fam) = self.apply(all_feat, all_fam);
            if min_m == 3 && (capped_fam & KMTL_FAM_METAL3) == 0 {
                return Err(format!(
                    "min_metal metal3 is incompatible with max_family {}",
                    max_f.as_str()
                ));
            }
            if min_m == 4 && (capped_fam & KMTL_FAM_METAL4) == 0 {
                return Err(format!(
                    "min_metal metal4 is incompatible with max_family {}",
                    max_f.as_str()
                ));
            }
        }

        Ok(())
    }

    pub fn validate_hardware(&self, hw_features: u64, hw_family_mask: u64) -> Result<(), String> {
        self.validate_config()?;
        if self.mode == GpuMode::Graphics && (hw_features & KMTL_FEAT_GRAPHICS as u64) == 0 {
            return Err(
                "GPU does not support required mode 'graphics' (KMTL_FEAT_GRAPHICS unavailable)"
                    .to_string(),
            );
        }
        match self.min_metal {
            Some(3) if (hw_family_mask & KMTL_FAM_METAL3) == 0 => {
                return Err("GPU does not support required Metal API level 'metal3'".to_string());
            }
            Some(4) if (hw_family_mask & KMTL_FAM_METAL4) == 0 => {
                return Err("GPU does not support required Metal API level 'metal4'".to_string());
            }
            _ => {}
        }
        if let Some(min_f) = self.min_family {
            if (hw_family_mask & min_f.bit()) == 0 {
                return Err(format!(
                    "GPU does not support required family '{}'",
                    min_f.as_str()
                ));
            }
        }
        Ok(())
    }

    pub fn apply(&self, hw_features: u64, hw_family_mask: u64) -> (u64, u64) {
        let mut eff_feat = hw_features & !(KMTL_FEAT_DISPLAY as u64);
        let mut eff_fam = hw_family_mask;

        if self.mode == GpuMode::Compute {
            eff_feat &= !((KMTL_FEAT_GRAPHICS | KMTL_FEAT_DISPLAY | KMTL_FEAT_IOSURFACE) as u64);
        }

        match self.max_metal {
            Some(2) => eff_fam &= !(KMTL_FAM_METAL3 | KMTL_FAM_METAL4),
            Some(3) => eff_fam &= !KMTL_FAM_METAL4,
            _ => {}
        }

        if let Some(max_f) = self.max_family {
            match max_f {
                GpuFamily::Apple(n) => {
                    for k in (n + 1)..=10 {
                        eff_fam &= !(1u64 << (k - 1));
                    }
                    if n < 7 {
                        eff_feat &= !((KMTL_FEAT_SIMDGROUP_MATRIX | KMTL_FEAT_BFLOAT16) as u64);
                        eff_fam &= !(KMTL_FAM_METAL3 | KMTL_FAM_METAL4);
                    } else if n < 9 {
                        eff_feat &= !(KMTL_FEAT_BFLOAT16 as u64);
                        eff_fam &= !KMTL_FAM_METAL4;
                    }
                }
                GpuFamily::Common(n) => {
                    eff_fam &= !(KMTL_ALL_APPLE_FAMILY_MASK | KMTL_FAM_MAC2 | KMTL_FAM_METAL4);
                    for k in (n + 1)..=3 {
                        eff_fam &= !(1u64 << (16 + (k - 1)));
                    }
                    if n < 3 {
                        eff_feat &= !((KMTL_FEAT_SIMDGROUP_MATRIX | KMTL_FEAT_BFLOAT16) as u64);
                        eff_fam &= !KMTL_FAM_METAL3;
                    }
                }
                GpuFamily::Mac2 => {
                    eff_fam &= !(KMTL_ALL_APPLE_FAMILY_MASK | KMTL_FAM_METAL4);
                }
            }
        }

        (eff_feat, eff_fam)
    }

    pub fn apply_with_display(
        &self,
        hw_features: u64,
        hw_family_mask: u64,
        allow_display: bool,
    ) -> (u64, u64) {
        let (mut eff_feat, eff_fam) = self.apply(hw_features, hw_family_mask);
        if allow_display
            && self.mode != GpuMode::Compute
            && (hw_features & KMTL_FEAT_DISPLAY as u64) != 0
        {
            eff_feat |= (KMTL_FEAT_DISPLAY | KMTL_FEAT_INPUT) as u64;
        }
        (eff_feat, eff_fam)
    }
}

pub fn format_effective_mode(eff_features: u64) -> &'static str {
    if (eff_features & KMTL_FEAT_GRAPHICS as u64) != 0 {
        "graphics"
    } else {
        "compute"
    }
}

pub fn format_effective_api(eff_family_mask: u64) -> &'static str {
    if (eff_family_mask & KMTL_FAM_METAL4) != 0 {
        "metal4"
    } else if (eff_family_mask & KMTL_FAM_METAL3) != 0 {
        "metal3"
    } else {
        "metal2"
    }
}

pub fn format_effective_family(eff_family_mask: u64) -> &'static str {
    for k in (1u8..=10).rev() {
        if (eff_family_mask & (1u64 << (k - 1))) != 0 {
            return GpuFamily::Apple(k).as_str();
        }
    }
    if (eff_family_mask & KMTL_FAM_MAC2) != 0 {
        return "mac2";
    }
    if (eff_family_mask & KMTL_FAM_COMMON3) != 0 {
        return "common3";
    }
    if (eff_family_mask & KMTL_FAM_COMMON2) != 0 {
        return "common2";
    }
    if (eff_family_mask & KMTL_FAM_COMMON1) != 0 {
        return "common1";
    }
    "unknown"
}

pub const KMTL_SHM_OFFSET_NONE: u64 = u64::MAX;
pub const KMTL_RESOURCE_STORAGE_MODE_SHIFT: u32 = 4;
pub const KMTL_RESOURCE_STORAGE_MODE_MASK: u64 = 0xf << KMTL_RESOURCE_STORAGE_MODE_SHIFT;
pub const KMTL_STORAGE_MODE_PRIVATE: u64 = 2;
pub const KMTL_STORAGE_MODE_MEMORYLESS: u64 = 3;

pub const KMTL_SLOT_STATE_OFFLINE: u32 = 0;
pub const KMTL_SLOT_STATE_ONLINE: u32 = 1;
pub const KMTL_SLOT_STATE_REMOVAL_REQUESTED: u32 = 2;
pub const KMTL_SLOT_STATE_REMOVED: u32 = 3;

pub const KMTL_SLOT_FLAG_REMOVABLE: u32 = 1 << 0;
pub const KMTL_SLOT_FLAG_REMOTE: u32 = 1 << 1;

pub const KMTL_FRAME_GUEST_RPC: u8 = 0;
pub const KMTL_FRAME_VMM_RESET: u8 = 1;
pub const KMTL_FRAME_GUEST_RPC_PREFLUSHED: u8 = 2;
pub const KMTL_FRAME_CHECKPOINT: u8 = 3;
pub const KMTL_FRAME_RESTORE: u8 = 4;
pub const KMTL_FRAME_CHECKPOINT_FD: u8 = 5;
pub const KMTL_FRAME_RESTORE_FD: u8 = 6;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub const KMTL_FRAME_GUEST_RPC_FD: u8 = 7;
pub const KMTL_FRAME_VMM_QUIESCE: u8 = 8;

pub const KMST_FILE_NAME: &str = "metal-state.kmst";
pub const KMST_BAR4_FILE_NAME: &str = "metal-bar4.shm";
pub const KMST_MAGIC: u32 = 0x5453_4D4B;
pub const KMST_VERSION: u32 = 1;
pub const KMST_HDR_LEN: usize = 64;
pub const KMST_SEC_HDR_LEN: usize = 16;
pub const KMST_SLOT_REC_LEN: usize = 448;
pub const KMST_MAX_SECTIONS: usize = 256;
pub const KMST_MAX_BLOB_BYTES: usize = 256 * 1024 * 1024;
pub(super) const KMST_MAX_META_BYTES: u64 = 64 * 1024 * 1024;
pub(super) const KMST_STREAM_BUF: usize = 256 * 1024;
pub const KMST_SEC_SLOTS: u32 = 1;
pub const KMST_SEC_CLIENTS: u32 = 2;
pub const KMST_SEC_BUFFERS: u32 = 9;

#[allow(dead_code)]
pub const KMTL_ERR_PERM: i32 = -1;
pub const KMTL_ERR_NOENT: i32 = -2;
pub const KMTL_ERR_IO: i32 = -5;
pub const KMTL_ERR_NOMEM: i32 = -12;
#[allow(dead_code)]
pub const KMTL_ERR_BUSY: i32 = -16;
pub const KMTL_ERR_INVAL: i32 = -22;
#[allow(dead_code)]
pub const KMTL_ERR_NOSPC: i32 = -28;
pub const KMTL_ERR_UNSUPP: i32 = -95;
#[allow(dead_code)]
pub const KMTL_ERR_GPU: i32 = -101;
pub const KMTL_ERR_DEV_REMOVED: i32 = -102;

pub const KMTL_REQ_HDR_LEN: usize = 40;
pub const KMTL_RESP_HDR_LEN: usize = 32;
#[allow(dead_code)]
pub const KMTL_DEV_CFG_V1_LEN: usize = 64;
pub const KMTL_DEV_CFG_LEN: usize = 80;
pub const KMTL_DEV_INFO_LEN: usize = 256;
pub const KMTL_LIST_DEVICES_HDR_LEN: usize = 16;
pub const KMTL_DEVICE_SLOT_INFO_LEN: usize = 304;

pub const KMTL_MAX_IN_PAYLOAD: usize = 256 * 1024 * 1024;
pub const KMTL_MAX_OUT_PAYLOAD: usize = 8 * 1024 * 1024;
pub const KMTL_MAX_INFLIGHT_BYTES: usize = 256 * 1024 * 1024;
pub const DEFAULT_LINUX_GPU_MIB: usize = 512;
pub const MIN_GPU_MIB: usize = 64;
pub const MIN_GPU_BAR_BYTES: u64 = 64u64 << 20;
pub const MAX_GPU_BAR_BYTES: u64 = 16u64 << 40;
pub const MAX_GPU_MIB: usize = (MAX_GPU_BAR_BYTES >> 20) as usize;

pub(super) const QUEUE_MAX_SIZE: u16 = 1024;

pub fn parse_gpu_bar_size(input: &str) -> Result<u64, String> {
    let s = input.trim();
    if s.is_empty() {
        return Err("empty --gpu-bar-size".to_string());
    }
    let (num_str, mult): (&str, u64) = if let Some(v) = s.strip_suffix(['T', 't']) {
        (v, 1u64 << 40)
    } else if let Some(v) = s.strip_suffix("TiB").or_else(|| s.strip_suffix("TB")) {
        (v, 1u64 << 40)
    } else if let Some(v) = s.strip_suffix(['G', 'g']) {
        (v, 1u64 << 30)
    } else if let Some(v) = s.strip_suffix("GiB").or_else(|| s.strip_suffix("GB")) {
        (v, 1u64 << 30)
    } else if let Some(v) = s.strip_suffix(['M', 'm']) {
        (v, 1u64 << 20)
    } else if let Some(v) = s.strip_suffix("MiB").or_else(|| s.strip_suffix("MB")) {
        (v, 1u64 << 20)
    } else {
        (s, 1u64)
    };
    let val = num_str
        .trim()
        .parse::<u64>()
        .map_err(|_| format!("invalid --gpu-bar-size '{input}'"))?;
    let bytes = val
        .checked_mul(mult)
        .ok_or_else(|| format!("--gpu-bar-size '{input}' overflows u64"))?;
    let rounded = bytes
        .checked_next_power_of_two()
        .ok_or_else(|| format!("--gpu-bar-size '{input}' overflows power-of-two"))?;
    if !(MIN_GPU_BAR_BYTES..=MAX_GPU_BAR_BYTES).contains(&rounded) {
        return Err(format!(
            "--gpu-bar-size '{input}' out of range (64M..=16T)"
        ));
    }
    Ok(rounded)
}

pub(super) fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub(super) fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

pub(super) fn read_u64_le(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

#[allow(dead_code)]
pub fn make_device_config_from_info(info: &[u8], shm_size: u64) -> Result<[u8; KMTL_DEV_CFG_V1_LEN], String> {
    if info.len() < KMTL_DEV_INFO_LEN {
        return Err(format!(
            "worker device info too short ({} bytes, expected {KMTL_DEV_INFO_LEN})",
            info.len()
        ));
    }
    let registry_id = read_u64_le(info, INFO_OFF_REGID);
    let max_buffer_length = read_u64_le(info, INFO_OFF_MAXBUF).min(shm_size);
    let rec_ws = read_u64_le(info, INFO_OFF_REC_WS).min(shm_size);
    let max_tg_x = read_u32_le(info, INFO_OFF_TG_X);
    let max_tg_y = read_u32_le(info, INFO_OFF_TG_Y);
    let max_tg_z = read_u32_le(info, INFO_OFF_TG_Z);
    let max_tg_mem = read_u32_le(info, INFO_OFF_TG);
    let host_page_size = read_u32_le(info, INFO_OFF_PAGE).max(DARWIN_PAGE_SIZE);
    let flags = read_u32_le(info, INFO_OFF_FLAGS);

    let mut cfg = [0u8; KMTL_DEV_CFG_V1_LEN];
    cfg[0..4].copy_from_slice(&KMTL_MAGIC.to_le_bytes());
    cfg[4..8].copy_from_slice(&KMTL_PROTO_VERSION.to_le_bytes());
    cfg[8..12].copy_from_slice(&host_page_size.to_le_bytes());
    cfg[12..16].copy_from_slice(&flags.to_le_bytes());
    cfg[16..24].copy_from_slice(&max_buffer_length.to_le_bytes());
    cfg[24..32].copy_from_slice(&rec_ws.to_le_bytes());
    cfg[32..40].copy_from_slice(&shm_size.to_le_bytes());
    cfg[40..44].copy_from_slice(&max_tg_x.to_le_bytes());
    cfg[44..48].copy_from_slice(&max_tg_y.to_le_bytes());
    cfg[48..52].copy_from_slice(&max_tg_z.to_le_bytes());
    cfg[52..56].copy_from_slice(&max_tg_mem.to_le_bytes());
    cfg[56..64].copy_from_slice(&registry_id.to_le_bytes());
    Ok(cfg)
}

pub fn make_dormant_device_config(
    bar_size: u64,
    topology_epoch: u64,
    active_devices: u32,
    max_slots: u32,
) -> [u8; KMTL_DEV_CFG_LEN] {
    let mut cfg = [0u8; KMTL_DEV_CFG_LEN];
    cfg[0..4].copy_from_slice(&KMTL_MAGIC.to_le_bytes());
    cfg[4..8].copy_from_slice(&KMTL_PROTO_VERSION.to_le_bytes());
    cfg[8..12].copy_from_slice(&DARWIN_PAGE_SIZE.to_le_bytes());
    cfg[12..16].copy_from_slice(&KMTL_FEAT_MULTI_DEVICE.to_le_bytes());
    cfg[16..24].copy_from_slice(&0u64.to_le_bytes());
    cfg[24..32].copy_from_slice(&0u64.to_le_bytes());
    cfg[32..40].copy_from_slice(&bar_size.to_le_bytes());
    cfg[40..44].copy_from_slice(&1024u32.to_le_bytes());
    cfg[44..48].copy_from_slice(&1024u32.to_le_bytes());
    cfg[48..52].copy_from_slice(&64u32.to_le_bytes());
    cfg[52..56].copy_from_slice(&32768u32.to_le_bytes());
    cfg[56..64].copy_from_slice(&0u64.to_le_bytes());
    cfg[64..72].copy_from_slice(&topology_epoch.to_le_bytes());
    cfg[72..76].copy_from_slice(&active_devices.to_le_bytes());
    cfg[76..80].copy_from_slice(&max_slots.to_le_bytes());
    cfg
}

pub fn make_multi_device_config(
    primary_info: Option<&[u8]>,
    bar_size: u64,
    topology_epoch: u64,
    active_devices: u32,
    max_slots: u32,
) -> [u8; KMTL_DEV_CFG_LEN] {
    let mut cfg = make_dormant_device_config(bar_size, topology_epoch, active_devices, max_slots);
    if let Some(info) = primary_info {
        if info.len() >= KMTL_DEV_INFO_LEN {
            let registry_id = read_u64_le(info, INFO_OFF_REGID);
            let max_buffer_length = read_u64_le(info, INFO_OFF_MAXBUF);
            let rec_ws = read_u64_le(info, INFO_OFF_REC_WS);
            let max_tg_x = read_u32_le(info, INFO_OFF_TG_X);
            let max_tg_y = read_u32_le(info, INFO_OFF_TG_Y);
            let max_tg_z = read_u32_le(info, INFO_OFF_TG_Z);
            let max_tg_mem = read_u32_le(info, INFO_OFF_TG);
            let host_page_size = read_u32_le(info, INFO_OFF_PAGE).max(DARWIN_PAGE_SIZE);
            let flags = read_u32_le(info, INFO_OFF_FLAGS) | KMTL_FEAT_MULTI_DEVICE;
            cfg[8..12].copy_from_slice(&host_page_size.to_le_bytes());
            cfg[12..16].copy_from_slice(&flags.to_le_bytes());
            cfg[16..24].copy_from_slice(&max_buffer_length.to_le_bytes());
            cfg[24..32].copy_from_slice(&rec_ws.to_le_bytes());
            cfg[32..40].copy_from_slice(&bar_size.to_le_bytes());
            cfg[40..44].copy_from_slice(&max_tg_x.to_le_bytes());
            cfg[44..48].copy_from_slice(&max_tg_y.to_le_bytes());
            cfg[48..52].copy_from_slice(&max_tg_z.to_le_bytes());
            cfg[52..56].copy_from_slice(&max_tg_mem.to_le_bytes());
            cfg[56..64].copy_from_slice(&registry_id.to_le_bytes());
        }
    }
    cfg
}

pub(super) fn make_error_resp(status: i32) -> [u8; KMTL_RESP_HDR_LEN] {
    let mut resp = [0u8; KMTL_RESP_HDR_LEN];
    resp[0..4].copy_from_slice(&status.to_le_bytes());
    resp
}

pub(super) fn exchange_frame_with_limit(
    sock: &mut UnixStream,
    kind: u8,
    req_hdr: &[u8; KMTL_REQ_HDR_LEN],
    in_payload: &[u8],
    out_cap: u32,
    max_extra: usize,
) -> io::Result<([u8; KMTL_RESP_HDR_LEN], Vec<u8>)> {
    let mut frame_hdr = [0u8; 1 + KMTL_REQ_HDR_LEN + 8];
    frame_hdr[0] = kind;
    frame_hdr[1..1 + KMTL_REQ_HDR_LEN].copy_from_slice(req_hdr);
    frame_hdr[1 + KMTL_REQ_HDR_LEN..1 + KMTL_REQ_HDR_LEN + 4]
        .copy_from_slice(&(in_payload.len() as u32).to_le_bytes());
    frame_hdr[1 + KMTL_REQ_HDR_LEN + 4..1 + KMTL_REQ_HDR_LEN + 8]
        .copy_from_slice(&out_cap.to_le_bytes());
    sock.write_all(&frame_hdr)?;
    if !in_payload.is_empty() {
        sock.write_all(in_payload)?;
    }

    let mut resp_hdr = [0u8; KMTL_RESP_HDR_LEN];
    sock.read_exact(&mut resp_hdr)?;
    let extra_len = u32::from_le_bytes(resp_hdr[4..8].try_into().unwrap());
    if extra_len > out_cap || extra_len as usize > max_extra {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("worker extra_len {extra_len} exceeds cap {out_cap}"),
        ));
    }
    let mut extra = vec![0u8; extra_len as usize];
    if extra_len > 0 {
        sock.read_exact(&mut extra)?;
    }
    Ok((resp_hdr, extra))
}

pub(super) fn exchange_frame(
    sock: &mut UnixStream,
    kind: u8,
    req_hdr: &[u8; KMTL_REQ_HDR_LEN],
    in_payload: &[u8],
    out_cap: u32,
) -> io::Result<([u8; KMTL_RESP_HDR_LEN], Vec<u8>)> {
    exchange_frame_with_limit(sock, kind, req_hdr, in_payload, out_cap, KMTL_MAX_OUT_PAYLOAD)
}

pub(super) fn exchange_vmm_reset(sock: &mut UnixStream) -> Result<(), String> {
    let mut reset_req = [0u8; KMTL_REQ_HDR_LEN];
    reset_req[0..4].copy_from_slice(&KMTL_MAGIC.to_le_bytes());
    reset_req[4..8].copy_from_slice(&KMTL_PROTO_VERSION.to_le_bytes());
    let (resp_hdr, _) = exchange_frame(sock, KMTL_FRAME_VMM_RESET, &reset_req, &[], 0)
        .map_err(|e| format!("VMM_RESET I/O error: {e}"))?;
    let status = i32::from_le_bytes(resp_hdr[0..4].try_into().unwrap());
    if status != 0 {
        return Err(format!("VMM_RESET rejected with status {status}"));
    }
    Ok(())
}

pub(super) fn exchange_blob_frame(
    sock: &mut UnixStream,
    kind: u8,
    req_hdr: &[u8; KMTL_REQ_HDR_LEN],
    in_payload: &[u8],
    out_cap: u32,
) -> io::Result<([u8; KMTL_RESP_HDR_LEN], Vec<u8>)> {
    exchange_frame_with_limit(sock, kind, req_hdr, in_payload, out_cap, KMST_MAX_BLOB_BYTES)
}

pub(super) fn send_all_with_fd(sock: &mut UnixStream, data: &[u8], fd: RawFd) -> io::Result<()> {
    if data.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SCM_RIGHTS requires at least 1 byte of payload",
        ));
    }
    #[repr(C)]
    union CmsgBuf {
        _align: libc::cmsghdr,
        raw: [u8; 64],
    }
    let cmsg_space =
        unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as libc::c_uint) } as usize;
    let mut cmsg_buf = CmsgBuf { raw: [0u8; 64] };
    if cmsg_space > std::mem::size_of_val(&cmsg_buf) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SCM_RIGHTS control buffer too small",
        ));
    }
    let mut iov = libc::iovec {
        iov_base: data.as_ptr().cast_mut().cast::<libc::c_void>(),
        iov_len: data.len(),
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = unsafe { cmsg_buf.raw.as_mut_ptr() }.cast::<libc::c_void>();
    msg.msg_controllen = cmsg_space as _;
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "CMSG_FIRSTHDR returned null",
            ));
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as libc::c_uint) as _;
        let dst = libc::CMSG_DATA(cmsg).cast::<RawFd>();
        std::ptr::write_unaligned(dst, fd);
    }

    #[cfg(target_os = "linux")]
    let send_flags = libc::MSG_NOSIGNAL;
    #[cfg(not(target_os = "linux"))]
    let send_flags = 0;

    let sent = loop {
        let n = unsafe { libc::sendmsg(sock.as_raw_fd(), &msg, send_flags) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "sendmsg returned 0 bytes",
            ));
        }
        break n as usize;
    };
    if sent < data.len() {
        sock.write_all(&data[sent..])?;
    }
    Ok(())
}

#[allow(dead_code)]
pub(super) fn exchange_frame_with_fd_and_payload(
    sock: &mut UnixStream,
    kind: u8,
    req_hdr: &[u8; KMTL_REQ_HDR_LEN],
    in_payload: &[u8],
    fd: RawFd,
    out_cap: u32,
) -> io::Result<([u8; KMTL_RESP_HDR_LEN], Vec<u8>)> {
    let mut frame_hdr = [0u8; 1 + KMTL_REQ_HDR_LEN + 8];
    frame_hdr[0] = kind;
    frame_hdr[1..1 + KMTL_REQ_HDR_LEN].copy_from_slice(req_hdr);
    frame_hdr[1 + KMTL_REQ_HDR_LEN..1 + KMTL_REQ_HDR_LEN + 4]
        .copy_from_slice(&(in_payload.len() as u32).to_le_bytes());
    frame_hdr[1 + KMTL_REQ_HDR_LEN + 4..1 + KMTL_REQ_HDR_LEN + 8]
        .copy_from_slice(&out_cap.to_le_bytes());
    send_all_with_fd(sock, &frame_hdr, fd)?;
    if !in_payload.is_empty() {
        sock.write_all(in_payload)?;
    }

    let mut resp_hdr = [0u8; KMTL_RESP_HDR_LEN];
    sock.read_exact(&mut resp_hdr)?;
    let extra_len = u32::from_le_bytes(resp_hdr[4..8].try_into().unwrap());
    if extra_len > out_cap || extra_len as usize > KMTL_MAX_OUT_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("worker extra_len {extra_len} exceeds cap {out_cap}"),
        ));
    }
    let mut extra = vec![0u8; extra_len as usize];
    if extra_len > 0 {
        sock.read_exact(&mut extra)?;
    }
    Ok((resp_hdr, extra))
}

pub(super) fn exchange_frame_with_fd(
    sock: &mut UnixStream,
    kind: u8,
    req_hdr: &[u8; KMTL_REQ_HDR_LEN],
    fd: RawFd,
    out_cap: u32,
) -> io::Result<([u8; KMTL_RESP_HDR_LEN], Vec<u8>)> {
    exchange_frame_with_fd_and_payload(sock, kind, req_hdr, &[], fd, out_cap)
}

pub(super) fn is_legacy_fd_frame_unsupported(status: i32, extra: &[u8]) -> bool {
    status == KMTL_ERR_UNSUPP
        || (status == KMTL_ERR_INVAL
            && String::from_utf8_lossy(extra).contains("unknown frame kind"))
}

pub(super) fn scatter_write(mem: &GuestMemory, segs: &[(u64, u32)], data: &[u8]) -> u32 {
    let mut written = 0usize;
    for &(gpa, len) in segs {
        if written >= data.len() {
            break;
        }
        let chunk = (len as usize).min(data.len() - written);
        if chunk > 0 {
            if mem.write_slice(gpa, &data[written..written + chunk]).is_err() {
                break;
            }
            written += chunk;
        }
    }
    written as u32
}
