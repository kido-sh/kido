use std::collections::{BTreeMap, HashMap};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::Shutdown;
use std::os::unix::fs::{DirBuilderExt, FileExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::memory::GuestMemory;
use crate::pci::PCI_DEVICE_VIRTIO_METAL;
use crate::virtio::metal_trace::{trace_now_ns, MetalTracer};
use crate::virtio::pci::VirtioPciDevice;
use crate::virtio::queue::{QueueError, VirtQueue};
use crate::virtio::{
    QueueOutcome, VirtioDevice, VIRTIO_F_VERSION_1, VIRTIO_RING_F_INDIRECT_DESC,
};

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

const SHM_PAGE_SIZE: u64 = 16384;
const SHM_PAGE_MASK: u64 = SHM_PAGE_SIZE - 1;
const DARWIN_PAGE_SIZE: u32 = 16384;

const INFO_OFF_REGID: usize = 128;
const INFO_OFF_MAXBUF: usize = 136;
const INFO_OFF_REC_WS: usize = 144;
const INFO_OFF_TG_X: usize = 168;
const INFO_OFF_TG_Y: usize = 172;
const INFO_OFF_TG_Z: usize = 176;
const INFO_OFF_TG: usize = 180;
const INFO_OFF_PAGE: usize = 184;
const INFO_OFF_FLAGS: usize = 188;

#[cfg(test)]
const WORKER_MANIFEST_SUBDIR: &str = "metal-workers.d";
const WORKER_DIR_ETC: &str = "/etc/kido/metal-workers.d";
const WORKER_DIR_LOCAL: &str = "/usr/local/share/kido/metal-workers.d";
const WORKER_DIR_USR: &str = "/usr/share/kido/metal-workers.d";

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

const KMTL_ALL_APPLE_FAMILY_MASK: u64 = KMTL_FAM_APPLE1
    | KMTL_FAM_APPLE2
    | KMTL_FAM_APPLE3
    | KMTL_FAM_APPLE4
    | KMTL_FAM_APPLE5
    | KMTL_FAM_APPLE6
    | KMTL_FAM_APPLE7
    | KMTL_FAM_APPLE8
    | KMTL_FAM_APPLE9
    | KMTL_FAM_APPLE10;

fn is_graphics_opcode(opcode: u32) -> bool {
    (KMTL_OP_CREATE_TEXTURE..=KMTL_OP_DESTROY_RENDER_PIPELINE).contains(&opcode)
        || opcode == KMTL_OP_EXPORT_IOSURFACE
        || opcode == KMTL_OP_IMPORT_IOSURFACE
}

fn is_display_opcode(opcode: u32) -> bool {
    (KMTL_OP_CREATE_SURFACE..=KMTL_OP_PRESENT_DRAWABLE).contains(&opcode)
}

fn is_graphics_cmd_op(op: u16) -> bool {
    matches!(
        op,
        KMTL_CMD_COMP_TEX..=KMTL_CMD_COMP_SAMP
            | KMTL_CMD_BLIT_BUF2TEX..=KMTL_CMD_BLIT_GEN_MIPS
            | KMTL_CMD_BEGIN_RENDER..=KMTL_CMD_BLEND_COLOR
            | KMTL_CMD_VTX_BUF..=KMTL_CMD_FRAG_SAMP
            | KMTL_CMD_DRAW..=KMTL_CMD_DRAW_IDX_IND
    )
}

fn cmd_stream_has_cmd<F: Fn(u16) -> bool>(payload: &[u8], pred: F) -> bool {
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

fn cmd_stream_has_graphics_cmd(payload: &[u8]) -> bool {
    cmd_stream_has_cmd(payload, is_graphics_cmd_op)
}

fn cmd_stream_has_display_cmd(payload: &[u8]) -> bool {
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

pub const KMST_FILE_NAME: &str = "metal-state.kmst";
pub const KMST_BAR4_FILE_NAME: &str = "metal-bar4.shm";
pub const KMST_MAGIC: u32 = 0x5453_4D4B;
pub const KMST_VERSION: u32 = 1;
pub const KMST_HDR_LEN: usize = 64;
pub const KMST_SEC_HDR_LEN: usize = 16;
pub const KMST_SLOT_REC_LEN: usize = 448;
pub const KMST_MAX_SECTIONS: usize = 256;
pub const KMST_MAX_BLOB_BYTES: usize = 256 * 1024 * 1024;
const KMST_MAX_META_BYTES: u64 = 64 * 1024 * 1024;
const KMST_STREAM_BUF: usize = 256 * 1024;
pub const KMST_SEC_SLOTS: u32 = 1;
pub const KMST_SEC_CLIENTS: u32 = 2;
pub const KMST_SEC_BUFFERS: u32 = 9;

pub const KMTL_MIN_LEASE_FLOOR: Duration = Duration::from_millis(5);
#[allow(dead_code)]
pub const KMTL_MIN_LEASE_NS: u64 = 5_000_000;
const DEF_GPU_DRAIN_SECS: u64 = 30;
pub const DEFAULT_MAX_GPU_SLOTS: u32 = u32::MAX;
pub const DEFAULT_HOTPLUG_RATE_PER_SEC: f64 = 0.0;
pub const DEFAULT_HOTPLUG_BURST: f64 = 0.0;
pub const DEFAULT_PREWARM_POOL_CAP: usize = usize::MAX;

pub trait ShmDirtySync: Send + Sync {
    /// Clean and invalidate all guest-dirtied BAR4 SHM pages to the ARM64 Point
    /// of Coherency and re-arm dirty tracking. Returns true iff dirty tracking
    /// is active and every guest write to SHM is now coherent at PoC.
    fn sync_dirty_to_poc(&self) -> bool;
}

pub trait Bar4SliceMapper: Send + Sync {
    fn map_slice(
        &self,
        slice_id: u32,
        bar4_offset: u64,
        backing: Arc<ShmBacking>,
        dma_coherent: bool,
    ) -> Result<Option<Arc<dyn ShmDirtySync>>, String>;
    fn unmap_slice(&self, slice_id: u32);
    #[allow(dead_code)]
    fn bar4_gpa(&self) -> Option<u64>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VramZeroizeEvent {
    pub slot_id: u32,
    pub generation: u32,
    pub buffer_count: usize,
    pub zeroized_bytes: u64,
    pub shm_bytes: u64,
    pub gpu_blit_executed: bool,
}

pub trait VramZeroizer: Send + Sync {
    fn on_zeroize(&self, event: &VramZeroizeEvent);
}

struct NoopVramZeroizer;
impl VramZeroizer for NoopVramZeroizer {
    fn on_zeroize(&self, _event: &VramZeroizeEvent) {}
}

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

const QUEUE_MAX_SIZE: u16 = 1024;

pub struct ShmBacking {
    ptr: usize,
    size: u64,
    protected: AtomicBool,
    #[cfg(target_os = "linux")]
    fd: i32,
}

impl ShmBacking {
    #[cfg(target_os = "linux")]
    pub fn new_memfd(shm_bytes: u64) -> Result<Arc<Self>, String> {
        if shm_bytes == 0 || (shm_bytes & SHM_PAGE_MASK) != 0 {
            return Err(format!("invalid GPU SHM size {shm_bytes:#x}"));
        }
        let shm_fd = unsafe {
            libc::syscall(
                libc::SYS_memfd_create,
                c"kido-gpu-shm".as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            ) as i32
        };
        if shm_fd < 0 {
            return Err(format!(
                "memfd_create(kido-gpu-shm) failed: {}",
                io::Error::last_os_error()
            ));
        }
        if unsafe { libc::ftruncate(shm_fd, shm_bytes as libc::off_t) } != 0 {
            let err = io::Error::last_os_error();
            unsafe { libc::close(shm_fd) };
            return Err(format!("ftruncate GPU SHM ({shm_bytes} B) failed: {err}"));
        }
        let _ = unsafe { libc::fcntl(shm_fd, libc::F_ADD_SEALS, libc::F_SEAL_SHRINK) };
        let mapped = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                shm_bytes as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                shm_fd,
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            let err = io::Error::last_os_error();
            unsafe { libc::close(shm_fd) };
            return Err(format!("mmap GPU SHM ({shm_bytes} B) failed: {err}"));
        }
        Ok(Arc::new(Self {
            ptr: mapped as usize,
            size: shm_bytes,
            protected: AtomicBool::new(false),
            fd: shm_fd,
        }))
    }

    #[allow(dead_code)]
    pub fn new_anonymous(shm_bytes: u64) -> Result<Arc<Self>, String> {
        if shm_bytes == 0 || (shm_bytes & SHM_PAGE_MASK) != 0 {
            return Err(format!("invalid GPU SHM size {shm_bytes:#x}"));
        }
        let mapped = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                shm_bytes as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            return Err(format!(
                "anonymous mmap GPU SHM ({shm_bytes} B) failed: {}",
                io::Error::last_os_error()
            ));
        }
        Ok(Arc::new(Self {
            ptr: mapped as usize,
            size: shm_bytes,
            protected: AtomicBool::new(false),
            #[cfg(target_os = "linux")]
            fd: -1,
        }))
    }

    pub fn host_ptr(&self) -> *mut u8 {
        self.ptr as *mut u8
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    #[cfg(target_os = "linux")]
    pub fn raw_fd(&self) -> i32 {
        self.fd
    }

    /// Zeroes host SHM bytes, advises pages away with MADV_DONTNEED, and locks PROT_NONE.
    pub fn teardown_zero_and_protect(&self) {
        if self.ptr == 0 || self.size == 0 {
            return;
        }
        if self.protected.swap(true, Ordering::AcqRel) {
            return;
        }
        let len = self.size as usize;
        unsafe {
            std::ptr::write_bytes(self.ptr as *mut u8, 0, len);
            std::sync::atomic::compiler_fence(Ordering::SeqCst);
            let _ = libc::madvise(self.ptr as *mut libc::c_void, len, libc::MADV_DONTNEED);
            let _ = libc::mprotect(self.ptr as *mut libc::c_void, len, libc::PROT_NONE);
        }
    }

    /// Re-enables RW access for a scrubbed pre-warmed backing.
    pub fn restore_rw(&self) -> bool {
        if self.ptr == 0 || self.size == 0 {
            return false;
        }
        let ok = unsafe {
            libc::mprotect(
                self.ptr as *mut libc::c_void,
                self.size as usize,
                libc::PROT_READ | libc::PROT_WRITE,
            ) == 0
        };
        if ok {
            self.protected.store(false, Ordering::Release);
        }
        ok
    }
}

impl Drop for ShmBacking {
    fn drop(&mut self) {
        if self.ptr != 0 && self.size > 0 {
            unsafe {
                libc::munmap(self.ptr as *mut libc::c_void, self.size as usize);
            }
            self.ptr = 0;
        }
        #[cfg(target_os = "linux")]
        if self.fd >= 0 {
            unsafe {
                libc::close(self.fd);
            }
            self.fd = -1;
        }
    }
}

/// Manages the IPA-adaptive virtual BAR4 hole (PROT_NONE when dormant, 0 bytes RSS)
/// and tracks dynamically allocated shared memory slices for MTLStorageModeShared buffers.
pub struct Bar4Aperture {
    bar_size: u64,
    hole_ptr: usize,
    hole_len: usize,
    free_spans: Vec<(u64, u64)>,
}

impl Bar4Aperture {
    pub fn new(bar_size: u64) -> Result<Self, String> {
        if bar_size < MIN_GPU_BAR_BYTES || !bar_size.is_power_of_two() || bar_size > MAX_GPU_BAR_BYTES
        {
            return Err(format!(
                "BAR4 size {bar_size:#x} must be a power of two in [{MIN_GPU_BAR_BYTES:#x}, {MAX_GPU_BAR_BYTES:#x}]"
            ));
        }
        // Reserve a PROT_NONE virtual hole when host address space allows (0 bytes physical RSS).
        let (hole_ptr, hole_len) = Self::try_reserve_prot_none(bar_size);
        Ok(Self {
            bar_size,
            hole_ptr,
            hole_len,
            free_spans: vec![(0, bar_size)],
        })
    }

    fn try_reserve_prot_none(size: u64) -> (usize, usize) {
        let Ok(len) = usize::try_from(size) else {
            return (0, 0);
        };
        #[cfg(target_os = "linux")]
        let flags = libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_NORESERVE;
        #[cfg(not(target_os = "linux"))]
        let flags = libc::MAP_PRIVATE | libc::MAP_ANON;
        let p = unsafe { libc::mmap(std::ptr::null_mut(), len, libc::PROT_NONE, flags, -1, 0) };
        if p == libc::MAP_FAILED {
            (0, 0)
        } else {
            (p as usize, len)
        }
    }

    pub fn bar_size(&self) -> u64 {
        self.bar_size
    }

    #[allow(dead_code)]
    pub fn has_prot_none_hole(&self) -> bool {
        self.hole_ptr != 0 && self.hole_len as u64 == self.bar_size
    }

    pub fn alloc(&mut self, len: u64) -> Option<u64> {
        if len == 0 || (len & SHM_PAGE_MASK) != 0 {
            return None;
        }
        for i in 0..self.free_spans.len() {
            let (off, span_len) = self.free_spans[i];
            if span_len >= len {
                if span_len == len {
                    self.free_spans.remove(i);
                } else {
                    self.free_spans[i] = (off + len, span_len - len);
                }
                return Some(off);
            }
        }
        None
    }

    pub fn reserve(&mut self, offset: u64, len: u64) -> bool {
        if len == 0
            || (offset & SHM_PAGE_MASK) != 0
            || (len & SHM_PAGE_MASK) != 0
            || offset > self.bar_size
            || len > self.bar_size - offset
        {
            return false;
        }
        let end = offset + len;
        for i in 0..self.free_spans.len() {
            let (s_off, s_len) = self.free_spans[i];
            let s_end = s_off + s_len;
            if offset >= s_off && end <= s_end {
                let left = offset - s_off;
                let right = s_end - end;
                match (left > 0, right > 0) {
                    (false, false) => {
                        self.free_spans.remove(i);
                    }
                    (true, false) => {
                        self.free_spans[i] = (s_off, left);
                    }
                    (false, true) => {
                        self.free_spans[i] = (end, right);
                    }
                    (true, true) => {
                        self.free_spans[i] = (s_off, left);
                        self.free_spans.insert(i + 1, (end, right));
                    }
                }
                return true;
            }
        }
        false
    }

    pub fn free(&mut self, offset: u64, len: u64) -> bool {
        if len == 0 || offset > self.bar_size || len > self.bar_size - offset {
            return false;
        }
        let end = offset + len;
        let mut pos = 0usize;
        while pos < self.free_spans.len() && self.free_spans[pos].0 < offset {
            pos += 1;
        }
        if pos > 0 && self.free_spans[pos - 1].0 + self.free_spans[pos - 1].1 > offset {
            return false;
        }
        if pos < self.free_spans.len() && end > self.free_spans[pos].0 {
            return false;
        }
        if self.hole_ptr != 0 && end <= self.hole_len as u64 {
            unsafe {
                let slice_ptr = (self.hole_ptr + offset as usize) as *mut libc::c_void;
                let _ = libc::madvise(slice_ptr, len as usize, libc::MADV_DONTNEED);
                let _ = libc::mprotect(slice_ptr, len as usize, libc::PROT_NONE);
            }
        }
        let merge_prev = pos > 0 && self.free_spans[pos - 1].0 + self.free_spans[pos - 1].1 == offset;
        let merge_next = pos < self.free_spans.len() && end == self.free_spans[pos].0;
        match (merge_prev, merge_next) {
            (true, true) => {
                let next_len = self.free_spans[pos].1;
                self.free_spans[pos - 1].1 += len + next_len;
                self.free_spans.remove(pos);
            }
            (true, false) => {
                self.free_spans[pos - 1].1 += len;
            }
            (false, true) => {
                self.free_spans[pos].0 = offset;
                self.free_spans[pos].1 += len;
            }
            (false, false) => {
                self.free_spans.insert(pos, (offset, len));
            }
        }
        true
    }
}

impl Drop for Bar4Aperture {
    fn drop(&mut self) {
        if self.hole_ptr != 0 && self.hole_len > 0 {
            unsafe {
                libc::munmap(self.hole_ptr as *mut libc::c_void, self.hole_len);
            }
            self.hole_ptr = 0;
            self.hole_len = 0;
        }
    }
}

const DEF_SHUTDOWN_ZEROIZE_SECS: u64 = 2;

#[derive(Debug, Clone)]
pub struct HotplugPolicy {
    pub max_slots: u32,
    pub min_lease_floor: Duration,
    pub rate_per_sec: f64,
    pub rate_burst: f64,
    pub prewarm_pool_cap: usize,
    pub gpu_drain_timeout: Option<Duration>,
    /// When true, isolates external GPU worker shader/temp caches into private `0700`
    /// directories, disables prewarm reuse, and unconditionally executes bounded
    /// GPU VRAM blit zeroization + worker reset during VM-exit `shutdown()`.
    pub strict_isolation: bool,
    /// When false (default), GPU attach and snapshot restore are rejected under hardened
    /// (`tenant`/`strict`) isolation unless explicitly enabled by operator policy.
    pub allow_hardened_gpu: bool,
    /// Optional parent directory for private per-VM shader cache directories.
    pub shader_cache_root: Option<PathBuf>,
    /// Total monotonic wall-clock bound for VM-exit VRAM zeroization in `shutdown()`.
    pub shutdown_zeroize_timeout: Duration,
}

#[allow(dead_code)]
pub type MetalPolicy = HotplugPolicy;

impl HotplugPolicy {
    pub fn effective_drain_timeout(&self) -> Option<Duration> {
        self.gpu_drain_timeout.filter(|d| !d.is_zero())
    }
}

impl Default for HotplugPolicy {
    fn default() -> Self {
        Self {
            max_slots: DEFAULT_MAX_GPU_SLOTS,
            min_lease_floor: KMTL_MIN_LEASE_FLOOR,
            rate_per_sec: DEFAULT_HOTPLUG_RATE_PER_SEC,
            rate_burst: DEFAULT_HOTPLUG_BURST,
            prewarm_pool_cap: DEFAULT_PREWARM_POOL_CAP,
            gpu_drain_timeout: Some(Duration::from_secs(DEF_GPU_DRAIN_SECS)),
            strict_isolation: false,
            allow_hardened_gpu: false,
            shader_cache_root: None,
            shutdown_zeroize_timeout: Duration::from_secs(DEF_SHUTDOWN_ZEROIZE_SECS),
        }
    }
}

/// Private per-VM/per-worker `0700` shader and temp cache directory cleaned on Drop.
#[derive(Debug)]
pub(crate) struct IsolatedShaderCacheDir {
    root: PathBuf,
    mesa_dir: PathBuf,
    xdg_dir: PathBuf,
    gl_dir: PathBuf,
    tmp_dir: PathBuf,
}

impl IsolatedShaderCacheDir {
    pub(crate) fn create(parent: Option<&Path>) -> Result<Self, String> {
        let base_raw = match parent {
            Some(p) => p.to_path_buf(),
            None => std::env::temp_dir(),
        };
        let base = std::fs::canonicalize(&base_raw).map_err(|e| {
            format!(
                "resolve shader cache parent '{}': {e}",
                base_raw.display()
            )
        })?;
        let base_meta = std::fs::symlink_metadata(&base).map_err(|e| {
            format!("stat shader cache parent '{}': {e}", base.display())
        })?;
        if !base_meta.is_dir() || base_meta.file_type().is_symlink() {
            return Err(format!(
                "shader cache parent '{}' is not a real directory",
                base.display()
            ));
        }

        let pid = std::process::id();
        let mut root: Option<PathBuf> = None;
        for _ in 0..16 {
            let seed = crate::boot::read_urandom_seed()?;
            let mut hex = String::with_capacity(16);
            for b in &seed[..8] {
                hex.push_str(&format!("{b:02x}"));
            }
            let cand = base.join(format!("kido-gpu-cache-{pid}-{hex}"));
            match std::fs::DirBuilder::new().mode(0o700).create(&cand) {
                Ok(()) => {
                    root = Some(cand);
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(format!(
                        "create private shader cache dir '{}': {e}",
                        cand.display()
                    ));
                }
            }
        }
        let root = root.ok_or_else(|| {
            "failed to allocate unique private GPU shader cache directory".to_string()
        })?;
        if let Err(e) = std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)) {
            let _ = std::fs::remove_dir_all(&root);
            return Err(format!(
                "chmod 0700 shader cache dir '{}': {e}",
                root.display()
            ));
        }

        let mesa_dir = root.join("mesa");
        let xdg_dir = root.join("xdg");
        let gl_dir = root.join("gl");
        let tmp_dir = root.join("tmp");
        for sub in [&mesa_dir, &xdg_dir, &gl_dir, &tmp_dir] {
            if let Err(e) = std::fs::DirBuilder::new()
                .mode(0o700)
                .create(sub)
                .and_then(|()| {
                    std::fs::set_permissions(sub, std::fs::Permissions::from_mode(0o700))
                })
            {
                let _ = std::fs::remove_dir_all(&root);
                return Err(format!(
                    "create shader cache subdir '{}': {e}",
                    sub.display()
                ));
            }
        }

        Ok(Self {
            root,
            mesa_dir,
            xdg_dir,
            gl_dir,
            tmp_dir,
        })
    }

    #[allow(dead_code)]
    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    pub(crate) fn env_pairs(&self) -> [(&'static str, String); 8] {
        [
            ("KIDO_ISOLATION", "strict".to_string()),
            (
                "MESA_SHADER_CACHE_DIR",
                self.mesa_dir.to_string_lossy().into_owned(),
            ),
            (
                "MESA_GLSL_CACHE_DIR",
                self.mesa_dir.to_string_lossy().into_owned(),
            ),
            ("XDG_CACHE_HOME", self.xdg_dir.to_string_lossy().into_owned()),
            (
                "__GL_SHADER_DISK_CACHE_PATH",
                self.gl_dir.to_string_lossy().into_owned(),
            ),
            ("NV_CACHE_DIR", self.gl_dir.to_string_lossy().into_owned()),
            (
                "CUDA_CACHE_PATH",
                self.gl_dir.to_string_lossy().into_owned(),
            ),
            ("TMPDIR", self.tmp_dir.to_string_lossy().into_owned()),
        ]
    }

    pub(crate) fn apply_to_command(&self, cmd: &mut Command) {
        // Prevent Mesa from falling back to host-shared read-only Fossilize caches.
        cmd.env_remove("MESA_DISK_CACHE_READ_ONLY_FOZ_DBS");
        cmd.env_remove("MESA_DISK_CACHE_READ_ONLY_FOZ_DBS_DYNAMIC_LIST");
        cmd.env_remove("MESA_DISK_CACHE_COMBINE_RW_WITH_RO_FOZ");
        cmd.env_remove("MESA_DISK_CACHE_SINGLE_FILE");
        for (k, v) in self.env_pairs() {
            cmd.env(k, v);
        }
    }
}

impl Drop for IsolatedShaderCacheDir {
    fn drop(&mut self) {
        if !self.root.as_os_str().is_empty() && self.root != Path::new("/") {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }
}

#[derive(Debug, Clone)]
pub struct TokenBucket {
    rate_per_sec: f64,
    burst: f64,
    tokens: f64,
    last: Option<Instant>,
}

impl TokenBucket {
    pub fn new(rate_per_sec: f64, burst: f64) -> Self {
        if !rate_per_sec.is_finite() || rate_per_sec <= 0.0 || !burst.is_finite() {
            return Self {
                rate_per_sec: 0.0,
                burst: 0.0,
                tokens: f64::INFINITY,
                last: None,
            };
        }
        let cap = burst.max(1.0);
        Self {
            rate_per_sec,
            burst: cap,
            tokens: cap,
            last: None,
        }
    }

    pub fn try_take(&mut self, now: Instant) -> bool {
        if self.rate_per_sec <= 0.0 || !self.rate_per_sec.is_finite() {
            return true;
        }
        if let Some(prev) = self.last {
            if now > prev {
                let dt = now.duration_since(prev).as_secs_f64();
                self.tokens = (self.tokens + dt * self.rate_per_sec).min(self.burst);
            }
        }
        self.last = Some(now);
        if self.tokens < 1.0 {
            return false;
        }
        self.tokens -= 1.0;
        true
    }
}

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

fn json_escape(s: &str) -> String {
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

struct InflightBudgetGuard {
    counter: Arc<AtomicUsize>,
    bytes: usize,
}

impl Drop for InflightBudgetGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

struct PendingCompletion {
    head_index: u16,
    expected_gen: u64,
    out_segs: Vec<(u64, u32)>,
    completed: AtomicBool,
}

impl PendingCompletion {
    fn complete_once(&self, vpci: &VirtioPciDevice, payload: &[u8]) -> bool {
        if !self.completed.swap(true, Ordering::AcqRel) {
            vpci.complete_used_with_write(0, self.head_index, self.expected_gen, &self.out_segs, payload);
            true
        } else {
            false
        }
    }
}

enum WorkerCkptOutput {
    File(File),
    Bytes(Vec<u8>),
}

enum SlotJob {
    Rpc {
        pending: Arc<PendingCompletion>,
        req_hdr: [u8; KMTL_REQ_HDR_LEN],
        in_payload: Vec<u8>,
        out_cap: u32,
        _budget: InflightBudgetGuard,
    },
    Quiesce {
        reply: SyncSender<Result<(), String>>,
    },
    Checkpoint {
        slot_id: u32,
        slot_gen: u32,
        allow_graphics: bool,
        drain_timeout_ms: u64,
        ckpt_file: File,
        reply: SyncSender<Result<WorkerCkptOutput, String>>,
    },
    WakeReset,
}

fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

fn read_u64_le(b: &[u8], off: usize) -> u64 {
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

fn make_error_resp(status: i32) -> [u8; KMTL_RESP_HDR_LEN] {
    let mut resp = [0u8; KMTL_RESP_HDR_LEN];
    resp[0..4].copy_from_slice(&status.to_le_bytes());
    resp
}

fn exchange_frame_with_limit(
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

fn exchange_frame(
    sock: &mut UnixStream,
    kind: u8,
    req_hdr: &[u8; KMTL_REQ_HDR_LEN],
    in_payload: &[u8],
    out_cap: u32,
) -> io::Result<([u8; KMTL_RESP_HDR_LEN], Vec<u8>)> {
    exchange_frame_with_limit(sock, kind, req_hdr, in_payload, out_cap, KMTL_MAX_OUT_PAYLOAD)
}

fn exchange_blob_frame(
    sock: &mut UnixStream,
    kind: u8,
    req_hdr: &[u8; KMTL_REQ_HDR_LEN],
    in_payload: &[u8],
    out_cap: u32,
) -> io::Result<([u8; KMTL_RESP_HDR_LEN], Vec<u8>)> {
    exchange_frame_with_limit(sock, kind, req_hdr, in_payload, out_cap, KMST_MAX_BLOB_BYTES)
}

fn send_all_with_fd(sock: &mut UnixStream, data: &[u8], fd: RawFd) -> io::Result<()> {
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

fn exchange_frame_with_fd(
    sock: &mut UnixStream,
    kind: u8,
    req_hdr: &[u8; KMTL_REQ_HDR_LEN],
    fd: RawFd,
    out_cap: u32,
) -> io::Result<([u8; KMTL_RESP_HDR_LEN], Vec<u8>)> {
    let mut frame_hdr = [0u8; 1 + KMTL_REQ_HDR_LEN + 8];
    frame_hdr[0] = kind;
    frame_hdr[1..1 + KMTL_REQ_HDR_LEN].copy_from_slice(req_hdr);
    frame_hdr[1 + KMTL_REQ_HDR_LEN..1 + KMTL_REQ_HDR_LEN + 4]
        .copy_from_slice(&0u32.to_le_bytes());
    frame_hdr[1 + KMTL_REQ_HDR_LEN + 4..1 + KMTL_REQ_HDR_LEN + 8]
        .copy_from_slice(&out_cap.to_le_bytes());
    send_all_with_fd(sock, &frame_hdr, fd)?;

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

fn is_legacy_fd_frame_unsupported(status: i32, extra: &[u8]) -> bool {
    status == KMTL_ERR_UNSUPP
        || (status == KMTL_ERR_INVAL
            && String::from_utf8_lossy(extra).contains("unknown frame kind"))
}

fn scatter_write(mem: &GuestMemory, segs: &[(u64, u32)], data: &[u8]) -> u32 {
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

pub const METAL_WORKER_API_VERSION: i64 = 1;
pub const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
pub const WORKER_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_MANIFEST_NAME_LEN: usize = 64;
const MAX_JSON_DEPTH: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetalWorkerManifest {
    pub name: String,
    pub exec: PathBuf,
    pub priority: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerSelection {
    Explicit { path: PathBuf, source: &'static str },
    Plugin(MetalWorkerManifest),
    #[allow(dead_code)]
    DefaultFallback(PathBuf),
}

impl WorkerSelection {
    pub fn path(&self) -> &Path {
        match self {
            WorkerSelection::Explicit { path, .. } => path,
            WorkerSelection::Plugin(m) => &m.exec,
            WorkerSelection::DefaultFallback(path) => path,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ProbeOutcome {
    Ready,
    NotAvailable,
    TimedOut,
    SpawnError(String),
}

fn is_executable_file(p: &Path) -> bool {
    std::fs::metadata(p).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
}

fn is_valid_manifest_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_MANIFEST_NAME_LEN
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn validate_manifest_exec(exec: &Path) -> Result<(), String> {
    if !exec.is_absolute() {
        return Err(format!("exec '{}' must be an absolute path", exec.display()));
    }
    if let Some(parent) = exec.parent() {
        let pmeta = std::fs::metadata(parent)
            .map_err(|e| format!("cannot stat parent of '{}': {e}", exec.display()))?;
        let pmode = pmeta.permissions().mode();
        if (pmode & 0o002) != 0 {
            return Err(format!(
                "exec parent directory '{}' must not be world-writable",
                parent.display()
            ));
        }
    }
    let resolved = std::fs::canonicalize(exec)
        .map_err(|e| format!("cannot resolve exec '{}': {e}", exec.display()))?;
    let meta = std::fs::metadata(&resolved)
        .map_err(|e| format!("cannot stat exec '{}': {e}", resolved.display()))?;
    if !meta.is_file() {
        return Err(format!("exec '{}' is not a regular file", exec.display()));
    }
    let mode = meta.permissions().mode();
    if (mode & 0o111) == 0 {
        return Err(format!("exec '{}' is not executable", exec.display()));
    }
    if (mode & 0o002) != 0 {
        return Err(format!("exec '{}' must not be world-writable", exec.display()));
    }
    if let Some(parent) = resolved.parent() {
        let pmeta = std::fs::metadata(parent)
            .map_err(|e| format!("cannot stat parent of '{}': {e}", resolved.display()))?;
        let pmode = pmeta.permissions().mode();
        if (pmode & 0o002) != 0 {
            return Err(format!(
                "exec parent directory '{}' must not be world-writable",
                parent.display()
            ));
        }
    }
    Ok(())
}

const MAX_WORKER_SPEC_LEN: usize = 127;

/// Validates that a GPU worker spec is bounded to 127 bytes, uses strictly ASCII
/// `[A-Za-z0-9._:-]`, does not start with `:` or contain `..`, and carries a valid
/// manifest identifier (`auto`, `local`, or `[a-z0-9][a-z0-9._-]*`).
pub fn validate_worker_spec(spec: &str) -> Result<(), String> {
    if spec.len() > MAX_WORKER_SPEC_LEN {
        return Err(format!(
            "invalid GPU worker spec: length {} exceeds maximum {MAX_WORKER_SPEC_LEN}",
            spec.len()
        ));
    }
    if spec
        .bytes()
        .any(|b| b == 0 || b < 0x20 || b == 0x7f || b == b'/' || b == b'\\')
    {
        return Err(
            "invalid GPU worker spec: path separators, NUL, and control characters are forbidden"
                .to_string(),
        );
    }
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    {
        return Err(
            "invalid GPU worker spec: only ASCII [A-Za-z0-9._:-] characters are allowed"
                .to_string(),
        );
    }
    if trimmed.starts_with(':') || trimmed.contains("..") {
        return Err(
            "invalid GPU worker spec: leading ':' and '..' traversal are forbidden".to_string(),
        );
    }
    let (name, subspec) = match trimmed.split_once(':') {
        Some((n, rest)) => (n, Some(rest)),
        None => (trimmed, None),
    };
    if name.is_empty()
        || (name != "auto" && name != "local" && !is_valid_manifest_name(name))
    {
        return Err(format!(
            "invalid GPU worker spec name '{name}' (must be a valid manifest identifier)"
        ));
    }
    if let Some(sub) = subspec {
        if sub.is_empty() {
            return Err("invalid GPU worker spec: empty subspec after ':'".to_string());
        }
    }
    Ok(())
}

fn validate_root_owned_path(path: &Path, label: &str) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("cannot lstat {label} '{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("{label} '{}' must not be a symlink", path.display()));
    }
    if meta.uid() != 0 {
        return Err(format!("{label} '{}' must be owned by root", path.display()));
    }
    if (meta.permissions().mode() & 0o022) != 0 {
        return Err(format!(
            "{label} '{}' must not be group- or world-writable",
            path.display()
        ));
    }
    Ok(())
}

/// Verifies `path` is absolute, contains no `..` components, and every component from `/`
/// down to `path` inclusive is a non-symlink owned by root (`uid == 0`) with `(mode & 0o022) == 0`.
fn validate_root_owned_path_and_ancestors(path: &Path, label: &str) -> Result<(), String> {
    use std::path::Component;
    if !path.is_absolute() {
        return Err(format!("{label} '{}' must be absolute", path.display()));
    }
    let mut cur = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => cur.push(Path::new("/")),
            Component::Normal(part) => cur.push(part),
            Component::CurDir => continue,
            Component::ParentDir | Component::Prefix(_) => {
                return Err(format!(
                    "{label} '{}' must not contain '..' traversal",
                    path.display()
                ));
            }
        }
        validate_root_owned_path(&cur, label)?;
    }
    Ok(())
}

fn system_manifest_dirs() -> [PathBuf; 3] {
    [
        PathBuf::from(WORKER_DIR_ETC),
        PathBuf::from(WORKER_DIR_LOCAL),
        PathBuf::from(WORKER_DIR_USR),
    ]
}

fn discover_verified_root_manifest_candidates(dirs: &[PathBuf]) -> Vec<MetalWorkerManifest> {
    let mut by_name: HashMap<String, MetalWorkerManifest> = HashMap::new();
    for dir in dirs {
        if validate_root_owned_path_and_ancestors(dir, "metal worker manifest dir").is_err() {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(dir) else {
            continue;
        };
        let mut json_paths: Vec<PathBuf> = rd
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_str().is_some_and(|s| s.ends_with(".json")))
            .map(|e| e.path())
            .collect();
        json_paths.sort();

        for path in json_paths {
            if validate_root_owned_path(&path, "metal worker manifest").is_err() {
                continue;
            }
            let Ok(mut manifest) = load_manifest_file(&path) else {
                continue;
            };
            let Ok(resolved) = std::fs::canonicalize(&manifest.exec) else {
                continue;
            };
            if validate_root_owned_path_and_ancestors(&resolved, "metal worker executable").is_err()
            {
                continue;
            }
            if !is_executable_file(&resolved) {
                continue;
            }
            // Pin the verified canonical path so later spawn never follows a symlink race.
            manifest.exec = resolved;
            by_name.entry(manifest.name.clone()).or_insert(manifest);
        }
    }
    let mut candidates: Vec<MetalWorkerManifest> = by_name.into_values().collect();
    candidates.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| a.name.cmp(&b.name))
    });
    candidates
}

struct JsonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), String> {
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            Some(b) => Err(format!(
                "expected '{}' at byte {}, got '{}'",
                expected as char, self.pos, b as char
            )),
            None => Err(format!("unexpected end of JSON, expected '{}'", expected as char)),
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos.checked_add(4).is_none_or(|end| end > self.bytes.len()) {
            return Err("truncated \\u escape".to_string());
        }
        let mut val: u16 = 0;
        for &b in &self.bytes[self.pos..self.pos + 4] {
            let nibble = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err("invalid \\u hex escape".to_string()),
            };
            val = (val << 4) | nibble;
        }
        self.pos += 4;
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 {
                return Err(format!("unescaped control byte 0x{b:02x} in string"));
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = self
                    .peek()
                    .ok_or_else(|| "unterminated escape sequence".to_string())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.pos + 2 > self.bytes.len()
                                || self.bytes[self.pos] != b'\\'
                                || self.bytes[self.pos + 1] != b'u'
                            {
                                return Err("unpaired high UTF-16 surrogate".to_string());
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("invalid low UTF-16 surrogate".to_string());
                            }
                            let cp = 0x10000
                                + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            let ch = char::from_u32(cp)
                                .ok_or_else(|| "invalid Unicode scalar value".to_string())?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err("unexpected low UTF-16 surrogate".to_string());
                        } else {
                            let ch = char::from_u32(code as u32)
                                .ok_or_else(|| "invalid Unicode scalar value".to_string())?;
                            out.push(ch);
                        }
                    }
                    other => return Err(format!("invalid string escape '\\{}'", other as char)),
                }
            } else {
                let rest = &self.src[self.pos..];
                let ch = rest
                    .chars()
                    .next()
                    .ok_or_else(|| "unexpected end of string".to_string())?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_integer(&mut self) -> Result<i64, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err("leading zeros are not valid in JSON numbers".to_string());
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(format!("expected integer at byte {}", self.pos)),
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err("expected integer, got floating-point number".to_string());
        }
        self.src[start..self.pos]
            .parse::<i64>()
            .map_err(|_| format!("integer out of range: '{}'", &self.src[start..self.pos]))
    }

    fn skip_number(&mut self) -> Result<(), String> {
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err("leading zeros are not valid in JSON numbers".to_string());
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(format!("invalid JSON number at byte {}", self.pos)),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("expected digit after decimal point".to_string());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("expected digit in exponent".to_string());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Ok(())
    }

    fn parse_bool(&mut self) -> Result<bool, String> {
        self.skip_ws();
        match self.peek() {
            Some(b't') => {
                self.skip_literal(b"true")?;
                Ok(true)
            }
            Some(b'f') => {
                self.skip_literal(b"false")?;
                Ok(false)
            }
            _ => Err(format!("expected boolean at byte {}", self.pos)),
        }
    }

    fn parse_u64(&mut self) -> Result<u64, String> {
        self.skip_ws();
        let start = self.pos;
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err("leading zeros are not valid in JSON numbers".to_string());
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(format!("expected unsigned integer at byte {}", self.pos)),
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err("expected unsigned integer, got floating-point number".to_string());
        }
        self.src[start..self.pos]
            .parse::<u64>()
            .map_err(|_| format!("u64 out of range: '{}'", &self.src[start..self.pos]))
    }

    fn skip_literal(&mut self, lit: &[u8]) -> Result<(), String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(format!("unexpected token at byte {}", self.pos))
        }
    }

    fn skip_value(&mut self, depth: usize) -> Result<(), String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeded".to_string());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'"') => {
                let _ = self.parse_string()?;
                Ok(())
            }
            Some(b'{') => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(());
                }
                loop {
                    self.skip_ws();
                    let _ = self.parse_string()?;
                    self.skip_ws();
                    self.expect_byte(b':')?;
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(());
                        }
                        _ => return Err(format!("expected ',' or '}}' at byte {}", self.pos)),
                    }
                }
            }
            Some(b'[') => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(());
                }
                loop {
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(());
                        }
                        _ => return Err(format!("expected ',' or ']' at byte {}", self.pos)),
                    }
                }
            }
            Some(b't') => self.skip_literal(b"true"),
            Some(b'f') => self.skip_literal(b"false"),
            Some(b'n') => self.skip_literal(b"null"),
            Some(b'-' | b'0'..=b'9') => self.skip_number(),
            _ => Err(format!("unexpected token at byte {}", self.pos)),
        }
    }
}

pub fn parse_manifest_json(input: &str) -> Result<MetalWorkerManifest, String> {
    let mut parser = JsonParser::new(input);
    parser.skip_ws();
    parser.expect_byte(b'{')?;
    parser.skip_ws();

    let mut api_version: Option<i64> = None;
    let mut name: Option<String> = None;
    let mut exec: Option<String> = None;
    let mut priority: Option<i32> = None;

    if parser.peek() != Some(b'}') {
        loop {
            parser.skip_ws();
            let key = parser.parse_string()?;
            parser.skip_ws();
            parser.expect_byte(b':')?;
            parser.skip_ws();
            match key.as_str() {
                "api_version" => {
                    if api_version.is_some() {
                        return Err("duplicate field 'api_version'".to_string());
                    }
                    api_version = Some(parser.parse_integer()?);
                }
                "name" => {
                    if name.is_some() {
                        return Err("duplicate field 'name'".to_string());
                    }
                    name = Some(parser.parse_string()?);
                }
                "exec" => {
                    if exec.is_some() {
                        return Err("duplicate field 'exec'".to_string());
                    }
                    exec = Some(parser.parse_string()?);
                }
                "priority" => {
                    if priority.is_some() {
                        return Err("duplicate field 'priority'".to_string());
                    }
                    let raw = parser.parse_integer()?;
                    let p = i32::try_from(raw)
                        .map_err(|_| format!("priority {raw} out of i32 range"))?;
                    priority = Some(p);
                }
                _ => {
                    parser.skip_value(1)?;
                }
            }
            parser.skip_ws();
            match parser.peek() {
                Some(b',') => parser.pos += 1,
                Some(b'}') => break,
                _ => return Err(format!("expected ',' or '}}' at byte {}", parser.pos)),
            }
        }
    }
    parser.expect_byte(b'}')?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("unexpected trailing content at byte {}", parser.pos));
    }

    match api_version {
        Some(METAL_WORKER_API_VERSION) => {}
        Some(other) => {
            return Err(format!(
                "unsupported api_version {other} (expected {METAL_WORKER_API_VERSION})"
            ));
        }
        None => return Err("missing required field 'api_version'".to_string()),
    }

    let name = name.ok_or_else(|| "missing required field 'name'".to_string())?;
    if !is_valid_manifest_name(&name) {
        return Err(format!(
            "invalid worker name '{name}' (must be 1..={MAX_MANIFEST_NAME_LEN} ASCII [A-Za-z0-9._-])"
        ));
    }

    let exec = exec.ok_or_else(|| "missing required field 'exec'".to_string())?;
    if exec.is_empty() || exec.contains('\0') {
        return Err("invalid empty or NUL-containing 'exec' path".to_string());
    }

    Ok(MetalWorkerManifest {
        name,
        exec: PathBuf::from(exec),
        priority: priority.unwrap_or(0),
    })
}

#[cfg(test)]
fn default_manifest_dirs_from(xdg_config_home: Option<&str>, home: Option<&str>) -> Vec<PathBuf> {
    let mut dirs = Vec::with_capacity(4);
    if let Some(xdg) = xdg_config_home.filter(|s| !s.is_empty() && Path::new(s).is_absolute()) {
        dirs.push(PathBuf::from(xdg).join("kido").join(WORKER_MANIFEST_SUBDIR));
    } else if let Some(h) = home.filter(|s| !s.is_empty() && Path::new(s).is_absolute()) {
        dirs.push(
            PathBuf::from(h)
                .join(".config")
                .join("kido")
                .join(WORKER_MANIFEST_SUBDIR),
        );
    }
    dirs.push(PathBuf::from(WORKER_DIR_ETC));
    dirs.push(PathBuf::from(WORKER_DIR_LOCAL));
    dirs.push(PathBuf::from(WORKER_DIR_USR));
    dirs
}

#[cfg(test)]
#[allow(dead_code)]
pub fn default_manifest_dirs() -> Vec<PathBuf> {
    let xdg = std::env::var("XDG_CONFIG_HOME").ok();
    let home = std::env::var("HOME").ok();
    default_manifest_dirs_from(xdg.as_deref(), home.as_deref())
}

fn load_manifest_file(path: &Path) -> Result<MetalWorkerManifest, String> {
    let meta = std::fs::metadata(path)
        .map_err(|e| format!("cannot stat '{}': {e}", path.display()))?;
    if !meta.is_file() {
        return Err("not a regular file".to_string());
    }
    if meta.len() > MAX_MANIFEST_BYTES {
        return Err(format!(
            "manifest exceeds maximum size of {MAX_MANIFEST_BYTES} bytes"
        ));
    }
    if (meta.permissions().mode() & 0o002) != 0 {
        return Err("manifest file must not be world-writable".to_string());
    }
    let file = File::open(path).map_err(|e| format!("open failed: {e}"))?;
    let mut buf = Vec::new();
    file.take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read failed: {e}"))?;
    if buf.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(format!(
            "manifest exceeds maximum size of {MAX_MANIFEST_BYTES} bytes"
        ));
    }
    let text = String::from_utf8(buf).map_err(|_| "manifest is not valid UTF-8".to_string())?;
    let manifest = parse_manifest_json(&text)?;
    validate_manifest_exec(&manifest.exec)?;
    Ok(manifest)
}

#[cfg(test)]
fn discover_manifest_candidates(dirs: &[PathBuf]) -> Vec<MetalWorkerManifest> {
    let mut by_name: HashMap<String, MetalWorkerManifest> = HashMap::new();
    for dir in dirs {
        let Ok(rd) = std::fs::read_dir(dir) else {
            continue;
        };
        let mut json_paths: Vec<PathBuf> = rd
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|s| s.ends_with(".json"))
            })
            .map(|e| e.path())
            .collect();
        json_paths.sort();

        for path in json_paths {
            match load_manifest_file(&path) {
                Ok(manifest) => {
                    by_name.entry(manifest.name.clone()).or_insert(manifest);
                }
                Err(err) => {
                    eprintln!(
                        "kido-vmm: skipping invalid metal worker manifest '{}': {err}",
                        path.display()
                    );
                }
            }
        }
    }

    let mut candidates: Vec<MetalWorkerManifest> = by_name.into_values().collect();
    candidates.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| a.name.cmp(&b.name))
    });
    candidates
}

/// Minimal host environment allowlist forwarded to spawned GPU worker processes
/// (`--probe` and live worker instances). Secrets, credential directory paths,
/// dynamic-linker hijack vars, `KIDO_GPU_SPEC`, and Mesa read-only Fossilize
/// cache overrides are never inherited from the parent environment.
const GPU_WORKER_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "TMPDIR",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "TZ",
    "KIDO_ISOLATION",
    "KIDO_VK_COMPUTE_ONLY",
    "KIDO_VK_NO_DMABUF",
    "KIDO_VK_NO_HOST_PTR",
    "KIDO_VK_DMA_COHERENT",
    "KIDO_VK_DEBUG_SHADER",
    "KIDO_AIR2_LIB",
    "AIR2_LIB",
    "VK_DRIVER_FILES",
    "VK_ICD_FILENAMES",
    #[cfg(debug_assertions)]
    "RUST_BACKTRACE",
];

#[cfg(target_os = "linux")]
const GPU_CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;
#[cfg(target_os = "linux")]
const GPU_DIRENT64_RECLEN_OFF: usize = 16;
#[cfg(target_os = "linux")]
const GPU_DIRENT64_NAME_OFF: usize = 19;
const GPU_FALLBACK_MAX_FD_SCAN: libc::rlim_t = 65_536;

fn apply_gpu_worker_env(cmd: &mut Command) {
    cmd.env_clear();
    for &key in GPU_WORKER_ENV_ALLOWLIST {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
}

#[cfg(target_os = "linux")]
fn parse_proc_fd_decimal(bytes: &[u8]) -> Option<libc::c_int> {
    if bytes.is_empty() {
        return None;
    }
    let mut val: u32 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    libc::c_int::try_from(val).ok()
}

#[cfg(target_os = "linux")]
unsafe fn mark_proc_self_fds_cloexec(min_fd: libc::c_int) -> bool {
    #[repr(align(8))]
    struct DirentBuf([u8; 4096]);

    let dir_fd = libc::open(
        c"/proc/self/fd".as_ptr(),
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
    );
    if dir_fd < 0 {
        return false;
    }
    let mut buf = DirentBuf([0u8; 4096]);
    let mut ok = true;
    loop {
        let nread = libc::syscall(
            libc::SYS_getdents64,
            dir_fd,
            buf.0.as_mut_ptr().cast::<libc::c_void>(),
            buf.0.len(),
        );
        if nread < 0 {
            if *libc::__errno_location() == libc::EINTR {
                continue;
            }
            ok = false;
            break;
        }
        if nread == 0 {
            break;
        }
        let total = nread as usize;
        if total > buf.0.len() {
            ok = false;
            break;
        }
        let mut off = 0usize;
        while off + GPU_DIRENT64_NAME_OFF <= total {
            let reclen = u16::from_ne_bytes([
                buf.0[off + GPU_DIRENT64_RECLEN_OFF],
                buf.0[off + GPU_DIRENT64_RECLEN_OFF + 1],
            ]) as usize;
            if reclen <= GPU_DIRENT64_NAME_OFF || off + reclen > total {
                ok = false;
                break;
            }
            let raw_name = &buf.0[off + GPU_DIRENT64_NAME_OFF..off + reclen];
            let Some(nul_pos) = raw_name.iter().position(|&b| b == 0) else {
                ok = false;
                break;
            };
            if let Some(fd) = parse_proc_fd_decimal(&raw_name[..nul_pos]) {
                if fd >= min_fd && fd != dir_fd {
                    let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
                }
            }
            off += reclen;
        }
        if off != total {
            ok = false;
        }
        if !ok {
            break;
        }
    }
    libc::close(dir_fd);
    ok
}

/// Async-signal-safe helper marking FDs `>= first_fd` with `FD_CLOEXEC`.
/// Uses `CLOSE_RANGE_CLOEXEC` (never `flags = 0`) so Rust `std::process::Command`'s
/// internal exec-error pipe remains open across `pre_exec`.
unsafe fn mark_gpu_worker_fds_cloexec_from(first_fd: libc::c_int) {
    let min_fd = first_fd.max(0);
    #[cfg(target_os = "linux")]
    {
        if libc::syscall(
            libc::SYS_close_range,
            min_fd as libc::c_uint,
            libc::c_uint::MAX,
            GPU_CLOSE_RANGE_CLOEXEC,
        ) == 0
        {
            return;
        }
        if mark_proc_self_fds_cloexec(min_fd) {
            return;
        }
    }
    let mut rl = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let limit_u64 = if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) == 0 {
        if rl.rlim_cur == libc::RLIM_INFINITY {
            GPU_FALLBACK_MAX_FD_SCAN
        } else {
            rl.rlim_cur.min(GPU_FALLBACK_MAX_FD_SCAN)
        }
    } else {
        4096
    };
    let limit = limit_u64.min(libc::c_int::MAX as libc::rlim_t) as libc::c_int;
    let mut fd = min_fd;
    while fd < limit {
        let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        fd += 1;
    }
}

fn probe_worker_with_timeout(exec: &Path, timeout: Duration) -> ProbeOutcome {
    let mut cmd = Command::new(exec);
    apply_gpu_worker_env(&mut cmd);
    cmd.arg("--probe")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        cmd.pre_exec(|| {
            let mut empty: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut empty);
            libc::pthread_sigmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut());
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
            let _ = libc::setpgid(0, 0);
            mark_gpu_worker_fds_cloexec_from(3);
            Ok(())
        });
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return ProbeOutcome::SpawnError(e.to_string()),
    };

    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return if status.success() {
                    ProbeOutcome::Ready
                } else {
                    ProbeOutcome::NotAvailable
                };
            }
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let pid = child.id() as libc::pid_t;
                    if pid > 0 {
                        unsafe {
                            libc::kill(-pid, libc::SIGKILL);
                        }
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                    return ProbeOutcome::TimedOut;
                }
                let remaining = deadline.saturating_duration_since(now);
                thread::sleep(remaining.min(Duration::from_millis(10)));
            }
            Err(e) => {
                let pid = child.id() as libc::pid_t;
                if pid > 0 {
                    unsafe {
                        libc::kill(-pid, libc::SIGKILL);
                    }
                }
                let _ = child.kill();
                let _ = child.wait();
                return ProbeOutcome::SpawnError(e.to_string());
            }
        }
    }
}

#[cfg(test)]
#[allow(dead_code)]
fn default_fallback_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            dirs.push(dir.to_path_buf());
            dirs.push(dir.join("..").join("libexec").join("kido"));
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        dirs.extend(std::env::split_paths(&path_var));
    }
    dirs
}

#[cfg(test)]
struct WorkerResolveEnv<'a> {
    explicit: Option<(&'static str, &'a Path)>,
    env_metal_worker: Option<&'a str>,
    env_vk_worker: Option<&'a str>,
    manifest_dirs: &'a [PathBuf],
    fallback_dirs: &'a [PathBuf],
    probe_timeout: Duration,
}

#[cfg(test)]
fn resolve_metal_worker_with_env(env: &WorkerResolveEnv<'_>) -> Result<WorkerSelection, String> {
    if let Some((flag, p)) = env.explicit {
        if is_executable_file(p) {
            return Ok(WorkerSelection::Explicit {
                path: p.to_path_buf(),
                source: flag,
            });
        }
        return Err(format!("{flag} '{}' is not an executable file", p.display()));
    }
    if let Some(env_p) = env.env_metal_worker.filter(|s| !s.is_empty()) {
        let p = PathBuf::from(env_p);
        if is_executable_file(&p) {
            return Ok(WorkerSelection::Explicit {
                path: p,
                source: "KIDO_METAL_WORKER",
            });
        }
        return Err(format!(
            "KIDO_METAL_WORKER '{}' is not an executable file",
            p.display()
        ));
    }
    if let Some(env_p) = env.env_vk_worker.filter(|s| !s.is_empty()) {
        let p = PathBuf::from(env_p);
        if is_executable_file(&p) {
            return Ok(WorkerSelection::Explicit {
                path: p,
                source: "KIDO_VK_WORKER",
            });
        }
        return Err(format!(
            "KIDO_VK_WORKER '{}' is not an executable file",
            p.display()
        ));
    }

    for candidate in discover_manifest_candidates(env.manifest_dirs) {
        match probe_worker_with_timeout(&candidate.exec, env.probe_timeout) {
            ProbeOutcome::Ready => {
                eprintln!(
                    "kido-vmm: selected metal worker '{}' ({}, priority {})",
                    candidate.name,
                    candidate.exec.display(),
                    candidate.priority
                );
                return Ok(WorkerSelection::Plugin(candidate));
            }
            ProbeOutcome::TimedOut => {
                eprintln!(
                    "kido-vmm: metal worker '{}' ({}) probe timed out after {} ms, skipping",
                    candidate.name,
                    candidate.exec.display(),
                    env.probe_timeout.as_millis()
                );
            }
            ProbeOutcome::SpawnError(err) => {
                eprintln!(
                    "kido-vmm: metal worker '{}' ({}) probe failed to start: {err}, skipping",
                    candidate.name,
                    candidate.exec.display()
                );
            }
            ProbeOutcome::NotAvailable => {}
        }
    }

    for dir in env.fallback_dirs {
        let c = dir.join("kido-vk-worker");
        if is_executable_file(&c) {
            return Ok(WorkerSelection::DefaultFallback(c));
        }
    }

    Err(
        "no usable Metal GPU worker found (install a worker manifest in metal-workers.d, \
         install kido-vk-worker next to kido-vmm or in PATH, set KIDO_METAL_WORKER, \
         or pass --gpu-worker)"
            .to_string(),
    )
}

#[cfg(test)]
#[allow(dead_code)]
pub fn resolve_metal_worker(
    explicit: Option<(&'static str, &Path)>,
) -> Result<WorkerSelection, String> {
    let env_metal = std::env::var("KIDO_METAL_WORKER").ok();
    let env_vk = std::env::var("KIDO_VK_WORKER").ok();
    let manifest_dirs = default_manifest_dirs();
    let fallback_dirs = default_fallback_dirs();
    resolve_metal_worker_with_env(&WorkerResolveEnv {
        explicit,
        env_metal_worker: env_metal.as_deref(),
        env_vk_worker: env_vk.as_deref(),
        manifest_dirs: &manifest_dirs,
        fallback_dirs: &fallback_dirs,
        probe_timeout: WORKER_PROBE_TIMEOUT,
    })
}

/// Checks for a sibling `kido-vk-worker` residing in the exact same directory as `kido-vmm`.
/// Rejects symlinks, group/world-writable directories or binaries, and binaries owned by
/// another non-root user.
fn verified_sibling_vk_worker() -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    let dir_meta = std::fs::symlink_metadata(dir).ok()?;
    if !dir_meta.file_type().is_dir() || (dir_meta.mode() & 0o022) != 0 {
        return None;
    }
    let euid = unsafe { libc::geteuid() };
    if dir_meta.uid() != 0 && dir_meta.uid() != euid {
        return None;
    }
    let cand = dir.join("kido-vk-worker");
    let meta = std::fs::symlink_metadata(&cand).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let mode = meta.mode();
    if (mode & 0o111) == 0 || (mode & 0o022) != 0 {
        return None;
    }
    if meta.uid() != 0 && meta.uid() != euid {
        return None;
    }
    Some(cand)
}

pub fn resolve_metal_worker_for_spec(
    spec: &str,
    explicit: Option<(&'static str, &Path)>,
) -> Result<(WorkerSelection, Option<String>), String> {
    validate_worker_spec(spec)?;
    let trimmed = spec.trim();
    let (name, subspec) = if trimmed.is_empty() {
        ("auto", None)
    } else {
        match trimmed.split_once(':') {
            Some((n, rest)) => (n, Some(rest.to_string())),
            None => (trimmed, None),
        }
    };
    // Always honor operator-pinned --gpu-worker / --vk-worker directly without consulting
    // environment variables, user-writable manifest directories, or PATH.
    if let Some((flag, p)) = explicit {
        if is_executable_file(p) {
            return Ok((
                WorkerSelection::Explicit {
                    path: p.to_path_buf(),
                    source: flag,
                },
                subspec,
            ));
        }
        return Err(format!("{flag} '{}' is not an executable file", p.display()));
    }
    // Without an operator-pinned worker binary, resolve strictly via verified root-owned
    // system manifests (never user-writable HOME/XDG_CONFIG_HOME, env vars, or PATH).
    let manifest_dirs = system_manifest_dirs();
    let candidates = discover_verified_root_manifest_candidates(&manifest_dirs);
    if name == "auto" || name == "local" {
        for candidate in candidates {
            if matches!(
                probe_worker_with_timeout(&candidate.exec, WORKER_PROBE_TIMEOUT),
                ProbeOutcome::Ready
            ) {
                return Ok((WorkerSelection::Plugin(candidate), subspec));
            }
        }
        if let Some(sibling) = verified_sibling_vk_worker() {
            return Ok((WorkerSelection::DefaultFallback(sibling), subspec));
        }
        return Err(
            "no verified root-owned Metal GPU worker manifest found in system metal-workers.d (pass --gpu-worker to pin a binary)"
                .to_string(),
        );
    }
    for candidate in candidates {
        if candidate.name == name {
            match probe_worker_with_timeout(&candidate.exec, WORKER_PROBE_TIMEOUT) {
                ProbeOutcome::Ready => return Ok((WorkerSelection::Plugin(candidate), subspec)),
                ProbeOutcome::NotAvailable => {
                    return Err(format!("metal worker '{name}' reported not available"));
                }
                ProbeOutcome::TimedOut => {
                    return Err(format!("metal worker '{name}' probe timed out"));
                }
                ProbeOutcome::SpawnError(e) => {
                    return Err(format!("metal worker '{name}' probe failed: {e}"));
                }
            }
        }
    }
    Err(format!(
        "unknown GPU worker spec '{trimmed}' (no matching root-owned manifest in system metal-workers.d)"
    ))
}

#[derive(Debug, Clone)]
pub struct AttachRequest {
    pub spec: String,
    pub slot_id: Option<u32>,
    pub memory_bytes: u64,
    pub lease_min: Duration,
    pub timeout: Duration,
    pub private_vram_bytes: Option<u64>,
    pub flags: u32,
    pub profile: GpuProfile,
}

impl Default for AttachRequest {
    fn default() -> Self {
        Self {
            spec: "auto".to_string(),
            slot_id: None,
            memory_bytes: (DEFAULT_LINUX_GPU_MIB as u64) << 20,
            lease_min: KMTL_MIN_LEASE_FLOOR,
            timeout: Duration::from_secs(10),
            private_vram_bytes: None,
            flags: KMTL_SLOT_FLAG_REMOVABLE,
            profile: GpuProfile::default(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct DetachRequest {
    pub slot_id: Option<u32>,
    pub target: Option<String>,
    pub timeout: Duration,
    pub force: bool,
}

impl Default for DetachRequest {
    fn default() -> Self {
        Self {
            slot_id: None,
            target: None,
            timeout: Duration::from_secs(30),
            force: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotSummary {
    pub slot_id: u32,
    pub generation: u32,
    pub state: u32,
    pub flags: u32,
    pub spec: String,
    pub name: String,
    pub mode: String,
    pub metal_api: String,
    pub family: String,
    pub features: u64,
    pub gpu_family_mask: u64,
    pub registry_id: u64,
    pub bar4_offset: u64,
    pub bar4_size: u64,
    pub private_vram_bytes: u64,
    pub lease_min_ns: u64,
    pub active_clients: usize,
    pub inflight_rpcs: usize,
    pub dma_coherent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetachReport {
    pub slot_id: u32,
    pub generation: u32,
    pub forced: bool,
    pub failed_inflight: usize,
    pub zeroized_bytes: u64,
    pub gpu_blit_executed: bool,
    pub topology_epoch: u64,
    pub active_devices: u32,
}

fn slot_state_name(state: u32) -> &'static str {
    match state {
        KMTL_SLOT_STATE_OFFLINE => "offline",
        KMTL_SLOT_STATE_ONLINE => "online",
        KMTL_SLOT_STATE_REMOVAL_REQUESTED => "removal_requested",
        KMTL_SLOT_STATE_REMOVED => "removed",
        _ => "unknown",
    }
}

fn spec_is_remote(spec: &str) -> bool {
    let lower = spec.to_ascii_lowercase();
    lower.starts_with("remote:")
        || lower.starts_with("rdma:")
        || lower.starts_with("tcp:")
        || lower.starts_with("net:")
}

pub fn parse_attach_request_json(input: &str) -> Result<AttachRequest, String> {
    let mut req = AttachRequest::default();
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(req);
    }
    let mut parser = JsonParser::new(trimmed);
    parser.skip_ws();
    parser.expect_byte(b'{')?;
    parser.skip_ws();
    if parser.peek() != Some(b'}') {
        loop {
            parser.skip_ws();
            let key = parser.parse_string()?;
            parser.skip_ws();
            parser.expect_byte(b':')?;
            parser.skip_ws();
            match key.as_str() {
                "spec" => {
                    let s = parser.parse_string()?;
                    validate_worker_spec(&s)?;
                    req.spec = s;
                }
                "slot_id" | "slot" => {
                    let v = parser.parse_u64()?;
                    req.slot_id = Some(
                        u32::try_from(v).map_err(|_| format!("slot_id {v} out of u32 range"))?,
                    );
                }
                "memory_mb" => {
                    let mb = parser.parse_u64()?;
                    req.memory_bytes = mb
                        .checked_mul(1u64 << 20)
                        .ok_or_else(|| format!("memory_mb {mb} overflows u64"))?;
                }
                "memory_bytes" | "shm_bytes" => {
                    req.memory_bytes = parser.parse_u64()?;
                }
                "private_vram_bytes" => {
                    req.private_vram_bytes = Some(parser.parse_u64()?);
                }
                "lease_min_ms" => {
                    let ms = parser.parse_u64()?;
                    req.lease_min = Duration::from_millis(ms);
                }
                "lease_min_ns" => {
                    let ns = parser.parse_u64()?;
                    req.lease_min = Duration::from_nanos(ns);
                }
                "timeout_ms" => {
                    let ms = parser.parse_u64()?;
                    req.timeout = Duration::from_millis(ms);
                }
                "flags" => {
                    let f = parser.parse_u64()?;
                    req.flags =
                        u32::try_from(f).map_err(|_| format!("flags {f} out of u32 range"))?;
                }
                "mode" => {
                    if parser.peek() == Some(b'n') {
                        parser.skip_literal(b"null")?;
                    } else {
                        let s = parser.parse_string()?;
                        req.profile.mode = GpuMode::parse(&s)?;
                    }
                }
                "min_metal" => {
                    if parser.peek() == Some(b'n') {
                        parser.skip_literal(b"null")?;
                    } else if parser.peek() == Some(b'"') {
                        let s = parser.parse_string()?;
                        req.profile.min_metal = parse_metal_api_level(&s)?;
                    } else {
                        let v = parser.parse_u64()?;
                        req.profile.min_metal = match v {
                            0 => None,
                            2..=4 => Some(v as u8),
                            _ => {
                                return Err(format!(
                                    "invalid min_metal {v} (expected 2, 3, or 4)"
                                ))
                            }
                        };
                    }
                }
                "max_metal" => {
                    if parser.peek() == Some(b'n') {
                        parser.skip_literal(b"null")?;
                    } else if parser.peek() == Some(b'"') {
                        let s = parser.parse_string()?;
                        req.profile.max_metal = parse_metal_api_level(&s)?;
                    } else {
                        let v = parser.parse_u64()?;
                        req.profile.max_metal = match v {
                            0 => None,
                            2..=4 => Some(v as u8),
                            _ => {
                                return Err(format!(
                                    "invalid max_metal {v} (expected 2, 3, or 4)"
                                ))
                            }
                        };
                    }
                }
                "min_family" => {
                    if parser.peek() == Some(b'n') {
                        parser.skip_literal(b"null")?;
                    } else {
                        let s = parser.parse_string()?;
                        req.profile.min_family = GpuFamily::parse(&s)?;
                    }
                }
                "max_family" => {
                    if parser.peek() == Some(b'n') {
                        parser.skip_literal(b"null")?;
                    } else {
                        let s = parser.parse_string()?;
                        req.profile.max_family = GpuFamily::parse(&s)?;
                    }
                }
                _ => parser.skip_value(1)?,
            }
            parser.skip_ws();
            match parser.peek() {
                Some(b',') => parser.pos += 1,
                Some(b'}') => break,
                _ => return Err(format!("expected ',' or '}}' at byte {}", parser.pos)),
            }
        }
    }
    parser.expect_byte(b'}')?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("unexpected trailing content at byte {}", parser.pos));
    }
    if req.spec.is_empty() {
        req.spec = "auto".to_string();
    }
    if spec_is_remote(&req.spec) {
        req.flags |= KMTL_SLOT_FLAG_REMOTE;
    }
    req.flags |= KMTL_SLOT_FLAG_REMOVABLE;
    req.profile.validate_config()?;
    Ok(req)
}

pub fn parse_detach_request_json(input: &str) -> Result<DetachRequest, String> {
    let mut req = DetachRequest::default();
    let mut parser = JsonParser::new(input.trim());
    parser.skip_ws();
    parser.expect_byte(b'{')?;
    parser.skip_ws();
    if parser.peek() != Some(b'}') {
        loop {
            parser.skip_ws();
            let key = parser.parse_string()?;
            parser.skip_ws();
            parser.expect_byte(b':')?;
            parser.skip_ws();
            match key.as_str() {
                "slot_id" | "slot" => {
                    let v = parser.parse_u64()?;
                    req.slot_id = Some(
                        u32::try_from(v).map_err(|_| format!("slot_id {v} out of u32 range"))?,
                    );
                }
                "dev" | "target" | "device" => {
                    req.target = Some(parser.parse_string()?);
                }
                "timeout_ms" => {
                    let ms = parser.parse_u64()?;
                    req.timeout = Duration::from_millis(ms);
                }
                "force" => {
                    req.force = parser.parse_bool()?;
                }
                _ => parser.skip_value(1)?,
            }
            parser.skip_ws();
            match parser.peek() {
                Some(b',') => parser.pos += 1,
                Some(b'}') => break,
                _ => return Err(format!("expected ',' or '}}' at byte {}", parser.pos)),
            }
        }
    }
    parser.expect_byte(b'}')?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("unexpected trailing content at byte {}", parser.pos));
    }
    if req.slot_id.is_none() && req.target.is_none() {
        return Err("detach requires 'slot_id' or 'dev'".to_string());
    }
    Ok(req)
}

struct ClientBinding {
    slot_id: u32,
    generation: u32,
    removed: bool,
}

struct PrewarmedWorker {
    key: String,
    sock: Option<UnixStream>,
    shm: Option<Arc<ShmBacking>>,
    dev_info: [u8; KMTL_DEV_INFO_LEN],
    device_name: String,
    #[cfg(target_os = "linux")]
    child: Option<std::process::Child>,
    shader_cache: Option<IsolatedShaderCacheDir>,
}

impl PrewarmedWorker {
    fn terminate(&mut self) {
        if let Some(sock) = self.sock.take() {
            let _ = sock.shutdown(Shutdown::Both);
        }
        #[cfg(target_os = "linux")]
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(shm) = self.shm.take() {
            shm.teardown_zero_and_protect();
        }
        drop(self.shader_cache.take());
    }
}

impl Drop for PrewarmedWorker {
    fn drop(&mut self) {
        self.terminate();
    }
}

struct SlotRuntime {
    slot_id: u32,
    generation: u32,
    slice_id: u32,
    spec: String,
    device_name: String,
    raw_dev_info: [u8; KMTL_DEV_INFO_LEN],
    dev_info: [u8; KMTL_DEV_INFO_LEN],
    effective_features: u64,
    effective_family_mask: u64,
    bar4_offset: u64,
    bar4_size: u64,
    private_vram_bytes: u64,
    flags: u32,
    dma_coherent: bool,
    attached_at: Instant,
    lease_min: Duration,
    state: AtomicU32,
    shutdown_flag: Arc<AtomicBool>,
    desired_reset_gen: Arc<AtomicU64>,
    reset_wake_pending: AtomicBool,
    inflight_rpcs: AtomicUsize,
    active_clients: AtomicUsize,
    shm: Arc<ShmBacking>,
    sock_shutdown: Mutex<Option<UnixStream>>,
    returned_sock: Mutex<Option<UnixStream>>,
    #[cfg(target_os = "linux")]
    child: Mutex<Option<std::process::Child>>,
    shader_cache: Mutex<Option<IsolatedShaderCacheDir>>,
    tx: Mutex<Option<Sender<SlotJob>>>,
    worker: Mutex<Option<JoinHandle<()>>>,
    display_watcher: Mutex<Option<JoinHandle<()>>>,
    worker_done: (Mutex<bool>, Condvar),
    pending_list: Mutex<Vec<Arc<PendingCompletion>>>,
    tracked_buffers: Mutex<HashMap<(u32, u64), u64>>,
    tracked_comp_pages: Mutex<HashMap<u32, (u64, u32)>>,
    prewarm_key: Option<String>,
}

impl SlotRuntime {
    fn summary(&self) -> SlotSummary {
        SlotSummary {
            slot_id: self.slot_id,
            generation: self.generation,
            state: self.state.load(Ordering::Acquire),
            flags: self.flags,
            spec: self.spec.clone(),
            name: self.device_name.clone(),
            mode: format_effective_mode(self.effective_features).to_string(),
            metal_api: format_effective_api(self.effective_family_mask).to_string(),
            family: format_effective_family(self.effective_family_mask).to_string(),
            features: self.effective_features,
            gpu_family_mask: self.effective_family_mask,
            registry_id: read_u64_le(&self.dev_info, 128),
            bar4_offset: self.bar4_offset,
            bar4_size: self.bar4_size,
            private_vram_bytes: self.private_vram_bytes,
            lease_min_ns: self.lease_min.as_nanos().min(u64::MAX as u128) as u64,
            active_clients: self.active_clients.load(Ordering::Acquire),
            inflight_rpcs: self.inflight_rpcs.load(Ordering::Acquire),
            dma_coherent: self.dma_coherent,
        }
    }

    fn encode_slot_info(&self, out: &mut Vec<u8>) {
        let mut entry = [0u8; KMTL_DEVICE_SLOT_INFO_LEN];
        entry[0..4].copy_from_slice(&self.slot_id.to_le_bytes());
        entry[4..8].copy_from_slice(&self.generation.to_le_bytes());
        entry[8..12].copy_from_slice(&self.state.load(Ordering::Acquire).to_le_bytes());
        entry[12..16].copy_from_slice(&self.flags.to_le_bytes());
        entry[16..24].copy_from_slice(&self.bar4_offset.to_le_bytes());
        entry[24..32].copy_from_slice(&self.bar4_size.to_le_bytes());
        entry[32..40].copy_from_slice(&self.private_vram_bytes.to_le_bytes());
        let lease_ns = self.lease_min.as_nanos().min(u64::MAX as u128) as u64;
        entry[40..48].copy_from_slice(&lease_ns.to_le_bytes());
        entry[48..48 + KMTL_DEV_INFO_LEN].copy_from_slice(&self.dev_info);
        out.extend_from_slice(&entry);
    }

    fn summary_json(&self) -> String {
        let s = self.summary();
        format!(
            "{{\"slot_id\":{},\"generation\":{},\"state\":{},\"flags\":{},\"spec\":{},\"name\":{},\"mode\":{},\"metal_api\":{},\"family\":{},\"features\":{},\"gpu_family_mask\":{},\"registry_id\":{},\"bar4_offset\":{},\"bar4_size\":{},\"private_vram_bytes\":{},\"lease_min_ns\":{},\"active_clients\":{},\"inflight_rpcs\":{},\"dma_coherent\":{}}}",
            s.slot_id,
            s.generation,
            json_escape(slot_state_name(s.state)),
            s.flags,
            json_escape(&s.spec),
            json_escape(&s.name),
            json_escape(&s.mode),
            json_escape(&s.metal_api),
            json_escape(&s.family),
            s.features,
            s.gpu_family_mask,
            s.registry_id,
            s.bar4_offset,
            s.bar4_size,
            s.private_vram_bytes,
            s.lease_min_ns,
            s.active_clients,
            s.inflight_rpcs,
            if s.dma_coherent { "true" } else { "false" }
        )
    }

    fn add_pending(&self, p: Arc<PendingCompletion>) {
        let mut list = self.pending_list.lock().unwrap();
        list.retain(|item| !item.completed.load(Ordering::Acquire));
        list.push(p);
    }

    fn fail_all_pending(&self, vpci: Option<&VirtioPciDevice>, status: i32) -> usize {
        let items: Vec<Arc<PendingCompletion>> = {
            let mut list = self.pending_list.lock().unwrap();
            std::mem::take(&mut *list)
        };
        let err_resp = make_error_resp(status);
        let mut count = 0usize;
        for p in items {
            if let Some(v) = vpci {
                if p.complete_once(v, &err_resp) {
                    count += 1;
                }
            } else if !p.completed.swap(true, Ordering::AcqRel) {
                count += 1;
            }
        }
        count
    }

    /// Marks every mapped client completion page in this slot as removed so guest
    /// userspace threads polling BAR4 wake up immediately with `KMTL_ERR_DEV_REMOVED`.
    fn mark_comp_pages_removed(&self) {
        let pages: Vec<(u64, u32)> = {
            let mut map = self.tracked_comp_pages.lock().unwrap();
            map.drain().map(|(_, v)| v).collect()
        };
        let shm_size = self.shm.size();
        let base = self.shm.host_ptr();
        if base.is_null() {
            return;
        }
        for (worker_off, slot_count) in pages {
            if (worker_off & 3) != 0 {
                continue;
            }
            let n = slot_count.min(KMTL_MAX_COMP_SLOTS) as u64;
            let span = n.saturating_mul(KMTL_COMP_SLOT_BYTES);
            if worker_off > shm_size || span > shm_size - worker_off {
                continue;
            }
            for i in 0..n {
                let off = (worker_off + i * KMTL_COMP_SLOT_BYTES) as usize;
                unsafe {
                    let err_ptr = base.add(off + 16).cast::<i32>();
                    let gen_ptr = base.add(off + 20).cast::<u32>();
                    if !(err_ptr as usize).is_multiple_of(std::mem::align_of::<AtomicI32>())
                        || !(gen_ptr as usize).is_multiple_of(std::mem::align_of::<AtomicU32>())
                    {
                        break;
                    }
                    AtomicI32::from_ptr(err_ptr).store(KMTL_ERR_DEV_REMOVED, Ordering::Relaxed);
                    AtomicU32::from_ptr(gen_ptr).fetch_add(1, Ordering::Release);
                }
            }
        }
    }
}

impl Drop for SlotRuntime {
    fn drop(&mut self) {
        self.shutdown_flag.store(true, Ordering::Release);
        if let Ok(mut tx) = self.tx.lock() {
            drop(tx.take());
        }
        if let Ok(mut sock) = self.sock_shutdown.lock() {
            if let Some(s) = sock.take() {
                let _ = s.shutdown(Shutdown::Both);
            }
        }
        #[cfg(target_os = "linux")]
        if let Ok(mut child) = self.child.lock() {
            if let Some(mut c) = child.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
        if let Ok(mut worker) = self.worker.lock() {
            if let Some(h) = worker.take() {
                if h.thread().id() != thread::current().id() {
                    let _ = h.join();
                }
            }
        }
        if let Ok(mut watcher) = self.display_watcher.lock() {
            if let Some(h) = watcher.take() {
                if h.thread().id() != thread::current().id() {
                    let _ = h.join();
                }
            }
        }
        if let Ok(mut rs) = self.returned_sock.lock() {
            drop(rs.take());
        }
        if let Ok(mut sc) = self.shader_cache.lock() {
            drop(sc.take());
        }
    }
}

struct HotplugState {
    dev_config: [u8; KMTL_DEV_CFG_LEN],
    topology_epoch: u64,
    next_generation: u32,
    next_slice_id: u32,
    bar4: Bar4Aperture,
    rate_limiter: TokenBucket,
    slots: BTreeMap<u32, Arc<SlotRuntime>>,
    clients: HashMap<u32, ClientBinding>,
    prewarmed: Vec<PrewarmedWorker>,
    zeroize_passes: u64,
    zeroized_bytes: u64,
}

impl HotplugState {
    fn rebuild_dev_config(&mut self, max_slots: u32) {
        let active: u32 = self
            .slots
            .values()
            .filter(|s| {
                let st = s.state.load(Ordering::Acquire);
                st == KMTL_SLOT_STATE_ONLINE || st == KMTL_SLOT_STATE_REMOVAL_REQUESTED
            })
            .count() as u32;
        let primary = self
            .slots
            .values()
            .find(|s| s.state.load(Ordering::Acquire) == KMTL_SLOT_STATE_ONLINE)
            .or_else(|| {
                self.slots
                    .values()
                    .find(|s| s.state.load(Ordering::Acquire) == KMTL_SLOT_STATE_REMOVAL_REQUESTED)
            })
            .map(|s| s.dev_info.as_slice());
        self.dev_config = make_multi_device_config(
            primary,
            self.bar4.bar_size(),
            self.topology_epoch,
            active,
            max_slots,
        );
    }

    fn active_device_count(&self) -> u32 {
        self.slots
            .values()
            .filter(|s| {
                let st = s.state.load(Ordering::Acquire);
                st == KMTL_SLOT_STATE_ONLINE || st == KMTL_SLOT_STATE_REMOVAL_REQUESTED
            })
            .count() as u32
    }

    fn allocate_slot_id(&self, requested: Option<u32>, max_slots: u32) -> Result<u32, String> {
        if max_slots != 0 && max_slots != u32::MAX && self.slots.len() as u32 >= max_slots {
            return Err(format!(
                "ENOSPC: maximum GPU slots ({max_slots}) already attached"
            ));
        }
        if let Some(id) = requested {
            if self.slots.contains_key(&id) {
                return Err(format!("EEXIST: GPU slot {id} is already attached"));
            }
            return Ok(id);
        }
        let mut candidate = 0u32;
        while self.slots.contains_key(&candidate) {
            candidate = candidate
                .checked_add(1)
                .ok_or_else(|| "ENOSPC: no free GPU slot_id".to_string())?;
        }
        Ok(candidate)
    }

    fn allocate_slice_id(&mut self) -> u32 {
        loop {
            let id = self.next_slice_id;
            self.next_slice_id = self.next_slice_id.wrapping_add(1).max(1);
            if id != 0 && !self.slots.values().any(|s| s.slice_id == id) {
                return id;
            }
        }
    }

    fn resolve_slot_id(&self, req: &DetachRequest) -> Result<u32, String> {
        if let Some(id) = req.slot_id {
            if self.slots.contains_key(&id) {
                return Ok(id);
            }
            return Err(format!("ENOENT: GPU slot {id} is not attached"));
        }
        let Some(ref target) = req.target else {
            return Err("EINVAL: missing detach target".to_string());
        };
        let t = target.trim();
        if let Ok(id) = t.parse::<u32>() {
            if self.slots.contains_key(&id) {
                return Ok(id);
            }
        }
        if let Some(rest) = t
            .strip_prefix("gpu")
            .or_else(|| t.strip_prefix("slot"))
            .or_else(|| t.strip_prefix("metal"))
        {
            if let Ok(id) = rest.parse::<u32>() {
                if self.slots.contains_key(&id) {
                    return Ok(id);
                }
            }
        }
        let matches: Vec<u32> = self
            .slots
            .values()
            .filter(|s| s.spec == t || s.device_name == t)
            .map(|s| s.slot_id)
            .collect();
        match matches.len() {
            1 => Ok(matches[0]),
            0 => Err(format!("ENOENT: GPU '{t}' is not attached")),
            _ => Err(format!(
                "EINVAL: GPU target '{t}' matches multiple slots ({matches:?}); specify slot_id"
            )),
        }
    }
}

pub struct VirtioMetal {
    policy: HotplugPolicy,
    #[allow(dead_code)]
    bar_size: u64,
    worker_override: Option<(&'static str, PathBuf)>,
    trace_path: Option<PathBuf>,
    slice_mapper: Option<Arc<dyn Bar4SliceMapper>>,
    zeroizer: Mutex<Arc<dyn VramZeroizer>>,
    state: Mutex<HotplugState>,
    state_cv: Condvar,
    inflight_bytes: Arc<AtomicUsize>,
    vpci: Mutex<Option<Weak<VirtioPciDevice>>>,
    web_display: Mutex<Option<Arc<crate::web_display::WebDisplayServer>>>,
    kms_display: Mutex<Option<String>>,
}

#[cfg(target_os = "linux")]
struct SpawnedWorker {
    sock: UnixStream,
    shm: Arc<ShmBacking>,
    child: std::process::Child,
    dev_info: [u8; KMTL_DEV_INFO_LEN],
    device_name: String,
    shader_cache: Option<IsolatedShaderCacheDir>,
    display_channel: Option<(Arc<crate::web_display::DisplayMailbox>, RawFd)>,
}

impl VirtioMetal {
    pub fn new_dormant(
        bar_size: u64,
        policy: HotplugPolicy,
        slice_mapper: Option<Arc<dyn Bar4SliceMapper>>,
        worker_override: Option<(&'static str, PathBuf)>,
        trace_path: Option<PathBuf>,
    ) -> Result<Arc<Self>, String> {
        let mut effective_policy = policy;
        if !effective_policy.strict_isolation
            && std::env::var("KIDO_ISOLATION").is_ok_and(|v| {
                let trimmed = v.trim();
                trimmed.eq_ignore_ascii_case("strict") || trimmed.eq_ignore_ascii_case("tenant")
            })
        {
            effective_policy.strict_isolation = true;
        }
        if effective_policy.min_lease_floor < KMTL_MIN_LEASE_FLOOR {
            effective_policy.min_lease_floor = KMTL_MIN_LEASE_FLOOR;
        }
        if effective_policy.max_slots == 0 {
            effective_policy.max_slots = u32::MAX;
        }
        let bar4 = Bar4Aperture::new(bar_size)?;
        let dev_config = make_dormant_device_config(bar_size, 0, 0, effective_policy.max_slots);
        let rate_limiter = TokenBucket::new(effective_policy.rate_per_sec, effective_policy.rate_burst);
        Ok(Arc::new(Self {
            policy: effective_policy,
            bar_size,
            worker_override,
            trace_path,
            slice_mapper,
            zeroizer: Mutex::new(Arc::new(NoopVramZeroizer)),
            state: Mutex::new(HotplugState {
                dev_config,
                topology_epoch: 0,
                next_generation: 1,
                next_slice_id: 1,
                bar4,
                rate_limiter,
                slots: BTreeMap::new(),
                clients: HashMap::new(),
                prewarmed: Vec::new(),
                zeroize_passes: 0,
                zeroized_bytes: 0,
            }),
            state_cv: Condvar::new(),
            inflight_bytes: Arc::new(AtomicUsize::new(0)),
            vpci: Mutex::new(None),
            web_display: Mutex::new(None),
            kms_display: Mutex::new(None),
        }))
    }

    pub fn set_vpci(&self, vpci: &Arc<VirtioPciDevice>) {
        *self.vpci.lock().unwrap() = Some(Arc::downgrade(vpci));
    }

    #[allow(dead_code)]
    pub fn set_web_display(&self, srv: Arc<crate::web_display::WebDisplayServer>) {
        *self.web_display.lock().unwrap() = Some(srv);
    }

    #[allow(dead_code)]
    pub fn set_kms_display(&self, spec: String) {
        *self.kms_display.lock().unwrap() = Some(spec);
    }

    #[allow(dead_code)]
    pub fn set_zeroizer(&self, zeroizer: Arc<dyn VramZeroizer>) {
        *self.zeroizer.lock().unwrap() = zeroizer;
    }

    #[allow(dead_code)]
    pub fn bar_size(&self) -> u64 {
        self.bar_size
    }

    pub fn is_dormant(&self) -> bool {
        self.state.lock().unwrap().active_device_count() == 0
    }

    #[allow(dead_code)]
    pub fn active_device_count(&self) -> u32 {
        self.state.lock().unwrap().active_device_count()
    }

    pub fn topology_epoch(&self) -> u64 {
        self.state.lock().unwrap().topology_epoch
    }

    #[allow(dead_code)]
    pub fn zeroize_pass_count(&self) -> u64 {
        self.state.lock().unwrap().zeroize_passes
    }

    #[allow(dead_code)]
    pub fn total_zeroized_bytes(&self) -> u64 {
        self.state.lock().unwrap().zeroized_bytes
    }

    #[allow(dead_code)]
    pub fn prewarmed_count(&self) -> usize {
        self.state.lock().unwrap().prewarmed.len()
    }

    #[allow(dead_code)]
    pub fn list_slots(&self) -> Vec<SlotSummary> {
        let st = self.state.lock().unwrap();
        st.slots.values().map(|s| s.summary()).collect()
    }

    pub fn list_slots_json(&self) -> String {
        let st = self.state.lock().unwrap();
        let mut out = String::from("[");
        for (idx, slot) in st.slots.values().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str(&slot.summary_json());
        }
        out.push(']');
        out
    }

    fn notify_config_change(&self) {
        let vpci = self.vpci.lock().unwrap().as_ref().and_then(Weak::upgrade);
        if let Some(v) = vpci {
            v.notify_config_change();
        }
    }

    pub fn drain_prewarmed_pool(&self) {
        let workers = {
            let mut st = self.state.lock().unwrap();
            std::mem::take(&mut st.prewarmed)
        };
        drop(workers);
    }

    fn is_kido_vk_worker(worker_path: &Path) -> bool {
        worker_path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "kido-vk-worker" || n.starts_with("kido-vk-worker-"))
    }

    /// Returns conservative non-zero resource and timeout flags for `kido-vk-worker`
    /// instead of leaving its `0 = unlimited` defaults enabled.
    #[allow(dead_code)]
    pub(crate) fn worker_resource_limit_args(
        worker_path: &Path,
        shm_bytes: u64,
        drain_timeout: Option<Duration>,
    ) -> Vec<String> {
        const KMTL_CAP_TIMEOUT_MS: u64 = 3_600_000;
        if !Self::is_kido_vk_worker(worker_path) {
            return Vec::new();
        }
        let drain_ms: u64 = match drain_timeout.filter(|d| !d.is_zero()) {
            Some(d) => d.as_millis().clamp(1, KMTL_CAP_TIMEOUT_MS as u128) as u64,
            None => 30_000,
        };
        let max_shm = shm_bytes.max(64u64 << 20);
        vec![
            "--max-inflight-cmds".to_string(),
            "256".to_string(),
            "--max-clients".to_string(),
            "64".to_string(),
            "--max-shm-bytes".to_string(),
            max_shm.to_string(),
            "--max-buffers-per-client".to_string(),
            "4096".to_string(),
            "--max-libs-per-client".to_string(),
            "256".to_string(),
            "--max-fns-per-client".to_string(),
            "1024".to_string(),
            "--max-psos-per-client".to_string(),
            "512".to_string(),
            "--max-queues-per-client".to_string(),
            "32".to_string(),
            "--max-textures-per-client".to_string(),
            "1024".to_string(),
            "--max-samplers-per-client".to_string(),
            "256".to_string(),
            "--max-ds-per-client".to_string(),
            "256".to_string(),
            "--max-rpsos-per-client".to_string(),
            "256".to_string(),
            "--max-chunk-dispatches".to_string(),
            "1024".to_string(),
            "--max-chunk-workgroups".to_string(),
            "16777216".to_string(),
            "--gpu-drain-timeout".to_string(),
            drain_ms.to_string(),
            "--gpu-fence-timeout".to_string(),
            "15000".to_string(),
            "--gpu-compile-timeout".to_string(),
            "15000".to_string(),
        ]
    }

    #[cfg(target_os = "linux")]
    #[allow(clippy::too_many_arguments)]
    fn spawn_external_worker(
        worker_path: &Path,
        subspec: Option<&str>,
        shm_bytes: u64,
        handshake_timeout: Duration,
        drain_timeout: Option<Duration>,
        strict_isolation: bool,
        shader_cache_root: Option<&Path>,
        web_display: Option<&Arc<crate::web_display::WebDisplayServer>>,
        kms_display: Option<&str>,
    ) -> Result<SpawnedWorker, String> {
        let shm = ShmBacking::new_memfd(shm_bytes)?;
        Self::spawn_external_worker_with_shm(
            worker_path,
            subspec,
            shm,
            handshake_timeout,
            drain_timeout,
            strict_isolation,
            shader_cache_root,
            web_display,
            kms_display,
        )
    }

    #[cfg(target_os = "linux")]
    #[allow(clippy::too_many_arguments)]
    fn spawn_external_worker_with_shm(
        worker_path: &Path,
        subspec: Option<&str>,
        shm: Arc<ShmBacking>,
        handshake_timeout: Duration,
        drain_timeout: Option<Duration>,
        strict_isolation: bool,
        shader_cache_root: Option<&Path>,
        web_display: Option<&Arc<crate::web_display::WebDisplayServer>>,
        kms_display: Option<&str>,
    ) -> Result<SpawnedWorker, String> {
        use std::os::unix::io::FromRawFd;

        let shader_cache = if strict_isolation {
            Some(IsolatedShaderCacheDir::create(shader_cache_root)?)
        } else {
            None
        };

        let shm_bytes = shm.size();
        let shm_fd = shm.raw_fd();

        let mut sv = [-1i32; 2];
        if unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                0,
                sv.as_mut_ptr(),
            )
        } != 0
        {
            return Err(format!("socketpair failed: {}", io::Error::last_os_error()));
        }
        let parent_sock_fd = sv[0];
        let mut child_sock_fd = sv[1];
        if child_sock_fd < 3 {
            let moved = unsafe { libc::fcntl(child_sock_fd, libc::F_DUPFD_CLOEXEC, 3) };
            let err = io::Error::last_os_error();
            unsafe { libc::close(child_sock_fd) };
            if moved < 0 {
                unsafe { libc::close(parent_sock_fd) };
                return Err(format!("relocate worker socket fd failed: {err}"));
            }
            child_sock_fd = moved;
        }
        let shm_dup_fd = if shm_fd < 3 {
            let moved = unsafe { libc::fcntl(shm_fd, libc::F_DUPFD_CLOEXEC, 3) };
            if moved < 0 {
                let err = io::Error::last_os_error();
                unsafe {
                    libc::close(child_sock_fd);
                    libc::close(parent_sock_fd);
                }
                return Err(format!("relocate worker shm fd failed: {err}"));
            }
            Some(moved)
        } else {
            None
        };
        let shm_src_fd = shm_dup_fd.unwrap_or(shm_fd);

        let parent_pid = unsafe { libc::getpid() };
        let sock_fd_arg = child_sock_fd.to_string();
        let shm_fd_arg = shm_src_fd.to_string();
        let mut cmd = Command::new(worker_path);
        apply_gpu_worker_env(&mut cmd);
        cmd.stdin(Stdio::null());
        cmd.args([
            "--sock-fd",
            &sock_fd_arg,
            "--shm-fd",
            &shm_fd_arg,
            "--shm-bytes",
            &shm_bytes.to_string(),
        ]);
        let mut display_channel: Option<(Arc<crate::web_display::DisplayMailbox>, RawFd)> = None;
        let mut child_disp_frame_fd: Option<RawFd> = None;
        let mut child_disp_notify_fd: Option<RawFd> = None;
        if let Some(wd) = web_display {
            if Self::is_kido_vk_worker(worker_path) {
                let (dw, dh) = wd.default_size();
                let mb = Arc::new(crate::web_display::DisplayMailbox::create(
                    crate::web_display::DISP_MAILBOX_DEFAULT_SLOT_BYTES,
                    dw,
                    dh,
                )?);
                let (notify_r, notify_w) = crate::web_display::create_notify_pipe()?;
                let frame_fd = mb.raw_fd();
                cmd.args([
                    "--headless-display".to_string(),
                    "--display-size".to_string(),
                    format!("{dw}x{dh}"),
                    "--display-frame-fd".to_string(),
                    frame_fd.to_string(),
                    "--display-notify-fd".to_string(),
                    notify_w.to_string(),
                ]);
                child_disp_frame_fd = Some(frame_fd);
                child_disp_notify_fd = Some(notify_w);
                display_channel = Some((mb, notify_r));
            }
        }
        if let Some(kms_spec) = kms_display {
            if Self::is_kido_vk_worker(worker_path) {
                cmd.args(["--kms-display", kms_spec]);
            }
        }
        let limit_args = Self::worker_resource_limit_args(worker_path, shm_bytes, drain_timeout);
        if !limit_args.is_empty() {
            cmd.args(&limit_args);
        }
        if let Some(sub) = subspec.filter(|s| !s.is_empty()) {
            cmd.env("KIDO_GPU_SPEC", sub);
        }
        if let Some(ref cache) = shader_cache {
            cache.apply_to_command(&mut cmd);
        }
        unsafe {
            cmd.pre_exec(move || {
                let mut empty: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut empty);
                libc::pthread_sigmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut());
                libc::signal(libc::SIGPIPE, libc::SIG_DFL);
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::getppid() != parent_pid {
                    libc::_exit(1);
                }
                if child_sock_fd < 3 || shm_src_fd < 3 {
                    return Err(io::Error::from_raw_os_error(libc::EBADF));
                }
                // Mark all FDs >= 3 CLOEXEC first, then clear CLOEXEC only on the parent-held
                // socket, shm, and optional display descriptors. Avoiding dup2 onto hardcoded
                // FDs 3/4 guarantees Rust std's internal exec-error pipe cannot be overwritten.
                mark_gpu_worker_fds_cloexec_from(3);
                if libc::fcntl(child_sock_fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::fcntl(shm_src_fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                if let Some(df) = child_disp_frame_fd {
                    if df < 3 || libc::fcntl(df, libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                if let Some(dn) = child_disp_notify_fd {
                    if dn < 3 || libc::fcntl(dn, libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }

        let child_res = cmd.spawn();
        unsafe {
            libc::close(child_sock_fd);
            if let Some(df) = shm_dup_fd {
                libc::close(df);
            }
            if let Some(dn) = child_disp_notify_fd {
                libc::close(dn);
            }
        }
        let mut child = match child_res {
            Ok(c) => c,
            Err(e) => {
                unsafe {
                    libc::close(parent_sock_fd);
                    if let Some((_, notify_r)) = display_channel.take() {
                        libc::close(notify_r);
                    }
                }
                return Err(format!("spawn '{}': {e}", worker_path.display()));
            }
        };

        let mut parent_sock = unsafe { UnixStream::from_raw_fd(parent_sock_fd) };
        match handshake_worker_stream(&mut parent_sock, handshake_timeout) {
            Ok((dev_info, device_name)) => Ok(SpawnedWorker {
                sock: parent_sock,
                shm,
                child,
                dev_info,
                device_name,
                shader_cache,
                display_channel,
            }),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some((_, notify_r)) = display_channel.take() {
                    unsafe { libc::close(notify_r) };
                }
                drop(shader_cache);
                Err(e)
            }
        }
    }

    #[cfg(target_os = "linux")]
    pub fn attach_slot(self: &Arc<Self>, req: AttachRequest) -> Result<SlotSummary, String> {
        if self.policy.strict_isolation && !self.policy.allow_hardened_gpu {
            return Err(
                "EPERM: GPU attach is disabled under hardened isolation without explicit operator policy"
                    .to_string(),
            );
        }
        validate_worker_spec(&req.spec).map_err(|e| format!("EINVAL: {e}"))?;
        req.profile
            .validate_config()
            .map_err(|e| format!("EINVAL: {e}"))?;
        let explicit = self
            .worker_override
            .as_ref()
            .map(|(f, p)| (*f, p.as_path()));
        let (selection, subspec) = resolve_metal_worker_for_spec(&req.spec, explicit)?;
        let worker_path = selection.path().to_path_buf();
        let prewarm_key = if self.policy.strict_isolation {
            None
        } else {
            Some(format!(
                "{}:{}:{}",
                worker_path.display(),
                subspec.as_deref().unwrap_or(""),
                req.memory_bytes
            ))
        };

        let reused = if let Some(ref key) = prewarm_key {
            let mut st = self.state.lock().unwrap();
            if let Some(pos) = st.prewarmed.iter().position(|w| &w.key == key) {
                let mut w = st.prewarmed.remove(pos);
                if w.shm.as_ref().is_some_and(|s| s.restore_rw()) {
                    if let (Some(sock), Some(shm)) = (w.sock.take(), w.shm.take()) {
                        Some((
                            sock,
                            shm,
                            w.child.take(),
                            w.shader_cache.take(),
                            w.dev_info,
                            w.device_name.clone(),
                        ))
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        if let Some((sock, shm, child, shader_cache, dev_info, device_name)) = reused {
            return self.attach_slot_internal(
                req,
                sock,
                shm,
                child,
                shader_cache,
                None,
                Some((dev_info, device_name)),
                prewarm_key,
                true,
            );
        }

        let web_disp = self.web_display.lock().unwrap().clone();
        let kms_disp = self.kms_display.lock().unwrap().clone();
        let spawned = Self::spawn_external_worker(
            &worker_path,
            subspec.as_deref(),
            req.memory_bytes,
            req.timeout,
            self.policy.effective_drain_timeout(),
            self.policy.strict_isolation,
            self.policy.shader_cache_root.as_deref(),
            web_disp.as_ref(),
            kms_disp.as_deref(),
        )?;
        self.attach_slot_internal(
            req,
            spawned.sock,
            spawned.shm,
            Some(spawned.child),
            spawned.shader_cache,
            spawned.display_channel,
            Some((spawned.dev_info, spawned.device_name)),
            prewarm_key,
            true,
        )
    }

    /// Cross-platform attach entry point accepting an already-connected worker UnixStream and ShmBacking.
    #[allow(dead_code)]
    pub fn attach_slot_with_stream(
        self: &Arc<Self>,
        req: AttachRequest,
        sock: UnixStream,
        shm: Arc<ShmBacking>,
        allow_prewarm: bool,
    ) -> Result<SlotSummary, String> {
        let prewarm_key = if allow_prewarm && !self.policy.strict_isolation {
            Some(format!("stream:{}:{}", req.spec, shm.size()))
        } else {
            None
        };
        self.attach_slot_internal(
            req,
            sock,
            shm,
            #[cfg(target_os = "linux")]
            None,
            None,
            None,
            None,
            prewarm_key,
            true,
        )
    }

    /// Boot-time attach used for `--gpu` that does not consume a hotplug rate-limit token.
    #[cfg(target_os = "linux")]
    pub fn attach_initial_slot(self: &Arc<Self>, req: AttachRequest) -> Result<SlotSummary, String> {
        if self.policy.strict_isolation && !self.policy.allow_hardened_gpu {
            return Err(
                "EPERM: GPU attach is disabled under hardened isolation without explicit operator policy"
                    .to_string(),
            );
        }
        validate_worker_spec(&req.spec).map_err(|e| format!("EINVAL: {e}"))?;
        req.profile
            .validate_config()
            .map_err(|e| format!("EINVAL: {e}"))?;
        let explicit = self
            .worker_override
            .as_ref()
            .map(|(f, p)| (*f, p.as_path()));
        let (selection, subspec) = resolve_metal_worker_for_spec(&req.spec, explicit)?;
        let worker_path = selection.path().to_path_buf();
        let web_disp = self.web_display.lock().unwrap().clone();
        let kms_disp = self.kms_display.lock().unwrap().clone();
        let spawned = Self::spawn_external_worker(
            &worker_path,
            subspec.as_deref(),
            req.memory_bytes,
            req.timeout,
            self.policy.effective_drain_timeout(),
            self.policy.strict_isolation,
            self.policy.shader_cache_root.as_deref(),
            web_disp.as_ref(),
            kms_disp.as_deref(),
        )?;
        self.attach_slot_internal(
            req,
            spawned.sock,
            spawned.shm,
            Some(spawned.child),
            spawned.shader_cache,
            spawned.display_channel,
            Some((spawned.dev_info, spawned.device_name)),
            None,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn attach_slot_internal(
        self: &Arc<Self>,
        req: AttachRequest,
        mut sock: UnixStream,
        shm: Arc<ShmBacking>,
        #[cfg(target_os = "linux")] mut child: Option<std::process::Child>,
        shader_cache: Option<IsolatedShaderCacheDir>,
        mut display_channel: Option<(Arc<crate::web_display::DisplayMailbox>, RawFd)>,
        pre_handshaked: Option<([u8; KMTL_DEV_INFO_LEN], String)>,
        prewarm_key: Option<String>,
        consume_rate_token: bool,
    ) -> Result<SlotSummary, String> {
        if let Err(e) = req.profile.validate_config() {
            #[cfg(target_os = "linux")]
            if let Some(mut c) = child.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
            return Err(format!("EINVAL: {e}"));
        }
        let shm_size = shm.size();
        if shm_size == 0 || (shm_size & SHM_PAGE_MASK) != 0 {
            #[cfg(target_os = "linux")]
            if let Some(mut c) = child.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
            return Err(format!("EINVAL: invalid GPU SHM size {shm_size:#x}"));
        }

        // Check rate limiter and reserve slot + BAR4 slice before handshaking/mapping.
        let (slot_id, generation, slice_id, bar4_offset) = {
            let mut st = self.state.lock().unwrap();
            let now = Instant::now();
            if consume_rate_token && !st.rate_limiter.try_take(now) {
                #[cfg(target_os = "linux")]
                if let Some(mut c) = child.take() {
                    let _ = c.kill();
                    let _ = c.wait();
                }
                return Err("EBUSY: GPU hotplug rate limit exceeded".to_string());
            }
            let slot_id = match st.allocate_slot_id(req.slot_id, self.policy.max_slots) {
                Ok(id) => id,
                Err(e) => {
                    #[cfg(target_os = "linux")]
                    if let Some(mut c) = child.take() {
                        let _ = c.kill();
                        let _ = c.wait();
                    }
                    return Err(e);
                }
            };
            let Some(bar4_offset) = st.bar4.alloc(shm_size) else {
                #[cfg(target_os = "linux")]
                if let Some(mut c) = child.take() {
                    let _ = c.kill();
                    let _ = c.wait();
                }
                return Err(format!(
                    "ENOSPC: insufficient BAR4 aperture for {} MiB GPU slice",
                    shm_size >> 20
                ));
            };
            let generation = st.next_generation;
            st.next_generation = st.next_generation.wrapping_add(1).max(1);
            let slice_id = st.allocate_slice_id();
            (slot_id, generation, slice_id, bar4_offset)
        };

        let (mut dev_info, device_name) = match pre_handshaked {
            Some(v) => v,
            None => match handshake_worker_stream(&mut sock, req.timeout) {
                Ok(v) => v,
                Err(e) => {
                    let mut st = self.state.lock().unwrap();
                    st.bar4.free(bar4_offset, shm_size);
                    #[cfg(target_os = "linux")]
                    if let Some(mut c) = child.take() {
                        let _ = c.kill();
                        let _ = c.wait();
                    }
                    return Err(e);
                }
            },
        };

        // Ensure multi-device flag is advertised; expose KMTL_FEAT_DISPLAY when
        // either headless web display or direct KMS display is enabled and supported.
        let web_disp = self.web_display.lock().unwrap().clone();
        let kms_disp = self.kms_display.lock().unwrap().clone();
        let allow_display = web_disp.is_some() || kms_disp.is_some();
        let mut raw_dev_info = dev_info;
        let raw_flags = if allow_display {
            (read_u32_le(&raw_dev_info, 188) | KMTL_FEAT_MULTI_DEVICE) as u64
        } else {
            ((read_u32_le(&raw_dev_info, 188) | KMTL_FEAT_MULTI_DEVICE) & !KMTL_FEAT_DISPLAY) as u64
        };
        raw_dev_info[188..192].copy_from_slice(&(raw_flags as u32).to_le_bytes());
        let raw_family_mask = read_u64_le(&raw_dev_info, 160);
        if let Err(e) = req.profile.validate_hardware(raw_flags, raw_family_mask) {
            let mut st = self.state.lock().unwrap();
            st.bar4.free(bar4_offset, shm_size);
            if let Some((_, notify_r)) = display_channel.take() {
                unsafe { libc::close(notify_r) };
            }
            #[cfg(target_os = "linux")]
            if let Some(mut c) = child.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
            return Err(e);
        }
        let (effective_features, effective_family_mask) =
            req.profile
                .apply_with_display(raw_flags, raw_family_mask, allow_display);
        dev_info = raw_dev_info;
        dev_info[160..168].copy_from_slice(&effective_family_mask.to_le_bytes());
        dev_info[188..192].copy_from_slice(&(effective_features as u32).to_le_bytes());
        let dma_coherent = (effective_features as u32 & KMTL_FEAT_DMA_COHERENT) != 0;
        let private_vram_bytes = req
            .private_vram_bytes
            .unwrap_or_else(|| read_u64_le(&dev_info, 144).max(shm_size));

        // Map BAR4 shared slice into KVM if a slice mapper is attached.
        let dirty_sync = match self.slice_mapper {
            Some(ref mapper) => match mapper.map_slice(
                slice_id,
                bar4_offset,
                Arc::clone(&shm),
                dma_coherent,
            ) {
                Ok(ds) => ds,
                Err(e) => {
                    let mut st = self.state.lock().unwrap();
                    st.bar4.free(bar4_offset, shm_size);
                    #[cfg(target_os = "linux")]
                    if let Some(mut c) = child.take() {
                        let _ = c.kill();
                        let _ = c.wait();
                    }
                    return Err(e);
                }
            },
            None => None,
        };

        let _ = sock.set_read_timeout(None);
        let _ = sock.set_write_timeout(None);
        let sock_shutdown = sock.try_clone().ok();
        let tracer = self
            .trace_path
            .as_ref()
            .and_then(|p| MetalTracer::open(p, &device_name).ok());

        let (tx, rx) = mpsc::channel::<SlotJob>();
        let effective_lease = req.lease_min.max(self.policy.min_lease_floor);

        let slot = Arc::new(SlotRuntime {
            slot_id,
            generation,
            slice_id,
            spec: req.spec,
            device_name: device_name.clone(),
            raw_dev_info,
            dev_info,
            effective_features,
            effective_family_mask,
            bar4_offset,
            bar4_size: shm_size,
            private_vram_bytes,
            flags: req.flags | KMTL_SLOT_FLAG_REMOVABLE,
            dma_coherent,
            attached_at: Instant::now(),
            lease_min: effective_lease,
            state: AtomicU32::new(KMTL_SLOT_STATE_ONLINE),
            shutdown_flag: Arc::new(AtomicBool::new(false)),
            desired_reset_gen: Arc::new(AtomicU64::new(0)),
            reset_wake_pending: AtomicBool::new(false),
            inflight_rpcs: AtomicUsize::new(0),
            active_clients: AtomicUsize::new(0),
            shm,
            sock_shutdown: Mutex::new(sock_shutdown),
            returned_sock: Mutex::new(None),
            #[cfg(target_os = "linux")]
            child: Mutex::new(child),
            shader_cache: Mutex::new(shader_cache),
            tx: Mutex::new(Some(tx)),
            worker: Mutex::new(None),
            display_watcher: Mutex::new(None),
            worker_done: (Mutex::new(false), Condvar::new()),
            pending_list: Mutex::new(Vec::new()),
            tracked_buffers: Mutex::new(HashMap::new()),
            tracked_comp_pages: Mutex::new(HashMap::new()),
            prewarm_key,
        });

        let metal_weak = Arc::downgrade(self);
        let slot_for_thread = Arc::clone(&slot);
        let handle = thread::Builder::new()
            .name(format!("metal-slot-{slot_id}"))
            .spawn(move || {
                slot_worker_loop(metal_weak, slot_for_thread, sock, rx, dirty_sync, tracer);
            })
            .map_err(|e| {
                if let Some(ref mapper) = self.slice_mapper {
                    mapper.unmap_slice(slice_id);
                }
                let mut st = self.state.lock().unwrap();
                st.bar4.free(bar4_offset, shm_size);
                format!("spawn metal-slot-{slot_id} thread: {e}")
            })?;
        *slot.worker.lock().unwrap() = Some(handle);

        if let Some((mailbox, notify_r)) = display_channel.take() {
            if let Some(wd) = web_disp {
                if let Ok(wh) = crate::web_display::spawn_mailbox_watcher(
                    mailbox,
                    notify_r,
                    wd,
                    Arc::clone(&slot.shutdown_flag),
                ) {
                    *slot.display_watcher.lock().unwrap() = Some(wh);
                } else {
                    unsafe { libc::close(notify_r) };
                }
            } else {
                unsafe { libc::close(notify_r) };
            }
        }

        let summary = slot.summary();
        {
            let mut st = self.state.lock().unwrap();
            st.slots.insert(slot_id, slot);
            st.topology_epoch = st.topology_epoch.saturating_add(1);
            st.rebuild_dev_config(self.policy.max_slots);
        }
        self.notify_config_change();
        eprintln!(
            "kido-vmm: virtio-metal attached slot={} gen={} name='{}' bar4={:#x}+{:#x} private_vram={} MiB",
            slot_id,
            generation,
            device_name,
            bar4_offset,
            shm_size,
            private_vram_bytes >> 20
        );
        Ok(summary)
    }

    pub fn detach_slot(&self, req: DetachRequest) -> Result<DetachReport, String> {
        let now = Instant::now();
        let slot = {
            let mut st = self.state.lock().unwrap();
            if !st.rate_limiter.try_take(now) {
                return Err("EBUSY: GPU hotplug rate limit exceeded".to_string());
            }
            let slot_id = st.resolve_slot_id(&req)?;
            let slot = Arc::clone(st.slots.get(&slot_id).unwrap());
            let min_lease = slot.lease_min.max(self.policy.min_lease_floor);
            let held = now.duration_since(slot.attached_at);
            if held < min_lease {
                let rem_ms = min_lease.saturating_sub(held).as_millis().max(1);
                return Err(format!(
                    "EBUSY: GPU slot {slot_id} minimum lease floor ({} ms) not elapsed ({rem_ms} ms remaining)",
                    min_lease.as_millis()
                ));
            }
            let prev = slot.state.swap(KMTL_SLOT_STATE_REMOVAL_REQUESTED, Ordering::AcqRel);
            if prev == KMTL_SLOT_STATE_REMOVED {
                return Err(format!("ENOENT: GPU slot {slot_id} already removed"));
            }
            st.topology_epoch = st.topology_epoch.saturating_add(1);
            st.rebuild_dev_config(self.policy.max_slots);
            slot
        };

        // Notify guest of removal request (MTLDeviceRemovalRequestedNotification).
        self.notify_config_change();

        // First: Graceful drain wait up to timeout unless --force.
        if !req.force && !req.timeout.is_zero() {
            let deadline = Instant::now() + req.timeout;
            let mut st = self.state.lock().unwrap();
            while slot.active_clients.load(Ordering::Acquire) > 0
                || slot.inflight_rpcs.load(Ordering::Acquire) > 0
            {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    break;
                }
                let (guard, timeout_res) = self.state_cv.wait_timeout(st, rem).unwrap();
                st = guard;
                if timeout_res.timed_out() {
                    break;
                }
            }
        }

        let forced = req.force
            || slot.active_clients.load(Ordering::Acquire) > 0
            || slot.inflight_rpcs.load(Ordering::Acquire) > 0;

        // Second: Unconditional removal + tombstone clients + fail in-flight CBs with DEV_REMOVED.
        slot.state.store(KMTL_SLOT_STATE_REMOVED, Ordering::Release);
        slot.mark_comp_pages_removed();
        let (topology_epoch, active_devices) = {
            let mut st = self.state.lock().unwrap();
            for binding in st.clients.values_mut() {
                if binding.slot_id == slot.slot_id && binding.generation == slot.generation {
                    binding.removed = true;
                }
            }
            st.slots.remove(&slot.slot_id);
            st.topology_epoch = st.topology_epoch.saturating_add(1);
            st.rebuild_dev_config(self.policy.max_slots);
            (st.topology_epoch, st.active_device_count())
        };

        let vpci_opt = self.vpci.lock().unwrap().as_ref().and_then(Weak::upgrade);
        let failed_inflight = slot.fail_all_pending(vpci_opt.as_deref(), KMTL_ERR_DEV_REMOVED);

        // Stop slot worker thread without hanging if worker is stalled on a hung CB.
        slot.shutdown_flag.store(true, Ordering::Release);
        drop(slot.tx.lock().unwrap().take());

        if forced && slot.inflight_rpcs.load(Ordering::Acquire) > 0 {
            if let Some(s) = slot.sock_shutdown.lock().unwrap().take() {
                let _ = s.shutdown(Shutdown::Both);
            }
            #[cfg(target_os = "linux")]
            if let Some(mut c) = slot.child.lock().unwrap().take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }

        if let Some(h) = slot.worker.lock().unwrap().take() {
            let _ = h.join();
        }

        // Drain tracked_buffers strictly after slot_worker_loop has exited so any
        // in-flight CREATE_BUFFER completed during drain is included in VRAM zeroization.
        let tracked: Vec<(u32, u64, u64)> = {
            let mut map = slot.tracked_buffers.lock().unwrap();
            map.drain().map(|((cid, h), sz)| (cid, h, sz)).collect()
        };

        // Mandatory VRAM zeroization pass (GPU blit fill 0 + VMM_RESET + host SHM scrub).
        let mut live_sock = slot.returned_sock.lock().unwrap().take();
        let (gpu_blit_executed, blit_bytes, worker_clean_reset) = match live_sock.as_mut() {
            Some(sock) => run_worker_vram_zeroize_and_reset(sock, &tracked),
            None => (false, 0, false),
        };

        let mut total_zeroized = blit_bytes.max(slot.bar4_size);
        for &(_, _, sz) in &tracked {
            total_zeroized = total_zeroized.max(sz);
        }

        // Unmap KVM BAR4 slice BEFORE scrubbing/tearing down host SHM so guest cannot observe or dirty it.
        if let Some(ref mapper) = self.slice_mapper {
            mapper.unmap_slice(slot.slice_id);
        }

        // Scrub host SHM pages with zeros + MADV_DONTNEED + PROT_NONE.
        slot.shm.teardown_zero_and_protect();

        // Optionally stash clean scrubbed worker channel in prewarm pool for sub-ms re-attach.
        // Disabled in strict isolation mode so each attach runs with a fresh worker and private cache dir.
        let mut stashed_prewarm = false;
        if worker_clean_reset && !forced && !self.policy.strict_isolation {
            if let (Some(key), Some(sock)) = (slot.prewarm_key.clone(), live_sock.take()) {
                let mut st = self.state.lock().unwrap();
                if st.prewarmed.len() < self.policy.prewarm_pool_cap {
                    // Close the dup'd shutdown handle WITHOUT calling shutdown(SHUT_RDWR)
                    // so SlotRuntime::drop does not tear down the pooled socket.
                    drop(slot.sock_shutdown.lock().unwrap().take());
                    #[cfg(target_os = "linux")]
                    let child = slot.child.lock().unwrap().take();
                    let shader_cache = slot.shader_cache.lock().unwrap().take();
                    st.prewarmed.push(PrewarmedWorker {
                        key,
                        sock: Some(sock),
                        shm: Some(Arc::clone(&slot.shm)),
                        dev_info: slot.raw_dev_info,
                        device_name: slot.device_name.clone(),
                        #[cfg(target_os = "linux")]
                        child,
                        shader_cache,
                    });
                    stashed_prewarm = true;
                }
            }
        }
        if !stashed_prewarm {
            drop(live_sock);
            if let Some(s) = slot.sock_shutdown.lock().unwrap().take() {
                let _ = s.shutdown(Shutdown::Both);
            }
            #[cfg(target_os = "linux")]
            if let Some(mut c) = slot.child.lock().unwrap().take() {
                let _ = c.kill();
                let _ = c.wait();
            }
            drop(slot.shader_cache.lock().unwrap().take());
        }

        {
            let mut st = self.state.lock().unwrap();
            st.bar4.free(slot.bar4_offset, slot.bar4_size);
            st.zeroize_passes = st.zeroize_passes.saturating_add(1);
            st.zeroized_bytes = st.zeroized_bytes.saturating_add(total_zeroized);
        }

        let z_event = VramZeroizeEvent {
            slot_id: slot.slot_id,
            generation: slot.generation,
            buffer_count: tracked.len(),
            zeroized_bytes: total_zeroized,
            shm_bytes: slot.bar4_size,
            gpu_blit_executed,
        };
        let zeroizer = Arc::clone(&self.zeroizer.lock().unwrap());
        zeroizer.on_zeroize(&z_event);

        // Notify guest that device is gone (MTLDeviceWasRemovedNotification).
        self.notify_config_change();

        eprintln!(
            "kido-vmm: virtio-metal detached slot={} gen={} forced={} failed_inflight={} zeroized={} B gpu_blit={}",
            slot.slot_id,
            slot.generation,
            forced,
            failed_inflight,
            total_zeroized,
            gpu_blit_executed
        );

        Ok(DetachReport {
            slot_id: slot.slot_id,
            generation: slot.generation,
            forced,
            failed_inflight,
            zeroized_bytes: total_zeroized,
            gpu_blit_executed,
            topology_epoch,
            active_devices,
        })
    }

    pub fn handle_control_command(self: &Arc<Self>, line: &str) -> Result<String, String> {
        let trimmed = line.trim();
        if trimmed == "GPU_LS" {
            return Ok(self.list_slots_json());
        }
        if let Some(payload) = trimmed.strip_prefix("GPU_ATTACH") {
            if self.policy.strict_isolation && !self.policy.allow_hardened_gpu {
                return Err(
                    "EPERM: GPU_ATTACH is disabled under hardened isolation without explicit operator policy"
                        .to_string(),
                );
            }
            let req = parse_attach_request_json(payload.trim())?;
            validate_worker_spec(&req.spec)?;
            #[cfg(target_os = "linux")]
            {
                let summary = self.attach_slot(req)?;
                return Ok(format!(
                    "{{\"slot_id\":{},\"generation\":{},\"state\":{},\"spec\":{},\"name\":{},\"mode\":{},\"metal_api\":{},\"family\":{},\"features\":{},\"gpu_family_mask\":{},\"bar4_offset\":{},\"bar4_size\":{},\"private_vram_bytes\":{},\"topology_epoch\":{}}}",
                    summary.slot_id,
                    summary.generation,
                    json_escape(slot_state_name(summary.state)),
                    json_escape(&summary.spec),
                    json_escape(&summary.name),
                    json_escape(&summary.mode),
                    json_escape(&summary.metal_api),
                    json_escape(&summary.family),
                    summary.features,
                    summary.gpu_family_mask,
                    summary.bar4_offset,
                    summary.bar4_size,
                    summary.private_vram_bytes,
                    self.topology_epoch()
                ));
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = req;
                return Err("GPU_ATTACH via external worker requires Linux host".to_string());
            }
        }
        if let Some(payload) = trimmed.strip_prefix("GPU_DETACH") {
            let req = parse_detach_request_json(payload.trim())?;
            let rep = self.detach_slot(req)?;
            return Ok(format!(
                "{{\"slot_id\":{},\"generation\":{},\"forced\":{},\"failed_inflight\":{},\"zeroized_bytes\":{},\"gpu_blit_executed\":{},\"topology_epoch\":{},\"active_devices\":{}}}",
                rep.slot_id,
                rep.generation,
                if rep.forced { "true" } else { "false" },
                rep.failed_inflight,
                rep.zeroized_bytes,
                if rep.gpu_blit_executed { "true" } else { "false" },
                rep.topology_epoch,
                rep.active_devices
            ));
        }
        Err(format!("unknown GPU control command '{trimmed}'"))
    }

    /// Drains all in-flight VirtIO GPU RPCs on every active slot so guest RAM,
    /// VirtIO used rings, and vGIC IRQ lines are fully settled before VM capture.
    pub fn quiesce_for_snapshot(&self) -> Result<(), String> {
        let slots: Vec<Arc<SlotRuntime>> = {
            let st = self.state.lock().unwrap();
            st.slots
                .values()
                .filter(|s| {
                    let cur = s.state.load(Ordering::Acquire);
                    cur == KMTL_SLOT_STATE_ONLINE || cur == KMTL_SLOT_STATE_REMOVAL_REQUESTED
                })
                .cloned()
                .collect()
        };
        let deadline = self
            .policy
            .effective_drain_timeout()
            .and_then(|d| Instant::now().checked_add(d));
        for slot in slots {
            let tx = slot.tx.lock().unwrap().clone();
            let Some(tx) = tx else {
                continue;
            };
            let (reply_tx, reply_rx) = mpsc::sync_channel::<Result<(), String>>(1);
            tx.send(SlotJob::Quiesce { reply: reply_tx })
                .map_err(|_| format!("GPU slot {} worker thread stopped during quiesce", slot.slot_id))?;
            if let Some(dl) = deadline {
                let rem = dl.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return Err(format!(
                        "EBUSY: GPU slot {} quiesce drain timed out",
                        slot.slot_id
                    ));
                }
                match reply_rx.recv_timeout(rem) {
                    Ok(res) => res?,
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        return Err(format!(
                            "EBUSY: GPU slot {} quiesce drain timed out",
                            slot.slot_id
                        ));
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        return Err(format!(
                            "GPU slot {} worker thread disconnected during quiesce",
                            slot.slot_id
                        ));
                    }
                }
            } else {
                reply_rx
                    .recv()
                    .map_err(|e| format!("GPU slot {} quiesce failed: {e}", slot.slot_id))??;
            }
        }
        Ok(())
    }

    /// Serializes all active GPU slots into `metal-state.kmst` v1 and sparse
    /// `metal-bar4.shm` inside `dir`. Returns `Ok(false)` when dormant (writing
    /// no files so non-GPU snapshot fast paths stay unchanged).
    pub fn checkpoint_to_dir(&self, dir: &Path) -> Result<bool, String> {
        static CKPT_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

        let (slots, removed_clients, topology_epoch, next_generation, bar_size) = {
            let st = self.state.lock().unwrap();
            let active: Vec<Arc<SlotRuntime>> = st
                .slots
                .values()
                .filter(|s| {
                    let cur = s.state.load(Ordering::Acquire);
                    cur == KMTL_SLOT_STATE_ONLINE || cur == KMTL_SLOT_STATE_REMOVAL_REQUESTED
                })
                .cloned()
                .collect();
            if active.is_empty() {
                return Ok(false);
            }
            let removed: Vec<(u32, u32, u32)> = st
                .clients
                .iter()
                .filter(|(_, b)| b.removed)
                .map(|(&cid, b)| (cid, b.slot_id, b.generation))
                .collect();
            (
                active,
                removed,
                st.topology_epoch,
                st.next_generation,
                st.bar4.bar_size(),
            )
        };

        let drain_timeout_ms = self
            .policy
            .effective_drain_timeout()
            .map(|d| d.as_millis().clamp(1, (u64::MAX - 1) as u128) as u64)
            .unwrap_or(0);
        let mut temp_guard = TempFilesGuard::default();

        // 1. Dispatch checkpoints to every active worker in parallel so all
        // slots drain in-flight Vulkan work concurrently under the single
        // wall-clock drain_timeout_ms budget, flush GPU-dirty BAR4 buffers, and
        // publish final completion-page sequences before we snapshot BAR4 SHM.
        enum ScannedWorkerCkpt {
            File {
                file: File,
                secs: Vec<(u32, u32, u64, u64)>,
            },
            Bytes(Vec<u8>),
        }

        let mut pending_replies: Vec<(u32, mpsc::Receiver<Result<WorkerCkptOutput, String>>)> =
            Vec::with_capacity(slots.len());
        let mut dispatch_err: Option<String> = None;
        for slot in &slots {
            let seq = CKPT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let slot_tmp = dir.join(format!(
                ".kmst-slot-{}-{}-{seq}.tmp",
                slot.slot_id,
                std::process::id()
            ));
            let ckpt_file = match OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .mode(0o600)
                .open(&slot_tmp)
            {
                Ok(f) => f,
                Err(e) => {
                    dispatch_err = Some(format!("create '{}': {e}", slot_tmp.display()));
                    break;
                }
            };
            temp_guard.push(slot_tmp);

            let tx = match slot.tx.lock().unwrap().clone() {
                Some(tx) => tx,
                None => {
                    dispatch_err = Some(format!("GPU slot {} worker channel closed", slot.slot_id));
                    break;
                }
            };
            let allow_graphics = (slot.effective_features & KMTL_FEAT_GRAPHICS as u64) != 0;
            let (reply_tx, reply_rx) = mpsc::sync_channel::<Result<WorkerCkptOutput, String>>(1);
            if tx
                .send(SlotJob::Checkpoint {
                    slot_id: slot.slot_id,
                    slot_gen: slot.generation,
                    allow_graphics,
                    drain_timeout_ms,
                    ckpt_file,
                    reply: reply_tx,
                })
                .is_err()
            {
                dispatch_err = Some(format!(
                    "GPU slot {} worker stopped before checkpoint",
                    slot.slot_id
                ));
                break;
            }
            pending_replies.push((slot.slot_id, reply_rx));
        }

        // Always drain every dispatched reply before returning so no worker is
        // still writing to a temp file when TempFilesGuard unlinks it.
        let mut worker_ckpts: Vec<ScannedWorkerCkpt> = Vec::with_capacity(pending_replies.len());
        let mut max_next_handle = 1u64;
        let mut first_err = dispatch_err;
        for (slot_id, reply_rx) in pending_replies {
            let output = match reply_rx.recv() {
                Ok(Ok(out)) => out,
                Ok(Err(e)) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                    continue;
                }
                Err(_) => {
                    if first_err.is_none() {
                        first_err = Some(format!(
                            "GPU slot {slot_id} worker thread disconnected during checkpoint"
                        ));
                    }
                    continue;
                }
            };
            if first_err.is_some() {
                continue;
            }
            match output {
                WorkerCkptOutput::File(mut f) => match scan_kmst_file_sections(&mut f) {
                    Ok((whdr, secs)) => {
                        max_next_handle = max_next_handle.max(whdr.next_handle);
                        worker_ckpts.push(ScannedWorkerCkpt::File { file: f, secs });
                    }
                    Err(e) => first_err = Some(e),
                },
                WorkerCkptOutput::Bytes(blob) => match parse_kmst_sections(&blob) {
                    Ok((whdr, _)) => {
                        max_next_handle = max_next_handle.max(whdr.next_handle);
                        worker_ckpts.push(ScannedWorkerCkpt::Bytes(blob));
                    }
                    Err(e) => first_err = Some(e),
                },
            }
        }
        if let Some(e) = first_err {
            return Err(e);
        }

        // 2. Save sparse BAR4 backing image (zero pages remain holes).
        let bar4_path = dir.join(KMST_BAR4_FILE_NAME);
        let kmst_path = dir.join(KMST_FILE_NAME);
        let bar4_slices: Vec<(u64, Arc<ShmBacking>)> = slots
            .iter()
            .map(|s| (s.bar4_offset, Arc::clone(&s.shm)))
            .collect();
        if let Err(e) = write_bar4_sparse(&bar4_path, &bar4_slices) {
            let _ = std::fs::remove_file(&bar4_path);
            return Err(e);
        }

        // 3. Stream-merge metal-state.kmst v1 with KMST_SEC_SLOTS + worker sections
        // without buffering multi-GiB VRAM sections in memory.
        let merge_seq = CKPT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let kmst_tmp = dir.join(format!(
            ".{KMST_FILE_NAME}.{}.{merge_seq}.tmp",
            std::process::id()
        ));
        let merge_res: Result<(), String> = (|| {
            let mut out_file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .mode(0o600)
                .open(&kmst_tmp)
                .map_err(|e| format!("create '{}': {e}", kmst_tmp.display()))?;
            temp_guard.push(kmst_tmp.clone());

            // Reserve 64-byte header at offset 0; backfilled once section_count is final.
            out_file
                .write_all(&[0u8; KMST_HDR_LEN])
                .map_err(|e| format!("write KMST header placeholder: {e}"))?;

            let mut section_count = 0u32;

            let mut slots_payload = Vec::with_capacity(slots.len() * KMST_SLOT_REC_LEN);
            for slot in &slots {
                let rec = KmstSlotRec {
                    slot_id: slot.slot_id,
                    generation: slot.generation,
                    state: slot.state.load(Ordering::Acquire),
                    flags: slot.flags,
                    bar4_offset: slot.bar4_offset,
                    bar4_size: slot.bar4_size,
                    private_vram_bytes: slot.private_vram_bytes,
                    lease_min_ns: slot.lease_min.as_nanos().min(u64::MAX as u128) as u64,
                    effective_features: slot.effective_features,
                    effective_family_mask: slot.effective_family_mask,
                    spec: slot.spec.clone(),
                    info: slot.dev_info,
                };
                rec.encode(&mut slots_payload);
            }
            write_kmst_section_to_file(
                &mut out_file,
                KMST_SEC_SLOTS,
                slots.len() as u32,
                &slots_payload,
                &mut section_count,
            )?;

            if !removed_clients.is_empty() {
                let mut rem_payload = Vec::with_capacity(removed_clients.len() * 24);
                for (cid, sid, sgen) in &removed_clients {
                    rem_payload.extend_from_slice(&cid.to_le_bytes());
                    rem_payload.extend_from_slice(&sid.to_le_bytes());
                    rem_payload.extend_from_slice(&sgen.to_le_bytes());
                    rem_payload.extend_from_slice(&1u32.to_le_bytes()); // removed flag
                    rem_payload.extend_from_slice(&0u64.to_le_bytes()); // session token
                }
                write_kmst_section_to_file(
                    &mut out_file,
                    KMST_SEC_CLIENTS,
                    removed_clients.len() as u32,
                    &rem_payload,
                    &mut section_count,
                )?;
            }

            for ckpt in &mut worker_ckpts {
                match ckpt {
                    ScannedWorkerCkpt::File { file, secs } => {
                        for &(sec_type, count, data_off, payload_len) in secs.iter() {
                            if sec_type == KMST_SEC_SLOTS {
                                continue;
                            }
                            if (section_count as usize) >= KMST_MAX_SECTIONS {
                                return Err(
                                    "KMST checkpoint exceeded maximum section count".to_string()
                                );
                            }
                            write_kmst_section_hdr(&mut out_file, sec_type, count, payload_len)?;
                            file.seek(SeekFrom::Start(data_off))
                                .map_err(|e| format!("seek worker KMST section: {e}"))?;
                            stream_copy_exact(file, &mut out_file, payload_len)?;
                            section_count += 1;
                        }
                    }
                    ScannedWorkerCkpt::Bytes(blob) => {
                        let (_, secs) = parse_kmst_sections(blob)?;
                        for (sec_type, count, data) in secs {
                            if sec_type == KMST_SEC_SLOTS {
                                continue;
                            }
                            if (section_count as usize) >= KMST_MAX_SECTIONS {
                                return Err(
                                    "KMST checkpoint exceeded maximum section count".to_string()
                                );
                            }
                            write_kmst_section_to_file(
                                &mut out_file,
                                sec_type,
                                count,
                                data,
                                &mut section_count,
                            )?;
                        }
                    }
                }
            }

            let host_page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
            let hdr = KmstHeader {
                flags: 0,
                host_page_size: if host_page > 0 {
                    host_page as u32
                } else {
                    DARWIN_PAGE_SIZE
                },
                shm_limit_bytes: bar_size,
                next_handle: max_next_handle,
                next_session_tok: 0,
                topology_epoch,
                hotplug_next_gen: next_generation,
                hotplug_max_slots: self.policy.max_slots,
                section_count,
            };
            out_file
                .seek(SeekFrom::Start(0))
                .map_err(|e| format!("seek KMST header: {e}"))?;
            out_file
                .write_all(&hdr.encode())
                .map_err(|e| format!("write KMST header: {e}"))?;
            out_file
                .flush()
                .map_err(|e| format!("flush KMST file: {e}"))?;
            drop(out_file);

            std::fs::rename(&kmst_tmp, &kmst_path).map_err(|e| {
                format!(
                    "rename '{}' -> '{}': {e}",
                    kmst_tmp.display(),
                    kmst_path.display()
                )
            })?;
            temp_guard.disarm(&kmst_tmp);
            Ok(())
        })();

        if let Err(e) = merge_res {
            let _ = std::fs::remove_file(&bar4_path);
            let _ = std::fs::remove_file(&kmst_path);
            return Err(e);
        }
        drop(worker_ckpts);
        drop(temp_guard);
        Ok(true)
    }

    /// Restores GPU slots, sparse BAR4 SHM, and worker objects from `dir/metal-state.kmst`
    /// and `dir/metal-bar4.shm` using the configured Linux worker binary.
    #[cfg(target_os = "linux")]
    pub fn restore_from_snapshot_dir(self: &Arc<Self>, dir: &Path) -> Result<bool, String> {
        self.restore_from_snapshot_dir_with_factory(dir, |spec, bar4_size, load_fn| {
            let explicit = self
                .worker_override
                .as_ref()
                .map(|(f, p)| (*f, p.as_path()));
            let (selection, subspec) = resolve_metal_worker_for_spec(spec, explicit)?;
            let worker_path = selection.path().to_path_buf();
            let shm = ShmBacking::new_memfd(bar4_size)?;
            load_fn(&shm)?;
            let web_disp = self.web_display.lock().unwrap().clone();
            let kms_disp = self.kms_display.lock().unwrap().clone();
            let spawned = Self::spawn_external_worker_with_shm(
                &worker_path,
                subspec.as_deref(),
                shm,
                Duration::from_secs(10),
                self.policy.effective_drain_timeout(),
                self.policy.strict_isolation,
                self.policy.shader_cache_root.as_deref(),
                web_disp.as_ref(),
                kms_disp.as_deref(),
            )?;
            if let Some((_, notify_r)) = spawned.display_channel {
                unsafe { libc::close(notify_r) };
            }
            Ok(RestoredWorker {
                sock: Some(spawned.sock),
                shm: Some(spawned.shm),
                child: Some(spawned.child),
                shader_cache: spawned.shader_cache,
                raw_dev_info: spawned.dev_info,
                device_name: spawned.device_name,
            })
        })
    }

    /// Cross-platform restore engine accepting a worker factory closure (used directly
    /// on Linux via `restore_from_snapshot_dir` and in unit tests with mock workers).
    pub(crate) fn restore_from_snapshot_dir_with_factory<F>(
        self: &Arc<Self>,
        dir: &Path,
        mut make_worker: F,
    ) -> Result<bool, String>
    where
        F: FnMut(
            &str,
            u64,
            &mut dyn FnMut(&ShmBacking) -> Result<(), String>,
        ) -> Result<RestoredWorker, String>,
    {
        let kmst_path = dir.join(KMST_FILE_NAME);
        if !kmst_path.exists() {
            return Ok(false);
        }
        if self.policy.strict_isolation && !self.policy.allow_hardened_gpu {
            return Err(
                "EPERM: GPU snapshot restore is disabled under hardened isolation without explicit operator policy"
                    .to_string(),
            );
        }
        if !self.is_dormant() {
            return Err("cannot restore GPU checkpoint into non-dormant VirtioMetal".to_string());
        }

        let mut kmst_file = open_regular_readonly(&kmst_path)?;
        let parsed = parse_kmst_meta_from_file(&mut kmst_file)?;

        let bar4_path = dir.join(KMST_BAR4_FILE_NAME);
        let bar4_file = open_regular_readonly(&bar4_path)?;
        let bar4_file_len = bar4_file
            .metadata()
            .map_err(|e| format!("stat '{}': {e}", bar4_path.display()))?
            .len();

        let hdr = parsed.hdr;
        let kmst_file_len = parsed.file_len;
        let slot_recs = parsed.slots;
        let client_recs = parsed.clients;
        let buf_recs = parsed.buffers;

        if slot_recs.is_empty() {
            return Ok(false);
        }
        if self.policy.max_slots != 0
            && self.policy.max_slots != u32::MAX
            && slot_recs.len() as u32 > self.policy.max_slots
        {
            return Err(format!(
                "GPU checkpoint has {} slots, exceeding max_slots {}",
                slot_recs.len(),
                self.policy.max_slots
            ));
        }

        {
            let mut st = self.state.lock().unwrap();
            st.topology_epoch = hdr.topology_epoch;
            st.next_generation = hdr.hotplug_next_gen.max(1);
        }

        let mut legacy_kmst_bytes: Option<Vec<u8>> = None;

        let res: Result<(), String> = (|| {
            for rec in &slot_recs {
                if rec.state != KMTL_SLOT_STATE_ONLINE
                    && rec.state != KMTL_SLOT_STATE_REMOVAL_REQUESTED
                {
                    continue;
                }
                let slice_id = {
                    let mut st = self.state.lock().unwrap();
                    if st.slots.contains_key(&rec.slot_id) {
                        return Err(format!(
                            "duplicate GPU slot {} in KMST checkpoint",
                            rec.slot_id
                        ));
                    }
                    if !st.bar4.reserve(rec.bar4_offset, rec.bar4_size) {
                        return Err(format!(
                            "cannot reserve BAR4 slice [{:#x}, +{:#x}) for restored GPU slot {}",
                            rec.bar4_offset, rec.bar4_size, rec.slot_id
                        ));
                    }
                    st.next_generation = st.next_generation.max(rec.generation.wrapping_add(1)).max(1);
                    st.allocate_slice_id()
                };

                let mut load_bar4 = |shm: &ShmBacking| -> Result<(), String> {
                    load_bar4_sparse(&bar4_file, bar4_file_len, rec.bar4_offset, shm)
                };
                let mut rw = match make_worker(&rec.spec, rec.bar4_size, &mut load_bar4) {
                    Ok(w) => w,
                    Err(e) => {
                        let mut st = self.state.lock().unwrap();
                        st.bar4.free(rec.bar4_offset, rec.bar4_size);
                        return Err(e);
                    }
                };

                if let Err(e) = kmst_file.seek(SeekFrom::Start(0)) {
                    rw.terminate();
                    let mut st = self.state.lock().unwrap();
                    st.bar4.free(rec.bar4_offset, rec.bar4_size);
                    return Err(format!("seek '{}': {e}", kmst_path.display()));
                }

                let mut rst_req = [0u8; KMTL_REQ_HDR_LEN];
                rst_req[0..4].copy_from_slice(&KMTL_MAGIC.to_le_bytes());
                rst_req[4..8].copy_from_slice(&KMTL_PROTO_VERSION.to_le_bytes());
                rst_req[24..32].copy_from_slice(&(rec.slot_id as u64).to_le_bytes());
                rst_req[32..40].copy_from_slice(&kmst_file_len.to_le_bytes());
                let restore_timeout = Some(Duration::from_secs(300));
                let _ = rw.sock_mut().set_read_timeout(restore_timeout);
                let _ = rw.sock_mut().set_write_timeout(restore_timeout);
                let fd_res = exchange_frame_with_fd(
                    rw.sock_mut(),
                    KMTL_FRAME_RESTORE_FD,
                    &rst_req,
                    kmst_file.as_raw_fd(),
                    1024,
                );
                let (mut resp_hdr, mut extra) = match fd_res {
                    Ok(v) => v,
                    Err(e) => {
                        rw.terminate();
                        let mut st = self.state.lock().unwrap();
                        st.bar4.free(rec.bar4_offset, rec.bar4_size);
                        return Err(format!(
                            "GPU slot {} restore RPC I/O error: {e}",
                            rec.slot_id
                        ));
                    }
                };
                let mut status = i32::from_le_bytes(resp_hdr[0..4].try_into().unwrap());
                if is_legacy_fd_frame_unsupported(status, &extra) {
                    // Legacy worker fallback (KMTL_FRAME_RESTORE = 4).
                    if kmst_file_len > KMST_MAX_BLOB_BYTES as u64 {
                        rw.terminate();
                        let mut st = self.state.lock().unwrap();
                        st.bar4.free(rec.bar4_offset, rec.bar4_size);
                        return Err(format!(
                            "GPU slot {} worker lacks KMTL_FRAME_RESTORE_FD for {kmst_file_len}-byte checkpoint",
                            rec.slot_id
                        ));
                    }
                    let blob = match legacy_kmst_bytes.as_ref() {
                        Some(b) => b,
                        None => {
                            let mut buf = vec![0u8; kmst_file_len as usize];
                            if let Err(e) = kmst_file
                                .seek(SeekFrom::Start(0))
                                .and_then(|_| kmst_file.read_exact(&mut buf))
                            {
                                rw.terminate();
                                let mut st = self.state.lock().unwrap();
                                st.bar4.free(rec.bar4_offset, rec.bar4_size);
                                return Err(format!("read '{}': {e}", kmst_path.display()));
                            }
                            legacy_kmst_bytes = Some(buf);
                            legacy_kmst_bytes.as_ref().unwrap()
                        }
                    };
                    let mut legacy_req = rst_req;
                    legacy_req[32..40].fill(0);
                    match exchange_blob_frame(
                        rw.sock_mut(),
                        KMTL_FRAME_RESTORE,
                        &legacy_req,
                        blob,
                        1024,
                    ) {
                        Ok((rh, ex)) => {
                            resp_hdr = rh;
                            extra = ex;
                            status = i32::from_le_bytes(resp_hdr[0..4].try_into().unwrap());
                        }
                        Err(e) => {
                            rw.terminate();
                            let mut st = self.state.lock().unwrap();
                            st.bar4.free(rec.bar4_offset, rec.bar4_size);
                            return Err(format!(
                                "GPU slot {} legacy restore RPC I/O error: {e}",
                                rec.slot_id
                            ));
                        }
                    }
                }
                if status != 0 {
                    rw.terminate();
                    let mut st = self.state.lock().unwrap();
                    st.bar4.free(rec.bar4_offset, rec.bar4_size);
                    let msg = String::from_utf8_lossy(&extra);
                    return Err(format!(
                        "GPU slot {} worker restore failed (status={status}): {msg}",
                        rec.slot_id
                    ));
                }

                let live_dma_coherent =
                    (read_u32_le(&rw.raw_dev_info, INFO_OFF_FLAGS) & KMTL_FEAT_DMA_COHERENT) != 0;
                let rw_shm = rw
                    .shm
                    .as_ref()
                    .expect("RestoredWorker shm missing before consume");
                let dirty_sync = match self.slice_mapper {
                    Some(ref mapper) => match mapper.map_slice(
                        slice_id,
                        rec.bar4_offset,
                        Arc::clone(rw_shm),
                        live_dma_coherent,
                    ) {
                        Ok(ds) => ds,
                        Err(e) => {
                            rw.terminate();
                            let mut st = self.state.lock().unwrap();
                            st.bar4.free(rec.bar4_offset, rec.bar4_size);
                            return Err(e);
                        }
                    },
                    None => None,
                };

                let sock = rw
                    .sock
                    .take()
                    .expect("RestoredWorker sock missing before consume");
                let shm = rw
                    .shm
                    .take()
                    .expect("RestoredWorker shm missing before consume");
                #[cfg(target_os = "linux")]
                let child = rw.child.take();
                let shader_cache = rw.shader_cache.take();
                let sock_shutdown = sock.try_clone().ok();
                let tracer = self
                    .trace_path
                    .as_ref()
                    .and_then(|p| MetalTracer::open(p, &rw.device_name).ok());
                let (tx, rx) = mpsc::channel::<SlotJob>();

                let mut tracked_buffers = HashMap::new();
                for &(sid, cid, handle, alloc_size) in &buf_recs {
                    if sid == rec.slot_id {
                        tracked_buffers.insert((cid, handle), alloc_size);
                    }
                }
                let mut tracked_comp_pages = HashMap::new();
                let mut live_client_count = 0usize;
                for c in &client_recs {
                    if !c.removed && c.slot_id == rec.slot_id {
                        live_client_count += 1;
                        if let Some((comp_off, comp_cnt)) = c.comp_page {
                            tracked_comp_pages.insert(c.client_id, (comp_off, comp_cnt));
                        }
                    }
                }

                let slot = Arc::new(SlotRuntime {
                    slot_id: rec.slot_id,
                    generation: rec.generation,
                    slice_id,
                    spec: rec.spec.clone(),
                    device_name: rw.device_name.clone(),
                    raw_dev_info: rw.raw_dev_info,
                    dev_info: rec.info,
                    effective_features: rec.effective_features,
                    effective_family_mask: rec.effective_family_mask,
                    bar4_offset: rec.bar4_offset,
                    bar4_size: rec.bar4_size,
                    private_vram_bytes: rec.private_vram_bytes,
                    flags: rec.flags,
                    dma_coherent: live_dma_coherent,
                    attached_at: Instant::now(),
                    lease_min: Duration::from_nanos(rec.lease_min_ns).max(self.policy.min_lease_floor),
                    state: AtomicU32::new(rec.state),
                    shutdown_flag: Arc::new(AtomicBool::new(false)),
                    desired_reset_gen: Arc::new(AtomicU64::new(0)),
                    reset_wake_pending: AtomicBool::new(false),
                    inflight_rpcs: AtomicUsize::new(0),
                    active_clients: AtomicUsize::new(live_client_count),
                    shm,
                    sock_shutdown: Mutex::new(sock_shutdown),
                    returned_sock: Mutex::new(None),
                    #[cfg(target_os = "linux")]
                    child: Mutex::new(child),
                    shader_cache: Mutex::new(shader_cache),
                    tx: Mutex::new(Some(tx)),
                    worker: Mutex::new(None),
                    display_watcher: Mutex::new(None),
                    worker_done: (Mutex::new(false), Condvar::new()),
                    pending_list: Mutex::new(Vec::new()),
                    tracked_buffers: Mutex::new(tracked_buffers),
                    tracked_comp_pages: Mutex::new(tracked_comp_pages),
                    prewarm_key: None,
                });

                let metal_weak = Arc::downgrade(self);
                let slot_for_thread = Arc::clone(&slot);
                let handle = thread::Builder::new()
                    .name(format!("kido-metal-s{}", rec.slot_id))
                    .spawn(move || {
                        slot_worker_loop(metal_weak, slot_for_thread, sock, rx, dirty_sync, tracer)
                    })
                    .map_err(|e| {
                        if let Some(ref mapper) = self.slice_mapper {
                            mapper.unmap_slice(slice_id);
                        }
                        let mut st = self.state.lock().unwrap();
                        st.bar4.free(rec.bar4_offset, rec.bar4_size);
                        format!("spawn restored GPU slot {} worker thread: {e}", rec.slot_id)
                    })?;
                *slot.worker.lock().unwrap() = Some(handle);

                let mut st = self.state.lock().unwrap();
                st.slots.insert(rec.slot_id, slot);
                for c in &client_recs {
                    if !c.removed && c.slot_id == rec.slot_id {
                        st.clients.insert(
                            c.client_id,
                            ClientBinding {
                                slot_id: rec.slot_id,
                                generation: rec.generation,
                                removed: false,
                            },
                        );
                    }
                }
            }

            let mut st = self.state.lock().unwrap();
            for c in &client_recs {
                if c.removed {
                    st.clients.entry(c.client_id).or_insert(ClientBinding {
                        slot_id: c.slot_id,
                        generation: c.generation,
                        removed: true,
                    });
                }
            }
            st.rebuild_dev_config(self.policy.max_slots);
            Ok(())
        })();

        if let Err(e) = res {
            self.shutdown();
            return Err(e);
        }
        Ok(true)
    }

    pub fn shutdown(&self) {
        self.drain_prewarmed_pool();
        let slots: Vec<Arc<SlotRuntime>> = {
            let mut st = self.state.lock().unwrap();
            let list: Vec<Arc<SlotRuntime>> = st.slots.values().cloned().collect();
            st.slots.clear();
            st.clients.clear();
            st.rebuild_dev_config(self.policy.max_slots);
            list
        };
        let vpci_opt = self.vpci.lock().unwrap().as_ref().and_then(Weak::upgrade);
        let strict_total_deadline = if self.policy.strict_isolation {
            let budget = self
                .policy
                .shutdown_zeroize_timeout
                .max(Duration::from_millis(50));
            Some(Instant::now() + budget)
        } else {
            None
        };
        for slot in slots {
            slot.state.store(KMTL_SLOT_STATE_REMOVED, Ordering::Release);
            slot.mark_comp_pages_removed();
            slot.shutdown_flag.store(true, Ordering::Release);
            let _ = slot.fail_all_pending(vpci_opt.as_deref(), KMTL_ERR_DEV_REMOVED);
            drop(slot.tx.lock().unwrap().take());

            let mut tracked: Vec<(u32, u64, u64)> = Vec::new();
            let mut strict_gpu_blit = false;
            let mut strict_blit_bytes = 0u64;
            if let Some(deadline) = strict_total_deadline {
                let rem_total = deadline.saturating_duration_since(Instant::now());
                let join_wait = (rem_total / 2).min(Duration::from_millis(500));
                let worker_exited = if rem_total.is_zero() {
                    *slot.worker_done.0.lock().unwrap()
                } else {
                    let (lock, cv) = &slot.worker_done;
                    let mut done = lock.lock().unwrap();
                    let join_deadline = Instant::now() + join_wait;
                    while !*done {
                        let rem = join_deadline.saturating_duration_since(Instant::now());
                        if rem.is_zero() {
                            break;
                        }
                        let (guard, res) = cv.wait_timeout(done, rem).unwrap();
                        done = guard;
                        if res.timed_out() {
                            break;
                        }
                    }
                    *done
                };

                if worker_exited {
                    if let Some(h) = slot.worker.lock().unwrap().take() {
                        let _ = h.join();
                    }
                    // Drain tracked_buffers strictly after slot_worker_loop has exited so any
                    // in-flight CREATE_BUFFER completed during drain is included in zeroization.
                    {
                        let mut map = slot.tracked_buffers.lock().unwrap();
                        tracked.extend(map.drain().map(|((cid, h), sz)| (cid, h, sz)));
                    }
                    let mut live_sock = slot.returned_sock.lock().unwrap().take();
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if let Some(sock) = live_sock.as_mut() {
                        if !rem.is_zero() {
                            let (blit_ok, blit_b, _clean_reset) =
                                run_worker_vram_zeroize_and_reset_bounded(sock, &tracked, rem);
                            strict_gpu_blit = blit_ok;
                            strict_blit_bytes = blit_b;
                        }
                    }
                    drop(live_sock);
                }
            }

            if let Some(s) = slot.sock_shutdown.lock().unwrap().take() {
                let _ = s.shutdown(Shutdown::Both);
            }
            #[cfg(target_os = "linux")]
            if let Some(mut child) = slot.child.lock().unwrap().take() {
                let _ = child.kill();
                let _ = child.wait();
            }
            if let Some(h) = slot.worker.lock().unwrap().take() {
                let _ = h.join();
            }
            {
                let mut map = slot.tracked_buffers.lock().unwrap();
                tracked.extend(map.drain().map(|((cid, h), sz)| (cid, h, sz)));
            }
            drop(slot.returned_sock.lock().unwrap().take());
            if let Some(ref mapper) = self.slice_mapper {
                mapper.unmap_slice(slot.slice_id);
            }
            slot.shm.teardown_zero_and_protect();
            drop(slot.shader_cache.lock().unwrap().take());

            if self.policy.strict_isolation {
                let mut total_zeroized = strict_blit_bytes.max(slot.bar4_size);
                for &(_, _, sz) in &tracked {
                    total_zeroized = total_zeroized.max(sz);
                }
                {
                    let mut st = self.state.lock().unwrap();
                    st.zeroize_passes = st.zeroize_passes.saturating_add(1);
                    st.zeroized_bytes = st.zeroized_bytes.saturating_add(total_zeroized);
                    st.bar4.free(slot.bar4_offset, slot.bar4_size);
                }
                let z_event = VramZeroizeEvent {
                    slot_id: slot.slot_id,
                    generation: slot.generation,
                    buffer_count: tracked.len(),
                    zeroized_bytes: total_zeroized,
                    shm_bytes: slot.bar4_size,
                    gpu_blit_executed: strict_gpu_blit,
                };
                let zeroizer = Arc::clone(&self.zeroizer.lock().unwrap());
                zeroizer.on_zeroize(&z_event);
            } else {
                let mut st = self.state.lock().unwrap();
                st.bar4.free(slot.bar4_offset, slot.bar4_size);
            }
        }
    }
}

impl Drop for VirtioMetal {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub(crate) struct RestoredWorker {
    pub(crate) sock: Option<UnixStream>,
    pub(crate) shm: Option<Arc<ShmBacking>>,
    #[cfg(target_os = "linux")]
    pub(crate) child: Option<std::process::Child>,
    pub(crate) shader_cache: Option<IsolatedShaderCacheDir>,
    pub(crate) raw_dev_info: [u8; KMTL_DEV_INFO_LEN],
    pub(crate) device_name: String,
}

impl RestoredWorker {
    fn sock_mut(&mut self) -> &mut UnixStream {
        self.sock
            .as_mut()
            .expect("RestoredWorker sock missing before consume")
    }

    fn terminate(&mut self) {
        if let Some(s) = self.sock.take() {
            let _ = s.shutdown(Shutdown::Both);
        }
        #[cfg(target_os = "linux")]
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        drop(self.shader_cache.take());
    }
}

impl Drop for RestoredWorker {
    fn drop(&mut self) {
        self.terminate();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct KmstHeader {
    flags: u32,
    host_page_size: u32,
    shm_limit_bytes: u64,
    next_handle: u64,
    next_session_tok: u64,
    topology_epoch: u64,
    hotplug_next_gen: u32,
    hotplug_max_slots: u32,
    section_count: u32,
}

impl KmstHeader {
    fn encode(&self) -> [u8; KMST_HDR_LEN] {
        let mut out = [0u8; KMST_HDR_LEN];
        out[0..4].copy_from_slice(&KMST_MAGIC.to_le_bytes());
        out[4..8].copy_from_slice(&KMST_VERSION.to_le_bytes());
        out[8..12].copy_from_slice(&self.flags.to_le_bytes());
        out[12..16].copy_from_slice(&self.host_page_size.to_le_bytes());
        out[16..24].copy_from_slice(&self.shm_limit_bytes.to_le_bytes());
        out[24..32].copy_from_slice(&self.next_handle.to_le_bytes());
        out[32..40].copy_from_slice(&self.next_session_tok.to_le_bytes());
        out[40..48].copy_from_slice(&self.topology_epoch.to_le_bytes());
        out[48..52].copy_from_slice(&self.hotplug_next_gen.to_le_bytes());
        out[52..56].copy_from_slice(&self.hotplug_max_slots.to_le_bytes());
        out[56..60].copy_from_slice(&self.section_count.to_le_bytes());
        out
    }

    fn decode(buf: &[u8]) -> Result<Self, String> {
        if buf.len() < KMST_HDR_LEN {
            return Err(format!("truncated KMST header ({} bytes)", buf.len()));
        }
        let magic = read_u32_le(buf, 0);
        if magic != KMST_MAGIC {
            return Err(format!("invalid KMST magic {magic:#x}"));
        }
        let version = read_u32_le(buf, 4);
        if version != KMST_VERSION {
            return Err(format!("unsupported KMST version {version}"));
        }
        let section_count = read_u32_le(buf, 56);
        if (section_count as usize) > KMST_MAX_SECTIONS {
            return Err(format!("KMST section count {section_count} exceeds limit"));
        }
        Ok(Self {
            flags: read_u32_le(buf, 8),
            host_page_size: read_u32_le(buf, 12),
            shm_limit_bytes: read_u64_le(buf, 16),
            next_handle: read_u64_le(buf, 24),
            next_session_tok: read_u64_le(buf, 32),
            topology_epoch: read_u64_le(buf, 40),
            hotplug_next_gen: read_u32_le(buf, 48),
            hotplug_max_slots: read_u32_le(buf, 52),
            section_count,
        })
    }
}

#[derive(Debug, Clone)]
struct KmstSlotRec {
    slot_id: u32,
    generation: u32,
    state: u32,
    flags: u32,
    bar4_offset: u64,
    bar4_size: u64,
    private_vram_bytes: u64,
    lease_min_ns: u64,
    effective_features: u64,
    effective_family_mask: u64,
    spec: String,
    info: [u8; KMTL_DEV_INFO_LEN],
}

impl KmstSlotRec {
    fn encode(&self, out: &mut Vec<u8>) {
        let mut rec = [0u8; KMST_SLOT_REC_LEN];
        rec[0..4].copy_from_slice(&self.slot_id.to_le_bytes());
        rec[4..8].copy_from_slice(&self.generation.to_le_bytes());
        rec[8..12].copy_from_slice(&self.state.to_le_bytes());
        rec[12..16].copy_from_slice(&self.flags.to_le_bytes());
        rec[16..24].copy_from_slice(&self.bar4_offset.to_le_bytes());
        rec[24..32].copy_from_slice(&self.bar4_size.to_le_bytes());
        rec[32..40].copy_from_slice(&self.private_vram_bytes.to_le_bytes());
        rec[40..48].copy_from_slice(&self.lease_min_ns.to_le_bytes());
        rec[48..56].copy_from_slice(&self.effective_features.to_le_bytes());
        rec[56..64].copy_from_slice(&self.effective_family_mask.to_le_bytes());
        let sb = self.spec.as_bytes();
        let copy_len = sb.len().min(127);
        rec[64..64 + copy_len].copy_from_slice(&sb[..copy_len]);
        rec[192..192 + KMTL_DEV_INFO_LEN].copy_from_slice(&self.info);
        out.extend_from_slice(&rec);
    }

    fn decode(rec: &[u8]) -> Result<Self, String> {
        if rec.len() != KMST_SLOT_REC_LEN {
            return Err("invalid KMST slot record length".to_string());
        }
        let spec_raw = &rec[64..192];
        let spec_end = spec_raw.iter().position(|&b| b == 0).unwrap_or(spec_raw.len());
        let spec_str = std::str::from_utf8(&spec_raw[..spec_end])
            .map_err(|_| "invalid non-UTF-8 GPU worker spec in KMST slot record".to_string())?;
        validate_worker_spec(spec_str)?;
        let spec = spec_str.to_string();
        let mut info = [0u8; KMTL_DEV_INFO_LEN];
        info.copy_from_slice(&rec[192..192 + KMTL_DEV_INFO_LEN]);
        Ok(Self {
            slot_id: read_u32_le(rec, 0),
            generation: read_u32_le(rec, 4),
            state: read_u32_le(rec, 8),
            flags: read_u32_le(rec, 12),
            bar4_offset: read_u64_le(rec, 16),
            bar4_size: read_u64_le(rec, 24),
            private_vram_bytes: read_u64_le(rec, 32),
            lease_min_ns: read_u64_le(rec, 40),
            effective_features: read_u64_le(rec, 48),
            effective_family_mask: read_u64_le(rec, 56),
            spec,
            info,
        })
    }
}

struct KmstClientRec {
    client_id: u32,
    slot_id: u32,
    generation: u32,
    removed: bool,
    comp_page: Option<(u64, u32)>,
}

#[derive(Default)]
struct TempFilesGuard {
    paths: Vec<PathBuf>,
}

impl TempFilesGuard {
    fn push(&mut self, path: PathBuf) {
        self.paths.push(path);
    }

    fn disarm(&mut self, path: &Path) {
        self.paths.retain(|p| p != path);
    }
}

impl Drop for TempFilesGuard {
    fn drop(&mut self) {
        for p in &self.paths {
            let _ = std::fs::remove_file(p);
        }
    }
}

#[cfg(test)]
fn append_kmst_section(
    out: &mut Vec<u8>,
    sec_type: u32,
    count: u32,
    payload: &[u8],
    sec_count: &mut u32,
) {
    out.extend_from_slice(&sec_type.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    out.extend_from_slice(payload);
    *sec_count += 1;
}

fn write_kmst_section_hdr(
    out: &mut File,
    sec_type: u32,
    count: u32,
    payload_len: u64,
) -> Result<(), String> {
    let mut hdr = [0u8; KMST_SEC_HDR_LEN];
    hdr[0..4].copy_from_slice(&sec_type.to_le_bytes());
    hdr[4..8].copy_from_slice(&count.to_le_bytes());
    hdr[8..16].copy_from_slice(&payload_len.to_le_bytes());
    out.write_all(&hdr)
        .map_err(|e| format!("write KMST section header {sec_type}: {e}"))
}

fn write_kmst_section_to_file(
    out: &mut File,
    sec_type: u32,
    count: u32,
    payload: &[u8],
    sec_count: &mut u32,
) -> Result<(), String> {
    write_kmst_section_hdr(out, sec_type, count, payload.len() as u64)?;
    out.write_all(payload)
        .map_err(|e| format!("write KMST section payload {sec_type}: {e}"))?;
    *sec_count += 1;
    Ok(())
}

fn stream_copy_exact(src: &mut File, dst: &mut File, mut remaining: u64) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        let src_fd = src.as_raw_fd();
        let dst_fd = dst.as_raw_fd();
        while remaining > 0 {
            let want = remaining.min(1u64 << 30) as libc::size_t;
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_copy_file_range,
                    src_fd,
                    std::ptr::null_mut::<libc::off_t>(),
                    dst_fd,
                    std::ptr::null_mut::<libc::off_t>(),
                    want,
                    0 as libc::c_uint,
                )
            };
            if rc > 0 {
                remaining -= rc as u64;
                continue;
            }
            if rc == 0 {
                return Err("unexpected EOF while streaming KMST section".to_string());
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            // Fall back cleanly to buffered copy on EXDEV / ENOSYS / EINVAL / EOPNOTSUPP.
            break;
        }
    }
    if remaining == 0 {
        return Ok(());
    }
    let dst_start = dst
        .stream_position()
        .map_err(|e| format!("query streamed KMST position: {e}"))?;
    let target_end = dst_start
        .checked_add(remaining)
        .ok_or_else(|| "streamed KMST section offset overflow".to_string())?;
    let mut buf = vec![0u8; KMST_STREAM_BUF];
    let mut trailing_hole = false;
    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        match src.read(&mut buf[..want]) {
            Ok(0) => return Err("unexpected EOF while streaming KMST section".to_string()),
            Ok(n) => {
                if is_slice_all_zero(&buf[..n]) {
                    dst.seek(SeekFrom::Current(n as i64))
                        .map_err(|e| format!("seek sparse KMST hole: {e}"))?;
                    trailing_hole = true;
                } else {
                    dst.write_all(&buf[..n])
                        .map_err(|e| format!("write streamed KMST section: {e}"))?;
                    trailing_hole = false;
                }
                remaining -= n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("read streamed KMST section: {e}")),
        }
    }
    if trailing_hole {
        dst.set_len(target_end)
            .map_err(|e| format!("extend sparse KMST tail: {e}"))?;
    }
    Ok(())
}

type KmstFileSec = (u32, u32, u64, u64);

fn scan_kmst_file_sections(file: &mut File) -> Result<(KmstHeader, Vec<KmstFileSec>), String> {
    let file_len = file
        .metadata()
        .map_err(|e| format!("stat worker KMST file: {e}"))?
        .len();
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("seek worker KMST header: {e}"))?;
    if file_len < KMST_HDR_LEN as u64 {
        return Err(format!("truncated worker KMST file ({file_len} bytes)"));
    }
    let mut hdr_buf = [0u8; KMST_HDR_LEN];
    file.read_exact(&mut hdr_buf)
        .map_err(|e| format!("read worker KMST header: {e}"))?;
    let hdr = KmstHeader::decode(&hdr_buf)?;
    let mut pos = KMST_HDR_LEN as u64;
    let mut secs = Vec::with_capacity(hdr.section_count as usize);
    for _ in 0..hdr.section_count {
        if pos
            .checked_add(KMST_SEC_HDR_LEN as u64)
            .is_none_or(|end| end > file_len)
        {
            return Err("truncated worker KMST section header".to_string());
        }
        let mut shdr = [0u8; KMST_SEC_HDR_LEN];
        file.read_exact(&mut shdr)
            .map_err(|e| format!("read worker KMST section header: {e}"))?;
        let sec_type = read_u32_le(&shdr, 0);
        let count = read_u32_le(&shdr, 4);
        let payload_len = read_u64_le(&shdr, 8);
        pos += KMST_SEC_HDR_LEN as u64;
        let next_pos = pos
            .checked_add(payload_len)
            .filter(|&end| end <= file_len)
            .ok_or_else(|| format!("truncated worker KMST section type {sec_type}"))?;
        secs.push((sec_type, count, pos, payload_len));
        pos = next_pos;
        file.seek(SeekFrom::Start(pos))
            .map_err(|e| format!("seek past worker KMST section {sec_type}: {e}"))?;
    }
    Ok((hdr, secs))
}

struct ParsedKmstMeta {
    hdr: KmstHeader,
    file_len: u64,
    slots: Vec<KmstSlotRec>,
    clients: Vec<KmstClientRec>,
    buffers: Vec<(u32, u32, u64, u64)>,
}

fn parse_kmst_buffers_from_file(
    file: &mut File,
    sec_start: u64,
    sec_len: u64,
    count: u32,
    out: &mut Vec<(u32, u32, u64, u64)>,
) -> Result<(), String> {
    if (count as u64)
        .checked_mul(61)
        .is_none_or(|m| m > KMST_MAX_META_BYTES)
    {
        return Err("KMST buffers metadata count exceeds safety bound".to_string());
    }
    let sec_end = sec_start
        .checked_add(sec_len)
        .ok_or_else(|| "KMST buffers section end overflow".to_string())?;
    let mut pos = sec_start;
    let mut rec = [0u8; 61];
    for _ in 0..count {
        if pos.checked_add(61).is_none_or(|end| end > sec_end) {
            return Err("truncated KMST buffers section".to_string());
        }
        file.read_exact(&mut rec)
            .map_err(|e| format!("read KMST buffer record: {e}"))?;
        let handle = read_u64_le(&rec, 0);
        let cid = read_u32_le(&rec, 8);
        let sid = read_u32_le(&rec, 12);
        let alen = read_u64_le(&rec, 36);
        let rlen = read_u64_le(&rec, 44);
        let dlen = read_u64_le(&rec, 53);
        pos += 61;
        let next_pos = pos
            .checked_add(dlen)
            .filter(|&end| end <= sec_end)
            .ok_or_else(|| "truncated KMST buffer raw payload".to_string())?;
        pos = next_pos;
        if dlen > 0 {
            file.seek(SeekFrom::Start(pos))
                .map_err(|e| format!("seek past KMST buffer payload: {e}"))?;
        }
        out.push((sid, cid, handle, alen.max(rlen)));
    }
    Ok(())
}

fn parse_kmst_meta_from_file(file: &mut File) -> Result<ParsedKmstMeta, String> {
    let file_len = file
        .metadata()
        .map_err(|e| format!("stat KMST file: {e}"))?
        .len();
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("seek KMST header: {e}"))?;
    if file_len < KMST_HDR_LEN as u64 {
        return Err(format!("truncated KMST header ({file_len} bytes)"));
    }
    let mut hdr_buf = [0u8; KMST_HDR_LEN];
    file.read_exact(&mut hdr_buf)
        .map_err(|e| format!("read KMST header: {e}"))?;
    let hdr = KmstHeader::decode(&hdr_buf)?;

    let mut slots: Vec<KmstSlotRec> = Vec::new();
    let mut clients: Vec<KmstClientRec> = Vec::new();
    let mut seen_clients: std::collections::HashSet<u32> = std::collections::HashSet::new();
    let mut buffers: Vec<(u32, u32, u64, u64)> = Vec::new();
    let mut cumulative_meta_bytes: u64 = 0;
    let mut pos = KMST_HDR_LEN as u64;

    for _ in 0..hdr.section_count {
        if pos
            .checked_add(KMST_SEC_HDR_LEN as u64)
            .is_none_or(|end| end > file_len)
        {
            return Err("truncated KMST section header".to_string());
        }
        let mut shdr = [0u8; KMST_SEC_HDR_LEN];
        file.read_exact(&mut shdr)
            .map_err(|e| format!("read KMST section header: {e}"))?;
        let sec_type = read_u32_le(&shdr, 0);
        let count = read_u32_le(&shdr, 4);
        let payload_len = read_u64_le(&shdr, 8);
        pos += KMST_SEC_HDR_LEN as u64;
        let next_pos = pos
            .checked_add(payload_len)
            .filter(|&end| end <= file_len)
            .ok_or_else(|| format!("truncated KMST section type {sec_type}"))?;

        match sec_type {
            KMST_SEC_SLOTS => {
                cumulative_meta_bytes = cumulative_meta_bytes
                    .checked_add(payload_len)
                    .filter(|&tot| tot <= KMST_MAX_META_BYTES)
                    .ok_or_else(|| {
                        "KMST cumulative metadata exceeds safety bound".to_string()
                    })?;
                let expected = (count as u64)
                    .checked_mul(KMST_SLOT_REC_LEN as u64)
                    .ok_or_else(|| "KMST slots section size overflow".to_string())?;
                if payload_len != expected {
                    return Err(format!(
                        "KMST slots section length {payload_len} != expected {expected}"
                    ));
                }
                let mut data = vec![0u8; payload_len as usize];
                file.read_exact(&mut data)
                    .map_err(|e| format!("read KMST slots section: {e}"))?;
                for i in 0..(count as usize) {
                    let off = i * KMST_SLOT_REC_LEN;
                    slots.push(KmstSlotRec::decode(&data[off..off + KMST_SLOT_REC_LEN])?);
                }
            }
            KMST_SEC_CLIENTS => {
                cumulative_meta_bytes = cumulative_meta_bytes
                    .checked_add(payload_len)
                    .filter(|&tot| tot <= KMST_MAX_META_BYTES)
                    .ok_or_else(|| {
                        "KMST cumulative metadata exceeds safety bound".to_string()
                    })?;
                let mut data = vec![0u8; payload_len as usize];
                file.read_exact(&mut data)
                    .map_err(|e| format!("read KMST clients section: {e}"))?;
                let before = clients.len();
                parse_kmst_clients(&data, count, &mut clients)?;
                for c in &clients[before..] {
                    if !seen_clients.insert(c.client_id) {
                        return Err(format!(
                            "duplicate client_id {} in KMST checkpoint",
                            c.client_id
                        ));
                    }
                }
            }
            KMST_SEC_BUFFERS => {
                let buf_meta = (count as u64)
                    .checked_mul(61)
                    .ok_or_else(|| "KMST buffers metadata count exceeds safety bound".to_string())?;
                cumulative_meta_bytes = cumulative_meta_bytes
                    .checked_add(buf_meta)
                    .filter(|&tot| tot <= KMST_MAX_META_BYTES)
                    .ok_or_else(|| {
                        "KMST cumulative metadata exceeds safety bound".to_string()
                    })?;
                parse_kmst_buffers_from_file(file, pos, payload_len, count, &mut buffers)?;
                file.seek(SeekFrom::Start(next_pos))
                    .map_err(|e| format!("seek end of KMST buffers section: {e}"))?;
            }
            _ => {
                file.seek(SeekFrom::Start(next_pos))
                    .map_err(|e| format!("seek past KMST section {sec_type}: {e}"))?;
            }
        }
        pos = next_pos;
    }

    Ok(ParsedKmstMeta {
        hdr,
        file_len,
        slots,
        clients,
        buffers,
    })
}

type KmstSec<'a> = (u32, u32, &'a [u8]);

fn parse_kmst_sections(blob: &[u8]) -> Result<(KmstHeader, Vec<KmstSec<'_>>), String> {
    let hdr = KmstHeader::decode(blob)?;
    let mut pos = KMST_HDR_LEN;
    let mut secs = Vec::with_capacity(hdr.section_count as usize);
    for _ in 0..hdr.section_count {
        if pos + KMST_SEC_HDR_LEN > blob.len() {
            return Err("truncated KMST section header".to_string());
        }
        let sec_type = read_u32_le(blob, pos);
        let count = read_u32_le(blob, pos + 4);
        let payload_len = read_u64_le(blob, pos + 8) as usize;
        pos += KMST_SEC_HDR_LEN;
        if payload_len > blob.len() - pos {
            return Err(format!("truncated KMST section type {sec_type}"));
        }
        secs.push((sec_type, count, &blob[pos..pos + payload_len]));
        pos += payload_len;
    }
    Ok((hdr, secs))
}

fn parse_kmst_clients(
    data: &[u8],
    count: u32,
    out: &mut Vec<KmstClientRec>,
) -> Result<(), String> {
    let mut pos = 0usize;
    let gen_bytes = (KMTL_MAX_COMP_SLOTS as usize) * 4;
    for _ in 0..count {
        if pos + 24 > data.len() {
            return Err("truncated KMST clients section".to_string());
        }
        let client_id = read_u32_le(data, pos);
        let slot_id = read_u32_le(data, pos + 4);
        let generation = read_u32_le(data, pos + 8);
        let cflags = read_u32_le(data, pos + 12);
        pos += 24; // includes 8B session token
        let mut comp_page = None;
        if (cflags & 8u32) != 0 {
            let need = 8 + 8 + 4 + 8 + gen_bytes;
            if pos + need > data.len() {
                return Err("truncated KMST client completion page".to_string());
            }
            let comp_off = read_u64_le(data, pos);
            let comp_cnt = read_u32_le(data, pos + 16);
            pos += need;
            comp_page = Some((comp_off, comp_cnt));
        }
        out.push(KmstClientRec {
            client_id,
            slot_id,
            generation,
            removed: (cflags & 1u32) != 0,
            comp_page,
        });
    }
    Ok(())
}

/// Peeks `metal-state.kmst` in `dir` to recover the checkpointed BAR4 aperture size.
#[allow(dead_code)]
pub fn peek_kmst_bar_size(dir: &Path) -> Option<u64> {
    let path = dir.join(KMST_FILE_NAME);
    let mut f = open_regular_readonly(&path).ok()?;
    let mut buf = [0u8; KMST_HDR_LEN];
    f.read_exact(&mut buf).ok()?;
    let hdr = KmstHeader::decode(&buf).ok()?;
    let sz = hdr.shm_limit_bytes;
    if (MIN_GPU_BAR_BYTES..=MAX_GPU_BAR_BYTES).contains(&sz) && sz.is_power_of_two() {
        Some(sz)
    } else {
        None
    }
}

fn open_regular_readonly(path: &Path) -> Result<File, String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| format!("open '{}': {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("stat '{}': {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("'{}' is not a regular file", path.display()));
    }
    Ok(file)
}

fn is_slice_all_zero(buf: &[u8]) -> bool {
    let chunks = buf.chunks_exact(16);
    let rem = chunks.remainder();
    for c in chunks {
        if u128::from_ne_bytes(c.try_into().unwrap()) != 0 {
            return false;
        }
    }
    rem.iter().all(|&b| b == 0)
}

fn write_bar4_sparse(path: &Path, slices: &[(u64, Arc<ShmBacking>)]) -> Result<u64, String> {
    const MAX_BATCH: usize = 2 * 1024 * 1024;
    let page = SHM_PAGE_SIZE as usize;

    let mut total_len = 0u64;
    for &(off, ref shm) in slices {
        let end = off
            .checked_add(shm.size())
            .ok_or_else(|| "BAR4 snapshot size overflow".to_string())?;
        total_len = total_len.max(end);
    }

    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| format!("create '{}': {e}", tmp.display()))?;

    let cleanup = |err: String| -> String {
        let _ = std::fs::remove_file(&tmp);
        err
    };

    if let Err(e) = file.set_len(total_len) {
        return Err(cleanup(format!("truncate '{}' to {total_len}: {e}", tmp.display())));
    }

    for &(bar4_off, ref shm) in slices {
        let base = shm.host_ptr();
        let len = shm.size() as usize;
        if base.is_null() || len == 0 {
            continue;
        }
        let total_pages = len / page;
        let mut run_start: Option<usize> = None;
        let flush_run = |start_pg: usize, end_pg: usize| -> Result<(), String> {
            let mut rel = start_pg * page;
            let rel_end = end_pg * page;
            while rel < rel_end {
                let chunk = (rel_end - rel).min(MAX_BATCH);
                let slice = unsafe { std::slice::from_raw_parts(base.add(rel), chunk) };
                let mut written = 0usize;
                while written < slice.len() {
                    match file.write_at(&slice[written..], bar4_off + (rel + written) as u64) {
                        Ok(0) => {
                            return Err(format!(
                                "short write to BAR4 snapshot at {:#x}",
                                bar4_off + (rel + written) as u64
                            ));
                        }
                        Ok(n) => written += n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => {
                            return Err(format!(
                                "write BAR4 snapshot at {:#x}: {e}",
                                bar4_off + (rel + written) as u64
                            ));
                        }
                    }
                }
                rel += chunk;
            }
            Ok(())
        };

        for pg in 0..total_pages {
            let pslice = unsafe { std::slice::from_raw_parts(base.add(pg * page), page) };
            if !is_slice_all_zero(pslice) {
                if run_start.is_none() {
                    run_start = Some(pg);
                }
            } else if let Some(s) = run_start.take() {
                if let Err(e) = flush_run(s, pg) {
                    return Err(cleanup(e));
                }
            }
        }
        if let Some(s) = run_start.take() {
            if let Err(e) = flush_run(s, total_pages) {
                return Err(cleanup(e));
            }
        }
    }

    drop(file);
    std::fs::rename(&tmp, path).map_err(|e| {
        cleanup(format!(
            "rename '{}' -> '{}': {e}",
            tmp.display(),
            path.display()
        ))
    })?;
    Ok(total_len)
}

fn load_bar4_sparse(
    file: &File,
    file_len: u64,
    bar4_off: u64,
    shm: &ShmBacking,
) -> Result<(), String> {
    let base = shm.host_ptr();
    let shm_len = shm.size();
    if base.is_null() || shm_len == 0 || bar4_off >= file_len {
        return Ok(());
    }
    let end = bar4_off.saturating_add(shm_len).min(file_len);

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        let copy_range = |start: u64, stop: u64| -> Result<(), String> {
            let mut off = start;
            while off < stop {
                let chunk = ((stop - off) as usize).min(256 * 1024);
                let dst = unsafe {
                    std::slice::from_raw_parts_mut(base.add((off - bar4_off) as usize), chunk)
                };
                file.read_exact_at(dst, off)
                    .map_err(|e| format!("read BAR4 snapshot at {off:#x}: {e}"))?;
                off += chunk as u64;
            }
            Ok(())
        };
        let fd = file.as_raw_fd();
        let mut pos = bar4_off;
        let mut seek_fallback = false;
        while pos < end {
            let d = unsafe { libc::lseek(fd, pos as libc::off_t, libc::SEEK_DATA) };
            if d < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ENXIO) {
                    return Ok(());
                }
                seek_fallback = true;
                break;
            }
            let data_start = (d as u64).max(pos);
            if data_start >= end {
                return Ok(());
            }
            let h = unsafe { libc::lseek(fd, data_start as libc::off_t, libc::SEEK_HOLE) };
            let data_end = if h < 0 { end } else { (h as u64).min(end) };
            if data_end > data_start {
                copy_range(data_start, data_end)?;
            }
            pos = data_end.max(data_start + 1);
        }
        if !seek_fallback {
            return Ok(());
        }
    }

    // Portable fallback (macOS tests or filesystems without SEEK_DATA): skip zero pages.
    let page = SHM_PAGE_SIZE as usize;
    let mut tmp = vec![0u8; page];
    let mut off = bar4_off;
    while off < end {
        let chunk = ((end - off) as usize).min(page);
        file.read_exact_at(&mut tmp[..chunk], off)
            .map_err(|e| format!("read BAR4 snapshot at {off:#x}: {e}"))?;
        if !is_slice_all_zero(&tmp[..chunk]) {
            unsafe {
                std::ptr::copy_nonoverlapping(
                    tmp.as_ptr(),
                    base.add((off - bar4_off) as usize),
                    chunk,
                );
            }
        }
        off += chunk as u64;
    }
    Ok(())
}

fn handshake_worker_stream(
    sock: &mut UnixStream,
    timeout: Duration,
) -> Result<([u8; KMTL_DEV_INFO_LEN], String), String> {
    let eff = if timeout.is_zero() {
        Duration::from_secs(10)
    } else {
        timeout
    };
    let _ = sock.set_read_timeout(Some(eff));
    let _ = sock.set_write_timeout(Some(eff));

    let mut info_req = [0u8; KMTL_REQ_HDR_LEN];
    info_req[0..4].copy_from_slice(&KMTL_MAGIC.to_le_bytes());
    info_req[4..8].copy_from_slice(&KMTL_PROTO_VERSION.to_le_bytes());
    info_req[8..12].copy_from_slice(&KMTL_OP_GET_DEVICE_INFO.to_le_bytes());

    let (resp_hdr, extra) = exchange_frame(
        sock,
        KMTL_FRAME_GUEST_RPC,
        &info_req,
        &[],
        KMTL_DEV_INFO_LEN as u32,
    )
    .map_err(|e| format!("metal worker handshake failed: {e}"))?;
    let status = i32::from_le_bytes(resp_hdr[0..4].try_into().unwrap());
    if status != 0 {
        return Err(format!(
            "metal worker GET_DEVICE_INFO failed (status {status})"
        ));
    }
    if extra.len() < KMTL_DEV_INFO_LEN {
        return Err(format!(
            "metal worker device info too short ({} bytes, expected {KMTL_DEV_INFO_LEN})",
            extra.len()
        ));
    }
    let mut dev_info = [0u8; KMTL_DEV_INFO_LEN];
    dev_info.copy_from_slice(&extra[..KMTL_DEV_INFO_LEN]);
    let name_end = dev_info[..128]
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(128);
    let device_name = String::from_utf8_lossy(&dev_info[..name_end]).into_owned();
    Ok((dev_info, device_name))
}

fn run_worker_vram_zeroize_and_reset(
    sock: &mut UnixStream,
    tracked: &[(u32, u64, u64)],
) -> (bool, u64, bool) {
    run_worker_vram_zeroize_and_reset_bounded(
        sock,
        tracked,
        Duration::from_secs(DEF_SHUTDOWN_ZEROIZE_SECS),
    )
}

fn apply_socket_deadline(sock: &UnixStream, deadline: Instant) -> bool {
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return false;
    }
    let _ = sock.set_read_timeout(Some(rem));
    let _ = sock.set_write_timeout(Some(rem));
    true
}

fn run_worker_vram_zeroize_and_reset_bounded(
    sock: &mut UnixStream,
    tracked: &[(u32, u64, u64)],
    budget: Duration,
) -> (bool, u64, bool) {
    let deadline = Instant::now() + budget;
    if !apply_socket_deadline(sock, deadline) {
        return (false, 0, false);
    }

    let mut any_chunk_ok = false;
    let mut all_chunks_ok = true;
    let mut blit_bytes = 0u64;

    // Group tracked buffers by client_id and execute a synchronous GPU blit-fill-zero pass.
    let mut by_client: BTreeMap<u32, Vec<(u64, u64)>> = BTreeMap::new();
    for &(cid, handle, size) in tracked {
        if size > 0 {
            by_client.entry(cid).or_default().push((handle, size));
        }
    }

    for (cid, bufs) in by_client {
        if !apply_socket_deadline(sock, deadline) {
            return (false, blit_bytes, false);
        }
        let mut q_req = [0u8; KMTL_REQ_HDR_LEN];
        q_req[0..4].copy_from_slice(&KMTL_MAGIC.to_le_bytes());
        q_req[4..8].copy_from_slice(&KMTL_PROTO_VERSION.to_le_bytes());
        q_req[8..12].copy_from_slice(&KMTL_OP_CREATE_QUEUE.to_le_bytes());
        q_req[12..16].copy_from_slice(&cid.to_le_bytes());

        let Ok((q_resp, _)) = exchange_frame(sock, KMTL_FRAME_GUEST_RPC, &q_req, &[], 0) else {
            return (false, blit_bytes, false);
        };
        if i32::from_le_bytes(q_resp[0..4].try_into().unwrap()) != 0 {
            all_chunks_ok = false;
            continue;
        }
        let queue_handle = read_u64_le(&q_resp, 8);

        let mut payload = Vec::new();
        for chunk in bufs.chunks(16_384) {
            payload.clear();
            let cap = 16usize.saturating_add(chunk.len().saturating_mul(40));
            if payload.capacity() < cap {
                payload.reserve(cap - payload.capacity());
            }
            // KMTL_CMD_BEGIN_BLIT (8B)
            payload.extend_from_slice(&KMTL_CMD_BEGIN_BLIT.to_le_bytes());
            payload.extend_from_slice(&0u16.to_le_bytes());
            payload.extend_from_slice(&8u32.to_le_bytes());
            let mut client_bytes = 0u64;
            for &(buf_handle, len) in chunk {
                // struct kmtl_cmd_blit_fill (40B): hdr(8) + dst_handle(8) + offset(8) + size(8) + value(1) + pad(7)
                payload.extend_from_slice(&KMTL_CMD_BLIT_FILL_BUFFER.to_le_bytes());
                payload.extend_from_slice(&0u16.to_le_bytes());
                payload.extend_from_slice(&40u32.to_le_bytes());
                payload.extend_from_slice(&buf_handle.to_le_bytes());
                payload.extend_from_slice(&0u64.to_le_bytes());
                payload.extend_from_slice(&len.to_le_bytes());
                payload.extend_from_slice(&[0u8; 8]);
                client_bytes = client_bytes.saturating_add(len);
            }
            // KMTL_CMD_END_ENCODER (8B)
            payload.extend_from_slice(&KMTL_CMD_END_ENCODER.to_le_bytes());
            payload.extend_from_slice(&0u16.to_le_bytes());
            payload.extend_from_slice(&8u32.to_le_bytes());

            let mut cb_req = [0u8; KMTL_REQ_HDR_LEN];
            cb_req[0..4].copy_from_slice(&KMTL_MAGIC.to_le_bytes());
            cb_req[4..8].copy_from_slice(&KMTL_PROTO_VERSION.to_le_bytes());
            cb_req[8..12].copy_from_slice(&KMTL_OP_COMMIT_COMMAND_BUFFER.to_le_bytes());
            cb_req[12..16].copy_from_slice(&cid.to_le_bytes());
            cb_req[16..24].copy_from_slice(&queue_handle.to_le_bytes());
            cb_req[24..32].copy_from_slice(&KMTL_COMMIT_WAIT_COMPLETED.to_le_bytes());

            if !apply_socket_deadline(sock, deadline) {
                return (false, blit_bytes, false);
            }
            if let Ok((cb_resp, _)) =
                exchange_frame(sock, KMTL_FRAME_GUEST_RPC, &cb_req, &payload, 0)
            {
                if i32::from_le_bytes(cb_resp[0..4].try_into().unwrap()) == 0 {
                    any_chunk_ok = true;
                    blit_bytes = blit_bytes.saturating_add(client_bytes);
                } else {
                    all_chunks_ok = false;
                }
            } else {
                return (false, blit_bytes, false);
            }
        }

        if !apply_socket_deadline(sock, deadline) {
            return (false, blit_bytes, false);
        }
        let mut dq_req = [0u8; KMTL_REQ_HDR_LEN];
        dq_req[0..4].copy_from_slice(&KMTL_MAGIC.to_le_bytes());
        dq_req[4..8].copy_from_slice(&KMTL_PROTO_VERSION.to_le_bytes());
        dq_req[8..12].copy_from_slice(&KMTL_OP_DESTROY_QUEUE.to_le_bytes());
        dq_req[12..16].copy_from_slice(&cid.to_le_bytes());
        dq_req[16..24].copy_from_slice(&queue_handle.to_le_bytes());
        if exchange_frame(sock, KMTL_FRAME_GUEST_RPC, &dq_req, &[], 0).is_err() {
            return (false, blit_bytes, false);
        }
    }

    let gpu_blit_executed = any_chunk_ok && all_chunks_ok;
    if !apply_socket_deadline(sock, deadline) {
        return (gpu_blit_executed, blit_bytes, false);
    }
    let mut reset_req = [0u8; KMTL_REQ_HDR_LEN];
    reset_req[0..4].copy_from_slice(&KMTL_MAGIC.to_le_bytes());
    reset_req[4..8].copy_from_slice(&KMTL_PROTO_VERSION.to_le_bytes());
    let clean_reset = exchange_frame(sock, KMTL_FRAME_VMM_RESET, &reset_req, &[], 0).is_ok();
    (gpu_blit_executed, blit_bytes, clean_reset)
}

fn slot_worker_loop(
    metal_weak: Weak<VirtioMetal>,
    slot: Arc<SlotRuntime>,
    mut sock: UnixStream,
    rx: Receiver<SlotJob>,
    dirty_sync: Option<Arc<dyn ShmDirtySync>>,
    mut tracer: Option<MetalTracer>,
) {
    struct WorkerDoneGuard<'a>(&'a SlotRuntime);
    impl Drop for WorkerDoneGuard<'_> {
        fn drop(&mut self) {
            let (lock, cv) = &self.0.worker_done;
            let mut done = lock.lock().unwrap();
            *done = true;
            cv.notify_all();
        }
    }
    let _done_guard = WorkerDoneGuard(&slot);
    let mut sock_dead = false;
    let mut applied_reset_gen = 0u64;

    let sync_reset = |sock: &mut UnixStream,
                      sock_dead: &mut bool,
                      applied: &mut u64,
                      tracer: &mut Option<MetalTracer>| {
        let want = slot.desired_reset_gen.load(Ordering::SeqCst);
        if want > *applied {
            *applied = want;
            if let Some(ref mut t) = tracer {
                t.on_reset();
            }
            if !*sock_dead {
                let mut reset_req = [0u8; KMTL_REQ_HDR_LEN];
                reset_req[0..4].copy_from_slice(&KMTL_MAGIC.to_le_bytes());
                reset_req[4..8].copy_from_slice(&KMTL_PROTO_VERSION.to_le_bytes());
                if exchange_frame(sock, KMTL_FRAME_VMM_RESET, &reset_req, &[], 0).is_err() {
                    *sock_dead = true;
                }
            }
        }
    };

    while let Ok(job) = rx.recv() {
        if slot.shutdown_flag.load(Ordering::Acquire) {
            break;
        }
        slot.reset_wake_pending.store(false, Ordering::SeqCst);
        sync_reset(&mut sock, &mut sock_dead, &mut applied_reset_gen, &mut tracer);
        match job {
            SlotJob::WakeReset => {}
            SlotJob::Quiesce { reply } => {
                let _ = reply.send(Ok(()));
            }
            SlotJob::Checkpoint {
                slot_id,
                slot_gen,
                allow_graphics,
                drain_timeout_ms,
                ckpt_file,
                reply,
            } => {
                if sock_dead {
                    let _ = reply.send(Err(format!(
                        "GPU slot {slot_id} worker socket disconnected before checkpoint"
                    )));
                    continue;
                }
                let mut req_hdr = [0u8; KMTL_REQ_HDR_LEN];
                req_hdr[0..4].copy_from_slice(&KMTL_MAGIC.to_le_bytes());
                req_hdr[4..8].copy_from_slice(&KMTL_PROTO_VERSION.to_le_bytes());
                // Match vk_checkpoint_impl.h: UINT64_MAX overrides worker CLI drain timeout to unlimited.
                let wire_drain_ms = if drain_timeout_ms == 0 {
                    u64::MAX
                } else {
                    drain_timeout_ms
                };
                req_hdr[16..24].copy_from_slice(&wire_drain_ms.to_le_bytes());
                req_hdr[24..32].copy_from_slice(&(slot_id as u64).to_le_bytes());
                let arg1 = ((slot_gen as u64) << 32) | if allow_graphics { 2u64 } else { 0u64 };
                req_hdr[32..40].copy_from_slice(&arg1.to_le_bytes());
                let ckpt_timeout = if drain_timeout_ms > 0 {
                    Duration::from_millis(drain_timeout_ms).saturating_add(Duration::from_secs(30))
                } else {
                    Duration::from_secs(300)
                };
                let _ = sock.set_read_timeout(Some(ckpt_timeout));
                let _ = sock.set_write_timeout(Some(ckpt_timeout));
                let fd_res = exchange_frame_with_fd(
                    &mut sock,
                    KMTL_FRAME_CHECKPOINT_FD,
                    &req_hdr,
                    ckpt_file.as_raw_fd(),
                    1024,
                );
                let out_res: Result<WorkerCkptOutput, String> = match fd_res {
                    Ok((resp_hdr, extra)) => {
                        let status = i32::from_le_bytes(resp_hdr[0..4].try_into().unwrap());
                        if status == 0 {
                            Ok(WorkerCkptOutput::File(ckpt_file))
                        } else if status == KMTL_ERR_BUSY {
                            let msg = String::from_utf8_lossy(&extra);
                            Err(format!(
                                "EBUSY: GPU slot {slot_id} checkpoint drain timed out: {msg}"
                            ))
                        } else if is_legacy_fd_frame_unsupported(status, &extra) {
                            // Legacy worker fallback (KMTL_FRAME_CHECKPOINT = 3).
                            if drain_timeout_ms > 0 {
                                let legacy_t = Some(
                                    Duration::from_millis(drain_timeout_ms)
                                        .saturating_add(Duration::from_secs(5)),
                                );
                                let _ = sock.set_read_timeout(legacy_t);
                                let _ = sock.set_write_timeout(legacy_t);
                            }
                            match exchange_blob_frame(
                                &mut sock,
                                KMTL_FRAME_CHECKPOINT,
                                &req_hdr,
                                &[],
                                KMST_MAX_BLOB_BYTES as u32,
                            ) {
                                Ok((lresp, lextra)) => {
                                    let lstatus =
                                        i32::from_le_bytes(lresp[0..4].try_into().unwrap());
                                    if lstatus == 0 {
                                        Ok(WorkerCkptOutput::Bytes(lextra))
                                    } else if lstatus == KMTL_ERR_BUSY {
                                        let msg = String::from_utf8_lossy(&lextra);
                                        Err(format!(
                                            "EBUSY: GPU slot {slot_id} checkpoint drain timed out: {msg}"
                                        ))
                                    } else {
                                        let msg = String::from_utf8_lossy(&lextra);
                                        Err(format!(
                                            "GPU slot {slot_id} checkpoint failed (status={lstatus}): {msg}"
                                        ))
                                    }
                                }
                                Err(e) => {
                                    sock_dead = true;
                                    if matches!(
                                        e.kind(),
                                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                                    ) {
                                        Err(format!(
                                            "EBUSY: GPU slot {slot_id} checkpoint drain timed out: {e}"
                                        ))
                                    } else {
                                        Err(format!(
                                            "GPU slot {slot_id} legacy checkpoint RPC I/O error: {e}"
                                        ))
                                    }
                                }
                            }
                        } else {
                            let msg = String::from_utf8_lossy(&extra);
                            Err(format!(
                                "GPU slot {slot_id} checkpoint failed (status={status}): {msg}"
                            ))
                        }
                    }
                    Err(e) => {
                        sock_dead = true;
                        Err(format!(
                            "GPU slot {slot_id} checkpoint RPC I/O error: {e}"
                        ))
                    }
                };
                let default_rpc_timeout = Some(Duration::from_secs(300));
                let _ = sock.set_read_timeout(default_rpc_timeout);
                let _ = sock.set_write_timeout(default_rpc_timeout);
                let _ = reply.send(out_res);
            }
            SlotJob::Rpc {
                pending,
                req_hdr,
                in_payload,
                out_cap,
                _budget,
            } => {
                struct InflightGuard<'a> {
                    slot: &'a SlotRuntime,
                    metal_weak: &'a Weak<VirtioMetal>,
                }
                impl Drop for InflightGuard<'_> {
                    fn drop(&mut self) {
                        let prev = self.slot.inflight_rpcs.fetch_sub(1, Ordering::AcqRel);
                        if prev == 1 {
                            if let Some(m) = self.metal_weak.upgrade() {
                                let _g = m.state.lock().unwrap();
                                m.state_cv.notify_all();
                            }
                        }
                    }
                }
                let _inflight_guard = InflightGuard {
                    slot: &slot,
                    metal_weak: &metal_weak,
                };

                let Some(metal) = metal_weak.upgrade() else {
                    break;
                };
                let vpci_opt = metal.vpci.lock().unwrap().as_ref().and_then(Weak::upgrade);
                if let Some(ref vpci) = vpci_opt {
                    if vpci.reset_generation() != pending.expected_gen {
                        continue;
                    }
                }
                if slot.state.load(Ordering::Acquire) == KMTL_SLOT_STATE_REMOVED
                    || slot.shutdown_flag.load(Ordering::Acquire)
                {
                    if let Some(ref vpci) = vpci_opt {
                        let err_resp = make_error_resp(KMTL_ERR_DEV_REMOVED);
                        pending.complete_once(vpci, &err_resp);
                    }
                    continue;
                }

                let opcode = read_u32_le(&req_hdr, 8);
                let client_id = read_u32_le(&req_hdr, 12);
                let has_graphics = (slot.effective_features & KMTL_FEAT_GRAPHICS as u64) != 0;
                let has_display = (slot.effective_features & KMTL_FEAT_DISPLAY as u64) != 0;
                if (!has_graphics
                    && (is_graphics_opcode(opcode)
                        || (opcode == KMTL_OP_COMMIT_COMMAND_BUFFER
                            && cmd_stream_has_graphics_cmd(&in_payload))))
                    || (!has_display
                        && (is_display_opcode(opcode)
                            || (opcode == KMTL_OP_COMMIT_COMMAND_BUFFER
                                && cmd_stream_has_display_cmd(&in_payload))))
                {
                    if let Some(ref vpci) = vpci_opt {
                        let err_resp = make_error_resp(KMTL_ERR_UNSUPP);
                        pending.complete_once(vpci, &err_resp);
                    }
                    continue;
                }
                let mut forward_hdr = req_hdr;
                if opcode == KMTL_OP_CLIENT_OPEN {
                    // Preserve v1 compatibility with single-GPU external workers.
                    forward_hdr[24..40].fill(0);
                }

                let trace_start_ns = if tracer.is_some() { trace_now_ns() } else { 0 };
                let (mut resp_hdr, extra) = if sock_dead {
                    (make_error_resp(KMTL_ERR_IO), Vec::new())
                } else {
                    let frame_kind = if opcode == KMTL_OP_COMMIT_COMMAND_BUFFER
                        && dirty_sync.as_ref().is_some_and(|ds| ds.sync_dirty_to_poc())
                    {
                        KMTL_FRAME_GUEST_RPC_PREFLUSHED
                    } else {
                        KMTL_FRAME_GUEST_RPC
                    };
                    match exchange_frame(&mut sock, frame_kind, &forward_hdr, &in_payload, out_cap)
                    {
                        Ok(r) => r,
                        Err(e) => {
                            if !slot.shutdown_flag.load(Ordering::Acquire)
                                && slot.state.load(Ordering::Acquire) != KMTL_SLOT_STATE_REMOVED
                            {
                                eprintln!(
                                    "kido-vmm: metal slot {} worker RPC I/O error: {e}",
                                    slot.slot_id
                                );
                            }
                            sock_dead = true;
                            let code = if slot.state.load(Ordering::Acquire)
                                == KMTL_SLOT_STATE_REMOVED
                            {
                                KMTL_ERR_DEV_REMOVED
                            } else {
                                KMTL_ERR_IO
                            };
                            (make_error_resp(code), Vec::new())
                        }
                    }
                };

                let status = i32::from_le_bytes(resp_hdr[0..4].try_into().unwrap());
                if status == 0 {
                    match opcode {
                        KMTL_OP_CLIENT_OPEN => {
                            resp_hdr[16..24].copy_from_slice(&(slot.slot_id as u64).to_le_bytes());
                            resp_hdr[24..32]
                                .copy_from_slice(&(slot.generation as u64).to_le_bytes());
                            let mut st = metal.state.lock().unwrap();
                            let prev = st.clients.insert(
                                client_id,
                                ClientBinding {
                                    slot_id: slot.slot_id,
                                    generation: slot.generation,
                                    removed: false,
                                },
                            );
                            match prev {
                                None => {
                                    slot.active_clients.fetch_add(1, Ordering::AcqRel);
                                }
                                Some(old)
                                    if old.removed
                                        || old.slot_id != slot.slot_id
                                        || old.generation != slot.generation =>
                                {
                                    if !old.removed {
                                        if let Some(old_slot) = st.slots.get(&old.slot_id) {
                                            if old_slot.generation == old.generation {
                                                #[allow(deprecated)]
                                                let _ = old_slot.active_clients.fetch_update(
                                                    Ordering::AcqRel,
                                                    Ordering::Acquire,
                                                    |c| Some(c.saturating_sub(1)),
                                                );
                                                metal.state_cv.notify_all();
                                            }
                                        }
                                    }
                                    slot.active_clients.fetch_add(1, Ordering::AcqRel);
                                }
                                Some(_) => {}
                            }
                        }
                        KMTL_OP_CLIENT_CLOSE => {
                            {
                                let mut bufs = slot.tracked_buffers.lock().unwrap();
                                bufs.retain(|&(cid, _), _| cid != client_id);
                            }
                            slot.tracked_comp_pages.lock().unwrap().remove(&client_id);
                            let mut st = metal.state.lock().unwrap();
                            if let Some(binding) = st.clients.remove(&client_id) {
                                if !binding.removed
                                    && binding.slot_id == slot.slot_id
                                    && binding.generation == slot.generation
                                {
                                    #[allow(deprecated)]
                                    let _ = slot.active_clients.fetch_update(
                                        Ordering::AcqRel,
                                        Ordering::Acquire,
                                        |c| Some(c.saturating_sub(1)),
                                    );
                                    metal.state_cv.notify_all();
                                }
                            }
                        }
                        KMTL_OP_GET_COMPLETION_PAGE => {
                            let slot_count = read_u64_le(&resp_hdr, 8) as u32;
                            let worker_off = read_u64_le(&resp_hdr, 16);
                            let comp_len = read_u64_le(&resp_hdr, 24);
                            let valid_range = comp_len > 0
                                && (worker_off & 3) == 0
                                && worker_off <= slot.bar4_size
                                && comp_len <= slot.bar4_size - worker_off;
                            if valid_range {
                                if let Some(abs_off) = slot.bar4_offset.checked_add(worker_off) {
                                    resp_hdr[16..24].copy_from_slice(&abs_off.to_le_bytes());
                                    slot.tracked_comp_pages
                                        .lock()
                                        .unwrap()
                                        .insert(client_id, (worker_off, slot_count));
                                } else {
                                    resp_hdr = make_error_resp(KMTL_ERR_NOMEM);
                                }
                            } else {
                                resp_hdr = make_error_resp(KMTL_ERR_INVAL);
                            }
                        }
                        KMTL_OP_CREATE_BUFFER => {
                            let buf_handle = read_u64_le(&resp_hdr, 8);
                            let worker_off = read_u64_le(&resp_hdr, 16);
                            let alloc_size = read_u64_le(&resp_hdr, 24).max(read_u64_le(&req_hdr, 24));
                            let req_opts = read_u64_le(&req_hdr, 32);
                            let storage_mode = (req_opts & KMTL_RESOURCE_STORAGE_MODE_MASK)
                                >> KMTL_RESOURCE_STORAGE_MODE_SHIFT;
                            if worker_off == KMTL_SHM_OFFSET_NONE
                                || storage_mode == KMTL_STORAGE_MODE_PRIVATE
                            {
                                resp_hdr[16..24]
                                    .copy_from_slice(&KMTL_SHM_OFFSET_NONE.to_le_bytes());
                            } else if worker_off > slot.bar4_size
                                || alloc_size > slot.bar4_size - worker_off
                            {
                                resp_hdr = make_error_resp(KMTL_ERR_INVAL);
                            } else if let Some(abs_off) = slot.bar4_offset.checked_add(worker_off) {
                                resp_hdr[16..24].copy_from_slice(&abs_off.to_le_bytes());
                            } else {
                                resp_hdr = make_error_resp(KMTL_ERR_NOMEM);
                            }
                            if i32::from_le_bytes(resp_hdr[0..4].try_into().unwrap()) == 0 {
                                slot.tracked_buffers
                                    .lock()
                                    .unwrap()
                                    .insert((client_id, buf_handle), alloc_size);
                            }
                        }
                        KMTL_OP_DESTROY_BUFFER => {
                            let buf_handle = read_u64_le(&req_hdr, 16);
                            slot.tracked_buffers
                                .lock()
                                .unwrap()
                                .remove(&(client_id, buf_handle));
                        }
                        _ => {}
                    }
                }

                if let Some(ref mut t) = tracer {
                    let trace_end_ns = trace_now_ns();
                    t.record_rpc(
                        &req_hdr,
                        &in_payload,
                        &resp_hdr,
                        &extra,
                        trace_start_ns,
                        trace_end_ns,
                    );
                }

                if let Some(ref vpci) = vpci_opt {
                    let final_resp = if slot.state.load(Ordering::Acquire) == KMTL_SLOT_STATE_REMOVED
                        && opcode != KMTL_OP_CLIENT_CLOSE
                    {
                        make_error_resp(KMTL_ERR_DEV_REMOVED).to_vec()
                    } else {
                        let mut combined = Vec::with_capacity(KMTL_RESP_HDR_LEN + extra.len());
                        combined.extend_from_slice(&resp_hdr);
                        combined.extend_from_slice(&extra);
                        combined
                    };
                    pending.complete_once(vpci, &final_resp);
                }
            }
        }
    }

    if let Some(ref mut t) = tracer {
        t.finish();
    }
    if !sock_dead {
        *slot.returned_sock.lock().unwrap() = Some(sock);
    }
}

pub struct VirtioMetalAdapter(pub Arc<VirtioMetal>);

impl VirtioDevice for VirtioMetalAdapter {
    fn pci_device_id(&self) -> u16 {
        PCI_DEVICE_VIRTIO_METAL
    }

    fn pci_subsystem_id(&self) -> u16 {
        KMTL_VIRTIO_DEVICE_ID
    }

    fn pci_class_code(&self) -> u32 {
        KMTL_PCI_CLASS_CODE
    }

    fn features(&self) -> u64 {
        VIRTIO_F_VERSION_1 | VIRTIO_RING_F_INDIRECT_DESC
    }

    fn queue_max_sizes(&self) -> &[u16] {
        &[QUEUE_MAX_SIZE, QUEUE_MAX_SIZE]
    }

    fn is_dormant(&self) -> bool {
        self.0.is_dormant()
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        let st = self.0.state.lock().unwrap();
        for (i, b) in data.iter_mut().enumerate() {
            let idx = offset as usize + i;
            *b = st.dev_config.get(idx).copied().unwrap_or(0);
        }
    }

    fn process_queue(
        &self,
        queue_index: u16,
        queue: &mut VirtQueue,
        mem: &GuestMemory,
    ) -> QueueOutcome {
        let budget = queue.size() as usize;
        if queue_index != 0 {
            let mut raise_irq = false;
            for _ in 0..budget {
                let Ok(Some(chain)) = queue.pop_avail(mem) else {
                    break;
                };
                if queue.push_used(mem, chain.head_index, 0) {
                    raise_irq = true;
                }
            }
            return QueueOutcome {
                raise_irq,
                needs_reset: false,
                more_pending: false,
            };
        }
        let expected_gen = self
            .0
            .vpci
            .lock()
            .unwrap()
            .as_ref()
            .and_then(Weak::upgrade)
            .map_or(0, |v| v.reset_generation());
        let mut raise_irq = false;

        for _ in 0..budget {
            let chain = match queue.pop_avail(mem) {
                Ok(Some(c)) => c,
                Ok(None) => break,
                Err(QueueError::NotReady) => break,
                Err(e) => {
                    eprintln!("kido-vmm: virtio-metal queue pop error: {e:?}");
                    return QueueOutcome {
                        raise_irq,
                        needs_reset: true,
                        more_pending: false,
                    };
                }
            };

            let mut total_read: usize = 0;
            let mut total_write: usize = 0;
            let mut read_segs = Vec::new();
            let mut out_segs = Vec::new();
            let mut bad_chain = false;

            for d in &chain.descriptors {
                if d.is_write() {
                    out_segs.push((d.addr, d.len));
                    total_write = total_write.saturating_add(d.len as usize);
                } else {
                    if !out_segs.is_empty() {
                        bad_chain = true;
                        break;
                    }
                    total_read = total_read.saturating_add(d.len as usize);
                    if total_read > KMTL_REQ_HDR_LEN + KMTL_MAX_IN_PAYLOAD {
                        bad_chain = true;
                        break;
                    }
                    read_segs.push((d.addr, d.len));
                }
            }

            if bad_chain || total_read < KMTL_REQ_HDR_LEN || total_write < KMTL_RESP_HDR_LEN {
                let err_resp = make_error_resp(KMTL_ERR_INVAL);
                let written = scatter_write(mem, &out_segs, &err_resp);
                if queue.push_used(mem, chain.head_index, written) {
                    raise_irq = true;
                }
                continue;
            }

            let payload_len = total_read - KMTL_REQ_HDR_LEN;
            let reserved = payload_len
                .saturating_add(
                    out_segs
                        .len()
                        .saturating_mul(std::mem::size_of::<(u64, u32)>() * 2),
                )
                .saturating_add(KMTL_REQ_HDR_LEN + 256);
            let mut budget_ok = false;
            loop {
                let cur = self.0.inflight_bytes.load(Ordering::Acquire);
                if cur.saturating_add(reserved) > KMTL_MAX_INFLIGHT_BYTES {
                    break;
                }
                if self
                    .0
                    .inflight_bytes
                    .compare_exchange_weak(
                        cur,
                        cur + reserved,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    budget_ok = true;
                    break;
                }
            }
            if !budget_ok {
                let err_resp = make_error_resp(KMTL_ERR_NOMEM);
                let written = scatter_write(mem, &out_segs, &err_resp);
                if queue.push_used(mem, chain.head_index, written) {
                    raise_irq = true;
                }
                continue;
            }
            let budget_guard = InflightBudgetGuard {
                counter: Arc::clone(&self.0.inflight_bytes),
                bytes: reserved,
            };

            let mut req_hdr = [0u8; KMTL_REQ_HDR_LEN];
            let mut in_payload = vec![0u8; payload_len];
            let mut off = 0usize;
            let mut read_ok = true;
            for (gpa, len) in read_segs {
                let mut seg_off = 0usize;
                let seg_len = len as usize;
                while seg_off < seg_len {
                    if off < KMTL_REQ_HDR_LEN {
                        let take = (KMTL_REQ_HDR_LEN - off).min(seg_len - seg_off);
                        if mem
                            .read_slice(gpa + seg_off as u64, &mut req_hdr[off..off + take])
                            .is_err()
                        {
                            read_ok = false;
                            break;
                        }
                        off += take;
                        seg_off += take;
                    } else {
                        let p_off = off - KMTL_REQ_HDR_LEN;
                        let take = (payload_len - p_off).min(seg_len - seg_off);
                        if mem
                            .read_slice(gpa + seg_off as u64, &mut in_payload[p_off..p_off + take])
                            .is_err()
                        {
                            read_ok = false;
                            break;
                        }
                        off += take;
                        seg_off += take;
                    }
                }
                if !read_ok {
                    break;
                }
            }
            if !read_ok {
                let err_resp = make_error_resp(KMTL_ERR_INVAL);
                let written = scatter_write(mem, &out_segs, &err_resp);
                if queue.push_used(mem, chain.head_index, written) {
                    raise_irq = true;
                }
                continue;
            }

            let magic = read_u32_le(&req_hdr, 0);
            let version = read_u32_le(&req_hdr, 4);
            let opcode = read_u32_le(&req_hdr, 8);
            let client_id = read_u32_le(&req_hdr, 12);
            if magic != KMTL_MAGIC || version != KMTL_PROTO_VERSION {
                let err_resp = make_error_resp(KMTL_ERR_INVAL);
                let written = scatter_write(mem, &out_segs, &err_resp);
                if queue.push_used(mem, chain.head_index, written) {
                    raise_irq = true;
                }
                continue;
            }
            if opcode >= 0xFFFF_0000 {
                let err_resp = make_error_resp(KMTL_ERR_UNSUPP);
                let written = scatter_write(mem, &out_segs, &err_resp);
                if queue.push_used(mem, chain.head_index, written) {
                    raise_irq = true;
                }
                continue;
            }

            let out_cap = (total_write - KMTL_RESP_HDR_LEN).min(KMTL_MAX_OUT_PAYLOAD) as u32;

            // Inline control-plane opcodes (never head-of-line blocked behind GPU workers).
            if opcode == KMTL_OP_LIST_DEVICES {
                if (out_cap as usize) < KMTL_LIST_DEVICES_HDR_LEN {
                    let err_resp = make_error_resp(KMTL_ERR_INVAL);
                    let written = scatter_write(mem, &out_segs, &err_resp);
                    if queue.push_used(mem, chain.head_index, written) {
                        raise_irq = true;
                    }
                    continue;
                }
                let start_idx = read_u64_le(&req_hdr, 24) as usize;
                let max_entries =
                    ((out_cap as usize) - KMTL_LIST_DEVICES_HDR_LEN) / KMTL_DEVICE_SLOT_INFO_LEN;
                let (epoch, active_count, payload) = {
                    let st = self.0.state.lock().unwrap();
                    let visible: Vec<&Arc<SlotRuntime>> = st
                        .slots
                        .values()
                        .filter(|s| {
                            let state = s.state.load(Ordering::Acquire);
                            state == KMTL_SLOT_STATE_ONLINE
                                || state == KMTL_SLOT_STATE_REMOVAL_REQUESTED
                        })
                        .collect();
                    let total = visible.len() as u32;
                    let slice = if start_idx < visible.len() {
                        let end = (start_idx + max_entries).min(visible.len());
                        &visible[start_idx..end]
                    } else {
                        &[]
                    };
                    let mut buf = Vec::with_capacity(
                        KMTL_LIST_DEVICES_HDR_LEN + slice.len() * KMTL_DEVICE_SLOT_INFO_LEN,
                    );
                    buf.extend_from_slice(&st.topology_epoch.to_le_bytes());
                    buf.extend_from_slice(&(slice.len() as u32).to_le_bytes());
                    buf.extend_from_slice(&total.to_le_bytes());
                    for s in slice {
                        s.encode_slot_info(&mut buf);
                    }
                    (st.topology_epoch, total, buf)
                };
                let mut resp = [0u8; KMTL_RESP_HDR_LEN];
                resp[4..8].copy_from_slice(&(payload.len() as u32).to_le_bytes());
                resp[16..24].copy_from_slice(&epoch.to_le_bytes());
                resp[24..32].copy_from_slice(&(active_count as u64).to_le_bytes());
                let mut combined = Vec::with_capacity(KMTL_RESP_HDR_LEN + payload.len());
                combined.extend_from_slice(&resp);
                combined.extend_from_slice(&payload);
                let written = scatter_write(mem, &out_segs, &combined);
                if queue.push_used(mem, chain.head_index, written) {
                    raise_irq = true;
                }
                continue;
            }

            if opcode == KMTL_OP_GET_DEVICE_INFO {
                let info_res: Result<[u8; KMTL_DEV_INFO_LEN], i32> = {
                    let st = self.0.state.lock().unwrap();
                    let target_slot = if client_id != 0 {
                        match st.clients.get(&client_id) {
                            Some(b) if b.removed => Err(KMTL_ERR_DEV_REMOVED),
                            Some(b) => Ok(b.slot_id),
                            None => Ok(read_u64_le(&req_hdr, 24) as u32),
                        }
                    } else {
                        Ok(read_u64_le(&req_hdr, 24) as u32)
                    };
                    match target_slot {
                        Ok(sid) => match st.slots.get(&sid) {
                            Some(slot)
                                if matches!(
                                    slot.state.load(Ordering::Acquire),
                                    KMTL_SLOT_STATE_ONLINE | KMTL_SLOT_STATE_REMOVAL_REQUESTED
                                ) =>
                            {
                                Ok(slot.dev_info)
                            }
                            _ => Err(KMTL_ERR_NOENT),
                        },
                        Err(code) => Err(code),
                    }
                };
                let combined = match info_res {
                    Ok(info) if (out_cap as usize) >= KMTL_DEV_INFO_LEN => {
                        let mut resp = [0u8; KMTL_RESP_HDR_LEN];
                        resp[4..8].copy_from_slice(&(KMTL_DEV_INFO_LEN as u32).to_le_bytes());
                        let mut v = Vec::with_capacity(KMTL_RESP_HDR_LEN + KMTL_DEV_INFO_LEN);
                        v.extend_from_slice(&resp);
                        v.extend_from_slice(&info);
                        v
                    }
                    Ok(_) => make_error_resp(KMTL_ERR_INVAL).to_vec(),
                    Err(code) => make_error_resp(code).to_vec(),
                };
                let written = scatter_write(mem, &out_segs, &combined);
                if queue.push_used(mem, chain.head_index, written) {
                    raise_irq = true;
                }
                continue;
            }

            if opcode == KMTL_OP_POLL_INPUT {
                let web_disp = self.0.web_display.lock().unwrap().clone();
                let auth_res: Result<(), i32> = {
                    let st = self.0.state.lock().unwrap();
                    match st.clients.get(&client_id) {
                        None => Err(KMTL_ERR_PERM),
                        Some(b) if b.removed => Err(KMTL_ERR_DEV_REMOVED),
                        Some(b) => match st.slots.get(&b.slot_id) {
                            Some(slot)
                                if (slot.effective_features & KMTL_FEAT_INPUT as u64) != 0
                                    && web_disp.is_some() =>
                            {
                                Ok(())
                            }
                            _ => Err(KMTL_ERR_UNSUPP),
                        },
                    }
                };
                let combined = match (auth_res, web_disp) {
                    (Ok(()), Some(wd)) => {
                        let req_max = read_u64_le(&req_hdr, 24)
                            .min(u64::from(crate::web_display::KMTL_MAX_INPUT_BATCH))
                            as u32;
                        match wd.input_queue().poll_wire_bytes(req_max, out_cap as usize) {
                            Some((count, pending, payload)) => {
                                let mut resp = [0u8; KMTL_RESP_HDR_LEN];
                                resp[4..8]
                                    .copy_from_slice(&(payload.len() as u32).to_le_bytes());
                                resp[16..24].copy_from_slice(&u64::from(count).to_le_bytes());
                                resp[24..32].copy_from_slice(&u64::from(pending).to_le_bytes());
                                let mut v =
                                    Vec::with_capacity(KMTL_RESP_HDR_LEN + payload.len());
                                v.extend_from_slice(&resp);
                                v.extend_from_slice(&payload);
                                v
                            }
                            None => make_error_resp(KMTL_ERR_INVAL).to_vec(),
                        }
                    }
                    (Err(code), _) => make_error_resp(code).to_vec(),
                    (Ok(()), None) => make_error_resp(KMTL_ERR_UNSUPP).to_vec(),
                };
                let written = scatter_write(mem, &out_segs, &combined);
                if queue.push_used(mem, chain.head_index, written) {
                    raise_irq = true;
                }
                continue;
            }

            // Route CLIENT_OPEN and client-scoped RPCs to the target slot's independent worker.
            let target_slot: Result<Option<Arc<SlotRuntime>>, i32> = if opcode == KMTL_OP_CLIENT_OPEN {
                if client_id == 0 {
                    Err(KMTL_ERR_INVAL)
                } else {
                    let slot_id = read_u64_le(&req_hdr, 24) as u32;
                    let expected_slot_gen = read_u64_le(&req_hdr, 32) as u32;
                    let st = self.0.state.lock().unwrap();
                    match st.slots.get(&slot_id) {
                        Some(slot) => {
                            let sstate = slot.state.load(Ordering::Acquire);
                            if (sstate != KMTL_SLOT_STATE_ONLINE
                                && sstate != KMTL_SLOT_STATE_REMOVAL_REQUESTED)
                                || (expected_slot_gen != 0 && slot.generation != expected_slot_gen)
                            {
                                Err(KMTL_ERR_DEV_REMOVED)
                            } else {
                                Ok(Some(Arc::clone(slot)))
                            }
                        }
                        None => Err(KMTL_ERR_DEV_REMOVED),
                    }
                }
            } else {
                let mut st = self.0.state.lock().unwrap();
                match st.clients.get(&client_id) {
                    Some(b) if b.removed => {
                        if opcode == KMTL_OP_CLIENT_CLOSE {
                            st.clients.remove(&client_id);
                            Ok(None)
                        } else {
                            Err(KMTL_ERR_DEV_REMOVED)
                        }
                    }
                    Some(b) => {
                        let sid = b.slot_id;
                        let sgen = b.generation;
                        match st.slots.get(&sid) {
                            Some(slot)
                                if slot.generation == sgen
                                    && slot.state.load(Ordering::Acquire)
                                        != KMTL_SLOT_STATE_REMOVED =>
                            {
                                Ok(Some(Arc::clone(slot)))
                            }
                            _ => {
                                if opcode == KMTL_OP_CLIENT_CLOSE {
                                    st.clients.remove(&client_id);
                                    Ok(None)
                                } else {
                                    Err(KMTL_ERR_DEV_REMOVED)
                                }
                            }
                        }
                    }
                    None => {
                        if opcode == KMTL_OP_CLIENT_CLOSE {
                            Ok(None)
                        } else {
                            Err(KMTL_ERR_INVAL)
                        }
                    }
                }
            };

            let slot = match target_slot {
                Ok(Some(s)) => s,
                Ok(None) => {
                    // Tombstoned or already-closed client closed cleanly.
                    let ok_resp = [0u8; KMTL_RESP_HDR_LEN];
                    let written = scatter_write(mem, &out_segs, &ok_resp);
                    if queue.push_used(mem, chain.head_index, written) {
                        raise_irq = true;
                    }
                    continue;
                }
                Err(code) => {
                    let err_resp = make_error_resp(code);
                    let written = scatter_write(mem, &out_segs, &err_resp);
                    if queue.push_used(mem, chain.head_index, written) {
                        raise_irq = true;
                    }
                    continue;
                }
            };

            // Enforce genuine VirtIO ring invariant: a compliant guest cannot have more
            // than QUEUE_MAX_SIZE uncompleted chains in flight on a 1024-entry ring.
            let mut slot_ok = false;
            loop {
                let cur = slot.inflight_rpcs.load(Ordering::Acquire);
                if cur >= QUEUE_MAX_SIZE as usize {
                    break;
                }
                if slot
                    .inflight_rpcs
                    .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    slot_ok = true;
                    break;
                }
            }
            if !slot_ok {
                let err_resp = make_error_resp(KMTL_ERR_NOMEM);
                let written = scatter_write(mem, &out_segs, &err_resp);
                if queue.push_used(mem, chain.head_index, written) {
                    raise_irq = true;
                }
                continue;
            }

            let pending = Arc::new(PendingCompletion {
                head_index: chain.head_index,
                expected_gen,
                out_segs: out_segs.clone(),
                completed: AtomicBool::new(false),
            });
            slot.add_pending(Arc::clone(&pending));

            let send_status = match slot.tx.lock().unwrap().as_ref() {
                Some(tx) => match tx.send(SlotJob::Rpc {
                    pending: Arc::clone(&pending),
                    req_hdr,
                    in_payload,
                    out_cap,
                    _budget: budget_guard,
                }) {
                    Ok(()) => Ok(()),
                    Err(_) => Err(KMTL_ERR_DEV_REMOVED),
                },
                None => Err(KMTL_ERR_DEV_REMOVED),
            };
            if let Err(err_code) = send_status {
                slot.inflight_rpcs.fetch_sub(1, Ordering::AcqRel);
                if !pending.completed.swap(true, Ordering::AcqRel) {
                    let err_resp = make_error_resp(err_code);
                    let written = scatter_write(mem, &out_segs, &err_resp);
                    if queue.push_used(mem, chain.head_index, written) {
                        raise_irq = true;
                    }
                }
            }
        }

        QueueOutcome {
            raise_irq,
            needs_reset: false,
            more_pending: false,
        }
    }

    fn reset(&self) {
        let slots: Vec<Arc<SlotRuntime>> = {
            let mut st = self.0.state.lock().unwrap();
            st.clients.clear();
            st.slots.values().cloned().collect()
        };
        for slot in slots {
            slot.active_clients.store(0, Ordering::Release);
            slot.tracked_buffers.lock().unwrap().clear();
            slot.tracked_comp_pages.lock().unwrap().clear();
            slot.desired_reset_gen.fetch_add(1, Ordering::SeqCst);
            if !slot.reset_wake_pending.swap(true, Ordering::SeqCst) {
                if let Some(tx) = slot.tx.lock().unwrap().as_ref() {
                    if tx.send(SlotJob::WakeReset).is_err() {
                        slot.reset_wake_pending.store(false, Ordering::Release);
                    }
                } else {
                    slot.reset_wake_pending.store(false, Ordering::Release);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_config_builds_from_worker_info() {
        let mut info = [0u8; KMTL_DEV_INFO_LEN];
        info[0..13].copy_from_slice(b"Mali-G610 MC4");
        info[128..136].copy_from_slice(&0x1234_5678u64.to_le_bytes());
        info[136..144].copy_from_slice(&(1u64 << 30).to_le_bytes());
        info[144..152].copy_from_slice(&(1u64 << 30).to_le_bytes());
        info[168..172].copy_from_slice(&1024u32.to_le_bytes());
        info[172..176].copy_from_slice(&1024u32.to_le_bytes());
        info[176..180].copy_from_slice(&64u32.to_le_bytes());
        info[180..184].copy_from_slice(&32768u32.to_le_bytes());
        info[184..188].copy_from_slice(&4096u32.to_le_bytes());
        info[188..192].copy_from_slice(&1u32.to_le_bytes());

        let shm = 512 * 1024 * 1024u64;
        let cfg = make_device_config_from_info(&info, shm).unwrap();
        assert_eq!(read_u32_le(&cfg, 0), KMTL_MAGIC);
        assert_eq!(read_u32_le(&cfg, 4), KMTL_PROTO_VERSION);
        assert_eq!(read_u32_le(&cfg, 8), 16384);
        assert_eq!(read_u32_le(&cfg, 12), 1);
        assert_eq!(read_u64_le(&cfg, 16), shm);
        assert_eq!(read_u64_le(&cfg, 24), shm);
        assert_eq!(read_u64_le(&cfg, 32), shm);
        assert_eq!(read_u32_le(&cfg, 40), 1024);
        assert_eq!(read_u32_le(&cfg, 52), 32768);
        assert_eq!(read_u64_le(&cfg, 56), 0x1234_5678);

        // Verify KMTL_FEAT_DMA_COHERENT propagates through device config flags.
        info[188..192].copy_from_slice(&(1u32 | KMTL_FEAT_DMA_COHERENT).to_le_bytes());
        let cfg_coh = make_device_config_from_info(&info, shm).unwrap();
        assert_ne!(read_u32_le(&cfg_coh, 12) & KMTL_FEAT_DMA_COHERENT, 0);
    }

    #[test]
    fn rpc_framing_roundtrips_over_unix_socketpair() {
        let (mut a, mut b) = UnixStream::pair().unwrap();
        let t = thread::spawn(move || {
            let mut hdr = [0u8; 1 + KMTL_REQ_HDR_LEN + 8];
            b.read_exact(&mut hdr).unwrap();
            assert_eq!(hdr[0], KMTL_FRAME_GUEST_RPC);
            let in_len = u32::from_le_bytes(hdr[41..45].try_into().unwrap()) as usize;
            let mut payload = vec![0u8; in_len];
            b.read_exact(&mut payload).unwrap();
            assert_eq!(&payload, b"hello");

            let mut resp = [0u8; KMTL_RESP_HDR_LEN];
            resp[0..4].copy_from_slice(&0i32.to_le_bytes());
            resp[4..8].copy_from_slice(&5u32.to_le_bytes());
            resp[8..16].copy_from_slice(&42u64.to_le_bytes());
            b.write_all(&resp).unwrap();
            b.write_all(b"world").unwrap();
        });

        let mut req = [0u8; KMTL_REQ_HDR_LEN];
        req[0..4].copy_from_slice(&KMTL_MAGIC.to_le_bytes());
        req[4..8].copy_from_slice(&KMTL_PROTO_VERSION.to_le_bytes());
        req[8..12].copy_from_slice(&1u32.to_le_bytes());
        let (resp, extra) = exchange_frame(&mut a, KMTL_FRAME_GUEST_RPC, &req, b"hello", 64).unwrap();
        assert_eq!(read_u64_le(&resp, 8), 42);
        assert_eq!(&extra, b"world");
        t.join().unwrap();
    }

    struct TempTestDir(PathBuf);

    impl TempTestDir {
        fn new(label: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let id = SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "kido-metal-plugin-test-{}-{}-{}",
                label,
                std::process::id(),
                id
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempTestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn write_script(path: &Path, body: &str, mode: u32) {
        std::fs::write(path, body).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn write_manifest(path: &Path, body: &str, mode: u32) {
        std::fs::write(path, body).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn json_escape_path(p: &Path) -> String {
        p.to_str()
            .unwrap()
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
    }

    #[test]
    fn default_manifest_dirs_follow_xdg_and_system_precedence() {
        let with_xdg = default_manifest_dirs_from(Some("/custom/xdg"), Some("/opt/test-home"));
        assert_eq!(
            with_xdg,
            vec![
                PathBuf::from("/custom/xdg/kido/metal-workers.d"),
                PathBuf::from("/etc/kido/metal-workers.d"),
                PathBuf::from("/usr/local/share/kido/metal-workers.d"),
                PathBuf::from("/usr/share/kido/metal-workers.d"),
            ]
        );

        let with_home = default_manifest_dirs_from(None, Some("/opt/test-home"));
        assert_eq!(
            with_home,
            vec![
                PathBuf::from("/opt/test-home/.config/kido/metal-workers.d"),
                PathBuf::from("/etc/kido/metal-workers.d"),
                PathBuf::from("/usr/local/share/kido/metal-workers.d"),
                PathBuf::from("/usr/share/kido/metal-workers.d"),
            ]
        );

        let relative_xdg =
            default_manifest_dirs_from(Some("relative/xdg"), Some("/opt/test-home"));
        assert_eq!(
            relative_xdg[0],
            PathBuf::from("/opt/test-home/.config/kido/metal-workers.d")
        );

        let system_only = default_manifest_dirs_from(None, None);
        assert_eq!(
            system_only,
            vec![
                PathBuf::from("/etc/kido/metal-workers.d"),
                PathBuf::from("/usr/local/share/kido/metal-workers.d"),
                PathBuf::from("/usr/share/kido/metal-workers.d"),
            ]
        );
    }

    #[test]
    fn manifest_json_parsing_and_validation() {
        let ok = parse_manifest_json(
            r#"{
                "api_version": 1,
                "name": "example.native_metal-1",
                "exec": "/usr/libexec/example/metal-worker",
                "priority": 100,
                "description": "forward compatible extra field",
                "meta": {"nested": [true, false, null, 3.14e-2, -42]}
            }"#,
        )
        .unwrap();
        assert_eq!(ok.name, "example.native_metal-1");
        assert_eq!(ok.exec, PathBuf::from("/usr/libexec/example/metal-worker"));
        assert_eq!(ok.priority, 100);

        let default_prio = parse_manifest_json(
            r#"{"api_version": 1, "name": "minimal", "exec": "/bin/true"}"#,
        )
        .unwrap();
        assert_eq!(default_prio.priority, 0);

        let negative_prio = parse_manifest_json(
            r#"{"api_version": 1, "name": "low", "exec": "/bin/true", "priority": -5}"#,
        )
        .unwrap();
        assert_eq!(negative_prio.priority, -5);

        let escaped = parse_manifest_json(
            r#"{"api_version": 1, "name": "esc", "exec": "/usr\/bin\/\u0074rue"}"#,
        )
        .unwrap();
        assert_eq!(escaped.exec, PathBuf::from("/usr/bin/true"));

        let long_name = format!(
            r#"{{"api_version": 1, "name": "{}", "exec": "/bin/true"}}"#,
            "a".repeat(65)
        );
        let bad_cases = [
            "",
            "[]",
            r#"{"api_version": 1, "name": "a", "exec": "/bin/true"} trailing"#,
            r#"{"api_version": 2, "name": "a", "exec": "/bin/true"}"#,
            r#"{"api_version": 0, "name": "a", "exec": "/bin/true"}"#,
            r#"{"name": "a", "exec": "/bin/true"}"#,
            r#"{"api_version": 1, "exec": "/bin/true"}"#,
            r#"{"api_version": 1, "name": "a"}"#,
            r#"{"api_version": 1, "name": "", "exec": "/bin/true"}"#,
            r#"{"api_version": 1, "name": "..", "exec": "/bin/true"}"#,
            r#"{"api_version": 1, "name": "bad/name", "exec": "/bin/true"}"#,
            r#"{"api_version": 1, "name": "bad name", "exec": "/bin/true"}"#,
            r#"{"api_version": 1, "name": "dup", "name": "dup2", "exec": "/bin/true"}"#,
            r#"{"api_version": 1, "name": "f", "exec": "/bin/true", "priority": 1.5}"#,
            r#"{"api_version": 1, "name": "f", "exec": "/bin/true", "priority": 01}"#,
            r#"{"api_version": 1, "name": "nul", "exec": "/bin/\u0000evil"}"#,
            long_name.as_str(),
        ];
        for bad in bad_cases {
            assert!(
                parse_manifest_json(bad).is_err(),
                "expected invalid manifest to fail: {bad}"
            );
        }
    }

    #[test]
    fn explicit_cli_and_env_precedence() {
        let root = TempTestDir::new("precedence");
        let bin_dir = root.path().join("bin");
        let manifests_dir = root.path().join("manifests");
        let fallback_dir = root.path().join("fallback");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&manifests_dir).unwrap();
        std::fs::create_dir_all(&fallback_dir).unwrap();

        let cli_worker = bin_dir.join("cli-worker");
        let env_metal = bin_dir.join("env-metal-worker");
        let env_vk = bin_dir.join("env-vk-worker");
        let plugin_worker = bin_dir.join("plugin-worker");
        let default_vk = fallback_dir.join("kido-vk-worker");
        let non_exec = bin_dir.join("non-exec");

        for p in [&cli_worker, &env_metal, &env_vk, &plugin_worker, &default_vk] {
            write_script(p, "#!/bin/sh\nexit 0\n", 0o755);
        }
        write_script(&non_exec, "#!/bin/sh\nexit 0\n", 0o644);
        write_manifest(
            &manifests_dir.join("10-plugin.json"),
            &format!(
                r#"{{"api_version":1,"name":"plugin","exec":"{}","priority":100}}"#,
                json_escape_path(&plugin_worker)
            ),
            0o644,
        );

        let mdirs = vec![manifests_dir.clone()];
        let fdirs = vec![fallback_dir.clone()];

        // CLI --gpu-worker beats KIDO_METAL_WORKER, KIDO_VK_WORKER, and plugins.
        let sel = resolve_metal_worker_with_env(&WorkerResolveEnv {
            explicit: Some(("--gpu-worker", &cli_worker)),
            env_metal_worker: Some(env_metal.to_str().unwrap()),
            env_vk_worker: Some(env_vk.to_str().unwrap()),
            manifest_dirs: &mdirs,
            fallback_dirs: &fdirs,
            probe_timeout: Duration::from_secs(1),
        })
        .unwrap();
        assert_eq!(
            sel,
            WorkerSelection::Explicit {
                path: cli_worker.clone(),
                source: "--gpu-worker",
            }
        );

        // CLI --vk-worker alias works and reports --vk-worker on invalid file.
        let err = resolve_metal_worker_with_env(&WorkerResolveEnv {
            explicit: Some(("--vk-worker", &non_exec)),
            env_metal_worker: Some(env_metal.to_str().unwrap()),
            env_vk_worker: None,
            manifest_dirs: &mdirs,
            fallback_dirs: &fdirs,
            probe_timeout: Duration::from_secs(1),
        })
        .unwrap_err();
        assert!(err.contains("--vk-worker"));

        // KIDO_METAL_WORKER beats KIDO_VK_WORKER and plugins.
        let sel = resolve_metal_worker_with_env(&WorkerResolveEnv {
            explicit: None,
            env_metal_worker: Some(env_metal.to_str().unwrap()),
            env_vk_worker: Some(env_vk.to_str().unwrap()),
            manifest_dirs: &mdirs,
            fallback_dirs: &fdirs,
            probe_timeout: Duration::from_secs(1),
        })
        .unwrap();
        assert_eq!(
            sel,
            WorkerSelection::Explicit {
                path: env_metal.clone(),
                source: "KIDO_METAL_WORKER",
            }
        );

        // Empty KIDO_METAL_WORKER falls through to KIDO_VK_WORKER.
        let sel = resolve_metal_worker_with_env(&WorkerResolveEnv {
            explicit: None,
            env_metal_worker: Some(""),
            env_vk_worker: Some(env_vk.to_str().unwrap()),
            manifest_dirs: &mdirs,
            fallback_dirs: &fdirs,
            probe_timeout: Duration::from_secs(1),
        })
        .unwrap();
        assert_eq!(
            sel,
            WorkerSelection::Explicit {
                path: env_vk.clone(),
                source: "KIDO_VK_WORKER",
            }
        );

        // Non-executable KIDO_METAL_WORKER fails cleanly without silent fallback.
        let err = resolve_metal_worker_with_env(&WorkerResolveEnv {
            explicit: None,
            env_metal_worker: Some(non_exec.to_str().unwrap()),
            env_vk_worker: Some(env_vk.to_str().unwrap()),
            manifest_dirs: &mdirs,
            fallback_dirs: &fdirs,
            probe_timeout: Duration::from_secs(1),
        })
        .unwrap_err();
        assert!(err.contains("KIDO_METAL_WORKER"));
    }

    #[test]
    fn manifest_discovery_overrides_sorts_and_hardens_security() {
        let root = TempTestDir::new("discovery");
        let bin_dir = root.path().join("bin");
        let high_dir = root.path().join("etc");
        let low_dir = root.path().join("usr_share");
        let unsticky_dir = root.path().join("unsticky");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&high_dir).unwrap();
        std::fs::create_dir_all(&low_dir).unwrap();
        std::fs::create_dir_all(&unsticky_dir).unwrap();
        std::fs::set_permissions(&unsticky_dir, std::fs::Permissions::from_mode(0o777)).unwrap();

        let worker_override = bin_dir.join("worker-override");
        let worker_orig = bin_dir.join("worker-orig");
        let worker_alpha = bin_dir.join("worker-alpha");
        let worker_beta = bin_dir.join("worker-beta");
        let worker_non_exec = bin_dir.join("worker-non-exec");
        let worker_world_writable = bin_dir.join("worker-world-writable");
        let worker_in_unsticky = unsticky_dir.join("worker-unsticky");
        let exec_subdir = bin_dir.join("exec-is-dir");
        std::fs::create_dir_all(&exec_subdir).unwrap();

        for p in [
            &worker_override,
            &worker_orig,
            &worker_alpha,
            &worker_beta,
            &worker_in_unsticky,
        ] {
            write_script(p, "#!/bin/sh\nexit 0\n", 0o755);
        }
        write_script(&worker_non_exec, "#!/bin/sh\nexit 0\n", 0o644);
        write_script(&worker_world_writable, "#!/bin/sh\nexit 0\n", 0o777);

        // Higher-precedence dir overrides same name "shared-worker".
        write_manifest(
            &high_dir.join("50-shared.json"),
            &format!(
                r#"{{"api_version":1,"name":"shared-worker","exec":"{}","priority":50}}"#,
                json_escape_path(&worker_override)
            ),
            0o644,
        );
        write_manifest(
            &low_dir.join("50-shared.json"),
            &format!(
                r#"{{"api_version":1,"name":"shared-worker","exec":"{}","priority":200}}"#,
                json_escape_path(&worker_orig)
            ),
            0o644,
        );

        // Equal priority tie-broken lexicographically by name: alpha before beta.
        write_manifest(
            &low_dir.join("01-beta.json"),
            &format!(
                r#"{{"api_version":1,"name":"beta","exec":"{}","priority":80}}"#,
                json_escape_path(&worker_beta)
            ),
            0o644,
        );
        write_manifest(
            &low_dir.join("02-alpha.json"),
            &format!(
                r#"{{"api_version":1,"name":"alpha","exec":"{}","priority":80}}"#,
                json_escape_path(&worker_alpha)
            ),
            0o644,
        );

        // Non-.json file must be ignored.
        write_manifest(
            &high_dir.join("99-ignored.txt"),
            &format!(
                r#"{{"api_version":1,"name":"ignored","exec":"{}","priority":999}}"#,
                json_escape_path(&worker_alpha)
            ),
            0o644,
        );

        // Broken & insecure manifests that must all be skipped without failing discovery.
        write_manifest(&high_dir.join("bad-json.json"), "{not valid json", 0o644);
        write_manifest(
            &high_dir.join("bad-version.json"),
            &format!(
                r#"{{"api_version":99,"name":"v99","exec":"{}","priority":500}}"#,
                json_escape_path(&worker_alpha)
            ),
            0o644,
        );
        write_manifest(
            &high_dir.join("bad-relative.json"),
            r#"{"api_version":1,"name":"rel","exec":"relative/worker","priority":500}"#,
            0o644,
        );
        write_manifest(
            &high_dir.join("bad-non-exec.json"),
            &format!(
                r#"{{"api_version":1,"name":"noexec","exec":"{}","priority":500}}"#,
                json_escape_path(&worker_non_exec)
            ),
            0o644,
        );
        write_manifest(
            &high_dir.join("bad-dir-exec.json"),
            &format!(
                r#"{{"api_version":1,"name":"direxec","exec":"{}","priority":500}}"#,
                json_escape_path(&exec_subdir)
            ),
            0o644,
        );
        write_manifest(
            &high_dir.join("bad-world-writable.json"),
            &format!(
                r#"{{"api_version":1,"name":"ww","exec":"{}","priority":500}}"#,
                json_escape_path(&worker_world_writable)
            ),
            0o644,
        );
        write_manifest(
            &high_dir.join("bad-unsticky-parent.json"),
            &format!(
                r#"{{"api_version":1,"name":"unsticky","exec":"{}","priority":500}}"#,
                json_escape_path(&worker_in_unsticky)
            ),
            0o644,
        );
        write_manifest(
            &high_dir.join("bad-ww-manifest.json"),
            &format!(
                r#"{{"api_version":1,"name":"wwm","exec":"{}","priority":500}}"#,
                json_escape_path(&worker_alpha)
            ),
            0o666,
        );
        let oversized = format!(
            r#"{{"api_version":1,"name":"big","exec":"{}","pad":"{}"}}"#,
            json_escape_path(&worker_alpha),
            "x".repeat((MAX_MANIFEST_BYTES as usize) + 128)
        );
        write_manifest(&high_dir.join("bad-oversized.json"), &oversized, 0o644);

        let candidates = discover_manifest_candidates(&[high_dir, low_dir]);
        assert_eq!(candidates.len(), 3);
        assert_eq!(candidates[0].name, "alpha");
        assert_eq!(candidates[0].priority, 80);
        assert_eq!(candidates[1].name, "beta");
        assert_eq!(candidates[1].priority, 80);
        assert_eq!(candidates[2].name, "shared-worker");
        assert_eq!(candidates[2].priority, 50);
        assert_eq!(candidates[2].exec, worker_override);
    }

    #[test]
    fn probe_selects_skips_times_out_and_falls_back() {
        let root = TempTestDir::new("probe");
        let bin_dir = root.path().join("bin");
        let fallback_dir = root.path().join("fallback");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&fallback_dir).unwrap();

        let worker_ok = bin_dir.join("worker-ok");
        let worker_fail = bin_dir.join("worker-fail");
        let worker_hang = bin_dir.join("worker-hang");
        let default_vk = fallback_dir.join("kido-vk-worker");

        write_script(
            &worker_ok,
            "#!/bin/sh\nif [ \"$1\" = \"--probe\" ]; then exit 0; fi\nexit 1\n",
            0o755,
        );
        write_script(
            &worker_fail,
            "#!/bin/sh\nexit 1\n",
            0o755,
        );
        write_script(
            &worker_hang,
            "#!/bin/sh\nsleep 30\nexit 0\n",
            0o755,
        );
        write_script(&default_vk, "#!/bin/sh\nexit 0\n", 0o755);

        // Case 1: High-priority failing worker skipped, lower-priority ready worker selected.
        let m1 = root.path().join("m1");
        std::fs::create_dir_all(&m1).unwrap();
        write_manifest(
            &m1.join("10-fail.json"),
            &format!(
                r#"{{"api_version":1,"name":"high-fail","exec":"{}","priority":200}}"#,
                json_escape_path(&worker_fail)
            ),
            0o644,
        );
        write_manifest(
            &m1.join("20-ok.json"),
            &format!(
                r#"{{"api_version":1,"name":"low-ok","exec":"{}","priority":50}}"#,
                json_escape_path(&worker_ok)
            ),
            0o644,
        );
        let sel = resolve_metal_worker_with_env(&WorkerResolveEnv {
            explicit: None,
            env_metal_worker: None,
            env_vk_worker: None,
            manifest_dirs: &[m1],
            fallback_dirs: std::slice::from_ref(&fallback_dir),
            probe_timeout: Duration::from_secs(1),
        })
        .unwrap();
        assert_eq!(
            sel,
            WorkerSelection::Plugin(MetalWorkerManifest {
                name: "low-ok".to_string(),
                exec: worker_ok.clone(),
                priority: 50,
            })
        );

        // Case 2: Hanging worker is timed out, killed promptly, and skipped to next candidate.
        let m2 = root.path().join("m2");
        std::fs::create_dir_all(&m2).unwrap();
        write_manifest(
            &m2.join("10-hang.json"),
            &format!(
                r#"{{"api_version":1,"name":"high-hang","exec":"{}","priority":300}}"#,
                json_escape_path(&worker_hang)
            ),
            0o644,
        );
        write_manifest(
            &m2.join("20-ok.json"),
            &format!(
                r#"{{"api_version":1,"name":"fallback-plugin","exec":"{}","priority":10}}"#,
                json_escape_path(&worker_ok)
            ),
            0o644,
        );
        let start = Instant::now();
        let sel = resolve_metal_worker_with_env(&WorkerResolveEnv {
            explicit: None,
            env_metal_worker: None,
            env_vk_worker: None,
            manifest_dirs: &[m2],
            fallback_dirs: std::slice::from_ref(&fallback_dir),
            probe_timeout: Duration::from_millis(200),
        })
        .unwrap();
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_secs(2),
            "hanging probe took too long: {elapsed:?}"
        );
        assert_eq!(
            sel,
            WorkerSelection::Plugin(MetalWorkerManifest {
                name: "fallback-plugin".to_string(),
                exec: worker_ok.clone(),
                priority: 10,
            })
        );

        // Case 3: All manifest probes fail -> falls back to built-in kido-vk-worker.
        let m3 = root.path().join("m3");
        std::fs::create_dir_all(&m3).unwrap();
        write_manifest(
            &m3.join("10-fail.json"),
            &format!(
                r#"{{"api_version":1,"name":"only-fail","exec":"{}","priority":100}}"#,
                json_escape_path(&worker_fail)
            ),
            0o644,
        );
        let sel = resolve_metal_worker_with_env(&WorkerResolveEnv {
            explicit: None,
            env_metal_worker: None,
            env_vk_worker: None,
            manifest_dirs: std::slice::from_ref(&m3),
            fallback_dirs: &[fallback_dir],
            probe_timeout: Duration::from_secs(1),
        })
        .unwrap();
        assert_eq!(sel, WorkerSelection::DefaultFallback(default_vk));

        // Case 4: No ready plugins and no default worker -> clean error.
        let err = resolve_metal_worker_with_env(&WorkerResolveEnv {
            explicit: None,
            env_metal_worker: None,
            env_vk_worker: None,
            manifest_dirs: &[m3],
            fallback_dirs: &[],
            probe_timeout: Duration::from_secs(1),
        })
        .unwrap_err();
        assert!(err.contains("no usable Metal GPU worker found"));
    }

    struct MockWorkerBehavior {
        name: String,
        registry_id: u64,
        max_buffer_length: u64,
        rec_working_set: u64,
        features: u32,
        gpu_family_mask: u64,
        commit_gate: Option<Arc<(Mutex<bool>, Condvar)>>,
        commit_entered: Option<Arc<(Mutex<bool>, Condvar)>>,
        blit_fills: Arc<Mutex<Vec<(u64, u64, u8)>>>,
        reset_count: Arc<AtomicUsize>,
    }

    impl MockWorkerBehavior {
        fn fast(name: &str, registry_id: u64) -> Self {
            Self {
                name: name.to_string(),
                registry_id,
                max_buffer_length: 64u64 << 30,
                rec_working_set: 2u64 << 50, // 2 PiB to test full 64-bit PB-scale metadata
                features: KMTL_FEAT_UNIFIED_MEMORY | KMTL_FEAT_DMA_COHERENT,
                gpu_family_mask: KMTL_FAM_COMMON1
                    | KMTL_FAM_COMMON2
                    | KMTL_FAM_COMMON3
                    | KMTL_FAM_METAL3,
                commit_gate: None,
                commit_entered: None,
                blit_fills: Arc::new(Mutex::new(Vec::new())),
                reset_count: Arc::new(AtomicUsize::new(0)),
            }
        }

        fn graphics_capable_gpu(name: &str, registry_id: u64) -> Self {
            let mut b = Self::fast(name, registry_id);
            b.features = KMTL_FEAT_UNIFIED_MEMORY
                | KMTL_FEAT_NATIVE_METALLIB
                | KMTL_FEAT_BFLOAT16
                | KMTL_FEAT_SIMDGROUP_MATRIX
                | KMTL_FEAT_DMA_COHERENT
                | KMTL_FEAT_GRAPHICS;
            b.gpu_family_mask = KMTL_ALL_APPLE_FAMILY_MASK
                | KMTL_FAM_COMMON1
                | KMTL_FAM_COMMON2
                | KMTL_FAM_COMMON3
                | KMTL_FAM_MAC2
                | KMTL_FAM_METAL3
                | KMTL_FAM_METAL4;
            b
        }
    }

    fn spawn_mock_worker(behavior: MockWorkerBehavior) -> (UnixStream, JoinHandle<()>) {
        let (vmm_sock, mut worker_sock) = UnixStream::pair().unwrap();
        let handle = thread::spawn(move || {
            let mut next_handle = 100u64;
            let mut next_shm_off = 0u64;
            loop {
                let mut fhdr = [0u8; 1 + KMTL_REQ_HDR_LEN + 8];
                if worker_sock.read_exact(&mut fhdr).is_err() {
                    break;
                }
                let kind = fhdr[0];
                let req = &fhdr[1..1 + KMTL_REQ_HDR_LEN];
                let in_len = u32::from_le_bytes(fhdr[41..45].try_into().unwrap()) as usize;
                let mut in_payload = vec![0u8; in_len];
                if in_len > 0 && worker_sock.read_exact(&mut in_payload).is_err() {
                    break;
                }
                if kind == KMTL_FRAME_VMM_RESET {
                    behavior.reset_count.fetch_add(1, Ordering::AcqRel);
                    let resp = [0u8; KMTL_RESP_HDR_LEN];
                    if worker_sock.write_all(&resp).is_err() {
                        break;
                    }
                    continue;
                }
                let opcode = read_u32_le(req, 8);
                let mut resp = [0u8; KMTL_RESP_HDR_LEN];
                let mut extra = Vec::new();
                match opcode {
                    KMTL_OP_GET_DEVICE_INFO => {
                        let mut info = [0u8; KMTL_DEV_INFO_LEN];
                        let nb = behavior.name.as_bytes();
                        let copy_len = nb.len().min(127);
                        info[..copy_len].copy_from_slice(&nb[..copy_len]);
                        info[128..136].copy_from_slice(&behavior.registry_id.to_le_bytes());
                        info[136..144].copy_from_slice(&behavior.max_buffer_length.to_le_bytes());
                        info[144..152].copy_from_slice(&behavior.rec_working_set.to_le_bytes());
                        info[152..160].copy_from_slice(&(64u64 << 20).to_le_bytes());
                        info[160..168].copy_from_slice(&behavior.gpu_family_mask.to_le_bytes());
                        info[168..172].copy_from_slice(&1024u32.to_le_bytes());
                        info[172..176].copy_from_slice(&1024u32.to_le_bytes());
                        info[176..180].copy_from_slice(&64u32.to_le_bytes());
                        info[180..184].copy_from_slice(&32768u32.to_le_bytes());
                        info[184..188].copy_from_slice(&16384u32.to_le_bytes());
                        info[188..192].copy_from_slice(&behavior.features.to_le_bytes());
                        resp[4..8].copy_from_slice(&(KMTL_DEV_INFO_LEN as u32).to_le_bytes());
                        extra.extend_from_slice(&info);
                    }
                    KMTL_OP_CREATE_TEXTURE => {
                        if (behavior.features & KMTL_FEAT_GRAPHICS) != 0 {
                            let h = next_handle;
                            next_handle += 1;
                            resp[8..16].copy_from_slice(&h.to_le_bytes());
                        } else {
                            resp = make_error_resp(KMTL_ERR_UNSUPP);
                        }
                    }
                    KMTL_OP_CLIENT_OPEN | KMTL_OP_CLIENT_CLOSE | KMTL_OP_DESTROY_BUFFER
                    | KMTL_OP_DESTROY_QUEUE => {}
                    KMTL_OP_CREATE_BUFFER => {
                        let length = read_u64_le(req, 24);
                        let opts = read_u64_le(req, 32);
                        let storage_mode = (opts & KMTL_RESOURCE_STORAGE_MODE_MASK)
                            >> KMTL_RESOURCE_STORAGE_MODE_SHIFT;
                        let h = next_handle;
                        next_handle += 1;
                        resp[8..16].copy_from_slice(&h.to_le_bytes());
                        if storage_mode == KMTL_STORAGE_MODE_PRIVATE {
                            resp[16..24].copy_from_slice(&KMTL_SHM_OFFSET_NONE.to_le_bytes());
                        } else {
                            let aligned = (length + 0x3fff) & !0x3fff;
                            resp[16..24].copy_from_slice(&next_shm_off.to_le_bytes());
                            next_shm_off += aligned;
                        }
                        resp[24..32].copy_from_slice(&length.to_le_bytes());
                    }
                    KMTL_OP_CREATE_QUEUE => {
                        let h = next_handle;
                        next_handle += 1;
                        resp[8..16].copy_from_slice(&h.to_le_bytes());
                    }
                    KMTL_OP_COMMIT_COMMAND_BUFFER => {
                        // Parse blit fill commands if present to verify GPU zeroization.
                        let mut off = 0usize;
                        while off + 8 <= in_payload.len() {
                            let op = u16::from_le_bytes(in_payload[off..off + 2].try_into().unwrap());
                            let sz = u32::from_le_bytes(in_payload[off + 4..off + 8].try_into().unwrap())
                                as usize;
                            if sz < 8 || off + sz > in_payload.len() {
                                break;
                            }
                            if op == KMTL_CMD_BLIT_FILL_BUFFER && sz >= 40 {
                                let dst = read_u64_le(&in_payload, off + 8);
                                let len = read_u64_le(&in_payload, off + 24);
                                let val = in_payload[off + 32];
                                behavior.blit_fills.lock().unwrap().push((dst, len, val));
                            }
                            off += sz;
                        }
                        if let Some(ref entered) = behavior.commit_entered {
                            let mut g = entered.0.lock().unwrap();
                            *g = true;
                            entered.1.notify_all();
                        }
                        if let Some(ref gate) = behavior.commit_gate {
                            let mut open = gate.0.lock().unwrap();
                            while !*open {
                                open = gate.1.wait(open).unwrap();
                            }
                        }
                    }
                    _ => {
                        resp = make_error_resp(KMTL_ERR_UNSUPP);
                    }
                }
                if worker_sock.write_all(&resp).is_err() {
                    break;
                }
                if !extra.is_empty() && worker_sock.write_all(&extra).is_err() {
                    break;
                }
            }
        });
        (vmm_sock, handle)
    }

    struct TestBar4Mapper {
        mapped: Mutex<BTreeMap<u32, (u64, u64)>>,
    }

    impl TestBar4Mapper {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                mapped: Mutex::new(BTreeMap::new()),
            })
        }

        fn active_count(&self) -> usize {
            self.mapped.lock().unwrap().len()
        }
    }

    impl Bar4SliceMapper for TestBar4Mapper {
        fn map_slice(
            &self,
            slice_id: u32,
            bar4_offset: u64,
            backing: Arc<ShmBacking>,
            _dma_coherent: bool,
        ) -> Result<Option<Arc<dyn ShmDirtySync>>, String> {
            self.mapped
                .lock()
                .unwrap()
                .insert(slice_id, (bar4_offset, backing.size()));
            Ok(None)
        }
        fn unmap_slice(&self, slice_id: u32) {
            self.mapped.lock().unwrap().remove(&slice_id);
        }
        fn bar4_gpa(&self) -> Option<u64> {
            Some(0x80_0000_0000)
        }
    }

    struct RecordingZeroizer {
        events: Mutex<Vec<VramZeroizeEvent>>,
    }

    impl RecordingZeroizer {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                events: Mutex::new(Vec::new()),
            })
        }
    }

    impl VramZeroizer for RecordingZeroizer {
        fn on_zeroize(&self, event: &VramZeroizeEvent) {
            self.events.lock().unwrap().push(event.clone());
        }
    }

    struct TestVirtioHarness {
        mem: Arc<GuestMemory>,
        vpci: Arc<VirtioPciDevice>,
        spi_backend: Arc<crate::irq::test_util::MockSpiBackend>,
        desc_gpa: u64,
        avail_gpa: u64,
        used_gpa: u64,
        qsize: u16,
        slot_stride: u64,
        next_avail: AtomicU32,
        next_used: AtomicU32,
        next_buf_slot: AtomicU32,
    }

    impl TestVirtioHarness {
        fn new(metal: Arc<VirtioMetal>) -> Self {
            Self::with_queue_size(metal, 32)
        }

        fn with_queue_size(metal: Arc<VirtioMetal>, qsize: u16) -> Self {
            use crate::irq::test_util::MockSpiBackend;
            use crate::irq::SpiMux;
            use crate::memory::RAM_BASE;
            use crate::virtio::pci::{
                COMMON_DEVICE_STATUS, COMMON_DRIVER_FEATURE, COMMON_DRIVER_FEATURE_SELECT,
                COMMON_QUEUE_DESC, COMMON_QUEUE_DEVICE, COMMON_QUEUE_DRIVER, COMMON_QUEUE_ENABLE,
                COMMON_QUEUE_SELECT, COMMON_QUEUE_SIZE,
            };
            use crate::virtio::{VIRTIO_STATUS_DRIVER_OK, VIRTIO_STATUS_FEATURES_OK};
            const VIRTIO_STATUS_ACKNOWLEDGE: u8 = 1;
            const VIRTIO_STATUS_DRIVER: u8 = 2;

            let slot_stride: u64 = if qsize <= 32 { 0x20000 } else { 0x4000 };
            let mem_len = (4 * 1024 * 1024usize)
                .max(0x20000 + ((qsize as usize) / 2) * (slot_stride as usize));
            let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; mem_len]));
            let spi_backend = MockSpiBackend::new();
            let mux = SpiMux::new(spi_backend.clone());
            let vpci = Arc::new(VirtioPciDevice::new(
                Box::new(VirtioMetalAdapter(Arc::clone(&metal))),
                Arc::clone(&mem),
                mux.line(9, 3),
            ));
            metal.set_vpci(&vpci);
            vpci.set_bus_master(true);

            let desc_gpa = RAM_BASE + 0x1000;
            let avail_gpa = RAM_BASE + 0x6000;
            let used_gpa = RAM_BASE + 0x8000;

            vpci.bar_write(COMMON_DRIVER_FEATURE_SELECT, &1u32.to_le_bytes());
            vpci.bar_write(COMMON_DRIVER_FEATURE, &1u32.to_le_bytes());
            vpci.bar_write(
                COMMON_DEVICE_STATUS,
                &[VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK],
            );
            vpci.bar_write(COMMON_QUEUE_SELECT, &0u16.to_le_bytes());
            vpci.bar_write(COMMON_QUEUE_SIZE, &qsize.to_le_bytes());
            vpci.bar_write(COMMON_QUEUE_DESC, &desc_gpa.to_le_bytes());
            vpci.bar_write(COMMON_QUEUE_DRIVER, &avail_gpa.to_le_bytes());
            vpci.bar_write(COMMON_QUEUE_DEVICE, &used_gpa.to_le_bytes());
            vpci.bar_write(COMMON_QUEUE_ENABLE, &1u16.to_le_bytes());
            vpci.bar_write(
                COMMON_DEVICE_STATUS,
                &[VIRTIO_STATUS_ACKNOWLEDGE
                    | VIRTIO_STATUS_DRIVER
                    | VIRTIO_STATUS_FEATURES_OK
                    | VIRTIO_STATUS_DRIVER_OK],
            );

            Self {
                mem,
                vpci,
                spi_backend,
                desc_gpa,
                avail_gpa,
                used_gpa,
                qsize,
                slot_stride,
                next_avail: AtomicU32::new(0),
                next_used: AtomicU32::new(0),
                next_buf_slot: AtomicU32::new(0),
            }
        }

        #[allow(clippy::too_many_arguments)]
        fn submit_async(
            &self,
            opcode: u32,
            client_id: u32,
            handle: u64,
            arg0: u64,
            arg1: u64,
            in_payload: &[u8],
            out_extra_cap: usize,
        ) -> (u16, u64) {
            use crate::memory::RAM_BASE;
            use crate::pci::VIRTIO_NOTIFY_OFF;

            let max_slots = (self.qsize / 2) as u32;
            let slot = self.next_buf_slot.fetch_add(1, Ordering::AcqRel) % max_slots;
            let d_in = (slot * 2) as u16;
            let d_out = d_in + 1;
            let req_gpa = RAM_BASE + 0x20000 + (slot as u64) * self.slot_stride;
            let resp_gpa = req_gpa + self.slot_stride / 2;

            let mut req_buf = Vec::with_capacity(KMTL_REQ_HDR_LEN + in_payload.len());
            req_buf.extend_from_slice(&KMTL_MAGIC.to_le_bytes());
            req_buf.extend_from_slice(&KMTL_PROTO_VERSION.to_le_bytes());
            req_buf.extend_from_slice(&opcode.to_le_bytes());
            req_buf.extend_from_slice(&client_id.to_le_bytes());
            req_buf.extend_from_slice(&handle.to_le_bytes());
            req_buf.extend_from_slice(&arg0.to_le_bytes());
            req_buf.extend_from_slice(&arg1.to_le_bytes());
            req_buf.extend_from_slice(in_payload);
            self.mem.write_slice(req_gpa, &req_buf).unwrap();

            let resp_len = KMTL_RESP_HDR_LEN + out_extra_cap;
            self.mem.write_slice(resp_gpa, &vec![0u8; resp_len]).unwrap();

            let write_desc = |idx: u16, addr: u64, len: u32, flags: u16, next: u16| {
                let mut raw = [0u8; 16];
                raw[0..8].copy_from_slice(&addr.to_le_bytes());
                raw[8..12].copy_from_slice(&len.to_le_bytes());
                raw[12..14].copy_from_slice(&flags.to_le_bytes());
                raw[14..16].copy_from_slice(&next.to_le_bytes());
                self.mem
                    .write_slice(self.desc_gpa + (idx as u64) * 16, &raw)
                    .unwrap();
            };
            // VIRTQ_DESC_F_NEXT = 1, VIRTQ_DESC_F_WRITE = 2
            write_desc(d_in, req_gpa, req_buf.len() as u32, 1, d_out);
            write_desc(d_out, resp_gpa, resp_len as u32, 2, 0);

            let avail_idx = self.next_avail.fetch_add(1, Ordering::AcqRel) as u16;
            let ring_off = self.avail_gpa + 4 + ((avail_idx % self.qsize) as u64) * 2;
            self.mem.write_slice(ring_off, &d_in.to_le_bytes()).unwrap();
            let new_idx = avail_idx.wrapping_add(1);
            self.mem
                .write_slice(self.avail_gpa + 2, &new_idx.to_le_bytes())
                .unwrap();

            self.vpci
                .bar_write(VIRTIO_NOTIFY_OFF as u64, &0u16.to_le_bytes());
            (d_in, resp_gpa)
        }

        fn wait_completion(&self, timeout: Duration) -> Option<(u16, u32)> {
            let deadline = Instant::now() + timeout;
            loop {
                let mut idx_bytes = [0u8; 2];
                self.mem
                    .read_slice(self.used_gpa + 2, &mut idx_bytes)
                    .unwrap();
                let used_idx = u16::from_le_bytes(idx_bytes);
                let cur = self.next_used.load(Ordering::Acquire) as u16;
                if used_idx != cur {
                    let elem_off = self.used_gpa + 4 + ((cur % self.qsize) as u64) * 8;
                    let mut raw = [0u8; 8];
                    self.mem.read_slice(elem_off, &mut raw).unwrap();
                    let head = u32::from_le_bytes(raw[0..4].try_into().unwrap()) as u16;
                    let len = u32::from_le_bytes(raw[4..8].try_into().unwrap());
                    self.next_used.store(cur.wrapping_add(1) as u32, Ordering::Release);
                    return Some((head, len));
                }
                if Instant::now() >= deadline {
                    return None;
                }
                thread::sleep(Duration::from_millis(1));
            }
        }

        #[allow(clippy::too_many_arguments)]
        fn rpc(
            &self,
            opcode: u32,
            client_id: u32,
            handle: u64,
            arg0: u64,
            arg1: u64,
            in_payload: &[u8],
            out_extra_cap: usize,
        ) -> ([u8; KMTL_RESP_HDR_LEN], Vec<u8>) {
            let (head, resp_gpa) =
                self.submit_async(opcode, client_id, handle, arg0, arg1, in_payload, out_extra_cap);
            let (done_head, _len) = self
                .wait_completion(Duration::from_secs(2))
                .expect("RPC timed out");
            assert_eq!(done_head, head);
            let mut resp_hdr = [0u8; KMTL_RESP_HDR_LEN];
            self.mem.read_slice(resp_gpa, &mut resp_hdr).unwrap();
            let extra_len = read_u32_le(&resp_hdr, 4) as usize;
            let mut extra = vec![0u8; extra_len];
            if extra_len > 0 {
                self.mem
                    .read_slice(resp_gpa + KMTL_RESP_HDR_LEN as u64, &mut extra)
                    .unwrap();
            }
            (resp_hdr, extra)
        }
    }

    #[test]
    fn hotplug_multi_gpu_0_to_2_to_1_to_0_and_zero_hol_blocking() {
        use crate::pci::VIRTIO_ISR_OFF;

        let mapper = TestBar4Mapper::new();
        let zeroizer = RecordingZeroizer::new();
        let policy = HotplugPolicy {
            max_slots: 16,
            min_lease_floor: Duration::from_millis(5),
            rate_per_sec: 100.0,
            rate_burst: 16.0,
            prewarm_pool_cap: 0,
            ..Default::default()
        };
        let metal = VirtioMetal::new_dormant(
            256u64 << 30,
            policy,
            Some(Arc::clone(&mapper) as Arc<dyn Bar4SliceMapper>),
            None,
            None,
        )
        .unwrap();
        metal.set_zeroizer(Arc::clone(&zeroizer) as Arc<dyn VramZeroizer>);
        let harness = TestVirtioHarness::new(Arc::clone(&metal));

        // 0 active devices: dormant, LIST_DEVICES returns 0 entries, GET_DEVICE_INFO returns NOENT
        assert!(metal.is_dormant());
        assert_eq!(metal.active_device_count(), 0);
        assert_eq!(metal.topology_epoch(), 0);
        assert_eq!(mapper.active_count(), 0);

        let (resp0, extra0) = harness.rpc(KMTL_OP_LIST_DEVICES, 0, 0, 0, 0, &[], 4096);
        assert_eq!(i32::from_le_bytes(resp0[0..4].try_into().unwrap()), 0);
        assert_eq!(read_u64_le(&extra0, 0), 0); // topology_epoch
        assert_eq!(read_u32_le(&extra0, 8), 0); // count
        assert_eq!(read_u32_le(&extra0, 12), 0); // total_count

        let (info_err, _) = harness.rpc(KMTL_OP_GET_DEVICE_INFO, 0, 0, 0, 0, &[], 256);
        assert_eq!(
            i32::from_le_bytes(info_err[0..4].try_into().unwrap()),
            KMTL_ERR_NOENT
        );

        // Attach slot 0 (fast) and slot 1 (slow gated) -> 0 -> 2
        let (sock0, w0) = spawn_mock_worker(MockWorkerBehavior::fast("FastGPU-0", 0x100));
        let shm0 = ShmBacking::new_anonymous(4 << 20).unwrap();
        let s0 = metal
            .attach_slot_with_stream(
                AttachRequest {
                    spec: "fast:0".to_string(),
                    slot_id: Some(0),
                    memory_bytes: 4 << 20,
                    ..Default::default()
                },
                sock0,
                shm0,
                false,
            )
            .unwrap();
        assert_eq!(s0.slot_id, 0);
        assert!(!metal.is_dormant());
        assert_eq!(metal.topology_epoch(), 1);
        assert!(harness.spi_backend.level(9));
        let mut isr = [0u8; 1];
        harness.vpci.bar_read(VIRTIO_ISR_OFF as u64, &mut isr);
        assert_ne!(isr[0] & 2, 0);

        let gate1 = Arc::new((Mutex::new(false), Condvar::new()));
        let entered1 = Arc::new((Mutex::new(false), Condvar::new()));
        let mut b1 = MockWorkerBehavior::fast("SlowGPU-1", 0x200);
        b1.commit_gate = Some(Arc::clone(&gate1));
        b1.commit_entered = Some(Arc::clone(&entered1));
        let (sock1, w1) = spawn_mock_worker(b1);
        let shm1 = ShmBacking::new_anonymous(4 << 20).unwrap();
        let s1 = metal
            .attach_slot_with_stream(
                AttachRequest {
                    spec: "slow:1".to_string(),
                    slot_id: Some(1),
                    memory_bytes: 4 << 20,
                    ..Default::default()
                },
                sock1,
                shm1,
                false,
            )
            .unwrap();
        assert_eq!(s1.slot_id, 1);
        assert_ne!(s0.bar4_offset, s1.bar4_offset);
        assert_eq!(metal.active_device_count(), 2);
        assert_eq!(metal.topology_epoch(), 2);
        assert_eq!(mapper.active_count(), 2);

        // LIST_DEVICES reports 2 slots
        let (list_r, list_extra) = harness.rpc(KMTL_OP_LIST_DEVICES, 0, 0, 0, 0, &[], 4096);
        assert_eq!(i32::from_le_bytes(list_r[0..4].try_into().unwrap()), 0);
        assert_eq!(read_u32_le(&list_extra, 8), 2);
        assert_eq!(read_u32_le(&list_extra, 12), 2);

        // Open client 1 on slot 0 and client 2 on slot 1
        let (o0, _) = harness.rpc(KMTL_OP_CLIENT_OPEN, 1, 0, 0, s0.generation as u64, &[], 0);
        assert_eq!(i32::from_le_bytes(o0[0..4].try_into().unwrap()), 0);
        let (o1, _) = harness.rpc(KMTL_OP_CLIENT_OPEN, 2, 0, 1, s1.generation as u64, &[], 0);
        assert_eq!(i32::from_le_bytes(o1[0..4].try_into().unwrap()), 0);

        // Block slot 1 inside COMMIT_COMMAND_BUFFER, then verify slot 0 completes immediately (zero HoL blocking)
        let (slow_head, _slow_resp) =
            harness.submit_async(KMTL_OP_COMMIT_COMMAND_BUFFER, 2, 1, 0, 0, &[], 0);
        {
            let mut g = entered1.0.lock().unwrap();
            while !*g {
                g = entered1.1.wait(g).unwrap();
            }
        }
        let (fast_head, fast_resp_gpa) =
            harness.submit_async(KMTL_OP_CREATE_BUFFER, 1, 0, 65536, 0, &[], 0);
        let (done_head, _) = harness
            .wait_completion(Duration::from_millis(500))
            .expect("fast slot 0 must not be head-of-line blocked by slow slot 1");
        assert_eq!(done_head, fast_head);
        let mut fast_hdr = [0u8; KMTL_RESP_HDR_LEN];
        harness.mem.read_slice(fast_resp_gpa, &mut fast_hdr).unwrap();
        assert_eq!(i32::from_le_bytes(fast_hdr[0..4].try_into().unwrap()), 0);

        // Unblock slow slot 1 and close both clients
        {
            let mut g = gate1.0.lock().unwrap();
            *g = true;
            gate1.1.notify_all();
        }
        let (done_slow, _) = harness.wait_completion(Duration::from_secs(2)).unwrap();
        assert_eq!(done_slow, slow_head);

        let _ = harness.rpc(KMTL_OP_CLIENT_CLOSE, 2, 0, 0, 0, &[], 0);
        let _ = harness.rpc(KMTL_OP_CLIENT_CLOSE, 1, 0, 0, 0, &[], 0);

        thread::sleep(Duration::from_millis(8));

        // Detach slot 1 (2 -> 1) and slot 0 (1 -> 0)
        let d1 = metal
            .detach_slot(DetachRequest {
                slot_id: Some(1),
                target: None,
                timeout: Duration::from_millis(200),
                force: false,
            })
            .unwrap();
        assert!(!d1.forced);
        assert_eq!(d1.active_devices, 1);
        assert!(!metal.is_dormant());
        assert_eq!(mapper.active_count(), 1);

        let d0 = metal
            .detach_slot(DetachRequest {
                slot_id: Some(0),
                target: None,
                timeout: Duration::from_millis(200),
                force: false,
            })
            .unwrap();
        assert!(!d0.forced);
        assert_eq!(d0.active_devices, 0);
        assert!(metal.is_dormant());
        assert_eq!(mapper.active_count(), 0);
        assert_eq!(metal.zeroize_pass_count(), 2);
        assert_eq!(zeroizer.events.lock().unwrap().len(), 2);

        w0.join().unwrap();
        w1.join().unwrap();
    }

    #[test]
    fn hotplug_force_detach_timeout_escalation_returns_dev_removed() {
        let policy = HotplugPolicy {
            max_slots: 16,
            min_lease_floor: Duration::from_millis(5),
            rate_per_sec: 100.0,
            rate_burst: 16.0,
            prewarm_pool_cap: 0,
            ..Default::default()
        };
        let metal = VirtioMetal::new_dormant(256u64 << 30, policy, None, None, None).unwrap();
        let harness = TestVirtioHarness::new(Arc::clone(&metal));

        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let entered = Arc::new((Mutex::new(false), Condvar::new()));
        let mut b = MockWorkerBehavior::fast("HungGPU", 0x300);
        b.commit_gate = Some(Arc::clone(&gate));
        b.commit_entered = Some(Arc::clone(&entered));
        let (sock, w) = spawn_mock_worker(b);
        let shm = ShmBacking::new_anonymous(4 << 20).unwrap();

        metal
            .attach_slot_with_stream(
                AttachRequest {
                    spec: "hung".to_string(),
                    slot_id: Some(0),
                    memory_bytes: 4 << 20,
                    ..Default::default()
                },
                sock,
                shm,
                false,
            )
            .unwrap();

        let (o, _) = harness.rpc(KMTL_OP_CLIENT_OPEN, 7, 0, 0, 0, &[], 0);
        assert_eq!(i32::from_le_bytes(o[0..4].try_into().unwrap()), 0);

        // Submit hung CB
        let (cb_head, cb_resp_gpa) =
            harness.submit_async(KMTL_OP_COMMIT_COMMAND_BUFFER, 7, 1, 0, 0, &[], 0);
        {
            let mut g = entered.0.lock().unwrap();
            while !*g {
                g = entered.1.wait(g).unwrap();
            }
        }

        thread::sleep(Duration::from_millis(8));
        let start = Instant::now();
        let rep = metal
            .detach_slot(DetachRequest {
                slot_id: Some(0),
                target: None,
                timeout: Duration::from_millis(25),
                force: false,
            })
            .unwrap();
        assert!(rep.forced);
        assert_eq!(rep.failed_inflight, 1);
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(metal.is_dormant());

        // In-flight CB descriptor must be completed with KMTL_ERR_DEV_REMOVED
        let (done_head, _) = harness.wait_completion(Duration::from_secs(1)).unwrap();
        assert_eq!(done_head, cb_head);
        let mut cb_hdr = [0u8; KMTL_RESP_HDR_LEN];
        harness.mem.read_slice(cb_resp_gpa, &mut cb_hdr).unwrap();
        assert_eq!(
            i32::from_le_bytes(cb_hdr[0..4].try_into().unwrap()),
            KMTL_ERR_DEV_REMOVED
        );

        // Subsequent RPC on tombstoned client returns KMTL_ERR_DEV_REMOVED cleanly
        let (post_hdr, _) = harness.rpc(KMTL_OP_CREATE_BUFFER, 7, 0, 4096, 0, &[], 0);
        assert_eq!(
            i32::from_le_bytes(post_hdr[0..4].try_into().unwrap()),
            KMTL_ERR_DEV_REMOVED
        );
        // CLIENT_CLOSE succeeds cleanly on tombstoned client
        let (close_hdr, _) = harness.rpc(KMTL_OP_CLIENT_CLOSE, 7, 0, 0, 0, &[], 0);
        assert_eq!(i32::from_le_bytes(close_hdr[0..4].try_into().unwrap()), 0);

        // Release gate so mock worker thread exits
        {
            let mut g = gate.0.lock().unwrap();
            *g = true;
            gate.1.notify_all();
        }
        w.join().unwrap();
    }

    #[test]
    fn hotplug_antidos_lease_floor_and_token_bucket_rate_limit() {
        let policy = HotplugPolicy {
            max_slots: 16,
            min_lease_floor: Duration::from_millis(5),
            rate_per_sec: 2.0,
            rate_burst: 4.0,
            prewarm_pool_cap: 0,
            ..Default::default()
        };
        let metal = VirtioMetal::new_dormant(256u64 << 30, policy, None, None, None).unwrap();

        // Attach with explicit 30ms lease floor (> 5ms)
        let (sock0, w0) = spawn_mock_worker(MockWorkerBehavior::fast("LeaseGPU", 0x400));
        metal
            .attach_slot_with_stream(
                AttachRequest {
                    spec: "lease".to_string(),
                    slot_id: Some(0),
                    memory_bytes: 4 << 20,
                    lease_min: Duration::from_millis(30),
                    ..Default::default()
                },
                sock0,
                ShmBacking::new_anonymous(4 << 20).unwrap(),
                false,
            )
            .unwrap();

        // Immediate detach rejected with EBUSY (minimum lease floor)
        let err = metal
            .detach_slot(DetachRequest {
                slot_id: Some(0),
                target: None,
                timeout: Duration::from_millis(50),
                force: true,
            })
            .unwrap_err();
        assert!(err.contains("EBUSY"), "expected EBUSY, got: {err}");

        // Wait past lease floor and detach succeeds
        thread::sleep(Duration::from_millis(35));
        metal
            .detach_slot(DetachRequest {
                slot_id: Some(0),
                target: None,
                timeout: Duration::from_millis(50),
                force: false,
            })
            .unwrap();
        w0.join().unwrap();

        // Token bucket exhaustion: burst=4 (we already spent 3 tokens above: attach, failed detach, detach)
        let (sock1, w1) = spawn_mock_worker(MockWorkerBehavior::fast("BurstGPU-1", 0x401));
        metal
            .attach_slot_with_stream(
                AttachRequest {
                    spec: "b1".to_string(),
                    slot_id: Some(1),
                    memory_bytes: 4 << 20,
                    ..Default::default()
                },
                sock1,
                ShmBacking::new_anonymous(4 << 20).unwrap(),
                false,
            )
            .unwrap();

        // Next immediate attach exceeds burst -> EBUSY
        let (sock2, w2) = spawn_mock_worker(MockWorkerBehavior::fast("BurstGPU-2", 0x402));
        let rate_err = metal
            .attach_slot_with_stream(
                AttachRequest {
                    spec: "b2".to_string(),
                    slot_id: Some(2),
                    memory_bytes: 4 << 20,
                    ..Default::default()
                },
                sock2,
                ShmBacking::new_anonymous(4 << 20).unwrap(),
                false,
            )
            .unwrap_err();
        assert!(rate_err.contains("EBUSY"), "expected EBUSY, got: {rate_err}");

        metal.shutdown();
        w1.join().unwrap();
        w2.join().unwrap();
    }

    #[test]
    fn hotplug_vram_zeroization_gpu_blit_and_shm_scrub() {
        let zeroizer = RecordingZeroizer::new();
        let policy = HotplugPolicy {
            max_slots: 16,
            min_lease_floor: Duration::from_millis(5),
            rate_per_sec: 100.0,
            rate_burst: 16.0,
            prewarm_pool_cap: 0,
            ..Default::default()
        };
        let metal = VirtioMetal::new_dormant(256u64 << 30, policy, None, None, None).unwrap();
        metal.set_zeroizer(Arc::clone(&zeroizer) as Arc<dyn VramZeroizer>);
        let harness = TestVirtioHarness::new(Arc::clone(&metal));

        let behavior = MockWorkerBehavior::fast("ZeroizeGPU", 0x500);
        let blit_fills = Arc::clone(&behavior.blit_fills);
        let reset_count = Arc::clone(&behavior.reset_count);
        let (sock, w) = spawn_mock_worker(behavior);
        let shm = ShmBacking::new_anonymous(4 << 20).unwrap();
        // Write tenant secrets into SHM backing
        unsafe {
            std::ptr::write_bytes(shm.host_ptr(), 0xA5, 4096);
        }

        metal
            .attach_slot_with_stream(
                AttachRequest {
                    spec: "zeroize".to_string(),
                    slot_id: Some(0),
                    memory_bytes: 4 << 20,
                    ..Default::default()
                },
                sock,
                shm,
                false,
            )
            .unwrap();

        let _ = harness.rpc(KMTL_OP_CLIENT_OPEN, 3, 0, 0, 0, &[], 0);
        // Allocate both shared and private buffers and leave client open so detach forces zeroize pass
        let (buf_sh, _) = harness.rpc(KMTL_OP_CREATE_BUFFER, 3, 0, 1 << 20, 0, &[], 0);
        let h_sh = read_u64_le(&buf_sh, 8);
        let (buf_pr, _) = harness.rpc(
            KMTL_OP_CREATE_BUFFER,
            3,
            0,
            2 << 20,
            KMTL_STORAGE_MODE_PRIVATE << KMTL_RESOURCE_STORAGE_MODE_SHIFT,
            &[],
            0,
        );
        let h_pr = read_u64_le(&buf_pr, 8);

        thread::sleep(Duration::from_millis(8));
        let rep = metal
            .detach_slot(DetachRequest {
                slot_id: Some(0),
                target: None,
                timeout: Duration::from_millis(10),
                force: false,
            })
            .unwrap();
        assert!(rep.forced);
        assert!(rep.gpu_blit_executed);
        assert!(rep.zeroized_bytes >= (4 << 20));
        assert_eq!(reset_count.load(Ordering::Acquire), 1);

        let fills = blit_fills.lock().unwrap();
        assert_eq!(fills.len(), 2);
        assert!(fills.iter().any(|&(h, sz, val)| h == h_sh && sz == (1 << 20) && val == 0));
        assert!(fills.iter().any(|&(h, sz, val)| h == h_pr && sz == (2 << 20) && val == 0));

        let events = zeroizer.events.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert!(events[0].gpu_blit_executed);
        assert_eq!(events[0].buffer_count, 2);

        w.join().unwrap();
    }

    #[test]
    fn hotplug_pb_scale_64bit_private_zero_bar4_and_unbounded_slot_id() {
        assert_eq!(parse_gpu_bar_size("256G").unwrap(), 256u64 << 30);
        assert_eq!(parse_gpu_bar_size("1T").unwrap(), 1u64 << 40);
        assert_eq!(parse_gpu_bar_size("4TiB").unwrap(), 4u64 << 40);
        assert_eq!(parse_gpu_bar_size("16T").unwrap(), 16u64 << 40);
        assert!(parse_gpu_bar_size("32M").is_err());
        assert!(parse_gpu_bar_size("64T").is_err());

        let policy = HotplugPolicy {
            max_slots: 64,
            min_lease_floor: Duration::from_millis(5),
            rate_per_sec: 100.0,
            rate_burst: 16.0,
            prewarm_pool_cap: 2,
            ..Default::default()
        };
        // 4 TiB BAR4 virtual aperture
        let metal = VirtioMetal::new_dormant(4u64 << 40, policy, None, None, None).unwrap();
        let harness = TestVirtioHarness::new(Arc::clone(&metal));

        // Attach at slot_id = 1000 (proves no 16-slot protocol cap) with 2 PiB private VRAM
        let (sock, w) = spawn_mock_worker(MockWorkerBehavior::fast("PBScale-GPU", 0x999));
        let s = metal
            .attach_slot_with_stream(
                AttachRequest {
                    spec: "remote:cluster-pb".to_string(),
                    slot_id: Some(1000),
                    memory_bytes: 8 << 20,
                    private_vram_bytes: Some(2u64 << 50),
                    ..Default::default()
                },
                sock,
                ShmBacking::new_anonymous(8 << 20).unwrap(),
                true,
            )
            .unwrap();
        assert_eq!(s.slot_id, 1000);
        assert_eq!(s.private_vram_bytes, 2u64 << 50);

        let (list_r, list_extra) = harness.rpc(KMTL_OP_LIST_DEVICES, 0, 0, 0, 0, &[], 4096);
        assert_eq!(i32::from_le_bytes(list_r[0..4].try_into().unwrap()), 0);
        assert_eq!(read_u32_le(&list_extra, 8), 1);
        let entry = &list_extra[KMTL_LIST_DEVICES_HDR_LEN..KMTL_LIST_DEVICES_HDR_LEN + KMTL_DEVICE_SLOT_INFO_LEN];
        assert_eq!(read_u32_le(entry, 0), 1000);
        assert_eq!(read_u64_le(entry, 32), 2u64 << 50); // 2 PiB private_vram_bytes

        // Open slot_id = 1000 and allocate a zero-BAR4 MTLStorageModePrivate 64 GiB buffer
        let (o, _) = harness.rpc(KMTL_OP_CLIENT_OPEN, 42, 0, 1000, s.generation as u64, &[], 0);
        assert_eq!(i32::from_le_bytes(o[0..4].try_into().unwrap()), 0);
        assert_eq!(read_u64_le(&o, 16), 1000);

        // Compute-only Linux slots must not advertise KMTL_FEAT_GRAPHICS and must reject graphics opcodes.
        let slot_flags = read_u32_le(entry, 48 + 188);
        assert_eq!(slot_flags & KMTL_FEAT_GRAPHICS, 0);
        let (gfx_r, _) = harness.rpc(KMTL_OP_CREATE_TEXTURE, 42, 0, 0, 0, &[0u8; 80], 0);
        assert_eq!(i32::from_le_bytes(gfx_r[0..4].try_into().unwrap()), KMTL_ERR_UNSUPP);
        let (rpso_r, _) = harness.rpc(KMTL_OP_CREATE_RENDER_PIPELINE, 42, 0, 0, 0, &[0u8; 192], 0);
        assert_eq!(i32::from_le_bytes(rpso_r[0..4].try_into().unwrap()), KMTL_ERR_UNSUPP);

        let (priv_buf, _) = harness.rpc(
            KMTL_OP_CREATE_BUFFER,
            42,
            0,
            64u64 << 30,
            KMTL_STORAGE_MODE_PRIVATE << KMTL_RESOURCE_STORAGE_MODE_SHIFT,
            &[],
            0,
        );
        assert_eq!(i32::from_le_bytes(priv_buf[0..4].try_into().unwrap()), 0);
        assert_eq!(read_u64_le(&priv_buf, 16), KMTL_SHM_OFFSET_NONE);
        assert_eq!(read_u64_le(&priv_buf, 24), 64u64 << 30);

        let _ = harness.rpc(KMTL_OP_CLIENT_CLOSE, 42, 0, 0, 0, &[], 0);

        // Verify JSON parsing and GPU_LS formatting
        let ls_json = metal.handle_control_command("GPU_LS").unwrap();
        assert!(ls_json.contains("\"slot_id\":1000"));
        assert!(ls_json.contains("2251799813685248")); // 2 PiB in bytes

        let parsed_attach = parse_attach_request_json(
            r#"{"spec":"remote:h200","slot_id":32,"memory_mb":256,"lease_min_ms":20,"timeout_ms":5000}"#,
        )
        .unwrap();
        assert_eq!(parsed_attach.spec, "remote:h200");
        assert_eq!(parsed_attach.slot_id, Some(32));
        assert_eq!(parsed_attach.memory_bytes, 256u64 << 20);
        assert_ne!(parsed_attach.flags & KMTL_SLOT_FLAG_REMOTE, 0);

        let parsed_detach =
            parse_detach_request_json(r#"{"dev":"gpu1000","timeout_ms":1000,"force":true}"#)
                .unwrap();
        assert_eq!(parsed_detach.target.as_deref(), Some("gpu1000"));
        assert!(parsed_detach.force);

        // Graceful detach stashes clean worker into prewarm pool, drain_prewarmed_pool clears it
        thread::sleep(Duration::from_millis(8));
        metal
            .detach_slot(DetachRequest {
                slot_id: None,
                target: Some("gpu1000".to_string()),
                timeout: Duration::from_millis(200),
                force: false,
            })
            .unwrap();
        assert_eq!(metal.prewarmed_count(), 1);
        metal.drain_prewarmed_pool();
        assert_eq!(metal.prewarmed_count(), 0);
        assert!(metal.is_dormant());
        w.join().unwrap();
    }

    #[test]
    fn gpu_capability_profile_validation_capping_and_rpc_gating() {
        // 1. Contradiction validation and JSON parsing.
        assert!(GpuProfile {
            mode: GpuMode::Auto,
            min_metal: Some(4),
            max_metal: Some(3),
            min_family: None,
            max_family: None,
        }
        .validate_config()
        .is_err());

        assert!(GpuProfile {
            mode: GpuMode::Auto,
            min_metal: None,
            max_metal: None,
            min_family: Some(GpuFamily::Apple(9)),
            max_family: Some(GpuFamily::Apple(7)),
        }
        .validate_config()
        .is_err());

        assert!(GpuProfile {
            mode: GpuMode::Auto,
            min_metal: Some(4),
            max_metal: None,
            min_family: None,
            max_family: Some(GpuFamily::Apple(7)),
        }
        .validate_config()
        .is_err());

        let parsed = parse_attach_request_json(
            r#"{"spec":"local","mode":"compute","min_metal":2,"max_metal":"metal3","min_family":"apple7","max_family":"apple7"}"#,
        )
        .unwrap();
        assert_eq!(parsed.profile.mode, GpuMode::Compute);
        assert_eq!(parsed.profile.min_metal, Some(2));
        assert_eq!(parsed.profile.max_metal, Some(3));
        assert_eq!(parsed.profile.min_family, Some(GpuFamily::Apple(7)));
        assert_eq!(parsed.profile.max_family, Some(GpuFamily::Apple(7)));

        assert!(parse_attach_request_json(r#"{"mode":"render"}"#).is_err());
        assert!(parse_attach_request_json(r#"{"min_metal":4,"max_metal":3}"#).is_err());
        assert!(parse_attach_request_json(r#"{"min_family":"apple9","max_family":"apple7"}"#).is_err());

        let policy = HotplugPolicy {
            max_slots: 16,
            min_lease_floor: Duration::from_millis(5),
            rate_per_sec: 100.0,
            rate_burst: 32.0,
            prewarm_pool_cap: 2,
            ..Default::default()
        };
        let metal = VirtioMetal::new_dormant(256u64 << 20, policy, None, None, None).unwrap();
        let harness = TestVirtioHarness::new(Arc::clone(&metal));

        // 2. Compute-only Linux worker MUST reject mode=graphics cleanly.
        let (comp_sock, comp_w) = spawn_mock_worker(MockWorkerBehavior::fast("H100-Compute", 0x100));
        let err = metal
            .attach_slot_with_stream(
                AttachRequest {
                    spec: "vk".to_string(),
                    memory_bytes: 8 << 20,
                    profile: GpuProfile {
                        mode: GpuMode::Graphics,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                comp_sock,
                ShmBacking::new_anonymous(8 << 20).unwrap(),
                false,
            )
            .unwrap_err();
        assert!(err.contains("KMTL_FEAT_GRAPHICS"), "unexpected error: {err}");
        assert!(metal.is_dormant());
        comp_w.join().unwrap();

        // 3. Graphics-capable mock worker capped to compute + metal3 + apple7.
        let (gfx_sock, gfx_w) =
            spawn_mock_worker(MockWorkerBehavior::graphics_capable_gpu("Kido Virtual GPU", 0x505));
        let summary = metal
            .attach_slot_with_stream(
                AttachRequest {
                    spec: "local".to_string(),
                    slot_id: Some(0),
                    memory_bytes: 8 << 20,
                    profile: GpuProfile {
                        mode: GpuMode::Compute,
                        min_metal: Some(2),
                        max_metal: Some(3),
                        min_family: Some(GpuFamily::Apple(7)),
                        max_family: Some(GpuFamily::Apple(7)),
                    },
                    ..Default::default()
                },
                gfx_sock,
                ShmBacking::new_anonymous(8 << 20).unwrap(),
                true,
            )
            .unwrap();
        assert_eq!(summary.mode, "compute");
        assert_eq!(summary.metal_api, "metal3");
        assert_eq!(summary.family, "apple7");
        assert_eq!(summary.features & KMTL_FEAT_GRAPHICS as u64, 0);
        assert_eq!(summary.features & KMTL_FEAT_BFLOAT16 as u64, 0);
        assert_ne!(summary.features & KMTL_FEAT_SIMDGROUP_MATRIX as u64, 0);
        assert_ne!(summary.gpu_family_mask & KMTL_FAM_APPLE7, 0);
        assert_eq!(
            summary.gpu_family_mask & (KMTL_FAM_APPLE8 | KMTL_FAM_APPLE9 | KMTL_FAM_APPLE10),
            0
        );
        assert_ne!(summary.gpu_family_mask & KMTL_FAM_METAL3, 0);
        assert_eq!(summary.gpu_family_mask & KMTL_FAM_METAL4, 0);

        // Verify PCI config flags mask off KMTL_FEAT_GRAPHICS.
        let mut cfg_flags = [0u8; 4];
        VirtioMetalAdapter(Arc::clone(&metal)).read_config(12, &mut cfg_flags);
        assert_eq!(u32::from_le_bytes(cfg_flags) & KMTL_FEAT_GRAPHICS, 0);

        // Verify GET_DEVICE_INFO returns the masked capabilities.
        let (info_r, info_extra) = harness.rpc(KMTL_OP_GET_DEVICE_INFO, 0, 0, 0, 0, &[], 256);
        assert_eq!(i32::from_le_bytes(info_r[0..4].try_into().unwrap()), 0);
        assert_eq!(read_u64_le(&info_extra, 160), summary.gpu_family_mask);
        assert_eq!(read_u32_le(&info_extra, 188) as u64, summary.features);

        // Verify GPU_LS JSON exposes mode, metal_api, family, features, gpu_family_mask.
        let ls = metal.handle_control_command("GPU_LS").unwrap();
        assert!(ls.contains("\"mode\":\"compute\""), "ls={ls}");
        assert!(ls.contains("\"metal_api\":\"metal3\""), "ls={ls}");
        assert!(ls.contains("\"family\":\"apple7\""), "ls={ls}");
        assert!(ls.contains("\"features\":"), "ls={ls}");
        assert!(ls.contains("\"gpu_family_mask\":"), "ls={ls}");

        // Open client on compute-only capped slot: graphics opcodes and render commands must fail with KMTL_ERR_UNSUPP.
        let (open_r, _) = harness.rpc(KMTL_OP_CLIENT_OPEN, 7, 0, 0, summary.generation as u64, &[], 0);
        assert_eq!(i32::from_le_bytes(open_r[0..4].try_into().unwrap()), 0);
        let (tex_r, _) = harness.rpc(KMTL_OP_CREATE_TEXTURE, 7, 0, 0, 0, &[0u8; 80], 0);
        assert_eq!(i32::from_le_bytes(tex_r[0..4].try_into().unwrap()), KMTL_ERR_UNSUPP);

        let (q_r, _) = harness.rpc(KMTL_OP_CREATE_QUEUE, 7, 0, 0, 0, &[], 0);
        assert_eq!(i32::from_le_bytes(q_r[0..4].try_into().unwrap()), 0);
        let q_handle = read_u64_le(&q_r, 8);

        // Build a command stream containing KMTL_CMD_BEGIN_RENDER_PASS (op=40) and confirm rejection.
        let mut render_cmd = vec![0u8; 16];
        render_cmd[0..2].copy_from_slice(&40u16.to_le_bytes());
        render_cmd[4..8].copy_from_slice(&16u32.to_le_bytes());
        let (cb_render_r, _) = harness.rpc(
            KMTL_OP_COMMIT_COMMAND_BUFFER,
            7,
            q_handle,
            0,
            0,
            &render_cmd,
            0,
        );
        assert_eq!(
            i32::from_le_bytes(cb_render_r[0..4].try_into().unwrap()),
            KMTL_ERR_UNSUPP
        );

        // Compute/blit command stream still succeeds on the same compute-only slot.
        let mut blit_cmd = vec![0u8; 16];
        blit_cmd[0..2].copy_from_slice(&KMTL_CMD_BEGIN_BLIT.to_le_bytes());
        blit_cmd[4..8].copy_from_slice(&8u32.to_le_bytes());
        blit_cmd[8..10].copy_from_slice(&KMTL_CMD_END_ENCODER.to_le_bytes());
        blit_cmd[12..16].copy_from_slice(&8u32.to_le_bytes());
        let (cb_blit_r, _) = harness.rpc(
            KMTL_OP_COMMIT_COMMAND_BUFFER,
            7,
            q_handle,
            0,
            0,
            &blit_cmd,
            0,
        );
        assert_eq!(i32::from_le_bytes(cb_blit_r[0..4].try_into().unwrap()), 0);
        let _ = harness.rpc(KMTL_OP_CLIENT_CLOSE, 7, 0, 0, 0, &[], 0);

        // 4. Graphics-enabled slot on another graphics-capable worker allows CREATE_TEXTURE.
        let (gfx2_sock, gfx2_w) =
            spawn_mock_worker(MockWorkerBehavior::graphics_capable_gpu("Kido Virtual GPU", 0x506));
        let s1 = metal
            .attach_slot_with_stream(
                AttachRequest {
                    spec: "local".to_string(),
                    slot_id: Some(1),
                    memory_bytes: 8 << 20,
                    profile: GpuProfile {
                        mode: GpuMode::Graphics,
                        min_metal: Some(4),
                        max_metal: None,
                        min_family: Some(GpuFamily::Apple(10)),
                        max_family: None,
                    },
                    ..Default::default()
                },
                gfx2_sock,
                ShmBacking::new_anonymous(8 << 20).unwrap(),
                false,
            )
            .unwrap();
        assert_eq!(s1.mode, "graphics");
        assert_eq!(s1.metal_api, "metal4");
        assert_eq!(s1.family, "apple10");
        assert_ne!(s1.features & KMTL_FEAT_GRAPHICS as u64, 0);
        assert_eq!(s1.features & KMTL_FEAT_DISPLAY as u64, 0);
        let (eff_no_disp, _) = GpuProfile {
            mode: GpuMode::Graphics,
            ..Default::default()
        }
        .apply(
            (KMTL_FEAT_GRAPHICS | KMTL_FEAT_DISPLAY) as u64,
            KMTL_FAM_COMMON3,
        );
        assert_ne!(eff_no_disp & KMTL_FEAT_GRAPHICS as u64, 0);
        assert_eq!(eff_no_disp & KMTL_FEAT_DISPLAY as u64, 0);
        let (o1, _) = harness.rpc(KMTL_OP_CLIENT_OPEN, 8, 0, 1, s1.generation as u64, &[], 0);
        assert_eq!(i32::from_le_bytes(o1[0..4].try_into().unwrap()), 0);
        let (tex1, _) = harness.rpc(KMTL_OP_CREATE_TEXTURE, 8, 0, 0, 0, &[0u8; 80], 0);
        assert_eq!(i32::from_le_bytes(tex1[0..4].try_into().unwrap()), 0);
        let _ = harness.rpc(KMTL_OP_CLIENT_CLOSE, 8, 0, 0, 0, &[], 0);

        // Detach slot 0 and slot 1 cleanly; verify prewarmed slot 0 preserved raw hardware caps.
        thread::sleep(Duration::from_millis(8));
        metal
            .detach_slot(DetachRequest {
                slot_id: Some(0),
                target: None,
                timeout: Duration::from_millis(200),
                force: false,
            })
            .unwrap();
        {
            let st = metal.state.lock().unwrap();
            assert_eq!(st.prewarmed.len(), 1);
            let raw_flags = read_u32_le(&st.prewarmed[0].dev_info, 188);
            let raw_fam = read_u64_le(&st.prewarmed[0].dev_info, 160);
            assert_ne!(raw_flags & KMTL_FEAT_GRAPHICS, 0);
            assert_ne!(raw_fam & KMTL_FAM_APPLE10, 0);
            assert_ne!(raw_fam & KMTL_FAM_METAL4, 0);
        }
        metal
            .detach_slot(DetachRequest {
                slot_id: Some(1),
                target: None,
                timeout: Duration::from_millis(200),
                force: false,
            })
            .unwrap();
        metal.drain_prewarmed_pool();
        gfx_w.join().unwrap();
        gfx2_w.join().unwrap();
    }

    #[test]
    fn completion_page_bar4_translation_and_detach_signal() {
        let policy = HotplugPolicy {
            max_slots: 16,
            min_lease_floor: Duration::from_millis(1),
            rate_per_sec: 100.0,
            rate_burst: 32.0,
            prewarm_pool_cap: 0,
            ..Default::default()
        };
        let metal = VirtioMetal::new_dormant(256u64 << 20, policy, None, None, None).unwrap();
        let harness = TestVirtioHarness::new(Arc::clone(&metal));

        // Slot 0 occupies BAR4 offset 0..8 MiB so slot 1 gets a non-zero BAR4 offset (8 MiB).
        let (s0_sock, s0_w) = spawn_mock_worker(MockWorkerBehavior::fast("Dummy0", 0x10));
        let _s0 = metal
            .attach_slot_with_stream(
                AttachRequest {
                    spec: "vk0".to_string(),
                    slot_id: Some(0),
                    memory_bytes: 8 << 20,
                    ..Default::default()
                },
                s0_sock,
                ShmBacking::new_anonymous(8 << 20).unwrap(),
                false,
            )
            .unwrap();

        // Custom worker for slot 1 that advertises KMTL_FEAT_COMPLETION_PAGE and handles OP 5.
        let (host_s, mut worker_s) = UnixStream::pair().unwrap();
        let comp_off: u64 = 0x4000;
        let comp_len: u64 = 0x4000;
        let worker_thread = thread::spawn(move || {
            loop {
                let mut hdr = [0u8; 1 + KMTL_REQ_HDR_LEN + 8];
                if worker_s.read_exact(&mut hdr).is_err() {
                    break;
                }
                let kind = hdr[0];
                let req = &hdr[1..1 + KMTL_REQ_HDR_LEN];
                let in_len = u32::from_le_bytes(hdr[41..45].try_into().unwrap()) as usize;
                let mut payload = vec![0u8; in_len];
                if in_len > 0 && worker_s.read_exact(&mut payload).is_err() {
                    break;
                }
                let mut resp = [0u8; KMTL_RESP_HDR_LEN];
                let mut extra = Vec::new();
                if kind != KMTL_FRAME_VMM_RESET {
                    let op = read_u32_le(req, 8);
                    match op {
                        KMTL_OP_GET_DEVICE_INFO => {
                            let mut info = [0u8; KMTL_DEV_INFO_LEN];
                            info[0..4].copy_from_slice(b"V3D7");
                            info[128..136].copy_from_slice(&0x7110u64.to_le_bytes());
                            info[136..144].copy_from_slice(&(8u64 << 20).to_le_bytes());
                            info[144..152].copy_from_slice(&(8u64 << 20).to_le_bytes());
                            info[184..188].copy_from_slice(&16384u32.to_le_bytes());
                            info[188..192].copy_from_slice(
                                &(KMTL_FEAT_UNIFIED_MEMORY | KMTL_FEAT_COMPLETION_PAGE)
                                    .to_le_bytes(),
                            );
                            resp[4..8]
                                .copy_from_slice(&(KMTL_DEV_INFO_LEN as u32).to_le_bytes());
                            extra = info.to_vec();
                        }
                        KMTL_OP_GET_COMPLETION_PAGE => {
                            resp[8..16].copy_from_slice(&64u64.to_le_bytes());
                            resp[16..24].copy_from_slice(&comp_off.to_le_bytes());
                            resp[24..32].copy_from_slice(&comp_len.to_le_bytes());
                        }
                        _ => {}
                    }
                }
                if worker_s.write_all(&resp).is_err() || worker_s.write_all(&extra).is_err() {
                    break;
                }
            }
        });

        let shm1 = ShmBacking::new_anonymous(8 << 20).unwrap();
        let s1 = metal
            .attach_slot_with_stream(
                AttachRequest {
                    spec: "vk1".to_string(),
                    slot_id: Some(1),
                    memory_bytes: 8 << 20,
                    ..Default::default()
                },
                host_s,
                Arc::clone(&shm1),
                false,
            )
            .unwrap();
        assert_ne!(s1.features & KMTL_FEAT_COMPLETION_PAGE as u64, 0);
        assert_eq!(s1.bar4_offset, 8 << 20);

        let (open_r, _) = harness.rpc(KMTL_OP_CLIENT_OPEN, 42, 0, 1, s1.generation as u64, &[], 0);
        assert_eq!(i32::from_le_bytes(open_r[0..4].try_into().unwrap()), 0);

        let (cp_r, _) = harness.rpc(KMTL_OP_GET_COMPLETION_PAGE, 42, 0, 0, 0, &[], 0);
        assert_eq!(i32::from_le_bytes(cp_r[0..4].try_into().unwrap()), 0);
        assert_eq!(read_u64_le(&cp_r, 8), 64);
        assert_eq!(read_u64_le(&cp_r, 16), s1.bar4_offset + comp_off);
        assert_eq!(read_u64_le(&cp_r, 24), comp_len);

        // Seed slot 0 generation = 1, then verify mark_comp_pages_removed signals DEV_REMOVED.
        unsafe {
            let gen_ptr = shm1.host_ptr().add(comp_off as usize + 20).cast::<u32>();
            AtomicU32::from_ptr(gen_ptr).store(1, Ordering::Release);
        }
        {
            let st = metal.state.lock().unwrap();
            let slot1 = st.slots.get(&1).unwrap();
            slot1.mark_comp_pages_removed();
        }
        unsafe {
            let err_ptr = shm1.host_ptr().add(comp_off as usize + 16).cast::<i32>();
            let gen_ptr = shm1.host_ptr().add(comp_off as usize + 20).cast::<u32>();
            assert_eq!(
                AtomicI32::from_ptr(err_ptr).load(Ordering::Acquire),
                KMTL_ERR_DEV_REMOVED
            );
            assert_eq!(AtomicU32::from_ptr(gen_ptr).load(Ordering::Acquire), 2);
        }

        let _ = harness.rpc(KMTL_OP_CLIENT_CLOSE, 42, 0, 0, 0, &[], 0);
        thread::sleep(Duration::from_millis(8));
        metal
            .detach_slot(DetachRequest {
                slot_id: Some(1),
                target: None,
                timeout: Duration::from_millis(200),
                force: false,
            })
            .unwrap();
        metal
            .detach_slot(DetachRequest {
                slot_id: Some(0),
                target: None,
                timeout: Duration::from_millis(200),
                force: false,
            })
            .unwrap();
        worker_thread.join().unwrap();
        s0_w.join().unwrap();
    }

    #[test]
    fn bar4_aperture_reserve_splits_and_rejects_overlap() {
        let mut ap = Bar4Aperture::new(64 << 20).unwrap();
        assert!(ap.reserve(16 << 20, 8 << 20));
        assert!(!ap.reserve(16 << 20, 4 << 20)); // overlap start
        assert!(!ap.reserve(20 << 20, 8 << 20)); // overlap end
        assert!(ap.reserve(0, 16 << 20));
        assert!(ap.reserve(24 << 20, 40 << 20));
        assert!(ap.alloc(SHM_PAGE_SIZE).is_none());
        assert!(ap.free(16 << 20, 8 << 20));
        assert_eq!(ap.alloc(4 << 20), Some(16 << 20));
    }

    #[test]
    fn kmst_header_and_slot_roundtrip() {
        let hdr = KmstHeader {
            flags: 0,
            host_page_size: 16384,
            shm_limit_bytes: 256 << 20,
            next_handle: 42,
            next_session_tok: 7,
            topology_epoch: 3,
            hotplug_next_gen: 5,
            hotplug_max_slots: 16,
            section_count: 2,
        };
        let raw = hdr.encode();
        assert_eq!(raw.len(), KMST_HDR_LEN);
        assert_eq!(KmstHeader::decode(&raw).unwrap(), hdr);
        let mut bad = raw;
        bad[0] ^= 0xff;
        assert!(KmstHeader::decode(&bad).is_err());

        let mut info = [0u8; KMTL_DEV_INFO_LEN];
        info[0..4].copy_from_slice(b"V3D7");
        let rec = KmstSlotRec {
            slot_id: 2,
            generation: 9,
            state: KMTL_SLOT_STATE_ONLINE,
            flags: KMTL_SLOT_FLAG_REMOVABLE,
            bar4_offset: 64 << 20,
            bar4_size: 32 << 20,
            private_vram_bytes: 128 << 20,
            lease_min_ns: 5_000_000,
            effective_features: (KMTL_FEAT_MULTI_DEVICE | KMTL_FEAT_GRAPHICS) as u64,
            effective_family_mask: KMTL_FAM_COMMON3 | KMTL_FAM_METAL3,
            spec: "auto".to_string(),
            info,
        };
        let mut enc = Vec::new();
        rec.encode(&mut enc);
        assert_eq!(enc.len(), KMST_SLOT_REC_LEN);
        let dec = KmstSlotRec::decode(&enc).unwrap();
        assert_eq!(dec.slot_id, 2);
        assert_eq!(dec.generation, 9);
        assert_eq!(dec.bar4_offset, 64 << 20);
        assert_eq!(dec.bar4_size, 32 << 20);
        assert_eq!(dec.spec, "auto");
        assert_eq!(&dec.info[0..4], b"V3D7");
    }

    #[test]
    fn virtio_metal_live_checkpoint_and_restore_roundtrip() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "kido-metal-ckpt-test-{}-{}",
            std::process::id(),
            Instant::now().elapsed().as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();

        let policy = HotplugPolicy {
            max_slots: 8,
            min_lease_floor: Duration::from_millis(5),
            rate_per_sec: 100.0,
            rate_burst: 16.0,
            prewarm_pool_cap: 0,
            ..Default::default()
        };

        // Dormant VirtioMetal writes no GPU checkpoint files.
        let dormant = VirtioMetal::new_dormant(64 << 20, policy.clone(), None, None, None).unwrap();
        assert!(!dormant.checkpoint_to_dir(&tmp_dir).unwrap());
        assert!(!tmp_dir.join(KMST_FILE_NAME).exists());

        // Spawn a checkpoint-capable mock worker for slot 0.
        let spawn_ckpt_worker = |expect_restore: bool| -> (UnixStream, JoinHandle<()>, Arc<AtomicU32>) {
            let (vmm_sock, mut ws) = UnixStream::pair().unwrap();
            let restored_hits = Arc::new(AtomicU32::new(0));
            let hits_c = Arc::clone(&restored_hits);
            let h = thread::spawn(move || {
                loop {
                    let mut fhdr = [0u8; 1 + KMTL_REQ_HDR_LEN + 8];
                    if ws.read_exact(&mut fhdr).is_err() {
                        break;
                    }
                    let kind = fhdr[0];
                    let req = &fhdr[1..1 + KMTL_REQ_HDR_LEN];
                    let in_len = u32::from_le_bytes(fhdr[41..45].try_into().unwrap()) as usize;
                    let mut in_buf = vec![0u8; in_len];
                    if in_len > 0 && ws.read_exact(&mut in_buf).is_err() {
                        break;
                    }
                    let mut resp = [0u8; KMTL_RESP_HDR_LEN];
                    let mut extra = Vec::new();
                    if kind == KMTL_FRAME_CHECKPOINT {
                        let sid = read_u64_le(req, 24) as u32;
                        let sgen = (read_u64_le(req, 32) >> 32) as u32;
                        let mut secs = Vec::new();
                        let mut sc = 0u32;
                        // KMST_SEC_CLIENTS: client 7 with completion page at offset 0, 64 slots
                        let mut csec = Vec::new();
                        csec.extend_from_slice(&7u32.to_le_bytes());
                        csec.extend_from_slice(&sid.to_le_bytes());
                        csec.extend_from_slice(&sgen.to_le_bytes());
                        csec.extend_from_slice(&(2u32 | 8u32).to_le_bytes());
                        csec.extend_from_slice(&0u64.to_le_bytes());
                        csec.extend_from_slice(&0u64.to_le_bytes()); // comp_off
                        csec.extend_from_slice(&16384u64.to_le_bytes()); // comp_len
                        csec.extend_from_slice(&64u32.to_le_bytes()); // comp_cnt
                        csec.extend_from_slice(&1u64.to_le_bytes()); // mask
                        csec.extend_from_slice(&[0u8; (KMTL_MAX_COMP_SLOTS as usize) * 4]);
                        append_kmst_section(&mut secs, KMST_SEC_CLIENTS, 1, &csec, &mut sc);
                        // KMST_SEC_BUFFERS: handle 101 at offset 65536, len 65536
                        let mut bsec = Vec::new();
                        bsec.extend_from_slice(&101u64.to_le_bytes());
                        bsec.extend_from_slice(&7u32.to_le_bytes());
                        bsec.extend_from_slice(&sid.to_le_bytes());
                        bsec.extend_from_slice(&0u32.to_le_bytes());
                        bsec.extend_from_slice(&0u64.to_le_bytes());
                        bsec.extend_from_slice(&65536u64.to_le_bytes());
                        bsec.extend_from_slice(&65536u64.to_le_bytes());
                        bsec.extend_from_slice(&65536u64.to_le_bytes());
                        bsec.push(0u8);
                        bsec.extend_from_slice(&0u64.to_le_bytes());
                        append_kmst_section(&mut secs, KMST_SEC_BUFFERS, 1, &bsec, &mut sc);

                        let whdr = KmstHeader {
                            flags: 0,
                            host_page_size: 16384,
                            shm_limit_bytes: 8 << 20,
                            next_handle: 200,
                            next_session_tok: 0,
                            topology_epoch: 0,
                            hotplug_next_gen: 0,
                            hotplug_max_slots: 0,
                            section_count: sc,
                        };
                        extra.extend_from_slice(&whdr.encode());
                        extra.extend_from_slice(&secs);
                        resp[4..8].copy_from_slice(&(extra.len() as u32).to_le_bytes());
                    } else if kind == KMTL_FRAME_RESTORE {
                        assert!(expect_restore);
                        let (hdr, secs) = parse_kmst_sections(&in_buf).unwrap();
                        assert_eq!(hdr.next_handle, 200);
                        assert!(secs.iter().any(|&(t, _, _)| t == KMST_SEC_SLOTS));
                        assert!(secs.iter().any(|&(t, _, _)| t == KMST_SEC_BUFFERS));
                        hits_c.fetch_add(1, Ordering::AcqRel);
                        resp[16..24].copy_from_slice(&2u64.to_le_bytes());
                    } else if kind == KMTL_FRAME_VMM_RESET {
                        // ok
                    } else if kind != KMTL_FRAME_GUEST_RPC && kind != KMTL_FRAME_GUEST_RPC_PREFLUSHED {
                        // Simulate legacy worker rejecting unknown FD frame kinds like kido-vk-worker.c.
                        let msg = b"unknown frame kind";
                        resp[0..4].copy_from_slice(&KMTL_ERR_INVAL.to_le_bytes());
                        resp[4..8].copy_from_slice(&(msg.len() as u32).to_le_bytes());
                        extra.extend_from_slice(msg);
                    } else {
                        let opcode = read_u32_le(req, 8);
                        if opcode == KMTL_OP_GET_DEVICE_INFO {
                            let mut info = [0u8; KMTL_DEV_INFO_LEN];
                            info[0..7].copy_from_slice(b"MockGPU");
                            info[128..136].copy_from_slice(&0xCAFEu64.to_le_bytes());
                            info[136..144].copy_from_slice(&(8u64 << 20).to_le_bytes());
                            info[144..152].copy_from_slice(&(8u64 << 20).to_le_bytes());
                            info[160..168].copy_from_slice(&(KMTL_FAM_COMMON3 | KMTL_FAM_METAL3).to_le_bytes());
                            info[168..172].copy_from_slice(&1024u32.to_le_bytes());
                            info[172..176].copy_from_slice(&1024u32.to_le_bytes());
                            info[176..180].copy_from_slice(&64u32.to_le_bytes());
                            info[180..184].copy_from_slice(&16384u32.to_le_bytes());
                            info[184..188].copy_from_slice(&16384u32.to_le_bytes());
                            let feats = KMTL_FEAT_UNIFIED_MEMORY | KMTL_FEAT_GRAPHICS | KMTL_FEAT_COMPLETION_PAGE;
                            info[188..192].copy_from_slice(&feats.to_le_bytes());
                            resp[4..8].copy_from_slice(&(KMTL_DEV_INFO_LEN as u32).to_le_bytes());
                            extra.extend_from_slice(&info);
                        }
                    }
                    if ws.write_all(&resp).is_err() {
                        break;
                    }
                    if !extra.is_empty() && ws.write_all(&extra).is_err() {
                        break;
                    }
                }
            });
            (vmm_sock, h, restored_hits)
        };

        let metal1 = VirtioMetal::new_dormant(64 << 20, policy.clone(), None, None, None).unwrap();
        let (sock1, w1, _) = spawn_ckpt_worker(false);
        let shm1 = ShmBacking::new_anonymous(8 << 20).unwrap();
        // Write recognizable BAR4 data at offset 65536 (rest stays zero holes).
        unsafe {
            let p = shm1.host_ptr().add(65536);
            std::ptr::copy_nonoverlapping(b"LIVE-GPU-FORK-OK".as_ptr(), p, 16);
        }
        let s0 = metal1
            .attach_slot_with_stream(
                AttachRequest {
                    spec: "auto".to_string(),
                    slot_id: Some(0),
                    memory_bytes: 8 << 20,
                    ..Default::default()
                },
                sock1,
                Arc::clone(&shm1),
                false,
            )
            .unwrap();
        assert_eq!(s0.slot_id, 0);

        metal1.quiesce_for_snapshot().unwrap();
        assert!(metal1.checkpoint_to_dir(&tmp_dir).unwrap());
        assert_eq!(peek_kmst_bar_size(&tmp_dir), Some(64 << 20));
        assert!(tmp_dir.join(KMST_BAR4_FILE_NAME).exists());

        // Restore into a brand-new VirtioMetal and verify BAR4 bytes + slot metadata!
        let metal2 = VirtioMetal::new_dormant(64 << 20, policy, None, None, None).unwrap();
        let mut child_threads = Vec::new();
        let mut child_hits = Vec::new();
        let restored = metal2
            .restore_from_snapshot_dir_with_factory(&tmp_dir, |_spec, bar4_size, load_fn| {
                let shm = ShmBacking::new_anonymous(bar4_size)?;
                load_fn(&shm)?;
                let (mut sock, th, hits) = spawn_ckpt_worker(true);
                let (raw_dev_info, device_name) =
                    handshake_worker_stream(&mut sock, Duration::from_secs(5))?;
                child_threads.push(th);
                child_hits.push(hits);
                Ok(RestoredWorker {
                    sock: Some(sock),
                    shm: Some(shm),
                    #[cfg(target_os = "linux")]
                    child: None,
                    shader_cache: None,
                    raw_dev_info,
                    device_name,
                })
            })
            .unwrap();
        assert!(restored);
        assert_eq!(child_hits.len(), 1);
        assert_eq!(child_hits[0].load(Ordering::Acquire), 1);

        let slots2 = metal2.list_slots();
        assert_eq!(slots2.len(), 1);
        assert_eq!(slots2[0].slot_id, s0.slot_id);
        assert_eq!(slots2[0].generation, s0.generation);
        assert_eq!(slots2[0].bar4_offset, s0.bar4_offset);
        assert_eq!(slots2[0].bar4_size, s0.bar4_size);
        assert_eq!(slots2[0].active_clients, 1);

        {
            let st2 = metal2.state.lock().unwrap();
            assert!(st2.clients.contains_key(&7));
            let rt2 = st2.slots.get(&0).unwrap();
            assert_eq!(
                rt2.tracked_buffers.lock().unwrap().get(&(7, 101)),
                Some(&65536)
            );
            assert_eq!(
                rt2.tracked_comp_pages.lock().unwrap().get(&7),
                Some(&(0, 64))
            );
            let mut got = [0u8; 16];
            unsafe {
                std::ptr::copy_nonoverlapping(rt2.shm.host_ptr().add(65536), got.as_mut_ptr(), 16);
            }
            assert_eq!(&got, b"LIVE-GPU-FORK-OK");
        }

        metal1.shutdown();
        metal2.shutdown();
        w1.join().unwrap();
        for th in child_threads {
            th.join().unwrap();
        }
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    fn recv_frame_with_opt_fd(
        sock: &mut UnixStream,
    ) -> io::Result<([u8; 1 + KMTL_REQ_HDR_LEN + 8], Option<File>)> {
        use std::os::unix::io::FromRawFd;

        let mut hdr = [0u8; 1 + KMTL_REQ_HDR_LEN + 8];
        let mut received_fd: Option<File> = None;
        let mut got = 0usize;
        while got < hdr.len() {
            let mut iov = libc::iovec {
                iov_base: unsafe { hdr.as_mut_ptr().add(got) }.cast::<libc::c_void>(),
                iov_len: hdr.len() - got,
            };
            let mut cmsg_buf = [0u64; 16];
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cmsg_buf.as_mut_ptr().cast::<libc::c_void>();
            msg.msg_controllen = std::mem::size_of_val(&cmsg_buf) as _;
            let n = unsafe { libc::recvmsg(sock.as_raw_fd(), &mut msg, 0) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "peer closed during recvmsg",
                ));
            }
            unsafe {
                let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
                while !cmsg.is_null() {
                    if (*cmsg).cmsg_level == libc::SOL_SOCKET
                        && (*cmsg).cmsg_type == libc::SCM_RIGHTS
                    {
                        let fd_ptr = libc::CMSG_DATA(cmsg).cast::<RawFd>();
                        let raw_fd = std::ptr::read_unaligned(fd_ptr);
                        if received_fd.is_none() {
                            received_fd = Some(File::from_raw_fd(raw_fd));
                        } else {
                            libc::close(raw_fd);
                        }
                    }
                    cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
                }
            }
            got += n as usize;
        }
        Ok((hdr, received_fd))
    }

    #[test]
    fn oss_unrestricted_defaults_and_explicit_quota_enforcement() {
        // Default unrestricted policy, BAR size ceiling, and virtqueue size.
        assert_eq!(MAX_GPU_MIB, (MAX_GPU_BAR_BYTES >> 20) as usize);
        assert_eq!(MAX_GPU_MIB, 16 * 1024 * 1024);
        assert_eq!(QUEUE_MAX_SIZE, 1024);

        let def: MetalPolicy = MetalPolicy::default();
        assert_eq!(def.max_slots, u32::MAX);
        assert_eq!(def.rate_per_sec, 0.0);
        assert_eq!(def.rate_burst, 0.0);
        assert_eq!(def.prewarm_pool_cap, usize::MAX);
        assert_eq!(def.gpu_drain_timeout, Some(Duration::from_secs(30)));

        // Unrestricted OSS default allows rapid burst attach/detach with zero rate-limit rejections
        // and uncapped prewarm pooling.
        let open_policy = MetalPolicy {
            min_lease_floor: Duration::ZERO,
            ..Default::default()
        };
        let metal = VirtioMetal::new_dormant(256u64 << 20, open_policy, None, None, None).unwrap();
        assert_eq!(
            VirtioMetalAdapter(Arc::clone(&metal)).queue_max_sizes(),
            &[1024, 1024]
        );

        let mut threads = Vec::new();
        for i in 0u32..10 {
            let (sock, th) = spawn_mock_worker(MockWorkerBehavior::fast("OpenGPU", 0x700 + i as u64));
            threads.push(th);
            metal
                .attach_slot_with_stream(
                    AttachRequest {
                        spec: format!("open:{i}"),
                        slot_id: Some(i),
                        memory_bytes: 4 << 20,
                        lease_min: Duration::ZERO,
                        ..Default::default()
                    },
                    sock,
                    ShmBacking::new_anonymous(4 << 20).unwrap(),
                    true,
                )
                .unwrap();
        }
        assert_eq!(metal.active_device_count(), 10);
        thread::sleep(Duration::from_millis(8));
        for i in 0u32..10 {
            metal
                .detach_slot(DetachRequest {
                    slot_id: Some(i),
                    target: None,
                    timeout: Duration::from_millis(200),
                    force: false,
                })
                .unwrap();
        }
        assert_eq!(metal.prewarmed_count(), 10);
        metal.drain_prewarmed_pool();
        assert_eq!(metal.prewarmed_count(), 0);

        // >64 concurrent RPCs queued behind a gated command buffer succeed without NOMEM.
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let entered = Arc::new((Mutex::new(false), Condvar::new()));
        let mut b = MockWorkerBehavior::fast("DeepQueueGPU", 0x888);
        b.commit_gate = Some(Arc::clone(&gate));
        b.commit_entered = Some(Arc::clone(&entered));
        let (qsock, qw) = spawn_mock_worker(b);
        threads.push(qw);
        let s0 = metal
            .attach_slot_with_stream(
                AttachRequest {
                    spec: "deep".to_string(),
                    slot_id: Some(0),
                    memory_bytes: 4 << 20,
                    ..Default::default()
                },
                qsock,
                ShmBacking::new_anonymous(4 << 20).unwrap(),
                false,
            )
            .unwrap();
        let harness = TestVirtioHarness::with_queue_size(Arc::clone(&metal), 256);
        let (open_r, _) = harness.rpc(KMTL_OP_CLIENT_OPEN, 1, 0, 0, s0.generation as u64, &[], 0);
        assert_eq!(i32::from_le_bytes(open_r[0..4].try_into().unwrap()), 0);

        let (cb_head, cb_resp) =
            harness.submit_async(KMTL_OP_COMMIT_COMMAND_BUFFER, 1, 1, 0, 0, &[], 0);
        {
            let mut g = entered.0.lock().unwrap();
            while !*g {
                g = entered.1.wait(g).unwrap();
            }
        }
        // Enqueue 95 additional RPCs (96 total > old 64-job sync_channel cap).
        let mut resp_gpas = vec![(cb_head, cb_resp)];
        for _ in 0..95 {
            resp_gpas.push(harness.submit_async(KMTL_OP_CREATE_BUFFER, 1, 0, 4096, 0, &[], 0));
        }
        {
            let mut g = gate.0.lock().unwrap();
            *g = true;
            gate.1.notify_all();
        }
        let mut completed = 0usize;
        while completed < resp_gpas.len() {
            assert!(
                harness.wait_completion(Duration::from_secs(5)).is_some(),
                "timed out waiting for completion {completed}/{}",
                resp_gpas.len()
            );
            completed += 1;
        }
        for &(_, resp_gpa) in &resp_gpas {
            let mut hdr = [0u8; KMTL_RESP_HDR_LEN];
            harness.mem.read_slice(resp_gpa, &mut hdr).unwrap();
            assert_eq!(i32::from_le_bytes(hdr[0..4].try_into().unwrap()), 0);
        }
        metal.shutdown();
        for th in threads {
            th.join().unwrap();
        }

        // Explicit finite quota policy still strictly enforces max_slots and rate_burst.
        let slot_capped_policy = MetalPolicy {
            max_slots: 1,
            min_lease_floor: Duration::ZERO,
            prewarm_pool_cap: 0,
            ..Default::default()
        };
        let slot_capped =
            VirtioMetal::new_dormant(64u64 << 20, slot_capped_policy, None, None, None).unwrap();
        let (sc0, sw0) = spawn_mock_worker(MockWorkerBehavior::fast("SlotCap0", 0x8F0));
        slot_capped
            .attach_slot_with_stream(
                AttachRequest {
                    spec: "sc0".to_string(),
                    slot_id: Some(0),
                    memory_bytes: 4 << 20,
                    lease_min: Duration::ZERO,
                    ..Default::default()
                },
                sc0,
                ShmBacking::new_anonymous(4 << 20).unwrap(),
                false,
            )
            .unwrap();
        let (sc1, sw1) = spawn_mock_worker(MockWorkerBehavior::fast("SlotCap1", 0x8F1));
        let slot_err = slot_capped
            .attach_slot_with_stream(
                AttachRequest {
                    spec: "sc1".to_string(),
                    slot_id: Some(1),
                    memory_bytes: 4 << 20,
                    lease_min: Duration::ZERO,
                    ..Default::default()
                },
                sc1,
                ShmBacking::new_anonymous(4 << 20).unwrap(),
                false,
            )
            .unwrap_err();
        assert!(
            slot_err.contains("max_slots") || slot_err.contains("ENOSPC"),
            "expected max_slots limit error, got: {slot_err}"
        );
        slot_capped.shutdown();
        sw0.join().unwrap();
        sw1.join().unwrap();

        let tight_policy = MetalPolicy {
            max_slots: 16,
            min_lease_floor: Duration::ZERO,
            rate_per_sec: 1.0,
            rate_burst: 1.0,
            prewarm_pool_cap: 0,
            ..Default::default()
        };
        let tight = VirtioMetal::new_dormant(64u64 << 20, tight_policy, None, None, None).unwrap();
        let (ts0, tw0) = spawn_mock_worker(MockWorkerBehavior::fast("Quota0", 0x900));
        tight
            .attach_slot_with_stream(
                AttachRequest {
                    spec: "q0".to_string(),
                    slot_id: Some(0),
                    memory_bytes: 4 << 20,
                    ..Default::default()
                },
                ts0,
                ShmBacking::new_anonymous(4 << 20).unwrap(),
                false,
            )
            .unwrap();
        let (ts1, tw1) = spawn_mock_worker(MockWorkerBehavior::fast("Quota1", 0x901));
        let err = tight
            .attach_slot_with_stream(
                AttachRequest {
                    spec: "q1".to_string(),
                    slot_id: Some(1),
                    memory_bytes: 4 << 20,
                    ..Default::default()
                },
                ts1,
                ShmBacking::new_anonymous(4 << 20).unwrap(),
                false,
            )
            .unwrap_err();
        assert!(err.contains("EBUSY"), "expected rate-limit EBUSY, got: {err}");
        tight.shutdown();
        tw0.join().unwrap();
        tw1.join().unwrap();
    }

    #[test]
    fn scm_rights_fd_checkpoint_and_restore_over_256mib_sparse_kmst() {
        const SPARSE_BUF_BYTES: u64 = 300 * 1024 * 1024; // 300 MiB (> 256 MiB KMST_MAX_BLOB_BYTES)
        const HEAD_TAG: &[u8] = b"HEAD-300M";
        const TAIL_TAG: &[u8] = b"TAIL-300M";

        static TEST_TMP_SEQ: AtomicU64 = AtomicU64::new(1);
        let tmp_dir = std::env::temp_dir().join(format!(
            "kido-metal-fd-ckpt-300m-{}-{}",
            std::process::id(),
            TEST_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();

        let observed_drain_ms = Arc::new(AtomicU64::new(u64::MAX));
        let restore_verified = Arc::new(AtomicU32::new(0));

        let spawn_fd_worker = |obs_drain: Arc<AtomicU64>,
                               obs_restore: Arc<AtomicU32>|
         -> (UnixStream, JoinHandle<()>) {
            let (vmm_sock, mut ws) = UnixStream::pair().unwrap();
            let h = thread::spawn(move || {
                loop {
                    let Ok((fhdr, opt_fd)) = recv_frame_with_opt_fd(&mut ws) else {
                        break;
                    };
                    let kind = fhdr[0];
                    let req = &fhdr[1..1 + KMTL_REQ_HDR_LEN];
                    let in_len = u32::from_le_bytes(fhdr[41..45].try_into().unwrap()) as usize;
                    let out_cap = u32::from_le_bytes(fhdr[45..49].try_into().unwrap());
                    let mut in_buf = vec![0u8; in_len];
                    if in_len > 0 && ws.read_exact(&mut in_buf).is_err() {
                        break;
                    }
                    let mut resp = [0u8; KMTL_RESP_HDR_LEN];
                    let mut extra = Vec::new();
                    if kind == KMTL_FRAME_CHECKPOINT_FD {
                        assert_eq!(in_len, 0);
                        assert_eq!(out_cap, 1024);
                        let mut fd_file = opt_fd.expect("expected SCM_RIGHTS writable FD");
                        let drain_ms = read_u64_le(req, 16);
                        let sid = read_u64_le(req, 24) as u32;
                        let arg1 = read_u64_le(req, 32);
                        let sgen = (arg1 >> 32) as u32;
                        obs_drain.store(drain_ms, Ordering::Release);

                        // Write header + KMST_SEC_CLIENTS + 300 MiB sparse KMST_SEC_BUFFERS.
                        let mut csec = Vec::new();
                        csec.extend_from_slice(&7u32.to_le_bytes());
                        csec.extend_from_slice(&sid.to_le_bytes());
                        csec.extend_from_slice(&sgen.to_le_bytes());
                        csec.extend_from_slice(&(2u32 | 8u32).to_le_bytes());
                        csec.extend_from_slice(&0u64.to_le_bytes());
                        csec.extend_from_slice(&0u64.to_le_bytes());
                        csec.extend_from_slice(&16384u64.to_le_bytes());
                        csec.extend_from_slice(&64u32.to_le_bytes());
                        csec.extend_from_slice(&1u64.to_le_bytes());
                        csec.extend_from_slice(&[0u8; (KMTL_MAX_COMP_SLOTS as usize) * 4]);

                        let mut bmeta = Vec::with_capacity(61);
                        bmeta.extend_from_slice(&505u64.to_le_bytes()); // handle
                        bmeta.extend_from_slice(&7u32.to_le_bytes()); // client_id
                        bmeta.extend_from_slice(&sid.to_le_bytes()); // slot_id
                        bmeta.extend_from_slice(&0u32.to_le_bytes()); // flags
                        bmeta.extend_from_slice(&0u64.to_le_bytes()); // opts
                        bmeta.extend_from_slice(&KMTL_SHM_OFFSET_NONE.to_le_bytes()); // private buf
                        bmeta.extend_from_slice(&SPARSE_BUF_BYTES.to_le_bytes()); // alloc_len
                        bmeta.extend_from_slice(&SPARSE_BUF_BYTES.to_le_bytes()); // req_len
                        bmeta.push(1u8); // has_data
                        bmeta.extend_from_slice(&SPARSE_BUF_BYTES.to_le_bytes()); // data_len = 300 MiB
                        assert_eq!(bmeta.len(), 61);

                        let whdr = KmstHeader {
                            flags: 0,
                            host_page_size: 16384,
                            shm_limit_bytes: 8 << 20,
                            next_handle: 999,
                            next_session_tok: 0,
                            topology_epoch: 0,
                            hotplug_next_gen: 0,
                            hotplug_max_slots: 0,
                            section_count: 2,
                        };
                        fd_file.write_all(&whdr.encode()).unwrap();
                        let mut sc = 0u32;
                        write_kmst_section_to_file(&mut fd_file, KMST_SEC_CLIENTS, 1, &csec, &mut sc)
                            .unwrap();
                        let bsec_len = 61u64 + SPARSE_BUF_BYTES;
                        write_kmst_section_hdr(&mut fd_file, KMST_SEC_BUFFERS, 1, bsec_len)
                            .unwrap();
                        fd_file.write_all(&bmeta).unwrap();
                        let payload_start = fd_file.stream_position().unwrap();
                        fd_file.write_all(HEAD_TAG).unwrap();
                        fd_file
                            .seek(SeekFrom::Start(
                                payload_start + SPARSE_BUF_BYTES - TAIL_TAG.len() as u64,
                            ))
                            .unwrap();
                        fd_file.write_all(TAIL_TAG).unwrap();
                        fd_file.flush().unwrap();
                    } else if kind == KMTL_FRAME_RESTORE_FD {
                        assert_eq!(in_len, 0);
                        assert_eq!(out_cap, 1024);
                        let mut fd_file = opt_fd.expect("expected SCM_RIGHTS read-only FD");
                        let sid = read_u64_le(req, 24) as u32;
                        let advertised_len = read_u64_le(req, 32);
                        let actual_len = fd_file.metadata().unwrap().len();
                        assert_eq!(sid, 0);
                        assert_eq!(advertised_len, actual_len);
                        assert!(actual_len > KMST_MAX_BLOB_BYTES as u64);

                        let (hdr, secs) = scan_kmst_file_sections(&mut fd_file).unwrap();
                        assert_eq!(hdr.next_handle, 999);
                        let &(_, count, bstart, blen) = secs
                            .iter()
                            .find(|&&(t, _, _, _)| t == KMST_SEC_BUFFERS)
                            .expect("missing KMST_SEC_BUFFERS");
                        assert_eq!(count, 1);
                        assert_eq!(blen, 61 + SPARSE_BUF_BYTES);
                        fd_file.seek(SeekFrom::Start(bstart + 61)).unwrap();
                        let mut head = [0u8; 9];
                        fd_file.read_exact(&mut head).unwrap();
                        assert_eq!(&head, HEAD_TAG);
                        fd_file
                            .seek(SeekFrom::Start(
                                bstart + 61 + SPARSE_BUF_BYTES - TAIL_TAG.len() as u64,
                            ))
                            .unwrap();
                        let mut tail = [0u8; 9];
                        fd_file.read_exact(&mut tail).unwrap();
                        assert_eq!(&tail, TAIL_TAG);

                        obs_restore.fetch_add(1, Ordering::AcqRel);
                        resp[16..24].copy_from_slice(&2u64.to_le_bytes());
                    } else if kind == KMTL_FRAME_VMM_RESET {
                        // ok
                    } else {
                        let opcode = read_u32_le(req, 8);
                        if opcode == KMTL_OP_GET_DEVICE_INFO {
                            let mut info = [0u8; KMTL_DEV_INFO_LEN];
                            info[0..7].copy_from_slice(b"FdGPU01");
                            info[128..136].copy_from_slice(&0xF00Du64.to_le_bytes());
                            info[136..144].copy_from_slice(&(8u64 << 20).to_le_bytes());
                            info[144..152].copy_from_slice(&(8u64 << 20).to_le_bytes());
                            info[160..168]
                                .copy_from_slice(&(KMTL_FAM_COMMON3 | KMTL_FAM_METAL3).to_le_bytes());
                            info[184..188].copy_from_slice(&16384u32.to_le_bytes());
                            let feats = KMTL_FEAT_UNIFIED_MEMORY | KMTL_FEAT_COMPLETION_PAGE;
                            info[188..192].copy_from_slice(&feats.to_le_bytes());
                            resp[4..8]
                                .copy_from_slice(&(KMTL_DEV_INFO_LEN as u32).to_le_bytes());
                            extra.extend_from_slice(&info);
                        }
                    }
                    if ws.write_all(&resp).is_err() {
                        break;
                    }
                    if !extra.is_empty() && ws.write_all(&extra).is_err() {
                        break;
                    }
                }
            });
            (vmm_sock, h)
        };

        let policy = MetalPolicy {
            min_lease_floor: Duration::ZERO,
            prewarm_pool_cap: 0,
            gpu_drain_timeout: Some(Duration::from_millis(4321)),
            ..Default::default()
        };
        let metal1 = VirtioMetal::new_dormant(64 << 20, policy.clone(), None, None, None).unwrap();
        let (sock1, w1) = spawn_fd_worker(
            Arc::clone(&observed_drain_ms),
            Arc::clone(&restore_verified),
        );
        metal1
            .attach_slot_with_stream(
                AttachRequest {
                    spec: "auto".to_string(),
                    slot_id: Some(0),
                    memory_bytes: 8 << 20,
                    ..Default::default()
                },
                sock1,
                ShmBacking::new_anonymous(8 << 20).unwrap(),
                false,
            )
            .unwrap();

        metal1.quiesce_for_snapshot().unwrap();
        assert!(metal1.checkpoint_to_dir(&tmp_dir).unwrap());
        assert_eq!(observed_drain_ms.load(Ordering::Acquire), 4321);
        let kmst_len = std::fs::metadata(tmp_dir.join(KMST_FILE_NAME))
            .unwrap()
            .len();
        assert!(
            kmst_len > SPARSE_BUF_BYTES && kmst_len > KMST_MAX_BLOB_BYTES as u64,
            "expected >300 MiB merged KMST file, got {kmst_len}"
        );

        let metal2 = VirtioMetal::new_dormant(64 << 20, policy, None, None, None).unwrap();
        let mut child_threads = Vec::new();
        let restored = metal2
            .restore_from_snapshot_dir_with_factory(&tmp_dir, |_spec, bar4_size, load_fn| {
                let shm = ShmBacking::new_anonymous(bar4_size)?;
                load_fn(&shm)?;
                let (mut sock, th) = spawn_fd_worker(
                    Arc::clone(&observed_drain_ms),
                    Arc::clone(&restore_verified),
                );
                let (raw_dev_info, device_name) =
                    handshake_worker_stream(&mut sock, Duration::from_secs(5))?;
                child_threads.push(th);
                Ok(RestoredWorker {
                    sock: Some(sock),
                    shm: Some(shm),
                    #[cfg(target_os = "linux")]
                    child: None,
                    shader_cache: None,
                    raw_dev_info,
                    device_name,
                })
            })
            .unwrap();
        assert!(restored);
        assert_eq!(restore_verified.load(Ordering::Acquire), 1);

        {
            let st2 = metal2.state.lock().unwrap();
            assert!(st2.clients.contains_key(&7));
            let rt2 = st2.slots.get(&0).unwrap();
            assert_eq!(
                rt2.tracked_buffers.lock().unwrap().get(&(7, 505)),
                Some(&SPARSE_BUF_BYTES)
            );
        }

        metal1.shutdown();
        metal2.shutdown();
        w1.join().unwrap();
        for th in child_threads {
            th.join().unwrap();
        }
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn checkpoint_drain_timeout_ebusy_preserves_socket_and_unlimited_zero() {
        static TEST_TMP_SEQ: AtomicU64 = AtomicU64::new(1);
        let tmp_dir = std::env::temp_dir().join(format!(
            "kido-metal-ebusy-test-{}-{}",
            std::process::id(),
            TEST_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();

        let fail_first = Arc::new(AtomicBool::new(true));
        let fail_c = Arc::clone(&fail_first);
        let seen_drain_ms = Arc::new(Mutex::new(Vec::<u64>::new()));
        let seen_c = Arc::clone(&seen_drain_ms);

        let (vmm_sock, mut ws) = UnixStream::pair().unwrap();
        let worker = thread::spawn(move || {
            loop {
                let Ok((fhdr, opt_fd)) = recv_frame_with_opt_fd(&mut ws) else {
                    break;
                };
                let kind = fhdr[0];
                let req = &fhdr[1..1 + KMTL_REQ_HDR_LEN];
                let in_len = u32::from_le_bytes(fhdr[41..45].try_into().unwrap()) as usize;
                let mut in_buf = vec![0u8; in_len];
                if in_len > 0 && ws.read_exact(&mut in_buf).is_err() {
                    break;
                }
                let mut resp = [0u8; KMTL_RESP_HDR_LEN];
                let mut extra = Vec::new();
                if kind == KMTL_FRAME_CHECKPOINT_FD {
                    seen_c.lock().unwrap().push(read_u64_le(req, 16));
                    if fail_c.swap(false, Ordering::AcqRel) {
                        let msg = b"gpu drain fence busy";
                        resp[0..4].copy_from_slice(&KMTL_ERR_BUSY.to_le_bytes());
                        resp[4..8].copy_from_slice(&(msg.len() as u32).to_le_bytes());
                        extra.extend_from_slice(msg);
                    } else {
                        let mut f = opt_fd.expect("expected writable checkpoint FD");
                        let whdr = KmstHeader {
                            flags: 0,
                            host_page_size: 16384,
                            shm_limit_bytes: 4 << 20,
                            next_handle: 10,
                            next_session_tok: 0,
                            topology_epoch: 0,
                            hotplug_next_gen: 0,
                            hotplug_max_slots: 0,
                            section_count: 0,
                        };
                        f.write_all(&whdr.encode()).unwrap();
                        f.flush().unwrap();
                    }
                } else if kind != KMTL_FRAME_VMM_RESET {
                    let opcode = read_u32_le(req, 8);
                    if opcode == KMTL_OP_GET_DEVICE_INFO {
                        let mut info = [0u8; KMTL_DEV_INFO_LEN];
                        info[0..7].copy_from_slice(b"BusyGPU");
                        info[128..136].copy_from_slice(&0xBEEFu64.to_le_bytes());
                        info[136..144].copy_from_slice(&(4u64 << 20).to_le_bytes());
                        info[144..152].copy_from_slice(&(4u64 << 20).to_le_bytes());
                        info[184..188].copy_from_slice(&16384u32.to_le_bytes());
                        info[188..192].copy_from_slice(&KMTL_FEAT_UNIFIED_MEMORY.to_le_bytes());
                        resp[4..8].copy_from_slice(&(KMTL_DEV_INFO_LEN as u32).to_le_bytes());
                        extra.extend_from_slice(&info);
                    }
                }
                if ws.write_all(&resp).is_err() {
                    break;
                }
                if !extra.is_empty() && ws.write_all(&extra).is_err() {
                    break;
                }
            }
        });

        let policy_none = MetalPolicy {
            min_lease_floor: Duration::ZERO,
            prewarm_pool_cap: 0,
            gpu_drain_timeout: None,
            ..Default::default()
        };
        assert_eq!(policy_none.effective_drain_timeout(), None);
        assert_eq!(
            MetalPolicy {
                gpu_drain_timeout: Some(Duration::ZERO),
                ..Default::default()
            }
            .effective_drain_timeout(),
            None
        );

        let metal = VirtioMetal::new_dormant(64 << 20, policy_none, None, None, None).unwrap();
        metal
            .attach_slot_with_stream(
                AttachRequest {
                    spec: "busy".to_string(),
                    slot_id: Some(0),
                    memory_bytes: 4 << 20,
                    ..Default::default()
                },
                vmm_sock,
                ShmBacking::new_anonymous(4 << 20).unwrap(),
                false,
            )
            .unwrap();

        // First checkpoint hits KMTL_ERR_BUSY -> propagated as EBUSY, temp files cleaned up, socket stays alive!
        let err = metal.checkpoint_to_dir(&tmp_dir).unwrap_err();
        assert!(err.contains("EBUSY"), "expected EBUSY, got: {err}");
        assert!(!tmp_dir.join(KMST_FILE_NAME).exists());
        assert_eq!(std::fs::read_dir(&tmp_dir).unwrap().count(), 0);

        // Retry checkpoint on the SAME slot succeeds (proving socket stayed healthy after EBUSY).
        assert!(metal.checkpoint_to_dir(&tmp_dir).unwrap());
        assert!(tmp_dir.join(KMST_FILE_NAME).exists());
        // Unlimited drain timeout sends u64::MAX on KMTL_FRAME_CHECKPOINT_FD (matching vk_checkpoint_impl.h).
        assert_eq!(*seen_drain_ms.lock().unwrap(), vec![u64::MAX, u64::MAX]);

        metal.shutdown();
        worker.join().unwrap();
        let _ = std::fs::remove_dir_all(&tmp_dir);

        // Verify quiesce_for_snapshot handles huge Duration without Instant::now() + d overflow panic.
        let policy_huge = MetalPolicy {
            min_lease_floor: Duration::ZERO,
            prewarm_pool_cap: 0,
            gpu_drain_timeout: Some(Duration::MAX),
            ..Default::default()
        };
        let metal_huge =
            VirtioMetal::new_dormant(64 << 20, policy_huge, None, None, None).unwrap();
        assert!(metal_huge.quiesce_for_snapshot().is_ok());
        metal_huge.shutdown();
    }

    #[test]
    fn queue_max_size_inflight_cap_and_reset_wake_coalescing() {
        let policy = MetalPolicy {
            min_lease_floor: Duration::ZERO,
            prewarm_pool_cap: 0,
            ..Default::default()
        };
        let metal = VirtioMetal::new_dormant(64u64 << 20, policy, None, None, None).unwrap();
        let harness = TestVirtioHarness::new(Arc::clone(&metal));

        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let entered = Arc::new((Mutex::new(false), Condvar::new()));
        let mut b = MockWorkerBehavior::fast("CapResetGPU", 0xAB1);
        b.commit_gate = Some(Arc::clone(&gate));
        b.commit_entered = Some(Arc::clone(&entered));
        let reset_count = Arc::clone(&b.reset_count);
        let (sock, w) = spawn_mock_worker(b);

        let s0 = metal
            .attach_slot_with_stream(
                AttachRequest {
                    spec: "cap".to_string(),
                    slot_id: Some(0),
                    memory_bytes: 4 << 20,
                    ..Default::default()
                },
                sock,
                ShmBacking::new_anonymous(4 << 20).unwrap(),
                false,
            )
            .unwrap();

        let (open_r, _) = harness.rpc(KMTL_OP_CLIENT_OPEN, 5, 0, 0, s0.generation as u64, &[], 0);
        assert_eq!(i32::from_le_bytes(open_r[0..4].try_into().unwrap()), 0);

        // 1. Simulate slot at QUEUE_MAX_SIZE (1024) inflight RPCs -> next RPC rejected with NOMEM.
        let slot_arc = {
            let st = metal.state.lock().unwrap();
            Arc::clone(st.slots.get(&0).unwrap())
        };
        slot_arc
            .inflight_rpcs
            .store(QUEUE_MAX_SIZE as usize, Ordering::Release);
        let (nomem_r, _) = harness.rpc(KMTL_OP_CREATE_BUFFER, 5, 0, 4096, 0, &[], 0);
        assert_eq!(
            i32::from_le_bytes(nomem_r[0..4].try_into().unwrap()),
            KMTL_ERR_NOMEM
        );
        assert_eq!(
            slot_arc.inflight_rpcs.load(Ordering::Acquire),
            QUEUE_MAX_SIZE as usize
        );
        assert_eq!(metal.inflight_bytes.load(Ordering::Acquire), 0);

        // Restoring inflight_rpcs allows subsequent RPCs cleanly.
        slot_arc.inflight_rpcs.store(0, Ordering::Release);
        let (ok_r, _) = harness.rpc(KMTL_OP_CREATE_BUFFER, 5, 0, 4096, 0, &[], 0);
        assert_eq!(i32::from_le_bytes(ok_r[0..4].try_into().unwrap()), 0);

        // 2. Block worker inside COMMIT_COMMAND_BUFFER, fire 100 rapid resets -> WakeReset coalesces.
        let (cb_head, _) = harness.submit_async(KMTL_OP_COMMIT_COMMAND_BUFFER, 5, 1, 0, 0, &[], 0);
        {
            let mut g = entered.0.lock().unwrap();
            while !*g {
                g = entered.1.wait(g).unwrap();
            }
        }
        let adapter = VirtioMetalAdapter(Arc::clone(&metal));
        for _ in 0..100 {
            adapter.reset();
        }
        assert!(slot_arc.reset_wake_pending.load(Ordering::Acquire));

        // Release worker gate; all 100 resets coalesce into 1 KMTL_FRAME_VMM_RESET.
        {
            let mut g = gate.0.lock().unwrap();
            *g = true;
            gate.1.notify_all();
        }
        let (done_head, _) = harness.wait_completion(Duration::from_secs(2)).unwrap();
        assert_eq!(done_head, cb_head);
        metal.quiesce_for_snapshot().unwrap();
        assert_eq!(reset_count.load(Ordering::Acquire), 1);
        assert!(!slot_arc.reset_wake_pending.load(Ordering::Acquire));

        // A fresh reset after draining still wakes the worker and increments reset_count to 2.
        adapter.reset();
        metal.quiesce_for_snapshot().unwrap();
        assert_eq!(reset_count.load(Ordering::Acquire), 2);

        metal.shutdown();
        w.join().unwrap();
    }

    #[test]
    fn crafted_sparse_kmst_buffers_huge_count_rejected_without_oom() {
        static SPARSE_BAD_SEQ: AtomicU64 = AtomicU64::new(1);
        let path = std::env::temp_dir().join(format!(
            "kido-kmst-huge-cnt-{}-{}.kmst",
            std::process::id(),
            SPARSE_BAD_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_file(&path);

        // 2_000_000 records * 61 B = 122 MB > 64 MiB KMST_MAX_META_BYTES, backed by a sparse hole.
        let fake_count: u32 = 2_000_000;
        let fake_sec_len: u64 = (fake_count as u64) * 61;
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .unwrap();
            let hdr = KmstHeader {
                flags: 0,
                host_page_size: 16384,
                shm_limit_bytes: 64 << 20,
                next_handle: 1,
                next_session_tok: 0,
                topology_epoch: 1,
                hotplug_next_gen: 1,
                hotplug_max_slots: u32::MAX,
                section_count: 1,
            };
            f.write_all(&hdr.encode()).unwrap();
            write_kmst_section_hdr(&mut f, KMST_SEC_BUFFERS, fake_count, fake_sec_len).unwrap();
            f.set_len(KMST_HDR_LEN as u64 + KMST_SEC_HDR_LEN as u64 + fake_sec_len)
                .unwrap();
        }

        let start = Instant::now();
        let mut ro = open_regular_readonly(&path).unwrap();
        let err = parse_kmst_meta_from_file(&mut ro)
            .err()
            .expect("expected huge buffer metadata count to be rejected");
        assert!(
            err.contains("safety bound"),
            "unexpected error for huge KMST_SEC_BUFFERS count: {err}"
        );
        assert!(
            start.elapsed() < Duration::from_millis(200),
            "rejection should happen before looping over 2M records"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn worker_resource_limit_args_drain_timeout_clamped_and_scoped_to_vk_worker() {
        let vk = Path::new("/usr/local/libexec/kido/kido-vk-worker");
        let vk_arch = Path::new("/opt/bin/kido-vk-worker-aarch64");
        let third_party = Path::new("/usr/local/bin/custom-metal-worker");

        let drain_val = |args: &[String]| -> String {
            let idx = args
                .iter()
                .position(|a| a == "--gpu-drain-timeout")
                .expect("--gpu-drain-timeout missing");
            args[idx + 1].clone()
        };

        assert_eq!(
            drain_val(&VirtioMetal::worker_resource_limit_args(
                vk,
                64u64 << 20,
                Some(Duration::from_secs(30))
            )),
            "30000"
        );
        assert_eq!(
            drain_val(&VirtioMetal::worker_resource_limit_args(vk, 64u64 << 20, None)),
            "30000"
        );
        assert_eq!(
            drain_val(&VirtioMetal::worker_resource_limit_args(
                vk_arch,
                64u64 << 20,
                Some(Duration::from_millis(4500))
            )),
            "4500"
        );
        // Oversized drain timeouts clamp strictly to KMTL_CAP_TIMEOUT_MS (3,600,000 ms).
        assert_eq!(
            drain_val(&VirtioMetal::worker_resource_limit_args(
                vk,
                64u64 << 20,
                Some(Duration::from_secs(99_999))
            )),
            "3600000"
        );
        assert!(VirtioMetal::worker_resource_limit_args(
            third_party,
            64u64 << 20,
            Some(Duration::from_secs(30))
        )
        .is_empty());
    }

    #[test]
    fn isolated_shader_cache_dir_0700_env_isolation_and_teardown_cleanup() {
        let base = TempTestDir::new("strict-shader-cache");
        let c1 = IsolatedShaderCacheDir::create(Some(base.path())).unwrap();
        let c2 = IsolatedShaderCacheDir::create(Some(base.path())).unwrap();
        assert_ne!(c1.root(), c2.root(), "distinct VMs must never share shader cache dirs");

        for root in [c1.root(), c2.root()] {
            let meta = std::fs::symlink_metadata(root).unwrap();
            assert!(meta.is_dir() && !meta.file_type().is_symlink());
            assert_eq!(meta.permissions().mode() & 0o777, 0o700);
        }

        let envs = c1.env_pairs();
        let get_env = |k: &str| {
            envs.iter()
                .find(|(ek, _)| *ek == k)
                .map(|(_, v)| v.clone())
                .unwrap()
        };
        assert_eq!(get_env("KIDO_ISOLATION"), "strict");
        for key in [
            "MESA_SHADER_CACHE_DIR",
            "MESA_GLSL_CACHE_DIR",
            "XDG_CACHE_HOME",
            "__GL_SHADER_DISK_CACHE_PATH",
            "NV_CACHE_DIR",
            "CUDA_CACHE_PATH",
            "TMPDIR",
        ] {
            let p = PathBuf::from(get_env(key));
            assert!(p.starts_with(c1.root()), "{key} must reside inside private root");
            let meta = std::fs::symlink_metadata(&p).unwrap();
            assert!(meta.is_dir() && !meta.file_type().is_symlink());
            assert_eq!(meta.permissions().mode() & 0o777, 0o700);
        }

        // Write dummy shader cache file and verify Drop removes the entire private tree.
        let dummy = PathBuf::from(get_env("MESA_SHADER_CACHE_DIR")).join("shader.bin");
        std::fs::write(&dummy, b"compiled-shader").unwrap();
        let root1 = c1.root().to_path_buf();
        let root2 = c2.root().to_path_buf();
        drop(c1);
        assert!(!root1.exists(), "private shader cache dir must be removed on Drop");
        assert!(root2.exists(), "dropping VM1 cache must not touch VM2 cache");
        drop(c2);
        assert!(!root2.exists());
    }

    #[test]
    fn strict_shutdown_executes_vram_blit_zeroize_and_reset_before_teardown() {
        let blit_fills = Arc::new(Mutex::new(Vec::new()));
        let reset_count = Arc::new(AtomicUsize::new(0));
        let mut behavior = MockWorkerBehavior::fast("strict-vram", 0x9001);
        behavior.blit_fills = Arc::clone(&blit_fills);
        behavior.reset_count = Arc::clone(&reset_count);
        let (sock, worker_th) = spawn_mock_worker(behavior);

        let policy = HotplugPolicy {
            strict_isolation: true,
            shutdown_zeroize_timeout: Duration::from_secs(2),
            ..Default::default()
        };
        let mapper = TestBar4Mapper::new();
        let metal = VirtioMetal::new_dormant(
            64 << 20,
            policy,
            Some(Arc::clone(&mapper) as Arc<dyn Bar4SliceMapper>),
            None,
            None,
        )
        .unwrap();
        let zeroizer = RecordingZeroizer::new();
        metal.set_zeroizer(Arc::clone(&zeroizer) as Arc<dyn VramZeroizer>);
        let harness = TestVirtioHarness::new(Arc::clone(&metal));

        let shm = ShmBacking::new_anonymous(4 << 20).unwrap();
        // Dirty SHM so we also verify host SHM zeroization after GPU VRAM blit.
        unsafe {
            std::ptr::write_bytes(shm.host_ptr(), 0xA5, 4096);
        }
        let s0 = metal
            .attach_slot_with_stream(
                AttachRequest {
                    spec: "strict-vram".to_string(),
                    slot_id: Some(0),
                    memory_bytes: 4 << 20,
                    ..Default::default()
                },
                sock,
                Arc::clone(&shm),
                true,
            )
            .unwrap();
        assert_eq!(mapper.active_count(), 1);

        let (open_r, _) = harness.rpc(KMTL_OP_CLIENT_OPEN, 7, 0, 0, s0.generation as u64, &[], 0);
        assert_eq!(i32::from_le_bytes(open_r[0..4].try_into().unwrap()), 0);

        // Allocate a private GPU buffer (storage mode Private) tracked on the slot.
        let priv_opts = KMTL_STORAGE_MODE_PRIVATE << KMTL_RESOURCE_STORAGE_MODE_SHIFT;
        let (buf_r, _) = harness.rpc(KMTL_OP_CREATE_BUFFER, 7, 0, 128 * 1024, priv_opts, &[], 0);
        assert_eq!(i32::from_le_bytes(buf_r[0..4].try_into().unwrap()), 0);
        let buf_handle = read_u64_le(&buf_r, 8);
        assert_ne!(buf_handle, 0);

        // VM-exit shutdown (without explicit detach_slot) must blit-fill-zero + reset BEFORE kill/unmap.
        metal.shutdown();
        worker_th.join().unwrap();

        assert_eq!(mapper.active_count(), 0);
        assert_eq!(metal.zeroize_pass_count(), 1);
        assert!(metal.total_zeroized_bytes() >= 4 << 20);
        assert_eq!(reset_count.load(Ordering::Acquire), 1);

        let fills = blit_fills.lock().unwrap();
        assert!(
            fills
                .iter()
                .any(|&(dst, len, val)| dst == buf_handle && len == 128 * 1024 && val == 0),
            "expected GPU blit-fill-zero on shutdown for private buffer {buf_handle}, got {fills:?}"
        );
        let events = zeroizer.events.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert!(events[0].gpu_blit_executed);
        assert_eq!(events[0].buffer_count, 1);
    }

    #[test]
    fn strict_shutdown_bounded_on_hung_worker_without_deadlock() {
        let entered = Arc::new((Mutex::new(false), Condvar::new()));
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let mut behavior = MockWorkerBehavior::fast("hung-vram", 0x9002);
        behavior.commit_entered = Some(Arc::clone(&entered));
        behavior.commit_gate = Some(Arc::clone(&gate));
        let (sock, worker_th) = spawn_mock_worker(behavior);

        let policy = HotplugPolicy {
            strict_isolation: true,
            shutdown_zeroize_timeout: Duration::from_millis(120),
            ..Default::default()
        };
        let metal = VirtioMetal::new_dormant(64 << 20, policy, None, None, None).unwrap();
        let zeroizer = RecordingZeroizer::new();
        metal.set_zeroizer(Arc::clone(&zeroizer) as Arc<dyn VramZeroizer>);
        let harness = TestVirtioHarness::new(Arc::clone(&metal));

        let s0 = metal
            .attach_slot_with_stream(
                AttachRequest {
                    spec: "hung-vram".to_string(),
                    slot_id: Some(0),
                    memory_bytes: 4 << 20,
                    ..Default::default()
                },
                sock,
                ShmBacking::new_anonymous(4 << 20).unwrap(),
                false,
            )
            .unwrap();
        let (open_r, _) = harness.rpc(KMTL_OP_CLIENT_OPEN, 9, 0, 0, s0.generation as u64, &[], 0);
        assert_eq!(i32::from_le_bytes(open_r[0..4].try_into().unwrap()), 0);

        // Wedge the mock worker inside COMMIT_COMMAND_BUFFER.
        let _ = harness.submit_async(KMTL_OP_COMMIT_COMMAND_BUFFER, 9, 1, 0, 0, &[], 0);
        {
            let mut g = entered.0.lock().unwrap();
            while !*g {
                g = entered.1.wait(g).unwrap();
            }
        }

        // Release gate only on a background timer AFTER shutdown should already have returned via timeout.
        let gate_rel = Arc::clone(&gate);
        let releaser = thread::spawn(move || {
            thread::sleep(Duration::from_millis(400));
            let mut g = gate_rel.0.lock().unwrap();
            *g = true;
            gate_rel.1.notify_all();
        });

        let t0 = Instant::now();
        metal.shutdown();
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_millis(350),
            "strict shutdown hung on wedged worker ({elapsed:?})"
        );
        let events = zeroizer.events.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert!(!events[0].gpu_blit_executed);

        releaser.join().unwrap();
        worker_th.join().unwrap();
    }

    #[test]
    fn prewarm_reuse_preserves_live_worker_socket_for_post_reuse_rpc() {
        let behavior = MockWorkerBehavior::fast("prewarm-live", 0x9003);
        let (sock, worker_th) = spawn_mock_worker(behavior);

        let policy = HotplugPolicy {
            strict_isolation: false,
            min_lease_floor: Duration::ZERO,
            ..Default::default()
        };
        let metal = VirtioMetal::new_dormant(64 << 20, policy, None, None, None).unwrap();
        let harness = TestVirtioHarness::new(Arc::clone(&metal));

        let shm = ShmBacking::new_anonymous(4 << 20).unwrap();
        let s0 = metal
            .attach_slot_with_stream(
                AttachRequest {
                    spec: "prewarm-live".to_string(),
                    slot_id: Some(0),
                    memory_bytes: 4 << 20,
                    lease_min: Duration::ZERO,
                    ..Default::default()
                },
                sock,
                shm,
                true,
            )
            .unwrap();
        assert_eq!(s0.slot_id, 0);
        thread::sleep(Duration::from_millis(10));

        // Detach cleanly so the scrubbed worker is stashed in the prewarm pool and SlotRuntime drops.
        let rep = metal
            .detach_slot(DetachRequest {
                slot_id: Some(0),
                target: None,
                force: false,
                timeout: Duration::from_secs(1),
            })
            .unwrap();
        assert!(!rep.forced);
        assert_eq!(metal.prewarmed_count(), 1);

        // Pop from prewarm pool (mirroring Linux attach_slot reuse), re-attach, and verify a live RPC succeeds.
        let (reused_sock, reused_shm) = {
            let mut st = metal.state.lock().unwrap();
            let mut w = st.prewarmed.remove(0);
            assert!(w.shm.as_ref().unwrap().restore_rw());
            (w.sock.take().unwrap(), w.shm.take().unwrap())
        };
        let s1 = metal
            .attach_slot_with_stream(
                AttachRequest {
                    spec: "prewarm-live".to_string(),
                    slot_id: Some(0),
                    memory_bytes: 4 << 20,
                    lease_min: Duration::ZERO,
                    ..Default::default()
                },
                reused_sock,
                reused_shm,
                false,
            )
            .unwrap();

        let (open_r, _) = harness.rpc(KMTL_OP_CLIENT_OPEN, 11, 0, 0, s1.generation as u64, &[], 0);
        assert_eq!(
            i32::from_le_bytes(open_r[0..4].try_into().unwrap()),
            0,
            "reused prewarmed worker socket must remain open for live RPCs after SlotRuntime::drop"
        );
        let priv_opts = KMTL_STORAGE_MODE_PRIVATE << KMTL_RESOURCE_STORAGE_MODE_SHIFT;
        let (buf_r, _) = harness.rpc(KMTL_OP_CREATE_BUFFER, 11, 0, 64 * 1024, priv_opts, &[], 0);
        assert_eq!(i32::from_le_bytes(buf_r[0..4].try_into().unwrap()), 0);

        metal.shutdown();
        worker_th.join().unwrap();
    }

    #[test]
    fn gpu_worker_env_allowlist_excludes_secrets_and_loader_vars() {
        let forbidden_exact = [
            "CREDENTIALS_DIRECTORY",
            "KIDO_NODE_TOKEN",
            "KIDO_JOIN_TOKEN",
            "DATABASE_URL",
            "GCONV_PATH",
            "HOSTALIASES",
            "RES_OPTIONS",
            "IFS",
            "ENV",
            "BASH_ENV",
            "KIDO_GPU_SPEC",
        ];
        let forbidden_prefixes = [
            "KIDO_NODE_TLS_",
            "KIDO_GATEWAY_TLS_",
            "AWS_",
            "STRIPE_",
            "LD_",
            "DYLD_",
            "MESA_DISK_CACHE_",
        ];
        for &key in GPU_WORKER_ENV_ALLOWLIST {
            assert!(
                !forbidden_exact.contains(&key),
                "forbidden var '{key}' in GPU_WORKER_ENV_ALLOWLIST"
            );
            for prefix in forbidden_prefixes {
                assert!(
                    !key.starts_with(prefix),
                    "forbidden prefix '{prefix}' matched '{key}'"
                );
            }
        }
    }

    #[test]
    fn probe_worker_isolates_env_closes_non_cloexec_fd_and_reports_spawn_error() {
        let td = TempTestDir::new("probe-iso");
        let report = td.path().join("report.txt");
        let probe_bin = td.path().join("mock-probe");
        let mut raw_pipe = [-1 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(raw_pipe.as_mut_ptr()) }, 0);
        let leak_fd = raw_pipe[0];
        assert_eq!(unsafe { libc::fcntl(leak_fd, libc::F_SETFD, 0) }, 0);
        let script = format!(
            "#!/bin/sh\n\
fd_status=closed\n\
if [ -e /dev/fd/{leak_fd} ] || [ -e /proc/self/fd/{leak_fd} ]; then\n\
  if ( : <&{leak_fd} ) 2>/dev/null; then fd_status=open; fi\n\
fi\n\
printf '%s\\n' \"$fd_status\" > {report}\n\
env >> {report}\n\
exit 0\n",
            leak_fd = leak_fd,
            report = report.display(),
        );
        std::fs::write(&probe_bin, script).unwrap();
        std::fs::set_permissions(&probe_bin, std::fs::Permissions::from_mode(0o700)).unwrap();

        let outcome = probe_worker_with_timeout(&probe_bin, Duration::from_secs(5));
        unsafe {
            libc::close(raw_pipe[0]);
            libc::close(raw_pipe[1]);
        }
        assert_eq!(outcome, ProbeOutcome::Ready);

        let contents = std::fs::read_to_string(&report).unwrap();
        let mut lines = contents.lines();
        assert_eq!(
            lines.next(),
            Some("closed"),
            "non-CLOEXEC parent pipe FD must be closed on execve"
        );
        for line in lines {
            if let Some((k, _)) = line.split_once('=') {
                // POSIX /bin/sh may populate PWD, SHLVL, or _ internally on startup.
                let allowed = GPU_WORKER_ENV_ALLOWLIST.contains(&k)
                    || matches!(k, "PWD" | "SHLVL" | "_");
                assert!(allowed, "probe worker inherited unexpected env var '{k}'");
            }
        }

        // Verify execve failure still returns SpawnError (exec-error pipe intact).
        let missing = td.path().join("does-not-exist-worker");
        match probe_worker_with_timeout(&missing, Duration::from_secs(2)) {
            ProbeOutcome::SpawnError(_) => {}
            other => panic!("expected SpawnError for missing binary, got {other:?}"),
        }
    }

    #[test]
    fn gpu_worker_pre_exec_preserves_exec_error_pipe_with_closed_stdin() {
        use std::os::unix::io::{FromRawFd, OwnedFd};

        const CHILD_ENV: &str = "KIDO_GPU_TEST_CLOSED_STDIN";
        if std::env::var_os(CHILD_ENV).is_none() {
            let exe = std::env::current_exe().expect("current_exe");
            let mut cmd = Command::new(exe);
            cmd.args([
                "--exact",
                "virtio::metal::tests::gpu_worker_pre_exec_preserves_exec_error_pipe_with_closed_stdin",
                "--test-threads=1",
            ])
            .env(CHILD_ENV, "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
            unsafe {
                cmd.pre_exec(|| {
                    libc::close(0);
                    Ok(())
                });
            }
            let out = cmd.output().expect("spawn closed-stdin child");
            assert!(
                out.status.success(),
                "child failed: stdout={} stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            return;
        }

        let make_high_pipe = |min_fd: libc::c_int| -> (OwnedFd, OwnedFd) {
            let mut p = [-1 as libc::c_int; 2];
            assert_eq!(unsafe { libc::pipe(p.as_mut_ptr()) }, 0);
            let r0 = unsafe { OwnedFd::from_raw_fd(p[0]) };
            let w0 = unsafe { OwnedFd::from_raw_fd(p[1]) };
            let rh = unsafe { libc::fcntl(r0.as_raw_fd(), libc::F_DUPFD_CLOEXEC, min_fd) };
            let wh = unsafe { libc::fcntl(w0.as_raw_fd(), libc::F_DUPFD_CLOEXEC, min_fd) };
            assert!(rh >= min_fd && wh >= min_fd);
            unsafe { (OwnedFd::from_raw_fd(rh), OwnedFd::from_raw_fd(wh)) }
        };
        let (sock_r, sock_w) = make_high_pipe(6);
        let (shm_r, shm_w) = make_high_pipe(8);
        unsafe {
            libc::close(3);
            libc::close(4);
        }

        let sock_raw = sock_w.as_raw_fd();
        let shm_raw = shm_w.as_raw_fd();
        let td = TempTestDir::new("gpu-closed-stdin");
        let missing = td.path().join("missing-gpu-worker");
        let mut cmd = Command::new(&missing);
        apply_gpu_worker_env(&mut cmd);
        cmd.stdin(Stdio::null())
            .args(["--sock-fd", &sock_raw.to_string(), "--shm-fd", &shm_raw.to_string()]);
        unsafe {
            cmd.pre_exec(move || {
                mark_gpu_worker_fds_cloexec_from(3);
                if libc::fcntl(sock_raw, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::fcntl(shm_raw, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let err = cmd
            .spawn()
            .expect_err("missing worker must return Err(NotFound)");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);

        drop(sock_w);
        drop(shm_w);
        for (label, fd) in [("sock", sock_r), ("shm", shm_r)] {
            let mut f = File::from(fd);
            let mut buf = Vec::new();
            f.read_to_end(&mut buf).unwrap();
            assert!(buf.is_empty(), "{label} fd received unexpected bytes: {buf:?}");
        }
    }

    #[test]
    fn metal_worker_spec_hardening_resource_limits_and_kmst_bounds() {
        use std::os::unix::fs::PermissionsExt;

        // 1. Raw executable paths, traversal, separators, NUL, and control chars are rejected.
        for bad in [
            "/bin/sh",
            "/usr/local/bin/evil",
            "../evil",
            "sub/worker",
            "sub\\worker",
            "vk\x00evil",
            "vk\nevil",
            "vk\revil",
            "vk:../sub",
            "vk:/etc/passwd",
            ":foo",
            "vk:",
            "vk:bad space",
            "vk:bad\u{00e9}",
            "vk:bad;cmd",
        ] {
            assert!(
                validate_worker_spec(bad).is_err(),
                "expected validate_worker_spec to reject {bad:?}"
            );
            assert!(
                resolve_metal_worker_for_spec(bad, None).is_err(),
                "expected resolve_metal_worker_for_spec to reject {bad:?}"
            );
            let mut rec = [0u8; KMST_SLOT_REC_LEN];
            let sb = bad.as_bytes();
            let n = sb.len().min(127);
            rec[64..64 + n].copy_from_slice(&sb[..n]);
            if !bad.contains('\0') {
                assert!(
                    KmstSlotRec::decode(&rec).is_err(),
                    "expected KmstSlotRec::decode to reject {bad:?}"
                );
            }
        }
        // Oversized worker spec (> 127 bytes) is rejected.
        let too_long_spec = "a".repeat(128);
        assert!(validate_worker_spec(&too_long_spec).is_err());
        assert!(resolve_metal_worker_for_spec(&too_long_spec, None).is_err());
        // Invalid non-UTF-8 bytes in KMST slot record spec are rejected.
        let mut non_utf8_rec = [0u8; KMST_SLOT_REC_LEN];
        non_utf8_rec[64..66].copy_from_slice(&[0xff, 0xfe]);
        assert!(KmstSlotRec::decode(&non_utf8_rec).is_err());

        // parse_attach_request_json rejects raw path specs and overflowing memory_mb.
        assert!(parse_attach_request_json(r#"{"spec":"/bin/sh"}"#).is_err());
        assert!(parse_attach_request_json(r#"{"spec":"../evil"}"#).is_err());
        assert!(parse_attach_request_json(r#"{"memory_mb":18446744073709551615}"#).is_err());

        // 2. JsonParser::parse_hex4 handles multi-byte UTF-8 without panicking.
        let mut bad_json = String::from("{\"spec\":\"\\u");
        bad_json.push('\u{00e9}');
        bad_json.push_str("\"}");
        assert!(parse_attach_request_json(&bad_json).is_err());

        // 3. Operator-pinned --gpu-worker overrides named spec selection.
        let td = TempTestDir::new("metal-spec-override");
        let fake_exec = td.path().join("pinned-worker");
        std::fs::write(&fake_exec, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&fake_exec, std::fs::Permissions::from_mode(0o755)).unwrap();
        let (sel, sub) = resolve_metal_worker_for_spec(
            "custom-name:gpu0",
            Some(("--gpu-worker", fake_exec.as_path())),
        )
        .unwrap();
        assert_eq!(sel.path(), fake_exec.as_path());
        assert_eq!(sub.as_deref(), Some("gpu0"));

        // 4. worker_resource_limit_args emits explicit non-zero limits for kido-vk-worker only.
        let vk_args = VirtioMetal::worker_resource_limit_args(
            Path::new("/usr/bin/kido-vk-worker"),
            128u64 << 20,
            None,
        );
        for flag in [
            "--max-inflight-cmds",
            "--max-clients",
            "--max-shm-bytes",
            "--max-buffers-per-client",
            "--gpu-drain-timeout",
            "--gpu-fence-timeout",
            "--gpu-compile-timeout",
        ] {
            let idx = vk_args
                .iter()
                .position(|a| a == flag)
                .unwrap_or_else(|| panic!("missing flag {flag} in {vk_args:?}"));
            let val: u64 = vk_args[idx + 1].parse().unwrap();
            assert!(val > 0, "flag {flag} must be non-zero, got {val}");
        }
        assert!(VirtioMetal::worker_resource_limit_args(
            Path::new("/usr/bin/third-party-worker"),
            128u64 << 20,
            None,
        )
        .is_empty());

        // 5. Hardened policy disables GPU_ATTACH and snapshot restore unless allow_hardened_gpu=true.
        let mut pol = HotplugPolicy::default();
        assert!(!pol.allow_hardened_gpu);
        pol.strict_isolation = true;
        let dev = VirtioMetal::new_dormant(MIN_GPU_BAR_BYTES, pol, None, None, None).unwrap();
        let attach_err = dev
            .handle_control_command(r#"GPU_ATTACH {"spec":"auto"}"#)
            .expect_err("hardened VirtioMetal must reject GPU_ATTACH by default");
        assert!(attach_err.contains("EPERM"), "unexpected attach error: {attach_err}");
        let snap_dir = td.path().join("snap");
        std::fs::create_dir_all(&snap_dir).unwrap();
        std::fs::write(snap_dir.join(KMST_FILE_NAME), b"stub").unwrap();
        let rest_err = dev
            .restore_from_snapshot_dir_with_factory(&snap_dir, |_, _, _| {
                unreachable!("factory must not run under hardened isolation")
            })
            .expect_err("hardened VirtioMetal must reject GPU snapshot restore by default");
        assert!(rest_err.contains("EPERM"), "unexpected restore error: {rest_err}");

        // 6. cmd_stream_has_cmd fails closed (returns true) on truncated or misaligned streams.
        assert!(cmd_stream_has_cmd(&[0u8; 3], |_| false));
        let mut bad_hdr = [0u8; 8];
        bad_hdr[4..8].copy_from_slice(&16u32.to_le_bytes()); // claims 16 bytes but stream ends
        assert!(cmd_stream_has_cmd(&bad_hdr, |_| false));

        // 7. parse_kmst_meta_from_file rejects duplicate client_id and cumulative metadata > 64 MiB.
        let dup_path = td.path().join("dup-clients.kmst");
        let mut dup_bytes = Vec::new();
        let mut sec_count = 0u32;
        let mut c_payload = Vec::new();
        for _ in 0..2 {
            let mut rec = [0u8; 24];
            rec[0..4].copy_from_slice(&7u32.to_le_bytes()); // duplicate client_id = 7
            c_payload.extend_from_slice(&rec);
        }
        let mut secs_buf = Vec::new();
        append_kmst_section(&mut secs_buf, KMST_SEC_CLIENTS, 2, &c_payload, &mut sec_count);
        let hdr = KmstHeader {
            flags: 0,
            host_page_size: 4096,
            shm_limit_bytes: MIN_GPU_BAR_BYTES,
            next_handle: 1,
            next_session_tok: 1,
            topology_epoch: 1,
            hotplug_next_gen: 1,
            hotplug_max_slots: 4,
            section_count: sec_count,
        };
        dup_bytes.extend_from_slice(&hdr.encode());
        dup_bytes.extend_from_slice(&secs_buf);
        std::fs::write(&dup_path, &dup_bytes).unwrap();
        let mut dup_f = File::open(&dup_path).unwrap();
        let dup_err = match parse_kmst_meta_from_file(&mut dup_f) {
            Err(e) => e,
            Ok(_) => panic!("duplicate client_id must fail closed"),
        };
        assert!(dup_err.contains("duplicate client_id"), "unexpected error: {dup_err}");

        // Oversized single KMST_SEC_SLOTS section exceeding KMST_MAX_META_BYTES (sparse file, zero RAM).
        let big_path = td.path().join("huge-meta.kmst");
        let big_payload_len = KMST_MAX_META_BYTES + KMST_SLOT_REC_LEN as u64;
        let mut big_f = File::create(&big_path).unwrap();
        let big_hdr = KmstHeader {
            section_count: 1,
            ..hdr
        };
        big_f.write_all(&big_hdr.encode()).unwrap();
        let mut shdr = [0u8; KMST_SEC_HDR_LEN];
        shdr[0..4].copy_from_slice(&KMST_SEC_SLOTS.to_le_bytes());
        shdr[4..8].copy_from_slice(&((big_payload_len / KMST_SLOT_REC_LEN as u64) as u32).to_le_bytes());
        shdr[8..16].copy_from_slice(&big_payload_len.to_le_bytes());
        big_f.write_all(&shdr).unwrap();
        big_f
            .set_len(KMST_HDR_LEN as u64 + KMST_SEC_HDR_LEN as u64 + big_payload_len)
            .unwrap();
        drop(big_f);
        let mut big_r = File::open(&big_path).unwrap();
        let big_err = match parse_kmst_meta_from_file(&mut big_r) {
            Err(e) => e,
            Ok(_) => panic!("oversized KMST metadata section must fail closed"),
        };
        assert!(big_err.contains("safety bound"), "unexpected error: {big_err}");

        // 8. validate_root_owned_path_and_ancestors rejects non-root dirs, relative paths, and symlinks;
        //    resolve_metal_worker_for_spec("auto"/"local"/"vk"/"" with explicit=None) never picks
        //    user-owned temp directories.
        assert!(validate_root_owned_path_and_ancestors(Path::new("rel/dir"), "test").is_err());
        assert!(validate_root_owned_path_and_ancestors(td.path(), "test").is_err());
        assert!(discover_verified_root_manifest_candidates(&[td.path().to_path_buf()]).is_empty());
        for spec_auto in ["", "auto", "local", "auto:gpu0", "local:0", "vk"] {
            if let Ok((sel, _)) = resolve_metal_worker_for_spec(spec_auto, None) {
                assert!(
                    validate_root_owned_path_and_ancestors(sel.path(), "resolved").is_ok(),
                    "spec {spec_auto:?} resolved to non-root-verified path {:?}",
                    sel.path()
                );
            }
        }
    }

    #[test]
    fn vram_zeroize_reports_false_when_second_chunk_fails() {
        let (mut vmm_sock, mut worker_sock) = UnixStream::pair().unwrap();
        // 16,385 buffers -> 2 chunks (16,384 + 1). Worker succeeds chunk 0, fails chunk 1.
        let tracked: Vec<(u32, u64, u64)> = (1u64..=16_385).map(|h| (1u32, h, 4096u64)).collect();
        let peer = thread::spawn(move || {
            let mut commit_idx = 0u32;
            let mut fhdr = [0u8; 1 + KMTL_REQ_HDR_LEN + 8];
            loop {
                if worker_sock.read_exact(&mut fhdr).is_err() {
                    break;
                }
                let kind = fhdr[0];
                let req_hdr = &fhdr[1..1 + KMTL_REQ_HDR_LEN];
                let in_len = u32::from_le_bytes(
                    fhdr[1 + KMTL_REQ_HDR_LEN..1 + KMTL_REQ_HDR_LEN + 4]
                        .try_into()
                        .unwrap(),
                ) as usize;
                let mut payload = vec![0u8; in_len];
                if in_len > 0 {
                    worker_sock.read_exact(&mut payload).unwrap();
                }
                let mut resp = [0u8; KMTL_RESP_HDR_LEN];
                if kind == KMTL_FRAME_GUEST_RPC {
                    let op = u32::from_le_bytes(req_hdr[8..12].try_into().unwrap());
                    if op == KMTL_OP_CREATE_QUEUE {
                        resp[8..16].copy_from_slice(&99u64.to_le_bytes());
                    } else if op == KMTL_OP_COMMIT_COMMAND_BUFFER {
                        commit_idx += 1;
                        if commit_idx == 2 {
                            resp[0..4].copy_from_slice(&(-5i32).to_le_bytes());
                        }
                    }
                }
                worker_sock.write_all(&resp).unwrap();
                if kind == KMTL_FRAME_VMM_RESET {
                    break;
                }
            }
        });
        let (gpu_blit_ok, blit_bytes, clean_reset) =
            run_worker_vram_zeroize_and_reset_bounded(&mut vmm_sock, &tracked, Duration::from_secs(5));
        peer.join().unwrap();
        assert!(!gpu_blit_ok, "partial multi-chunk zeroize must report gpu_blit_executed=false");
        assert_eq!(blit_bytes, 16_384 * 4096);
        assert!(clean_reset);
    }

    #[test]
    fn gpu_profile_apply_with_display_gating() {
        let hw_feat = (KMTL_FEAT_GRAPHICS | KMTL_FEAT_DISPLAY | KMTL_FEAT_MULTI_DEVICE) as u64;
        let hw_fam = KMTL_FAM_COMMON3 | KMTL_FAM_METAL3;

        let auto_prof = GpuProfile::default();
        let (f_off, _) = auto_prof.apply_with_display(hw_feat, hw_fam, false);
        assert_eq!(f_off & KMTL_FEAT_DISPLAY as u64, 0);
        assert_eq!(f_off & KMTL_FEAT_INPUT as u64, 0);

        let (f_on, _) = auto_prof.apply_with_display(hw_feat, hw_fam, true);
        assert_ne!(f_on & KMTL_FEAT_DISPLAY as u64, 0);
        assert_ne!(f_on & KMTL_FEAT_INPUT as u64, 0);

        let compute_prof = GpuProfile {
            mode: GpuMode::Compute,
            ..Default::default()
        };
        let (f_comp, _) = compute_prof.apply_with_display(hw_feat, hw_fam, true);
        assert_eq!(f_comp & KMTL_FEAT_DISPLAY as u64, 0);
        assert_eq!(f_comp & KMTL_FEAT_INPUT as u64, 0);
    }

    #[test]
    fn virtio_metal_inline_poll_input_bridge() {
        use crate::web_display::{
            KmtlInputEvent, WebDisplayConfig, WebDisplayServer, KMTL_INPUT_EVENT_LEN,
            KMTL_INPUT_POLL_RESP_LEN, KMTL_INPUT_TIER_WEB_COALESCED, KMTL_IN_EV_KEY_DOWN,
        };
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        let srv = WebDisplayServer::start(WebDisplayConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            token: None,
            width: 320,
            height: 240,
            max_viewers: 2,
        })
        .unwrap();

        let metal = VirtioMetal::new_dormant(
            512u64 << 20,
            HotplugPolicy::default(),
            None,
            None,
            None,
        )
        .unwrap();
        metal.set_web_display(Arc::clone(&srv));

        let (vmm_sock, worker_sock) = UnixStream::pair().unwrap();
        let worker_handle = thread::spawn(move || {
            let mut ws = worker_sock;
            let mut fhdr = [0u8; 1 + KMTL_REQ_HDR_LEN + 8];
            loop {
                if ws.read_exact(&mut fhdr).is_err() {
                    break;
                }
                let kind = fhdr[0];
                let req_hdr = &fhdr[1..1 + KMTL_REQ_HDR_LEN];
                let in_len = u32::from_le_bytes(
                    fhdr[1 + KMTL_REQ_HDR_LEN..1 + KMTL_REQ_HDR_LEN + 4]
                        .try_into()
                        .unwrap(),
                ) as usize;
                let mut payload = vec![0u8; in_len];
                if in_len > 0 && ws.read_exact(&mut payload).is_err() {
                    break;
                }
                let op = u32::from_le_bytes(req_hdr[8..12].try_into().unwrap());
                let mut resp = [0u8; KMTL_RESP_HDR_LEN];
                if kind == KMTL_FRAME_GUEST_RPC && op == KMTL_OP_GET_DEVICE_INFO {
                    let mut info = [0u8; KMTL_DEV_INFO_LEN];
                    info[0..11].copy_from_slice(b"MockDisplay");
                    info[160..168].copy_from_slice(&(KMTL_FAM_COMMON3 | KMTL_FAM_METAL3).to_le_bytes());
                    let flags = KMTL_FEAT_GRAPHICS | KMTL_FEAT_DISPLAY;
                    info[188..192].copy_from_slice(&flags.to_le_bytes());
                    resp[4..8].copy_from_slice(&(KMTL_DEV_INFO_LEN as u32).to_le_bytes());
                    let _ = ws.write_all(&resp);
                    let _ = ws.write_all(&info);
                } else {
                    let _ = ws.write_all(&resp);
                }
            }
        });

        let shm = ShmBacking::new_anonymous(4 << 20).unwrap();
        let summary = metal
            .attach_slot_with_stream(
                AttachRequest {
                    spec: "mock-display".to_string(),
                    slot_id: Some(0),
                    memory_bytes: 4 << 20,
                    ..Default::default()
                },
                vmm_sock,
                shm,
                false,
            )
            .unwrap();
        assert_ne!(summary.features & KMTL_FEAT_DISPLAY as u64, 0);
        assert_ne!(summary.features & KMTL_FEAT_INPUT as u64, 0);

        let harness = TestVirtioHarness::new(Arc::clone(&metal));
        // Unregistered client fails with KMTL_ERR_PERM.
        let (perm_resp, _) = harness.rpc(KMTL_OP_POLL_INPUT, 77, 0, 16, 0, &[], 512);
        assert_eq!(
            i32::from_le_bytes(perm_resp[0..4].try_into().unwrap()),
            KMTL_ERR_PERM
        );

        // Open client 77 on slot 0.
        let (open_resp, _) = harness.rpc(KMTL_OP_CLIENT_OPEN, 77, 0, 0, 0, &[], 0);
        assert_eq!(i32::from_le_bytes(open_resp[0..4].try_into().unwrap()), 0);

        // Push a synthetic key event into WebDisplayServer and poll it via VirtioMetal.
        assert!(srv.input_queue().push(KmtlInputEvent {
            timestamp_ns: 42_000,
            ev_type: KMTL_IN_EV_KEY_DOWN,
            code: 36,
            flags: 0,
            x_q16: 0,
            y_q16: 0,
            dx_q16: 0,
            dy_q16: 0,
        }));
        let (poll_resp, poll_extra) = harness.rpc(KMTL_OP_POLL_INPUT, 77, 0, 16, 0, &[], 1024);
        assert_eq!(i32::from_le_bytes(poll_resp[0..4].try_into().unwrap()), 0);
        assert_eq!(u64::from_le_bytes(poll_resp[16..24].try_into().unwrap()), 1);
        assert_eq!(poll_extra.len(), KMTL_INPUT_POLL_RESP_LEN + KMTL_INPUT_EVENT_LEN);
        assert_eq!(
            u32::from_le_bytes(poll_extra[0..4].try_into().unwrap()),
            KMTL_INPUT_TIER_WEB_COALESCED
        );
        let ev_off = KMTL_INPUT_POLL_RESP_LEN;
        assert_eq!(
            u16::from_le_bytes(poll_extra[ev_off + 8..ev_off + 10].try_into().unwrap()),
            KMTL_IN_EV_KEY_DOWN
        );
        assert_eq!(
            u16::from_le_bytes(poll_extra[ev_off + 10..ev_off + 12].try_into().unwrap()),
            36
        );

        metal.shutdown();
        let _ = worker_handle.join();
        srv.shutdown();
    }
}
