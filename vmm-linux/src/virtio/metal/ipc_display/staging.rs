//! Sealed host-owned `memfd` staging slots, tile-based dirty-rect tracking, and
//! pixel format conversion into little-endian `XRGB8888`/`ARGB8888`.

use std::io;
use std::os::unix::io::{AsRawFd, OwnedFd};
use std::sync::Arc;

use kido_display_ipc::{create_sealed_staging_fd, DamageRect};

use crate::virtio::metal::display::ShmFrame;
use crate::web_display::{
    convert_row_to_rgba8, validate_frame_layout, MTL_PF_BGRA8_UNORM, MTL_PF_BGRA8_UNORM_SRGB,
    MTL_PF_RGBA8_UNORM, MTL_PF_RGBA8_UNORM_SRGB,
};

const TILE_W: u32 = 64;
const TILE_H: u32 = 16;

/// Host-owned sealed `memfd` staging slot shared with an out-of-process display sink.
/// Holds `Arc<OwnedFd>` so concurrent non-blocking IPC sends never race with slot teardown.
pub(super) struct SealedStagingSlot {
    pub(super) slot_id: u32,
    pub(super) fd: Arc<OwnedFd>,
    ptr: *mut u8,
    pub(super) capacity_bytes: usize,
    pub(super) cap_width: u32,
    pub(super) cap_height: u32,
    pub(super) stride: u32,
    pub(super) drm_fourcc: u32,
    pub(super) registered_gen: u64,
    pub(super) in_flight: bool,
    pub(super) last_seq: u64,
}

unsafe impl Send for SealedStagingSlot {}

impl SealedStagingSlot {
    pub(super) fn create(
        slot_id: u32,
        width: u32,
        height: u32,
        drm_fourcc: u32,
    ) -> Result<Self, String> {
        let stride = ((width as usize)
            .checked_mul(4)
            .and_then(|v| v.checked_add(63))
            .ok_or_else(|| "staging stride overflow".to_string())?
            & !63) as u32;
        let raw_bytes = (stride as usize)
            .checked_mul(height as usize)
            .ok_or_else(|| "staging buffer size overflow".to_string())?;
        let capacity_bytes = (raw_bytes.max(4096) + 4095) & !4095;

        let fd = Arc::new(create_sealed_staging_fd(capacity_bytes)?);
        let mapped = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                capacity_bytes,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            return Err(format!(
                "mmap sealed display staging slot ({capacity_bytes} B): {}",
                io::Error::last_os_error()
            ));
        }

        Ok(Self {
            slot_id,
            fd,
            ptr: mapped.cast::<u8>(),
            capacity_bytes,
            cap_width: width,
            cap_height: height,
            stride,
            drm_fourcc,
            registered_gen: 0,
            in_flight: false,
            last_seq: 0,
        })
    }

    pub(super) fn matches(&self, width: u32, height: u32, drm_fourcc: u32) -> bool {
        self.cap_width == width && self.cap_height == height && self.drm_fourcc == drm_fourcc
    }

    pub(super) fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.capacity_bytes) }
    }
}

impl Drop for SealedStagingSlot {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.capacity_bytes > 0 {
            unsafe {
                libc::munmap(self.ptr.cast::<libc::c_void>(), self.capacity_bytes);
            }
        }
    }
}

/// Compact 64x16 tile checksum tracker computing tight dirty bounding rectangles
/// for `wl_surface.damage_buffer`.
#[derive(Debug, Default)]
pub struct DirtyRectTracker {
    width: u32,
    height: u32,
    tiles_x: usize,
    tiles_y: usize,
    hashes: Vec<u64>,
}

impl DirtyRectTracker {
    pub fn reset(&mut self) {
        self.width = 0;
        self.height = 0;
        self.tiles_x = 0;
        self.tiles_y = 0;
        self.hashes.clear();
    }

    /// Computes the bounding dirty rectangle for `pixels` (`XRGB8888`/`ARGB8888`, `stride` B/row)
    /// and updates internal hashes. Returns `None` when the frame is byte-identical to the
    /// previous frame at the same dimensions.
    pub fn diff_and_update(
        &mut self,
        width: u32,
        height: u32,
        stride: usize,
        pixels: &[u8],
    ) -> Option<DamageRect> {
        let tx = width.div_ceil(TILE_W) as usize;
        let ty = height.div_ceil(TILE_H) as usize;
        let resized = self.width != width || self.height != height || self.hashes.len() != tx * ty;
        if resized {
            self.width = width;
            self.height = height;
            self.tiles_x = tx;
            self.tiles_y = ty;
            self.hashes.clear();
            self.hashes.resize(tx * ty, 0);
        }

        let mut min_tx = usize::MAX;
        let mut min_ty = usize::MAX;
        let mut max_tx = 0usize;
        let mut max_ty = 0usize;
        let mut any_dirty = resized;

        for tile_y in 0..ty {
            let y0 = (tile_y as u32) * TILE_H;
            let y1 = (y0 + TILE_H).min(height);
            for tile_x in 0..tx {
                let x0 = (tile_x as u32) * TILE_W;
                let x1 = (x0 + TILE_W).min(width);
                let byte_x0 = (x0 as usize) * 4;
                let byte_x1 = (x1 as usize) * 4;
                let mut h = 0xCBF2_9CE4_8422_2325u64;
                for y in y0..y1 {
                    let row_off = (y as usize) * stride;
                    let slice = &pixels[row_off + byte_x0..row_off + byte_x1];
                    let mut chunks = slice.chunks_exact(8);
                    for c in &mut chunks {
                        let w = u64::from_le_bytes(c.try_into().unwrap());
                        h ^= w;
                        h = h.wrapping_mul(0x0000_0100_0000_01B3);
                    }
                    for &b in chunks.remainder() {
                        h ^= u64::from(b);
                        h = h.wrapping_mul(0x0000_0100_0000_01B3);
                    }
                }
                let idx = tile_y * tx + tile_x;
                if resized || self.hashes[idx] != h {
                    self.hashes[idx] = h;
                    any_dirty = true;
                    min_tx = min_tx.min(tile_x);
                    min_ty = min_ty.min(tile_y);
                    max_tx = max_tx.max(tile_x);
                    max_ty = max_ty.max(tile_y);
                }
            }
        }

        if resized {
            return Some(DamageRect::full(width, height));
        }
        if !any_dirty || min_tx == usize::MAX {
            return None;
        }
        let x = (min_tx as u32) * TILE_W;
        let y = (min_ty as u32) * TILE_H;
        let x_end = (((max_tx + 1) as u32) * TILE_W).min(width);
        let y_end = (((max_ty + 1) as u32) * TILE_H).min(height);
        Some(DamageRect {
            x,
            y,
            w: x_end.saturating_sub(x),
            h: y_end.saturating_sub(y),
        })
    }
}

/// Converts a `ShmFrame` from any supported Metal pixel format into little-endian
/// `DRM_FORMAT_XRGB8888` / `DRM_FORMAT_ARGB8888` (`[B, G, R, A/X]`).
pub(super) fn copy_frame_as_bgrx8(
    frame: ShmFrame<'_>,
    dst: &mut [u8],
    dst_stride: usize,
    row_rgba_scratch: &mut Vec<u8>,
) -> Result<(), String> {
    let (min_row, src_stride, _) = validate_frame_layout(
        frame.width,
        frame.height,
        frame.mtl_pixel_format,
        frame.pixels.len(),
        frame.bytes_per_row,
    )?;
    let w_bytes = (frame.width as usize) * 4;
    let total_dst = dst_stride
        .checked_mul(frame.height as usize)
        .ok_or_else(|| "destination buffer size overflow".to_string())?;
    if dst.len() < total_dst || dst_stride < w_bytes {
        return Err("destination buffer too small".to_string());
    }

    match frame.mtl_pixel_format {
        MTL_PF_BGRA8_UNORM | MTL_PF_BGRA8_UNORM_SRGB => {
            if src_stride == dst_stride && frame.pixels.len() >= total_dst {
                dst[..total_dst].copy_from_slice(&frame.pixels[..total_dst]);
            } else {
                for y in 0..(frame.height as usize) {
                    let s0 = y * src_stride;
                    let d0 = y * dst_stride;
                    dst[d0..d0 + w_bytes].copy_from_slice(&frame.pixels[s0..s0 + w_bytes]);
                }
            }
        }
        MTL_PF_RGBA8_UNORM | MTL_PF_RGBA8_UNORM_SRGB => {
            for y in 0..(frame.height as usize) {
                let srow = &frame.pixels[y * src_stride..y * src_stride + w_bytes];
                let drow = &mut dst[y * dst_stride..y * dst_stride + w_bytes];
                for (sp, dp) in srow.chunks_exact(4).zip(drow.chunks_exact_mut(4)) {
                    dp[0] = sp[2];
                    dp[1] = sp[1];
                    dp[2] = sp[0];
                    dp[3] = sp[3];
                }
            }
        }
        other => {
            if row_rgba_scratch.len() != w_bytes {
                row_rgba_scratch.resize(w_bytes, 0);
            }
            for y in 0..(frame.height as usize) {
                let srow = &frame.pixels[y * src_stride..y * src_stride + min_row];
                convert_row_to_rgba8(other, srow, row_rgba_scratch);
                let drow = &mut dst[y * dst_stride..y * dst_stride + w_bytes];
                for (sp, dp) in row_rgba_scratch
                    .chunks_exact(4)
                    .zip(drow.chunks_exact_mut(4))
                {
                    dp[0] = sp[2];
                    dp[1] = sp[1];
                    dp[2] = sp[0];
                    dp[3] = sp[3];
                }
            }
        }
    }
    Ok(())
}
