//! Standalone `--self-test-window` (`--demo-glass-window`) renderer and runner.
//!
//! Renders a translucent rounded-corner premultiplied `AR24` Liquid Glass card
//! with soft drop shadow, traffic-light controls (excluded from drag), and a
//! draggable titlebar into a `libgbm.so.1` linear `AR24` DMA-BUF (falling back
//! to `wl_shm` if DMA-BUF is unavailable) to verify live Wayland compositors
//! such as GNOME Mutter 46 and `labwc` standalone.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::hit_test::compute_input_region;
use crate::protocol::{
    CornerRadii, Rect, ShadowInsets, WindowKey, WindowMeta, WindowRoleKind, INPUT_KIND_PTR_BTN,
};
use crate::wayland::protocols::{WL_POINTER_BTN_LEFT, WL_POINTER_BTN_PRESSED};
use crate::wayland::{SeamlessWaylandClient, HostAction};

pub const DEMO_SHADOW_LEFT: i32 = 24;
pub const DEMO_SHADOW_TOP: i32 = 16;
pub const DEMO_SHADOW_RIGHT: i32 = 24;
pub const DEMO_SHADOW_BOTTOM: i32 = 28;
pub const DEMO_CORNER_RADIUS: f32 = 22.0;
pub const DEMO_TITLEBAR_HEIGHT: i32 = 44;

/// Geometry layout for the self-test translucent glass window.
#[derive(Debug, Clone)]
pub struct DemoWindowLayout {
    pub surface_width: u32,
    pub surface_height: u32,
    pub body_rect: Rect,
    pub close_btn_rect: Rect,
    pub min_btn_rect: Rect,
    pub zoom_btn_rect: Rect,
    pub drag_rects: Vec<Rect>,
    pub exclude_rects: Vec<Rect>,
}

impl DemoWindowLayout {
    pub fn new(body_width: u32, body_height: u32) -> Self {
        let bw = body_width.clamp(240, 3840);
        let bh = body_height.clamp(160, 2160);
        let surface_width = bw + (DEMO_SHADOW_LEFT + DEMO_SHADOW_RIGHT) as u32;
        let surface_height = bh + (DEMO_SHADOW_TOP + DEMO_SHADOW_BOTTOM) as u32;
        let shadow = ShadowInsets {
            left: DEMO_SHADOW_LEFT,
            top: DEMO_SHADOW_TOP,
            right: DEMO_SHADOW_RIGHT,
            bottom: DEMO_SHADOW_BOTTOM,
        };
        let body_rect = compute_input_region(surface_width, surface_height, None, shadow);

        let cy = body_rect.y + 22;
        let close_btn_rect = Rect::new(body_rect.x + 14, cy - 8, 16, 16);
        let min_btn_rect = Rect::new(body_rect.x + 36, cy - 8, 16, 16);
        let zoom_btn_rect = Rect::new(body_rect.x + 58, cy - 8, 16, 16);

        let drag_rects = vec![Rect::new(
            body_rect.x,
            body_rect.y,
            body_rect.w,
            DEMO_TITLEBAR_HEIGHT.min(body_rect.h),
        )];
        let exclude_rects = vec![close_btn_rect, min_btn_rect, zoom_btn_rect];

        Self {
            surface_width,
            surface_height,
            body_rect,
            close_btn_rect,
            min_btn_rect,
            zoom_btn_rect,
            drag_rects,
            exclude_rects,
        }
    }

    pub fn to_window_meta(&self, wid: u32) -> WindowMeta {
        WindowMeta {
            wid,
            pid: std::process::id() as i32,
            title: "Kido Seamless Glass Self-Test".to_string(),
            app_id: "sh.kido.seamless.selftest".to_string(),
            x: 120,
            y: 90,
            width: self.surface_width,
            height: self.surface_height,
            scale_120: 120,
            layer: 0,
            parent_wid: None,
            role: WindowRoleKind::Toplevel,
            resizable: true,
            corner_radii: CornerRadii::uniform(DEMO_CORNER_RADIUS as u16),
            layout_generation: 0,
            has_translucent_glass: true,
            crop_rect_px: None,
            min_width: 320,
            min_height: 220,
            body_rect: Some(self.body_rect),
            shadow_insets: ShadowInsets {
                left: DEMO_SHADOW_LEFT,
                top: DEMO_SHADOW_TOP,
                right: DEMO_SHADOW_RIGHT,
                bottom: DEMO_SHADOW_BOTTOM,
            },
            drag_rects: self.drag_rects.clone(),
            exclude_rects: self.exclude_rects.clone(),
        }
    }
}

/// Renders a premultiplied `AR24` (`BGRA8888`) translucent rounded-corner glass
/// card with soft drop shadow, subtle specular rim, and macOS-style traffic
/// lights into a freshly allocated buffer (`surface_width * surface_height * 4`).
pub fn render_demo_glass_bgra(layout: &DemoWindowLayout, phase: f32) -> Vec<u8> {
    let w = layout.surface_width as usize;
    let h = layout.surface_height as usize;
    let mut out = vec![0u8; w * h * 4];

    let bx0 = layout.body_rect.x as f32;
    let by0 = layout.body_rect.y as f32;
    let bw = layout.body_rect.w as f32;
    let bh = layout.body_rect.h as f32;
    let cx = bx0 + bw * 0.5;
    let cy = by0 + bh * 0.5;
    let half_w = bw * 0.5;
    let half_h = bh * 0.5;
    let radius = DEMO_CORNER_RADIUS.min(half_w * 0.5).min(half_h * 0.5);

    let lights = [
        (
            layout.close_btn_rect.x as f32 + 8.0,
            layout.close_btn_rect.y as f32 + 8.0,
            (255.0f32, 95.0f32, 87.0f32),
        ),
        (
            layout.min_btn_rect.x as f32 + 8.0,
            layout.min_btn_rect.y as f32 + 8.0,
            (254.0f32, 188.0f32, 46.0f32),
        ),
        (
            layout.zoom_btn_rect.x as f32 + 8.0,
            layout.zoom_btn_rect.y as f32 + 8.0,
            (40.0f32, 200.0f32, 64.0f32),
        ),
    ];

    let pulse = 0.5 + 0.5 * phase.sin();

    for y in 0..h {
        let py = y as f32 + 0.5;
        let v = ((py - by0) / bh).clamp(0.0, 1.0);
        for x in 0..w {
            let px = x as f32 + 0.5;
            let u = ((px - bx0) / bw).clamp(0.0, 1.0);

            let sdf = rounded_rect_sdf(px - cx, py - cy, half_w, half_h, radius);
            let idx = (y * w + x) * 4;

            if sdf >= 1.0 {
                // Exterior drop shadow (offset downward by 6 px for authentic depth).
                let shadow_sdf = rounded_rect_sdf(px - cx, py - (cy + 6.0), half_w, half_h, radius);
                let sa = if shadow_sdf <= 0.0 {
                    0.40
                } else if shadow_sdf < 22.0 {
                    let t = 1.0 - (shadow_sdf / 22.0);
                    0.40 * t * t * t
                } else {
                    0.0
                };
                let a = (sa * 255.0).round().clamp(0.0, 255.0) as u8;
                // Premultiplied black shadow: B=0, G=0, R=0, A=a.
                out[idx + 3] = a;
                continue;
            }

            // Inside or on antialiased rounded-rect edge.
            let cov = (0.5 - sdf).clamp(0.0, 1.0);
            let in_titlebar = (py - by0) < (DEMO_TITLEBAR_HEIGHT as f32);

            // Translucent cool-glass gradient with subtle animated sheen.
            let sheen = ((u * 1.4 + v * 0.6 + pulse * 0.15).sin() * 0.5 + 0.5) * 26.0;
            let (mut r, mut g, mut b, mut alpha) = if in_titlebar {
                (
                    38.0 + u * 22.0 + sheen * 0.5,
                    48.0 + u * 26.0 + sheen * 0.6,
                    68.0 + u * 28.0 + sheen * 0.8,
                    0.82f32,
                )
            } else {
                (
                    24.0 + u * 18.0 + sheen * 0.4,
                    32.0 + v * 28.0 + sheen * 0.5,
                    50.0 + (1.0 - v) * 32.0 + sheen * 0.9,
                    0.78f32,
                )
            };

            // Inner glass card panel highlight.
            let card_sdf = rounded_rect_sdf(
                px - cx,
                py - (by0 + DEMO_TITLEBAR_HEIGHT as f32 + (bh - DEMO_TITLEBAR_HEIGHT as f32) * 0.5),
                (half_w - 22.0).max(16.0),
                ((bh - DEMO_TITLEBAR_HEIGHT as f32) * 0.5 - 20.0).max(16.0),
                14.0,
            );
            if card_sdf < 0.0 && !in_titlebar {
                r += 16.0;
                g += 20.0;
                b += 28.0;
                alpha = 0.84;
                if card_sdf > -1.4 {
                    r += 48.0;
                    g += 54.0;
                    b += 66.0;
                }
            }

            // Titlebar separator hairline.
            let sep_dist = (py - (by0 + DEMO_TITLEBAR_HEIGHT as f32)).abs();
            if sep_dist < 0.75 {
                r += 55.0;
                g += 62.0;
                b += 74.0;
            }

            // Outer specular glass rim along rounded border.
            if sdf > -1.8 {
                let rim = ((sdf + 1.8) / 1.8).clamp(0.0, 1.0);
                let top_boost = if v < 0.25 { 1.0 } else { 0.45 };
                r += 95.0 * rim * top_boost;
                g += 105.0 * rim * top_boost;
                b += 125.0 * rim * top_boost;
                alpha = (alpha + 0.12 * rim).min(0.96);
            }

            // Traffic-light circles inside titlebar.
            for (lx, ly, (lr, lg, lb)) in lights {
                let d = ((px - lx).powi(2) + (py - ly).powi(2)).sqrt();
                if d < 6.8 {
                    let dot_cov = (6.8 - d).clamp(0.0, 1.0);
                    r = r * (1.0 - dot_cov) + lr * dot_cov;
                    g = g * (1.0 - dot_cov) + lg * dot_cov;
                    b = b * (1.0 - dot_cov) + lb * dot_cov;
                    alpha = alpha * (1.0 - dot_cov) + 0.98 * dot_cov;
                }
            }

            let final_a = (alpha * cov).clamp(0.0, 1.0);
            let a_u8 = (final_a * 255.0).round().clamp(0.0, 255.0) as u8;
            let af = f32::from(a_u8) / 255.0;
            let b_u8 = (b.clamp(0.0, 255.0) * af).round().clamp(0.0, f32::from(a_u8)) as u8;
            let g_u8 = (g.clamp(0.0, 255.0) * af).round().clamp(0.0, f32::from(a_u8)) as u8;
            let r_u8 = (r.clamp(0.0, 255.0) * af).round().clamp(0.0, f32::from(a_u8)) as u8;

            out[idx] = b_u8;
            out[idx + 1] = g_u8;
            out[idx + 2] = r_u8;
            out[idx + 3] = a_u8;
        }
    }
    out
}

#[inline]
fn rounded_rect_sdf(px: f32, py: f32, half_w: f32, half_h: f32, radius: f32) -> f32 {
    let qx = px.abs() - (half_w - radius);
    let qy = py.abs() - (half_h - radius);
    let out_x = qx.max(0.0);
    let out_y = qy.max(0.0);
    let outside = (out_x * out_x + out_y * out_y).sqrt();
    let inside = qx.max(qy).min(0.0);
    outside + inside - radius
}

/// Runs the standalone `--self-test-window` smoke/visual loop against a live
/// Wayland compositor. Exits cleanly when `duration_ms` elapses (if non-zero),
/// the user closes the window (or clicks the red close dot), or `stop_flag` fires.
pub fn run_self_test_window(
    wl: &mut SeamlessWaylandClient,
    width: u32,
    height: u32,
    duration_ms: u64,
    stop_flag: &AtomicBool,
) -> Result<(), String> {
    let summary = wl.summary();
    let key = WindowKey::new(0, 1);
    let mut layout = DemoWindowLayout::new(width, height);
    let meta = layout.to_window_meta(key.wid);

    wl.upsert_window(key.vm_id, &meta)?;
    wl.wait_for_window_configured(key, Duration::from_secs(3))?;

    let mut frame_idx: u64 = 0;
    let pixels = render_demo_glass_bgra(&layout, 0.0);
    let backend = wl
        .present_cpu_bgra(
            key,
            layout.surface_width,
            layout.surface_height,
            &pixels,
            (layout.surface_width as usize) * 4,
        )?
        .ok_or_else(|| "initial self-test buffer slot unexpectedly busy".to_string())?;
    frame_idx += 1;
    wl.roundtrip(Duration::from_secs(2))?;

    eprintln!(
        "kido-seamless self-test: compositor=v{} xdg_wm_base=v{} linux_dmabuf={:?} \
         dmabuf_ar24_linear={} gbm_node={} backend={} dmabuf_created={} dmabuf_failed={} \
         wl_errors={}",
        summary.compositor_version,
        summary.xdg_wm_base_version,
        summary.linux_dmabuf_version,
        summary.dmabuf_ar24_linear_supported,
        summary.gbm_render_node.as_deref().unwrap_or("none"),
        backend,
        wl.dmabuf_buffers_created(),
        wl.dmabuf_buffers_failed(),
        wl.wl_error_count(),
    );

    let start = Instant::now();
    let mut last_frame = Instant::now();
    let mut running = true;

    while running && !stop_flag.load(Ordering::Relaxed) {
        if duration_ms > 0 && start.elapsed() >= Duration::from_millis(duration_ms) {
            break;
        }

        let mut pfd = libc::pollfd {
            fd: wl.raw_fd(),
            events: libc::POLLIN
                | if wl.has_pending_tx() {
                    libc::POLLOUT
                } else {
                    0
                },
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, 33) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("poll Wayland fd failed: {err}"));
        }
        if (pfd.revents & libc::POLLOUT) != 0 {
            let _ = wl.flush_nonblock()?;
        }
        if (pfd.revents & libc::POLLIN) != 0 && !wl.pump_nonblocking()? {
            break;
        }
        if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
            break;
        }

        for action in wl.take_actions() {
            match action {
                HostAction::WindowCloseRequested(_) => {
                    running = false;
                }
                HostAction::Input { event, .. } => {
                    // Forwarded pointer coords are body-relative; offset back into surface coords.
                    let sx = f64::from(event.a.saturating_add(layout.body_rect.x));
                    let sy = f64::from(event.b.saturating_add(layout.body_rect.y));
                    if event.kind == INPUT_KIND_PTR_BTN
                        && event.c as u32 == WL_POINTER_BTN_LEFT
                        && event.d == WL_POINTER_BTN_PRESSED as i32
                        && layout.close_btn_rect.contains_f64(sx, sy)
                    {
                        running = false;
                    }
                    if event.kind == crate::protocol::INPUT_KIND_RESIZE
                        && event.a > 0
                        && event.b > 0
                    {
                        layout = DemoWindowLayout::new(event.a as u32, event.b as u32);
                        let updated = layout.to_window_meta(key.wid);
                        wl.upsert_window(key.vm_id, &updated)?;
                    }
                }
                _ => {}
            }
        }

        if running && last_frame.elapsed() >= Duration::from_millis(100) {
            let phase = (frame_idx as f32) * 0.25;
            let frame_buf = render_demo_glass_bgra(&layout, phase);
            if wl
                .present_cpu_bgra(
                    key,
                    layout.surface_width,
                    layout.surface_height,
                    &frame_buf,
                    (layout.surface_width as usize) * 4,
                )?
                .is_some()
            {
                frame_idx += 1;
            }
            last_frame = Instant::now();
        }
    }

    wl.destroy_all_windows()?;
    let _ = wl.roundtrip(Duration::from_secs(1));

    eprintln!(
        "kido-seamless self-test done: backend={} frames_committed={} dmabuf_created={} \
         dmabuf_failed={} local_moves={} local_resizes={} wl_protocol_errors={}",
        backend,
        frame_idx,
        wl.dmabuf_buffers_created(),
        wl.dmabuf_buffers_failed(),
        wl.local_moves_triggered(),
        wl.local_resizes_triggered(),
        wl.wl_error_count(),
    );
    if wl.wl_error_count() > 0 {
        return Err(format!(
            "Wayland protocol errors observed during self-test: {}",
            wl.last_wl_error().unwrap_or("unknown")
        ));
    }
    Ok(())
}
