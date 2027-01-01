/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests for keyed shadow matte validation, sRGB and linear FP16
 * shadow un-blending accuracy (<= 1/255 LSB), NaN texel clamping,
 * non-dyadic corner radius flat-edge stability, and SPIR-V binary integrity.
 */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "vk_seamless.h"
#include "vk_seamless_matte_spv.h"

#include <assert.h>
#include <errno.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
  float r;
  float g;
  float b;
  float a;
} rgba_t;

typedef rgba_t (*fetch_fn)(const void *ctx, uint32_t x, uint32_t y);

/* NaN-safe clamps matching SPIR-V GLSL.std.450 NMin / NMax / NClamp semantics. */
static inline float nminf(float a, float b) {
  if (isnan(a)) return b;
  if (isnan(b)) return a;
  return (a < b) ? a : b;
}

static inline float nmaxf(float a, float b) {
  if (isnan(a)) return b;
  if (isnan(b)) return a;
  return (a > b) ? a : b;
}

static inline float nclampf(float x, float lo, float hi) {
  return nminf(nmaxf(x, lo), hi);
}

static inline float lin_to_srgb_ch(float lin) {
  float c = nclampf(lin, 0.0f, 1.0f);
  if (c <= 0.0031308f) return 12.92f * c;
  return nclampf(1.055f * powf(nmaxf(c, 0.0031308f), 0.416666667f) - 0.055f, 0.0f, 1.0f);
}

static inline float srgb_to_lin_ch(float srgb) {
  float c = nclampf(srgb, 0.0f, 1.0f);
  if (c <= 0.04045f) return c * 0.0773993808f;
  return nclampf(powf(nmaxf((c + 0.055f) * 0.9478672986f, 0.0f), 2.4f), 0.0f, 1.0f);
}

/* Reference mirror of vk_seamless_matte.spvasm for numerical verification. */
static rgba_t ref_fetch(const kido_vk_seamless_matte_pc_t *p,
                        int32_t x,
                        int32_t y,
                        fetch_fn fetch,
                        const void *ctx) {
  int32_t cx = x < 0 ? 0 : (x >= (int32_t)p->dst_w ? (int32_t)p->dst_w - 1 : x);
  int32_t cy = y < 0 ? 0 : (y >= (int32_t)p->dst_h ? (int32_t)p->dst_h - 1 : y);
  uint32_t sx = (uint32_t)cx;
  uint32_t sy = (uint32_t)cy;
  if (sx >= p->src_w) sx = p->src_w - 1u;
  if (sy >= p->src_h) sy = p->src_h - 1u;

  rgba_t c = fetch(ctx, p->src_x + sx, p->src_y + sy);
  if ((p->flags & KIDO_SEAMLESS_MATTE_SRC_REENCODE_SRGB) != 0u) {
    c.r = lin_to_srgb_ch(c.r);
    c.g = lin_to_srgb_ch(c.g);
    c.b = lin_to_srgb_ch(c.b);
  }
  return c;
}

static float ref_distance(const kido_vk_seamless_matte_pc_t *p,
                          float px,
                          float py,
                          float hx,
                          float hy) {
  float rt = (px < 0.0f) ? p->r_tl : p->r_tr;
  float rb = (px < 0.0f) ? p->r_bl : p->r_br;
  float r = (py < 0.0f) ? rt : rb;

  float ex = fabsf(px) - hx;
  float ey = fabsf(py) - hy;
  float qx = ex + r;
  float qy = ey + r;
  float x = nmaxf(qx, qy);
  float y = nminf(qx, qy);
  if (y <= 0.0f) {
    return nmaxf(ex, ey);
  }
  if ((p->flags & KIDO_SEAMLESS_MATTE_CONTINUOUS_CORNER) == 0u) {
    return sqrtf(qx * qx + qy * qy) - r;
  }

  float x2 = qx * qx;
  float y2 = qy * qy;
  float s = sqrtf(sqrtf(x2 * x2 + y2 * y2)) - r;
  if (fabsf(s) >= 0.5f) return s;

  float lo = 0.0f;
  float hi = 1.0f;
  for (uint32_t i = 0u; i < 24u; i++) {
    float k = 0.5f * (lo + hi);
    float k2 = k * k;
    float k3 = k2 * k;
    float w = sqrtf(sqrtf(1.0f + k2 * k2));
    float f = r * k * (1.0f - k2) + (x * k3 - y) * w;
    if (f < 0.0f) {
      lo = k;
    } else {
      hi = k;
    }
  }
  float k = 0.5f * (lo + hi);
  float k2 = k * k;
  float u = r / sqrtf(sqrtf(1.0f + k2 * k2));
  float dx = x - u;
  float dy = y - k * u;
  float d = sqrtf(dx * dx + dy * dy);
  return (s < 0.0f) ? -d : d;
}

static rgba_t ref_eval_pixel(const kido_vk_seamless_matte_pc_t *p,
                             uint32_t dst_x,
                             uint32_t dst_y,
                             fetch_fn fetch,
                             const void *ctx) {
  float hx = 0.5f * (float)p->body_w;
  float hy = 0.5f * (float)p->body_h;
  float px = (float)dst_x + 0.5f - (float)p->body_x - hx;
  float py = (float)dst_y + 0.5f - (float)p->body_y - hy;
  bool linear_blend = (p->flags & KIDO_SEAMLESS_MATTE_SRC_LINEAR_BLEND) != 0u;

  rgba_t c = ref_fetch(p, (int32_t)dst_x, (int32_t)dst_y, fetch, ctx);
  float d = ref_distance(p, px, py, hx, hy);
  float g = nclampf(0.5f - d, 0.0f, 1.0f);

  rgba_t out;
  if (g == 1.0f) {
    if (linear_blend) {
      out.r = lin_to_srgb_ch(c.r);
      out.g = lin_to_srgb_ch(c.g);
      out.b = lin_to_srgb_ch(c.b);
    } else {
      out.r = nclampf(c.r, 0.0f, 1.0f);
      out.g = nclampf(c.g, 0.0f, 1.0f);
      out.b = nclampf(c.b, 0.0f, 1.0f);
    }
    out.a = 1.0f;
  } else {
    float wr = linear_blend ? srgb_to_lin_ch(p->apron_r) : p->apron_r;
    float wg = linear_blend ? srgb_to_lin_ch(p->apron_g) : p->apron_g;
    float wb = linear_blend ? srgb_to_lin_ch(p->apron_b) : p->apron_b;
    float ts = 1.0f;
    if ((p->flags & KIDO_SEAMLESS_MATTE_SRC_A_IS_SHADOW) != 0u) {
      ts = nclampf(1.0f - c.a, 0.0f, 1.0f);
    } else {
      float ww = wr * wr + wg * wg + wb * wb;
      if (ww > 0.0f) {
        rgba_t bg = c;
        if (g > 0.0f) {
          int32_t ox = (px < 0.0f) ? -1 : 1;
          int32_t oy = (py < 0.0f) ? -1 : 1;
          bg = ref_fetch(p, (int32_t)dst_x + ox, (int32_t)dst_y + oy, fetch, ctx);
        }
        float br = nclampf(bg.r, 0.0f, 1.0f);
        float bgg = nclampf(bg.g, 0.0f, 1.0f);
        float bb = nclampf(bg.b, 0.0f, 1.0f);
        ts = nclampf((br * wr + bgg * wg + bb * wb) / ww, 0.0f, 1.0f);
      }
    }

    float t = (1.0f - g) * ts;
    out.a = 1.0f - t;
    if (g == 0.0f) {
      out.r = 0.0f;
      out.g = 0.0f;
      out.b = 0.0f;
    } else if (linear_blend) {
      float flr = nclampf((c.r - t * wr) / g, 0.0f, 1.0f);
      float flg = nclampf((c.g - t * wg) / g, 0.0f, 1.0f);
      float flb = nclampf((c.b - t * wb) / g, 0.0f, 1.0f);
      out.r = g * lin_to_srgb_ch(flr);
      out.g = g * lin_to_srgb_ch(flg);
      out.b = g * lin_to_srgb_ch(flb);
    } else {
      out.r = nclampf(c.r - t * wr, 0.0f, g);
      out.g = nclampf(c.g - t * wg, 0.0f, g);
      out.b = nclampf(c.b - t * wb, 0.0f, g);
    }
  }

  if ((p->flags & KIDO_SEAMLESS_MATTE_SWAP_RB) != 0u) {
    float tmp = out.r;
    out.r = out.b;
    out.b = tmp;
  }
  return out;
}

static inline uint8_t q8(float v) {
  float clamped = nclampf(v, 0.0f, 1.0f);
  return (uint8_t)lroundf(clamped * 255.0f);
}

static inline int abs_diff_u8(uint8_t a, uint8_t b) {
  return (a > b) ? (int)(a - b) : (int)(b - a);
}

typedef struct {
  uint32_t w;
  uint32_t h;
  rgba_t *pixels;
} img_buf_t;

static rgba_t img_fetch(const void *ctx, uint32_t x, uint32_t y) {
  const img_buf_t *im = (const img_buf_t *)ctx;
  assert(x < im->w && y < im->h);
  return im->pixels[(size_t)y * im->w + x];
}

static void test_matte_validation_and_prepare(void) {
  kido_vk_seamless_matte_req_t req;
  memset(&req, 0, sizeof(req));
  req.base.magic = KIDO_SEAMLESS_MAGIC;
  req.base.version = KIDO_SEAMLESS_VERSION;
  req.base.op = KIDO_SEAMLESS_OP_BLIT_MATTE;
  req.base.seq = 1u;
  req.base.dmabuf_cookie = 99ULL;
  req.base.dst_width = 160u;
  req.base.dst_height = 120u;
  req.base.dst_stride = 160u * 4u;
  req.base.drm_fourcc = KIDO_SEAMLESS_DRM_FORMAT_ARGB8888;
  req.base.drm_modifier = KIDO_SEAMLESS_DRM_MOD_LINEAR;
  req.body_x = 24u;
  req.body_y = 20u;
  req.body_w = 112u;
  req.body_h = 80u;
  req.r_tl = 16.0f;
  req.r_tr = 16.0f;
  req.r_br = 12.0f;
  req.r_bl = 12.0f;
  req.apron_r = 0.85f;
  req.apron_g = 0.85f;
  req.apron_b = 0.85f;
  req.matte_flags = KIDO_SEAMLESS_MATTE_CONTINUOUS_CORNER;
  assert(kido_vk_coh_validate_matte_req(&req) == 0);

  /* SRC_DISPLAY + HAS_CROP_RECT (1:1) allowed on matte; ROUNDED_MASK and SRC_DISPLAY+SRC_A_IS_SHADOW rejected. */
  req.base.flags = KIDO_SEAMLESS_REQ_FLAG_HAS_CROP_RECT | KIDO_SEAMLESS_REQ_FLAG_SRC_DISPLAY;
  req.base.src_w = (uint16_t)req.base.dst_width;
  req.base.src_h = (uint16_t)req.base.dst_height;
  assert(kido_vk_coh_validate_matte_req(&req) == 0);
  req.matte_flags |= KIDO_SEAMLESS_MATTE_SRC_A_IS_SHADOW;
  assert(kido_vk_coh_validate_matte_req(&req) == -EINVAL);
  req.matte_flags = KIDO_SEAMLESS_MATTE_CONTINUOUS_CORNER;
  req.base.src_w = 100u;
  assert(kido_vk_coh_validate_matte_req(&req) == -EINVAL);
  req.base.src_w = 0u;
  req.base.src_h = 0u;
  req.base.flags = KIDO_SEAMLESS_REQ_FLAG_ROUNDED_MASK;
  assert(kido_vk_coh_validate_matte_req(&req) == -EINVAL);
  req.base.flags = 0u;

  /* Reject worker-internal matte flags supplied over wire. */
  req.matte_flags = KIDO_SEAMLESS_MATTE_SRC_REENCODE_SRGB;
  assert(kido_vk_coh_validate_matte_req(&req) == -EINVAL);
  req.matte_flags = KIDO_SEAMLESS_MATTE_SWAP_RB;
  assert(kido_vk_coh_validate_matte_req(&req) == -EINVAL);
  req.matte_flags = KIDO_SEAMLESS_MATTE_SRC_LINEAR_BLEND;
  assert(kido_vk_coh_validate_matte_req(&req) == -EINVAL);
  req.matte_flags = 1u << 10;
  assert(kido_vk_coh_validate_matte_req(&req) == -EINVAL);
  req.matte_flags = KIDO_SEAMLESS_MATTE_CONTINUOUS_CORNER;

  /* Reject XR24 target, non-zero reserved, NaN radius, apron out of [0,1]. */
  req.base.drm_fourcc = KIDO_SEAMLESS_DRM_FORMAT_XRGB8888;
  assert(kido_vk_coh_validate_matte_req(&req) == -EINVAL);
  req.base.drm_fourcc = KIDO_SEAMLESS_DRM_FORMAT_ARGB8888;
  req.reserved[0] = 1u;
  assert(kido_vk_coh_validate_matte_req(&req) == -EINVAL);
  req.reserved[0] = 0u;
  req.r_tl = NAN;
  assert(kido_vk_coh_validate_matte_req(&req) == -EINVAL);
  req.r_tl = 16.0f;
  req.apron_b = 1.01f;
  assert(kido_vk_coh_validate_matte_req(&req) == -EINVAL);
  req.apron_b = 0.85f;

  /* RGB-only rounded corner requires >= 1 px apron around body; SRC_A_IS_SHADOW lifts it. */
  req.body_x = 0u;
  assert(kido_vk_coh_validate_matte_req(&req) == -EINVAL);
  req.matte_flags |= KIDO_SEAMLESS_MATTE_SRC_A_IS_SHADOW;
  assert(kido_vk_coh_validate_matte_req(&req) == 0);

  /* Reject non-1:1 crop != dst and mutually exclusive linear flags. */
  kido_vk_seamless_matte_pc_t pc = {
      .src_x = 0u,
      .src_y = 0u,
      .src_w = 100u,
      .src_h = 80u,
      .dst_w = 200u,
      .dst_h = 160u,
      .body_x = 16u,
      .body_y = 16u,
      .body_w = 160u,
      .body_h = 120u,
      .r_tl = 16.0f,
      .r_tr = 16.0f,
      .r_br = 16.0f,
      .r_bl = 16.0f,
      .apron_r = 1.0f,
      .apron_g = 1.0f,
      .apron_b = 1.0f,
      .flags = 0u,
  };
  assert(!kido_vk_seamless_matte_prepare(&pc));
  pc.src_w = pc.dst_w;
  pc.src_h = pc.dst_h;
  assert(kido_vk_seamless_matte_prepare(&pc));
  pc.flags = KIDO_SEAMLESS_MATTE_SRC_REENCODE_SRGB | KIDO_SEAMLESS_MATTE_SRC_LINEAR_BLEND;
  assert(!kido_vk_seamless_matte_prepare(&pc));
}

static void verify_synthetic_frame(uint32_t mode_flags,
                                   float wr,
                                   float wg,
                                   float wb,
                                   bool quantize_u8_src) {
  const uint32_t W = 128u;
  const uint32_t H = 96u;
  kido_vk_seamless_matte_pc_t pc = {
      .src_x = 0u,
      .src_y = 0u,
      .src_w = W,
      .src_h = H,
      .dst_w = W,
      .dst_h = H,
      .body_x = 20u,
      .body_y = 16u,
      .body_w = 88u,
      .body_h = 64u,
      .r_tl = 20.0f,
      .r_tr = 16.0f,
      .r_br = 10.0f,
      .r_bl = 0.0f,
      .apron_r = wr,
      .apron_g = wg,
      .apron_b = wb,
      .flags = mode_flags,
  };
  assert(kido_vk_seamless_matte_prepare(&pc));

  bool linear_blend = (mode_flags & KIDO_SEAMLESS_MATTE_SRC_LINEAR_BLEND) != 0u;
  bool reencode_srgb = (mode_flags & KIDO_SEAMLESS_MATTE_SRC_REENCODE_SRGB) != 0u;

  rgba_t *src_pix = (rgba_t *)calloc((size_t)W * H, sizeof(rgba_t));
  rgba_t *gt_pix = (rgba_t *)calloc((size_t)W * H, sizeof(rgba_t));
  assert(src_pix && gt_pix);

  float hx = 0.5f * (float)pc.body_w;
  float hy = 0.5f * (float)pc.body_h;
  float ww_r = linear_blend ? srgb_to_lin_ch(wr) : wr;
  float ww_g = linear_blend ? srgb_to_lin_ch(wg) : wg;
  float ww_b = linear_blend ? srgb_to_lin_ch(wb) : wb;

  for (uint32_t y = 0u; y < H; y++) {
    for (uint32_t x = 0u; x < W; x++) {
      float px = (float)x + 0.5f - (float)pc.body_x - hx;
      float py = (float)y + 0.5f - (float)pc.body_y - hy;
      float d = ref_distance(&pc, px, py, hx, hy);
      float g = nclampf(0.5f - d, 0.0f, 1.0f);

      /* Smooth black drop shadow outside the window body (constant near rim). */
      float sd = nmaxf(d, 0.0f);
      float sa = (sd < 18.0f) ? (0.45f * expf(-0.08f * sd)) : 0.0f;
      if (d <= 2.0f) sa = 0.45f;
      float ts = 1.0f - sa;
      float t = (1.0f - g) * ts;

      /* Foreground sRGB Liquid Glass gradient. */
      float fg_sr = 0.18f + 0.55f * ((float)x / (float)W);
      float fg_sg = 0.28f + 0.45f * ((float)y / (float)H);
      float fg_sb = 0.62f;

      rgba_t gt = {g * fg_sr, g * fg_sg, g * fg_sb, 1.0f - t};
      gt_pix[(size_t)y * W + x] = gt;

      rgba_t comp;
      if (linear_blend) {
        float flr = srgb_to_lin_ch(fg_sr);
        float flg = srgb_to_lin_ch(fg_sg);
        float flb = srgb_to_lin_ch(fg_sb);
        comp.r = g * flr + t * ww_r;
        comp.g = g * flg + t * ww_g;
        comp.b = g * flb + t * ww_b;
        comp.a = 1.0f;
      } else {
        float cr = g * fg_sr + t * wr;
        float cg = g * fg_sg + t * wg;
        float cb = g * fg_sb + t * wb;
        if (quantize_u8_src) {
          cr = (float)q8(cr) / 255.0f;
          cg = (float)q8(cg) / 255.0f;
          cb = (float)q8(cb) / 255.0f;
        }
        if (reencode_srgb) {
          comp.r = srgb_to_lin_ch(cr);
          comp.g = srgb_to_lin_ch(cg);
          comp.b = srgb_to_lin_ch(cb);
        } else {
          comp.r = cr;
          comp.g = cg;
          comp.b = cb;
        }
        comp.a = 1.0f;
      }
      src_pix[(size_t)y * W + x] = comp;
    }
  }

  img_buf_t buf = {.w = W, .h = H, .pixels = src_pix};
  int max_err = 0;
  size_t interior_n = 0u, rim_n = 0u, shadow_n = 0u;
  for (uint32_t y = 0u; y < H; y++) {
    for (uint32_t x = 0u; x < W; x++) {
      rgba_t out = ref_eval_pixel(&pc, x, y, img_fetch, &buf);
      rgba_t gt = gt_pix[(size_t)y * W + x];
      assert(isfinite(out.r) && isfinite(out.g) && isfinite(out.b) && isfinite(out.a));
      assert(out.r <= out.a + 1e-5f && out.g <= out.a + 1e-5f && out.b <= out.a + 1e-5f);

      int er = abs_diff_u8(q8(out.r), q8(gt.r));
      int eg = abs_diff_u8(q8(out.g), q8(gt.g));
      int eb = abs_diff_u8(q8(out.b), q8(gt.b));
      int ea = abs_diff_u8(q8(out.a), q8(gt.a));
      int e = er;
      if (eg > e) e = eg;
      if (eb > e) e = eb;
      if (ea > e) e = ea;
      if (e > max_err) max_err = e;

      float px = (float)x + 0.5f - (float)pc.body_x - hx;
      float py = (float)y + 0.5f - (float)pc.body_y - hy;
      float g = nclampf(0.5f - ref_distance(&pc, px, py, hx, hy), 0.0f, 1.0f);
      if (g == 1.0f) {
        assert(q8(out.a) == 255u);
        interior_n++;
      } else if (g == 0.0f) {
        assert(q8(out.r) == 0u && q8(out.g) == 0u && q8(out.b) == 0u);
        shadow_n++;
      } else {
        rim_n++;
      }
    }
  }
  assert(interior_n > 3000u && rim_n > 40u && shadow_n > 3000u);
  assert(max_err <= 1);

  free(src_pix);
  free(gt_pix);
}

static void test_srgb_and_linear_fp16_accuracy(void) {
  /* 8-bit UNORM sRGB-blended shadows (circular + continuous corners). */
  verify_synthetic_frame(0u, 1.0f, 1.0f, 1.0f, true);
  verify_synthetic_frame(KIDO_SEAMLESS_MATTE_CONTINUOUS_CORNER, 0.85f, 0.82f, 0.78f, true);

  /* Hardware-decoded B8G8R8A8_SRGB re-encoded to sRGB before keying. */
  verify_synthetic_frame(KIDO_SEAMLESS_MATTE_SRC_REENCODE_SRGB | KIDO_SEAMLESS_MATTE_CONTINUOUS_CORNER,
                         0.75f, 0.75f, 0.75f, true);

  /* RGBA16F linear-blended shadows solved in linear light (<= 1 LSB error). */
  verify_synthetic_frame(KIDO_SEAMLESS_MATTE_SRC_LINEAR_BLEND, 1.0f, 1.0f, 1.0f, false);
  verify_synthetic_frame(KIDO_SEAMLESS_MATTE_SRC_LINEAR_BLEND | KIDO_SEAMLESS_MATTE_CONTINUOUS_CORNER,
                         0.75f, 0.75f, 0.75f, false);
  verify_synthetic_frame(KIDO_SEAMLESS_MATTE_SRC_LINEAR_BLEND | KIDO_SEAMLESS_MATTE_CONTINUOUS_CORNER,
                         0.82f, 0.78f, 0.88f, false);

  /* Exact linear-shadow check: 45% linear shadow over W=1.0 -> alpha == 0.45. */
  rgba_t pix[16];
  for (int i = 0; i < 16; i++) pix[i] = (rgba_t){0.55f, 0.55f, 0.55f, 1.0f};
  img_buf_t b = {.w = 4u, .h = 4u, .pixels = pix};
  kido_vk_seamless_matte_pc_t pc = {
      .src_x = 0u, .src_y = 0u, .src_w = 4u, .src_h = 4u,
      .dst_w = 4u, .dst_h = 4u,
      .body_x = 2u, .body_y = 2u, .body_w = 2u, .body_h = 2u,
      .apron_r = 1.0f, .apron_g = 1.0f, .apron_b = 1.0f,
      .flags = KIDO_SEAMLESS_MATTE_SRC_LINEAR_BLEND,
  };
  assert(kido_vk_seamless_matte_prepare(&pc));
  rgba_t out = ref_eval_pixel(&pc, 0u, 0u, img_fetch, &b);
  assert(fabsf(out.a - 0.45f) < 1e-5f);
  assert(out.r == 0.0f && out.g == 0.0f && out.b == 0.0f);
}

static void test_nan_texels_and_nondyadic_flat_edge_and_swap_rb(void) {
  /* NaN / Inf texels must clamp cleanly to finite valid premultiplied outputs. */
  rgba_t bad[9];
  for (int i = 0; i < 9; i++) {
    bad[i] = (rgba_t){NAN, INFINITY, -INFINITY, NAN};
  }
  img_buf_t bad_buf = {.w = 3u, .h = 3u, .pixels = bad};
  uint32_t flag_sets[] = {
      0u,
      KIDO_SEAMLESS_MATTE_SRC_REENCODE_SRGB,
      KIDO_SEAMLESS_MATTE_SRC_LINEAR_BLEND,
      KIDO_SEAMLESS_MATTE_SRC_A_IS_SHADOW,
      KIDO_SEAMLESS_MATTE_SRC_LINEAR_BLEND | KIDO_SEAMLESS_MATTE_SRC_A_IS_SHADOW,
  };
  for (size_t fi = 0u; fi < sizeof(flag_sets) / sizeof(flag_sets[0]); fi++) {
    kido_vk_seamless_matte_pc_t pc = {
        .src_x = 0u, .src_y = 0u, .src_w = 3u, .src_h = 3u,
        .dst_w = 3u, .dst_h = 3u,
        .body_x = 1u, .body_y = 1u, .body_w = 1u, .body_h = 1u,
        .r_tl = 0.5f, .r_tr = 0.5f, .r_br = 0.5f, .r_bl = 0.5f,
        .apron_r = 0.9f, .apron_g = 0.9f, .apron_b = 0.9f,
        .flags = flag_sets[fi],
    };
    assert(kido_vk_seamless_matte_prepare(&pc));
    for (uint32_t y = 0u; y < 3u; y++) {
      for (uint32_t x = 0u; x < 3u; x++) {
        rgba_t o = ref_eval_pixel(&pc, x, y, img_fetch, &bad_buf);
        assert(isfinite(o.r) && isfinite(o.g) && isfinite(o.b) && isfinite(o.a));
        assert(o.r >= 0.0f && o.r <= 1.0f && o.g >= 0.0f && o.g <= 1.0f);
        assert(o.b >= 0.0f && o.b <= 1.0f && o.a >= 0.0f && o.a <= 1.0f);
        assert(o.r <= o.a + 1e-6f && o.g <= o.a + 1e-6f && o.b <= o.a + 1e-6f);
      }
    }
  }

  /* Non-dyadic radius (16.3f) on flat interior edge must give exact d == -0.5 -> g == 1.0. */
  kido_vk_seamless_matte_pc_t flat_pc = {
      .src_x = 0u, .src_y = 0u, .src_w = 100u, .src_h = 100u,
      .dst_w = 100u, .dst_h = 100u,
      .body_x = 10u, .body_y = 10u, .body_w = 80u, .body_h = 80u,
      .r_tl = 16.3f, .r_tr = 16.3f, .r_br = 16.3f, .r_bl = 16.3f,
      .apron_r = 1.0f, .apron_g = 1.0f, .apron_b = 1.0f,
      .flags = KIDO_SEAMLESS_MATTE_CONTINUOUS_CORNER,
  };
  assert(kido_vk_seamless_matte_prepare(&flat_pc));
  /* Flat left interior edge pixel (x = body_x = 10, y = center = 50): px = -39.5, hx = 40.0 -> ex = -0.5. */
  float d_edge = ref_distance(&flat_pc, -39.5f, 0.5f, 40.0f, 40.0f);
  assert(d_edge == -0.5f);
  assert(nclampf(0.5f - d_edge, 0.0f, 1.0f) == 1.0f);

  /* SWAP_RB flips R and B channels cleanly. */
  rgba_t solid = {0.2f, 0.5f, 0.8f, 1.0f};
  img_buf_t one = {.w = 1u, .h = 1u, .pixels = &solid};
  kido_vk_seamless_matte_pc_t sw = {
      .src_x = 0u, .src_y = 0u, .src_w = 1u, .src_h = 1u,
      .dst_w = 1u, .dst_h = 1u,
      .body_x = 0u, .body_y = 0u, .body_w = 1u, .body_h = 1u,
      .apron_r = 1.0f, .apron_g = 1.0f, .apron_b = 1.0f,
      .flags = KIDO_SEAMLESS_MATTE_SWAP_RB,
  };
  assert(kido_vk_seamless_matte_prepare(&sw));
  rgba_t o_sw = ref_eval_pixel(&sw, 0u, 0u, img_fetch, &one);
  assert(fabsf(o_sw.r - 0.8f) < 1e-6f && fabsf(o_sw.g - 0.5f) < 1e-6f &&
         fabsf(o_sw.b - 0.2f) < 1e-6f && o_sw.a == 1.0f);
}

static void check_spv_module(const uint32_t *words, size_t nwords, bool expect_write_no_fmt) {
  assert(nwords > 16u);
  assert(words[0] == 0x07230203u); /* SPIR-V magic */
  assert(words[1] == 0x00010300u); /* SPIR-V 1.3 */

  bool saw_shader_cap = false;
  bool saw_write_no_fmt = false;
  bool saw_local_size_16_8_1 = false;
  bool saw_nclamp = false;
  size_t i = 5u;
  while (i < nwords) {
    uint32_t op_word = words[i];
    uint32_t wc = op_word >> 16u;
    uint32_t op = op_word & 0xFFFFu;
    assert(wc >= 1u && i + wc <= nwords);
    if (op == 17u && wc == 2u) { /* OpCapability */
      if (words[i + 1u] == 1u) saw_shader_cap = true;
      if (words[i + 1u] == 56u) saw_write_no_fmt = true; /* StorageImageWriteWithoutFormat */
    } else if (op == 16u && wc == 6u && words[i + 2u] == 17u) { /* OpExecutionMode LocalSize */
      if (words[i + 3u] == 16u && words[i + 4u] == 8u && words[i + 5u] == 1u) {
        saw_local_size_16_8_1 = true;
      }
    } else if (op == 12u && wc >= 5u && words[i + 4u] == 81u) { /* OpExtInst NClamp (81) */
      saw_nclamp = true;
    }
    i += wc;
  }
  assert(i == nwords);
  assert(saw_shader_cap);
  assert(saw_write_no_fmt == expect_write_no_fmt);
  assert(saw_local_size_16_8_1);
  assert(saw_nclamp);
}

static void test_spirv_binaries(void) {
  check_spv_module(k_seamless_matte_unknown_spv,
                   sizeof(k_seamless_matte_unknown_spv) / sizeof(k_seamless_matte_unknown_spv[0]), true);
  check_spv_module(k_seamless_matte_rgba8_spv,
                   sizeof(k_seamless_matte_rgba8_spv) / sizeof(k_seamless_matte_rgba8_spv[0]), false);
}

int main(void) {
  test_matte_validation_and_prepare();
  test_srgb_and_linear_fp16_accuracy();
  test_nan_texels_and_nondyadic_flat_edge_and_swap_rb();
  test_spirv_binaries();
  printf("vk_seamless_matte_test: PASS\n");
  return 0;
}
