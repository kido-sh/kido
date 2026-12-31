/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "kmtl_core_kmst.h"

#include <stdlib.h>
#include <string.h>

void kmst_buf_init(kmst_buf_t *b) {
  if (!b) return;
  b->data = NULL;
  b->len = 0;
  b->cap = 0;
  b->oom = false;
}

void kmst_buf_free(kmst_buf_t *b) {
  if (!b) return;
  free(b->data);
  b->data = NULL;
  b->len = 0;
  b->cap = 0;
  b->oom = false;
}

bool kmst_buf_reserve(kmst_buf_t *b, size_t extra) {
  if (!b || b->oom) return false;
  if (extra > SIZE_MAX - b->len) {
    b->oom = true;
    return false;
  }
  size_t need = b->len + extra;
  if (need <= b->cap) return true;
  size_t ncap = b->cap ? b->cap : 4096u;
  while (ncap < need) {
    if (ncap > SIZE_MAX / 2u) {
      ncap = need;
      break;
    }
    ncap *= 2u;
  }
  uint8_t *nd = (uint8_t *)realloc(b->data, ncap);
  if (!nd) {
    b->oom = true;
    return false;
  }
  b->data = nd;
  b->cap = ncap;
  return true;
}

bool kmst_w_bytes(kmst_buf_t *b, const void *src, size_t n) {
  if (n == 0) return b && !b->oom;
  if (!src || !kmst_buf_reserve(b, n)) return false;
  memcpy(b->data + b->len, src, n);
  b->len += n;
  return true;
}

bool kmst_w_u8(kmst_buf_t *b, uint8_t v) { return kmst_w_bytes(b, &v, sizeof(v)); }
bool kmst_w_u32(kmst_buf_t *b, uint32_t v) { return kmst_w_bytes(b, &v, sizeof(v)); }
bool kmst_w_u64(kmst_buf_t *b, uint64_t v) { return kmst_w_bytes(b, &v, sizeof(v)); }

bool kmst_w_str(kmst_buf_t *b, const char *s) {
  if (!s || s[0] == '\0') return kmst_w_u32(b, 0u);
  size_t slen = strlen(s);
  if (slen > KMST_MAX_STR_LEN) slen = KMST_MAX_STR_LEN;
  return kmst_w_u32(b, (uint32_t)slen) && kmst_w_bytes(b, s, slen);
}

bool kmst_append_sec(kmst_buf_t *dst, uint32_t type, uint32_t count, const kmst_buf_t *sec,
                     uint32_t *sec_count_io) {
  if (!dst || !sec || sec->oom || !sec_count_io) return false;
  kmst_sec_hdr_t sh = {
      .type = type,
      .count = count,
      .payload_bytes = (uint64_t)sec->len,
  };
  if (!kmst_w_bytes(dst, &sh, sizeof(sh))) return false;
  if (sec->len > 0 && !kmst_w_bytes(dst, sec->data, sec->len)) return false;
  (*sec_count_io)++;
  return true;
}

void kmst_rd_init(kmst_rd_t *r, const uint8_t *base, size_t len) {
  if (!r) return;
  r->base = base;
  r->len = len;
  r->pos = 0;
}

bool kmst_r_bytes(kmst_rd_t *r, void *dst, size_t n) {
  if (!r || n > r->len - r->pos) return false;
  if (n > 0) memcpy(dst, r->base + r->pos, n);
  r->pos += n;
  return true;
}

bool kmst_r_u8(kmst_rd_t *r, uint8_t *out) { return kmst_r_bytes(r, out, sizeof(*out)); }
bool kmst_r_u32(kmst_rd_t *r, uint32_t *out) { return kmst_r_bytes(r, out, sizeof(*out)); }
bool kmst_r_u64(kmst_rd_t *r, uint64_t *out) { return kmst_r_bytes(r, out, sizeof(*out)); }

bool kmst_r_slice(kmst_rd_t *r, size_t n, const uint8_t **out_ptr) {
  if (!r || !out_ptr || n > r->len - r->pos) return false;
  *out_ptr = (n > 0) ? (r->base + r->pos) : NULL;
  r->pos += n;
  return true;
}

bool kmst_r_str_copy(kmst_rd_t *r, char *dst, size_t dst_cap) {
  uint32_t len = 0;
  if (!kmst_r_u32(r, &len) || len > KMST_MAX_STR_LEN || len > r->len - r->pos) return false;
  const uint8_t *p = r->base + r->pos;
  r->pos += len;
  if (dst && dst_cap > 0) {
    size_t cp = (len < dst_cap - 1u) ? (size_t)len : (dst_cap - 1u);
    if (cp > 0) memcpy(dst, p, cp);
    dst[cp] = '\0';
  }
  return true;
}

bool kmst_parse_blob(const uint8_t *blob,
                     size_t blob_len,
                     kmst_header_t *out_hdr,
                     kmst_sec_view_t out_secs[KMST_MAX_SECTIONS],
                     uint32_t *out_sec_count) {
  if (!blob || !out_hdr || !out_secs || !out_sec_count) return false;
  *out_sec_count = 0u;
  if (blob_len < sizeof(kmst_header_t)) return false;

  kmst_rd_t r;
  kmst_rd_init(&r, blob, blob_len);
  kmst_header_t hdr;
  if (!kmst_r_bytes(&r, &hdr, sizeof(hdr))) return false;
  if (hdr.magic != KMST_MAGIC || hdr.version != KMST_VERSION) return false;
  if (hdr.section_count > KMST_MAX_SECTIONS) return false;

  for (uint32_t i = 0u; i < hdr.section_count; i++) {
    kmst_sec_hdr_t sh;
    if (!kmst_r_bytes(&r, &sh, sizeof(sh))) return false;
    if (sh.payload_bytes > (uint64_t)(r.len - r.pos)) return false;
    const uint8_t *sec_ptr = NULL;
    if (!kmst_r_slice(&r, (size_t)sh.payload_bytes, &sec_ptr)) return false;
    out_secs[i].type = sh.type;
    out_secs[i].count = sh.count;
    out_secs[i].data = sec_ptr;
    out_secs[i].len = (size_t)sh.payload_bytes;
  }
  if (r.pos != r.len) return false;

  *out_hdr = hdr;
  *out_sec_count = hdr.section_count;
  return true;
}

bool kmst_w_buf_shm_meta(kmst_buf_t *b, const kmst_buf_shm_meta_t *rec) {
  if (!b || !rec) return false;
  return kmst_w_u64(b, rec->handle) &&
         kmst_w_u32(b, rec->client_id) &&
         kmst_w_u64(b, rec->shm_len);
}

bool kmst_r_buf_shm_meta(kmst_rd_t *r, kmst_buf_shm_meta_t *out) {
  if (!r || !out) return false;
  return kmst_r_u64(r, &out->handle) &&
         kmst_r_u32(r, &out->client_id) &&
         kmst_r_u64(r, &out->shm_len);
}

bool kmst_w_slot_next_handle(kmst_buf_t *b, const kmst_slot_next_handle_t *rec) {
  if (!b || !rec || rec->next_handle == UINT64_MAX) return false;
  return kmst_w_u32(b, rec->slot_id) && kmst_w_u64(b, rec->next_handle);
}

bool kmst_r_slot_next_handle(kmst_rd_t *r, kmst_slot_next_handle_t *out) {
  if (!r || !out) return false;
  if (!kmst_r_u32(r, &out->slot_id) || !kmst_r_u64(r, &out->next_handle)) return false;
  return out->next_handle != UINT64_MAX;
}

/* --- Compact FIPS 180-4 SHA-256 --- */

static const uint32_t kSha256K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

static inline uint32_t rotr32(uint32_t x, unsigned n) { return (x >> n) | (x << (32u - n)); }

static void sha256_block(uint32_t st[8], const uint8_t blk[64]) {
  uint32_t w[64];
  for (int i = 0; i < 16; i++) {
    w[i] = ((uint32_t)blk[i * 4] << 24) | ((uint32_t)blk[i * 4 + 1] << 16) |
           ((uint32_t)blk[i * 4 + 2] << 8) | (uint32_t)blk[i * 4 + 3];
  }
  for (int i = 16; i < 64; i++) {
    uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
    uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }
  uint32_t a = st[0], b = st[1], c = st[2], d = st[3];
  uint32_t e = st[4], f = st[5], g = st[6], h = st[7];
  for (int i = 0; i < 64; i++) {
    uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
    uint32_t ch = (e & f) ^ ((~e) & g);
    uint32_t t1 = h + S1 + ch + kSha256K[i] + w[i];
    uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
    uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
    uint32_t t2 = S0 + maj;
    h = g; g = f; f = e; e = d + t1;
    d = c; c = b; b = a; a = t1 + t2;
  }
  st[0] += a; st[1] += b; st[2] += c; st[3] += d;
  st[4] += e; st[5] += f; st[6] += g; st[7] += h;
}

void kmst_sha256_init(kmst_sha256_ctx_t *ctx) {
  ctx->state[0] = 0x6a09e667u; ctx->state[1] = 0xbb67ae85u;
  ctx->state[2] = 0x3c6ef372u; ctx->state[3] = 0xa54ff53au;
  ctx->state[4] = 0x510e527fu; ctx->state[5] = 0x9b05688cu;
  ctx->state[6] = 0x1f83d9abu; ctx->state[7] = 0x5be0cd19u;
  ctx->bitcount = 0;
  ctx->buf_len = 0;
}

void kmst_sha256_update(kmst_sha256_ctx_t *ctx, const void *data, size_t len) {
  const uint8_t *p = (const uint8_t *)data;
  if (!p || len == 0) return;
  ctx->bitcount += (uint64_t)len * 8ULL;
  if (ctx->buf_len > 0) {
    size_t take = 64u - ctx->buf_len;
    if (take > len) take = len;
    memcpy(ctx->buf + ctx->buf_len, p, take);
    ctx->buf_len += take;
    p += take;
    len -= take;
    if (ctx->buf_len == 64u) {
      sha256_block(ctx->state, ctx->buf);
      ctx->buf_len = 0;
    }
  }
  while (len >= 64u) {
    sha256_block(ctx->state, p);
    p += 64u;
    len -= 64u;
  }
  if (len > 0) {
    memcpy(ctx->buf, p, len);
    ctx->buf_len = len;
  }
}

void kmst_sha256_final(kmst_sha256_ctx_t *ctx, uint8_t out[KMST_SHA256_LEN]) {
  ctx->buf[ctx->buf_len++] = 0x80u;
  if (ctx->buf_len > 56u) {
    memset(ctx->buf + ctx->buf_len, 0, 64u - ctx->buf_len);
    sha256_block(ctx->state, ctx->buf);
    ctx->buf_len = 0;
  }
  memset(ctx->buf + ctx->buf_len, 0, 56u - ctx->buf_len);
  for (int i = 0; i < 8; i++) {
    ctx->buf[56 + i] = (uint8_t)((ctx->bitcount >> (56 - i * 8)) & 0xFFu);
  }
  sha256_block(ctx->state, ctx->buf);
  for (int i = 0; i < 8; i++) {
    out[i * 4 + 0] = (uint8_t)((ctx->state[i] >> 24) & 0xFFu);
    out[i * 4 + 1] = (uint8_t)((ctx->state[i] >> 16) & 0xFFu);
    out[i * 4 + 2] = (uint8_t)((ctx->state[i] >> 8) & 0xFFu);
    out[i * 4 + 3] = (uint8_t)(ctx->state[i] & 0xFFu);
  }
}

void kmst_sha256_tagged(uint32_t tag, const void *data, size_t len, uint8_t out[KMST_SHA256_LEN]) {
  kmst_sha256_ctx_t ctx;
  kmst_sha256_init(&ctx);
  kmst_sha256_update(&ctx, &tag, sizeof(tag));
  if (data && len > 0) kmst_sha256_update(&ctx, data, len);
  kmst_sha256_final(&ctx, out);
}

static void kmst_secure_zero(void *p, size_t n) {
  volatile uint8_t *vp = (volatile uint8_t *)p;
  while (n--) *vp++ = 0u;
}

void kmst_hmac_sha256_init(kmst_hmac_sha256_ctx_t *ctx, const uint8_t *key, size_t key_len) {
  uint8_t kblk[64];
  uint8_t ipad[64];
  memset(kblk, 0, sizeof(kblk));
  if (key && key_len > 64u) {
    kmst_sha256_ctx_t kctx;
    kmst_sha256_init(&kctx);
    kmst_sha256_update(&kctx, key, key_len);
    kmst_sha256_final(&kctx, kblk);
    kmst_secure_zero(&kctx, sizeof(kctx));
  } else if (key && key_len > 0u) {
    memcpy(kblk, key, key_len);
  }
  for (size_t i = 0; i < 64u; i++) {
    ipad[i] = (uint8_t)(kblk[i] ^ 0x36u);
    ctx->opad[i] = (uint8_t)(kblk[i] ^ 0x5cu);
  }
  kmst_sha256_init(&ctx->inner);
  kmst_sha256_update(&ctx->inner, ipad, sizeof(ipad));
  kmst_secure_zero(kblk, sizeof(kblk));
  kmst_secure_zero(ipad, sizeof(ipad));
}

void kmst_hmac_sha256_update(kmst_hmac_sha256_ctx_t *ctx, const void *data, size_t len) {
  kmst_sha256_update(&ctx->inner, data, len);
}

void kmst_hmac_sha256_final(kmst_hmac_sha256_ctx_t *ctx, uint8_t out[KMST_SHA256_LEN]) {
  uint8_t inner_dig[KMST_SHA256_LEN];
  kmst_sha256_final(&ctx->inner, inner_dig);
  kmst_sha256_ctx_t outer;
  kmst_sha256_init(&outer);
  kmst_sha256_update(&outer, ctx->opad, sizeof(ctx->opad));
  kmst_sha256_update(&outer, inner_dig, sizeof(inner_dig));
  kmst_sha256_final(&outer, out);
  kmst_secure_zero(inner_dig, sizeof(inner_dig));
  kmst_secure_zero(&outer, sizeof(outer));
  kmst_secure_zero(ctx, sizeof(*ctx));
}

bool kmst_ct_eq(const uint8_t *a, const uint8_t *b, size_t len) {
  if (!a || !b) return false;
  volatile uint8_t diff = 0u;
  for (size_t i = 0; i < len; i++) {
    diff = (uint8_t)(diff | (uint8_t)(a[i] ^ b[i]));
  }
  return diff == 0u;
}

static void kmst_put_le32(uint8_t dst[4], uint32_t v) {
  dst[0] = (uint8_t)(v & 0xFFu);
  dst[1] = (uint8_t)((v >> 8) & 0xFFu);
  dst[2] = (uint8_t)((v >> 16) & 0xFFu);
  dst[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void kmst_put_le64(uint8_t dst[8], uint64_t v) {
  for (unsigned i = 0; i < 8u; i++) dst[i] = (uint8_t)((v >> (i * 8u)) & 0xFFu);
}

void kmst_compute_spirv_mac(const uint8_t key[KMST_SHA256_LEN],
                            const uint8_t fn_sha[KMST_SHA256_LEN],
                            uint32_t fn_type,
                            uint8_t is_binary,
                            uint32_t binding_mask,
                            uint32_t readonly_mask,
                            const void *spirv,
                            size_t spirv_bytes,
                            uint8_t out[KMST_SHA256_LEN]) {
  static const char k_dom[] = "KMST_VK_SPIRV_HMAC_V1";
  uint8_t meta[4 + 1 + 4 + 4 + 8];
  kmst_put_le32(meta + 0, fn_type);
  meta[4] = is_binary ? 1u : 0u;
  kmst_put_le32(meta + 5, binding_mask);
  kmst_put_le32(meta + 9, readonly_mask);
  kmst_put_le64(meta + 13, (uint64_t)spirv_bytes);
  kmst_hmac_sha256_ctx_t h;
  kmst_hmac_sha256_init(&h, key, KMST_SHA256_LEN);
  kmst_hmac_sha256_update(&h, k_dom, sizeof(k_dom) - 1u);
  kmst_hmac_sha256_update(&h, fn_sha, KMST_SHA256_LEN);
  kmst_hmac_sha256_update(&h, meta, sizeof(meta));
  if (spirv && spirv_bytes > 0u) kmst_hmac_sha256_update(&h, spirv, spirv_bytes);
  kmst_hmac_sha256_final(&h, out);
}

bool kmst_is_all_zero(const uint8_t *buf, size_t len) {
  if (!buf || len == 0) return true;
  size_t i = 0;
  while (i + 8u <= len) {
    uint64_t v = 0;
    memcpy(&v, buf + i, 8u);
    if (v != 0) return false;
    i += 8u;
  }
  while (i < len) {
    if (buf[i++] != 0) return false;
  }
  return true;
}
