/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */
#pragma once

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if defined(__APPLE__)
#include <sys/sysctl.h>
#elif defined(__linux__) && defined(__aarch64__)
#include <sys/auxv.h>
#ifndef HWCAP_CRC32
#define HWCAP_CRC32 (1UL << 7)
#endif
#endif

/*
 * Cross-platform bit-exact 64-bit dual-CRC32 chunk digest:
 *   low 32 bits  = Castagnoli CRC32C (0x82F63B78)
 *   high 32 bits = IEEE 802.3 CRC32  (0xEDB88320)
 * Uses ARMv8 FEAT_CRC32 hardware instructions when supported and falls back
 * to byte-lookup tables that produce identical digests.
 */
static uint32_t g_kmtl_crc32c_tab[256];
static uint32_t g_kmtl_crc32_tab[256];
static uint64_t g_kmtl_zero_64k_hash = 0ULL;
#if defined(__aarch64__) && (defined(__clang__) || defined(__GNUC__))
static int g_kmtl_has_arm64_crc32 = 0;
#endif
static pthread_once_t g_kmtl_chunk_hash_once = PTHREAD_ONCE_INIT;

static inline void kmtl_chunk_hash_update_sw(uint32_t *c_cast,
                                             uint32_t *c_ieee,
                                             const uint8_t *data,
                                             size_t len) {
  uint32_t cc = *c_cast;
  uint32_t ci = *c_ieee;
  for (size_t i = 0u; i < len; i++) {
    uint8_t b = data[i];
    cc = (cc >> 8) ^ g_kmtl_crc32c_tab[(cc ^ b) & 0xFFu];
    ci = (ci >> 8) ^ g_kmtl_crc32_tab[(ci ^ b) & 0xFFu];
  }
  *c_cast = cc;
  *c_ieee = ci;
}

#if defined(__aarch64__) && (defined(__clang__) || defined(__GNUC__))
static __attribute__((noinline, unused, target("+crc"))) void
kmtl_chunk_hash_update_arm64_crc(uint32_t *c_cast,
                                 uint32_t *c_ieee,
                                 const uint8_t *data,
                                 size_t len) {
  uint32_t cc = *c_cast;
  uint32_t ci = *c_ieee;
  size_t i = 0u;
  while (i + 8u <= len) {
    uint64_t w = 0ULL;
    memcpy(&w, data + i, sizeof(w));
    __asm__("crc32cx %w0, %w0, %x1" : "+r"(cc) : "r"(w));
    __asm__("crc32x %w0, %w0, %x1" : "+r"(ci) : "r"(w));
    i += 8u;
  }
  while (i < len) {
    uint32_t b = (uint32_t)data[i++];
    __asm__("crc32cb %w0, %w0, %w1" : "+r"(cc) : "r"(b));
    __asm__("crc32b %w0, %w0, %w1" : "+r"(ci) : "r"(b));
  }
  *c_cast = cc;
  *c_ieee = ci;
}
#endif

static inline void kmtl_chunk_hash_init_once(void) {
  for (uint32_t i = 0u; i < 256u; i++) {
    uint32_t cc = i;
    uint32_t ci = i;
    for (int b = 0; b < 8; b++) {
      cc = (cc & 1u) ? ((cc >> 1) ^ 0x82F63B78u) : (cc >> 1);
      ci = (ci & 1u) ? ((ci >> 1) ^ 0xEDB88320u) : (ci >> 1);
    }
    g_kmtl_crc32c_tab[i] = cc;
    g_kmtl_crc32_tab[i] = ci;
  }

#if defined(__aarch64__) && (defined(__clang__) || defined(__GNUC__))
#if defined(__ARM_FEATURE_CRC32)
  g_kmtl_has_arm64_crc32 = 1;
#elif defined(__APPLE__)
  int val = 0;
  size_t sz = sizeof(val);
  if (sysctlbyname("hw.optional.armv8_crc32", &val, &sz, NULL, 0) == 0 && val != 0) {
    g_kmtl_has_arm64_crc32 = 1;
  }
#elif defined(__linux__)
  if ((getauxval(AT_HWCAP) & HWCAP_CRC32) != 0UL) {
    g_kmtl_has_arm64_crc32 = 1;
  }
#endif
#endif

  static const uint8_t kZeros[4096] = {0};
  uint32_t cc = 0xFFFFFFFFu;
  uint32_t ci = 0xFFFFFFFFu;
  for (size_t done = 0u; done < 65536u; done += sizeof(kZeros)) {
#if defined(__aarch64__) && (defined(__clang__) || defined(__GNUC__))
    if (g_kmtl_has_arm64_crc32) {
      kmtl_chunk_hash_update_arm64_crc(&cc, &ci, kZeros, sizeof(kZeros));
    } else {
      kmtl_chunk_hash_update_sw(&cc, &ci, kZeros, sizeof(kZeros));
    }
#else
    kmtl_chunk_hash_update_sw(&cc, &ci, kZeros, sizeof(kZeros));
#endif
  }
  cc ^= 0xFFFFFFFFu;
  ci ^= 0xFFFFFFFFu;
  g_kmtl_zero_64k_hash = ((uint64_t)ci << 32) | (uint64_t)cc;
}

static inline uint64_t kmtl_chunk_hash_sw64(const uint8_t *data, size_t len) {
  pthread_once(&g_kmtl_chunk_hash_once, kmtl_chunk_hash_init_once);
  uint32_t cc = 0xFFFFFFFFu;
  uint32_t ci = 0xFFFFFFFFu;
  if (data && len > 0u) {
    kmtl_chunk_hash_update_sw(&cc, &ci, data, len);
  }
  cc ^= 0xFFFFFFFFu;
  ci ^= 0xFFFFFFFFu;
  return ((uint64_t)ci << 32) | (uint64_t)cc;
}

static inline uint64_t kmtl_chunk_hash64(const uint8_t *data, size_t len) {
  pthread_once(&g_kmtl_chunk_hash_once, kmtl_chunk_hash_init_once);
  uint32_t cc = 0xFFFFFFFFu;
  uint32_t ci = 0xFFFFFFFFu;
  if (data && len > 0u) {
#if defined(__aarch64__) && (defined(__clang__) || defined(__GNUC__))
    if (g_kmtl_has_arm64_crc32) {
      kmtl_chunk_hash_update_arm64_crc(&cc, &ci, data, len);
    } else {
      kmtl_chunk_hash_update_sw(&cc, &ci, data, len);
    }
#else
    kmtl_chunk_hash_update_sw(&cc, &ci, data, len);
#endif
  }
  cc ^= 0xFFFFFFFFu;
  ci ^= 0xFFFFFFFFu;
  return ((uint64_t)ci << 32) | (uint64_t)cc;
}

static inline uint64_t kmtl_zero_chunk_hash64(size_t len) {
  pthread_once(&g_kmtl_chunk_hash_once, kmtl_chunk_hash_init_once);
  if (len == 65536u) return g_kmtl_zero_64k_hash;
  static const uint8_t kZeros[4096] = {0};
  uint32_t cc = 0xFFFFFFFFu;
  uint32_t ci = 0xFFFFFFFFu;
  size_t done = 0u;
  while (done < len) {
    size_t step = len - done;
    if (step > sizeof(kZeros)) step = sizeof(kZeros);
#if defined(__aarch64__) && (defined(__clang__) || defined(__GNUC__))
    if (g_kmtl_has_arm64_crc32) {
      kmtl_chunk_hash_update_arm64_crc(&cc, &ci, kZeros, step);
    } else {
      kmtl_chunk_hash_update_sw(&cc, &ci, kZeros, step);
    }
#else
    kmtl_chunk_hash_update_sw(&cc, &ci, kZeros, step);
#endif
    done += step;
  }
  cc ^= 0xFFFFFFFFu;
  ci ^= 0xFFFFFFFFu;
  return ((uint64_t)ci << 32) | (uint64_t)cc;
}

/* Compatibility aliases shared across vk-worker and KidoVirtioMetal. */
static inline uint64_t vk_chunk_hash_sw64(const uint8_t *data, size_t len) {
  return kmtl_chunk_hash_sw64(data, len);
}

static inline uint64_t vk_chunk_hash64(const uint8_t *data, size_t len) {
  return kmtl_chunk_hash64(data, len);
}

static inline uint64_t vk_zero_chunk_hash64(size_t len) {
  return kmtl_zero_chunk_hash64(len);
}

static inline uint64_t KvmChunkHashSW64(const uint8_t *data, size_t len) {
  return kmtl_chunk_hash_sw64(data, len);
}

static inline uint64_t KvmChunkHash64(const uint8_t *data, size_t len) {
  return kmtl_chunk_hash64(data, len);
}

static inline uint64_t KvmZeroChunkHash64(size_t len) {
  return kmtl_zero_chunk_hash64(len);
}
