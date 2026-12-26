/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Headless double-buffered seqlock frame mailbox publisher for kido-vk-worker.
 * Publishes GPU-rendered swapchain frames into shared memory shared with kido-vmm
 * without ever stalling Vulkan queue submission on slow network viewers.
 */
#pragma once

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIDO_DISP_MAILBOX_MAGIC 0x4B444D42u /* "KDMB" */
#define KIDO_DISP_MAILBOX_VERSION 1u
#define KIDO_DISP_MAILBOX_SLOTS 2u
#define KIDO_DISP_MAILBOX_HDR_LEN 64u
#define KIDO_DISP_SLOT_HDR_LEN 64u

typedef struct {
  uint32_t magic;
  uint32_t version;
  uint32_t max_slot_bytes;
  uint32_t default_width;
  uint32_t default_height;
  uint32_t reserved0;
  _Atomic uint64_t latest_seq;
  uint64_t slot_offsets[KIDO_DISP_MAILBOX_SLOTS];
  uint64_t reserved1[2];
} kido_disp_mailbox_hdr_t;

typedef struct {
  _Atomic uint64_t seq_begin;
  uint32_t width;
  uint32_t height;
  uint32_t mtl_pixel_format;
  uint32_t bytes_per_row;
  uint32_t data_len;
  uint32_t flags;
  uint64_t timestamp_us;
  _Atomic uint64_t seq_end;
  uint64_t reserved[2];
} kido_disp_slot_hdr_t;

_Static_assert(sizeof(kido_disp_mailbox_hdr_t) == KIDO_DISP_MAILBOX_HDR_LEN,
               "kido_disp_mailbox_hdr_t must be 64 bytes");
_Static_assert(sizeof(kido_disp_slot_hdr_t) == KIDO_DISP_SLOT_HDR_LEN,
               "kido_disp_slot_hdr_t must be 64 bytes");

typedef struct {
  bool enabled;
  uint32_t default_width;
  uint32_t default_height;
  int frame_fd;
  int notify_fd;
  uint8_t *map_base;
  size_t map_size;
  uint32_t max_slot_bytes;
  uint64_t slot_offsets[KIDO_DISP_MAILBOX_SLOTS];
  uint64_t published_seq;
} kido_vk_display_t;

/*
 * Initialize headless display publisher. If frame_fd >= 0, validates and mmaps
 * the KDMB shared memory mailbox created by kido-vmm. If notify_fd >= 0, sets
 * O_NONBLOCK so wakeups never stall GPU retirement.
 */
bool kido_vk_display_init(kido_vk_display_t *d,
                          uint32_t default_width,
                          uint32_t default_height,
                          int frame_fd,
                          int notify_fd);

/* Unmap shared memory and close owned FDs. */
void kido_vk_display_destroy(kido_vk_display_t *d);

/*
 * Non-blockingly publish one completed framebuffer into the alternating seqlock
 * slot and send a 1-byte non-blocking wakeup on notify_fd. Returns true on
 * publish (or if no mailbox FD is attached in pure headless benchmark mode).
 */
bool kido_vk_display_publish(kido_vk_display_t *d,
                             uint32_t width,
                             uint32_t height,
                             uint32_t mtl_pixel_format,
                             uint32_t bytes_per_row,
                             const uint8_t *pixels,
                             size_t data_len,
                             uint64_t timestamp_us);

#ifdef __cplusplus
}
#endif
