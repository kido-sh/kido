/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "kmtl_core_display.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

bool kido_vk_display_init(kido_vk_display_t *d,
                          uint32_t default_width,
                          uint32_t default_height,
                          int frame_fd,
                          int notify_fd) {
  if (!d) return false;
  memset(d, 0, sizeof(*d));
  d->frame_fd = -1;
  d->notify_fd = -1;
  d->default_width = default_width ? default_width : 1280u;
  d->default_height = default_height ? default_height : 720u;

  if (frame_fd >= 0) {
    struct stat st;
    if (fstat(frame_fd, &st) != 0 || st.st_size < (off_t)KIDO_DISP_MAILBOX_HDR_LEN) {
      return false;
    }
    size_t map_size = (size_t)st.st_size;
    void *p = mmap(NULL, map_size, PROT_READ | PROT_WRITE, MAP_SHARED, frame_fd, 0);
    if (p == MAP_FAILED) {
      return false;
    }
    kido_disp_mailbox_hdr_t *hdr = (kido_disp_mailbox_hdr_t *)p;
    if (hdr->magic != KIDO_DISP_MAILBOX_MAGIC ||
        hdr->version != KIDO_DISP_MAILBOX_VERSION ||
        hdr->max_slot_bytes == 0u) {
      munmap(p, map_size);
      return false;
    }
    for (uint32_t i = 0; i < KIDO_DISP_MAILBOX_SLOTS; i++) {
      uint64_t off = hdr->slot_offsets[i];
      if (off < KIDO_DISP_MAILBOX_HDR_LEN ||
          off > map_size ||
          (uint64_t)KIDO_DISP_SLOT_HDR_LEN + (uint64_t)hdr->max_slot_bytes > map_size - off) {
        munmap(p, map_size);
        return false;
      }
      d->slot_offsets[i] = off;
    }
    d->map_base = (uint8_t *)p;
    d->map_size = map_size;
    d->max_slot_bytes = hdr->max_slot_bytes;
    d->published_seq = atomic_load_explicit(&hdr->latest_seq, memory_order_acquire);
    d->frame_fd = frame_fd;
    fcntl(frame_fd, F_SETFD, FD_CLOEXEC);
  }

  if (notify_fd >= 0) {
    int fl = fcntl(notify_fd, F_GETFL);
    if (fl >= 0) {
      (void)fcntl(notify_fd, F_SETFL, fl | O_NONBLOCK);
    }
    (void)fcntl(notify_fd, F_SETFD, FD_CLOEXEC);
    d->notify_fd = notify_fd;
  }

  d->enabled = true;
  return true;
}

void kido_vk_display_destroy(kido_vk_display_t *d) {
  if (!d) return;
  if (d->map_base && d->map_size > 0u) {
    munmap(d->map_base, d->map_size);
  }
  if (d->frame_fd >= 0) {
    close(d->frame_fd);
  }
  if (d->notify_fd >= 0) {
    close(d->notify_fd);
  }
  memset(d, 0, sizeof(*d));
  d->frame_fd = -1;
  d->notify_fd = -1;
}

bool kido_vk_display_should_readback(kido_vk_display_t *d,
                                     uint64_t now_ns,
                                     bool kms_active,
                                     bool *out_sync_needed) {
  if (out_sync_needed) *out_sync_needed = false;
  if (!d || !d->enabled || !d->map_base) return false;

  kido_disp_mailbox_hdr_t *mh = (kido_disp_mailbox_hdr_t *)d->map_base;
  if ((mh->flags & KIDO_DISP_MB_FLAG_DEMAND_AWARE) == 0u) {
    /* Legacy mailbox without demand tracking: preserve always-on readback. */
    if (out_sync_needed) *out_sync_needed = (d->published_seq == 0u);
    return true;
  }

  uint32_t sreq = atomic_load_explicit(&mh->snapshot_req, memory_order_acquire);
  uint64_t sdone = atomic_load_explicit(&mh->snapshot_done, memory_order_acquire);
  if ((uint64_t)sreq != sdone) {
    d->pending_snap_req = sreq;
    d->last_readback_was_snapshot = true;
    d->last_readback_ns = now_ns;
    if (out_sync_needed) *out_sync_needed = true;
    return true;
  }

  if (d->published_seq == 0u) {
    d->pending_snap_req = sreq;
    d->last_readback_was_snapshot = true;
    d->last_readback_ns = now_ns;
    if (out_sync_needed) *out_sync_needed = true;
    return true;
  }

  uint32_t viewers = atomic_load_explicit(&mh->video_viewers, memory_order_acquire);
  if (viewers == 0u) {
    return false;
  }

  if (kms_active && d->last_readback_ns != 0ULL && now_ns >= d->last_readback_ns &&
      (now_ns - d->last_readback_ns) < KIDO_DISP_KMS_WEB_MIN_INTERVAL_NS) {
    return false;
  }

  d->pending_snap_req = sreq;
  d->last_readback_was_snapshot = false;
  d->last_readback_ns = now_ns;
  return true;
}

bool kido_vk_display_publish(kido_vk_display_t *d,
                             uint32_t width,
                             uint32_t height,
                             uint32_t mtl_pixel_format,
                             uint32_t bytes_per_row,
                             const uint8_t *pixels,
                             size_t data_len,
                             uint64_t timestamp_us) {
  if (!d || !d->enabled) return false;
  if (width == 0u || height == 0u || !pixels || data_len == 0u) return false;
  if (!d->map_base) {
    /* Pure headless mode without attached mailbox FD: count frame without blocking. */
    d->published_seq++;
    return true;
  }
  if (data_len > (size_t)d->max_slot_bytes) {
    return false;
  }

  uint64_t next_seq = d->published_seq + 1u;
  uint32_t slot_idx = (uint32_t)(next_seq & 1u);
  uint8_t *slot_ptr = d->map_base + d->slot_offsets[slot_idx];
  kido_disp_slot_hdr_t *sh = (kido_disp_slot_hdr_t *)slot_ptr;
  kido_disp_mailbox_hdr_t *mh = (kido_disp_mailbox_hdr_t *)d->map_base;

  uint64_t odd_tag = (next_seq << 1u) | 1u;
  uint64_t even_tag = (next_seq << 1u);

  atomic_store_explicit(&sh->seq_begin, odd_tag, memory_order_release);
  atomic_thread_fence(memory_order_seq_cst);
  sh->width = width;
  sh->height = height;
  sh->mtl_pixel_format = mtl_pixel_format;
  sh->bytes_per_row = bytes_per_row;
  sh->data_len = (uint32_t)data_len;
  sh->flags = 0u;
  sh->timestamp_us = timestamp_us;
  memcpy(slot_ptr + KIDO_DISP_SLOT_HDR_LEN, pixels, data_len);

  atomic_store_explicit(&sh->seq_end, even_tag, memory_order_release);
  atomic_store_explicit(&sh->seq_begin, even_tag, memory_order_release);
  atomic_store_explicit(&mh->latest_seq, next_seq, memory_order_release);
  if ((mh->flags & KIDO_DISP_MB_FLAG_DEMAND_AWARE) != 0u) {
    atomic_store_explicit(&mh->snapshot_done, (uint64_t)d->pending_snap_req, memory_order_release);
  }
  d->published_seq = next_seq;

  if (d->notify_fd >= 0) {
    uint8_t sig = 1u;
    ssize_t wr;
    do {
      wr = write(d->notify_fd, &sig, 1u);
    } while (wr < 0 && errno == EINTR);
    /* Ignore EAGAIN/EWOULDBLOCK: reader already has a pending notification. */
  }
  return true;
}
