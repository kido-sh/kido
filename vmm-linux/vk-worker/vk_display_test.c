/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#define _POSIX_C_SOURCE 200809L

#include "vk_display.h"

#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static int create_mailbox_file(uint32_t slot_bytes, uint32_t w, uint32_t h, size_t *out_total) {
  char tmpl[] = "/tmp/kido-vk-disp-test-XXXXXX";
  int fd = mkstemp(tmpl);
  assert(fd >= 0);
  unlink(tmpl);

  size_t slot_stride = KIDO_DISP_SLOT_HDR_LEN + slot_bytes;
  size_t total = KIDO_DISP_MAILBOX_HDR_LEN + KIDO_DISP_MAILBOX_SLOTS * slot_stride;
  total = (total + 4095u) & ~4095u;
  assert(ftruncate(fd, (off_t)total) == 0);

  void *p = mmap(NULL, total, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  assert(p != MAP_FAILED);
  memset(p, 0, total);
  kido_disp_mailbox_hdr_t *hdr = (kido_disp_mailbox_hdr_t *)p;
  hdr->magic = KIDO_DISP_MAILBOX_MAGIC;
  hdr->version = KIDO_DISP_MAILBOX_VERSION;
  hdr->max_slot_bytes = slot_bytes;
  hdr->default_width = w;
  hdr->default_height = h;
  hdr->slot_offsets[0] = KIDO_DISP_MAILBOX_HDR_LEN;
  hdr->slot_offsets[1] = KIDO_DISP_MAILBOX_HDR_LEN + slot_stride;
  munmap(p, total);

  *out_total = total;
  return fd;
}

static void test_mailbox_publish_and_seqlock(void) {
  size_t total = 0;
  int mb_fd = create_mailbox_file(65536u, 64u, 64u, &total);
  int reader_fd = dup(mb_fd);
  assert(reader_fd >= 0);

  int pfd[2] = {-1, -1};
  assert(pipe(pfd) == 0);

  kido_vk_display_t disp;
  assert(kido_vk_display_init(&disp, 64u, 64u, mb_fd, pfd[1]));

  void *rmap = mmap(NULL, total, PROT_READ, MAP_SHARED, reader_fd, 0);
  assert(rmap != MAP_FAILED);
  const kido_disp_mailbox_hdr_t *mh = (const kido_disp_mailbox_hdr_t *)rmap;

  uint8_t frame1[64u * 64u * 4u];
  memset(frame1, 0x3A, sizeof(frame1));
  assert(kido_vk_display_publish(&disp, 64u, 64u, 80u, 256u, frame1, sizeof(frame1), 12345ULL));

  uint8_t sig = 0;
  assert(read(pfd[0], &sig, 1u) == 1 && sig == 1u);
  uint64_t seq = atomic_load_explicit(&mh->latest_seq, memory_order_acquire);
  assert(seq == 1u);
  const uint8_t *sp1 = (const uint8_t *)rmap + mh->slot_offsets[seq & 1u];
  const kido_disp_slot_hdr_t *sh1 = (const kido_disp_slot_hdr_t *)sp1;
  uint64_t sb = atomic_load_explicit(&sh1->seq_begin, memory_order_acquire);
  uint64_t se = atomic_load_explicit(&sh1->seq_end, memory_order_acquire);
  assert(sb == (1ULL << 1u) && se == sb);
  assert(sh1->width == 64u && sh1->height == 64u && sh1->mtl_pixel_format == 80u);
  assert(sh1->data_len == sizeof(frame1) && sh1->timestamp_us == 12345ULL);
  assert(memcmp(sp1 + KIDO_DISP_SLOT_HDR_LEN, frame1, sizeof(frame1)) == 0);

  /* Oversized payload must be rejected cleanly without corrupting latest_seq. */
  uint8_t too_big[70000];
  memset(too_big, 0x77, sizeof(too_big));
  assert(!kido_vk_display_publish(&disp, 256u, 256u, 80u, 1024u, too_big, sizeof(too_big), 99999ULL));
  assert(atomic_load_explicit(&mh->latest_seq, memory_order_acquire) == 1u);

  /* Alternating slot 0 on seq 2. */
  uint8_t frame2[32u * 32u * 4u];
  memset(frame2, 0xC5, sizeof(frame2));
  assert(kido_vk_display_publish(&disp, 32u, 32u, 70u, 128u, frame2, sizeof(frame2), 54321ULL));
  assert(atomic_load_explicit(&mh->latest_seq, memory_order_acquire) == 2u);
  const uint8_t *sp2 = (const uint8_t *)rmap + mh->slot_offsets[2u & 1u];
  const kido_disp_slot_hdr_t *sh2 = (const kido_disp_slot_hdr_t *)sp2;
  assert(sh2->width == 32u && sh2->height == 32u && sh2->mtl_pixel_format == 70u);
  assert(memcmp(sp2 + KIDO_DISP_SLOT_HDR_LEN, frame2, sizeof(frame2)) == 0);

  munmap(rmap, total);
  close(reader_fd);
  close(pfd[0]);
  kido_vk_display_destroy(&disp);
}

static void test_bad_magic_rejected(void) {
  char tmpl[] = "/tmp/kido-vk-disp-bad-XXXXXX";
  int fd = mkstemp(tmpl);
  assert(fd >= 0);
  unlink(tmpl);
  assert(ftruncate(fd, 4096) == 0);

  kido_vk_display_t disp;
  assert(!kido_vk_display_init(&disp, 64u, 64u, fd, -1));
  close(fd);
}

static void test_demand_aware_readback_and_snapshot(void) {
  size_t total = 0;
  int mb_fd = create_mailbox_file(65536u, 64u, 64u, &total);
  int reader_fd = dup(mb_fd);
  assert(reader_fd >= 0);

  void *rwmap = mmap(NULL, total, PROT_READ | PROT_WRITE, MAP_SHARED, reader_fd, 0);
  assert(rwmap != MAP_FAILED);
  kido_disp_mailbox_hdr_t *mh = (kido_disp_mailbox_hdr_t *)rwmap;
  mh->flags = KIDO_DISP_MB_FLAG_DEMAND_AWARE;
  atomic_store_explicit(&mh->video_viewers, 0u, memory_order_release);
  atomic_store_explicit(&mh->snapshot_req, 0u, memory_order_release);
  atomic_store_explicit(&mh->snapshot_done, 0u, memory_order_release);

  kido_vk_display_t disp;
  assert(kido_vk_display_init(&disp, 64u, 64u, mb_fd, -1));

  /* First frame is always captured synchronously so /meta and initial /frame.png work. */
  bool sync_needed = false;
  assert(kido_vk_display_should_readback(&disp, 1000000000ULL, true, &sync_needed));
  assert(sync_needed);
  uint8_t px[16] = {0};
  assert(kido_vk_display_publish(&disp, 2u, 2u, 70u, 8u, px, sizeof(px), 1ULL));

  /* With 0 video viewers (input-only mode), subsequent frames skip readback completely. */
  assert(!kido_vk_display_should_readback(&disp, 1100000000ULL, true, &sync_needed));
  assert(!kido_vk_display_should_readback(&disp, 2000000000ULL, false, &sync_needed));

  /* Explicit one-shot snapshot request wakes readback once and updates snapshot_done. */
  atomic_store_explicit(&mh->snapshot_req, 1u, memory_order_release);
  assert(kido_vk_display_should_readback(&disp, 2001000000ULL, true, &sync_needed));
  assert(sync_needed);
  assert(kido_vk_display_publish(&disp, 2u, 2u, 70u, 8u, px, sizeof(px), 2ULL));
  assert(atomic_load_explicit(&mh->snapshot_done, memory_order_acquire) == 1u);
  assert(!kido_vk_display_should_readback(&disp, 2100000000ULL, true, &sync_needed));

  /* With 1 video viewer and KMS active, throttle to <= 30 Hz (>= 33.3 ms interval). */
  atomic_store_explicit(&mh->video_viewers, 1u, memory_order_release);
  assert(kido_vk_display_should_readback(&disp, 2200000000ULL, true, &sync_needed));
  assert(!sync_needed);
  assert(!kido_vk_display_should_readback(&disp, 2216000000ULL, true, &sync_needed));
  assert(kido_vk_display_should_readback(&disp, 2240000000ULL, true, &sync_needed));
  /* Standalone web mode (kms_active=false) does not cap at 30 Hz. */
  assert(kido_vk_display_should_readback(&disp, 2245000000ULL, false, &sync_needed));

  munmap(rwmap, total);
  close(reader_fd);
  kido_vk_display_destroy(&disp);
}

static void test_mailbox_4k_padded_and_fp16_capacity(void) {
  /* Verify 64 MiB+ slot accepts both padded 4K BGRA8 (>32 MiB) and 4K RGBA16Float (63.28 MiB). */
  const uint32_t slot_bytes = 64u * 1024u * 1024u;
  size_t total = 0;
  int mb_fd = create_mailbox_file(slot_bytes, 3840u, 2160u, &total);
  kido_vk_display_t disp;
  assert(kido_vk_display_init(&disp, 3840u, 2160u, mb_fd, -1));

  const size_t padded_bgra_len = 15616u * 2160u; /* 33,730,560 B (> 32 MiB) */
  uint8_t *buf = (uint8_t *)calloc(1u, 66355200u);
  assert(buf != NULL);
  buf[0] = 0xAB;
  buf[padded_bgra_len - 1u] = 0xCD;
  assert(kido_vk_display_publish(&disp, 3840u, 2160u, 80u, 15616u, buf, padded_bgra_len, 100ULL));

  const size_t fp16_len = 3840u * 2160u * 8u; /* 66,355,200 B (63.28 MiB) */
  buf[fp16_len - 1u] = 0xEF;
  assert(kido_vk_display_publish(&disp, 3840u, 2160u, 115u, 3840u * 8u, buf, fp16_len, 200ULL));

  free(buf);
  kido_vk_display_destroy(&disp);
}

int main(void) {
  test_mailbox_publish_and_seqlock();
  test_bad_magic_rejected();
  test_demand_aware_readback_and_snapshot();
  test_mailbox_4k_padded_and_fp16_capacity();
  printf("vk_display_test: ALL PASS\n");
  return 0;
}
