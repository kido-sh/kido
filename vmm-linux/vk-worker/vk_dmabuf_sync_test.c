/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Host C11 unit tests for non-coherent guest-pages DMA-BUF coherency and
 * drain state transitions:
 *   - Read-read pipelining (no drain, clean-only END|WRITE, zero retire ioctl)
 *   - Read-after-write, write-after-read, and write-after-write drain modes
 *   - Deferred-only references excluded from GPU in-flight drain count
 *   - Preserving dirty CPU writes before GPU writes (START|WRITE then END|RW)
 *   - Unsubmitted rollback with and without intermediate GPU chunk writes
 *   - Strict DMA_BUF_SYNC_START / DMA_BUF_SYNC_END bracket balance
 *   - Error propagation preserving exact sync state
 */
#include "vk_dmabuf_sync.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

#define MAX_SYNC_LOG 64u

typedef struct {
  int calls;
  int fail_on_call; /* 1-indexed; 0 means never fail */
  int open_balance; /* #START - #END; must always remain 0 or 1 */
  int max_balance;
  int min_balance;
  int read_invalidations;
  uint64_t log_flags[MAX_SYNC_LOG];
  int log_fds[MAX_SYNC_LOG];
} mock_gdma_t;

static int mock_gdma_sync(int fd, uint64_t flags, void *ctx) {
  mock_gdma_t *m = (mock_gdma_t *)ctx;
  m->calls++;
  if ((size_t)(m->calls - 1) < MAX_SYNC_LOG) {
    m->log_fds[m->calls - 1] = fd;
    m->log_flags[m->calls - 1] = flags;
  }
  if (m->fail_on_call > 0 && m->calls == m->fail_on_call) {
    return -1;
  }
  if ((flags & KIDO_DMABUF_SYNC_END) != 0ULL) {
    m->open_balance--;
  } else {
    m->open_balance++;
    if ((flags & KIDO_DMABUF_SYNC_READ) != 0ULL) {
      m->read_invalidations++;
    }
  }
  if (m->open_balance > m->max_balance) m->max_balance = m->open_balance;
  if (m->open_balance < m->min_balance) m->min_balance = m->open_balance;
  return 0;
}

static void test_drain_modes(void) {
  /* Idle buffer never drains. */
  assert(kido_vk_dmabuf_drain_mode(0u, 0u, false) == KIDO_VK_DMABUF_DRAIN_NONE);
  assert(kido_vk_dmabuf_drain_mode(0u, 0u, true) == KIDO_VK_DMABUF_DRAIN_NONE);

  /* Read-read overlap never drains (preserves multi-slot GPU pipeline depth). */
  assert(kido_vk_dmabuf_drain_mode(1u, 0u, false) == KIDO_VK_DMABUF_DRAIN_NONE);
  assert(kido_vk_dmabuf_drain_mode(8u, 0u, false) == KIDO_VK_DMABUF_DRAIN_NONE);

  /* Read-after-write drains only writers. */
  assert(kido_vk_dmabuf_drain_mode(2u, 1u, false) == KIDO_VK_DMABUF_DRAIN_WRITES);

  /* Write-after-read and write-after-write drain all GPU references to the buffer. */
  assert(kido_vk_dmabuf_drain_mode(1u, 0u, true) == KIDO_VK_DMABUF_DRAIN_ALL);
  assert(kido_vk_dmabuf_drain_mode(3u, 1u, true) == KIDO_VK_DMABUF_DRAIN_ALL);
}

static void test_coherent_skips_all_ioctls(void) {
  mock_gdma_t m;
  memset(&m, 0, sizeof(m));
  kido_vk_dmabuf_sync_state_t st;

  assert(kido_vk_dmabuf_init_open(&st, false, 11, mock_gdma_sync, &m));
  assert(st.gpu_synced && !st.gpu_written && m.calls == 0);

  assert(kido_vk_dmabuf_prepare_gpu(&st, true, 11, false, mock_gdma_sync, &m));
  assert(kido_vk_dmabuf_prepare_gpu(&st, true, 11, true, mock_gdma_sync, &m));
  st.gpu_written = true;
  assert(kido_vk_dmabuf_finish_gpu_retire(&st, true, 11, 0u, false, mock_gdma_sync, &m));
  assert(kido_vk_dmabuf_rollback_unsubmitted(&st, true, 11, 0u, mock_gdma_sync, &m));
  assert(m.calls == 0);
}

static void test_read_read_pipelining_no_retire_sync(void) {
  mock_gdma_t m;
  memset(&m, 0, sizeof(m));
  kido_vk_dmabuf_sync_state_t st;

  /* Initial creation opens CPU access bracket once (needed for udmabuf sg init). */
  assert(kido_vk_dmabuf_init_open(&st, true, 20, mock_gdma_sync, &m));
  assert(!st.gpu_synced && !st.gpu_written);
  assert(m.calls == 1 && m.log_flags[0] == (KIDO_DMABUF_SYNC_START | KIDO_DMABUF_SYNC_RW));
  assert(m.open_balance == 1);
  m.read_invalidations = 0;

  /* CB0 (read-only): closes bracket with clean-only END|WRITE (no invalidate). */
  assert(kido_vk_dmabuf_drain_mode(0u, 0u, false) == KIDO_VK_DMABUF_DRAIN_NONE);
  assert(kido_vk_dmabuf_prepare_gpu(&st, false, 20, false, mock_gdma_sync, &m));
  assert(st.gpu_synced && !st.gpu_written);
  assert(m.calls == 2 && m.log_flags[1] == (KIDO_DMABUF_SYNC_END | KIDO_DMABUF_SYNC_WRITE));
  assert(m.open_balance == 0);

  /* CB1 (read-only) overlaps CB0 in flight (gpu_inflight_refs == 1): no drain! */
  assert(kido_vk_dmabuf_drain_mode(1u, 0u, false) == KIDO_VK_DMABUF_DRAIN_NONE);
  assert(kido_vk_dmabuf_prepare_gpu(&st, false, 20, false, mock_gdma_sync, &m));
  assert(m.calls == 4);
  assert(m.log_flags[2] == (KIDO_DMABUF_SYNC_START | KIDO_DMABUF_SYNC_WRITE));
  assert(m.log_flags[3] == (KIDO_DMABUF_SYNC_END | KIDO_DMABUF_SYNC_WRITE));
  assert(m.open_balance == 0);

  /* CB2 (read-only) overlaps CB0 + CB1 (gpu_inflight_refs == 2): no drain! */
  assert(kido_vk_dmabuf_drain_mode(2u, 0u, false) == KIDO_VK_DMABUF_DRAIN_NONE);
  assert(kido_vk_dmabuf_prepare_gpu(&st, false, 20, false, mock_gdma_sync, &m));
  assert(m.calls == 6);
  assert(m.log_flags[4] == (KIDO_DMABUF_SYNC_START | KIDO_DMABUF_SYNC_WRITE));
  assert(m.log_flags[5] == (KIDO_DMABUF_SYNC_END | KIDO_DMABUF_SYNC_WRITE));
  assert(m.open_balance == 0);

  /* Retiring CB0, CB1, CB2 emits zero retire ioctls because GPU never wrote the buffer. */
  assert(kido_vk_dmabuf_finish_gpu_retire(&st, false, 20, 2u, false, mock_gdma_sync, &m));
  assert(kido_vk_dmabuf_finish_gpu_retire(&st, false, 20, 1u, false, mock_gdma_sync, &m));
  assert(kido_vk_dmabuf_finish_gpu_retire(&st, false, 20, 0u, false, mock_gdma_sync, &m));
  assert(m.calls == 6);
  assert(st.gpu_synced && !st.gpu_written);
  assert(m.read_invalidations == 0);
  assert(m.min_balance == 0 && m.max_balance == 1 && m.open_balance == 0);
}

static void test_write_after_read_preserves_dirty_cpu_lines(void) {
  mock_gdma_t m;
  memset(&m, 0, sizeof(m));
  kido_vk_dmabuf_sync_state_t st;

  assert(kido_vk_dmabuf_init_open(&st, true, 30, mock_gdma_sync, &m));
  /* Read-only CB0 commits and retires, leaving gpu_synced == true, gpu_written == false. */
  assert(kido_vk_dmabuf_prepare_gpu(&st, false, 30, false, mock_gdma_sync, &m));
  assert(kido_vk_dmabuf_finish_gpu_retire(&st, false, 30, 0u, false, mock_gdma_sync, &m));
  assert(st.gpu_synced && !st.gpu_written);
  assert(m.calls == 2);

  /* Guest CPU writes fresh bytes into buffer, then submits GPU RMW CB1 (gpu_will_write = true).
     Must re-open with START|WRITE (NOT START|RW, which would discard dirty CPU cache lines)
     before cleaning+invalidating with END|RW. */
  assert(kido_vk_dmabuf_prepare_gpu(&st, false, 30, true, mock_gdma_sync, &m));
  assert(m.calls == 4);
  assert(m.log_flags[2] == (KIDO_DMABUF_SYNC_START | KIDO_DMABUF_SYNC_WRITE));
  assert(m.log_flags[3] == (KIDO_DMABUF_SYNC_END | KIDO_DMABUF_SYNC_RW));
  assert(st.gpu_synced);
  st.gpu_written = true;

  /* Chunk part retiring while recording is deferred; final retire invalidates CPU via START|RW. */
  assert(kido_vk_dmabuf_finish_gpu_retire(&st, false, 30, 0u, true, mock_gdma_sync, &m));
  assert(m.calls == 4 && st.gpu_synced && st.gpu_written);
  assert(kido_vk_dmabuf_finish_gpu_retire(&st, false, 30, 0u, false, mock_gdma_sync, &m));
  assert(m.calls == 5);
  assert(m.log_flags[4] == (KIDO_DMABUF_SYNC_START | KIDO_DMABUF_SYNC_RW));
  assert(!st.gpu_synced && !st.gpu_written);
  assert(m.min_balance == 0 && m.max_balance == 1 && m.open_balance == 1);

  /* Subsequent write CB2 needs only one END|RW because bracket is already open. */
  assert(kido_vk_dmabuf_prepare_gpu(&st, false, 30, true, mock_gdma_sync, &m));
  assert(m.calls == 6);
  assert(m.log_flags[5] == (KIDO_DMABUF_SYNC_END | KIDO_DMABUF_SYNC_RW));
  assert(m.min_balance == 0 && m.max_balance == 1 && m.open_balance == 0);
}

static void test_rollback_and_error_state_preservation(void) {
  mock_gdma_t m;
  memset(&m, 0, sizeof(m));
  kido_vk_dmabuf_sync_state_t st;

  /* Case 1: Rollback before any GPU execution uses START|WRITE (no cache invalidation). */
  assert(kido_vk_dmabuf_init_open(&st, true, 40, mock_gdma_sync, &m));
  assert(kido_vk_dmabuf_prepare_gpu(&st, false, 40, true, mock_gdma_sync, &m));
  assert(st.gpu_synced && !st.gpu_written);
  /* If another GPU slot still references the buffer, rollback is a no-op. */
  assert(kido_vk_dmabuf_rollback_unsubmitted(&st, false, 40, 1u, mock_gdma_sync, &m));
  assert(m.calls == 2 && st.gpu_synced);
  /* With no GPU slot in flight, rollback re-opens via START|WRITE. */
  assert(kido_vk_dmabuf_rollback_unsubmitted(&st, false, 40, 0u, mock_gdma_sync, &m));
  assert(m.calls == 3 && m.log_flags[2] == (KIDO_DMABUF_SYNC_START | KIDO_DMABUF_SYNC_WRITE));
  assert(!st.gpu_synced && !st.gpu_written && m.open_balance == 1);

  /* Case 2: Rollback after an intermediate GPU chunk already wrote the buffer uses START|RW. */
  assert(kido_vk_dmabuf_prepare_gpu(&st, false, 40, true, mock_gdma_sync, &m));
  st.gpu_written = true;
  assert(kido_vk_dmabuf_rollback_unsubmitted(&st, false, 40, 0u, mock_gdma_sync, &m));
  assert(m.calls == 5 && m.log_flags[4] == (KIDO_DMABUF_SYNC_START | KIDO_DMABUF_SYNC_RW));
  assert(!st.gpu_synced && !st.gpu_written && m.open_balance == 1);

  /* Case 3: Failing END after successful START|WRITE leaves bracket open (gpu_synced == false). */
  memset(&m, 0, sizeof(m));
  st.gpu_synced = true;
  st.gpu_written = false;
  m.fail_on_call = 2; /* START|WRITE succeeds (call 1), END|WRITE fails (call 2). */
  assert(!kido_vk_dmabuf_prepare_gpu(&st, false, 41, false, mock_gdma_sync, &m));
  assert(m.calls == 2 && !st.gpu_synced && m.open_balance == 1);

  /* Case 4: Failing START|RW on retire leaves gpu_synced == true and gpu_written == true. */
  memset(&m, 0, sizeof(m));
  st.gpu_synced = true;
  st.gpu_written = true;
  m.fail_on_call = 1;
  assert(!kido_vk_dmabuf_finish_gpu_retire(&st, false, 42, 0u, false, mock_gdma_sync, &m));
  assert(st.gpu_synced && st.gpu_written && m.open_balance == 0);
}

static void test_async_to_sync_chunk_fallback_retire_invalidation(void) {
  mock_gdma_t m;
  memset(&m, 0, sizeof(m));
  kido_vk_dmabuf_sync_state_t st;

  /* Open initial bracket and sync before a writable multi-chunk CB. */
  assert(kido_vk_dmabuf_init_open(&st, true, 50, mock_gdma_sync, &m));
  assert(kido_vk_dmabuf_prepare_gpu(&st, false, 50, true, mock_gdma_sync, &m));
  assert(st.gpu_synced && !st.gpu_written && m.calls == 2);

  /* Chunk 1 (async is_chunk_part=true) writes buffer and is submitted. */
  st.gpu_written = true;

  /* Chunk 2 falls back to sync flush while recording_cb stays true during poll_retire_completed:
   * Chunk 1 retires with gpu_inflight_refs == 0 and defer_chunk_part == true -> MUST NOT issue
   * START|RW prematurely (gpu_synced and gpu_written stay true for Chunk 2 and final Chunk 3). */
  assert(kido_vk_dmabuf_finish_gpu_retire(&st, false, 50, 0u, true, mock_gdma_sync, &m));
  assert(m.calls == 2);
  assert(st.gpu_synced && st.gpu_written);

  /* Final chunk (is_chunk_part=false) completes and retires -> MUST issue START|RW once. */
  assert(kido_vk_dmabuf_finish_gpu_retire(&st, false, 50, 0u, false, mock_gdma_sync, &m));
  assert(m.calls == 3 && m.log_flags[2] == (KIDO_DMABUF_SYNC_START | KIDO_DMABUF_SYNC_RW));
  assert(!st.gpu_synced && !st.gpu_written && m.open_balance == 1);
  assert(m.min_balance == 0 && m.max_balance == 1);
}

int main(void) {
  test_drain_modes();
  test_coherent_skips_all_ioctls();
  test_read_read_pipelining_no_retire_sync();
  test_write_after_read_preserves_dirty_cpu_lines();
  test_rollback_and_error_state_preservation();
  test_async_to_sync_chunk_fallback_retire_invalidation();
  printf("vk_dmabuf_sync_test: ALL TESTS PASSED\n");
  return 0;
}
