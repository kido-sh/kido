/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Host C11 unit tests for cached udmabuf display readback coherency handoff:
 *   - Non-AArch64 post-memset DMA_BUF_SYNC_END | DMA_BUF_SYNC_RW balancing
 *   - AArch64 non-coherent PoC cache flush vs coherent skip
 *   - CPU start/end sync error propagation (failing closed so stale pixels are never published)
 *   - Invalid dmabuf_fd rejection
 */
#include "vk_readback_sync.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

typedef struct {
  int sync_calls;
  int last_fd;
  uint64_t last_flags;
  int sync_rc;
  int flush_calls;
  const void *last_ptr;
  size_t last_len;
} mock_sync_t;

static int mock_dmabuf_sync(int fd, uint64_t flags, void *ctx) {
  mock_sync_t *m = (mock_sync_t *)ctx;
  m->sync_calls++;
  m->last_fd = fd;
  m->last_flags = flags;
  return m->sync_rc;
}

static void mock_dcache_flush(const void *ptr, size_t len, void *ctx) {
  mock_sync_t *m = (mock_sync_t *)ctx;
  m->flush_calls++;
  m->last_ptr = ptr;
  m->last_len = len;
}

static void test_init_sync_non_aarch64_and_aarch64(void) {
  uint8_t buf[64];
  memset(buf, 0, sizeof(buf));
  mock_sync_t m;

  /* Non-AArch64 closes the DMA_BUF_SYNC_START|RW bracket opened by alloc_udmabuf. */
  memset(&m, 0, sizeof(m));
  assert(kido_vk_readback_finish_init_sync(false, false, 42, buf, sizeof(buf),
                                           mock_dcache_flush, mock_dmabuf_sync, &m));
  assert(m.sync_calls == 1 && m.last_fd == 42 &&
         m.last_flags == (KIDO_DMABUF_SYNC_END | KIDO_DMABUF_SYNC_RW));
  assert(m.flush_calls == 0);

  /* Non-AArch64 also closes the bracket even when dma_coherent is true. */
  memset(&m, 0, sizeof(m));
  assert(kido_vk_readback_finish_init_sync(false, true, 43, buf, sizeof(buf),
                                           mock_dcache_flush, mock_dmabuf_sync, &m));
  assert(m.sync_calls == 1 && m.last_fd == 43 &&
         m.last_flags == (KIDO_DMABUF_SYNC_END | KIDO_DMABUF_SYNC_RW));

  /* Non-AArch64 init sync error must fail closed so caller falls back cleanly. */
  memset(&m, 0, sizeof(m));
  m.sync_rc = -1;
  assert(!kido_vk_readback_finish_init_sync(false, false, 42, buf, sizeof(buf),
                                            mock_dcache_flush, mock_dmabuf_sync, &m));
  assert(m.sync_calls == 1);

  /* Non-AArch64 invalid fd fails closed without calling ioctl. */
  memset(&m, 0, sizeof(m));
  assert(!kido_vk_readback_finish_init_sync(false, false, -1, buf, sizeof(buf),
                                            mock_dcache_flush, mock_dmabuf_sync, &m));
  assert(m.sync_calls == 0);

  /* AArch64 non-coherent invokes PoC cache flush and does not call dmabuf_sync. */
  memset(&m, 0, sizeof(m));
  assert(kido_vk_readback_finish_init_sync(true, false, 42, buf, sizeof(buf),
                                           mock_dcache_flush, mock_dmabuf_sync, &m));
  assert(m.flush_calls == 1 && m.last_ptr == buf && m.last_len == sizeof(buf));
  assert(m.sync_calls == 0);

  /* AArch64 dma_coherent skips PoC cache flush cleanly. */
  memset(&m, 0, sizeof(m));
  assert(kido_vk_readback_finish_init_sync(true, true, 42, buf, sizeof(buf),
                                           mock_dcache_flush, mock_dmabuf_sync, &m));
  assert(m.flush_calls == 0 && m.sync_calls == 0);
}

static void test_cpu_read_begin_end_and_error_handling(void) {
  uint8_t buf[128];
  memset(buf, 0x5a, sizeof(buf));
  mock_sync_t m;

  /* Non-dmabuf readback is a no-op returning true on all architectures. */
  memset(&m, 0, sizeof(m));
  assert(kido_vk_readback_cpu_begin(false, false, false, -1, buf, sizeof(buf),
                                    mock_dcache_flush, mock_dmabuf_sync, &m));
  assert(kido_vk_readback_cpu_end(false, false, false, -1, mock_dmabuf_sync, &m));
  assert(m.sync_calls == 0 && m.flush_calls == 0);

  /* Non-AArch64 non-coherent udmabuf brackets CPU reads with START|READ and END|READ. */
  memset(&m, 0, sizeof(m));
  assert(kido_vk_readback_cpu_begin(false, true, false, 77, buf, sizeof(buf),
                                    mock_dcache_flush, mock_dmabuf_sync, &m));
  assert(m.sync_calls == 1 && m.last_fd == 77 &&
         m.last_flags == (KIDO_DMABUF_SYNC_START | KIDO_DMABUF_SYNC_READ));
  assert(kido_vk_readback_cpu_end(false, true, false, 77, mock_dmabuf_sync, &m));
  assert(m.sync_calls == 2 && m.last_fd == 77 &&
         m.last_flags == (KIDO_DMABUF_SYNC_END | KIDO_DMABUF_SYNC_READ));

  /* Failing START|READ returns false so caller skips publishing incoherent frame. */
  memset(&m, 0, sizeof(m));
  m.sync_rc = -1;
  bool published = false;
  if (kido_vk_readback_cpu_begin(false, true, false, 77, buf, sizeof(buf),
                                 mock_dcache_flush, mock_dmabuf_sync, &m)) {
    published = true;
    (void)kido_vk_readback_cpu_end(false, true, false, 77, mock_dmabuf_sync, &m);
  }
  assert(!published);
  assert(m.sync_calls == 1);

  /* Failing END|READ propagates false for logging. */
  memset(&m, 0, sizeof(m));
  m.sync_rc = -1;
  assert(!kido_vk_readback_cpu_end(false, true, false, 77, mock_dmabuf_sync, &m));
  assert(m.sync_calls == 1);

  /* Invalid dmabuf_fd fails closed on non-AArch64 non-coherent udmabuf. */
  memset(&m, 0, sizeof(m));
  assert(!kido_vk_readback_cpu_begin(false, true, false, -1, buf, sizeof(buf),
                                     mock_dcache_flush, mock_dmabuf_sync, &m));
  assert(!kido_vk_readback_cpu_end(false, true, false, -1, mock_dmabuf_sync, &m));
  assert(m.sync_calls == 0);

  /* AArch64 non-coherent udmabuf flushes to PoC on begin and succeeds on end. */
  memset(&m, 0, sizeof(m));
  assert(kido_vk_readback_cpu_begin(true, true, false, -1, buf, sizeof(buf),
                                    mock_dcache_flush, mock_dmabuf_sync, &m));
  assert(m.flush_calls == 1 && m.last_ptr == buf && m.last_len == sizeof(buf));
  assert(kido_vk_readback_cpu_end(true, true, false, -1, mock_dmabuf_sync, &m));
  assert(m.sync_calls == 0);
}

static void test_present_4bpp_and_integer_blit_guards(void) {
  /* Standard 4bpp color views over 4-byte backings (same format or compatible
   * views such as RGBA8_UNORM over R8G8B8A8_UINT or BGRA8_UNORM) take direct_4bpp
   * and never issue vkCmdBlitImage. */
  const uint32_t direct_fmts[] = {
      KIDO_MTL_FMT_RGBA8_UNORM,
      KIDO_MTL_FMT_RGBA8_SRGB,
      KIDO_MTL_FMT_BGRA8_UNORM,
      KIDO_MTL_FMT_BGRA8_SRGB,
  };
  for (size_t i = 0; i < sizeof(direct_fmts) / sizeof(direct_fmts[0]); i++) {
    bool direct_over_uint =
        kido_vk_present_can_direct_4bpp(direct_fmts[i], false, false, 4u);
    assert(direct_over_uint);
    assert(!kido_vk_present_allow_rgba8_blit(direct_over_uint, true, false));
    assert(!kido_vk_present_allow_rgba8_blit(direct_over_uint, false, false));
  }

  /* Swizzled A8, XR10 (8-byte backing), or non-4-byte backings cannot use direct_4bpp. */
  assert(!kido_vk_present_can_direct_4bpp(KIDO_MTL_FMT_RGBA8_UNORM, true, false, 4u));
  assert(!kido_vk_present_can_direct_4bpp(KIDO_MTL_FMT_RGBA8_UNORM, false, true, 8u));
  assert(!kido_vk_present_can_direct_4bpp(KIDO_MTL_FMT_RGBA8_UNORM, false, false, 8u));

  /* Non-direct normalized/float backings may blit to RGBA8_UNORM. */
  bool non_direct = kido_vk_present_can_direct_4bpp(115u /* RGBA16Float */, false, false, 8u);
  assert(!non_direct);
  assert(kido_vk_present_allow_rgba8_blit(non_direct, false, false));

  /* Integer (UINT or SINT) backings must NEVER select vkCmdBlitImage to RGBA8_UNORM,
   * even when the view is not direct_4bpp (VUID-vkCmdBlitImage-srcImage-00229/00230). */
  assert(!kido_vk_present_allow_rgba8_blit(false, true, false));
  assert(!kido_vk_present_allow_rgba8_blit(false, false, true));
  assert(!kido_vk_present_allow_rgba8_blit(false, true, true));
}

int main(void) {
  test_init_sync_non_aarch64_and_aarch64();
  test_cpu_read_begin_end_and_error_handling();
  test_present_4bpp_and_integer_blit_guards();
  printf("vk_readback_sync_test: ALL PASS\n");
  return 0;
}
