/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#define _GNU_SOURCE

#include "vk_cache.h"

#include <assert.h>
#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void make_test_key(kido_vk_cache_key_t *k) {
  memset(k, 0, sizeof(*k));
  k->vendor_id = 0x8086u;
  k->device_id = 0xa7a0u;
  k->driver_version = 0x06802004u;
  k->air2_abi_tag = 0x00010020u;
  for (size_t i = 0; i < VK_UUID_SIZE; i++) {
    k->pipeline_cache_uuid[i] = (uint8_t)(0xA0u + i);
  }
}

static size_t count_tmp_files(const char *dir) {
  DIR *d = opendir(dir);
  assert(d != NULL);
  size_t n = 0;
  struct dirent *de;
  while ((de = readdir(d)) != NULL) {
    if (strstr(de->d_name, ".tmp.") != NULL) n++;
  }
  closedir(d);
  return n;
}

static void test_crc32_golden(void) {
  const char *vec = "123456789";
  assert(kido_vk_cache_crc32(vec, strlen(vec)) == 0xCBF43926u);
  assert(kido_vk_cache_crc32("", 0) == 0x00000000u);
  printf("  [PASS] crc32 golden vectors\n");
}

static void test_dir_resolution_and_disabled(void) {
  char out[4096];

  assert(!kido_vk_cache_resolve_dir("none", out, sizeof(out)));
  assert(!kido_vk_cache_resolve_dir("NONE", out, sizeof(out)));
  assert(!kido_vk_cache_resolve_dir("0", out, sizeof(out)));
  assert(!kido_vk_cache_resolve_dir("off", out, sizeof(out)));
  assert(!kido_vk_cache_resolve_dir("relative/path", out, sizeof(out)));

  assert(kido_vk_cache_resolve_dir("/tmp/custom-cache", out, sizeof(out)));
  assert(strcmp(out, "/tmp/custom-cache") == 0);

  setenv("KIDO_VK_CACHE_DIR", "none", 1);
  assert(!kido_vk_cache_resolve_dir(NULL, out, sizeof(out)));

  setenv("KIDO_VK_CACHE_DIR", "0", 1);
  assert(!kido_vk_cache_resolve_dir(NULL, out, sizeof(out)));

  unsetenv("KIDO_VK_CACHE_DIR");
  setenv("XDG_CACHE_HOME", "/tmp/test-xdg", 1);
  assert(kido_vk_cache_resolve_dir(NULL, out, sizeof(out)));
  assert(strcmp(out, "/tmp/test-xdg/kido/vk-cache") == 0);

  unsetenv("XDG_CACHE_HOME");
  setenv("HOME", "/tmp/test-home", 1);
  assert(kido_vk_cache_resolve_dir(NULL, out, sizeof(out)));
  assert(strcmp(out, "/tmp/test-home/.cache/kido/vk-cache") == 0);

  unsetenv("HOME");
  assert(!kido_vk_cache_resolve_dir(NULL, out, sizeof(out)));
  printf("  [PASS] dir resolution & disabled modes\n");
}

static void test_roundtrip_and_corruption_rejection(const char *dir) {
  kido_vk_cache_key_t key;
  make_test_key(&key);

  char path[4096];
  assert(kido_vk_cache_build_path(dir, &key, path, sizeof(path)));

  uint8_t payload[4096];
  for (size_t i = 0; i < sizeof(payload); i++) {
    payload[i] = (uint8_t)((i * 37u + 13u) & 0xFFu);
  }

  /* 1. Valid atomic write and clean read-back. */
  uint32_t write_crc = 0;
  assert(kido_vk_cache_write_blob(dir, path, &key, payload, sizeof(payload), 1u, &write_crc));
  assert(count_tmp_files(dir) == 0u);

  uint8_t *read_buf = NULL;
  size_t read_len = 0;
  uint32_t read_crc = 0;
  assert(kido_vk_cache_read_blob(path, &key, &read_buf, &read_len, &read_crc));
  assert(read_len == sizeof(payload));
  assert(read_crc == write_crc);
  assert(memcmp(read_buf, payload, sizeof(payload)) == 0);
  free(read_buf);
  read_buf = NULL;
  assert(!kmtl_cache_read_blob_capped(path, &key, sizeof(payload) - 1u,
                                      &read_buf, &read_len, NULL));
  assert(read_buf == NULL);
  assert(kmtl_cache_read_blob_capped(path, &key, sizeof(payload),
                                     &read_buf, &read_len, NULL));
  assert(read_len == sizeof(payload));
  free(read_buf);
  read_buf = NULL;
  printf("  [PASS] atomic save & verified load round-trip (with per-caller cap)\n");

  /* 2. Key mismatches: UUID, driverVersion, vendorID, deviceID, air2_abi_tag. */
  kido_vk_cache_key_t bad_key = key;
  bad_key.pipeline_cache_uuid[7] ^= 0x01u;
  assert(!kido_vk_cache_read_blob(path, &bad_key, &read_buf, &read_len, NULL));
  assert(read_buf == NULL);

  bad_key = key;
  bad_key.driver_version ^= 1u;
  assert(!kido_vk_cache_read_blob(path, &bad_key, &read_buf, &read_len, NULL));

  bad_key = key;
  bad_key.vendor_id ^= 1u;
  assert(!kido_vk_cache_read_blob(path, &bad_key, &read_buf, &read_len, NULL));

  bad_key = key;
  bad_key.device_id ^= 1u;
  assert(!kido_vk_cache_read_blob(path, &bad_key, &read_buf, &read_len, NULL));

  bad_key = key;
  bad_key.air2_abi_tag ^= 1u;
  assert(!kido_vk_cache_read_blob(path, &bad_key, &read_buf, &read_len, NULL));
  printf("  [PASS] UUID/driver/vendor/device/ABI mismatch rejection\n");

  /* 3. Corrupt magic rejection. */
  int fd = open(path, O_RDWR);
  assert(fd >= 0);
  uint8_t b0 = 0;
  assert(pread(fd, &b0, 1, 0) == 1);
  uint8_t flipped = (uint8_t)(b0 ^ 0xFFu);
  assert(pwrite(fd, &flipped, 1, 0) == 1);
  assert(!kido_vk_cache_read_blob(path, &key, &read_buf, &read_len, NULL));
  assert(pwrite(fd, &b0, 1, 0) == 1);

  /* 4. Corrupt header CRC32 rejection. */
  uint8_t hcrc_b = 0;
  assert(pread(fd, &hcrc_b, 1, 52) == 1);
  flipped = (uint8_t)(hcrc_b ^ 0x01u);
  assert(pwrite(fd, &flipped, 1, 52) == 1);
  assert(!kido_vk_cache_read_blob(path, &key, &read_buf, &read_len, NULL));
  assert(pwrite(fd, &hcrc_b, 1, 52) == 1);

  /* 5. Corrupt payload checksum rejection (1-bit flip inside payload). */
  uint8_t pb = 0;
  off_t pay_off = (off_t)KIDO_VK_CACHE_HDR_BYTES + 123;
  assert(pread(fd, &pb, 1, pay_off) == 1);
  flipped = (uint8_t)(pb ^ 0x80u);
  assert(pwrite(fd, &flipped, 1, pay_off) == 1);
  assert(!kido_vk_cache_read_blob(path, &key, &read_buf, &read_len, NULL));
  assert(pwrite(fd, &pb, 1, pay_off) == 1);

  /* Verify restored file passes again. */
  assert(kido_vk_cache_read_blob(path, &key, &read_buf, &read_len, NULL));
  free(read_buf);

  /* 6. Truncated file rejection. */
  assert(ftruncate(fd, (off_t)(KIDO_VK_CACHE_HDR_BYTES + sizeof(payload) - 1)) == 0);
  assert(!kido_vk_cache_read_blob(path, &key, &read_buf, &read_len, NULL));
  close(fd);
  printf("  [PASS] corrupt magic, header CRC, payload CRC, and truncation rejection\n");

  /* 7. Oversize rejection (> 64 MiB). */
  char big_path[4096];
  snprintf(big_path, sizeof(big_path), "%s/oversize.bin", dir);
  int bfd = open(big_path, O_RDWR | O_CREAT | O_TRUNC, 0600);
  assert(bfd >= 0);
  off_t too_big = (off_t)KIDO_VK_CACHE_HDR_BYTES + (off_t)KIDO_VK_CACHE_MAX_BYTES + 4096;
  assert(ftruncate(bfd, too_big) == 0);
  close(bfd);
  assert(!kido_vk_cache_read_blob(big_path, &key, &read_buf, &read_len, NULL));
  assert(!kido_vk_cache_write_blob(dir, big_path, &key, payload,
                                   (size_t)KIDO_VK_CACHE_MAX_BYTES + 1u, 2u, NULL));
  (void)unlink(big_path);
  printf("  [PASS] oversize (>64 MiB) read & write rejection\n");

  /* 8. Symlink (O_NOFOLLOW) rejection on both read and write. */
  char target_path[4096];
  char link_path[4096];
  snprintf(target_path, sizeof(target_path), "%s/real_target.bin", dir);
  snprintf(link_path, sizeof(link_path), "%s/symlink.bin", dir);
  assert(kido_vk_cache_write_blob(dir, target_path, &key, payload, sizeof(payload), 3u, NULL));
  assert(symlink(target_path, link_path) == 0);
  assert(!kido_vk_cache_read_blob(link_path, &key, &read_buf, &read_len, NULL));
  assert(!kido_vk_cache_write_blob(dir, link_path, &key, payload, sizeof(payload), 4u, NULL));
  (void)unlink(link_path);
  (void)unlink(target_path);
  (void)unlink(path);
  printf("  [PASS] O_NOFOLLOW symlink rejection (read & write)\n");
}

static void test_disabled_open_and_debounce_state(void) {
  kido_vk_cache_t c;
  kido_vk_cache_key_t key;
  make_test_key(&key);

  /* Disabled mode must succeed cleanly with VK_NULL_HANDLE and no Vulkan calls. */
  VkDevice fake_dev = (VkDevice)(uintptr_t)0x1;
  assert(kido_vk_cache_open(&c, fake_dev, &key, "none"));
  assert(!c.enabled);
  assert(c.max_bytes == KIDO_VK_CACHE_MAX_BYTES);
  assert(kido_vk_cache_handle(&c) == VK_NULL_HANDLE);
  kido_vk_cache_mark_dirty(&c, 1000ULL);
  assert(!c.dirty);
  assert(!kido_vk_cache_maybe_flush(&c, fake_dev, 10000000000ULL));
  kido_vk_cache_close(&c, fake_dev);

  assert(kido_vk_cache_open_capped(&c, fake_dev, &key, "none",
                                   KIDO_VK_CACHE_MALI_SOFT_MAX_BYTES));
  assert(!c.enabled);
  assert(c.max_bytes == KIDO_VK_CACHE_MALI_SOFT_MAX_BYTES);
  kido_vk_cache_close(&c, fake_dev);

  /* Verify mark_dirty & debounce timer gating without triggering Vulkan when below debounce. */
  memset(&c, 0, sizeof(c));
  c.enabled = true;
  c.handle = (VkPipelineCache)(uintptr_t)0x2;
  c.debounce_ns = 5000ULL;
  kido_vk_cache_mark_dirty(&c, 1000ULL);
  assert(c.dirty && c.dirty_since_ns == 1000ULL);
  /* Subsequent mark_dirty must preserve original dirty_since_ns. */
  kido_vk_cache_mark_dirty(&c, 2500ULL);
  assert(c.dirty_since_ns == 1000ULL);
  /* Before debounce threshold: must NOT flush. */
  assert(!kido_vk_cache_maybe_flush(&c, fake_dev, 5999ULL));
  assert(c.dirty);
  printf("  [PASS] disabled mode & debounce state machine\n");
}

int main(void) {
  printf("vk_cache_test: running...\n");
  test_crc32_golden();
  test_dir_resolution_and_disabled();

  char tmpl[] = "/tmp/kido-vk-cache-test-XXXXXX";
  char *dir = mkdtemp(tmpl);
  assert(dir != NULL);
  test_roundtrip_and_corruption_rejection(dir);
  test_disabled_open_and_debounce_state();
  (void)rmdir(dir);

  printf("vk_cache_test: ALL TESTS PASSED\n");
  return 0;
}
