/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#define _GNU_SOURCE

#include "vk_cache.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void put_le32(uint8_t *dst, uint32_t v) {
  dst[0] = (uint8_t)(v & 0xFFu);
  dst[1] = (uint8_t)((v >> 8) & 0xFFu);
  dst[2] = (uint8_t)((v >> 16) & 0xFFu);
  dst[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void put_le64(uint8_t *dst, uint64_t v) {
  put_le32(dst, (uint32_t)(v & 0xFFFFFFFFULL));
  put_le32(dst + 4, (uint32_t)(v >> 32));
}

static uint32_t get_le32(const uint8_t *src) {
  return (uint32_t)src[0] | ((uint32_t)src[1] << 8) | ((uint32_t)src[2] << 16) |
         ((uint32_t)src[3] << 24);
}

static uint64_t get_le64(const uint8_t *src) {
  return (uint64_t)get_le32(src) | ((uint64_t)get_le32(src + 4) << 32);
}

uint32_t kido_vk_cache_crc32(const void *data, size_t len) {
  const uint8_t *p = (const uint8_t *)data;
  uint32_t crc = 0xFFFFFFFFu;
  for (size_t i = 0; i < len; i++) {
    crc ^= (uint32_t)p[i];
    for (int b = 0; b < 8; b++) {
      uint32_t mask = (uint32_t)-(int32_t)(crc & 1u);
      crc = (crc >> 1) ^ (0xEDB88320u & mask);
    }
  }
  return ~crc;
}

static bool write_all_fd(int fd, const void *buf, size_t len) {
  const uint8_t *p = (const uint8_t *)buf;
  size_t done = 0;
  while (done < len) {
    ssize_t w = write(fd, p + done, len - done);
    if (w < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (w == 0) return false;
    done += (size_t)w;
  }
  return true;
}

static bool read_all_fd(int fd, void *buf, size_t len) {
  uint8_t *p = (uint8_t *)buf;
  size_t done = 0;
  while (done < len) {
    ssize_t r = read(fd, p + done, len - done);
    if (r < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (r == 0) return false;
    done += (size_t)r;
  }
  return true;
}

static bool ensure_dir_recursive(const char *dir) {
  if (!dir || dir[0] != '/') return false;
  char tmp[4096];
  size_t len = strlen(dir);
  if (len == 0 || len >= sizeof(tmp)) return false;
  memcpy(tmp, dir, len + 1);
  while (len > 1 && tmp[len - 1] == '/') tmp[--len] = '\0';

  for (size_t i = 1; i <= len; i++) {
    if (tmp[i] == '/' || tmp[i] == '\0') {
      char saved = tmp[i];
      tmp[i] = '\0';
      if (mkdir(tmp, 0700) != 0 && errno != EEXIST) {
        return false;
      }
      struct stat st;
      if (lstat(tmp, &st) != 0) return false;
      if (saved == '\0' && !S_ISDIR(st.st_mode)) {
        /* Reject symlink or non-directory leaf. */
        return false;
      }
      tmp[i] = saved;
    }
  }
  return true;
}

bool kido_vk_cache_resolve_dir(const char *override_dir, char *out_dir, size_t out_cap) {
  if (!out_dir || out_cap == 0) return false;
  out_dir[0] = '\0';

  const char *env_dir = override_dir ? override_dir : getenv("KIDO_VK_CACHE_DIR");
  if (env_dir && env_dir[0] != '\0') {
    if (strcmp(env_dir, "none") == 0 || strcmp(env_dir, "NONE") == 0 ||
        strcmp(env_dir, "0") == 0 || strcmp(env_dir, "off") == 0 ||
        strcmp(env_dir, "OFF") == 0) {
      return false;
    }
    if (env_dir[0] != '/') return false;
    int n = snprintf(out_dir, out_cap, "%s", env_dir);
    return n > 0 && (size_t)n < out_cap;
  }

  const char *xdg = getenv("XDG_CACHE_HOME");
  if (xdg && xdg[0] == '/') {
    int n = snprintf(out_dir, out_cap, "%s/kido/vk-cache", xdg);
    return n > 0 && (size_t)n < out_cap;
  }

  const char *home = getenv("HOME");
  if (home && home[0] == '/') {
    int n = snprintf(out_dir, out_cap, "%s/.cache/kido/vk-cache", home);
    return n > 0 && (size_t)n < out_cap;
  }

  return false;
}

bool kido_vk_cache_build_path(const char *dir,
                              const kido_vk_cache_key_t *key,
                              char *out_path,
                              size_t out_cap) {
  if (!dir || dir[0] != '/' || !key || !out_path || out_cap == 0) return false;
  char uuid_hex[VK_UUID_SIZE * 2 + 1];
  static const char kHex[] = "0123456789abcdef";
  for (size_t i = 0; i < VK_UUID_SIZE; i++) {
    uuid_hex[i * 2] = kHex[(key->pipeline_cache_uuid[i] >> 4) & 0xFu];
    uuid_hex[i * 2 + 1] = kHex[key->pipeline_cache_uuid[i] & 0xFu];
  }
  uuid_hex[VK_UUID_SIZE * 2] = '\0';

  size_t dlen = strlen(dir);
  while (dlen > 1 && dir[dlen - 1] == '/') dlen--;
  int n = snprintf(out_path, out_cap, "%.*s/vkpc-%04x-%04x-%08x-%s-%08x.bin",
                   (int)dlen, dir, key->vendor_id, key->device_id, key->driver_version,
                   uuid_hex, key->air2_abi_tag);
  return n > 0 && (size_t)n < out_cap;
}

static void encode_header(uint8_t hdr[KIDO_VK_CACHE_HDR_BYTES],
                          const kido_vk_cache_key_t *key,
                          uint64_t payload_size,
                          uint32_t payload_crc32) {
  memset(hdr, 0, KIDO_VK_CACHE_HDR_BYTES);
  put_le32(hdr + 0, KIDO_VK_CACHE_MAGIC);
  put_le32(hdr + 4, KIDO_VK_CACHE_VERSION);
  put_le32(hdr + 8, key->vendor_id);
  put_le32(hdr + 12, key->device_id);
  put_le32(hdr + 16, key->driver_version);
  put_le32(hdr + 20, key->air2_abi_tag);
  memcpy(hdr + 24, key->pipeline_cache_uuid, VK_UUID_SIZE);
  put_le64(hdr + 40, payload_size);
  put_le32(hdr + 48, payload_crc32);
  uint32_t hcrc = kido_vk_cache_crc32(hdr, 52u);
  put_le32(hdr + 52, hcrc);
}

bool kido_vk_cache_read_blob(const char *path,
                             const kido_vk_cache_key_t *expected_key,
                             uint8_t **out_data,
                             size_t *out_len,
                             uint32_t *out_crc32) {
  if (!path || !expected_key || !out_data || !out_len) return false;
  *out_data = NULL;
  *out_len = 0;
  if (out_crc32) *out_crc32 = 0u;

  int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) return false;

  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    close(fd);
    return false;
  }
  uint64_t max_file = (uint64_t)KIDO_VK_CACHE_HDR_BYTES + (uint64_t)KIDO_VK_CACHE_MAX_BYTES;
  if (st.st_size < (off_t)KIDO_VK_CACHE_HDR_BYTES || (uint64_t)st.st_size > max_file) {
    close(fd);
    return false;
  }

  uint8_t hdr[KIDO_VK_CACHE_HDR_BYTES];
  if (!read_all_fd(fd, hdr, sizeof(hdr))) {
    close(fd);
    return false;
  }

  uint32_t magic = get_le32(hdr + 0);
  uint32_t version = get_le32(hdr + 4);
  uint32_t vendor_id = get_le32(hdr + 8);
  uint32_t device_id = get_le32(hdr + 12);
  uint32_t driver_version = get_le32(hdr + 16);
  uint32_t air2_abi_tag = get_le32(hdr + 20);
  uint64_t payload_size = get_le64(hdr + 40);
  uint32_t payload_crc = get_le32(hdr + 48);
  uint32_t stored_hcrc = get_le32(hdr + 52);
  uint32_t calc_hcrc = kido_vk_cache_crc32(hdr, 52u);

  if (magic != KIDO_VK_CACHE_MAGIC || version != KIDO_VK_CACHE_VERSION ||
      stored_hcrc != calc_hcrc ||
      vendor_id != expected_key->vendor_id ||
      device_id != expected_key->device_id ||
      driver_version != expected_key->driver_version ||
      air2_abi_tag != expected_key->air2_abi_tag ||
      memcmp(hdr + 24, expected_key->pipeline_cache_uuid, VK_UUID_SIZE) != 0 ||
      payload_size == 0u ||
      payload_size > (uint64_t)KIDO_VK_CACHE_MAX_BYTES ||
      payload_size != (uint64_t)st.st_size - (uint64_t)KIDO_VK_CACHE_HDR_BYTES) {
    close(fd);
    return false;
  }

  uint8_t *buf = malloc((size_t)payload_size);
  if (!buf) {
    close(fd);
    return false;
  }
  if (!read_all_fd(fd, buf, (size_t)payload_size)) {
    free(buf);
    close(fd);
    return false;
  }
  /* Reject files that grew concurrently after fstat. */
  uint8_t extra_byte = 0;
  ssize_t trail = read(fd, &extra_byte, 1);
  close(fd);
  if (trail != 0) {
    free(buf);
    return false;
  }

  uint32_t calc_pcrc = kido_vk_cache_crc32(buf, (size_t)payload_size);
  if (calc_pcrc != payload_crc) {
    free(buf);
    return false;
  }

  *out_data = buf;
  *out_len = (size_t)payload_size;
  if (out_crc32) *out_crc32 = calc_pcrc;
  return true;
}

bool kido_vk_cache_write_blob(const char *dir,
                              const char *path,
                              const kido_vk_cache_key_t *key,
                              const uint8_t *data,
                              size_t len,
                              uint64_t seq,
                              uint32_t *out_crc32) {
  if (!dir || !path || !key || !data || len == 0 || len > KIDO_VK_CACHE_MAX_BYTES) {
    return false;
  }
  if (!ensure_dir_recursive(dir)) return false;

  /* Refuse overwriting a symlink at the target path. */
  struct stat dst_st;
  if (lstat(path, &dst_st) == 0 && !S_ISREG(dst_st.st_mode)) {
    return false;
  }

  char tmp_path[4096];
  int n = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld.%llu",
                   path, (long)getpid(), (unsigned long long)seq);
  if (n <= 0 || (size_t)n >= sizeof(tmp_path)) return false;

  int fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (fd < 0) return false;

  uint32_t pcrc = kido_vk_cache_crc32(data, len);
  uint8_t hdr[KIDO_VK_CACHE_HDR_BYTES];
  encode_header(hdr, key, (uint64_t)len, pcrc);

  bool ok = write_all_fd(fd, hdr, sizeof(hdr)) && write_all_fd(fd, data, len);
  if (ok) {
    if (fsync(fd) != 0) ok = false;
  }
  if (close(fd) != 0) ok = false;

  if (!ok) {
    (void)unlink(tmp_path);
    return false;
  }
  if (rename(tmp_path, path) != 0) {
    (void)unlink(tmp_path);
    return false;
  }
  if (out_crc32) *out_crc32 = pcrc;
  return true;
}

bool kido_vk_cache_open(kido_vk_cache_t *c,
                        VkDevice device,
                        const kido_vk_cache_key_t *key,
                        const char *override_dir) {
  if (!c || device == VK_NULL_HANDLE || !key) return false;
  memset(c, 0, sizeof(*c));
  c->handle = VK_NULL_HANDLE;
  c->key = *key;
  c->debounce_ns = KIDO_VK_CACHE_DEFAULT_DEBOUNCE_NS;

  if (!kido_vk_cache_resolve_dir(override_dir, c->dir_path, sizeof(c->dir_path))) {
    c->enabled = false;
    return true;
  }
  if (!kido_vk_cache_build_path(c->dir_path, key, c->file_path, sizeof(c->file_path))) {
    c->enabled = false;
    return true;
  }
  c->enabled = true;

  uint8_t *blob = NULL;
  size_t blob_len = 0;
  uint32_t blob_crc = 0;
  bool loaded = kido_vk_cache_read_blob(c->file_path, key, &blob, &blob_len, &blob_crc);

  VkPipelineCacheCreateInfo pcci = {
      .sType = VK_STRUCTURE_TYPE_PIPELINE_CACHE_CREATE_INFO,
      .initialDataSize = loaded ? blob_len : 0,
      .pInitialData = loaded ? blob : NULL,
  };
  VkResult vr = vkCreatePipelineCache(device, &pcci, NULL, &c->handle);
  if (vr != VK_SUCCESS && loaded) {
    /* Discard driver-rejected cache cleanly and start fresh. */
    pcci.initialDataSize = 0;
    pcci.pInitialData = NULL;
    loaded = false;
    vr = vkCreatePipelineCache(device, &pcci, NULL, &c->handle);
  }
  free(blob);

  if (vr != VK_SUCCESS) {
    c->handle = VK_NULL_HANDLE;
    c->enabled = false;
    return false;
  }

  c->loaded_from_disk = loaded;
  if (loaded) {
    c->loaded_bytes = blob_len;
    c->last_saved_bytes = blob_len;
    c->last_saved_crc32 = blob_crc;
  }
  return true;
}

void kido_vk_cache_mark_dirty(kido_vk_cache_t *c, uint64_t now_ns) {
  if (!c || !c->enabled || c->handle == VK_NULL_HANDLE) return;
  if (!c->dirty) {
    c->dirty = true;
    c->dirty_since_ns = now_ns;
  }
}

bool kido_vk_cache_flush(kido_vk_cache_t *c, VkDevice device) {
  if (!c || !c->enabled || c->handle == VK_NULL_HANDLE || device == VK_NULL_HANDLE) {
    return false;
  }
  if (!c->dirty) return true;

  size_t sz = 0;
  if (vkGetPipelineCacheData(device, c->handle, &sz, NULL) != VK_SUCCESS) {
    return false;
  }
  if (sz == 0 || sz > KIDO_VK_CACHE_MAX_BYTES) {
    c->dirty = false;
    return false;
  }

  uint8_t *buf = malloc(sz);
  if (!buf) return false;
  VkResult vr = vkGetPipelineCacheData(device, c->handle, &sz, buf);
  if ((vr != VK_SUCCESS && vr != VK_INCOMPLETE) || sz == 0 || sz > KIDO_VK_CACHE_MAX_BYTES) {
    free(buf);
    return false;
  }

  uint32_t crc = kido_vk_cache_crc32(buf, sz);
  if (sz == c->last_saved_bytes && crc == c->last_saved_crc32) {
    free(buf);
    c->dirty = false;
    return true;
  }

  uint32_t written_crc = 0;
  bool ok = kido_vk_cache_write_blob(c->dir_path, c->file_path, &c->key, buf, sz,
                                     ++c->save_seq, &written_crc);
  free(buf);
  if (ok) {
    c->dirty = false;
    c->last_saved_bytes = sz;
    c->last_saved_crc32 = written_crc;
  }
  return ok;
}

bool kido_vk_cache_maybe_flush(kido_vk_cache_t *c, VkDevice device, uint64_t now_ns) {
  if (!c || !c->enabled || !c->dirty || c->handle == VK_NULL_HANDLE) return false;
  if (now_ns >= c->dirty_since_ns && (now_ns - c->dirty_since_ns) >= c->debounce_ns) {
    bool ok = kido_vk_cache_flush(c, device);
    c->last_flush_ns = now_ns;
    return ok;
  }
  return false;
}

void kido_vk_cache_close(kido_vk_cache_t *c, VkDevice device) {
  if (!c) return;
  if (c->enabled && c->dirty && c->handle != VK_NULL_HANDLE && device != VK_NULL_HANDLE) {
    (void)kido_vk_cache_flush(c, device);
  }
  if (c->handle != VK_NULL_HANDLE && device != VK_NULL_HANDLE) {
    vkDestroyPipelineCache(device, c->handle, NULL);
  }
  c->handle = VK_NULL_HANDLE;
  c->enabled = false;
  c->dirty = false;
}
