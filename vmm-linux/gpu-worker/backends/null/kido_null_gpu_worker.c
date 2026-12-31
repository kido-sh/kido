/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Standalone zero-GPU-hardware KMTL worker binary (kido-null-gpu-worker)
 * built on libkmtl_worker_core.a + backends/null.
 */
#define _GNU_SOURCE

#include "kmtl_core_worker.h"
#include "null_backend.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

static bool match_flag_val(int argc, char **argv, int *idx, const char *flag, const char **out) {
  size_t flen = strlen(flag);
  if (strcmp(argv[*idx], flag) == 0) {
    if (*idx + 1 >= argc) return false;
    *out = argv[++(*idx)];
    return true;
  }
  if (strncmp(argv[*idx], flag, flen) == 0 && argv[*idx][flen] == '=') {
    *out = argv[*idx] + flen + 1;
    return true;
  }
  return false;
}

static bool parse_u64_arg(const char *s, uint64_t *out) {
  if (!s || s[0] < '0' || s[0] > '9') return false;
  errno = 0;
  char *end = NULL;
  unsigned long long v = strtoull(s, &end, 10);
  if (errno != 0 || !end || *end != '\0') return false;
  *out = (uint64_t)v;
  return true;
}

static bool parse_u32_arg(const char *s, uint32_t *out) {
  uint64_t v = 0ULL;
  if (!parse_u64_arg(s, &v) || v > UINT32_MAX) return false;
  *out = (uint32_t)v;
  return true;
}

static bool parse_fd_arg(const char *s, int *out) {
  uint64_t v = 0ULL;
  if (!parse_u64_arg(s, &v) || v > (uint64_t)INT_MAX) return false;
  *out = (int)v;
  return true;
}

static int run_probe(void) {
  kmtl_gpu_probe_info_t info;
  const kmtl_gpu_backend_ops_t *ops = kmtl_null_backend_ops();
  if (!kmtl_gpu_backend_ops_validate(ops)) return 1;
  return (ops->probe(NULL, &info) == KMTL_OK) ? 0 : 1;
}

int main(int argc, char **argv) {
  signal(SIGPIPE, SIG_IGN);

  int sock_fd = -1;
  int shm_fd = -1;
  uint64_t shm_bytes = 0ULL;
  kmtl_worker_quotas_t quotas;
  kmtl_worker_quotas_init_defaults(&quotas);

  for (int i = 1; i < argc; i++) {
    const char *val = NULL;
    if (strcmp(argv[i], "--probe") == 0) return run_probe();
    if (strcmp(argv[i], "--selftest") == 0) return run_probe();
    if (match_flag_val(argc, argv, &i, "--sock-fd", &val)) {
      if (!parse_fd_arg(val, &sock_fd)) return 2;
    } else if (match_flag_val(argc, argv, &i, "--shm-fd", &val)) {
      if (!parse_fd_arg(val, &shm_fd)) return 2;
    } else if (match_flag_val(argc, argv, &i, "--shm-bytes", &val)) {
      if (!parse_u64_arg(val, &shm_bytes)) return 2;
    } else if (match_flag_val(argc, argv, &i, "--max-inflight-cmds", &val)) {
      if (!parse_u32_arg(val, &quotas.max_inflight_cmds) || quotas.max_inflight_cmds == 0u) return 2;
    } else if (match_flag_val(argc, argv, &i, "--max-clients", &val)) {
      if (!parse_u32_arg(val, &quotas.max_clients) || quotas.max_clients == 0u) return 2;
    } else if (match_flag_val(argc, argv, &i, "--max-shm-bytes", &val)) {
      if (!parse_u64_arg(val, &quotas.max_shm_bytes) || quotas.max_shm_bytes == 0ULL) return 2;
    } else if (match_flag_val(argc, argv, &i, "--max-vram-bytes", &val)) {
      if (!parse_u64_arg(val, &quotas.max_vram_bytes) || quotas.max_vram_bytes == 0ULL) return 2;
    } else if (match_flag_val(argc, argv, &i, "--max-buffers-per-client", &val)) {
      if (!parse_u32_arg(val, &quotas.max_buffers_per_client) || quotas.max_buffers_per_client == 0u) return 2;
    } else if (match_flag_val(argc, argv, &i, "--max-libs-per-client", &val)) {
      if (!parse_u32_arg(val, &quotas.max_libs_per_client) || quotas.max_libs_per_client == 0u) return 2;
    } else if (match_flag_val(argc, argv, &i, "--max-fns-per-client", &val)) {
      if (!parse_u32_arg(val, &quotas.max_fns_per_client) || quotas.max_fns_per_client == 0u) return 2;
    } else if (match_flag_val(argc, argv, &i, "--max-psos-per-client", &val)) {
      if (!parse_u32_arg(val, &quotas.max_psos_per_client) || quotas.max_psos_per_client == 0u) return 2;
    } else if (match_flag_val(argc, argv, &i, "--max-queues-per-client", &val)) {
      if (!parse_u32_arg(val, &quotas.max_queues_per_client) || quotas.max_queues_per_client == 0u) return 2;
    } else if (match_flag_val(argc, argv, &i, "--max-textures-per-client", &val)) {
      if (!parse_u32_arg(val, &quotas.max_textures_per_client) || quotas.max_textures_per_client == 0u) return 2;
    } else if (match_flag_val(argc, argv, &i, "--max-samplers-per-client", &val)) {
      if (!parse_u32_arg(val, &quotas.max_samplers_per_client) || quotas.max_samplers_per_client == 0u) return 2;
    } else if (match_flag_val(argc, argv, &i, "--max-ds-per-client", &val)) {
      if (!parse_u32_arg(val, &quotas.max_ds_per_client) || quotas.max_ds_per_client == 0u) return 2;
    } else if (match_flag_val(argc, argv, &i, "--max-rpsos-per-client", &val)) {
      if (!parse_u32_arg(val, &quotas.max_rpsos_per_client) || quotas.max_rpsos_per_client == 0u) return 2;
    } else if (match_flag_val(argc, argv, &i, "--gpu-drain-timeout", &val)) {
      if (!parse_u64_arg(val, &quotas.drain_timeout_ms) || quotas.drain_timeout_ms == 0ULL) return 2;
    } else if (match_flag_val(argc, argv, &i, "--gpu-fence-timeout", &val)) {
      if (!parse_u64_arg(val, &quotas.fence_timeout_ms) || quotas.fence_timeout_ms == 0ULL) return 2;
    } else if (match_flag_val(argc, argv, &i, "--gpu-compile-timeout", &val)) {
      if (!parse_u64_arg(val, &quotas.compile_timeout_ms) || quotas.compile_timeout_ms == 0ULL) return 2;
    } else if (match_flag_val(argc, argv, &i, "--max-chunk-dispatches", &val)) {
      uint32_t dummy = 0u;
      if (!parse_u32_arg(val, &dummy)) return 2;
    } else if (match_flag_val(argc, argv, &i, "--max-chunk-workgroups", &val)) {
      uint64_t dummy = 0ULL;
      if (!parse_u64_arg(val, &dummy)) return 2;
    } else if (strcmp(argv[i], "--headless-display") == 0) {
      /* Accepted for built-in worker CLI parity. */
    } else if (match_flag_val(argc, argv, &i, "--display-size", &val)) {
      if (!val || val[0] == '\0') return 2;
    } else if (match_flag_val(argc, argv, &i, "--display-frame-fd", &val)) {
      int dfd = -1;
      if (!parse_fd_arg(val, &dfd)) return 2;
      close(dfd);
    } else if (match_flag_val(argc, argv, &i, "--display-notify-fd", &val)) {
      int nfd = -1;
      if (!parse_fd_arg(val, &nfd)) return 2;
      close(nfd);
    } else {
      fprintf(stderr, "kido-null-gpu-worker: unknown option '%s'\n", argv[i]);
      return 2;
    }
  }

  if (sock_fd < 0 || shm_fd < 0 || shm_bytes < KMTL_CORE_DARWIN_PAGE_SIZE ||
      (shm_bytes & (KMTL_CORE_DARWIN_PAGE_SIZE - 1u)) != 0ULL) {
    fprintf(stderr, "usage: kido-null-gpu-worker --sock-fd FD --shm-fd FD --shm-bytes N | --probe\n");
    return 2;
  }

  (void)fcntl(sock_fd, F_SETFD, FD_CLOEXEC);
  (void)fcntl(shm_fd, F_SETFD, FD_CLOEXEC);

  struct stat st;
  if (fstat(shm_fd, &st) != 0 || st.st_size < 0 || (uint64_t)st.st_size < shm_bytes) {
    fprintf(stderr, "kido-null-gpu-worker: shm fd size mismatch\n");
    return 1;
  }

  uint8_t *shm_base = (uint8_t *)mmap(NULL, (size_t)shm_bytes, PROT_READ | PROT_WRITE,
                                      MAP_SHARED, shm_fd, 0);
  if (shm_base == MAP_FAILED) {
    fprintf(stderr, "kido-null-gpu-worker: mmap failed: %s\n", strerror(errno));
    return 1;
  }

  uint32_t page_sz = (uint32_t)getpagesize();
  if (page_sz < KMTL_CORE_DARWIN_PAGE_SIZE) page_sz = KMTL_CORE_DARWIN_PAGE_SIZE;

  kmtl_core_worker_cfg_t cfg = {
      .shm_base = shm_base,
      .shm_size = shm_bytes,
      .shm_fd = shm_fd,
      .host_page_size = page_sz,
      .subspec = NULL,
      .cache_dir = NULL,
      .capture_path = NULL,
      .quotas = quotas,
  };
  kmtl_core_worker_t worker;
  if (!kmtl_core_worker_init(&worker, &cfg, kmtl_null_backend_ops())) {
    munmap(shm_base, (size_t)shm_bytes);
    return 1;
  }

  (void)kmtl_core_worker_serve_fd(&worker, sock_fd);

  kmtl_core_worker_destroy(&worker);
  munmap(shm_base, (size_t)shm_bytes);
  close(shm_fd);
  close(sock_fd);
  return 0;
}
