/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * kmtl-replay: Host-side KMTL command-stream replay harness.
 * Replays captured KMTLCAP1 streams directly against the in-process null
 * backend or an external KMTL GPU worker binary (e.g., kido-vk-worker,
 * kido-null-gpu-worker) with wall-clock timing statistics.
 */
#define _GNU_SOURCE

#include "kmtl_core_capture.h"
#include "kmtl_core_wire.h"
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
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/syscall.h>
#ifdef __has_include
#if __has_include(<linux/memfd.h>)
#include <linux/memfd.h>
#endif
#endif
#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001u
#endif
#ifndef MFD_ALLOW_SEALING
#define MFD_ALLOW_SEALING 0x0002u
#endif
#ifndef F_ADD_SEALS
#define F_ADD_SEALS 1033
#endif
#ifndef F_SEAL_SHRINK
#define F_SEAL_SHRINK 0x0002
#endif
#ifndef F_SEAL_GROW
#define F_SEAL_GROW 0x0004
#endif
#endif

typedef struct {
  kmtl_capture_record_t *items;
  size_t count;
  size_t cap;
  uint64_t shm_bytes;
} replay_stream_t;

static void replay_stream_free(replay_stream_t *st) {
  if (!st) return;
  for (size_t i = 0u; i < st->count; i++) {
    kmtl_capture_record_free(&st->items[i]);
  }
  free(st->items);
  memset(st, 0, sizeof(*st));
}

static bool replay_stream_load(const char *path, replay_stream_t *out) {
  memset(out, 0, sizeof(*out));
  kmtl_capture_reader_t rd;
  if (!kmtl_capture_reader_open(&rd, path)) {
    fprintf(stderr, "kmtl-replay: failed to open capture '%s'\n", path);
    return false;
  }
  out->shm_bytes = rd.hdr.shm_bytes;
  kmtl_capture_record_t rec;
  while (kmtl_capture_reader_next(&rd, &rec)) {
    if (out->count == out->cap) {
      size_t ncap = 0u;
      kmtl_capture_record_t *ni = (kmtl_capture_record_t *)kmtl_safe_grow_array(
          out->items, out->cap, 64u, sizeof(*ni), &ncap, false);
      if (!ni) {
        kmtl_capture_record_free(&rec);
        kmtl_capture_reader_close(&rd);
        replay_stream_free(out);
        return false;
      }
      out->items = ni;
      out->cap = ncap;
    }
    out->items[out->count++] = rec;
  }
  bool err = rd.error;
  kmtl_capture_reader_close(&rd);
  if (err) {
    fprintf(stderr, "kmtl-replay: truncated or corrupt capture '%s'\n", path);
    replay_stream_free(out);
    return false;
  }
  return true;
}

static int cmp_u64(const void *a, const void *b) {
  uint64_t ua = *(const uint64_t *)a;
  uint64_t ub = *(const uint64_t *)b;
  if (ua < ub) return -1;
  if (ua > ub) return 1;
  return 0;
}

static int create_anon_shm_fd(uint64_t bytes) {
  if (bytes == 0ULL || bytes > (uint64_t)INT64_MAX) return -1;
#ifdef __linux__
#ifdef SYS_memfd_create
  {
    int mfd = (int)syscall(SYS_memfd_create, "kmtl-replay-shm",
                           (unsigned int)(MFD_CLOEXEC | MFD_ALLOW_SEALING));
    if (mfd >= 0) {
      if (kmtl_ftruncate_retry(mfd, (off_t)bytes)) {
        /* Seal shrink/grow so Linux /dev/udmabuf accepts the fd for zero-copy import. */
        if (fcntl(mfd, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW) == 0) {
          return mfd;
        }
      }
      close(mfd);
    }
  }
#endif
#endif
  char tmpl[256];
  const char *tmp = getenv("TMPDIR");
  if (!tmp || tmp[0] == '\0') tmp = "/tmp";
  int n = snprintf(tmpl, sizeof(tmpl), "%s/kmtl-replay-shm-XXXXXX", tmp);
  if (n <= 0 || (size_t)n >= sizeof(tmpl)) return -1;
  int fd = mkstemp(tmpl);
  if (fd < 0) return -1;
  (void)unlink(tmpl);
  if (!kmtl_ftruncate_retry(fd, (off_t)bytes)) {
    close(fd);
    return -1;
  }
  return fd;
}

typedef struct {
  uint64_t rpcs;
  uint64_t commits;
  uint64_t shm_writes;
  uint64_t mismatches;
  uint64_t elapsed_ns;
} replay_iter_stats_t;

static bool run_null_iteration(kmtl_core_worker_t *w,
                               uint8_t *shm_base,
                               uint64_t shm_bytes,
                               const replay_stream_t *st,
                               bool verify_status,
                               replay_iter_stats_t *out) {
  memset(out, 0, sizeof(*out));
  kmtl_core_worker_reset_all(w);
  uint64_t t0 = kmtl_monotonic_ns();

  struct kmtl_resp_hdr last_resp;
  memset(&last_resp, 0, sizeof(last_resp));
  bool have_resp = false;

  for (size_t i = 0u; i < st->count; i++) {
    const kmtl_capture_record_t *rec = &st->items[i];
    if (rec->rec_type == KMTLCAP_REC_SHM_WRITE) {
      if (rec->shm_write.shm_offset > shm_bytes ||
          rec->shm_write.data_len > shm_bytes - rec->shm_write.shm_offset) {
        return false;
      }
      if (rec->shm_write.data_len > 0ULL && rec->payload) {
        memcpy(shm_base + rec->shm_write.shm_offset, rec->payload, (size_t)rec->shm_write.data_len);
      }
      out->shm_writes++;
    } else if (rec->rec_type == KMTLCAP_REC_RPC) {
      int passed_fd = -1;
      uint8_t *extra = NULL;
      size_t extra_len = 0u;
      if (!kmtl_core_worker_dispatch(w, rec->rpc.frame_kind, &rec->rpc.req, rec->payload,
                                     (uint32_t)rec->payload_len, rec->rpc.out_cap, &passed_fd,
                                     &last_resp, &extra, &extra_len)) {
        free(extra);
        return false;
      }
      free(extra);
      have_resp = true;
      out->rpcs++;
      if (rec->rpc.req.opcode == KMTL_OP_COMMIT_COMMAND_BUFFER) out->commits++;
    } else if (rec->rec_type == KMTLCAP_REC_EXPECT_RESP) {
      if (verify_status && have_resp && last_resp.status != rec->expect_resp.status) {
        out->mismatches++;
      }
    }
  }

  (void)w->ops->quiesce_drain(w->backend_ctx, w->quotas.drain_timeout_ms);
  out->elapsed_ns = kmtl_monotonic_ns() - t0;
  return true;
}

static bool run_worker_iteration(int sock_fd,
                                 uint8_t *shm_base,
                                 uint64_t shm_bytes,
                                 const replay_stream_t *st,
                                 bool verify_status,
                                 replay_iter_stats_t *out) {
  memset(out, 0, sizeof(*out));
  struct kmtl_req_hdr reset_req;
  memset(&reset_req, 0, sizeof(reset_req));
  reset_req.magic = KMTL_MAGIC;
  reset_req.version = KMTL_PROTO_VERSION;
  struct kmtl_resp_hdr resp;
  if (!kmtl_send_req_frame(sock_fd, KMTL_FRAME_VMM_RESET, &reset_req, NULL, 0u, 0u, -1) ||
      !kmtl_recv_resp_frame(sock_fd, &resp, NULL, 0u)) {
    return false;
  }

  uint64_t t0 = kmtl_monotonic_ns();
  struct kmtl_resp_hdr last_resp;
  memset(&last_resp, 0, sizeof(last_resp));
  bool have_resp = false;

  for (size_t i = 0u; i < st->count; i++) {
    const kmtl_capture_record_t *rec = &st->items[i];
    if (rec->rec_type == KMTLCAP_REC_SHM_WRITE) {
      if (rec->shm_write.shm_offset > shm_bytes ||
          rec->shm_write.data_len > shm_bytes - rec->shm_write.shm_offset) {
        return false;
      }
      if (rec->shm_write.data_len > 0ULL && rec->payload) {
        memcpy(shm_base + rec->shm_write.shm_offset, rec->payload, (size_t)rec->shm_write.data_len);
      }
      out->shm_writes++;
    } else if (rec->rec_type == KMTLCAP_REC_RPC) {
      if (!kmtl_send_req_frame(sock_fd, rec->rpc.frame_kind, &rec->rpc.req, rec->payload,
                               (uint32_t)rec->payload_len, rec->rpc.out_cap, -1)) {
        return false;
      }
      uint8_t *extra = NULL;
      size_t max_ex = rec->rpc.out_cap ? (size_t)rec->rpc.out_cap : (size_t)KMTL_MAX_OUT_PAYLOAD;
      if (!kmtl_recv_resp_frame(sock_fd, &last_resp, &extra, max_ex)) {
        return false;
      }
      free(extra);
      have_resp = true;
      out->rpcs++;
      if (rec->rpc.req.opcode == KMTL_OP_COMMIT_COMMAND_BUFFER) out->commits++;
    } else if (rec->rec_type == KMTLCAP_REC_EXPECT_RESP) {
      if (verify_status && have_resp && last_resp.status != rec->expect_resp.status) {
        out->mismatches++;
      }
    }
  }

  if (!kmtl_send_req_frame(sock_fd, KMTL_FRAME_VMM_QUIESCE, &reset_req, NULL, 0u, 0u, -1) ||
      !kmtl_recv_resp_frame(sock_fd, &resp, NULL, 0u)) {
    return false;
  }
  out->elapsed_ns = kmtl_monotonic_ns() - t0;
  return true;
}

static void print_usage(void) {
  fprintf(stderr,
          "usage: kmtl-replay --input FILE [--backend null|worker] [--worker PATH] "
          "[--worker-arg ARG] [--iterations N] [--warmup N] [--shm-bytes N] "
          "[--verify-status] [--json]\n");
}

int main(int argc, char **argv) {
  signal(SIGPIPE, SIG_IGN);

  const char *input_path = NULL;
  const char *backend = "null";
  const char *worker_path = NULL;
  const char *worker_args[16];
  size_t worker_arg_count = 0u;
  uint32_t iterations = 1u;
  uint32_t warmup = 0u;
  uint64_t shm_override = 0ULL;
  bool verify_status = false;
  bool json_out = false;

  for (int i = 1; i < argc; i++) {
    if (strcmp(argv[i], "--input") == 0 && i + 1 < argc) {
      input_path = argv[++i];
    } else if (strcmp(argv[i], "--backend") == 0 && i + 1 < argc) {
      backend = argv[++i];
    } else if (strcmp(argv[i], "--worker") == 0 && i + 1 < argc) {
      worker_path = argv[++i];
    } else if (strcmp(argv[i], "--worker-arg") == 0 && i + 1 < argc) {
      if (worker_arg_count >= 16u) {
        fprintf(stderr, "kmtl-replay: too many --worker-arg flags (max 16)\n");
        return 2;
      }
      worker_args[worker_arg_count++] = argv[++i];
    } else if (strcmp(argv[i], "--iterations") == 0 && i + 1 < argc) {
      iterations = (uint32_t)strtoul(argv[++i], NULL, 10);
    } else if (strcmp(argv[i], "--warmup") == 0 && i + 1 < argc) {
      warmup = (uint32_t)strtoul(argv[++i], NULL, 10);
    } else if (strcmp(argv[i], "--shm-bytes") == 0 && i + 1 < argc) {
      shm_override = (uint64_t)strtoull(argv[++i], NULL, 10);
    } else if (strcmp(argv[i], "--verify-status") == 0) {
      verify_status = true;
    } else if (strcmp(argv[i], "--json") == 0) {
      json_out = true;
    } else {
      print_usage();
      return 2;
    }
  }

  if (!input_path || iterations == 0u || iterations > 100000u) {
    print_usage();
    return 2;
  }
  bool use_worker = (strcmp(backend, "worker") == 0);
  if (!use_worker && strcmp(backend, "null") != 0) {
    fprintf(stderr, "kmtl-replay: unsupported --backend '%s' (expected null|worker)\n", backend);
    return 2;
  }
  if (use_worker && (!worker_path || worker_path[0] == '\0')) {
    fprintf(stderr, "kmtl-replay: --backend worker requires --worker PATH\n");
    return 2;
  }

  replay_stream_t st;
  if (!replay_stream_load(input_path, &st)) return 1;

  uint64_t shm_bytes = shm_override ? shm_override : st.shm_bytes;
  if (shm_bytes < (64ULL << 20)) shm_bytes = 64ULL << 20;

  int shm_fd = create_anon_shm_fd(shm_bytes);
  if (shm_fd < 0) {
    fprintf(stderr, "kmtl-replay: failed to create shm backing: %s\n", strerror(errno));
    replay_stream_free(&st);
    return 1;
  }
  uint8_t *shm_base = (uint8_t *)mmap(NULL, (size_t)shm_bytes, PROT_READ | PROT_WRITE,
                                      MAP_SHARED, shm_fd, 0);
  if (shm_base == MAP_FAILED) {
    close(shm_fd);
    replay_stream_free(&st);
    return 1;
  }

  uint64_t *lat_ns = (uint64_t *)calloc(iterations, sizeof(*lat_ns));
  if (!lat_ns) {
    munmap(shm_base, (size_t)shm_bytes);
    close(shm_fd);
    replay_stream_free(&st);
    return 1;
  }

  replay_iter_stats_t last_stats;
  memset(&last_stats, 0, sizeof(last_stats));
  uint64_t total_mismatches = 0ULL;
  bool ok = true;

  if (!use_worker) {
    kmtl_core_worker_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.shm_base = shm_base;
    cfg.shm_size = shm_bytes;
    cfg.shm_fd = shm_fd;
    cfg.host_page_size = (uint32_t)getpagesize();
    kmtl_worker_quotas_init_defaults(&cfg.quotas);
    cfg.capture_path = "";

    kmtl_core_worker_t worker;
    if (!kmtl_core_worker_init(&worker, &cfg, kmtl_null_backend_ops())) {
      fprintf(stderr, "kmtl-replay: failed to initialize null backend\n");
      ok = false;
    } else {
      for (uint32_t w = 0u; w < warmup && ok; w++) {
        replay_iter_stats_t ws;
        ok = run_null_iteration(&worker, shm_base, shm_bytes, &st, false, &ws);
      }
      for (uint32_t it = 0u; it < iterations && ok; it++) {
        ok = run_null_iteration(&worker, shm_base, shm_bytes, &st, verify_status, &last_stats);
        lat_ns[it] = last_stats.elapsed_ns;
        total_mismatches += last_stats.mismatches;
      }
      kmtl_core_worker_destroy(&worker);
    }
  } else {
    int sv[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
      ok = false;
    } else {
      pid_t pid = fork();
      if (pid < 0) {
        ok = false;
      } else if (pid == 0) {
        close(sv[0]);
        /* Clear FD_CLOEXEC so the sealed memfd/anon SHM fd survives execv into the worker. */
        int fd_flags = fcntl(shm_fd, F_GETFD);
        if (fd_flags >= 0 && (fd_flags & FD_CLOEXEC)) {
          (void)fcntl(shm_fd, F_SETFD, fd_flags & ~FD_CLOEXEC);
        }
        char sfd_str[32], mfd_str[32], bytes_str[32];
        snprintf(sfd_str, sizeof(sfd_str), "%d", sv[1]);
        snprintf(mfd_str, sizeof(mfd_str), "%d", shm_fd);
        snprintf(bytes_str, sizeof(bytes_str), "%llu", (unsigned long long)shm_bytes);
        unsetenv("KIDO_KMTL_CAPTURE");
        char *wargv[25];
        size_t wa = 0u;
        wargv[wa++] = (char *)worker_path;
        wargv[wa++] = (char *)"--sock-fd";
        wargv[wa++] = sfd_str;
        wargv[wa++] = (char *)"--shm-fd";
        wargv[wa++] = mfd_str;
        wargv[wa++] = (char *)"--shm-bytes";
        wargv[wa++] = bytes_str;
        for (size_t k = 0u; k < worker_arg_count; k++) {
          wargv[wa++] = (char *)worker_args[k];
        }
        wargv[wa] = NULL;
        execv(worker_path, wargv);
        _exit(127);
      } else {
        close(sv[1]);
        for (uint32_t w = 0u; w < warmup && ok; w++) {
          replay_iter_stats_t ws;
          ok = run_worker_iteration(sv[0], shm_base, shm_bytes, &st, false, &ws);
        }
        for (uint32_t it = 0u; it < iterations && ok; it++) {
          ok = run_worker_iteration(sv[0], shm_base, shm_bytes, &st, verify_status, &last_stats);
          lat_ns[it] = last_stats.elapsed_ns;
          total_mismatches += last_stats.mismatches;
        }
        close(sv[0]);
        int wst = 0;
        (void)waitpid(pid, &wst, 0);
      }
    }
  }

  if (ok) {
    uint64_t total_ns = 0ULL;
    for (uint32_t i = 0u; i < iterations; i++) total_ns += lat_ns[i];
    qsort(lat_ns, iterations, sizeof(*lat_ns), cmp_u64);
    uint64_t p50 = lat_ns[iterations / 2u];
    uint64_t p99 = lat_ns[(iterations * 99u) / 100u];
    double mean_ms = ((double)total_ns / (double)iterations) / 1e6;
    double p50_ms = (double)p50 / 1e6;
    double p99_ms = (double)p99 / 1e6;
    double min_ms = (double)lat_ns[0] / 1e6;
    double max_ms = (double)lat_ns[iterations - 1u] / 1e6;
    if (json_out) {
      printf("{\"backend\":\"%s\",\"iterations\":%u,\"rpcs\":%llu,\"commits\":%llu,"
             "\"shm_writes\":%llu,\"mismatches\":%llu,"
             "\"min_ms\":%.4f,\"p50_ms\":%.4f,\"mean_ms\":%.4f,\"p99_ms\":%.4f,\"max_ms\":%.4f}\n",
             backend, iterations, (unsigned long long)last_stats.rpcs,
             (unsigned long long)last_stats.commits, (unsigned long long)last_stats.shm_writes,
             (unsigned long long)total_mismatches, min_ms, p50_ms, mean_ms, p99_ms, max_ms);
    } else {
      printf("kmtl-replay: backend=%s iterations=%u rpcs=%llu commits=%llu shm_writes=%llu "
             "mismatches=%llu min=%.4fms p50=%.4fms mean=%.4fms p99=%.4fms max=%.4fms\n",
             backend, iterations, (unsigned long long)last_stats.rpcs,
             (unsigned long long)last_stats.commits, (unsigned long long)last_stats.shm_writes,
             (unsigned long long)total_mismatches, min_ms, p50_ms, mean_ms, p99_ms, max_ms);
    }
  }

  free(lat_ns);
  munmap(shm_base, (size_t)shm_bytes);
  close(shm_fd);
  replay_stream_free(&st);

  if (!ok) {
    fprintf(stderr, "kmtl-replay: replay failed\n");
    return 1;
  }
  if (verify_status && total_mismatches > 0ULL) {
    fprintf(stderr, "kmtl-replay: %llu status mismatch(es)\n",
            (unsigned long long)total_mismatches);
    return 1;
  }
  return 0;
}
