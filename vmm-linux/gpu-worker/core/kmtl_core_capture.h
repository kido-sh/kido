/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Lightweight opt-in KMTL command-stream capture recorder (KIDO_KMTL_CAPTURE)
 * and streaming reader for kmtl-replay. Zero runtime overhead when disabled.
 */
#ifndef KIDO_KMTL_CORE_CAPTURE_H
#define KIDO_KMTL_CORE_CAPTURE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kmtl_proto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define KMTLCAP_MAGIC        0x31434D4Bu /* "KMC1" */
#define KMTLCAP_VERSION      1u
#define KMTLCAP_MAX_REC_BYTES (64u * 1024u * 1024u)

enum {
  KMTLCAP_REC_RPC         = 1u,
  KMTLCAP_REC_SHM_WRITE   = 2u,
  KMTLCAP_REC_EXPECT_RESP = 3u,
};

typedef struct {
  uint32_t magic;
  uint32_t version;
  uint32_t flags;
  uint32_t reserved;
  uint64_t shm_bytes;
  uint64_t start_ns;
} kmtl_cap_file_hdr_t;

typedef struct {
  uint32_t rec_type;
  uint32_t payload_len;
  uint64_t seq;
} kmtl_cap_rec_hdr_t;

typedef struct {
  uint8_t frame_kind;
  uint8_t reserved[3];
  uint32_t out_cap;
  uint64_t rel_ns;
  struct kmtl_req_hdr req;
} kmtl_cap_rpc_hdr_t;

typedef struct {
  uint64_t shm_offset;
  uint64_t data_len;
} kmtl_cap_shm_write_hdr_t;

typedef struct {
  int32_t status;
  uint32_t extra_len;
  uint64_t handle;
  uint64_t arg0;
  uint64_t arg1;
} kmtl_cap_expect_resp_t;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(kmtl_cap_file_hdr_t) == 32u, "kmtl_cap_file_hdr_t wire size");
_Static_assert(sizeof(kmtl_cap_rec_hdr_t) == 16u, "kmtl_cap_rec_hdr_t wire size");
_Static_assert(sizeof(kmtl_cap_rpc_hdr_t) == 56u, "kmtl_cap_rpc_hdr_t wire size");
_Static_assert(sizeof(kmtl_cap_shm_write_hdr_t) == 16u, "kmtl_cap_shm_write_hdr_t wire size");
_Static_assert(sizeof(kmtl_cap_expect_resp_t) == 32u, "kmtl_cap_expect_resp_t wire size");
#endif

typedef struct {
  int fd;
  uint64_t start_ns;
  uint64_t next_seq;
  uint64_t records_written;
  uint64_t bytes_written;
  bool error;
} kmtl_capture_writer_t;

typedef struct {
  int fd;
  kmtl_cap_file_hdr_t hdr;
  uint64_t records_read;
  bool eof;
  bool error;
} kmtl_capture_reader_t;

typedef struct {
  uint32_t rec_type;
  uint64_t seq;
  kmtl_cap_rpc_hdr_t rpc;
  kmtl_cap_shm_write_hdr_t shm_write;
  kmtl_cap_expect_resp_t expect_resp;
  uint8_t *payload;
  size_t payload_len;
} kmtl_capture_record_t;

static inline bool kmtl_capture_is_active(const kmtl_capture_writer_t *w) {
  return w != NULL && w->fd >= 0 && !w->error;
}

bool kmtl_capture_open(kmtl_capture_writer_t *w, const char *path, uint64_t shm_bytes);
bool kmtl_capture_open_from_env(kmtl_capture_writer_t *w, uint64_t shm_bytes);
void kmtl_capture_close(kmtl_capture_writer_t *w);

bool kmtl_capture_write_rpc(kmtl_capture_writer_t *w,
                            uint8_t frame_kind,
                            const struct kmtl_req_hdr *req,
                            const void *in_buf,
                            uint32_t in_len,
                            uint32_t out_cap);

bool kmtl_capture_write_shm(kmtl_capture_writer_t *w,
                            uint64_t shm_offset,
                            const void *data,
                            uint64_t data_len);

bool kmtl_capture_write_expect_resp(kmtl_capture_writer_t *w,
                                    const struct kmtl_resp_hdr *resp);

bool kmtl_capture_reader_open(kmtl_capture_reader_t *r, const char *path);
bool kmtl_capture_reader_next(kmtl_capture_reader_t *r, kmtl_capture_record_t *out);
void kmtl_capture_record_free(kmtl_capture_record_t *rec);
void kmtl_capture_reader_close(kmtl_capture_reader_t *r);

#ifdef __cplusplus
}
#endif

#endif /* KIDO_KMTL_CORE_CAPTURE_H */
