/*
 * Copyright (c) 2026 The kido and Hikari Linux contributors
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * SHM span allocator, sealed memfd creation, and UDS SCM_RIGHTS framing for
 * the VirtioNPU worker and client tools.
 */
#pragma once

#include "knpu_proto.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
  uint64_t offset;
  uint64_t length;
} knpu_free_span_t;

typedef struct {
  knpu_free_span_t *spans;
  size_t count;
  size_t cap;
  uint64_t total_size;
  uint64_t align_bytes;
} knpu_shm_alloc_t;

bool knpu_shm_init(knpu_shm_alloc_t *a, uint64_t total_size, uint64_t align_bytes);
void knpu_shm_destroy(knpu_shm_alloc_t *a);
bool knpu_shm_alloc(knpu_shm_alloc_t *a, uint64_t len, uint64_t *out_offset);
bool knpu_shm_reserve(knpu_shm_alloc_t *a, uint64_t offset, uint64_t len);
bool knpu_shm_free(knpu_shm_alloc_t *a, uint64_t offset, uint64_t len);
uint64_t knpu_align_up_u64(uint64_t val, uint64_t align);
bool knpu_range_within(uint64_t off, uint64_t len, uint64_t bound);

/* Creates a sealed anonymous shared memory fd of size bytes (memfd on Linux). */
int knpu_create_shm_fd(const char *name, uint64_t size_bytes);

/* Monotonic nanosecond clock helper. */
uint64_t knpu_now_ns(void);

/* UDS framing header placed before req/resp hdr + optional payload. */
struct knpu_ipc_frame {
  uint32_t hdr_len;
  uint32_t payload_len;
};

int knpu_ipc_send(int fd, const void *hdr, uint32_t hdr_len,
                  const void *payload, uint32_t payload_len, int attach_fd);
int knpu_ipc_recv(int fd, void *hdr_buf, uint32_t hdr_len,
                  void *payload_buf, uint32_t payload_cap,
                  uint32_t *out_payload_len, int *out_fd);

#ifdef __cplusplus
}
#endif
