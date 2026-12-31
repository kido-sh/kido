/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Portable UDS RPC wire framing, FD passing, monotonic clock, and safe
 * memory/buffer helpers for KMTL GPU workers (zero Vulkan/DRM dependencies).
 */
#ifndef KIDO_KMTL_CORE_WIRE_H
#define KIDO_KMTL_CORE_WIRE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "kmtl_proto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define KMTL_FRAME_GUEST_RPC            0u
#define KMTL_FRAME_VMM_RESET            1u
#define KMTL_FRAME_GUEST_RPC_PREFLUSHED 2u
#define KMTL_FRAME_CHECKPOINT           3u
#define KMTL_FRAME_RESTORE              4u
#define KMTL_FRAME_CHECKPOINT_FD        5u
#define KMTL_FRAME_RESTORE_FD           6u
#define KMTL_FRAME_GUEST_RPC_FD         7u
#define KMTL_FRAME_VMM_QUIESCE          8u

#define KMTL_WIRE_REQ_FRAME_HDR_LEN (1u + sizeof(struct kmtl_req_hdr) + 8u)
#define KMTL_WIRE_INIT_READ_CAP 65536u

uint64_t kmtl_monotonic_ns(void);
uint64_t kmtl_random_u64(void);

bool kmtl_read_full(int fd, void *buf, size_t n);
bool kmtl_read_full_incremental(int fd, size_t total_len, uint64_t timeout_ms, uint8_t **out_buf);
bool kmtl_drain_fd_bytes(int fd, size_t total_len, uint64_t timeout_ms);
bool kmtl_pread_full(int fd, void *buf, size_t n, uint64_t off);
bool kmtl_write_full(int fd, const void *buf, size_t n);
bool kmtl_pwrite_full(int fd, const void *buf, size_t n, uint64_t off);
bool kmtl_ftruncate_retry(int fd, off_t len);

void *kmtl_safe_grow_array(void *ptr,
                           size_t cur_cap,
                           size_t init_cap,
                           size_t elem_sz,
                           size_t *out_ncap,
                           bool zero_tail);

bool kmtl_recv_frame_header(int fd, void *buf, size_t len, int *out_fd);
bool kmtl_send_resp_frame(int fd,
                          const struct kmtl_resp_hdr *resp,
                          const void *extra,
                          size_t extra_len);
bool kmtl_send_req_frame(int fd,
                         uint8_t frame_kind,
                         const struct kmtl_req_hdr *req,
                         const void *in_buf,
                         uint32_t in_len,
                         uint32_t out_cap,
                         int pass_fd);
bool kmtl_recv_resp_frame(int fd,
                          struct kmtl_resp_hdr *out_resp,
                          uint8_t **out_extra,
                          size_t max_extra);

#ifdef __cplusplus
}
#endif

#endif /* KIDO_KMTL_CORE_WIRE_H */
