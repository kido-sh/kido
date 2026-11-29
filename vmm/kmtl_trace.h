/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KMTL_TRACE_MAX_DISPATCHES 64u

typedef enum {
  KMTL_DISPATCH_THREADGROUPS = 0,
  KMTL_DISPATCH_THREADS = 1,
  KMTL_DISPATCH_INDIRECT = 2,
} kmtl_dispatch_mode_t;

typedef struct {
  char kernel[128];
  kmtl_dispatch_mode_t mode;
  uint64_t gx, gy, gz;
  uint64_t tx, ty, tz;
  uint64_t tg_mem_bytes;
} kmtl_trace_dispatch_t;

typedef struct {
  uint64_t cb_seq;
  uint64_t queue_id;
  uint32_t client_id;
  uint64_t host_submit_ns;
  uint64_t host_complete_ns;
  uint64_t gpu_start_ns;
  uint64_t gpu_end_ns;
  uint64_t kernel_start_ns;
  uint64_t kernel_end_ns;
  uint32_t dispatch_count;
  uint32_t blit_count;
  uint32_t render_pass_count;
  uint32_t draw_count;
  uint32_t recorded_dispatches;
  kmtl_trace_dispatch_t dispatches[KMTL_TRACE_MAX_DISPATCHES];
  bool ok;
  char error_msg[256];
} kmtl_trace_cb_t;

typedef struct kmtl_tracer kmtl_tracer_t;

/* Opens a Perfetto / Chrome Trace Event Format JSON file for GPU tracing.
 * Returns NULL on failure and writes a human-readable message to errbuf if provided. */
kmtl_tracer_t *kmtl_tracer_open(const char *path,
                                const char *device_name,
                                char *errbuf,
                                size_t errbuf_len);

/* Registers thread_name metadata for queue_id on both GPU and Host tracks (idempotent). */
void kmtl_tracer_register_queue(kmtl_tracer_t *t, uint64_t queue_id);

/* Records a shader library or compute pipeline compile span on the Host Metal Bridge track. */
void kmtl_tracer_record_compile(kmtl_tracer_t *t,
                                const char *op,
                                const char *event_name,
                                const char *kernel_name,
                                uint32_t client_id,
                                uint64_t obj_id,
                                uint64_t aux_id,
                                uint64_t size_bytes,
                                uint32_t num_macros,
                                uint64_t start_ns,
                                uint64_t end_ns,
                                bool ok,
                                const char *error_msg);

/* Records host span, GPU execution span, and connecting flow events for a command buffer. */
void kmtl_tracer_record_cb(kmtl_tracer_t *t, const kmtl_trace_cb_t *cb);

/* Flushes, writes the closing JSON array/object, closes the file, and frees the tracer. */
void kmtl_tracer_close(kmtl_tracer_t *t);

/* Returns monotonic nanoseconds in the same clock domain as MTLCommandBuffer GPUStartTime. */
uint64_t kmtl_trace_now_ns(void);

#ifdef __cplusplus
}
#endif
