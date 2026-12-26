/*
 * Copyright (c) 2026 The kido and Hikari Linux contributors
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Internal vtable separating the VirtioNPU UDS/SHM worker transport from
 * accelerator backends (CPU_SIM, HailoRT, future Apple ANE / SAKURA-II / TT).
 */
#pragma once

#include "knpu_proto.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct knpu_backend knpu_backend_t;

typedef struct {
  void *ptr;
  uint64_t byte_size;
  int dmabuf_fd; /* -1 if no dma-buf/udmabuf handle */
  uint64_t dmabuf_size;
  uint32_t flags;
} knpu_buf_view_t;

typedef struct {
  const char *backend_name;
  int32_t (*query_caps)(knpu_backend_t *b, uint64_t shm_bytes,
                        struct knpu_caps *out_caps);
  int32_t (*dma_pin)(knpu_backend_t *b, const knpu_buf_view_t *buf);
  void (*dma_unpin)(knpu_backend_t *b, const knpu_buf_view_t *buf);
  int32_t (*load_model)(knpu_backend_t *b, uint32_t model_fmt,
                        const void *model_data, size_t model_bytes,
                        void **out_model, struct knpu_model_info *out_info,
                        struct knpu_tensor_spec *out_specs,
                        uint32_t *io_spec_count);
  void (*unload_model)(knpu_backend_t *b, void *model);
  int32_t (*infer)(knpu_backend_t *b, void *model,
                   const knpu_buf_view_t *inputs, uint32_t num_inputs,
                   const knpu_buf_view_t *outputs, uint32_t num_outputs,
                   uint64_t *out_device_ns);
  /*
   * Optional pipelined async hooks (submit input frames while a separate reap
   * thread drains completed output frames for full hardware queue overlap).
   * When both are non-NULL, the worker runs a two-thread pipeline per client.
   */
  int32_t (*infer_submit)(knpu_backend_t *b, void *model,
                          const knpu_buf_view_t *inputs, uint32_t num_inputs,
                          const knpu_buf_view_t *outputs, uint32_t num_outputs,
                          uint64_t *out_submit_ns);
  int32_t (*infer_reap)(knpu_backend_t *b, void *model, uint64_t submit_ns,
                        const knpu_buf_view_t *outputs, uint32_t num_outputs,
                        uint64_t *out_device_ns);
  uint32_t pipe_depth;
  int32_t (*telemetry)(knpu_backend_t *b, struct knpu_telemetry *out_telem);
  void (*destroy)(knpu_backend_t *b);
} knpu_backend_ops_t;

struct knpu_backend {
  const knpu_backend_ops_t *ops;
  void *priv;
};

/* Always available portable deterministic backend for macOS/Linux CI. */
int32_t knpu_backend_sim_create(knpu_backend_t **out_backend);

/* Real Hailo-8/8L PCIe backend (compiled with -DKNPU_HAVE_HAILORT -lhailort). */
int32_t knpu_backend_hailort_create(knpu_backend_t **out_backend);

#ifdef __cplusplus
}
#endif
