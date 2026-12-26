/*
 * Copyright (c) 2026 The kido and Hikari Linux contributors
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Portable deterministic CPU_SIM VirtioNPU backend for macOS/Linux CI and
 * protocol verification without physical NPU hardware.
 */
#include "knpu_backend.h"
#include "knpu_shm.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct {
  struct knpu_sim_graph graph;
  uint64_t byte_size;
} sim_model_t;

typedef struct {
  uint32_t active_models;
  uint64_t infer_count;
  uint64_t infer_err_count;
  uint64_t total_dev_ns;
} sim_priv_t;

static uint32_t sim_dtype_bytes(uint32_t dtype) {
  switch (dtype) {
    case KNPU_DTYPE_UINT8:
    case KNPU_DTYPE_INT8:
    case KNPU_DTYPE_RAW:
      return 1u;
    case KNPU_DTYPE_UINT16:
    case KNPU_DTYPE_INT16:
    case KNPU_DTYPE_FP16:
    case KNPU_DTYPE_BF16:
      return 2u;
    case KNPU_DTYPE_FP32:
    case KNPU_DTYPE_INT32:
      return 4u;
    case KNPU_DTYPE_INT64:
      return 8u;
    default:
      return 0u;
  }
}

static int32_t sim_query_caps(knpu_backend_t *b, uint64_t shm_bytes,
                              struct knpu_caps *out) {
  (void)b;
  memset(out, 0, sizeof(*out));
  snprintf(out->name, sizeof(out->name), "Kido VirtioNPU CPU Simulator");
  snprintf(out->vendor, sizeof(out->vendor), "Kido");
  snprintf(out->arch, sizeof(out->arch), "CPU_SIM");
  snprintf(out->fw_version, sizeof(out->fw_version), "0.1.0-sim");
  out->backend_family = KNPU_FAM_CPU_SIM;
  long pg = sysconf(_SC_PAGESIZE);
  out->host_page_size = (pg > 0) ? (uint32_t)pg : 4096u;
  out->peak_gops_int8 = 100u;
  out->core_clock_mhz = 1000u;
  out->onboard_mem_bytes = 0u;
  out->shm_aperture_bytes = shm_bytes;
  out->max_model_bytes = 16u * 1024u * 1024u;
  out->features = KNPU_FEAT_ZERO_COPY_SHM | KNPU_FEAT_ASYNC_INFER |
                  KNPU_FEAT_COMP_PAGE | KNPU_FEAT_TELEMETRY |
                  KNPU_FEAT_DYNAMIC_SHAPE | KNPU_FEAT_MULTI_MODEL |
                  KNPU_FEAT_QUANT_INT8;
  out->model_fmt_mask = KNPU_FMT_BIT(KNPU_FMT_SIM_GRAPH);
  out->max_models = KNPU_MAX_MODELS;
  out->max_tensors = KNPU_MAX_TENSORS;
  out->max_inflight = KNPU_MAX_INFLIGHT;
  return KNPU_OK;
}

static int32_t sim_dma_pin(knpu_backend_t *b, const knpu_buf_view_t *buf) {
  (void)b;
  (void)buf;
  return KNPU_OK;
}

static void sim_dma_unpin(knpu_backend_t *b, const knpu_buf_view_t *buf) {
  (void)b;
  (void)buf;
}

static int32_t sim_load_model(knpu_backend_t *b, uint32_t model_fmt,
                              const void *model_data, size_t model_bytes,
                              void **out_model,
                              struct knpu_model_info *out_info,
                              struct knpu_tensor_spec *out_specs,
                              uint32_t *io_spec_count) {
  sim_priv_t *priv = (sim_priv_t *)b->priv;
  if (model_fmt != KNPU_FMT_SIM_GRAPH) {
    return KNPU_ERR_FORMAT;
  }
  if (!model_data || model_bytes < sizeof(struct knpu_sim_graph)) {
    return KNPU_ERR_INVAL;
  }
  struct knpu_sim_graph g;
  memcpy(&g, model_data, sizeof(g));
  if (g.magic != KNPU_SIM_MAGIC || g.elem_count == 0u ||
      g.elem_count > (16u * 1024u * 1024u)) {
    return KNPU_ERR_INVAL;
  }
  if (g.sim_op != KNPU_SIM_OP_ADD_BIAS && g.sim_op != KNPU_SIM_OP_XOR_MASK &&
      g.sim_op != KNPU_SIM_OP_AFFINE_F) {
    return KNPU_ERR_INVAL;
  }
  uint32_t elem_sz = sim_dtype_bytes(g.dtype);
  if (elem_sz == 0u) {
    return KNPU_ERR_INVAL;
  }
  if (g.sim_op == KNPU_SIM_OP_AFFINE_F && g.dtype != KNPU_DTYPE_FP32) {
    return KNPU_ERR_INVAL;
  }
  if ((g.sim_op == KNPU_SIM_OP_ADD_BIAS || g.sim_op == KNPU_SIM_OP_XOR_MASK) &&
      g.dtype != KNPU_DTYPE_UINT8) {
    return KNPU_ERR_INVAL;
  }
  if (*io_spec_count < 2u) {
    return KNPU_ERR_NOSPC;
  }

  sim_model_t *m = (sim_model_t *)calloc(1, sizeof(*m));
  if (!m) {
    return KNPU_ERR_NOMEM;
  }
  m->graph = g;
  m->byte_size = (uint64_t)g.elem_count * (uint64_t)elem_sz;

  memset(out_info, 0, sizeof(*out_info));
  snprintf(out_info->name, sizeof(out_info->name), "sim_graph_op%u", g.sim_op);
  out_info->model_fmt = KNPU_FMT_SIM_GRAPH;
  out_info->num_inputs = 1u;
  out_info->num_outputs = 1u;
  out_info->num_contexts = 1u;
  out_info->model_bytes = (uint64_t)model_bytes;
  out_info->total_in_bytes = m->byte_size;
  out_info->total_out_bytes = m->byte_size;

  memset(&out_specs[0], 0, sizeof(out_specs[0]));
  snprintf(out_specs[0].name, sizeof(out_specs[0].name), "input0");
  out_specs[0].index = 0u;
  out_specs[0].direction = KNPU_DIR_INPUT;
  out_specs[0].dtype = g.dtype;
  out_specs[0].layout = KNPU_LAY_LINEAR;
  out_specs[0].byte_size = m->byte_size;
  out_specs[0].rank = 1u;
  out_specs[0].dims[0] = g.elem_count;
  out_specs[0].quant_scale = 1.0f;

  memset(&out_specs[1], 0, sizeof(out_specs[1]));
  snprintf(out_specs[1].name, sizeof(out_specs[1].name), "output0");
  out_specs[1].index = 0u;
  out_specs[1].direction = KNPU_DIR_OUTPUT;
  out_specs[1].dtype = g.dtype;
  out_specs[1].layout = KNPU_LAY_LINEAR;
  out_specs[1].byte_size = m->byte_size;
  out_specs[1].rank = 1u;
  out_specs[1].dims[0] = g.elem_count;
  out_specs[1].quant_scale = 1.0f;

  *io_spec_count = 2u;
  __atomic_add_fetch(&priv->active_models, 1u, __ATOMIC_RELAXED);
  *out_model = m;
  return KNPU_OK;
}

static void sim_unload_model(knpu_backend_t *b, void *model) {
  sim_priv_t *priv = (sim_priv_t *)b->priv;
  if (model) {
    free(model);
    uint32_t cur = __atomic_load_n(&priv->active_models, __ATOMIC_RELAXED);
    if (cur > 0u) {
      __atomic_sub_fetch(&priv->active_models, 1u, __ATOMIC_RELAXED);
    }
  }
}

static int32_t sim_infer(knpu_backend_t *b, void *model,
                         const knpu_buf_view_t *inputs, uint32_t num_inputs,
                         const knpu_buf_view_t *outputs, uint32_t num_outputs,
                         uint64_t *out_device_ns) {
  sim_priv_t *priv = (sim_priv_t *)b->priv;
  sim_model_t *m = (sim_model_t *)model;
  if (!m || num_inputs != 1u || num_outputs != 1u) {
    __atomic_add_fetch(&priv->infer_err_count, 1u, __ATOMIC_RELAXED);
    return KNPU_ERR_SHAPE;
  }
  if (!inputs[0].ptr || !outputs[0].ptr ||
      inputs[0].byte_size < m->byte_size ||
      outputs[0].byte_size < m->byte_size) {
    __atomic_add_fetch(&priv->infer_err_count, 1u, __ATOMIC_RELAXED);
    return KNPU_ERR_SHAPE;
  }

  uint64_t t0 = knpu_now_ns();
  if (m->graph.sim_op == KNPU_SIM_OP_ADD_BIAS) {
    const uint8_t *in = (const uint8_t *)inputs[0].ptr;
    uint8_t *out = (uint8_t *)outputs[0].ptr;
    uint8_t bias = (uint8_t)(m->graph.param0 & 0xffu);
    for (uint32_t i = 0; i < m->graph.elem_count; i++) {
      out[i] = (uint8_t)(in[i] + bias);
    }
  } else if (m->graph.sim_op == KNPU_SIM_OP_XOR_MASK) {
    const uint8_t *in = (const uint8_t *)inputs[0].ptr;
    uint8_t *out = (uint8_t *)outputs[0].ptr;
    uint8_t mask = (uint8_t)(m->graph.param0 & 0xffu);
    for (uint32_t i = 0; i < m->graph.elem_count; i++) {
      out[i] = (uint8_t)(in[i] ^ mask);
    }
  } else if (m->graph.sim_op == KNPU_SIM_OP_AFFINE_F) {
    const float *in = (const float *)inputs[0].ptr;
    float *out = (float *)outputs[0].ptr;
    float s = m->graph.scale;
    float k = m->graph.bias;
    for (uint32_t i = 0; i < m->graph.elem_count; i++) {
      out[i] = in[i] * s + k;
    }
  }
  uint64_t dt = knpu_now_ns() - t0;
  __atomic_add_fetch(&priv->infer_count, 1u, __ATOMIC_RELAXED);
  __atomic_add_fetch(&priv->total_dev_ns, dt, __ATOMIC_RELAXED);
  if (out_device_ns) {
    *out_device_ns = dt;
  }
  return KNPU_OK;
}

static int32_t sim_telemetry(knpu_backend_t *b, struct knpu_telemetry *out) {
  sim_priv_t *priv = (sim_priv_t *)b->priv;
  memset(out, 0, sizeof(*out));
  out->valid_flags = KNPU_TELEM_TEMP0 | KNPU_TELEM_CLOCK | KNPU_TELEM_UTIL;
  out->temp0_mc = 35000; /* Synthetic 35.0 C */
  out->clock_mhz = 1000u;
  uint32_t active = __atomic_load_n(&priv->active_models, __ATOMIC_RELAXED);
  out->util_permille = (active > 0u) ? 50u : 0u;
  out->active_models = active;
  out->infer_count = __atomic_load_n(&priv->infer_count, __ATOMIC_RELAXED);
  out->infer_err_count =
      __atomic_load_n(&priv->infer_err_count, __ATOMIC_RELAXED);
  out->total_dev_ns = __atomic_load_n(&priv->total_dev_ns, __ATOMIC_RELAXED);
  out->timestamp_ns = knpu_now_ns();
  return KNPU_OK;
}

static void sim_destroy(knpu_backend_t *b) {
  if (!b) {
    return;
  }
  free(b->priv);
  free(b);
}

static const knpu_backend_ops_t g_sim_ops = {
    .backend_name = "sim",
    .query_caps = sim_query_caps,
    .dma_pin = sim_dma_pin,
    .dma_unpin = sim_dma_unpin,
    .load_model = sim_load_model,
    .unload_model = sim_unload_model,
    .infer = sim_infer,
    .infer_submit = NULL,
    .infer_reap = NULL,
    .pipe_depth = 1u,
    .telemetry = sim_telemetry,
    .destroy = sim_destroy,
};

int32_t knpu_backend_sim_create(knpu_backend_t **out_backend) {
  if (!out_backend) {
    return KNPU_ERR_INVAL;
  }
  knpu_backend_t *b = (knpu_backend_t *)calloc(1, sizeof(*b));
  sim_priv_t *priv = (sim_priv_t *)calloc(1, sizeof(*priv));
  if (!b || !priv) {
    free(b);
    free(priv);
    return KNPU_ERR_NOMEM;
  }
  b->ops = &g_sim_ops;
  b->priv = priv;
  *out_backend = b;
  return KNPU_OK;
}
