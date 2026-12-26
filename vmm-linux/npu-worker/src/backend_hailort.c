/*
 * Copyright (c) 2026 The kido and Hikari Linux contributors
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Hailo-8 / Hailo-8L PCIe backend using the HailoRT C API (<hailo/hailort.h>).
 * Supports zero-copy udmabuf DMA pinning (hailo_device_dma_map_dmabuf) and
 * multi-frame pipelined async inference via deep vstream queues.
 * Compiled in when -DKNPU_HAVE_HAILORT is set; returns KNPU_ERR_UNSUPP otherwise.
 */
#include "knpu_backend.h"
#include "knpu_shm.h"

#ifdef KNPU_HAVE_HAILORT

#include <hailo/hailort.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define KNPU_HAILO_PIPE_DEPTH 8u

typedef struct hailort_model {
  hailo_hef hef;
  hailo_configured_network_group ng;
  hailo_input_vstream in_vstreams[KNPU_MAX_MODEL_IO];
  hailo_output_vstream out_vstreams[KNPU_MAX_MODEL_IO];
  size_t in_frame_sizes[KNPU_MAX_MODEL_IO];
  size_t out_frame_sizes[KNPU_MAX_MODEL_IO];
  uint32_t num_inputs;
  uint32_t num_outputs;
} hailort_model_t;

typedef struct {
  hailo_device device;
  hailo_device_identity_t identity;
  hailo_extended_device_information_t ext_info;
  hailo_activated_network_group activated_ng;
  hailort_model_t *active_model;
  uint32_t active_models;
  uint64_t infer_count;
  uint64_t infer_err_count;
  uint64_t total_dev_ns;
} hailort_priv_t;

static uint32_t map_hailo_dtype(hailo_format_type_t t) {
  switch (t) {
    case HAILO_FORMAT_TYPE_UINT8:
      return KNPU_DTYPE_UINT8;
    case HAILO_FORMAT_TYPE_UINT16:
      return KNPU_DTYPE_UINT16;
    case HAILO_FORMAT_TYPE_FLOAT32:
      return KNPU_DTYPE_FP32;
    default:
      return KNPU_DTYPE_RAW;
  }
}

static uint32_t map_hailo_layout(hailo_format_order_t ord) {
  switch (ord) {
    case HAILO_FORMAT_ORDER_NHWC:
      return KNPU_LAY_NHWC;
    case HAILO_FORMAT_ORDER_NCHW:
      return KNPU_LAY_NCHW;
    case HAILO_FORMAT_ORDER_NC:
      return KNPU_LAY_NC;
    case HAILO_FORMAT_ORDER_FCR:
    case HAILO_FORMAT_ORDER_F8CR:
      return KNPU_LAY_FCR;
    case HAILO_FORMAT_ORDER_HAILO_NMS:
    case HAILO_FORMAT_ORDER_HAILO_NMS_ON_CHIP:
    case HAILO_FORMAT_ORDER_HAILO_NMS_BY_CLASS:
    case HAILO_FORMAT_ORDER_HAILO_NMS_BY_SCORE:
    case HAILO_FORMAT_ORDER_HAILO_NMS_WITH_BYTE_MASK:
      return KNPU_LAY_HAILO_NMS;
    default:
      return KNPU_LAY_ANY;
  }
}

static bool is_hailo_nms_order(hailo_format_order_t ord) {
  return ord == HAILO_FORMAT_ORDER_HAILO_NMS ||
         ord == HAILO_FORMAT_ORDER_HAILO_NMS_ON_CHIP ||
         ord == HAILO_FORMAT_ORDER_HAILO_NMS_BY_CLASS ||
         ord == HAILO_FORMAT_ORDER_HAILO_NMS_BY_SCORE ||
         ord == HAILO_FORMAT_ORDER_HAILO_NMS_WITH_BYTE_MASK;
}

static hailo_dma_buffer_direction_t map_dma_dir(uint32_t flags) {
  bool h2d = (flags & KNPU_TBUF_DIR_H2D) != 0u;
  bool d2h = (flags & KNPU_TBUF_DIR_D2H) != 0u;
  if (h2d && !d2h) {
    return HAILO_DMA_BUFFER_DIRECTION_H2D;
  }
  if (d2h && !h2d) {
    return HAILO_DMA_BUFFER_DIRECTION_D2H;
  }
  return HAILO_DMA_BUFFER_DIRECTION_BOTH;
}

static void fill_tensor_spec(struct knpu_tensor_spec *dst, uint32_t idx,
                             uint32_t dir, const hailo_vstream_info_t *vi,
                             size_t frame_size) {
  memset(dst, 0, sizeof(*dst));
  snprintf(dst->name, sizeof(dst->name), "%.*s",
           (int)(sizeof(dst->name) - 1u), vi->name);
  dst->index = idx;
  dst->direction = dir;
  dst->dtype = map_hailo_dtype(vi->format.type);
  dst->layout = map_hailo_layout(vi->format.order);
  dst->byte_size = (uint64_t)frame_size;
  if (is_hailo_nms_order(vi->format.order)) {
    dst->rank = 2u;
    dst->dims[0] = vi->nms_shape.number_of_classes;
    dst->dims[1] = vi->nms_shape.max_bboxes_per_class;
  } else if (vi->format.order == HAILO_FORMAT_ORDER_NC) {
    dst->rank = 1u;
    dst->dims[0] = vi->shape.features;
  } else {
    dst->rank = 3u;
    dst->dims[0] = vi->shape.height;
    dst->dims[1] = vi->shape.width;
    dst->dims[2] = vi->shape.features;
  }
  dst->quant_scale = vi->quant_info.qp_scale;
  dst->quant_zp = vi->quant_info.qp_zp;
}

static int32_t hailort_query_caps(knpu_backend_t *b, uint64_t shm_bytes,
                                  struct knpu_caps *out) {
  hailort_priv_t *priv = (hailort_priv_t *)b->priv;
  memset(out, 0, sizeof(*out));

  size_t prod_len = priv->identity.product_name_length;
  if (prod_len > 0u && prod_len <= sizeof(priv->identity.product_name)) {
    snprintf(out->name, sizeof(out->name), "%.*s", (int)prod_len,
             priv->identity.product_name);
  } else {
    snprintf(out->name, sizeof(out->name), "Hailo-8 AI Processor");
  }
  snprintf(out->vendor, sizeof(out->vendor), "Hailo");
  snprintf(out->fw_version, sizeof(out->fw_version), "%u.%u.%u",
           priv->identity.fw_version.major, priv->identity.fw_version.minor,
           priv->identity.fw_version.revision);

  switch (priv->identity.device_architecture) {
    case HAILO_ARCH_HAILO8L:
      snprintf(out->arch, sizeof(out->arch), "HAILO8L");
      out->backend_family = KNPU_FAM_HAILO8;
      out->peak_gops_int8 = 13000u; /* 13 TOPS INT8 */
      break;
    case HAILO_ARCH_HAILO8:
    case HAILO_ARCH_HAILO8_A0:
      snprintf(out->arch, sizeof(out->arch), "HAILO8");
      out->backend_family = KNPU_FAM_HAILO8;
      out->peak_gops_int8 = 26000u; /* 26 TOPS INT8 */
      break;
    case HAILO_ARCH_HAILO10H:
      snprintf(out->arch, sizeof(out->arch), "HAILO10H");
      out->backend_family = KNPU_FAM_HAILO10;
      out->peak_gops_int8 = 40000u;
      break;
    default:
      snprintf(out->arch, sizeof(out->arch), "HAILO_UNK");
      out->backend_family = KNPU_FAM_HAILO8;
      out->peak_gops_int8 = 13000u;
      break;
  }

  long pg = sysconf(_SC_PAGESIZE);
  out->host_page_size = (pg > 0) ? (uint32_t)pg : 4096u;
  out->core_clock_mhz =
      priv->ext_info.neural_network_core_clock_rate / 1000000u;
  out->onboard_mem_bytes = 0u; /* Hailo-8/8L uses on-chip SRAM only */
  out->shm_aperture_bytes = shm_bytes;
  out->max_model_bytes = 128u * 1024u * 1024u;
  /*
   * Honest capability reporting: Hailo-8/8L is a fixed-function precompiled
   * dataflow accelerator (.hef). It does NOT advertise ONLINE_COMPILE,
   * DYNAMIC_SHAPE, or LLM_KV_CACHE.
   */
  out->features = KNPU_FEAT_ZERO_COPY_SHM | KNPU_FEAT_DMABUF |
                  KNPU_FEAT_ASYNC_INFER | KNPU_FEAT_COMP_PAGE |
                  KNPU_FEAT_TELEMETRY | KNPU_FEAT_MULTI_MODEL |
                  KNPU_FEAT_QUANT_INT8;
  out->model_fmt_mask = KNPU_FMT_BIT(KNPU_FMT_HAILO_HEF);
  out->max_models = 16u;
  out->max_tensors = KNPU_MAX_TENSORS;
  out->max_inflight = KNPU_MAX_INFLIGHT;
  return KNPU_OK;
}

static int32_t hailort_dma_pin(knpu_backend_t *b, const knpu_buf_view_t *buf) {
  hailort_priv_t *priv = (hailort_priv_t *)b->priv;
  if (!buf || buf->byte_size == 0u) {
    return KNPU_ERR_INVAL;
  }
  hailo_dma_buffer_direction_t dir = map_dma_dir(buf->flags);
  hailo_status st = HAILO_SUCCESS;
  if (buf->dmabuf_fd >= 0) {
    /*
     * Prefer Linux dma-buf / udmabuf mapping: zero-copy straight from the
     * sealed BAR4 memfd and avoids hailo_pci find_vma() warnings on Linux 6.18+.
     */
    size_t map_sz = (buf->dmabuf_size > 0u) ? (size_t)buf->dmabuf_size
                                            : (size_t)buf->byte_size;
    st = hailo_device_dma_map_dmabuf(priv->device, buf->dmabuf_fd, map_sz, dir);
  } else if ((buf->flags & KNPU_TBUF_DMA_PIN) != 0u && buf->ptr != NULL) {
    st = hailo_device_dma_map_buffer(priv->device, buf->ptr,
                                     (size_t)buf->byte_size, dir);
  }
  if (st != HAILO_SUCCESS) {
    fprintf(stderr, "knpu-hailort: dma_pin failed (status=%d, size=%llu)\n",
            (int)st, (unsigned long long)buf->byte_size);
    return KNPU_ERR_IO;
  }
  return KNPU_OK;
}

static void hailort_dma_unpin(knpu_backend_t *b, const knpu_buf_view_t *buf) {
  hailort_priv_t *priv = (hailort_priv_t *)b->priv;
  if (!buf || buf->byte_size == 0u) {
    return;
  }
  hailo_dma_buffer_direction_t dir = map_dma_dir(buf->flags);
  if (buf->dmabuf_fd >= 0) {
    size_t map_sz = (buf->dmabuf_size > 0u) ? (size_t)buf->dmabuf_size
                                            : (size_t)buf->byte_size;
    (void)hailo_device_dma_unmap_dmabuf(priv->device, buf->dmabuf_fd, map_sz,
                                        dir);
  } else if ((buf->flags & KNPU_TBUF_DMA_PIN) != 0u && buf->ptr != NULL) {
    (void)hailo_device_dma_unmap_buffer(priv->device, buf->ptr,
                                        (size_t)buf->byte_size, dir);
  }
}

static int32_t hailort_activate(hailort_priv_t *priv, hailort_model_t *m) {
  if (priv->active_model == m && priv->activated_ng != NULL) {
    return KNPU_OK;
  }
  if (priv->activated_ng != NULL) {
    (void)hailo_deactivate_network_group(priv->activated_ng);
    priv->activated_ng = NULL;
    priv->active_model = NULL;
  }
  hailo_status st =
      hailo_activate_network_group(m->ng, NULL, &priv->activated_ng);
  if (st != HAILO_SUCCESS) {
    fprintf(stderr, "knpu-hailort: hailo_activate_network_group failed (%d)\n",
            (int)st);
    return KNPU_ERR_DEVICE;
  }
  priv->active_model = m;
  return KNPU_OK;
}

static int32_t hailort_load_model(knpu_backend_t *b, uint32_t model_fmt,
                                  const void *model_data, size_t model_bytes,
                                  void **out_model,
                                  struct knpu_model_info *out_info,
                                  struct knpu_tensor_spec *out_specs,
                                  uint32_t *io_spec_count) {
  hailort_priv_t *priv = (hailort_priv_t *)b->priv;
  if (model_fmt != KNPU_FMT_HAILO_HEF) {
    return KNPU_ERR_FORMAT;
  }
  if (!model_data || model_bytes == 0u) {
    return KNPU_ERR_INVAL;
  }

  hailort_model_t *m = (hailort_model_t *)calloc(1, sizeof(*m));
  if (!m) {
    return KNPU_ERR_NOMEM;
  }

  hailo_status st = hailo_create_hef_buffer(&m->hef, model_data, model_bytes);
  if (st != HAILO_SUCCESS) {
    fprintf(stderr, "knpu-hailort: hailo_create_hef_buffer failed (%d)\n",
            (int)st);
    free(m);
    return KNPU_ERR_COMPILE;
  }

  hailo_network_group_info_t ng_infos[4];
  size_t ng_info_count = 4u;
  memset(ng_infos, 0, sizeof(ng_infos));
  (void)hailo_get_network_groups_infos(m->hef, ng_infos, &ng_info_count);

  hailo_configure_params_t cfg_params;
  memset(&cfg_params, 0, sizeof(cfg_params));
  st = hailo_init_configure_params_by_device(m->hef, priv->device, &cfg_params);
  if (st != HAILO_SUCCESS) {
    fprintf(stderr, "knpu-hailort: init_configure_params failed (%d)\n",
            (int)st);
    (void)hailo_release_hef(m->hef);
    free(m);
    return KNPU_ERR_DEVICE;
  }

  size_t ng_count = 1u;
  st = hailo_configure_device(priv->device, m->hef, &cfg_params, &m->ng,
                              &ng_count);
  if (st != HAILO_SUCCESS || ng_count == 0u) {
    fprintf(stderr, "knpu-hailort: hailo_configure_device failed (%d)\n",
            (int)st);
    (void)hailo_release_hef(m->hef);
    free(m);
    return KNPU_ERR_DEVICE;
  }

  hailo_input_vstream_params_by_name_t in_params[KNPU_MAX_MODEL_IO];
  hailo_output_vstream_params_by_name_t out_params[KNPU_MAX_MODEL_IO];
  size_t in_count = KNPU_MAX_MODEL_IO;
  size_t out_count = KNPU_MAX_MODEL_IO;

  st = hailo_make_input_vstream_params(m->ng, false, HAILO_FORMAT_TYPE_AUTO,
                                       in_params, &in_count);
  if (st != HAILO_SUCCESS) {
    fprintf(stderr, "knpu-hailort: make_input_vstream_params failed (%d)\n",
            (int)st);
    (void)hailo_release_hef(m->hef);
    free(m);
    return KNPU_ERR_DEVICE;
  }
  st = hailo_make_output_vstream_params(m->ng, false, HAILO_FORMAT_TYPE_AUTO,
                                        out_params, &out_count);
  if (st != HAILO_SUCCESS) {
    fprintf(stderr, "knpu-hailort: make_output_vstream_params failed (%d)\n",
            (int)st);
    (void)hailo_release_hef(m->hef);
    free(m);
    return KNPU_ERR_DEVICE;
  }

  if (in_count + out_count > *io_spec_count) {
    (void)hailo_release_hef(m->hef);
    free(m);
    return KNPU_ERR_NOSPC;
  }

  /* Deepen vstream pipeline queues for full multi-frame H2D/NPU/D2H overlap. */
  for (size_t i = 0; i < in_count; i++) {
    if (in_params[i].params.queue_size < KNPU_HAILO_PIPE_DEPTH) {
      in_params[i].params.queue_size = KNPU_HAILO_PIPE_DEPTH;
    }
  }
  for (size_t j = 0; j < out_count; j++) {
    if (out_params[j].params.queue_size < KNPU_HAILO_PIPE_DEPTH) {
      out_params[j].params.queue_size = KNPU_HAILO_PIPE_DEPTH;
    }
  }

  st = hailo_create_input_vstreams(m->ng, in_params, in_count, m->in_vstreams);
  if (st != HAILO_SUCCESS) {
    fprintf(stderr, "knpu-hailort: create_input_vstreams failed (%d)\n",
            (int)st);
    (void)hailo_release_hef(m->hef);
    free(m);
    return KNPU_ERR_DEVICE;
  }
  m->num_inputs = (uint32_t)in_count;

  st = hailo_create_output_vstreams(m->ng, out_params, out_count,
                                    m->out_vstreams);
  if (st != HAILO_SUCCESS) {
    fprintf(stderr, "knpu-hailort: create_output_vstreams failed (%d)\n",
            (int)st);
    (void)hailo_release_input_vstreams(m->in_vstreams, m->num_inputs);
    (void)hailo_release_hef(m->hef);
    free(m);
    return KNPU_ERR_DEVICE;
  }
  m->num_outputs = (uint32_t)out_count;

  uint64_t total_in = 0u;
  uint64_t total_out = 0u;
  uint32_t spec_idx = 0u;

  for (uint32_t i = 0; i < m->num_inputs; i++) {
    hailo_vstream_info_t vi;
    memset(&vi, 0, sizeof(vi));
    (void)hailo_get_input_vstream_info(m->in_vstreams[i], &vi);
    (void)hailo_get_input_vstream_frame_size(m->in_vstreams[i],
                                             &m->in_frame_sizes[i]);
    total_in += (uint64_t)m->in_frame_sizes[i];
    fill_tensor_spec(&out_specs[spec_idx++], i, KNPU_DIR_INPUT, &vi,
                     m->in_frame_sizes[i]);
  }
  for (uint32_t j = 0; j < m->num_outputs; j++) {
    hailo_vstream_info_t vi;
    memset(&vi, 0, sizeof(vi));
    (void)hailo_get_output_vstream_info(m->out_vstreams[j], &vi);
    (void)hailo_get_output_vstream_frame_size(m->out_vstreams[j],
                                              &m->out_frame_sizes[j]);
    total_out += (uint64_t)m->out_frame_sizes[j];
    fill_tensor_spec(&out_specs[spec_idx++], j, KNPU_DIR_OUTPUT, &vi,
                     m->out_frame_sizes[j]);
  }

  int32_t act_rc = hailort_activate(priv, m);
  if (act_rc != KNPU_OK) {
    (void)hailo_release_output_vstreams(m->out_vstreams, m->num_outputs);
    (void)hailo_release_input_vstreams(m->in_vstreams, m->num_inputs);
    (void)hailo_release_hef(m->hef);
    free(m);
    return act_rc;
  }

  memset(out_info, 0, sizeof(*out_info));
  if (ng_info_count > 0u && ng_infos[0].name[0] != '\0') {
    snprintf(out_info->name, sizeof(out_info->name), "%.*s",
             (int)(sizeof(out_info->name) - 1u), ng_infos[0].name);
  } else {
    snprintf(out_info->name, sizeof(out_info->name), "hailo_hef");
  }
  out_info->model_fmt = KNPU_FMT_HAILO_HEF;
  out_info->num_inputs = m->num_inputs;
  out_info->num_outputs = m->num_outputs;
  out_info->num_contexts = (ng_info_count > 0u && ng_infos[0].is_multi_context)
                               ? 2u
                               : 1u;
  out_info->model_bytes = (uint64_t)model_bytes;
  out_info->total_in_bytes = total_in;
  out_info->total_out_bytes = total_out;

  *io_spec_count = spec_idx;
  __atomic_add_fetch(&priv->active_models, 1u, __ATOMIC_RELAXED);
  *out_model = m;
  return KNPU_OK;
}

static void hailort_unload_model(knpu_backend_t *b, void *model) {
  hailort_priv_t *priv = (hailort_priv_t *)b->priv;
  hailort_model_t *m = (hailort_model_t *)model;
  if (!m) {
    return;
  }
  if (priv->active_model == m && priv->activated_ng != NULL) {
    (void)hailo_deactivate_network_group(priv->activated_ng);
    priv->activated_ng = NULL;
    priv->active_model = NULL;
  }
  if (m->num_outputs > 0u) {
    (void)hailo_release_output_vstreams(m->out_vstreams, m->num_outputs);
  }
  if (m->num_inputs > 0u) {
    (void)hailo_release_input_vstreams(m->in_vstreams, m->num_inputs);
  }
  if (m->hef != NULL) {
    (void)hailo_release_hef(m->hef);
  }
  uint32_t cur = __atomic_load_n(&priv->active_models, __ATOMIC_RELAXED);
  if (cur > 0u) {
    __atomic_sub_fetch(&priv->active_models, 1u, __ATOMIC_RELAXED);
  }
  free(m);
}

static int32_t hailort_validate_io(hailort_priv_t *priv, hailort_model_t *m,
                                   const knpu_buf_view_t *inputs,
                                   uint32_t num_inputs,
                                   const knpu_buf_view_t *outputs,
                                   uint32_t num_outputs) {
  if (!m || num_inputs != m->num_inputs || num_outputs != m->num_outputs) {
    __atomic_add_fetch(&priv->infer_err_count, 1u, __ATOMIC_RELAXED);
    return KNPU_ERR_SHAPE;
  }
  for (uint32_t i = 0; i < num_inputs; i++) {
    if (!inputs[i].ptr || inputs[i].byte_size < m->in_frame_sizes[i]) {
      __atomic_add_fetch(&priv->infer_err_count, 1u, __ATOMIC_RELAXED);
      return KNPU_ERR_SHAPE;
    }
  }
  for (uint32_t j = 0; j < num_outputs; j++) {
    if (!outputs[j].ptr || outputs[j].byte_size < m->out_frame_sizes[j]) {
      __atomic_add_fetch(&priv->infer_err_count, 1u, __ATOMIC_RELAXED);
      return KNPU_ERR_SHAPE;
    }
  }
  return KNPU_OK;
}

static int32_t hailort_infer_submit(knpu_backend_t *b, void *model,
                                    const knpu_buf_view_t *inputs,
                                    uint32_t num_inputs,
                                    const knpu_buf_view_t *outputs,
                                    uint32_t num_outputs,
                                    uint64_t *out_submit_ns) {
  hailort_priv_t *priv = (hailort_priv_t *)b->priv;
  hailort_model_t *m = (hailort_model_t *)model;
  int32_t vrc =
      hailort_validate_io(priv, m, inputs, num_inputs, outputs, num_outputs);
  if (vrc != KNPU_OK) {
    return vrc;
  }
  int32_t act_rc = hailort_activate(priv, m);
  if (act_rc != KNPU_OK) {
    __atomic_add_fetch(&priv->infer_err_count, 1u, __ATOMIC_RELAXED);
    return act_rc;
  }
  uint64_t t0 = knpu_now_ns();
  for (uint32_t i = 0; i < num_inputs; i++) {
    hailo_status st = hailo_vstream_write_raw_buffer(
        m->in_vstreams[i], inputs[i].ptr, m->in_frame_sizes[i]);
    if (st != HAILO_SUCCESS) {
      fprintf(stderr, "knpu-hailort: vstream write[%u] failed (%d)\n", i,
              (int)st);
      __atomic_add_fetch(&priv->infer_err_count, 1u, __ATOMIC_RELAXED);
      return KNPU_ERR_IO;
    }
  }
  if (out_submit_ns) {
    *out_submit_ns = t0;
  }
  return KNPU_OK;
}

static int32_t hailort_infer_reap(knpu_backend_t *b, void *model,
                                  uint64_t submit_ns,
                                  const knpu_buf_view_t *outputs,
                                  uint32_t num_outputs,
                                  uint64_t *out_device_ns) {
  hailort_priv_t *priv = (hailort_priv_t *)b->priv;
  hailort_model_t *m = (hailort_model_t *)model;
  if (!m || num_outputs != m->num_outputs) {
    __atomic_add_fetch(&priv->infer_err_count, 1u, __ATOMIC_RELAXED);
    return KNPU_ERR_SHAPE;
  }
  for (uint32_t j = 0; j < num_outputs; j++) {
    hailo_status st = hailo_vstream_read_raw_buffer(
        m->out_vstreams[j], outputs[j].ptr, m->out_frame_sizes[j]);
    if (st != HAILO_SUCCESS) {
      fprintf(stderr, "knpu-hailort: vstream read[%u] failed (%d)\n", j,
              (int)st);
      __atomic_add_fetch(&priv->infer_err_count, 1u, __ATOMIC_RELAXED);
      return KNPU_ERR_IO;
    }
  }
  uint64_t now = knpu_now_ns();
  uint64_t dt = (now >= submit_ns) ? (now - submit_ns) : 0u;
  __atomic_add_fetch(&priv->infer_count, 1u, __ATOMIC_RELAXED);
  __atomic_add_fetch(&priv->total_dev_ns, dt, __ATOMIC_RELAXED);
  if (out_device_ns) {
    *out_device_ns = dt;
  }
  return KNPU_OK;
}

static int32_t hailort_infer(knpu_backend_t *b, void *model,
                             const knpu_buf_view_t *inputs, uint32_t num_inputs,
                             const knpu_buf_view_t *outputs,
                             uint32_t num_outputs, uint64_t *out_device_ns) {
  uint64_t submit_ns = 0u;
  int32_t rc = hailort_infer_submit(b, model, inputs, num_inputs, outputs,
                                    num_outputs, &submit_ns);
  if (rc != KNPU_OK) {
    return rc;
  }
  return hailort_infer_reap(b, model, submit_ns, outputs, num_outputs,
                            out_device_ns);
}

static int32_t hailort_telemetry(knpu_backend_t *b,
                                 struct knpu_telemetry *out) {
  hailort_priv_t *priv = (hailort_priv_t *)b->priv;
  memset(out, 0, sizeof(*out));
  hailo_chip_temperature_info_t temp;
  memset(&temp, 0, sizeof(temp));
  if (hailo_get_chip_temperature(priv->device, &temp) == HAILO_SUCCESS) {
    out->valid_flags |= (KNPU_TELEM_TEMP0 | KNPU_TELEM_TEMP1);
    out->temp0_mc = (int32_t)(temp.ts0_temperature * 1000.0f);
    out->temp1_mc = (int32_t)(temp.ts1_temperature * 1000.0f);
  }
  out->valid_flags |= KNPU_TELEM_CLOCK;
  out->clock_mhz = priv->ext_info.neural_network_core_clock_rate / 1000000u;
  out->active_models = __atomic_load_n(&priv->active_models, __ATOMIC_RELAXED);
  out->infer_count = __atomic_load_n(&priv->infer_count, __ATOMIC_RELAXED);
  out->infer_err_count =
      __atomic_load_n(&priv->infer_err_count, __ATOMIC_RELAXED);
  out->total_dev_ns = __atomic_load_n(&priv->total_dev_ns, __ATOMIC_RELAXED);
  out->timestamp_ns = knpu_now_ns();
  return KNPU_OK;
}

static void hailort_destroy(knpu_backend_t *b) {
  if (!b) {
    return;
  }
  hailort_priv_t *priv = (hailort_priv_t *)b->priv;
  if (priv) {
    if (priv->activated_ng != NULL) {
      (void)hailo_deactivate_network_group(priv->activated_ng);
    }
    if (priv->device != NULL) {
      (void)hailo_release_device(priv->device);
    }
    free(priv);
  }
  free(b);
}

static const knpu_backend_ops_t g_hailort_ops = {
    .backend_name = "hailort",
    .query_caps = hailort_query_caps,
    .dma_pin = hailort_dma_pin,
    .dma_unpin = hailort_dma_unpin,
    .load_model = hailort_load_model,
    .unload_model = hailort_unload_model,
    .infer = hailort_infer,
    .infer_submit = hailort_infer_submit,
    .infer_reap = hailort_infer_reap,
    .pipe_depth = KNPU_HAILO_PIPE_DEPTH,
    .telemetry = hailort_telemetry,
    .destroy = hailort_destroy,
};

int32_t knpu_backend_hailort_create(knpu_backend_t **out_backend) {
  if (!out_backend) {
    return KNPU_ERR_INVAL;
  }
  hailo_pcie_device_info_t infos[4];
  size_t count = 0u;
  hailo_status st = hailo_scan_pcie_devices(infos, 4u, &count);
  if (st != HAILO_SUCCESS || count == 0u) {
    return KNPU_ERR_NOENT;
  }

  knpu_backend_t *b = (knpu_backend_t *)calloc(1, sizeof(*b));
  hailort_priv_t *priv = (hailort_priv_t *)calloc(1, sizeof(*priv));
  if (!b || !priv) {
    free(b);
    free(priv);
    return KNPU_ERR_NOMEM;
  }

  st = hailo_create_pcie_device(&infos[0], &priv->device);
  if (st != HAILO_SUCCESS) {
    free(b);
    free(priv);
    return KNPU_ERR_DEVICE;
  }
  st = hailo_identify(priv->device, &priv->identity);
  if (st != HAILO_SUCCESS) {
    (void)hailo_release_device(priv->device);
    free(b);
    free(priv);
    return KNPU_ERR_DEVICE;
  }
  (void)hailo_get_extended_device_information(priv->device, &priv->ext_info);

  b->ops = &g_hailort_ops;
  b->priv = priv;
  *out_backend = b;
  return KNPU_OK;
}

#else /* !KNPU_HAVE_HAILORT */

int32_t knpu_backend_hailort_create(knpu_backend_t **out_backend) {
  (void)out_backend;
  return KNPU_ERR_UNSUPP;
}

#endif /* KNPU_HAVE_HAILORT */
