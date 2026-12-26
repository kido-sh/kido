/*
 * Copyright (c) 2026 The kido and Hikari Linux contributors
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Clean-room, vendor-agnostic VirtioNPU wire and IPC protocol.
 *
 * Architectural boundary:
 *   - VirtioMetal handles SIMT GPU compute and graphics shaders.
 *   - VirtioNPU handles graph/tensor accelerators via explicit capability bits
 *     and model format tags:
 *       * Static dataflow NPUs (e.g. Hailo-8/8L/10H) execute precompiled
 *         artifacts (KNPU_FMT_HAILO_HEF) without KNPU_FEAT_ONLINE_COMPILE.
 *       * Programmable / LLM NPUs (e.g. EdgeCortix SAKURA-II, Tenstorrent
 *         Wormhole/Blackhole, Apple ANE) advertise KNPU_FEAT_DYNAMIC_SHAPE,
 *         KNPU_FEAT_ONLINE_COMPILE, and/or KNPU_FEAT_LLM_KV_CACHE alongside
 *         KNPU_FMT_ONNX, KNPU_FMT_COREML_MIL, KNPU_FMT_STABLEHLO, or
 *         KNPU_FMT_TTNN.
 */
#pragma once

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- VirtIO / PCI Identity & Protocol Constants (names <= 24 chars) ---- */

#define KNPU_VIRTIO_DEV_ID   0x51u
#define KNPU_PCI_VENDOR_ID   0x1af4u
#define KNPU_PCI_DEVICE_ID   (0x1040u + KNPU_VIRTIO_DEV_ID)
#define KNPU_PCI_CLASS_ID    0x12u /* Processing Accelerators */
#define KNPU_PCI_SUBCLASS_ID 0x00u

#define KNPU_MAGIC           0x4B4E5055u /* "KNPU" */
#define KNPU_PROTO_VERSION   1u
#define KNPU_SHM_REGION_ID   0u
#define KNPU_SHM_OFFSET_NONE UINT64_MAX

#define KNPU_DEV_CFG_V1_LEN  64u
#define KNPU_DEV_CFG_LEN     80u
#define KNPU_COMP_SLOT_SIZE  64u

#define KNPU_NAME_LEN        64u
#define KNPU_SHORT_NAME_LEN  32u
#define KNPU_MAX_TENSOR_DIMS 8u
#define KNPU_MAX_MODEL_IO    32u
#define KNPU_MAX_TENSORS     4096u
#define KNPU_MAX_MODELS      256u
#define KNPU_MAX_INFLIGHT    64u
#define KNPU_MAX_IN_PAYLOAD  (256u * 1024u * 1024u)
#define KNPU_MAX_OUT_PAYLOAD (8u * 1024u * 1024u)

/* ---- Capability Feature Flags (64-bit bitmask) ---- */

#define KNPU_FEAT_ZERO_COPY_SHM  (1ULL << 0)
#define KNPU_FEAT_DMABUF         (1ULL << 1)
#define KNPU_FEAT_ASYNC_INFER    (1ULL << 2)
#define KNPU_FEAT_COMP_PAGE      (1ULL << 3)
#define KNPU_FEAT_TELEMETRY      (1ULL << 4)
#define KNPU_FEAT_DYNAMIC_SHAPE  (1ULL << 5)
#define KNPU_FEAT_ONLINE_COMPILE (1ULL << 6)
#define KNPU_FEAT_LLM_KV_CACHE   (1ULL << 7)
#define KNPU_FEAT_MULTI_MODEL    (1ULL << 8)
#define KNPU_FEAT_QUANT_INT8     (1ULL << 9)
#define KNPU_FEAT_FP16_BF16      (1ULL << 10)

/* ---- Backend Family Enum (append-only) ---- */

enum knpu_backend_family {
  KNPU_FAM_UNKNOWN     = 0,
  KNPU_FAM_CPU_SIM     = 1,
  KNPU_FAM_HAILO8      = 2,
  KNPU_FAM_HAILO10     = 3,
  KNPU_FAM_SAKURA2     = 4,
  KNPU_FAM_TENSTORRENT = 5,
  KNPU_FAM_APPLE_ANE   = 6,
  KNPU_FAM_CORAL_TPU   = 7,
  KNPU_FAM_ONNX_RT     = 8,
};

/* ---- Model Artifact Format Tags (append-only) ---- */

enum knpu_model_fmt {
  KNPU_FMT_NONE       = 0,
  KNPU_FMT_SIM_GRAPH  = 1,
  KNPU_FMT_HAILO_HEF  = 2,
  KNPU_FMT_ONNX       = 3,
  KNPU_FMT_COREML_MIL = 4,
  KNPU_FMT_STABLEHLO  = 5,
  KNPU_FMT_TTNN       = 6,
  KNPU_FMT_MERA       = 7,
  KNPU_FMT_TFLITE     = 8,
};

#define KNPU_FMT_BIT(fmt) (1ULL << (uint32_t)(fmt))

/* ---- Core Opcodes (append-only) ---- */

enum knpu_opcode {
  KNPU_OP_QUERY_CAPS    = 1,
  KNPU_OP_CLIENT_OPEN   = 2,
  KNPU_OP_CLIENT_CLOSE  = 3,
  KNPU_OP_GET_COMP_PAGE = 4,

  KNPU_OP_ALLOC_TENSOR  = 10,
  KNPU_OP_FREE_TENSOR   = 11,

  KNPU_OP_LOAD_MODEL    = 20,
  KNPU_OP_UNLOAD_MODEL  = 21,
  KNPU_OP_GET_MODEL_IO  = 22,

  KNPU_OP_INFER         = 30,
  KNPU_OP_WAIT_FENCE    = 31,

  KNPU_OP_TELEMETRY     = 40,
};

/* ---- Status Codes (POSIX-aligned + NPU-specific negative codes) ---- */

enum knpu_status {
  KNPU_OK          = 0,
  KNPU_ERR_PERM    = -1,
  KNPU_ERR_NOENT   = -2,
  KNPU_ERR_IO      = -5,
  KNPU_ERR_NOMEM   = -12,
  KNPU_ERR_BUSY    = -16,
  KNPU_ERR_INVAL   = -22,
  KNPU_ERR_NOSPC   = -28,
  KNPU_ERR_UNSUPP  = -95,
  KNPU_ERR_TIMEOUT = -110,
  KNPU_ERR_FORMAT  = -200,
  KNPU_ERR_COMPILE = -201,
  KNPU_ERR_DEVICE  = -202,
  KNPU_ERR_HANDLE  = -203,
  KNPU_ERR_SHAPE   = -204,
};

/* ---- Tensor Data Types, Layouts, and Flags ---- */

enum knpu_dtype {
  KNPU_DTYPE_RAW    = 0,
  KNPU_DTYPE_UINT8  = 1,
  KNPU_DTYPE_INT8   = 2,
  KNPU_DTYPE_UINT16 = 3,
  KNPU_DTYPE_INT16  = 4,
  KNPU_DTYPE_FP16   = 5,
  KNPU_DTYPE_BF16   = 6,
  KNPU_DTYPE_FP32   = 7,
  KNPU_DTYPE_INT32  = 8,
  KNPU_DTYPE_INT64  = 9,
};

enum knpu_layout {
  KNPU_LAY_ANY       = 0,
  KNPU_LAY_LINEAR    = 1,
  KNPU_LAY_NHWC      = 2,
  KNPU_LAY_NCHW      = 3,
  KNPU_LAY_NC        = 4,
  KNPU_LAY_FCR       = 5,
  KNPU_LAY_HAILO_NMS = 6,
};

enum knpu_io_dir {
  KNPU_DIR_INPUT  = 0,
  KNPU_DIR_OUTPUT = 1,
};

/* Internal VMM-to-worker bootstrap flag on KNPU_OP_CLIENT_OPEN arg1. */
#define KNPU_OPEN_ATTACH_SHM (1ULL << 0)

#define KNPU_TBUF_SHM     0u
#define KNPU_TBUF_DMABUF  (1u << 0)
#define KNPU_TBUF_DIR_H2D (1u << 1)
#define KNPU_TBUF_DIR_D2H (1u << 2)
#define KNPU_TBUF_DMA_PIN (1u << 3)

#define KNPU_LOAD_FROM_SHM (1u << 0)
#define KNPU_LOAD_INLINE   (1u << 1)

#define KNPU_INFER_SYNC    0u
#define KNPU_INFER_ASYNC   (1u << 0)

#define KNPU_TELEM_TEMP0    (1u << 0)
#define KNPU_TELEM_TEMP1    (1u << 1)
#define KNPU_TELEM_POWER    (1u << 2)
#define KNPU_TELEM_CLOCK    (1u << 3)
#define KNPU_TELEM_UTIL     (1u << 4)
#define KNPU_TELEM_THROTTLE (1u << 5)

/* ---- Wire Structs (all 8-byte aligned, zero implicit padding) ---- */

/* VirtIO PCI device-specific config space (80 bytes; first 64 bytes v1 core). */
struct knpu_dev_cfg {
  uint32_t magic;
  uint32_t version;
  uint32_t host_page_size;
  uint32_t backend_family;
  uint64_t features;
  uint64_t model_fmt_mask;
  uint64_t shm_aperture_bytes;
  uint64_t max_model_bytes;
  uint64_t onboard_mem_bytes;
  uint32_t peak_gops_int8;
  uint32_t max_inflight;
  /* Multi-device topology extension (offsets 64..80). */
  uint64_t topology_epoch;
  uint32_t active_devices;
  uint32_t max_slots;
};

/* Request header at the start of every VQ0 / UDS request (40 bytes). */
struct knpu_req_hdr {
  uint32_t magic;
  uint32_t version;
  uint32_t opcode;
  uint32_t client_id;
  uint64_t handle;
  uint64_t arg0;
  uint64_t arg1;
};

/* Response header at the start of every VQ0 / UDS reply (32 bytes). */
struct knpu_resp_hdr {
  int32_t status;
  uint32_t extra_len;
  uint64_t handle;
  uint64_t arg0;
  uint64_t arg1;
};

/* Extra payload returned by KNPU_OP_QUERY_CAPS (256 bytes). */
struct knpu_caps {
  char name[KNPU_NAME_LEN];
  char vendor[KNPU_SHORT_NAME_LEN];
  char arch[KNPU_SHORT_NAME_LEN];
  char fw_version[KNPU_SHORT_NAME_LEN];
  uint32_t backend_family;
  uint32_t host_page_size;
  uint32_t peak_gops_int8;
  uint32_t core_clock_mhz;
  uint64_t onboard_mem_bytes;
  uint64_t shm_aperture_bytes;
  uint64_t max_model_bytes;
  uint64_t features;
  uint64_t model_fmt_mask;
  uint32_t max_models;
  uint32_t max_tensors;
  uint32_t max_inflight;
  uint32_t reserved0;
  uint64_t reserved[3];
};

/* Request and response descriptor for KNPU_OP_ALLOC_TENSOR (96 bytes). */
struct knpu_tensor_desc {
  uint64_t byte_size;
  uint64_t shm_offset;
  uint64_t dmabuf_offset;
  uint32_t dtype;
  uint32_t layout;
  uint32_t flags;
  uint32_t rank;
  uint32_t dims[KNPU_MAX_TENSOR_DIMS];
  float quant_scale;
  float quant_zp;
  uint64_t reserved[2];
};

/* Per-IO tensor metadata returned by KNPU_OP_GET_MODEL_IO (160 bytes). */
struct knpu_tensor_spec {
  char name[KNPU_NAME_LEN];
  uint32_t index;
  uint32_t direction;
  uint32_t dtype;
  uint32_t layout;
  uint64_t byte_size;
  uint32_t rank;
  uint32_t flags;
  uint32_t dims[KNPU_MAX_TENSOR_DIMS];
  float quant_scale;
  float quant_zp;
  uint64_t reserved[3];
};

/* Request payload for KNPU_OP_LOAD_MODEL (32 bytes; inline bytes may follow). */
struct knpu_load_model_req {
  uint32_t model_fmt;
  uint32_t flags;
  uint64_t shm_offset;
  uint64_t byte_size;
  uint64_t reserved;
};

/* Response payload for KNPU_OP_LOAD_MODEL (112 bytes). */
struct knpu_model_info {
  char name[KNPU_NAME_LEN];
  uint32_t model_fmt;
  uint32_t num_inputs;
  uint32_t num_outputs;
  uint32_t num_contexts;
  uint32_t flags;
  uint32_t reserved0;
  uint64_t model_bytes;
  uint64_t total_in_bytes;
  uint64_t total_out_bytes;
};

/*
 * Request payload header for KNPU_OP_INFER (24 bytes), followed immediately by
 * num_inputs uint64_t input tensor handles and num_outputs uint64_t output
 * tensor handles.
 */
struct knpu_infer_req {
  uint32_t flags;
  uint32_t num_inputs;
  uint32_t num_outputs;
  uint32_t batch_size;
  uint64_t user_tag;
};

/* Response payload for KNPU_OP_INFER and KNPU_OP_WAIT_FENCE (32 bytes). */
struct knpu_infer_resp {
  uint64_t fence_seq;
  uint64_t device_ns;
  uint64_t host_ns;
  uint32_t status_flags;
  uint32_t reserved;
};

/* Response payload for KNPU_OP_TELEMETRY (80 bytes). */
struct knpu_telemetry {
  uint32_t valid_flags;
  int32_t temp0_mc;      /* Sensor 0 temperature in millidegrees Celsius */
  int32_t temp1_mc;      /* Sensor 1 temperature in millidegrees Celsius */
  uint32_t power_mw;     /* Board power in milliwatts */
  uint32_t clock_mhz;    /* NPU core clock in MHz */
  uint32_t util_permille;/* Utilization 0..1000 */
  uint32_t throttle_level;
  uint32_t active_models;
  uint64_t infer_count;
  uint64_t infer_err_count;
  uint64_t total_dev_ns;
  uint64_t timestamp_ns;
  uint64_t reserved[2];
};

/*
 * Lockless per-client completion slot in read-only SHM page 0 (64 bytes).
 * Worker writes timing and error fields before release-storing completed_seq;
 * guest/client reads completed_seq with acquire semantics for zero-syscall poll.
 */
struct knpu_comp_slot {
  uint64_t completed_seq;
  uint64_t submitted_seq;
  int32_t last_error;
  uint32_t generation;
  uint64_t device_start_ns;
  uint64_t device_end_ns;
  uint64_t error_seq;
  uint64_t reserved[2];
};

/*
 * Portable CPU_SIM test graph binary header for KNPU_FMT_SIM_GRAPH (32 bytes).
 * Allows deterministic cross-platform CI verification without NPU hardware.
 */
#define KNPU_SIM_MAGIC 0x4B53494Du /* "KSIM" */

enum knpu_sim_op {
  KNPU_SIM_OP_ADD_BIAS = 1, /* out[i] = (uint8_t)((in[i] + param0) & 0xff) */
  KNPU_SIM_OP_XOR_MASK = 2, /* out[i] = in[i] ^ (uint8_t)param0 */
  KNPU_SIM_OP_AFFINE_F = 3, /* float32 out[i] = in[i] * scale + bias */
};

struct knpu_sim_graph {
  uint32_t magic;
  uint32_t sim_op;
  uint32_t elem_count;
  uint32_t dtype;
  uint32_t param0;
  uint32_t param1;
  float scale;
  float bias;
};

#ifdef __cplusplus
}
#endif
