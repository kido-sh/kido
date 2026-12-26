/*
 * Copyright (c) 2026 The kido and Hikari Linux contributors
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * C11 compile-time and runtime wire ABI verification for knpu_proto.h v1.
 */
#include "knpu_proto.h"

#include <stddef.h>
#include <stdio.h>

/* ---- Identity & Constants ---- */
_Static_assert(KNPU_VIRTIO_DEV_ID == 0x51u, "KNPU_VIRTIO_DEV_ID");
_Static_assert(KNPU_PCI_VENDOR_ID == 0x1af4u, "KNPU_PCI_VENDOR_ID");
_Static_assert(KNPU_PCI_DEVICE_ID == 0x1091u, "KNPU_PCI_DEVICE_ID");
_Static_assert(KNPU_PCI_CLASS_ID == 0x12u, "KNPU_PCI_CLASS_ID");
_Static_assert(KNPU_PCI_SUBCLASS_ID == 0x00u, "KNPU_PCI_SUBCLASS_ID");
_Static_assert(KNPU_MAGIC == 0x4B4E5055u, "KNPU_MAGIC");
_Static_assert(KNPU_PROTO_VERSION == 1u, "KNPU_PROTO_VERSION");
_Static_assert(KNPU_SHM_REGION_ID == 0u, "KNPU_SHM_REGION_ID");
_Static_assert(KNPU_SHM_OFFSET_NONE == UINT64_MAX, "KNPU_SHM_OFFSET_NONE");
_Static_assert(KNPU_DEV_CFG_V1_LEN == 64u, "KNPU_DEV_CFG_V1_LEN");
_Static_assert(KNPU_DEV_CFG_LEN == 80u, "KNPU_DEV_CFG_LEN");
_Static_assert(KNPU_COMP_SLOT_SIZE == 64u, "KNPU_COMP_SLOT_SIZE");
_Static_assert(KNPU_OPEN_ATTACH_SHM == (1ULL << 0), "KNPU_OPEN_ATTACH_SHM");
_Static_assert(sizeof(float) == 4u, "IEEE-754 float must be 4 bytes");

/* ---- Feature Flags ---- */
_Static_assert(KNPU_FEAT_ZERO_COPY_SHM == (1ULL << 0), "FEAT_ZERO_COPY_SHM");
_Static_assert(KNPU_FEAT_DMABUF == (1ULL << 1), "FEAT_DMABUF");
_Static_assert(KNPU_FEAT_ASYNC_INFER == (1ULL << 2), "FEAT_ASYNC_INFER");
_Static_assert(KNPU_FEAT_COMP_PAGE == (1ULL << 3), "FEAT_COMP_PAGE");
_Static_assert(KNPU_FEAT_TELEMETRY == (1ULL << 4), "FEAT_TELEMETRY");
_Static_assert(KNPU_FEAT_DYNAMIC_SHAPE == (1ULL << 5), "FEAT_DYNAMIC_SHAPE");
_Static_assert(KNPU_FEAT_ONLINE_COMPILE == (1ULL << 6), "FEAT_ONLINE_COMPILE");
_Static_assert(KNPU_FEAT_LLM_KV_CACHE == (1ULL << 7), "FEAT_LLM_KV_CACHE");
_Static_assert(KNPU_FEAT_MULTI_MODEL == (1ULL << 8), "FEAT_MULTI_MODEL");
_Static_assert(KNPU_FEAT_QUANT_INT8 == (1ULL << 9), "FEAT_QUANT_INT8");
_Static_assert(KNPU_FEAT_FP16_BF16 == (1ULL << 10), "FEAT_FP16_BF16");

/* ---- Families & Formats ---- */
_Static_assert(KNPU_FAM_CPU_SIM == 1, "FAM_CPU_SIM");
_Static_assert(KNPU_FAM_HAILO8 == 2, "FAM_HAILO8");
_Static_assert(KNPU_FAM_HAILO10 == 3, "FAM_HAILO10");
_Static_assert(KNPU_FAM_SAKURA2 == 4, "FAM_SAKURA2");
_Static_assert(KNPU_FAM_TENSTORRENT == 5, "FAM_TENSTORRENT");
_Static_assert(KNPU_FAM_APPLE_ANE == 6, "FAM_APPLE_ANE");
_Static_assert(KNPU_FMT_SIM_GRAPH == 1, "FMT_SIM_GRAPH");
_Static_assert(KNPU_FMT_HAILO_HEF == 2, "FMT_HAILO_HEF");
_Static_assert(KNPU_FMT_ONNX == 3, "FMT_ONNX");
_Static_assert(KNPU_FMT_COREML_MIL == 4, "FMT_COREML_MIL");
_Static_assert(KNPU_FMT_STABLEHLO == 5, "FMT_STABLEHLO");
_Static_assert(KNPU_FMT_TTNN == 6, "FMT_TTNN");

/* ---- Opcodes ---- */
_Static_assert(KNPU_OP_QUERY_CAPS == 1, "OP_QUERY_CAPS");
_Static_assert(KNPU_OP_CLIENT_OPEN == 2, "OP_CLIENT_OPEN");
_Static_assert(KNPU_OP_CLIENT_CLOSE == 3, "OP_CLIENT_CLOSE");
_Static_assert(KNPU_OP_GET_COMP_PAGE == 4, "OP_GET_COMP_PAGE");
_Static_assert(KNPU_OP_ALLOC_TENSOR == 10, "OP_ALLOC_TENSOR");
_Static_assert(KNPU_OP_FREE_TENSOR == 11, "OP_FREE_TENSOR");
_Static_assert(KNPU_OP_LOAD_MODEL == 20, "OP_LOAD_MODEL");
_Static_assert(KNPU_OP_UNLOAD_MODEL == 21, "OP_UNLOAD_MODEL");
_Static_assert(KNPU_OP_GET_MODEL_IO == 22, "OP_GET_MODEL_IO");
_Static_assert(KNPU_OP_INFER == 30, "OP_INFER");
_Static_assert(KNPU_OP_WAIT_FENCE == 31, "OP_WAIT_FENCE");
_Static_assert(KNPU_OP_TELEMETRY == 40, "OP_TELEMETRY");

/* ---- Struct Sizes and Field Offsets ---- */
_Static_assert(sizeof(struct knpu_dev_cfg) == KNPU_DEV_CFG_LEN, "knpu_dev_cfg");
_Static_assert(offsetof(struct knpu_dev_cfg, magic) == 0, "cfg.magic");
_Static_assert(offsetof(struct knpu_dev_cfg, features) == 16, "cfg.features");
_Static_assert(offsetof(struct knpu_dev_cfg, model_fmt_mask) == 24, "cfg.fmt");
_Static_assert(offsetof(struct knpu_dev_cfg, shm_aperture_bytes) == 32, "cfg.shm");
_Static_assert(offsetof(struct knpu_dev_cfg, topology_epoch) == 64, "cfg.topo");

_Static_assert(sizeof(struct knpu_req_hdr) == 40, "knpu_req_hdr");
_Static_assert(offsetof(struct knpu_req_hdr, opcode) == 8, "req.opcode");
_Static_assert(offsetof(struct knpu_req_hdr, handle) == 16, "req.handle");
_Static_assert(offsetof(struct knpu_req_hdr, arg0) == 24, "req.arg0");
_Static_assert(offsetof(struct knpu_req_hdr, arg1) == 32, "req.arg1");

_Static_assert(sizeof(struct knpu_resp_hdr) == 32, "knpu_resp_hdr");
_Static_assert(offsetof(struct knpu_resp_hdr, status) == 0, "resp.status");
_Static_assert(offsetof(struct knpu_resp_hdr, extra_len) == 4, "resp.extra_len");
_Static_assert(offsetof(struct knpu_resp_hdr, handle) == 8, "resp.handle");
_Static_assert(offsetof(struct knpu_resp_hdr, arg0) == 16, "resp.arg0");
_Static_assert(offsetof(struct knpu_resp_hdr, arg1) == 24, "resp.arg1");

_Static_assert(sizeof(struct knpu_caps) == 256, "knpu_caps");
_Static_assert(offsetof(struct knpu_caps, vendor) == 64, "caps.vendor");
_Static_assert(offsetof(struct knpu_caps, arch) == 96, "caps.arch");
_Static_assert(offsetof(struct knpu_caps, fw_version) == 128, "caps.fw");
_Static_assert(offsetof(struct knpu_caps, backend_family) == 160, "caps.fam");
_Static_assert(offsetof(struct knpu_caps, onboard_mem_bytes) == 176, "caps.mem");
_Static_assert(offsetof(struct knpu_caps, features) == 200, "caps.features");
_Static_assert(offsetof(struct knpu_caps, model_fmt_mask) == 208, "caps.fmts");
_Static_assert(offsetof(struct knpu_caps, reserved) == 232, "caps.reserved");

_Static_assert(sizeof(struct knpu_tensor_desc) == 96, "knpu_tensor_desc");
_Static_assert(offsetof(struct knpu_tensor_desc, shm_offset) == 8, "td.shm");
_Static_assert(offsetof(struct knpu_tensor_desc, dmabuf_offset) == 16, "td.dma");
_Static_assert(offsetof(struct knpu_tensor_desc, dims) == 40, "td.dims");
_Static_assert(offsetof(struct knpu_tensor_desc, quant_scale) == 72, "td.qs");
_Static_assert(offsetof(struct knpu_tensor_desc, reserved) == 80, "td.res");

_Static_assert(sizeof(struct knpu_tensor_spec) == 160, "knpu_tensor_spec");
_Static_assert(offsetof(struct knpu_tensor_spec, index) == 64, "ts.index");
_Static_assert(offsetof(struct knpu_tensor_spec, byte_size) == 80, "ts.size");
_Static_assert(offsetof(struct knpu_tensor_spec, dims) == 96, "ts.dims");
_Static_assert(offsetof(struct knpu_tensor_spec, quant_scale) == 128, "ts.qs");
_Static_assert(offsetof(struct knpu_tensor_spec, reserved) == 136, "ts.res");

_Static_assert(sizeof(struct knpu_load_model_req) == 32, "knpu_load_model_req");
_Static_assert(sizeof(struct knpu_model_info) == 112, "knpu_model_info");
_Static_assert(offsetof(struct knpu_model_info, model_bytes) == 88, "mi.bytes");
_Static_assert(sizeof(struct knpu_infer_req) == 24, "knpu_infer_req");
_Static_assert(sizeof(struct knpu_infer_resp) == 32, "knpu_infer_resp");
_Static_assert(sizeof(struct knpu_telemetry) == 80, "knpu_telemetry");
_Static_assert(offsetof(struct knpu_telemetry, infer_count) == 32, "tel.cnt");
_Static_assert(sizeof(struct knpu_comp_slot) == 64, "knpu_comp_slot");
_Static_assert(offsetof(struct knpu_comp_slot, completed_seq) == 0, "cs.comp");
_Static_assert(offsetof(struct knpu_comp_slot, device_end_ns) == 32, "cs.end");
_Static_assert(sizeof(struct knpu_sim_graph) == 32, "knpu_sim_graph");

int main(void) {
  printf("knpu_proto_abi_test: ALL C11 _Static_assert checks PASSED\n");
  return 0;
}
