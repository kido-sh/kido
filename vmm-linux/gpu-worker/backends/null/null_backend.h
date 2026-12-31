/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * In-tree zero-GPU-hardware conformance backend implementing
 * kmtl_gpu_backend_ops_t for protocol, KMST, and kmtl-replay verification.
 */
#ifndef KIDO_KMTL_NULL_BACKEND_H
#define KIDO_KMTL_NULL_BACKEND_H

#include "kmtl_gpu_backend.h"

#ifdef __cplusplus
extern "C" {
#endif

const kmtl_gpu_backend_ops_t *kmtl_null_backend_ops(void);

#ifdef __cplusplus
}
#endif

#endif /* KIDO_KMTL_NULL_BACKEND_H */
