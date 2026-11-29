/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include "kmtl_proto.h"

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
  KMTL_IN_RING_DEF_CAP = 2048u,
  KMTL_IN_RING_MIN_CAP = 16u,
  KMTL_IN_RING_MAX_CAP = 16384u,
  KMTL_IN_Q16_SHIFT = 16u,
};

typedef struct kmtl_input_ring {
  atomic_flag lock;
  kmtl_input_event_t *events;
  uint32_t cap;
  uint32_t head;
  uint32_t count;
  uint32_t high_water;
  uint32_t discrete_reserve;
  kmtl_input_caps_t caps;
  uint64_t coalesced_count;
  uint64_t dropped_count;
  uint64_t discrete_pushed;
} kmtl_input_ring_t;

static inline int32_t kmtl_double_to_q16(double v) {
  double scaled = v * 65536.0;
  if (scaled >= (double)INT32_MAX) return INT32_MAX;
  if (scaled <= (double)INT32_MIN) return INT32_MIN;
  return (int32_t)scaled;
}

bool kmtl_input_ring_init(kmtl_input_ring_t *r,
                          uint32_t initial_cap,
                          uint32_t tier,
                          uint32_t source_max_hz,
                          uint32_t cap_flags);
void kmtl_input_ring_destroy(kmtl_input_ring_t *r);
void kmtl_input_ring_reset(kmtl_input_ring_t *r);
void kmtl_input_ring_set_caps(kmtl_input_ring_t *r,
                              uint32_t tier,
                              uint32_t source_max_hz,
                              uint32_t cap_flags);

/*
 * Push one event with monotonic nanosecond timestamp.
 * Backpressure invariant: when nearing capacity, ONLY consecutive relative
 * pointer motion (KMTL_IN_EV_PTR_MOVE) events are coalesced; discrete key and
 * button press/release events are NEVER dropped (preventing stuck keys).
 */
bool kmtl_input_ring_push(kmtl_input_ring_t *r, const kmtl_input_event_t *ev);

/*
 * Pop up to max_events into out_events (if max_events == 0, queries caps and
 * pending count without consuming events). Returns number of events popped.
 */
uint32_t kmtl_input_ring_poll(kmtl_input_ring_t *r,
                              kmtl_input_event_t *out_events,
                              uint32_t max_events,
                              kmtl_input_poll_resp_t *out_resp);

#ifdef __cplusplus
}
#endif
