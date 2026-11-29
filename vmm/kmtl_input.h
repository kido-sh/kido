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
  KMTL_IN_MAX_BTNS = 32u,
};

/*
 * Host input source multiplexer state (e.g. macOS GCMouse raw HID vs AppKit NSEvent).
 * Guarantees accurate tier transitions, zero double-emission between raw HID and OS
 * frame-synced mouse events, and synthetic BTN_UP release on focus loss or disconnect.
 */
typedef struct kmtl_input_mux {
  uint32_t raw_mouse_count;
  uint32_t raw_buttons_mask;
  uint32_t cap_flags;
  uint32_t active_tier;
  uint64_t last_live_ts_ns;
  bool window_focused;
  bool headless;
  bool raw_active;
} kmtl_input_mux_t;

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

void kmtl_input_mux_init(kmtl_input_mux_t *m, bool headless, uint32_t cap_flags);

/*
 * Recompute active tier (KMTL_INPUT_TIER_RAW_HID when a raw mouse is connected and
 * the display window is focused; KMTL_INPUT_TIER_FRAME_SYNC otherwise), update ring
 * capabilities, and emit synthetic KMTL_IN_EV_BTN_UP for any buttons still held when
 * leaving raw mode. Returns true if raw_active changed.
 */
bool kmtl_input_mux_sync(kmtl_input_mux_t *m,
                         kmtl_input_ring_t *r,
                         uint64_t now_ns,
                         uint32_t mod_flags,
                         int32_t ptr_x_q16,
                         int32_t ptr_y_q16);

/* Track raw button press/release in raw_buttons_mask. */
void kmtl_input_mux_note_btn(kmtl_input_mux_t *m, uint16_t code, bool pressed);

/* Enforce monotonic non-decreasing timestamp across live host threads and push. */
bool kmtl_input_mux_push_live(kmtl_input_mux_t *m,
                              kmtl_input_ring_t *r,
                              kmtl_input_event_t ev);

/*
 * Returns true if an AppKit NSEvent of ev_type should be suppressed because the
 * active raw HID source (GCMouse) already delivers that event without coalescing.
 */
bool kmtl_input_mux_suppress_os(const kmtl_input_mux_t *m,
                                uint16_t ev_type,
                                bool precise_scroll,
                                bool recent_raw_scroll);

#ifdef __cplusplus
}
#endif
