/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "kmtl_input.h"

#include <stdlib.h>
#include <string.h>

static inline void ring_lock(kmtl_input_ring_t *r) {
  while (atomic_flag_test_and_set_explicit(&r->lock, memory_order_acquire)) {
    /* Spin briefly; critical sections are ~20ns. */
  }
}

static inline void ring_unlock(kmtl_input_ring_t *r) {
  atomic_flag_clear_explicit(&r->lock, memory_order_release);
}

static inline int32_t sat_add_i32(int32_t a, int32_t b) {
  int64_t s = (int64_t)a + (int64_t)b;
  if (s > INT32_MAX) return INT32_MAX;
  if (s < INT32_MIN) return INT32_MIN;
  return (int32_t)s;
}

static inline bool is_rel_motion(uint16_t type) {
  return type == KMTL_IN_EV_PTR_MOVE;
}

static void update_watermarks(kmtl_input_ring_t *r) {
  uint32_t reserve = r->cap / 4u;
  if (reserve > 256u) reserve = 256u;
  if (reserve < 4u) reserve = 4u;
  if (reserve >= r->cap) reserve = r->cap / 2u;
  r->high_water = r->cap - reserve;
  uint32_t disc = reserve / 2u;
  if (disc < 2u) disc = 2u;
  r->discrete_reserve = disc;
  r->caps.ring_capacity = r->cap;
}

static void coalesce_motion(kmtl_input_event_t *dst, const kmtl_input_event_t *src) {
  dst->timestamp_ns = src->timestamp_ns;
  dst->x_q16 = src->x_q16;
  dst->y_q16 = src->y_q16;
  dst->dx_q16 = sat_add_i32(dst->dx_q16, src->dx_q16);
  dst->dy_q16 = sat_add_i32(dst->dy_q16, src->dy_q16);
  dst->flags = (src->flags & ~(uint32_t)KMTL_INPUT_FLAG_RAW) | KMTL_INPUT_FLAG_COALESCED;
}

/*
 * Compact consecutive KMTL_IN_EV_PTR_MOVE pairs in-place while preserving exact
 * ordering relative to every discrete event (key/button/modifier/gesture).
 */
static uint32_t compact_motion_locked(kmtl_input_ring_t *r) {
  if (r->count < 2u) return 0;
  uint32_t write_off = 0;
  uint32_t merged = 0;
  for (uint32_t i = 0; i < r->count; i++) {
    uint32_t ridx = (r->head + i) % r->cap;
    kmtl_input_event_t cur = r->events[ridx];
    if (write_off > 0 && is_rel_motion(cur.type)) {
      uint32_t prev_idx = (r->head + write_off - 1u) % r->cap;
      kmtl_input_event_t *prev = &r->events[prev_idx];
      if (is_rel_motion(prev->type) && prev->code == cur.code) {
        coalesce_motion(prev, &cur);
        r->coalesced_count++;
        merged++;
        continue;
      }
    }
    uint32_t widx = (r->head + write_off) % r->cap;
    if (widx != ridx) r->events[widx] = cur;
    write_off++;
  }
  r->count = write_off;
  return merged;
}

static bool grow_ring_locked(kmtl_input_ring_t *r) {
  if (r->cap >= KMTL_IN_RING_MAX_CAP) return false;
  uint32_t new_cap = r->cap * 2u;
  if (new_cap > KMTL_IN_RING_MAX_CAP) new_cap = KMTL_IN_RING_MAX_CAP;
  kmtl_input_event_t *nb = (kmtl_input_event_t *)calloc(new_cap, sizeof(*nb));
  if (!nb) return false;
  for (uint32_t i = 0; i < r->count; i++) {
    nb[i] = r->events[(r->head + i) % r->cap];
  }
  free(r->events);
  r->events = nb;
  r->cap = new_cap;
  r->head = 0;
  update_watermarks(r);
  return true;
}

bool kmtl_input_ring_init(kmtl_input_ring_t *r,
                          uint32_t initial_cap,
                          uint32_t tier,
                          uint32_t source_max_hz,
                          uint32_t cap_flags) {
  if (!r) return false;
  memset(r, 0, sizeof(*r));
  atomic_flag_clear(&r->lock);

  uint32_t cap = initial_cap ? initial_cap : KMTL_IN_RING_DEF_CAP;
  if (cap < KMTL_IN_RING_MIN_CAP) cap = KMTL_IN_RING_MIN_CAP;
  if (cap > KMTL_IN_RING_MAX_CAP) cap = KMTL_IN_RING_MAX_CAP;

  r->events = (kmtl_input_event_t *)calloc(cap, sizeof(kmtl_input_event_t));
  if (!r->events) return false;
  r->cap = cap;
  r->caps.tier = tier;
  r->caps.source_max_hz = source_max_hz;
  r->caps.cap_flags = cap_flags;
  update_watermarks(r);
  return true;
}

void kmtl_input_ring_destroy(kmtl_input_ring_t *r) {
  if (!r) return;
  ring_lock(r);
  free(r->events);
  r->events = NULL;
  r->cap = 0;
  r->head = 0;
  r->count = 0;
  ring_unlock(r);
}

void kmtl_input_ring_reset(kmtl_input_ring_t *r) {
  if (!r) return;
  ring_lock(r);
  r->head = 0;
  r->count = 0;
  r->coalesced_count = 0;
  r->dropped_count = 0;
  r->discrete_pushed = 0;
  ring_unlock(r);
}

void kmtl_input_ring_set_caps(kmtl_input_ring_t *r,
                              uint32_t tier,
                              uint32_t source_max_hz,
                              uint32_t cap_flags) {
  if (!r) return;
  ring_lock(r);
  r->caps.tier = tier;
  r->caps.source_max_hz = source_max_hz;
  r->caps.cap_flags = cap_flags;
  ring_unlock(r);
}

bool kmtl_input_ring_push(kmtl_input_ring_t *r, const kmtl_input_event_t *ev) {
  if (!r || !ev) return false;
  ring_lock(r);
  if (!r->events || r->cap == 0) {
    ring_unlock(r);
    return false;
  }

  if (is_rel_motion(ev->type)) {
    if (r->count >= r->high_water) {
      if (r->count > 0) {
        uint32_t tail_idx = (r->head + r->count - 1u) % r->cap;
        kmtl_input_event_t *tail = &r->events[tail_idx];
        if (is_rel_motion(tail->type) && tail->code == ev->code) {
          coalesce_motion(tail, ev);
          r->coalesced_count++;
          ring_unlock(r);
          return true;
        }
      }
      if (r->count >= r->cap - r->discrete_reserve) {
        (void)compact_motion_locked(r);
        if (r->count > 0) {
          uint32_t tail_idx = (r->head + r->count - 1u) % r->cap;
          kmtl_input_event_t *tail = &r->events[tail_idx];
          if (is_rel_motion(tail->type) && tail->code == ev->code) {
            coalesce_motion(tail, ev);
            r->coalesced_count++;
            ring_unlock(r);
            return true;
          }
        }
        if (r->count >= r->cap - r->discrete_reserve) {
          /* Ring is filled with discrete events (zero mergeable motion left): grow if below max. */
          if (!grow_ring_locked(r)) {
            /* At max cap: preserve discrete headroom; never evict discrete key/button events. */
            r->dropped_count++;
            ring_unlock(r);
            return false;
          }
        }
      }
    }
    uint32_t widx = (r->head + r->count) % r->cap;
    r->events[widx] = *ev;
    r->count++;
    ring_unlock(r);
    return true;
  }

  /* Discrete event (key/button/modifier/scroll/gesture/touch/focus): NEVER drop. */
  if (r->count >= r->cap) {
    (void)compact_motion_locked(r);
  }
  if (r->count >= r->cap) {
    if (!grow_ring_locked(r)) {
      r->dropped_count++;
      ring_unlock(r);
      return false;
    }
  }
  uint32_t widx = (r->head + r->count) % r->cap;
  r->events[widx] = *ev;
  r->count++;
  r->discrete_pushed++;
  ring_unlock(r);
  return true;
}

uint32_t kmtl_input_ring_poll(kmtl_input_ring_t *r,
                              kmtl_input_event_t *out_events,
                              uint32_t max_events,
                              kmtl_input_poll_resp_t *out_resp) {
  if (!r) {
    if (out_resp) memset(out_resp, 0, sizeof(*out_resp));
    return 0;
  }
  ring_lock(r);
  uint32_t n = 0;
  if (out_events && max_events > 0 && r->events && r->count > 0) {
    n = r->count < max_events ? r->count : max_events;
    for (uint32_t i = 0; i < n; i++) {
      out_events[i] = r->events[(r->head + i) % r->cap];
    }
    r->head = (r->head + n) % r->cap;
    r->count -= n;
  }
  if (out_resp) {
    memset(out_resp, 0, sizeof(*out_resp));
    out_resp->caps = r->caps;
    out_resp->count = n;
    out_resp->pending = r->count;
    out_resp->coalesced_count = r->coalesced_count;
    out_resp->dropped_count = r->dropped_count;
  }
  ring_unlock(r);
  return n;
}
