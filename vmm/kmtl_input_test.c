/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "kmtl_input.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

_Static_assert(sizeof(struct kmtl_iosurface_info) == 48, "kmtl_iosurface_info ABI");
_Static_assert(sizeof(struct kmtl_iosurface_import_req) == 24, "kmtl_iosurface_import_req ABI");
_Static_assert(sizeof(kmtl_input_event_t) == 32, "kmtl_input_event_t ABI");
_Static_assert(sizeof(kmtl_input_caps_t) == 24, "kmtl_input_caps_t ABI");
_Static_assert(sizeof(kmtl_input_poll_resp_t) == 48, "kmtl_input_poll_resp_t ABI");

static void test_tiers_and_query_only(void) {
  kmtl_input_ring_t r;
  assert(kmtl_input_ring_init(&r, 64, KMTL_INPUT_TIER_RAW_HID, 0,
                              KMTL_INPUT_CAP_REL_PTR | KMTL_INPUT_CAP_SCROLL));

  kmtl_input_poll_resp_t resp = {0};
  uint32_t n = kmtl_input_ring_poll(&r, NULL, 0, &resp);
  assert(n == 0);
  assert(resp.caps.tier == KMTL_INPUT_TIER_RAW_HID);
  assert(resp.caps.source_max_hz == 0);
  assert(resp.caps.ring_capacity == 64);
  assert(resp.pending == 0);

  kmtl_input_event_t ev = {
    .timestamp_ns = 1000000ULL,
    .type = KMTL_IN_EV_KEY_DOWN,
    .code = 42,
    .flags = KMTL_INPUT_FLAG_RAW | KMTL_INPUT_MOD_META,
  };
  assert(kmtl_input_ring_push(&r, &ev));

  /* Query-only (max_events == 0) must not pop events. */
  assert(kmtl_input_ring_poll(&r, NULL, 0, &resp) == 0);
  assert(resp.pending == 1);

  kmtl_input_ring_set_caps(&r, KMTL_INPUT_TIER_WEB_COALESCED, 0, KMTL_INPUT_CAP_REL_PTR);
  kmtl_input_event_t out[4];
  n = kmtl_input_ring_poll(&r, out, 4, &resp);
  assert(n == 1);
  assert(resp.caps.tier == KMTL_INPUT_TIER_WEB_COALESCED);
  assert(resp.pending == 0);
  assert(out[0].type == KMTL_IN_EV_KEY_DOWN);
  assert(out[0].code == 42);
  assert(out[0].timestamp_ns == 1000000ULL);
  assert((out[0].flags & KMTL_INPUT_MOD_META) != 0);

  kmtl_input_ring_set_caps(&r, KMTL_INPUT_TIER_OS_SUBFRAME, 0, KMTL_INPUT_CAP_REL_PTR);
  assert(kmtl_input_ring_poll(&r, NULL, 0, &resp) == 0);
  assert(resp.caps.tier == KMTL_INPUT_TIER_OS_SUBFRAME);

  kmtl_input_ring_set_caps(&r, KMTL_INPUT_TIER_FRAME_SYNC, 120, KMTL_INPUT_CAP_ABS_PTR);
  assert(kmtl_input_ring_poll(&r, NULL, 0, &resp) == 0);
  assert(resp.caps.tier == KMTL_INPUT_TIER_FRAME_SYNC);
  assert(resp.caps.source_max_hz == 120);

  kmtl_input_ring_destroy(&r);
}

static void test_high_rate_stream_no_coalesce(void) {
  kmtl_input_ring_t r;
  assert(kmtl_input_ring_init(&r, KMTL_IN_RING_DEF_CAP, KMTL_INPUT_TIER_RAW_HID, 0,
                              KMTL_INPUT_CAP_REL_PTR | KMTL_INPUT_CAP_SCROLL));

  /* Simulate 4000 events at 8000 Hz (125,000 ns spacing) drained in batches of 128. */
  uint64_t ts = 1000000000ULL;
  uint32_t total_popped = 0;
  uint64_t last_ts = 0;
  int64_t total_dx = 0;

  for (uint32_t i = 0; i < 4000; i++) {
    ts += 125000ULL;
    kmtl_input_event_t ev = {
      .timestamp_ns = ts,
      .type = (i % 50 == 0) ? KMTL_IN_EV_SCROLL : KMTL_IN_EV_PTR_MOVE,
      .code = 0,
      .flags = KMTL_INPUT_FLAG_RAW,
      .x_q16 = kmtl_double_to_q16((double)i * 0.25),
      .y_q16 = kmtl_double_to_q16(100.0),
      .dx_q16 = kmtl_double_to_q16(0.25),
      .dy_q16 = kmtl_double_to_q16(-0.5),
    };
    assert(kmtl_input_ring_push(&r, &ev));

    if ((i + 1) % 128 == 0) {
      kmtl_input_event_t batch[128];
      kmtl_input_poll_resp_t resp = {0};
      uint32_t n = kmtl_input_ring_poll(&r, batch, 128, &resp);
      assert(n == 128);
      for (uint32_t k = 0; k < n; k++) {
        assert(batch[k].timestamp_ns > last_ts);
        last_ts = batch[k].timestamp_ns;
        total_dx += batch[k].dx_q16;
      }
      total_popped += n;
    }
  }

  kmtl_input_event_t tail[256];
  kmtl_input_poll_resp_t resp = {0};
  uint32_t n = kmtl_input_ring_poll(&r, tail, 256, &resp);
  for (uint32_t k = 0; k < n; k++) {
    assert(tail[k].timestamp_ns > last_ts);
    last_ts = tail[k].timestamp_ns;
    total_dx += tail[k].dx_q16;
  }
  total_popped += n;

  assert(total_popped == 4000);
  assert(resp.coalesced_count == 0);
  assert(resp.dropped_count == 0);
  assert(total_dx == (int64_t)4000 * kmtl_double_to_q16(0.25));
  kmtl_input_ring_destroy(&r);
}

static void test_backpressure_coalesces_motion_never_drops_keys(void) {
  kmtl_input_ring_t r;
  /* Small ring (64 slots) to force heavy backpressure without consumer draining. */
  assert(kmtl_input_ring_init(&r, 64, KMTL_INPUT_TIER_RAW_HID, 0, KMTL_INPUT_CAP_REL_PTR));

  uint64_t ts = 5000000ULL;
  int64_t expected_dx = 0;
  int64_t expected_dy = 0;
  uint32_t expected_keys_down = 0;
  uint32_t expected_keys_up = 0;
  uint32_t expected_btns = 0;

  /* Flood 2000 relative pointer moves interleaved with 20 discrete key/button pairs. */
  for (uint32_t round = 0; round < 20; round++) {
    for (uint32_t m = 0; m < 100; m++) {
      ts += 250000ULL;
      int32_t dx = kmtl_double_to_q16(1.5);
      int32_t dy = kmtl_double_to_q16(-0.25);
      kmtl_input_event_t mv = {
        .timestamp_ns = ts,
        .type = KMTL_IN_EV_PTR_MOVE,
        .code = 0,
        .flags = KMTL_INPUT_FLAG_RAW,
        .x_q16 = kmtl_double_to_q16((double)(round * 100 + m)),
        .y_q16 = kmtl_double_to_q16(200.0),
        .dx_q16 = dx,
        .dy_q16 = dy,
      };
      assert(kmtl_input_ring_push(&r, &mv));
      expected_dx += dx;
      expected_dy += dy;
    }

    ts += 100000ULL;
    kmtl_input_event_t kd = {
      .timestamp_ns = ts,
      .type = KMTL_IN_EV_KEY_DOWN,
      .code = (uint16_t)(10 + round),
      .flags = KMTL_INPUT_FLAG_RAW,
    };
    assert(kmtl_input_ring_push(&r, &kd));
    expected_keys_down++;

    ts += 100000ULL;
    kmtl_input_event_t bd = {
      .timestamp_ns = ts,
      .type = (round & 1u) ? KMTL_IN_EV_BTN_UP : KMTL_IN_EV_BTN_DOWN,
      .code = 0,
      .flags = KMTL_INPUT_FLAG_RAW,
    };
    assert(kmtl_input_ring_push(&r, &bd));
    expected_btns++;

    ts += 100000ULL;
    kmtl_input_event_t ku = {
      .timestamp_ns = ts,
      .type = KMTL_IN_EV_KEY_UP,
      .code = (uint16_t)(10 + round),
      .flags = KMTL_INPUT_FLAG_RAW,
    };
    assert(kmtl_input_ring_push(&r, &ku));
    expected_keys_up++;
  }

  /* Drain everything and verify ZERO discrete key/button loss and exact motion delta sum! */
  int64_t got_dx = 0, got_dy = 0;
  uint32_t got_kd = 0, got_ku = 0, got_btns = 0, got_coalesced_ev = 0;
  kmtl_input_poll_resp_t resp = {0};
  for (;;) {
    kmtl_input_event_t out[64];
    uint32_t n = kmtl_input_ring_poll(&r, out, 64, &resp);
    if (n == 0) break;
    for (uint32_t i = 0; i < n; i++) {
      if (out[i].type == KMTL_IN_EV_PTR_MOVE) {
        got_dx += out[i].dx_q16;
        got_dy += out[i].dy_q16;
        if (out[i].flags & KMTL_INPUT_FLAG_COALESCED) got_coalesced_ev++;
      } else if (out[i].type == KMTL_IN_EV_KEY_DOWN) {
        assert(out[i].code == (uint16_t)(10 + got_kd));
        got_kd++;
      } else if (out[i].type == KMTL_IN_EV_KEY_UP) {
        assert(out[i].code == (uint16_t)(10 + got_ku));
        got_ku++;
      } else if (out[i].type == KMTL_IN_EV_BTN_DOWN || out[i].type == KMTL_IN_EV_BTN_UP) {
        got_btns++;
      }
    }
  }

  assert(got_kd == expected_keys_down);
  assert(got_ku == expected_keys_up);
  assert(got_btns == expected_btns);
  assert(got_dx == expected_dx);
  assert(got_dy == expected_dy);
  assert(resp.coalesced_count > 1800);
  assert(got_coalesced_ev > 0);
  assert(resp.dropped_count == 0);
  kmtl_input_ring_destroy(&r);
}

static void test_discrete_flood_grows_without_dropping_keys(void) {
  kmtl_input_ring_t r;
  assert(kmtl_input_ring_init(&r, 32, KMTL_INPUT_TIER_OS_SUBFRAME, 0, KMTL_INPUT_CAP_ABS_PTR));

  for (uint32_t i = 0; i < 300; i++) {
    kmtl_input_event_t ev = {
      .timestamp_ns = 1000ULL + i,
      .type = (i & 1u) ? KMTL_IN_EV_KEY_UP : KMTL_IN_EV_KEY_DOWN,
      .code = (uint16_t)(i / 2u),
      .flags = KMTL_INPUT_FLAG_SYNTHETIC,
    };
    assert(kmtl_input_ring_push(&r, &ev));
  }

  uint32_t seen = 0;
  kmtl_input_poll_resp_t resp = {0};
  for (;;) {
    kmtl_input_event_t out[64];
    uint32_t n = kmtl_input_ring_poll(&r, out, 64, &resp);
    if (n == 0) break;
    for (uint32_t i = 0; i < n; i++) {
      assert(out[i].code == (uint16_t)(seen / 2u));
      seen++;
    }
  }
  assert(seen == 300);
  assert(resp.dropped_count == 0);
  assert(resp.caps.ring_capacity >= 300);
  kmtl_input_ring_destroy(&r);
}

static void test_pure_motion_flood_never_grows_ring(void) {
  kmtl_input_ring_t r;
  assert(kmtl_input_ring_init(&r, 64, KMTL_INPUT_TIER_RAW_HID, 0, KMTL_INPUT_CAP_REL_PTR));

  uint64_t ts = 1000000ULL;
  int64_t expected_dx = 0;
  for (uint32_t i = 0; i < 5000; i++) {
    ts += 125000ULL;
    int32_t dx = kmtl_double_to_q16(0.5);
    kmtl_input_event_t mv = {
      .timestamp_ns = ts,
      .type = KMTL_IN_EV_PTR_MOVE,
      .code = 0,
      .flags = KMTL_INPUT_FLAG_RAW,
      .dx_q16 = dx,
    };
    assert(kmtl_input_ring_push(&r, &mv));
    expected_dx += dx;
  }

  kmtl_input_event_t out[64];
  kmtl_input_poll_resp_t resp = {0};
  uint32_t n = kmtl_input_ring_poll(&r, out, 64, &resp);
  assert(resp.caps.ring_capacity == 64); /* Must coalesce in-place without growing. */
  assert(resp.pending == 0);
  assert(resp.dropped_count == 0);
  assert(resp.coalesced_count > 4900);
  int64_t got_dx = 0;
  for (uint32_t i = 0; i < n; i++) got_dx += out[i].dx_q16;
  assert(got_dx == expected_dx);
  kmtl_input_ring_destroy(&r);
}

static void test_burst_4000hz_8000hz_monotonic_never_drop_up(void) {
  kmtl_input_ring_t r;
  assert(kmtl_input_ring_init(&r, KMTL_IN_RING_DEF_CAP, KMTL_INPUT_TIER_RAW_HID, 0,
                              KMTL_INPUT_CAP_REL_PTR | KMTL_INPUT_CAP_SCROLL));

  kmtl_input_mux_t mux;
  kmtl_input_mux_init(&mux, false, KMTL_INPUT_CAP_REL_PTR | KMTL_INPUT_CAP_SCROLL);
  mux.raw_mouse_count = 1u;
  mux.window_focused = true;
  assert(kmtl_input_mux_sync(&mux, &r, 1000000ULL, 0u, 0, 0));
  assert(mux.raw_active && mux.active_tier == KMTL_INPUT_TIER_RAW_HID);

  /*
   * Part 1: 4000 Hz burst (250,000 ns spacing, 4000 moves) with interleaved
   * discrete KEY_DOWN/KEY_UP and BTN_DOWN/BTN_UP plus an out-of-order cross-thread
   * timestamp that push_live MUST clamp to keep strict monotonic non-decreasing order.
   */
  uint64_t ts = 2000000000ULL;
  int64_t expect_dx = 0, expect_dy = 0;
  uint32_t expect_key_up = 0, expect_btn_up = 0;

  for (uint32_t i = 0; i < 4000; i++) {
    ts += 250000ULL; /* 4000 Hz */
    int32_t dx = kmtl_double_to_q16((i & 1u) ? 1.25 : -0.75);
    int32_t dy = kmtl_double_to_q16(0.5);
    kmtl_input_event_t mv = {
      .timestamp_ns = (i == 500) ? (ts - 900000ULL) : ts, /* simulate thread skew */
      .type = KMTL_IN_EV_PTR_MOVE,
      .code = 0,
      .flags = KMTL_INPUT_FLAG_RAW,
      .x_q16 = kmtl_double_to_q16(640.0),
      .y_q16 = kmtl_double_to_q16(360.0),
      .dx_q16 = dx,
      .dy_q16 = dy,
    };
    assert(kmtl_input_mux_push_live(&mux, &r, mv));
    expect_dx += dx;
    expect_dy += dy;

    if (i % 40 == 19) {
      ts += 50000ULL;
      kmtl_input_event_t kd = {
        .timestamp_ns = ts,
        .type = KMTL_IN_EV_KEY_DOWN,
        .code = (uint16_t)(i / 40u),
        .flags = KMTL_INPUT_FLAG_RAW,
      };
      assert(kmtl_input_mux_push_live(&mux, &r, kd));

      ts += 50000ULL;
      kmtl_input_event_t bd = {
        .timestamp_ns = ts,
        .type = KMTL_IN_EV_BTN_DOWN,
        .code = (uint16_t)(i % 3u),
        .flags = KMTL_INPUT_FLAG_RAW,
      };
      assert(kmtl_input_mux_push_live(&mux, &r, bd));
    } else if (i % 40 == 39) {
      ts += 50000ULL;
      kmtl_input_event_t ku = {
        .timestamp_ns = ts,
        .type = KMTL_IN_EV_KEY_UP,
        .code = (uint16_t)(i / 40u),
        .flags = KMTL_INPUT_FLAG_RAW,
      };
      assert(kmtl_input_mux_push_live(&mux, &r, ku));
      expect_key_up++;

      ts += 50000ULL;
      kmtl_input_event_t bu = {
        .timestamp_ns = ts,
        .type = KMTL_IN_EV_BTN_UP,
        .code = (uint16_t)((i - 20u) % 3u),
        .flags = KMTL_INPUT_FLAG_RAW,
      };
      assert(kmtl_input_mux_push_live(&mux, &r, bu));
      expect_btn_up++;
    }
  }

  /*
   * Part 2: 8000 Hz burst (125,000 ns spacing, 8000 moves + discrete UP/DOWN) with NO
   * intermediate draining to stress high-water coalescing and discrete retention!
   */
  for (uint32_t i = 0; i < 8000; i++) {
    ts += 125000ULL; /* 8000 Hz */
    int32_t dx = kmtl_double_to_q16(0.25);
    int32_t dy = kmtl_double_to_q16(-0.25);
    kmtl_input_event_t mv = {
      .timestamp_ns = ts,
      .type = KMTL_IN_EV_PTR_MOVE,
      .code = 0,
      .flags = KMTL_INPUT_FLAG_RAW,
      .dx_q16 = dx,
      .dy_q16 = dy,
    };
    assert(kmtl_input_mux_push_live(&mux, &r, mv));
    expect_dx += dx;
    expect_dy += dy;

    if (i % 200 == 100) {
      ts += 25000ULL;
      kmtl_input_event_t ku = {
        .timestamp_ns = ts,
        .type = KMTL_IN_EV_KEY_UP,
        .code = (uint16_t)(1000u + i / 200u),
        .flags = KMTL_INPUT_FLAG_RAW,
      };
      assert(kmtl_input_mux_push_live(&mux, &r, ku));
      expect_key_up++;

      ts += 25000ULL;
      kmtl_input_event_t bu = {
        .timestamp_ns = ts,
        .type = KMTL_IN_EV_BTN_UP,
        .code = 0u,
        .flags = KMTL_INPUT_FLAG_RAW,
      };
      assert(kmtl_input_mux_push_live(&mux, &r, bu));
      expect_btn_up++;
    }
  }

  int64_t got_dx = 0, got_dy = 0;
  uint32_t got_key_up = 0, got_btn_up = 0;
  uint64_t last_ts = 0;
  kmtl_input_poll_resp_t resp = {0};
  for (;;) {
    kmtl_input_event_t batch[KMTL_MAX_INPUT_BATCH];
    uint32_t n = kmtl_input_ring_poll(&r, batch, KMTL_MAX_INPUT_BATCH, &resp);
    if (n == 0) break;
    for (uint32_t k = 0; k < n; k++) {
      assert(batch[k].timestamp_ns >= last_ts);
      last_ts = batch[k].timestamp_ns;
      if (batch[k].type == KMTL_IN_EV_PTR_MOVE) {
        got_dx += batch[k].dx_q16;
        got_dy += batch[k].dy_q16;
      } else if (batch[k].type == KMTL_IN_EV_KEY_UP) {
        got_key_up++;
      } else if (batch[k].type == KMTL_IN_EV_BTN_UP) {
        got_btn_up++;
      }
    }
  }

  assert(got_key_up == expect_key_up && expect_key_up == 140);
  assert(got_btn_up == expect_btn_up && expect_btn_up == 140);
  assert(got_dx == expect_dx);
  assert(got_dy == expect_dy);
  assert(resp.dropped_count == 0);
  assert(resp.coalesced_count > 9000);
  kmtl_input_ring_destroy(&r);
}

static void test_gcmouse_tier_transitions_no_double_emit(void) {
  kmtl_input_ring_t r;
  uint32_t caps = KMTL_INPUT_CAP_REL_PTR | KMTL_INPUT_CAP_ABS_PTR |
                  KMTL_INPUT_CAP_SCROLL | KMTL_INPUT_CAP_GESTURE | KMTL_INPUT_CAP_TOUCH;
  assert(kmtl_input_ring_init(&r, 128, KMTL_INPUT_TIER_FRAME_SYNC, 0, caps));

  kmtl_input_mux_t mux;
  kmtl_input_mux_init(&mux, false, caps);
  kmtl_input_poll_resp_t resp = {0};

  /* 1. Focused without GCMouse -> FRAME_SYNC, OS NSEvent mouse deltas NOT suppressed. */
  mux.window_focused = true;
  assert(!kmtl_input_mux_sync(&mux, &r, 1000ULL, 0, 0, 0));
  assert(!mux.raw_active);
  assert(kmtl_input_ring_poll(&r, NULL, 0, &resp) == 0);
  assert(resp.caps.tier == KMTL_INPUT_TIER_FRAME_SYNC);
  assert(!kmtl_input_mux_suppress_os(&mux, KMTL_IN_EV_PTR_MOVE, false, false));
  assert(!kmtl_input_mux_suppress_os(&mux, KMTL_IN_EV_BTN_DOWN, false, false));

  /* 2. GCMouse connects while focused -> upgrades to RAW_HID, suppresses OS mouse deltas. */
  mux.raw_mouse_count = 1u;
  assert(kmtl_input_mux_sync(&mux, &r, 2000ULL, 0, 0, 0));
  assert(mux.raw_active);
  assert(kmtl_input_ring_poll(&r, NULL, 0, &resp) == 0);
  assert(resp.caps.tier == KMTL_INPUT_TIER_RAW_HID);
  assert(kmtl_input_mux_suppress_os(&mux, KMTL_IN_EV_PTR_MOVE, false, false));
  assert(kmtl_input_mux_suppress_os(&mux, KMTL_IN_EV_BTN_DOWN, false, false));
  assert(kmtl_input_mux_suppress_os(&mux, KMTL_IN_EV_BTN_UP, false, false));
  assert(kmtl_input_mux_suppress_os(&mux, KMTL_IN_EV_SCROLL, false, false));
  /* Trackpad precise scroll without recent raw scroll still passes through; keyboard never suppressed. */
  assert(!kmtl_input_mux_suppress_os(&mux, KMTL_IN_EV_SCROLL, true, false));
  assert(kmtl_input_mux_suppress_os(&mux, KMTL_IN_EV_SCROLL, true, true));
  assert(!kmtl_input_mux_suppress_os(&mux, KMTL_IN_EV_KEY_DOWN, false, false));
  assert(!kmtl_input_mux_suppress_os(&mux, KMTL_IN_EV_KEY_UP, false, false));

  /* Hold left (0) and side (3) buttons, then lose window focus -> fallback + synthetic BTN_UP! */
  kmtl_input_mux_note_btn(&mux, 0u, true);
  kmtl_input_mux_note_btn(&mux, 3u, true);
  mux.window_focused = false;
  assert(kmtl_input_mux_sync(&mux, &r, 3000ULL, KMTL_INPUT_MOD_SHIFT,
                             kmtl_double_to_q16(100.0), kmtl_double_to_q16(200.0)));
  assert(!mux.raw_active);
  assert(mux.raw_buttons_mask == 0u);

  kmtl_input_event_t evs[8];
  uint32_t n = kmtl_input_ring_poll(&r, evs, 8, &resp);
  assert(resp.caps.tier == KMTL_INPUT_TIER_FRAME_SYNC);
  assert(n == 2);
  assert(evs[0].type == KMTL_IN_EV_BTN_UP && evs[0].code == 0u);
  assert((evs[0].flags & KMTL_INPUT_FLAG_SYNTHETIC) != 0);
  assert((evs[0].flags & KMTL_INPUT_MOD_SHIFT) != 0);
  assert(evs[1].type == KMTL_IN_EV_BTN_UP && evs[1].code == 3u);
  assert((evs[1].flags & KMTL_INPUT_FLAG_SYNTHETIC) != 0);

  /* 3. Refocus while mouse still connected -> back to RAW_HID. */
  mux.window_focused = true;
  assert(kmtl_input_mux_sync(&mux, &r, 4000ULL, 0, 0, 0));
  assert(mux.raw_active);
  assert(kmtl_input_ring_poll(&r, NULL, 0, &resp) == 0);
  assert(resp.caps.tier == KMTL_INPUT_TIER_RAW_HID);

  /* 4. Hold right button (1) and disconnect GCMouse -> fallback + synthetic BTN_UP. */
  kmtl_input_mux_note_btn(&mux, 1u, true);
  mux.raw_mouse_count = 0u;
  assert(kmtl_input_mux_sync(&mux, &r, 5000ULL, 0, 0, 0));
  assert(!mux.raw_active);
  n = kmtl_input_ring_poll(&r, evs, 8, &resp);
  assert(resp.caps.tier == KMTL_INPUT_TIER_FRAME_SYNC);
  assert(n == 1 && evs[0].type == KMTL_IN_EV_BTN_UP && evs[0].code == 1u);

  /* 5. Headless display must NEVER report RAW_HID even if mouse count > 0 and focused. */
  kmtl_input_mux_init(&mux, true, caps);
  mux.raw_mouse_count = 2u;
  mux.window_focused = true;
  assert(!kmtl_input_mux_sync(&mux, &r, 6000ULL, 0, 0, 0));
  assert(!mux.raw_active);
  assert(kmtl_input_ring_poll(&r, NULL, 0, &resp) == 0);
  assert(resp.caps.tier == KMTL_INPUT_TIER_FRAME_SYNC);

  kmtl_input_ring_destroy(&r);
}

int main(void) {
  test_tiers_and_query_only();
  test_high_rate_stream_no_coalesce();
  test_pure_motion_flood_never_grows_ring();
  test_backpressure_coalesces_motion_never_drops_keys();
  test_discrete_flood_grows_without_dropping_keys();
  test_burst_4000hz_8000hz_monotonic_never_drop_up();
  test_gcmouse_tier_transitions_no_double_emit();
  printf("kmtl_input_test: PASS\n");
  return 0;
}
