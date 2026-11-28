/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "kmtl_hotplug.h"

#include <stdlib.h>
#include <string.h>

static bool rate_limiter_take(kmtl_rate_limiter_t *rl, uint64_t now_ns) {
  if (!rl->initialized) {
    rl->tokens = rl->burst;
    rl->last_ns = now_ns;
    rl->initialized = true;
  } else if (now_ns > rl->last_ns) {
    double dt_sec = (double)(now_ns - rl->last_ns) * 1e-9;
    rl->tokens += dt_sec * rl->rate_per_sec;
    if (rl->tokens > rl->burst) rl->tokens = rl->burst;
    rl->last_ns = now_ns;
  }
  if (rl->tokens < 1.0) return false;
  rl->tokens -= 1.0;
  return true;
}

bool kmtl_hotplug_init(kmtl_hotplug_mgr_t *mgr, uint32_t max_slots) {
  if (!mgr) return false;
  memset(mgr, 0, sizeof(*mgr));
  mgr->max_slots = max_slots ? max_slots : KMTL_HOTPLUG_DEFAULT_MAX_SLOTS;
  mgr->next_generation = 1u;
  mgr->limiter.rate_per_sec = KMTL_HOTPLUG_DEFAULT_RATE_PER_SEC;
  mgr->limiter.burst = KMTL_HOTPLUG_DEFAULT_BURST;
  mgr->limiter.tokens = KMTL_HOTPLUG_DEFAULT_BURST;
  return true;
}

void kmtl_hotplug_destroy(kmtl_hotplug_mgr_t *mgr) {
  if (!mgr) return;
  free(mgr->slots);
  memset(mgr, 0, sizeof(*mgr));
}

void kmtl_hotplug_set_rate_limit(kmtl_hotplug_mgr_t *mgr, double rate_per_sec, double burst) {
  if (!mgr) return;
  if (rate_per_sec <= 0.0) rate_per_sec = KMTL_HOTPLUG_DEFAULT_RATE_PER_SEC;
  if (burst < 1.0) burst = 1.0;
  mgr->limiter.rate_per_sec = rate_per_sec;
  mgr->limiter.burst = burst;
  mgr->limiter.tokens = burst;
  mgr->limiter.initialized = false;
}

uint32_t kmtl_hotplug_active_count(const kmtl_hotplug_mgr_t *mgr) {
  if (!mgr) return 0;
  uint32_t n = 0;
  for (size_t i = 0; i < mgr->count; i++) {
    if (mgr->slots[i].in_use &&
        (mgr->slots[i].state == KMTL_SLOT_STATE_ONLINE ||
         mgr->slots[i].state == KMTL_SLOT_STATE_REMOVAL_REQUESTED)) {
      n++;
    }
  }
  return n;
}

bool kmtl_hotplug_is_dormant(const kmtl_hotplug_mgr_t *mgr) {
  return kmtl_hotplug_active_count(mgr) == 0;
}

kmtl_hotplug_slot_t *kmtl_hotplug_find_slot(kmtl_hotplug_mgr_t *mgr, uint32_t slot_id) {
  if (!mgr) return NULL;
  for (size_t i = 0; i < mgr->count; i++) {
    if (mgr->slots[i].in_use && mgr->slots[i].slot_id == slot_id) {
      return &mgr->slots[i];
    }
  }
  return NULL;
}

const kmtl_hotplug_slot_t *kmtl_hotplug_find_slot_const(const kmtl_hotplug_mgr_t *mgr, uint32_t slot_id) {
  if (!mgr) return NULL;
  for (size_t i = 0; i < mgr->count; i++) {
    if (mgr->slots[i].in_use && mgr->slots[i].slot_id == slot_id) {
      return &mgr->slots[i];
    }
  }
  return NULL;
}

static bool pick_next_free_slot_id(const kmtl_hotplug_mgr_t *mgr, uint32_t *out_id) {
  for (uint32_t cand = 0; cand < UINT32_MAX; cand++) {
    if (!kmtl_hotplug_find_slot_const(mgr, cand)) {
      *out_id = cand;
      return true;
    }
  }
  return false;
}

int32_t kmtl_hotplug_attach(kmtl_hotplug_mgr_t *mgr,
                            uint64_t now_ns,
                            bool has_explicit_slot,
                            uint32_t explicit_slot_id,
                            uint64_t lease_min_ns,
                            uint64_t bar4_offset,
                            uint64_t bar4_size,
                            uint64_t private_vram_bytes,
                            uint32_t slot_flags,
                            const char *spec,
                            const struct kmtl_device_info *info,
                            uint32_t *out_slot_id,
                            uint32_t *out_generation) {
  if (!mgr || !info) return KMTL_ERR_INVAL;

  /* Enforce hard protocol minimum lease floor of 5 ms. */
  if (lease_min_ns == 0) {
    lease_min_ns = KMTL_MIN_LEASE_NS;
  } else if (lease_min_ns < KMTL_MIN_LEASE_NS) {
    return KMTL_ERR_INVAL;
  }

  if (kmtl_hotplug_active_count(mgr) >= mgr->max_slots) {
    return KMTL_ERR_NOSPC;
  }

  uint32_t slot_id = explicit_slot_id;
  if (has_explicit_slot) {
    if (kmtl_hotplug_find_slot_const(mgr, slot_id) != NULL) {
      return KMTL_ERR_BUSY;
    }
  } else {
    if (!pick_next_free_slot_id(mgr, &slot_id)) {
      return KMTL_ERR_NOSPC;
    }
  }

  if (!rate_limiter_take(&mgr->limiter, now_ns)) {
    return KMTL_ERR_BUSY;
  }

  kmtl_hotplug_slot_t *target = NULL;
  for (size_t i = 0; i < mgr->count; i++) {
    if (!mgr->slots[i].in_use) {
      target = &mgr->slots[i];
      break;
    }
  }
  if (!target) {
    if (mgr->count == mgr->cap) {
      size_t new_cap = mgr->cap ? mgr->cap * 2 : 16;
      kmtl_hotplug_slot_t *grown = realloc(mgr->slots, new_cap * sizeof(*grown));
      if (!grown) return KMTL_ERR_NOMEM;
      mgr->slots = grown;
      mgr->cap = new_cap;
    }
    target = &mgr->slots[mgr->count++];
  }

  memset(target, 0, sizeof(*target));
  uint32_t gen = mgr->next_generation++;
  if (mgr->next_generation == 0) mgr->next_generation = 1u;

  target->in_use = true;
  target->slot_id = slot_id;
  target->generation = gen;
  target->state = KMTL_SLOT_STATE_ONLINE;
  target->flags = slot_flags | KMTL_SLOT_FLAG_REMOVABLE;
  target->bar4_offset = bar4_offset;
  target->bar4_size = bar4_size;
  target->private_vram_bytes = private_vram_bytes;
  target->lease_min_ns = lease_min_ns;
  target->attached_at_ns = now_ns;
  if (spec && spec[0] != '\0') {
    size_t slen = strlen(spec);
    if (slen >= sizeof(target->spec)) slen = sizeof(target->spec) - 1;
    memcpy(target->spec, spec, slen);
    target->spec[slen] = '\0';
  }
  target->info = *info;

  mgr->topology_epoch++;
  if (out_slot_id) *out_slot_id = slot_id;
  if (out_generation) *out_generation = gen;
  return KMTL_OK;
}

int32_t kmtl_hotplug_begin_detach(kmtl_hotplug_mgr_t *mgr,
                                  uint32_t slot_id,
                                  uint64_t now_ns,
                                  bool bypass_rate_limit) {
  if (!mgr) return KMTL_ERR_INVAL;
  kmtl_hotplug_slot_t *slot = kmtl_hotplug_find_slot(mgr, slot_id);
  if (!slot || slot->state == KMTL_SLOT_STATE_OFFLINE || slot->state == KMTL_SLOT_STATE_REMOVED) {
    return KMTL_ERR_NOENT;
  }

  /* Enforce hard minimum attach lease floor. */
  uint64_t elapsed = (now_ns >= slot->attached_at_ns) ? (now_ns - slot->attached_at_ns) : 0;
  uint64_t floor_ns = slot->lease_min_ns >= KMTL_MIN_LEASE_NS ? slot->lease_min_ns : KMTL_MIN_LEASE_NS;
  if (elapsed < floor_ns) {
    return KMTL_ERR_BUSY;
  }

  if (!bypass_rate_limit && !rate_limiter_take(&mgr->limiter, now_ns)) {
    return KMTL_ERR_BUSY;
  }

  if (slot->state == KMTL_SLOT_STATE_ONLINE) {
    slot->state = KMTL_SLOT_STATE_REMOVAL_REQUESTED;
    mgr->topology_epoch++;
  }
  return KMTL_OK;
}

int32_t kmtl_hotplug_finish_detach(kmtl_hotplug_mgr_t *mgr,
                                   uint32_t slot_id,
                                   uint64_t zeroized_bytes) {
  if (!mgr) return KMTL_ERR_INVAL;
  kmtl_hotplug_slot_t *slot = kmtl_hotplug_find_slot(mgr, slot_id);
  if (!slot) return KMTL_ERR_NOENT;

  slot->state = KMTL_SLOT_STATE_REMOVED;
  slot->zeroized_bytes += zeroized_bytes;
  slot->zeroize_passes++;
  mgr->total_zeroize_passes++;
  mgr->total_zeroized_bytes += zeroized_bytes;
  slot->in_use = false;
  mgr->topology_epoch++;
  return KMTL_OK;
}

static int cmp_slot_ptrs(const void *a, const void *b) {
  const kmtl_hotplug_slot_t *sa = *(const kmtl_hotplug_slot_t *const *)a;
  const kmtl_hotplug_slot_t *sb = *(const kmtl_hotplug_slot_t *const *)b;
  if (sa->slot_id < sb->slot_id) return -1;
  if (sa->slot_id > sb->slot_id) return 1;
  return 0;
}

size_t kmtl_hotplug_encode_list(const kmtl_hotplug_mgr_t *mgr,
                                uint64_t start_index,
                                void *out_buf,
                                size_t out_cap) {
  if (!mgr || !out_buf || out_cap < sizeof(struct kmtl_list_devices_hdr)) return 0;

  const kmtl_hotplug_slot_t **active = NULL;
  uint32_t total = 0;
  if (mgr->count > 0) {
    active = calloc(mgr->count, sizeof(*active));
    if (!active) return 0;
    for (size_t i = 0; i < mgr->count; i++) {
      if (mgr->slots[i].in_use &&
          (mgr->slots[i].state == KMTL_SLOT_STATE_ONLINE ||
           mgr->slots[i].state == KMTL_SLOT_STATE_REMOVAL_REQUESTED)) {
        active[total++] = &mgr->slots[i];
      }
    }
    if (total > 1) {
      qsort(active, total, sizeof(*active), cmp_slot_ptrs);
    }
  }

  uint32_t max_entries = (uint32_t)((out_cap - sizeof(struct kmtl_list_devices_hdr)) /
                                    sizeof(struct kmtl_device_slot_info));
  uint32_t start = (start_index >= total) ? total : (uint32_t)start_index;
  uint32_t avail = total - start;
  uint32_t count = avail < max_entries ? avail : max_entries;

  struct kmtl_list_devices_hdr hdr;
  memset(&hdr, 0, sizeof(hdr));
  hdr.topology_epoch = mgr->topology_epoch;
  hdr.count = count;
  hdr.total_count = total;

  uint8_t *dst = (uint8_t *)out_buf;
  memcpy(dst, &hdr, sizeof(hdr));
  size_t written = sizeof(hdr);

  for (uint32_t i = 0; i < count; i++) {
    const kmtl_hotplug_slot_t *s = active[start + i];
    struct kmtl_device_slot_info ent;
    memset(&ent, 0, sizeof(ent));
    ent.slot_id = s->slot_id;
    ent.generation = s->generation;
    ent.state = s->state;
    ent.flags = s->flags;
    ent.bar4_offset = s->bar4_offset;
    ent.bar4_size = s->bar4_size;
    ent.private_vram_bytes = s->private_vram_bytes;
    ent.lease_min_ns = s->lease_min_ns;
    ent.info = s->info;
    memcpy(dst + written, &ent, sizeof(ent));
    written += sizeof(ent);
  }

  free(active);
  return written;
}
