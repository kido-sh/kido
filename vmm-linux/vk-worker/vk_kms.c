/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#define _GNU_SOURCE

#include "vk_kms.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__linux__) && !defined(KIDO_VK_KMS_NO_VULKAN)
#include <drm/drm.h>
#include <drm/drm_fourcc.h>
#include <drm/drm_mode.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

#ifndef DRM_FORMAT_XRGB8888
#define DRM_FORMAT_XRGB8888 0x34325258u
#endif
#ifndef DRM_FORMAT_MOD_LINEAR
#define DRM_FORMAT_MOD_LINEAR 0ULL
#endif
#ifndef DRM_MODE_FB_MODIFIERS
#define DRM_MODE_FB_MODIFIERS (1u << 1)
#endif
#ifndef DRM_CLIENT_CAP_UNIVERSAL_PLANES
#define DRM_CLIENT_CAP_UNIVERSAL_PLANES 2u
#endif
#ifndef DRM_CLIENT_CAP_ATOMIC
#define DRM_CLIENT_CAP_ATOMIC 3u
#endif
#ifndef DRM_PLANE_TYPE_PRIMARY
#define DRM_PLANE_TYPE_PRIMARY 1u
#endif
#endif

static bool parse_u32_range(const char *s, size_t len, uint32_t min_v, uint32_t max_v, uint32_t *out) {
  if (!s || len == 0u || len > 10u) return false;
  uint64_t val = 0ULL;
  for (size_t i = 0u; i < len; i++) {
    if (s[i] < '0' || s[i] > '9') return false;
    val = val * 10ULL + (uint64_t)(s[i] - '0');
    if (val > (uint64_t)max_v) return false;
  }
  if (val < (uint64_t)min_v) return false;
  *out = (uint32_t)val;
  return true;
}

static bool parse_mode_token(const char *tok, uint32_t *out_w, uint32_t *out_h, uint32_t *out_hz) {
  if (!tok || tok[0] == '\0') return false;
  const char *x = strchr(tok, 'x');
  if (!x) x = strchr(tok, 'X');
  if (!x) return false;
  const char *at = strchr(x + 1, '@');
  size_t w_len = (size_t)(x - tok);
  size_t h_len = at ? (size_t)(at - (x + 1)) : strlen(x + 1);
  uint32_t w = 0u, h = 0u, hz = 0u;
  if (!parse_u32_range(tok, w_len, 64u, 16384u, &w)) return false;
  if (!parse_u32_range(x + 1, h_len, 64u, 16384u, &h)) return false;
  if (at) {
    if (!parse_u32_range(at + 1, strlen(at + 1), 1u, 1000u, &hz)) return false;
  }
  *out_w = w;
  *out_h = h;
  *out_hz = hz;
  return true;
}

static bool valid_card_name(const char *s, char out_path[KIDO_KMS_CARD_MAX]) {
  if (!s || s[0] == '\0') return false;
  const char *num = NULL;
  if (strncmp(s, "/dev/dri/card", 13) == 0) {
    num = s + 13;
  } else if (strncmp(s, "card", 4) == 0) {
    num = s + 4;
  } else {
    return false;
  }
  uint32_t card_idx = 0u;
  if (!parse_u32_range(num, strlen(num), 0u, 63u, &card_idx)) return false;
  int n = snprintf(out_path, KIDO_KMS_CARD_MAX, "/dev/dri/card%u", card_idx);
  return n > 0 && (size_t)n < KIDO_KMS_CARD_MAX;
}

static bool valid_connector_name(const char *s) {
  if (!s || s[0] == '\0' || strlen(s) >= KIDO_KMS_CONN_MAX) return false;
  for (const char *p = s; *p; p++) {
    unsigned char c = (unsigned char)*p;
    if (!(isalnum(c) || c == '-' || c == '_')) return false;
  }
  return true;
}

bool kido_vk_kms_parse_spec(const char *raw, kido_vk_kms_spec_t *out) {
  if (!raw || !out || raw[0] == '\0') return false;
  memset(out, 0, sizeof(*out));

  char buf[160];
  size_t rlen = strlen(raw);
  if (rlen >= sizeof(buf)) return false;
  memcpy(buf, raw, rlen + 1u);

  /* Split up to 3 colon-separated tokens: CARD[:CONNECTOR[:WxH[@HZ]]] or auto[:WxH[@HZ]]. */
  char *parts[3] = {NULL, NULL, NULL};
  size_t nparts = 0u;
  char *cur = buf;
  for (;;) {
    if (nparts >= 3u) return false;
    parts[nparts++] = cur;
    char *colon = strchr(cur, ':');
    if (!colon) break;
    *colon = '\0';
    cur = colon + 1;
  }

  if (strcmp(parts[0], "auto") == 0) {
    out->auto_card = true;
    if (nparts == 1u) return true;
    if (nparts == 2u) {
      if (parse_mode_token(parts[1], &out->width, &out->height, &out->refresh_hz)) return true;
      if (valid_connector_name(parts[1])) {
        snprintf(out->connector, sizeof(out->connector), "%s", parts[1]);
        return true;
      }
      return false;
    }
    if (!valid_connector_name(parts[1])) return false;
    snprintf(out->connector, sizeof(out->connector), "%s", parts[1]);
    return parse_mode_token(parts[2], &out->width, &out->height, &out->refresh_hz);
  }

  if (!valid_card_name(parts[0], out->card_path)) return false;
  if (nparts == 1u) return true;
  if (nparts == 2u) {
    if (parse_mode_token(parts[1], &out->width, &out->height, &out->refresh_hz)) return true;
    if (valid_connector_name(parts[1])) {
      snprintf(out->connector, sizeof(out->connector), "%s", parts[1]);
      return true;
    }
    return false;
  }
  if (!valid_connector_name(parts[1])) return false;
  snprintf(out->connector, sizeof(out->connector), "%s", parts[1]);
  return parse_mode_token(parts[2], &out->width, &out->height, &out->refresh_hz);
}

int kido_vk_kms_select_mode(const kido_vk_kms_mode_t *modes,
                            size_t count,
                            const kido_vk_kms_spec_t *spec) {
  if (!modes || count == 0u || !spec) return -1;

  int best_idx = -1;
  int64_t best_score = INT64_MIN;

  for (size_t i = 0u; i < count; i++) {
    const kido_vk_kms_mode_t *m = &modes[i];
    if (m->width == 0u || m->height == 0u) continue;
    int64_t score = 0;

    if (spec->width > 0u && spec->height > 0u) {
      bool exact_dim = (m->width == spec->width && m->height == spec->height);
      if (exact_dim) {
        score += 1000000000LL;
      } else {
        int64_t dw = (int64_t)m->width - (int64_t)spec->width;
        int64_t dh = (int64_t)m->height - (int64_t)spec->height;
        if (dw < 0) dw = -dw;
        if (dh < 0) dh = -dh;
        score -= (dw + dh) * 1000LL;
      }
      if (spec->refresh_hz > 0u) {
        int64_t dr = (int64_t)m->refresh_hz - (int64_t)spec->refresh_hz;
        if (dr < 0) dr = -dr;
        if (dr <= 1) {
          score += 10000000LL;
        } else {
          score -= dr * 10000LL;
        }
      } else {
        score += (int64_t)m->refresh_hz * 100LL;
      }
      if ((m->type & KIDO_KMS_MODE_TYPE_PREFERRED) != 0u) {
        score += 10LL;
      }
    } else {
      if ((m->type & KIDO_KMS_MODE_TYPE_PREFERRED) != 0u) {
        score += 1000000000LL;
      }
      if (spec->refresh_hz > 0u) {
        int64_t dr = (int64_t)m->refresh_hz - (int64_t)spec->refresh_hz;
        if (dr < 0) dr = -dr;
        if (dr <= 1) score += 10000000LL;
        else score -= dr * 10000LL;
      } else {
        score += (int64_t)m->refresh_hz * 100LL;
      }
      score += (int64_t)m->width * (int64_t)m->height / 1000LL;
    }

    if (score > best_score) {
      best_score = score;
      best_idx = (int)i;
    }
  }
  return best_idx;
}

void kido_vk_kms_ring_init(kido_vk_kms_ring_t *r) {
  if (!r) return;
  memset(r, 0, sizeof(*r));
}

int kido_vk_kms_ring_acquire(kido_vk_kms_ring_t *r) {
  if (!r) return -1;
  for (uint32_t k = 0u; k < KIDO_KMS_SLOTS; k++) {
    uint32_t idx = (r->next_cursor + k) % KIDO_KMS_SLOTS;
    if (r->state[idx] == KIDO_KMS_SLOT_FREE) {
      r->next_cursor = (idx + 1u) % KIDO_KMS_SLOTS;
      return (int)idx;
    }
  }
  return -1;
}

bool kido_vk_kms_ring_mark_pending(kido_vk_kms_ring_t *r, uint32_t slot, bool sync_modeset) {
  if (!r || slot >= KIDO_KMS_SLOTS || r->state[slot] != KIDO_KMS_SLOT_FREE) return false;
  if (sync_modeset) {
    if (r->has_on_screen && r->on_screen_slot != slot) {
      r->state[r->on_screen_slot] = KIDO_KMS_SLOT_FREE;
    }
    r->state[slot] = KIDO_KMS_SLOT_ON_SCREEN;
    r->has_on_screen = true;
    r->on_screen_slot = slot;
    r->flips_submitted++;
    r->flips_completed++;
    return true;
  }
  if (r->has_pending) return false;
  r->state[slot] = KIDO_KMS_SLOT_PENDING;
  r->has_pending = true;
  r->pending_slot = slot;
  r->flips_submitted++;
  return true;
}

bool kido_vk_kms_ring_complete_flip(kido_vk_kms_ring_t *r, uint32_t slot) {
  if (!r || slot >= KIDO_KMS_SLOTS || !r->has_pending || r->pending_slot != slot) return false;
  if (r->state[slot] != KIDO_KMS_SLOT_PENDING) return false;
  if (r->has_on_screen && r->on_screen_slot != slot) {
    r->state[r->on_screen_slot] = KIDO_KMS_SLOT_FREE;
  }
  r->state[slot] = KIDO_KMS_SLOT_ON_SCREEN;
  r->has_on_screen = true;
  r->on_screen_slot = slot;
  r->has_pending = false;
  r->flips_completed++;
  return true;
}

void kido_vk_kms_ring_abort_pending(kido_vk_kms_ring_t *r, uint32_t slot) {
  if (!r || slot >= KIDO_KMS_SLOTS) return;
  if (r->has_pending && r->pending_slot == slot) {
    r->state[slot] = KIDO_KMS_SLOT_FREE;
    r->has_pending = false;
  }
}

void kido_vk_kms_clean_cpu_scanout(const void *ptr, size_t len) {
  if (!ptr || len == 0u) return;
#if defined(__aarch64__) && defined(__linux__)
  uint64_t ctr = 0ULL;
  __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
  size_t line = (size_t)(4u << ((ctr >> 16) & 0xFu));
  if (line < 16u || line > 256u) line = 64u;
  uintptr_t addr = (uintptr_t)ptr & ~(uintptr_t)(line - 1u);
  uintptr_t end = (uintptr_t)ptr + len;
  for (uintptr_t p = addr; p < end; p += line) {
    __asm__ volatile("dc cvac, %0" : : "r"(p) : "memory");
  }
  __asm__ volatile("dsb sy" : : : "memory");
#else
  (void)ptr;
  (void)len;
#endif
}

#if defined(__linux__) && !defined(KIDO_VK_KMS_NO_VULKAN)

static uint64_t kms_monotonic_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int drm_ioctl_retry(int fd, unsigned long req, void *arg) {
  int r;
  do {
    r = ioctl(fd, req, arg);
  } while (r < 0 && (errno == EINTR || errno == EAGAIN));
  return r;
}

static const char *drm_conn_type_name(uint32_t type) {
  switch (type) {
  case DRM_MODE_CONNECTOR_VGA: return "VGA";
  case DRM_MODE_CONNECTOR_DVII: return "DVI-I";
  case DRM_MODE_CONNECTOR_DVID: return "DVI-D";
  case DRM_MODE_CONNECTOR_DVIA: return "DVI-A";
  case DRM_MODE_CONNECTOR_Composite: return "Composite";
  case DRM_MODE_CONNECTOR_SVIDEO: return "SVIDEO";
  case DRM_MODE_CONNECTOR_LVDS: return "LVDS";
  case DRM_MODE_CONNECTOR_Component: return "Component";
  case DRM_MODE_CONNECTOR_9PinDIN: return "DIN";
  case DRM_MODE_CONNECTOR_DisplayPort: return "DP";
  case DRM_MODE_CONNECTOR_HDMIA: return "HDMI-A";
  case DRM_MODE_CONNECTOR_HDMIB: return "HDMI-B";
  case DRM_MODE_CONNECTOR_TV: return "TV";
  case DRM_MODE_CONNECTOR_eDP: return "eDP";
  case DRM_MODE_CONNECTOR_VIRTUAL: return "Virtual";
  case DRM_MODE_CONNECTOR_DSI: return "DSI";
  case DRM_MODE_CONNECTOR_DPI: return "DPI";
  default: return "Unknown";
  }
}

static uint32_t mode_refresh_hz(const struct drm_mode_modeinfo *m) {
  if (m->vrefresh > 0u) return m->vrefresh;
  if (m->htotal == 0u || m->vtotal == 0u) return 60u;
  uint64_t num = (uint64_t)m->clock * 1000ULL;
  uint64_t den = (uint64_t)m->htotal * (uint64_t)m->vtotal;
  if (m->vscan > 1u) den *= (uint64_t)m->vscan;
  if (den == 0ULL) return 60u;
  return (uint32_t)((num + den / 2ULL) / den);
}

static bool drm_find_prop_id(int fd,
                             uint32_t obj_id,
                             uint32_t obj_type,
                             const char *prop_name,
                             uint32_t *out_prop_id,
                             uint64_t *out_val) {
  struct drm_mode_obj_get_properties gp;
  memset(&gp, 0, sizeof(gp));
  gp.obj_id = obj_id;
  gp.obj_type = obj_type;
  if (drm_ioctl_retry(fd, DRM_IOCTL_MODE_OBJ_GETPROPERTIES, &gp) != 0 || gp.count_props == 0u) {
    return false;
  }
  uint32_t *pids = (uint32_t *)calloc(gp.count_props, sizeof(uint32_t));
  uint64_t *pvals = (uint64_t *)calloc(gp.count_props, sizeof(uint64_t));
  if (!pids || !pvals) {
    free(pids);
    free(pvals);
    return false;
  }
  gp.props_ptr = (uint64_t)(uintptr_t)pids;
  gp.prop_values_ptr = (uint64_t)(uintptr_t)pvals;
  bool found = false;
  if (drm_ioctl_retry(fd, DRM_IOCTL_MODE_OBJ_GETPROPERTIES, &gp) == 0) {
    for (uint32_t i = 0u; i < gp.count_props; i++) {
      struct drm_mode_get_property prop;
      memset(&prop, 0, sizeof(prop));
      prop.prop_id = pids[i];
      if (drm_ioctl_retry(fd, DRM_IOCTL_MODE_GETPROPERTY, &prop) == 0 &&
          strcmp(prop.name, prop_name) == 0) {
        if (out_prop_id) *out_prop_id = pids[i];
        if (out_val) *out_val = pvals[i];
        found = true;
        break;
      }
    }
  }
  free(pids);
  free(pvals);
  return found;
}

static int kms_find_mem_type(const VkPhysicalDeviceMemoryProperties *mp,
                             uint32_t type_bits,
                             VkMemoryPropertyFlags req) {
  for (uint32_t i = 0u; i < mp->memoryTypeCount; i++) {
    if ((type_bits & (1u << i)) && ((mp->memoryTypes[i].propertyFlags & req) == req)) {
      return (int)i;
    }
  }
  return -1;
}

static bool kms_try_open_card(kido_vk_kms_t *kms,
                              const char *card_path,
                              const kido_vk_kms_spec_t *spec,
                              bool verbose_err) {
  int fd = open(card_path, O_RDWR | O_CLOEXEC);
  if (fd < 0) {
    if (verbose_err) {
      fprintf(stderr, "kido-vk-worker: kms open(%s) failed: %s\n", card_path, strerror(errno));
    }
    return false;
  }

  struct drm_set_client_cap cap_up = {.capability = DRM_CLIENT_CAP_UNIVERSAL_PLANES, .value = 1u};
  struct drm_set_client_cap cap_at = {.capability = DRM_CLIENT_CAP_ATOMIC, .value = 1u};
  if (drm_ioctl_retry(fd, DRM_IOCTL_SET_CLIENT_CAP, &cap_up) != 0 ||
      drm_ioctl_retry(fd, DRM_IOCTL_SET_CLIENT_CAP, &cap_at) != 0) {
    if (verbose_err) {
      fprintf(stderr, "kido-vk-worker: kms %s lacks atomic/universal-planes support (%s)\n",
              card_path, strerror(errno));
    }
    close(fd);
    return false;
  }

  struct drm_mode_card_res res;
  memset(&res, 0, sizeof(res));
  if (drm_ioctl_retry(fd, DRM_IOCTL_MODE_GETRESOURCES, &res) != 0 ||
      res.count_connectors == 0u || res.count_crtcs == 0u) {
    close(fd);
    return false;
  }

  uint32_t *conn_ids = (uint32_t *)calloc(res.count_connectors, sizeof(uint32_t));
  uint32_t *crtc_ids = (uint32_t *)calloc(res.count_crtcs, sizeof(uint32_t));
  uint32_t *enc_ids = res.count_encoders ? (uint32_t *)calloc(res.count_encoders, sizeof(uint32_t)) : NULL;
  uint32_t *fb_ids = res.count_fbs ? (uint32_t *)calloc(res.count_fbs, sizeof(uint32_t)) : NULL;
  if (!conn_ids || !crtc_ids) {
    free(conn_ids); free(crtc_ids); free(enc_ids); free(fb_ids);
    close(fd);
    return false;
  }
  res.connector_id_ptr = (uint64_t)(uintptr_t)conn_ids;
  res.crtc_id_ptr = (uint64_t)(uintptr_t)crtc_ids;
  res.encoder_id_ptr = (uint64_t)(uintptr_t)enc_ids;
  res.fb_id_ptr = (uint64_t)(uintptr_t)fb_ids;
  if (drm_ioctl_retry(fd, DRM_IOCTL_MODE_GETRESOURCES, &res) != 0) {
    free(conn_ids); free(crtc_ids); free(enc_ids); free(fb_ids);
    close(fd);
    return false;
  }

  uint32_t chosen_conn = 0u;
  uint32_t chosen_crtc = 0u;
  uint32_t chosen_crtc_idx = 0u;
  struct drm_mode_modeinfo chosen_mode;
  memset(&chosen_mode, 0, sizeof(chosen_mode));
  char chosen_cname[KIDO_KMS_CONN_MAX] = {0};

  for (uint32_t ci = 0u; ci < res.count_connectors && chosen_conn == 0u; ci++) {
    struct drm_mode_get_connector gc;
    memset(&gc, 0, sizeof(gc));
    gc.connector_id = conn_ids[ci];
    if (drm_ioctl_retry(fd, DRM_IOCTL_MODE_GETCONNECTOR, &gc) != 0) continue;
    if (gc.connection != 1u /* DRM_MODE_CONNECTED */ || gc.count_modes == 0u) continue;

    char cname[KIDO_KMS_CONN_MAX];
    snprintf(cname, sizeof(cname), "%s-%u", drm_conn_type_name(gc.connector_type), gc.connector_type_id);
    if (spec->connector[0] != '\0' && strcmp(spec->connector, cname) != 0) continue;

    struct drm_mode_modeinfo *modes =
        (struct drm_mode_modeinfo *)calloc(gc.count_modes, sizeof(*modes));
    uint32_t *c_encs = gc.count_encoders ? (uint32_t *)calloc(gc.count_encoders, sizeof(uint32_t)) : NULL;
    uint32_t *c_props = gc.count_props ? (uint32_t *)calloc(gc.count_props, sizeof(uint32_t)) : NULL;
    uint64_t *c_pvals = gc.count_props ? (uint64_t *)calloc(gc.count_props, sizeof(uint64_t)) : NULL;
    if (!modes) {
      free(c_encs); free(c_props); free(c_pvals);
      continue;
    }
    gc.modes_ptr = (uint64_t)(uintptr_t)modes;
    gc.encoders_ptr = (uint64_t)(uintptr_t)c_encs;
    gc.props_ptr = (uint64_t)(uintptr_t)c_props;
    gc.prop_values_ptr = (uint64_t)(uintptr_t)c_pvals;
    if (drm_ioctl_retry(fd, DRM_IOCTL_MODE_GETCONNECTOR, &gc) != 0 || gc.count_modes == 0u) {
      free(modes); free(c_encs); free(c_props); free(c_pvals);
      continue;
    }

    kido_vk_kms_mode_t *smodes = (kido_vk_kms_mode_t *)calloc(gc.count_modes, sizeof(*smodes));
    if (smodes) {
      for (uint32_t mi = 0u; mi < gc.count_modes; mi++) {
        smodes[mi].width = modes[mi].hdisplay;
        smodes[mi].height = modes[mi].vdisplay;
        smodes[mi].refresh_hz = mode_refresh_hz(&modes[mi]);
        smodes[mi].type = modes[mi].type;
      }
      int midx = kido_vk_kms_select_mode(smodes, gc.count_modes, spec);
      free(smodes);
      if (midx >= 0 && (uint32_t)midx < gc.count_modes) {
        /* Find compatible CRTC via current encoder first, then any connector encoder. */
        uint32_t cand_crtc = 0u;
        uint32_t cand_idx = 0u;
        if (gc.encoder_id != 0u) {
          struct drm_mode_get_encoder ge;
          memset(&ge, 0, sizeof(ge));
          ge.encoder_id = gc.encoder_id;
          if (drm_ioctl_retry(fd, DRM_IOCTL_MODE_GETENCODER, &ge) == 0 && ge.crtc_id != 0u) {
            for (uint32_t k = 0u; k < res.count_crtcs; k++) {
              if (crtc_ids[k] == ge.crtc_id) {
                cand_crtc = ge.crtc_id;
                cand_idx = k;
                break;
              }
            }
          }
        }
        for (uint32_t ei = 0u; ei < gc.count_encoders && cand_crtc == 0u; ei++) {
          struct drm_mode_get_encoder ge;
          memset(&ge, 0, sizeof(ge));
          ge.encoder_id = c_encs[ei];
          if (drm_ioctl_retry(fd, DRM_IOCTL_MODE_GETENCODER, &ge) != 0) continue;
          for (uint32_t k = 0u; k < res.count_crtcs; k++) {
            if ((ge.possible_crtcs & (1u << k)) != 0u) {
              cand_crtc = crtc_ids[k];
              cand_idx = k;
              break;
            }
          }
        }
        if (cand_crtc != 0u) {
          chosen_conn = gc.connector_id;
          chosen_crtc = cand_crtc;
          chosen_crtc_idx = cand_idx;
          chosen_mode = modes[midx];
          snprintf(chosen_cname, sizeof(chosen_cname), "%s", cname);
        }
      }
    }
    free(modes); free(c_encs); free(c_props); free(c_pvals);
  }
  free(conn_ids); free(crtc_ids); free(enc_ids); free(fb_ids);

  if (chosen_conn == 0u || chosen_crtc == 0u) {
    if (verbose_err) {
      fprintf(stderr, "kido-vk-worker: kms %s has no matching connected display\n", card_path);
    }
    close(fd);
    return false;
  }

  /* Acquire DRM master (fail closed with clear diagnostic if another compositor owns card). */
  if (drm_ioctl_retry(fd, DRM_IOCTL_SET_MASTER, NULL) != 0) {
    fprintf(stderr,
            "kido-vk-worker: kms DRM_IOCTL_SET_MASTER on %s (%s) failed: %s "
            "(another display manager / compositor may hold DRM master)\n",
            card_path, chosen_cname, strerror(errno));
    close(fd);
    return false;
  }

  /* Find primary plane for chosen_crtc_idx. */
  struct drm_mode_get_plane_res pres;
  memset(&pres, 0, sizeof(pres));
  uint32_t chosen_plane = 0u;
  if (drm_ioctl_retry(fd, DRM_IOCTL_MODE_GETPLANERESOURCES, &pres) == 0 && pres.count_planes > 0u) {
    uint32_t *pids = (uint32_t *)calloc(pres.count_planes, sizeof(uint32_t));
    if (pids) {
      pres.plane_id_ptr = (uint64_t)(uintptr_t)pids;
      if (drm_ioctl_retry(fd, DRM_IOCTL_MODE_GETPLANERESOURCES, &pres) == 0) {
        for (uint32_t pi = 0u; pi < pres.count_planes; pi++) {
          struct drm_mode_get_plane gp;
          memset(&gp, 0, sizeof(gp));
          gp.plane_id = pids[pi];
          if (drm_ioctl_retry(fd, DRM_IOCTL_MODE_GETPLANE, &gp) != 0) continue;
          if ((gp.possible_crtcs & (1u << chosen_crtc_idx)) == 0u) continue;
          uint64_t ptype = 0ULL;
          if (drm_find_prop_id(fd, pids[pi], DRM_MODE_OBJECT_PLANE, "type", NULL, &ptype) &&
              ptype == DRM_PLANE_TYPE_PRIMARY) {
            chosen_plane = pids[pi];
            break;
          }
        }
      }
      free(pids);
    }
  }
  if (chosen_plane == 0u) {
    fprintf(stderr, "kido-vk-worker: kms %s (%s) has no primary plane for crtc %u\n",
            card_path, chosen_cname, chosen_crtc);
    (void)drm_ioctl_retry(fd, DRM_IOCTL_DROP_MASTER, NULL);
    close(fd);
    return false;
  }

  /* Resolve required atomic property IDs. */
  bool props_ok =
      drm_find_prop_id(fd, chosen_conn, DRM_MODE_OBJECT_CONNECTOR, "CRTC_ID", &kms->prop_conn_crtc_id, NULL) &&
      drm_find_prop_id(fd, chosen_crtc, DRM_MODE_OBJECT_CRTC, "ACTIVE", &kms->prop_crtc_active, NULL) &&
      drm_find_prop_id(fd, chosen_crtc, DRM_MODE_OBJECT_CRTC, "MODE_ID", &kms->prop_crtc_mode_id, NULL) &&
      drm_find_prop_id(fd, chosen_plane, DRM_MODE_OBJECT_PLANE, "FB_ID", &kms->prop_plane_fb_id, NULL) &&
      drm_find_prop_id(fd, chosen_plane, DRM_MODE_OBJECT_PLANE, "CRTC_ID", &kms->prop_plane_crtc_id, NULL) &&
      drm_find_prop_id(fd, chosen_plane, DRM_MODE_OBJECT_PLANE, "SRC_X", &kms->prop_plane_src_x, NULL) &&
      drm_find_prop_id(fd, chosen_plane, DRM_MODE_OBJECT_PLANE, "SRC_Y", &kms->prop_plane_src_y, NULL) &&
      drm_find_prop_id(fd, chosen_plane, DRM_MODE_OBJECT_PLANE, "SRC_W", &kms->prop_plane_src_w, NULL) &&
      drm_find_prop_id(fd, chosen_plane, DRM_MODE_OBJECT_PLANE, "SRC_H", &kms->prop_plane_src_h, NULL) &&
      drm_find_prop_id(fd, chosen_plane, DRM_MODE_OBJECT_PLANE, "CRTC_X", &kms->prop_plane_crtc_x, NULL) &&
      drm_find_prop_id(fd, chosen_plane, DRM_MODE_OBJECT_PLANE, "CRTC_Y", &kms->prop_plane_crtc_y, NULL) &&
      drm_find_prop_id(fd, chosen_plane, DRM_MODE_OBJECT_PLANE, "CRTC_W", &kms->prop_plane_crtc_w, NULL) &&
      drm_find_prop_id(fd, chosen_plane, DRM_MODE_OBJECT_PLANE, "CRTC_H", &kms->prop_plane_crtc_h, NULL);
  if (!props_ok) {
    fprintf(stderr, "kido-vk-worker: kms %s (%s) missing required atomic KMS properties\n",
            card_path, chosen_cname);
    (void)drm_ioctl_retry(fd, DRM_IOCTL_DROP_MASTER, NULL);
    close(fd);
    return false;
  }
  kms->has_in_fence_prop = drm_find_prop_id(fd, chosen_plane, DRM_MODE_OBJECT_PLANE,
                                            "IN_FENCE_FD", &kms->prop_plane_in_fence_fd, NULL);

  struct drm_mode_create_blob cb;
  memset(&cb, 0, sizeof(cb));
  cb.data = (uint64_t)(uintptr_t)&chosen_mode;
  cb.length = (uint32_t)sizeof(chosen_mode);
  if (drm_ioctl_retry(fd, DRM_IOCTL_MODE_CREATEPROPBLOB, &cb) != 0 || cb.blob_id == 0u) {
    fprintf(stderr, "kido-vk-worker: kms create mode blob failed: %s\n", strerror(errno));
    (void)drm_ioctl_retry(fd, DRM_IOCTL_DROP_MASTER, NULL);
    close(fd);
    return false;
  }

  kms->drm_fd = fd;
  snprintf(kms->card_path, sizeof(kms->card_path), "%s", card_path);
  snprintf(kms->connector_name, sizeof(kms->connector_name), "%s", chosen_cname);
  kms->width = chosen_mode.hdisplay;
  kms->height = chosen_mode.vdisplay;
  kms->refresh_hz = mode_refresh_hz(&chosen_mode);
  kms->conn_id = chosen_conn;
  kms->crtc_id = chosen_crtc;
  kms->crtc_idx = chosen_crtc_idx;
  kms->plane_id = chosen_plane;
  kms->mode_blob_id = cb.blob_id;
  return true;
}

static bool kms_alloc_scanout_slots(kido_vk_kms_t *kms,
                                    const VkPhysicalDeviceMemoryProperties *mem_props) {
  VkFormatProperties fp;
  vkGetPhysicalDeviceFormatProperties(kms->phys_dev, VK_FORMAT_B8G8R8A8_UNORM, &fp);
  kms->linear_blit_dst = (fp.linearTilingFeatures & VK_FORMAT_FEATURE_BLIT_DST_BIT) != 0u;

  if (!kms->linear_blit_dst) {
    /* Allocate reusable optimal BGRA8 intermediate image for GPU blit/format conversion. */
    VkImageCreateInfo mici = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO,
        .imageType = VK_IMAGE_TYPE_2D,
        .format = VK_FORMAT_B8G8R8A8_UNORM,
        .extent = {kms->width, kms->height, 1u},
        .mipLevels = 1u,
        .arrayLayers = 1u,
        .samples = VK_SAMPLE_COUNT_1_BIT,
        .tiling = VK_IMAGE_TILING_OPTIMAL,
        .usage = VK_IMAGE_USAGE_TRANSFER_SRC_BIT | VK_IMAGE_USAGE_TRANSFER_DST_BIT,
        .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
        .initialLayout = VK_IMAGE_LAYOUT_UNDEFINED,
    };
    if (vkCreateImage(kms->device, &mici, NULL, &kms->mid_image) != VK_SUCCESS) return false;
    VkMemoryRequirements mmr;
    vkGetImageMemoryRequirements(kms->device, kms->mid_image, &mmr);
    int mtype = kms_find_mem_type(mem_props, mmr.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
    if (mtype < 0) mtype = kms_find_mem_type(mem_props, mmr.memoryTypeBits, 0u);
    if (mtype < 0) return false;
    VkMemoryAllocateInfo mmai = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
        .allocationSize = mmr.size,
        .memoryTypeIndex = (uint32_t)mtype,
    };
    if (vkAllocateMemory(kms->device, &mmai, NULL, &kms->mid_memory) != VK_SUCCESS ||
        vkBindImageMemory(kms->device, kms->mid_image, kms->mid_memory, 0ULL) != VK_SUCCESS) {
      return false;
    }
    kms->mid_layout = VK_IMAGE_LAYOUT_UNDEFINED;
  }

  for (uint32_t i = 0u; i < KIDO_KMS_SLOTS; i++) {
    kido_vk_kms_slot_t *s = &kms->slots[i];
    s->dmabuf_fd = -1;
    s->layout = VK_IMAGE_LAYOUT_UNDEFINED;

    bool slot_backed = false;
    /* Path A: DRM DUMB buffer -> PRIME_HANDLE_TO_FD -> Vulkan DMA-BUF import (works on import-only GPUs like Mali-G720). */
    if (kms->has_drm_mod && kms->pfn_get_mem_fd_props) {
      struct drm_mode_create_dumb cd;
      memset(&cd, 0, sizeof(cd));
      cd.width = kms->width;
      cd.height = kms->height;
      cd.bpp = 32u;
      if (drm_ioctl_retry(kms->drm_fd, DRM_IOCTL_MODE_CREATE_DUMB, &cd) == 0 && cd.handle != 0u) {
        struct drm_prime_handle ph;
        memset(&ph, 0, sizeof(ph));
        ph.handle = cd.handle;
        ph.flags = DRM_CLOEXEC | DRM_RDWR;
        if (drm_ioctl_retry(kms->drm_fd, DRM_IOCTL_PRIME_HANDLE_TO_FD, &ph) == 0 && ph.fd >= 0) {
          VkSubresourceLayout plane0 = {.offset = 0ULL, .size = 0ULL, .rowPitch = cd.pitch};
          VkExternalMemoryImageCreateInfo emici = {
              .sType = VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO,
              .handleTypes = VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT,
          };
          VkImageDrmFormatModifierExplicitCreateInfoEXT mod_exp = {
              .sType = VK_STRUCTURE_TYPE_IMAGE_DRM_FORMAT_MODIFIER_EXPLICIT_CREATE_INFO_EXT,
              .pNext = &emici,
              .drmFormatModifier = DRM_FORMAT_MOD_LINEAR,
              .drmFormatModifierPlaneCount = 1u,
              .pPlaneLayouts = &plane0,
          };
          VkImageCreateInfo ici = {
              .sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO,
              .pNext = &mod_exp,
              .imageType = VK_IMAGE_TYPE_2D,
              .format = VK_FORMAT_B8G8R8A8_UNORM,
              .extent = {kms->width, kms->height, 1u},
              .mipLevels = 1u,
              .arrayLayers = 1u,
              .samples = VK_SAMPLE_COUNT_1_BIT,
              .tiling = VK_IMAGE_TILING_DRM_FORMAT_MODIFIER_EXT,
              .usage = VK_IMAGE_USAGE_TRANSFER_DST_BIT | VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT,
              .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
              .initialLayout = VK_IMAGE_LAYOUT_UNDEFINED,
          };
          if (vkCreateImage(kms->device, &ici, NULL, &s->image) == VK_SUCCESS) {
            VkMemoryRequirements mr;
            vkGetImageMemoryRequirements(kms->device, s->image, &mr);
            VkMemoryFdPropertiesKHR fdp = {.sType = VK_STRUCTURE_TYPE_MEMORY_FD_PROPERTIES_KHR};
            if (kms->pfn_get_mem_fd_props(kms->device, VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT,
                                          ph.fd, &fdp) == VK_SUCCESS) {
              uint32_t valid_bits = mr.memoryTypeBits & fdp.memoryTypeBits;
              int mtype = kms_find_mem_type(mem_props, valid_bits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
              if (mtype < 0) mtype = kms_find_mem_type(mem_props, valid_bits, 0u);
              if (mtype >= 0) {
                int imp_fd = dup(ph.fd);
                if (imp_fd >= 0) {
                  VkMemoryDedicatedAllocateInfo dai = {
                      .sType = VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO,
                      .image = s->image,
                  };
                  VkImportMemoryFdInfoKHR imfi = {
                      .sType = VK_STRUCTURE_TYPE_IMPORT_MEMORY_FD_INFO_KHR,
                      .pNext = &dai,
                      .handleType = VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT,
                      .fd = imp_fd,
                  };
                  VkMemoryAllocateInfo mai = {
                      .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
                      .pNext = &imfi,
                      .allocationSize = mr.size,
                      .memoryTypeIndex = (uint32_t)mtype,
                  };
                  if (vkAllocateMemory(kms->device, &mai, NULL, &s->memory) == VK_SUCCESS) {
                    /* Vulkan took ownership of imp_fd on success. */
                    if (vkBindImageMemory(kms->device, s->image, s->memory, 0ULL) == VK_SUCCESS) {
                      s->gem_handle = cd.handle;
                      s->is_dumb_bo = true;
                      s->dmabuf_fd = ph.fd;
                      s->stride = cd.pitch;
                      s->offset = 0u;
                      slot_backed = true;
                    }
                  } else {
                    close(imp_fd);
                  }
                }
              }
            }
          }
          if (!slot_backed) {
            if (s->memory) { vkFreeMemory(kms->device, s->memory, NULL); s->memory = VK_NULL_HANDLE; }
            if (s->image) { vkDestroyImage(kms->device, s->image, NULL); s->image = VK_NULL_HANDLE; }
            close(ph.fd);
          }
        }
        if (!slot_backed) {
          struct drm_mode_destroy_dumb dd = {.handle = cd.handle};
          (void)drm_ioctl_retry(kms->drm_fd, DRM_IOCTL_MODE_DESTROY_DUMB, &dd);
        }
      }
    }

    /* Path B: Fallback Vulkan-exported DMA-BUF -> DRM PRIME_FD_TO_HANDLE. */
    if (!slot_backed) {
      if (!kms->pfn_get_mem_fd) {
        fprintf(stderr, "kido-vk-worker: kms scanout slot %u failed both DUMB import and Vulkan export\n", i);
        return false;
      }
      VkExternalMemoryImageCreateInfo emici = {
          .sType = VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO,
          .handleTypes = VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT,
      };
      VkImageCreateInfo ici = {
          .sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO,
          .pNext = &emici,
          .imageType = VK_IMAGE_TYPE_2D,
          .format = VK_FORMAT_B8G8R8A8_UNORM,
          .extent = {kms->width, kms->height, 1u},
          .mipLevels = 1u,
          .arrayLayers = 1u,
          .samples = VK_SAMPLE_COUNT_1_BIT,
          .tiling = VK_IMAGE_TILING_LINEAR,
          .usage = VK_IMAGE_USAGE_TRANSFER_DST_BIT | VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT,
          .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
          .initialLayout = VK_IMAGE_LAYOUT_UNDEFINED,
      };
      VkResult img_vr = vkCreateImage(kms->device, &ici, NULL, &s->image);
      if (img_vr != VK_SUCCESS) {
        fprintf(stderr, "kido-vk-worker: kms vkCreateImage(slot %u) failed (%d)\n", i, (int)img_vr);
        return false;
      }
      VkMemoryRequirements mr;
      vkGetImageMemoryRequirements(kms->device, s->image, &mr);
      int mtype = kms_find_mem_type(mem_props, mr.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
      if (mtype < 0) mtype = kms_find_mem_type(mem_props, mr.memoryTypeBits, 0u);
      if (mtype < 0) return false;

      VkMemoryDedicatedAllocateInfo dai = {
          .sType = VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO,
          .image = s->image,
      };
      VkExportMemoryAllocateInfo emai = {
          .sType = VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO,
          .pNext = &dai,
          .handleTypes = VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT,
      };
      VkMemoryAllocateInfo mai = {
          .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
          .pNext = &emai,
          .allocationSize = mr.size,
          .memoryTypeIndex = (uint32_t)mtype,
      };
      if (vkAllocateMemory(kms->device, &mai, NULL, &s->memory) != VK_SUCCESS ||
          vkBindImageMemory(kms->device, s->image, s->memory, 0ULL) != VK_SUCCESS) {
        fprintf(stderr, "kido-vk-worker: kms vkAllocateMemory/bind(slot %u) failed\n", i);
        return false;
      }
      VkImageSubresource subres = {
          .aspectMask = VK_IMAGE_ASPECT_COLOR_BIT,
          .mipLevel = 0u,
          .arrayLayer = 0u,
      };
      VkSubresourceLayout slayout;
      memset(&slayout, 0, sizeof(slayout));
      vkGetImageSubresourceLayout(kms->device, s->image, &subres, &slayout);
      if (slayout.rowPitch == 0ULL || slayout.rowPitch > UINT32_MAX || slayout.offset > UINT32_MAX) {
        fprintf(stderr, "kido-vk-worker: kms invalid linear rowPitch=%llu\n",
                (unsigned long long)slayout.rowPitch);
        return false;
      }
      s->stride = (uint32_t)slayout.rowPitch;
      s->offset = (uint32_t)slayout.offset;

      VkMemoryGetFdInfoKHR gfdi = {
          .sType = VK_STRUCTURE_TYPE_MEMORY_GET_FD_INFO_KHR,
          .memory = s->memory,
          .handleType = VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT,
      };
      int dmabuf_fd = -1;
      if (kms->pfn_get_mem_fd(kms->device, &gfdi, &dmabuf_fd) != VK_SUCCESS || dmabuf_fd < 0) {
        fprintf(stderr, "kido-vk-worker: kms vkGetMemoryFdKHR(slot %u) failed\n", i);
        return false;
      }
      fcntl(dmabuf_fd, F_SETFD, FD_CLOEXEC);
      s->dmabuf_fd = dmabuf_fd;

      struct drm_prime_handle prime;
      memset(&prime, 0, sizeof(prime));
      prime.fd = dmabuf_fd;
      if (drm_ioctl_retry(kms->drm_fd, DRM_IOCTL_PRIME_FD_TO_HANDLE, &prime) != 0 || prime.handle == 0u) {
        fprintf(stderr, "kido-vk-worker: kms PRIME_FD_TO_HANDLE(slot %u) failed: %s\n", i, strerror(errno));
        return false;
      }
      s->gem_handle = prime.handle;
    }

    struct drm_mode_fb_cmd2 fb2;
    memset(&fb2, 0, sizeof(fb2));
    fb2.width = kms->width;
    fb2.height = kms->height;
    fb2.pixel_format = DRM_FORMAT_XRGB8888;
    fb2.flags = DRM_MODE_FB_MODIFIERS;
    fb2.handles[0] = s->gem_handle;
    fb2.pitches[0] = s->stride;
    fb2.offsets[0] = s->offset;
    fb2.modifier[0] = DRM_FORMAT_MOD_LINEAR;
    if (drm_ioctl_retry(kms->drm_fd, DRM_IOCTL_MODE_ADDFB2, &fb2) != 0) {
      fb2.flags = 0u;
      fb2.modifier[0] = 0ULL;
      if (drm_ioctl_retry(kms->drm_fd, DRM_IOCTL_MODE_ADDFB2, &fb2) != 0 || fb2.fb_id == 0u) {
        fprintf(stderr, "kido-vk-worker: kms ADDFB2(slot %u, %ux%u stride=%u) failed: %s\n",
                i, kms->width, kms->height, s->stride, strerror(errno));
        return false;
      }
    }
    s->fb_id = fb2.fb_id;

    VkCommandBufferAllocateInfo cbai = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
        .commandPool = kms->cmd_pool,
        .level = VK_COMMAND_BUFFER_LEVEL_PRIMARY,
        .commandBufferCount = 1u,
    };
    VkFenceCreateInfo fci = {
        .sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO,
        .flags = VK_FENCE_CREATE_SIGNALED_BIT,
    };
    if (vkAllocateCommandBuffers(kms->device, &cbai, &s->cmd_buf) != VK_SUCCESS ||
        vkCreateFence(kms->device, &fci, NULL, &s->fence) != VK_SUCCESS) {
      return false;
    }

    if (kms->has_sync_fd && kms->has_in_fence_prop && kms->pfn_get_sem_fd) {
      VkExportSemaphoreCreateInfo esci = {
          .sType = VK_STRUCTURE_TYPE_EXPORT_SEMAPHORE_CREATE_INFO,
          .handleTypes = VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_SYNC_FD_BIT,
      };
      VkSemaphoreCreateInfo sci = {
          .sType = VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO,
          .pNext = &esci,
      };
      if (vkCreateSemaphore(kms->device, &sci, NULL, &s->render_done_sem) != VK_SUCCESS) {
        s->render_done_sem = VK_NULL_HANDLE;
      }
    }
  }
  return true;
}

bool kido_vk_kms_init(kido_vk_kms_t *kms,
                      const char *spec_raw,
                      VkPhysicalDevice phys_dev,
                      VkDevice device,
                      VkQueue queue,
                      uint32_t queue_family,
                      VkCommandPool cmd_pool,
                      const VkPhysicalDeviceMemoryProperties *mem_props,
                      bool has_drm_mod,
                      bool has_sync_fd,
                      PFN_vkGetMemoryFdKHR pfn_get_mem_fd,
                      PFN_vkGetMemoryFdPropertiesKHR pfn_get_mem_fd_props,
                      PFN_vkGetSemaphoreFdKHR pfn_get_sem_fd) {
  if (!kms || !spec_raw || !device || !queue || !cmd_pool || !mem_props ||
      (!pfn_get_mem_fd && !pfn_get_mem_fd_props)) {
    return false;
  }
  memset(kms, 0, sizeof(*kms));
  kms->drm_fd = -1;
  for (uint32_t i = 0u; i < KIDO_KMS_SLOTS; i++) kms->slots[i].dmabuf_fd = -1;

  kido_vk_kms_spec_t spec;
  if (!kido_vk_kms_parse_spec(spec_raw, &spec)) {
    fprintf(stderr, "kido-vk-worker: invalid --kms-display spec '%s'\n", spec_raw);
    return false;
  }

  bool opened = false;
  if (spec.auto_card) {
    for (uint32_t ci = 0u; ci < 16u && !opened; ci++) {
      char path[KIDO_KMS_CARD_MAX];
      snprintf(path, sizeof(path), "/dev/dri/card%u", ci);
      opened = kms_try_open_card(kms, path, &spec, false);
    }
    if (!opened) {
      fprintf(stderr, "kido-vk-worker: kms auto-discovery found no available DRM display\n");
      return false;
    }
  } else {
    opened = kms_try_open_card(kms, spec.card_path, &spec, true);
    if (!opened) return false;
  }

  kms->phys_dev = phys_dev;
  kms->device = device;
  kms->queue = queue;
  kms->queue_family = queue_family;
  kms->cmd_pool = cmd_pool;
  kms->has_drm_mod = has_drm_mod;
  kms->has_sync_fd = has_sync_fd;
  kms->pfn_get_mem_fd = pfn_get_mem_fd;
  kms->pfn_get_mem_fd_props = pfn_get_mem_fd_props;
  kms->pfn_get_sem_fd = pfn_get_sem_fd;
  kido_vk_kms_ring_init(&kms->ring);

  if (!kms_alloc_scanout_slots(kms, mem_props)) {
    kido_vk_kms_destroy(kms);
    return false;
  }

  kms->enabled = true;
  fprintf(stderr,
          "kido-vk-worker: kms direct scanout active on %s:%s (%ux%u@%uHz, XR24 linear, "
          "slots=%u, stride=%u, linear_blit=%u, in_fence=%u)\n",
          kms->card_path, kms->connector_name, kms->width, kms->height, kms->refresh_hz,
          KIDO_KMS_SLOTS, kms->slots[0].stride, kms->linear_blit_dst ? 1u : 0u,
          (kms->has_sync_fd && kms->has_in_fence_prop && kms->slots[0].render_done_sem) ? 1u : 0u);
  return true;
}

static void kms_drain_events_nonblock(kido_vk_kms_t *kms) {
  if (!kms || kms->drm_fd < 0) return;
  uint8_t ev_buf[1024];
  for (;;) {
    struct pollfd pfd = {.fd = kms->drm_fd, .events = POLLIN, .revents = 0};
    if (poll(&pfd, 1, 0) <= 0 || !(pfd.revents & POLLIN)) break;
    ssize_t n = read(kms->drm_fd, ev_buf, sizeof(ev_buf));
    if (n <= 0) break;
    size_t off = 0u;
    while (off + sizeof(struct drm_event) <= (size_t)n) {
      struct drm_event hdr;
      memcpy(&hdr, ev_buf + off, sizeof(hdr));
      if (hdr.length < sizeof(hdr) || off + hdr.length > (size_t)n) break;
      if (hdr.type == DRM_EVENT_FLIP_COMPLETE && hdr.length >= sizeof(struct drm_event_vblank)) {
        struct drm_event_vblank vb;
        memcpy(&vb, ev_buf + off, sizeof(vb));
        uint32_t slot = (uint32_t)vb.user_data;
        if (kido_vk_kms_ring_complete_flip(&kms->ring, slot)) {
          uint64_t now = kms_monotonic_ns();
          if (kms->first_flip_ns == 0ULL) kms->first_flip_ns = now;
          kms->last_flip_ns = now;
        }
      }
      off += hdr.length;
    }
  }
}

static void kms_wait_pending_flip(kido_vk_kms_t *kms, int timeout_ms) {
  if (!kms || kms->drm_fd < 0 || !kms->ring.has_pending) return;
  kms_drain_events_nonblock(kms);
  if (!kms->ring.has_pending) return;
  uint64_t deadline = kms_monotonic_ns() + (uint64_t)timeout_ms * 1000000ULL;
  while (kms->ring.has_pending) {
    uint64_t now = kms_monotonic_ns();
    if (now >= deadline) break;
    int rem_ms = (int)((deadline - now + 999999ULL) / 1000000ULL);
    if (rem_ms < 1) rem_ms = 1;
    struct pollfd pfd = {.fd = kms->drm_fd, .events = POLLIN, .revents = 0};
    int pr = poll(&pfd, 1, rem_ms);
    if (pr > 0) {
      kms_drain_events_nonblock(kms);
    } else if (pr == 0) {
      break;
    } else if (errno != EINTR) {
      break;
    }
  }
}

void kido_vk_kms_poll_events(kido_vk_kms_t *kms) {
  if (!kms || !kms->enabled) return;
  kms_drain_events_nonblock(kms);
}

static void kms_cmd_barrier(VkCommandBuffer cb,
                            VkImage img,
                            VkImageLayout old_l,
                            VkImageLayout new_l,
                            VkPipelineStageFlags2 src_stage,
                            VkAccessFlags2 src_acc,
                            VkPipelineStageFlags2 dst_stage,
                            VkAccessFlags2 dst_acc,
                            bool use_sync2,
                            PFN_vkCmdPipelineBarrier2 pfn_barrier2) {
  if (use_sync2 && pfn_barrier2) {
    VkImageMemoryBarrier2 imb = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER_2,
        .srcStageMask = src_stage,
        .srcAccessMask = src_acc,
        .dstStageMask = dst_stage,
        .dstAccessMask = dst_acc,
        .oldLayout = old_l,
        .newLayout = new_l,
        .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
        .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
        .image = img,
        .subresourceRange = {
            .aspectMask = VK_IMAGE_ASPECT_COLOR_BIT,
            .baseMipLevel = 0u,
            .levelCount = 1u,
            .baseArrayLayer = 0u,
            .layerCount = 1u,
        },
    };
    VkDependencyInfo dep = {
        .sType = VK_STRUCTURE_TYPE_DEPENDENCY_INFO,
        .imageMemoryBarrierCount = 1u,
        .pImageMemoryBarriers = &imb,
    };
    pfn_barrier2(cb, &dep);
  } else {
    VkImageMemoryBarrier imb = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER,
        .srcAccessMask = VK_ACCESS_MEMORY_WRITE_BIT,
        .dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT | VK_ACCESS_TRANSFER_WRITE_BIT,
        .oldLayout = old_l,
        .newLayout = new_l,
        .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
        .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
        .image = img,
        .subresourceRange = {
            .aspectMask = VK_IMAGE_ASPECT_COLOR_BIT,
            .baseMipLevel = 0u,
            .levelCount = 1u,
            .baseArrayLayer = 0u,
            .layerCount = 1u,
        },
    };
    vkCmdPipelineBarrier(cb,
                         VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,
                         VK_PIPELINE_STAGE_TRANSFER_BIT | VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT,
                         0u, 0u, NULL, 0u, NULL, 1u, &imb);
  }
}

static bool kms_atomic_commit(kido_vk_kms_t *kms,
                              uint32_t slot_idx,
                              uint32_t fb_id,
                              int in_fence_fd,
                              bool do_modeset) {
  uint32_t objs[3];
  uint32_t count_props[3];
  uint32_t props[16];
  uint64_t values[16];
  uint32_t n_objs = 0u;
  uint32_t n_props = 0u;

  if (do_modeset) {
    objs[n_objs] = kms->conn_id;
    count_props[n_objs++] = 1u;
    props[n_props] = kms->prop_conn_crtc_id;
    values[n_props++] = (uint64_t)kms->crtc_id;

    objs[n_objs] = kms->crtc_id;
    count_props[n_objs++] = 2u;
    props[n_props] = kms->prop_crtc_active;
    values[n_props++] = 1ULL;
    props[n_props] = kms->prop_crtc_mode_id;
    values[n_props++] = (uint64_t)kms->mode_blob_id;

    objs[n_objs] = kms->plane_id;
    uint32_t plane_start = n_props;
    props[n_props] = kms->prop_plane_fb_id;     values[n_props++] = (uint64_t)fb_id;
    props[n_props] = kms->prop_plane_crtc_id;   values[n_props++] = (uint64_t)kms->crtc_id;
    props[n_props] = kms->prop_plane_src_x;     values[n_props++] = 0ULL;
    props[n_props] = kms->prop_plane_src_y;     values[n_props++] = 0ULL;
    props[n_props] = kms->prop_plane_src_w;     values[n_props++] = ((uint64_t)kms->width) << 16;
    props[n_props] = kms->prop_plane_src_h;     values[n_props++] = ((uint64_t)kms->height) << 16;
    props[n_props] = kms->prop_plane_crtc_x;    values[n_props++] = 0ULL;
    props[n_props] = kms->prop_plane_crtc_y;    values[n_props++] = 0ULL;
    props[n_props] = kms->prop_plane_crtc_w;    values[n_props++] = (uint64_t)kms->width;
    props[n_props] = kms->prop_plane_crtc_h;    values[n_props++] = (uint64_t)kms->height;
    if (in_fence_fd >= 0 && kms->has_in_fence_prop) {
      props[n_props] = kms->prop_plane_in_fence_fd;
      values[n_props++] = (uint64_t)(int64_t)in_fence_fd;
    }
    count_props[n_objs++] = n_props - plane_start;
  } else {
    objs[n_objs] = kms->plane_id;
    uint32_t plane_start = n_props;
    props[n_props] = kms->prop_plane_fb_id;
    values[n_props++] = (uint64_t)fb_id;
    if (in_fence_fd >= 0 && kms->has_in_fence_prop) {
      props[n_props] = kms->prop_plane_in_fence_fd;
      values[n_props++] = (uint64_t)(int64_t)in_fence_fd;
    }
    count_props[n_objs++] = n_props - plane_start;
  }

  struct drm_mode_atomic atomic;
  memset(&atomic, 0, sizeof(atomic));
  atomic.flags = do_modeset
                     ? DRM_MODE_ATOMIC_ALLOW_MODESET
                     : (DRM_MODE_ATOMIC_NONBLOCK | DRM_MODE_PAGE_FLIP_EVENT);
  atomic.count_objs = n_objs;
  atomic.objs_ptr = (uint64_t)(uintptr_t)objs;
  atomic.count_props_ptr = (uint64_t)(uintptr_t)count_props;
  atomic.props_ptr = (uint64_t)(uintptr_t)props;
  atomic.prop_values_ptr = (uint64_t)(uintptr_t)values;
  atomic.user_data = (uint64_t)slot_idx;

  int r = ioctl(kms->drm_fd, DRM_IOCTL_MODE_ATOMIC, &atomic);
  if (r != 0 && errno == EINTR) {
    r = ioctl(kms->drm_fd, DRM_IOCTL_MODE_ATOMIC, &atomic);
  }
  if (r != 0) {
    kms->flip_errors++;
    if (kms->flip_errors <= 8u) {
      fprintf(stderr, "kido-vk-worker: kms atomic commit (modeset=%u slot=%u fb=%u fence=%d) failed: %s\n",
              do_modeset ? 1u : 0u, slot_idx, fb_id, in_fence_fd, strerror(errno));
    }
    return false;
  }
  return true;
}

bool kido_vk_kms_present(kido_vk_kms_t *kms,
                         VkImage src_image,
                         VkFormat src_format,
                         uint32_t src_w,
                         uint32_t src_h,
                         VkImageLayout *io_src_layout,
                         bool use_sync2,
                         PFN_vkCmdPipelineBarrier2 pfn_barrier2,
                         uint64_t timeout_ns) {
  if (!kms || !kms->enabled || src_image == VK_NULL_HANDLE || src_w == 0u || src_h == 0u) {
    return false;
  }

  uint64_t t_start = kms_monotonic_ns();
  kms_drain_events_nonblock(kms);
  if (kms->ring.has_pending) {
    kms_wait_pending_flip(kms, 50);
  }
  if (kms->ring.has_pending) {
    /* Previous flip still pending past timeout; drop this frame without stalling VM. */
    return false;
  }

  int sidx = kido_vk_kms_ring_acquire(&kms->ring);
  if (sidx < 0) return false;
  kido_vk_kms_slot_t *slot = &kms->slots[sidx];

  /* Ensure prior GPU blit into this free ring slot has completed before reusing cmd/image. */
  if (slot->fence_submitted) {
    if (vkWaitForFences(kms->device, 1u, &slot->fence, VK_TRUE, timeout_ns) != VK_SUCCESS) {
      return false;
    }
    slot->fence_submitted = false;
  }
  if (vkResetFences(kms->device, 1u, &slot->fence) != VK_SUCCESS ||
      vkResetCommandBuffer(slot->cmd_buf, 0u) != VK_SUCCESS) {
    return false;
  }

  VkCommandBuffer cb = slot->cmd_buf;
  VkCommandBufferBeginInfo cbbi = {
      .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
      .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
  };
  if (vkBeginCommandBuffer(cb, &cbbi) != VK_SUCCESS) return false;

  VkImageLayout src_cur = io_src_layout ? *io_src_layout : VK_IMAGE_LAYOUT_GENERAL;
  kms_cmd_barrier(cb, src_image, src_cur, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                  VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT, VK_ACCESS_2_MEMORY_WRITE_BIT,
                  VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_READ_BIT,
                  use_sync2, pfn_barrier2);

  bool exact_copy = (src_format == VK_FORMAT_B8G8R8A8_UNORM &&
                     src_w == kms->width && src_h == kms->height);

  if (exact_copy || kms->linear_blit_dst) {
    kms_cmd_barrier(cb, slot->image, slot->layout, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                    VK_PIPELINE_STAGE_2_TOP_OF_PIPE_BIT, 0ULL,
                    VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_WRITE_BIT,
                    use_sync2, pfn_barrier2);
    if (exact_copy) {
      VkImageCopy reg = {
          .srcSubresource = {.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT, .layerCount = 1u},
          .dstSubresource = {.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT, .layerCount = 1u},
          .extent = {kms->width, kms->height, 1u},
      };
      vkCmdCopyImage(cb, src_image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                     slot->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1u, &reg);
    } else {
      VkImageBlit blit = {
          .srcSubresource = {.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT, .layerCount = 1u},
          .srcOffsets = {{0, 0, 0}, {(int32_t)src_w, (int32_t)src_h, 1}},
          .dstSubresource = {.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT, .layerCount = 1u},
          .dstOffsets = {{0, 0, 0}, {(int32_t)kms->width, (int32_t)kms->height, 1}},
      };
      vkCmdBlitImage(cb, src_image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                     slot->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                     1u, &blit, VK_FILTER_LINEAR);
    }
  } else {
    /* Blit into optimal intermediate image, then copy into linear scanout image. */
    kms_cmd_barrier(cb, kms->mid_image, kms->mid_layout, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                    VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_READ_BIT,
                    VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_WRITE_BIT,
                    use_sync2, pfn_barrier2);
    VkImageBlit blit = {
        .srcSubresource = {.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT, .layerCount = 1u},
        .srcOffsets = {{0, 0, 0}, {(int32_t)src_w, (int32_t)src_h, 1}},
        .dstSubresource = {.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT, .layerCount = 1u},
        .dstOffsets = {{0, 0, 0}, {(int32_t)kms->width, (int32_t)kms->height, 1}},
    };
    vkCmdBlitImage(cb, src_image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                   kms->mid_image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                   1u, &blit, VK_FILTER_LINEAR);
    kms_cmd_barrier(cb, kms->mid_image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                    VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                    VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_WRITE_BIT,
                    VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_READ_BIT,
                    use_sync2, pfn_barrier2);
    kms->mid_layout = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;

    kms_cmd_barrier(cb, slot->image, slot->layout, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                    VK_PIPELINE_STAGE_2_TOP_OF_PIPE_BIT, 0ULL,
                    VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_WRITE_BIT,
                    use_sync2, pfn_barrier2);
    VkImageCopy reg = {
        .srcSubresource = {.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT, .layerCount = 1u},
        .dstSubresource = {.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT, .layerCount = 1u},
        .extent = {kms->width, kms->height, 1u},
    };
    vkCmdCopyImage(cb, kms->mid_image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                   slot->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1u, &reg);
  }

  kms_cmd_barrier(cb, slot->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, VK_IMAGE_LAYOUT_GENERAL,
                  VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_WRITE_BIT,
                  VK_PIPELINE_STAGE_2_BOTTOM_OF_PIPE_BIT, 0ULL,
                  use_sync2, pfn_barrier2);
  slot->layout = VK_IMAGE_LAYOUT_GENERAL;

  if (vkEndCommandBuffer(cb) != VK_SUCCESS) return false;
  if (io_src_layout) *io_src_layout = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;

  bool want_sync_fd = (slot->render_done_sem != VK_NULL_HANDLE && kms->pfn_get_sem_fd != NULL);
  VkSubmitInfo si = {
      .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO,
      .commandBufferCount = 1u,
      .pCommandBuffers = &cb,
      .signalSemaphoreCount = want_sync_fd ? 1u : 0u,
      .pSignalSemaphores = want_sync_fd ? &slot->render_done_sem : NULL,
  };
  if (vkQueueSubmit(kms->queue, 1u, &si, slot->fence) != VK_SUCCESS) return false;
  slot->fence_submitted = true;

  int sync_fd = -1;
  if (want_sync_fd) {
    VkSemaphoreGetFdInfoKHR sfi = {
        .sType = VK_STRUCTURE_TYPE_SEMAPHORE_GET_FD_INFO_KHR,
        .semaphore = slot->render_done_sem,
        .handleType = VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_SYNC_FD_BIT,
    };
    if (kms->pfn_get_sem_fd(kms->device, &sfi, &sync_fd) != VK_SUCCESS) {
      sync_fd = -1;
    }
  }
  if (sync_fd < 0) {
    /* Fallback without SYNC_FD: wait for GPU blit completion before flipping DPU. */
    if (vkWaitForFences(kms->device, 1u, &slot->fence, VK_TRUE, timeout_ns) != VK_SUCCESS) {
      return false;
    }
    slot->fence_submitted = false;
  }

  bool do_modeset = !kms->modeset_done;
  bool ok = kms_atomic_commit(kms, (uint32_t)sidx, slot->fb_id, sync_fd, do_modeset);
  if (sync_fd >= 0) close(sync_fd);
  if (!ok) return false;

  (void)kido_vk_kms_ring_mark_pending(&kms->ring, (uint32_t)sidx, do_modeset);
  if (do_modeset) {
    kms->modeset_done = true;
    uint64_t now = kms_monotonic_ns();
    if (kms->first_flip_ns == 0ULL) kms->first_flip_ns = now;
    kms->last_flip_ns = now;
  }

  uint64_t elapsed = kms_monotonic_ns() - t_start;
  kms->present_count++;
  kms->present_ns_total += elapsed;
  if (elapsed > kms->present_ns_max) kms->present_ns_max = elapsed;
  if (kms->win_start_ns == 0ULL) kms->win_start_ns = t_start;
  kms->win_flips++;
  if (kms->win_lat_count < 256u) {
    kms->win_lat_ns[kms->win_lat_count++] = elapsed;
  }
  uint64_t now_win = kms_monotonic_ns();
  if (now_win - kms->win_start_ns >= 2000000000ULL && kms->win_flips >= 2u) {
    /* Insertion sort small sample buffer for exact p50/p99 present latency. */
    for (uint32_t i = 1u; i < kms->win_lat_count; i++) {
      uint64_t v = kms->win_lat_ns[i];
      uint32_t j = i;
      while (j > 0u && kms->win_lat_ns[j - 1u] > v) {
        kms->win_lat_ns[j] = kms->win_lat_ns[j - 1u];
        j--;
      }
      kms->win_lat_ns[j] = v;
    }
    double wsec = (double)(now_win - kms->win_start_ns) / 1e9;
    double wfps = (double)kms->win_flips / wsec;
    double p50 = kms->win_lat_count ? (double)kms->win_lat_ns[kms->win_lat_count / 2u] / 1e6 : 0.0;
    double p99 = kms->win_lat_count
                     ? (double)kms->win_lat_ns[(kms->win_lat_count * 99u) / 100u] / 1e6
                     : 0.0;
    fprintf(stderr,
            "kido-vk-worker: kms window (%ux%u@%uHz): flips=%llu/%.2fs (%.2f FPS) "
            "present p50=%.2fms p99=%.2fms errors=%llu\n",
            kms->width, kms->height, kms->refresh_hz,
            (unsigned long long)kms->win_flips, wsec, wfps, p50, p99,
            (unsigned long long)kms->flip_errors);
    kms->win_start_ns = now_win;
    kms->win_flips = 0u;
    kms->win_lat_count = 0u;
  }
  return true;
}

void kido_vk_kms_destroy(kido_vk_kms_t *kms) {
  if (!kms) return;
  if (kms->enabled && kms->present_count > 0u) {
    double elapsed_s = (kms->last_flip_ns > kms->first_flip_ns)
                           ? (double)(kms->last_flip_ns - kms->first_flip_ns) / 1e9
                           : 0.0;
    double fps = (elapsed_s > 0.05 && kms->ring.flips_completed > 1u)
                     ? (double)(kms->ring.flips_completed - 1u) / elapsed_s
                     : 0.0;
    double avg_ms = (double)kms->present_ns_total / ((double)kms->present_count * 1e6);
    double max_ms = (double)kms->present_ns_max / 1e6;
    fprintf(stderr,
            "kido-vk-worker: kms summary (%s:%s %ux%u@%uHz): presents=%llu flips=%llu errors=%llu "
            "avg_present=%.2fms max_present=%.2fms elapsed=%.2fs fps=%.2f\n",
            kms->card_path, kms->connector_name, kms->width, kms->height, kms->refresh_hz,
            (unsigned long long)kms->present_count, (unsigned long long)kms->ring.flips_completed,
            (unsigned long long)kms->flip_errors, avg_ms, max_ms, elapsed_s, fps);
  }
  if (kms->drm_fd >= 0 && kms->ring.has_pending) {
    kms_wait_pending_flip(kms, 50);
  }
  if (kms->device) {
    (void)vkDeviceWaitIdle(kms->device);
    for (uint32_t i = 0u; i < KIDO_KMS_SLOTS; i++) {
      kido_vk_kms_slot_t *s = &kms->slots[i];
      if (s->fb_id != 0u && kms->drm_fd >= 0) {
        uint32_t fbid = s->fb_id;
        (void)drm_ioctl_retry(kms->drm_fd, DRM_IOCTL_MODE_RMFB, &fbid);
      }
      if (s->gem_handle != 0u && kms->drm_fd >= 0) {
        if (s->is_dumb_bo) {
          struct drm_mode_destroy_dumb dd = {.handle = s->gem_handle};
          (void)drm_ioctl_retry(kms->drm_fd, DRM_IOCTL_MODE_DESTROY_DUMB, &dd);
        } else {
          struct drm_gem_close gc = {.handle = s->gem_handle, .pad = 0u};
          (void)drm_ioctl_retry(kms->drm_fd, DRM_IOCTL_GEM_CLOSE, &gc);
        }
      }
      if (s->dmabuf_fd >= 0) close(s->dmabuf_fd);
      if (s->render_done_sem) vkDestroySemaphore(kms->device, s->render_done_sem, NULL);
      if (s->fence) vkDestroyFence(kms->device, s->fence, NULL);
      if (s->cmd_buf && kms->cmd_pool) vkFreeCommandBuffers(kms->device, kms->cmd_pool, 1u, &s->cmd_buf);
      if (s->image) vkDestroyImage(kms->device, s->image, NULL);
      if (s->memory) vkFreeMemory(kms->device, s->memory, NULL);
    }
    if (kms->mid_image) vkDestroyImage(kms->device, kms->mid_image, NULL);
    if (kms->mid_memory) vkFreeMemory(kms->device, kms->mid_memory, NULL);
  }
  if (kms->drm_fd >= 0) {
    if (kms->mode_blob_id != 0u) {
      struct drm_mode_destroy_blob db = {.blob_id = kms->mode_blob_id};
      (void)drm_ioctl_retry(kms->drm_fd, DRM_IOCTL_MODE_DESTROYPROPBLOB, &db);
    }
    (void)drm_ioctl_retry(kms->drm_fd, DRM_IOCTL_DROP_MASTER, NULL);
    close(kms->drm_fd);
  }
  memset(kms, 0, sizeof(*kms));
  kms->drm_fd = -1;
}

#endif /* __linux__ && !KIDO_VK_KMS_NO_VULKAN */
