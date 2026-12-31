/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#define _GNU_SOURCE
#include "vk_common_kms_internal.h"

typedef int kido_vk_kms_core_tu_nonempty_t;

#if defined(__linux__) && !defined(KIDO_VK_KMS_NO_VULKAN)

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

static const char *drm_fourcc_name(uint32_t fourcc) {
  if (fourcc == DRM_FORMAT_XRGB8888) return "XR24";
  if (fourcc == DRM_FORMAT_ARGB8888) return "AR24";
  return "????";
}

static const char *drm_plane_type_name(uint32_t ptype) {
  if (ptype == DRM_PLANE_TYPE_PRIMARY) return "primary";
  if (ptype == DRM_PLANE_TYPE_OVERLAY) return "overlay";
  return "other";
}

size_t kido_vk_kms_query_vk_modifiers(VkPhysicalDevice phys_dev,
                                      bool has_drm_mod,
                                      bool can_export,
                                      kido_vk_kms_vk_mod_t *out_mods,
                                      size_t max_mods) {
  if (!phys_dev || !out_mods || max_mods == 0u) return 0u;

  if (!has_drm_mod) {
    VkFormatProperties fp;
    vkGetPhysicalDeviceFormatProperties(phys_dev, VK_FORMAT_B8G8R8A8_UNORM, &fp);
    const VkFormatFeatureFlags req =
        VK_FORMAT_FEATURE_COLOR_ATTACHMENT_BIT | VK_FORMAT_FEATURE_TRANSFER_DST_BIT;
    if ((fp.linearTilingFeatures & req) != req || !can_export) return 0u;
    out_mods[0].modifier = DRM_FORMAT_MOD_LINEAR;
    out_mods[0].exportable = true;
    out_mods[0].importable = false;
    out_mods[0].blit_dst = (fp.linearTilingFeatures & VK_FORMAT_FEATURE_BLIT_DST_BIT) != 0u;
    return 1u;
  }

  VkDrmFormatModifierPropertiesListEXT mod_list;
  memset(&mod_list, 0, sizeof(mod_list));
  mod_list.sType = VK_STRUCTURE_TYPE_DRM_FORMAT_MODIFIER_PROPERTIES_LIST_EXT;
  VkFormatProperties2 fp2;
  memset(&fp2, 0, sizeof(fp2));
  fp2.sType = VK_STRUCTURE_TYPE_FORMAT_PROPERTIES_2;
  fp2.pNext = &mod_list;
  vkGetPhysicalDeviceFormatProperties2(phys_dev, VK_FORMAT_B8G8R8A8_UNORM, &fp2);
  if (mod_list.drmFormatModifierCount == 0u) return 0u;

  uint32_t prop_count = mod_list.drmFormatModifierCount;
  if (prop_count > 1024u) prop_count = 1024u;
  VkDrmFormatModifierPropertiesEXT *props =
      (VkDrmFormatModifierPropertiesEXT *)calloc(prop_count, sizeof(*props));
  if (!props) return 0u;
  mod_list.drmFormatModifierCount = prop_count;
  mod_list.pDrmFormatModifierProperties = props;
  vkGetPhysicalDeviceFormatProperties2(phys_dev, VK_FORMAT_B8G8R8A8_UNORM, &fp2);

  const VkFormatFeatureFlags req_feats =
      VK_FORMAT_FEATURE_COLOR_ATTACHMENT_BIT | VK_FORMAT_FEATURE_TRANSFER_DST_BIT;
  size_t out_n = 0u;

  for (uint32_t i = 0u; i < mod_list.drmFormatModifierCount && out_n < max_mods; i++) {
    if (props[i].drmFormatModifierPlaneCount != 1u) continue;
    if ((props[i].drmFormatModifierTilingFeatures & req_feats) != req_feats) continue;
    if (props[i].drmFormatModifier == DRM_FORMAT_MOD_INVALID) continue;

    VkPhysicalDeviceImageDrmFormatModifierInfoEXT mod_info = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_IMAGE_DRM_FORMAT_MODIFIER_INFO_EXT,
        .drmFormatModifier = props[i].drmFormatModifier,
        .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
    };
    VkPhysicalDeviceExternalImageFormatInfo ext_info = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_IMAGE_FORMAT_INFO,
        .pNext = &mod_info,
        .handleType = VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT,
    };
    VkPhysicalDeviceImageFormatInfo2 ifi = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_IMAGE_FORMAT_INFO_2,
        .pNext = &ext_info,
        .format = VK_FORMAT_B8G8R8A8_UNORM,
        .type = VK_IMAGE_TYPE_2D,
        .tiling = VK_IMAGE_TILING_DRM_FORMAT_MODIFIER_EXT,
        .usage = VK_IMAGE_USAGE_TRANSFER_DST_BIT | VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT,
    };
    VkExternalImageFormatProperties eifp;
    memset(&eifp, 0, sizeof(eifp));
    eifp.sType = VK_STRUCTURE_TYPE_EXTERNAL_IMAGE_FORMAT_PROPERTIES;
    VkImageFormatProperties2 ifp2;
    memset(&ifp2, 0, sizeof(ifp2));
    ifp2.sType = VK_STRUCTURE_TYPE_IMAGE_FORMAT_PROPERTIES_2;
    ifp2.pNext = &eifp;
    if (vkGetPhysicalDeviceImageFormatProperties2(phys_dev, &ifi, &ifp2) != VK_SUCCESS) {
      continue;
    }

    VkExternalMemoryFeatureFlags ef = eifp.externalMemoryProperties.externalMemoryFeatures;
    bool exportable = (ef & VK_EXTERNAL_MEMORY_FEATURE_EXPORTABLE_BIT) != 0u;
    bool importable = (ef & VK_EXTERNAL_MEMORY_FEATURE_IMPORTABLE_BIT) != 0u;
    if (!exportable && !importable) continue;

    out_mods[out_n].modifier = props[i].drmFormatModifier;
    out_mods[out_n].exportable = exportable;
    out_mods[out_n].importable = importable;
    out_mods[out_n].blit_dst =
        (props[i].drmFormatModifierTilingFeatures & VK_FORMAT_FEATURE_BLIT_DST_BIT) != 0u;
    out_n++;
  }

  free(props);
  return out_n;
}

bool kido_vk_kms_get_plane_modifiers(int drm_fd,
                                     uint32_t plane_id,
                                     uint32_t fourcc,
                                     uint64_t *out_mods,
                                     size_t max_mods,
                                     size_t *out_count) {
  if (out_count) *out_count = 0u;
  if (drm_fd < 0 || plane_id == 0u || !out_count || (max_mods > 0u && !out_mods)) return false;

  uint64_t blob_id = 0ULL;
  if (drm_find_prop_id(drm_fd, plane_id, DRM_MODE_OBJECT_PLANE, "IN_FORMATS", NULL, &blob_id) &&
      blob_id != 0ULL) {
    struct drm_mode_get_blob gb;
    memset(&gb, 0, sizeof(gb));
    gb.blob_id = (uint32_t)blob_id;
    if (drm_ioctl_retry(drm_fd, DRM_IOCTL_MODE_GETPROPBLOB, &gb) != 0 ||
        gb.length == 0u || gb.length > (1u << 20)) {
      return false;
    }
    void *buf = malloc(gb.length);
    if (!buf) return false;
    gb.data = (uint64_t)(uintptr_t)buf;
    bool ok = false;
    if (drm_ioctl_retry(drm_fd, DRM_IOCTL_MODE_GETPROPBLOB, &gb) == 0) {
      ok = kido_vk_kms_parse_in_formats(buf, gb.length, fourcc, out_mods, max_mods, out_count);
    }
    free(buf);
    return ok;
  }

  /* Legacy DRM driver without IN_FORMATS: check plane format list and assume LINEAR. */
  struct drm_mode_get_plane gp;
  memset(&gp, 0, sizeof(gp));
  gp.plane_id = plane_id;
  if (drm_ioctl_retry(drm_fd, DRM_IOCTL_MODE_GETPLANE, &gp) != 0) return false;
  if (gp.count_format_types == 0u) return true;
  uint32_t *fmts = (uint32_t *)calloc(gp.count_format_types, sizeof(uint32_t));
  if (!fmts) return false;
  gp.format_type_ptr = (uint64_t)(uintptr_t)fmts;
  bool found = false;
  if (drm_ioctl_retry(drm_fd, DRM_IOCTL_MODE_GETPLANE, &gp) == 0) {
    for (uint32_t i = 0u; i < gp.count_format_types; i++) {
      if (fmts[i] == fourcc) {
        found = true;
        break;
      }
    }
  }
  free(fmts);
  if (found && max_mods > 0u) {
    out_mods[0] = DRM_FORMAT_MOD_LINEAR;
    *out_count = 1u;
  }
  return true;
}

static bool kms_try_open_card(kido_vk_kms_t *kms,
                              const char *card_path,
                              const kido_vk_kms_spec_t *spec,
                              const kido_vk_kms_vk_mod_t *vk_mods,
                              size_t vk_mod_count,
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

  /* Negotiate plane + format + modifier: prefer PRIMARY planes, fallback to OVERLAY. */
  struct drm_mode_get_plane_res pres;
  memset(&pres, 0, sizeof(pres));
  uint32_t chosen_plane = 0u;
  uint32_t chosen_plane_type = DRM_PLANE_TYPE_PRIMARY;
  uint32_t chosen_format = DRM_FORMAT_XRGB8888;
  kido_vk_kms_mod_choice_t chosen_mods;
  memset(&chosen_mods, 0, sizeof(chosen_mods));

  const bool can_export =
      (kms->pfn_get_mem_fd != NULL) && (!kms->has_drm_mod || kms->pfn_get_img_drm_mod_props != NULL);
  const bool can_import_dumb = (kms->has_drm_mod && kms->pfn_get_mem_fd_props != NULL);
  const uint32_t cand_formats[2] = {DRM_FORMAT_XRGB8888, DRM_FORMAT_ARGB8888};
  const uint32_t cand_ptypes[2] = {DRM_PLANE_TYPE_PRIMARY, DRM_PLANE_TYPE_OVERLAY};
  uint32_t primary_candidates = 0u;

  if (drm_ioctl_retry(fd, DRM_IOCTL_MODE_GETPLANERESOURCES, &pres) == 0 && pres.count_planes > 0u) {
    uint32_t *pids = (uint32_t *)calloc(pres.count_planes, sizeof(uint32_t));
    if (pids) {
      pres.plane_id_ptr = (uint64_t)(uintptr_t)pids;
      if (drm_ioctl_retry(fd, DRM_IOCTL_MODE_GETPLANERESOURCES, &pres) == 0) {
        for (size_t ti = 0u; ti < 2u && chosen_plane == 0u; ti++) {
          for (uint32_t pi = 0u; pi < pres.count_planes && chosen_plane == 0u; pi++) {
            struct drm_mode_get_plane gp;
            memset(&gp, 0, sizeof(gp));
            gp.plane_id = pids[pi];
            if (drm_ioctl_retry(fd, DRM_IOCTL_MODE_GETPLANE, &gp) != 0) continue;
            if ((gp.possible_crtcs & (1u << chosen_crtc_idx)) == 0u) continue;
            uint64_t ptype = 0ULL;
            if (!drm_find_prop_id(fd, pids[pi], DRM_MODE_OBJECT_PLANE, "type", NULL, &ptype) ||
                ptype != (uint64_t)cand_ptypes[ti]) {
              continue;
            }
            if (cand_ptypes[ti] == DRM_PLANE_TYPE_PRIMARY) primary_candidates++;

            for (size_t fi = 0u; fi < 2u && chosen_plane == 0u; fi++) {
              uint64_t drm_mods[KIDO_KMS_MAX_MODIFIERS];
              size_t drm_mod_count = 0u;
              if (!kido_vk_kms_get_plane_modifiers(fd, pids[pi], cand_formats[fi], drm_mods,
                                                   KIDO_KMS_MAX_MODIFIERS, &drm_mod_count) ||
                  drm_mod_count == 0u) {
                continue;
              }
              kido_vk_kms_mod_choice_t choice;
              if (kido_vk_kms_intersect_modifiers(drm_mods, drm_mod_count, vk_mods, vk_mod_count,
                                                  can_export, can_import_dumb, &choice)) {
                chosen_plane = pids[pi];
                chosen_plane_type = cand_ptypes[ti];
                chosen_format = cand_formats[fi];
                chosen_mods = choice;
              }
            }
          }
        }
      }
      free(pids);
    }
  }
  if (chosen_plane == 0u) {
    fprintf(stderr,
            "kido-vk-worker: kms %s (%s) found no compatible plane/modifier for crtc %u "
            "(primary_planes=%u, vk_mods=%zu, export=%u, dumb_import=%u)\n",
            card_path, chosen_cname, chosen_crtc, primary_candidates, vk_mod_count,
            can_export ? 1u : 0u, can_import_dumb ? 1u : 0u);
    (void)drm_ioctl_retry(fd, DRM_IOCTL_DROP_MASTER, NULL);
    close(fd);
    return false;
  }
  if (chosen_plane_type == DRM_PLANE_TYPE_OVERLAY && primary_candidates > 0u) {
    fprintf(stderr,
            "kido-vk-worker: kms %s (%s) primary plane had no shared Vulkan modifier; "
            "using compatible overlay plane %u (%s)\n",
            card_path, chosen_cname, chosen_plane, drm_fourcc_name(chosen_format));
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
  kms->plane_type = chosen_plane_type;
  kms->drm_format = chosen_format;
  kms->mod_choice = chosen_mods;
  kms->mode_blob_id = cb.blob_id;
  return true;
}

static bool kms_alloc_scanout_slots(kido_vk_kms_t *kms,
                                    const VkPhysicalDeviceMemoryProperties *mem_props) {
  kms->mem_props = *mem_props;
  kms->linear_blit_dst = kms->mod_choice.all_blit_dst;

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
    s->released_to_external = false;
    s->modifier = DRM_FORMAT_MOD_LINEAR;

    bool slot_backed = false;
    /* Path A: DRM DUMB buffer -> PRIME_HANDLE_TO_FD -> Vulkan LINEAR DMA-BUF import. */
    if (kms->mod_choice.prefer_linear && kms->mod_choice.use_dumb_import &&
        kms->has_drm_mod && kms->pfn_get_mem_fd_props) {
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
                      s->modifier = DRM_FORMAT_MOD_LINEAR;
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

    /* Path B: Vulkan-exported DMA-BUF (DRM modifier list or legacy LINEAR) -> PRIME_FD_TO_HANDLE. */
    if (!slot_backed) {
      bool use_vk_mod_list = (kms->has_drm_mod && kms->pfn_get_img_drm_mod_props != NULL &&
                              kms->mod_choice.count > 0u);
      if (!kms->pfn_get_mem_fd || (!use_vk_mod_list && !kms->mod_choice.prefer_linear)) {
        fprintf(stderr,
                "kido-vk-worker: kms scanout slot %u has no usable DMA-BUF allocation path\n", i);
        return false;
      }

      VkExternalMemoryImageCreateInfo emici = {
          .sType = VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO,
          .handleTypes = VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT,
      };
      VkImageDrmFormatModifierListCreateInfoEXT mod_list_ci = {
          .sType = VK_STRUCTURE_TYPE_IMAGE_DRM_FORMAT_MODIFIER_LIST_CREATE_INFO_EXT,
          .pNext = &emici,
          .drmFormatModifierCount = (uint32_t)kms->mod_choice.count,
          .pDrmFormatModifiers = kms->mod_choice.modifiers,
      };
      VkImageCreateInfo ici = {
          .sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO,
          .pNext = use_vk_mod_list ? (const void *)&mod_list_ci : (const void *)&emici,
          .imageType = VK_IMAGE_TYPE_2D,
          .format = VK_FORMAT_B8G8R8A8_UNORM,
          .extent = {kms->width, kms->height, 1u},
          .mipLevels = 1u,
          .arrayLayers = 1u,
          .samples = VK_SAMPLE_COUNT_1_BIT,
          .tiling = use_vk_mod_list ? VK_IMAGE_TILING_DRM_FORMAT_MODIFIER_EXT : VK_IMAGE_TILING_LINEAR,
          .usage = VK_IMAGE_USAGE_TRANSFER_DST_BIT | VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT,
          .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
          .initialLayout = VK_IMAGE_LAYOUT_UNDEFINED,
      };
      VkResult img_vr = vkCreateImage(kms->device, &ici, NULL, &s->image);
      if (img_vr != VK_SUCCESS) {
        fprintf(stderr, "kido-vk-worker: kms vkCreateImage(slot %u, mod_list=%u) failed (%d)\n",
                i, use_vk_mod_list ? 1u : 0u, (int)img_vr);
        return false;
      }

      if (use_vk_mod_list) {
        VkImageDrmFormatModifierPropertiesEXT mod_props = {
            .sType = VK_STRUCTURE_TYPE_IMAGE_DRM_FORMAT_MODIFIER_PROPERTIES_EXT,
        };
        if (kms->pfn_get_img_drm_mod_props(kms->device, s->image, &mod_props) != VK_SUCCESS) {
          fprintf(stderr, "kido-vk-worker: kms vkGetImageDrmFormatModifierPropertiesEXT(slot %u) failed\n", i);
          return false;
        }
        s->modifier = mod_props.drmFormatModifier;
      } else {
        s->modifier = DRM_FORMAT_MOD_LINEAR;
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
          .aspectMask = use_vk_mod_list ? VK_IMAGE_ASPECT_MEMORY_PLANE_0_BIT_EXT : VK_IMAGE_ASPECT_COLOR_BIT,
          .mipLevel = 0u,
          .arrayLayer = 0u,
      };
      VkSubresourceLayout slayout;
      memset(&slayout, 0, sizeof(slayout));
      vkGetImageSubresourceLayout(kms->device, s->image, &subres, &slayout);
      if (slayout.rowPitch > UINT32_MAX || slayout.offset > UINT32_MAX ||
          (s->modifier == DRM_FORMAT_MOD_LINEAR && slayout.rowPitch == 0ULL)) {
        fprintf(stderr, "kido-vk-worker: kms invalid plane layout rowPitch=%llu offset=%llu mod=0x%016llx\n",
                (unsigned long long)slayout.rowPitch, (unsigned long long)slayout.offset,
                (unsigned long long)s->modifier);
        return false;
      }
      s->stride = (slayout.rowPitch > 0ULL) ? (uint32_t)slayout.rowPitch : (kms->width * 4u);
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
    fb2.pixel_format = kms->drm_format;
    fb2.flags = DRM_MODE_FB_MODIFIERS;
    fb2.handles[0] = s->gem_handle;
    fb2.pitches[0] = s->stride;
    fb2.offsets[0] = s->offset;
    fb2.modifier[0] = s->modifier;
    if (drm_ioctl_retry(kms->drm_fd, DRM_IOCTL_MODE_ADDFB2, &fb2) != 0) {
      if (s->modifier == DRM_FORMAT_MOD_LINEAR) {
        fb2.flags = 0u;
        fb2.modifier[0] = 0ULL;
        if (drm_ioctl_retry(kms->drm_fd, DRM_IOCTL_MODE_ADDFB2, &fb2) != 0 || fb2.fb_id == 0u) {
          fprintf(stderr, "kido-vk-worker: kms ADDFB2(slot %u, %ux%u %s stride=%u) failed: %s\n",
                  i, kms->width, kms->height, drm_fourcc_name(kms->drm_format),
                  s->stride, strerror(errno));
          return false;
        }
      } else {
        fprintf(stderr,
                "kido-vk-worker: kms ADDFB2(slot %u, %ux%u %s stride=%u mod=0x%016llx) failed: %s\n",
                i, kms->width, kms->height, drm_fourcc_name(kms->drm_format),
                s->stride, (unsigned long long)s->modifier, strerror(errno));
        return false;
      }
    }
    s->fb_id = fb2.fb_id;
    if (i == 0u) kms->drm_modifier = s->modifier;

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
  if (has_drm_mod) {
    kms->pfn_get_img_drm_mod_props =
        (PFN_vkGetImageDrmFormatModifierPropertiesEXT)vkGetDeviceProcAddr(
            device, "vkGetImageDrmFormatModifierPropertiesEXT");
  }

  kido_vk_kms_vk_mod_t vk_mods[KIDO_KMS_MAX_MODIFIERS];
  size_t vk_mod_count = kido_vk_kms_query_vk_modifiers(
      phys_dev, has_drm_mod, pfn_get_mem_fd != NULL, vk_mods, KIDO_KMS_MAX_MODIFIERS);
  if (vk_mod_count == 0u) {
    fprintf(stderr, "kido-vk-worker: kms Vulkan device exposes no DMA-BUF scanout modifiers\n");
    return false;
  }

  bool opened = false;
  if (spec.auto_card) {
    for (uint32_t ci = 0u; ci < 16u && !opened; ci++) {
      char path[KIDO_KMS_CARD_MAX];
      snprintf(path, sizeof(path), "/dev/dri/card%u", ci);
      opened = kms_try_open_card(kms, path, &spec, vk_mods, vk_mod_count, false);
    }
    if (!opened) {
      fprintf(stderr, "kido-vk-worker: kms auto-discovery found no available DRM display\n");
      return false;
    }
  } else {
    opened = kms_try_open_card(kms, spec.card_path, &spec, vk_mods, vk_mod_count, true);
    if (!opened) return false;
  }

  kido_vk_kms_ring_init(&kms->ring);

  if (!kms_alloc_scanout_slots(kms, mem_props)) {
    kido_vk_kms_destroy(kms);
    return false;
  }

  kms->enabled = true;
  fprintf(stderr,
          "kido-vk-worker: kms direct scanout active on %s:%s (%ux%u@%uHz, %s mod=0x%016llx, "
          "plane=%s(%u), slots=%u, stride=%u, blit_dst=%u, in_fence=%u)\n",
          kms->card_path, kms->connector_name, kms->width, kms->height, kms->refresh_hz,
          drm_fourcc_name(kms->drm_format), (unsigned long long)kms->drm_modifier,
          drm_plane_type_name(kms->plane_type), kms->plane_id,
          KIDO_KMS_SLOTS, kms->slots[0].stride, kms->linear_blit_dst ? 1u : 0u,
          (kms->has_sync_fd && kms->has_in_fence_prop && kms->slots[0].render_done_sem) ? 1u : 0u);
  return true;
}

#endif
