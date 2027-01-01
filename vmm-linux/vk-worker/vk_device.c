/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#define _GNU_SOURCE

#include "vk_worker_internal.h"
#include "vk_common_zerocopy.h"

bool vk_init(worker_t *w) {
  VkApplicationInfo app = {
      .sType = VK_STRUCTURE_TYPE_APPLICATION_INFO,
      .pApplicationName = "kido-vk-worker",
      .applicationVersion = VK_MAKE_VERSION(0, 1, 0),
      .pEngineName = "kido",
      .engineVersion = VK_MAKE_VERSION(0, 1, 0),
      .apiVersion = VK_API_VERSION_1_3,
  };
  VkInstanceCreateInfo ici = {
      .sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO,
      .pApplicationInfo = &app,
  };
  VkResult vr = vkCreateInstance(&ici, NULL, &w->instance);
  if (vr != VK_SUCCESS) {
    fprintf(stderr, "kido-vk-worker: vkCreateInstance failed (%d)\n", vr);
    return false;
  }

  uint32_t dev_count = 0;
  vkEnumeratePhysicalDevices(w->instance, &dev_count, NULL);
  if (dev_count == 0) {
    fprintf(stderr, "kido-vk-worker: no Vulkan physical devices found\n");
    return false;
  }
  VkPhysicalDevice *devs = calloc(dev_count, sizeof(*devs));
  if (!devs) return false;
  vkEnumeratePhysicalDevices(w->instance, &dev_count, devs);

  int best_idx = -1;
  int best_score = -1;
  uint32_t best_qf = 0;
  uint32_t best_ts_bits = 0;
  bool best_has_gfx = false;
  for (uint32_t i = 0; i < dev_count; i++) {
    VkPhysicalDeviceProperties p;
    vkGetPhysicalDeviceProperties(devs[i], &p);
    uint32_t qcount = 0;
    vkGetPhysicalDeviceQueueFamilyProperties(devs[i], &qcount, NULL);
    VkQueueFamilyProperties *qprops = calloc(qcount ? qcount : 1, sizeof(*qprops));
    if (!qprops) continue;
    vkGetPhysicalDeviceQueueFamilyProperties(devs[i], &qcount, qprops);
    int qf = -1;
    uint32_t qf_ts_bits = 0;
    bool qf_has_gfx = false;
    /* Prefer a queue family with both GRAPHICS and COMPUTE; fall back to COMPUTE-only. */
    for (uint32_t q = 0; q < qcount; q++) {
      VkQueueFlags req = VK_QUEUE_GRAPHICS_BIT | VK_QUEUE_COMPUTE_BIT;
      if ((qprops[q].queueFlags & req) == req) {
        qf = (int)q;
        qf_ts_bits = qprops[q].timestampValidBits;
        qf_has_gfx = true;
        break;
      }
    }
    if (qf < 0) {
      for (uint32_t q = 0; q < qcount; q++) {
        if (qprops[q].queueFlags & VK_QUEUE_COMPUTE_BIT) {
          qf = (int)q;
          qf_ts_bits = qprops[q].timestampValidBits;
          break;
        }
      }
    }
    free(qprops);
    if (qf < 0) continue;

    int score = 2;
    if (p.deviceType == VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU) score = 200;
    else if (p.deviceType == VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU) score = 160;
    else if (p.deviceType == VK_PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU) score = 80;
    else if (p.deviceType == VK_PHYSICAL_DEVICE_TYPE_CPU) score = 10;
    if (qf_has_gfx) score += 1;
    if (score > best_score) {
      best_score = score;
      best_idx = (int)i;
      best_qf = (uint32_t)qf;
      best_ts_bits = qf_ts_bits;
      best_has_gfx = qf_has_gfx;
    }
  }
  if (best_idx < 0) {
    free(devs);
    fprintf(stderr, "kido-vk-worker: no Vulkan compute-capable GPU found\n");
    return false;
  }
  w->phys_dev = devs[best_idx];
  w->queue_family = best_qf;
  w->queue_has_graphics = best_has_gfx;
  free(devs);

  vkGetPhysicalDeviceProperties(w->phys_dev, &w->props);
  vkGetPhysicalDeviceMemoryProperties(w->phys_dev, &w->mem_props);

  const char *ts_env = getenv("KIDO_VK_TIMESTAMPS");
  bool allow_ts = !(ts_env && strcmp(ts_env, "0") == 0);
  if (allow_ts && best_ts_bits > 0 && best_ts_bits <= 64 &&
      w->props.limits.timestampPeriod > 0.0f && w->props.limits.timestampPeriod < 1e9f) {
    w->has_timestamps = true;
    w->timestamp_period_ns = (double)w->props.limits.timestampPeriod;
    w->timestamp_mask = (best_ts_bits == 64) ? ~0ULL : ((1ULL << best_ts_bits) - 1ULL);
  }

  bool dev_is_vk13 = (w->props.apiVersion >= VK_API_VERSION_1_3);
  uint32_t ext_count = 0;
  vkEnumerateDeviceExtensionProperties(w->phys_dev, NULL, &ext_count, NULL);
  VkExtensionProperties *exts = calloc(ext_count ? ext_count : 1, sizeof(*exts));
  bool has_ext_mem_fd = false;
  bool has_ext_dmabuf = false;
  bool has_ext_drm_mod = false;
  bool has_ext_qf_foreign = false;
  bool has_ext_img_fmt_list = false;
  bool has_ext_sem_fd = false;
  bool has_ext_fence_fd = false;
  bool has_ext_host_ptr = false;
  bool has_ext_pci = false;
  bool has_ext_drm = false;
  bool has_ext_bf16 = false;
  bool has_ext_coop_mat = false;
  bool has_ext_dyn_render = false;
  bool has_ext_sync2 = false;
  bool has_ext_eds = false;
  bool has_ext_eds2 = false;
  bool has_ext_robust2 = false;
  bool has_ext_img_robust = false;
  bool has_ext_accel_struct = false;
  bool has_ext_ray_query = false;
  bool has_ext_deferred_host = false;
  bool has_ext_buf_dev_addr = false;
  bool has_ext_local_read = false;
  bool has_ext_raster_order = false;
  bool has_arm_raster_order = false;
  bool has_ext_fb_loop = false;
  bool has_ext_push_desc = false;
  bool has_ext_stencil_export = false;
  bool has_ext_sg_size_ctrl = false;
  if (exts && ext_count > 0) {
    vkEnumerateDeviceExtensionProperties(w->phys_dev, NULL, &ext_count, exts);
    for (uint32_t i = 0; i < ext_count; i++) {
      if (strcmp(exts[i].extensionName, VK_KHR_EXTERNAL_MEMORY_FD_EXTENSION_NAME) == 0) has_ext_mem_fd = true;
      if (strcmp(exts[i].extensionName, VK_EXT_EXTERNAL_MEMORY_DMA_BUF_EXTENSION_NAME) == 0) has_ext_dmabuf = true;
      if (strcmp(exts[i].extensionName, VK_EXT_IMAGE_DRM_FORMAT_MODIFIER_EXTENSION_NAME) == 0) has_ext_drm_mod = true;
#ifdef VK_EXT_QUEUE_FAMILY_FOREIGN_EXTENSION_NAME
      if (strcmp(exts[i].extensionName, VK_EXT_QUEUE_FAMILY_FOREIGN_EXTENSION_NAME) == 0) has_ext_qf_foreign = true;
#endif
      if (strcmp(exts[i].extensionName, VK_KHR_IMAGE_FORMAT_LIST_EXTENSION_NAME) == 0) has_ext_img_fmt_list = true;
      if (strcmp(exts[i].extensionName, VK_KHR_EXTERNAL_SEMAPHORE_FD_EXTENSION_NAME) == 0) has_ext_sem_fd = true;
      if (strcmp(exts[i].extensionName, VK_KHR_EXTERNAL_FENCE_FD_EXTENSION_NAME) == 0) has_ext_fence_fd = true;
      if (strcmp(exts[i].extensionName, VK_EXT_EXTERNAL_MEMORY_HOST_EXTENSION_NAME) == 0) has_ext_host_ptr = true;
      if (strcmp(exts[i].extensionName, VK_EXT_PCI_BUS_INFO_EXTENSION_NAME) == 0) has_ext_pci = true;
      if (strcmp(exts[i].extensionName, VK_EXT_PHYSICAL_DEVICE_DRM_EXTENSION_NAME) == 0) has_ext_drm = true;
      if (strcmp(exts[i].extensionName, VK_KHR_DYNAMIC_RENDERING_EXTENSION_NAME) == 0) has_ext_dyn_render = true;
      if (strcmp(exts[i].extensionName, VK_KHR_SYNCHRONIZATION_2_EXTENSION_NAME) == 0) has_ext_sync2 = true;
      if (strcmp(exts[i].extensionName, VK_EXT_EXTENDED_DYNAMIC_STATE_EXTENSION_NAME) == 0) has_ext_eds = true;
      if (strcmp(exts[i].extensionName, VK_EXT_EXTENDED_DYNAMIC_STATE_2_EXTENSION_NAME) == 0) has_ext_eds2 = true;
#ifdef VK_EXT_ROBUSTNESS_2_EXTENSION_NAME
      if (strcmp(exts[i].extensionName, VK_EXT_ROBUSTNESS_2_EXTENSION_NAME) == 0) has_ext_robust2 = true;
#endif
#ifdef VK_EXT_IMAGE_ROBUSTNESS_EXTENSION_NAME
      if (strcmp(exts[i].extensionName, VK_EXT_IMAGE_ROBUSTNESS_EXTENSION_NAME) == 0) has_ext_img_robust = true;
#endif
#ifdef VK_KHR_SHADER_BFLOAT16_EXTENSION_NAME
      if (strcmp(exts[i].extensionName, VK_KHR_SHADER_BFLOAT16_EXTENSION_NAME) == 0) has_ext_bf16 = true;
#endif
#ifdef VK_KHR_COOPERATIVE_MATRIX_EXTENSION_NAME
      if (strcmp(exts[i].extensionName, VK_KHR_COOPERATIVE_MATRIX_EXTENSION_NAME) == 0) has_ext_coop_mat = true;
#endif
#ifdef VK_KHR_ACCELERATION_STRUCTURE_EXTENSION_NAME
      if (strcmp(exts[i].extensionName, VK_KHR_ACCELERATION_STRUCTURE_EXTENSION_NAME) == 0) has_ext_accel_struct = true;
#endif
#ifdef VK_KHR_RAY_QUERY_EXTENSION_NAME
      if (strcmp(exts[i].extensionName, VK_KHR_RAY_QUERY_EXTENSION_NAME) == 0) has_ext_ray_query = true;
#endif
#ifdef VK_KHR_DEFERRED_HOST_OPERATIONS_EXTENSION_NAME
      if (strcmp(exts[i].extensionName, VK_KHR_DEFERRED_HOST_OPERATIONS_EXTENSION_NAME) == 0) has_ext_deferred_host = true;
#endif
#ifdef VK_KHR_BUFFER_DEVICE_ADDRESS_EXTENSION_NAME
      if (strcmp(exts[i].extensionName, VK_KHR_BUFFER_DEVICE_ADDRESS_EXTENSION_NAME) == 0) has_ext_buf_dev_addr = true;
#endif
      if (strcmp(exts[i].extensionName, VK_KHR_DYNAMIC_RENDERING_LOCAL_READ_EXTENSION_NAME) == 0) {
        has_ext_local_read = true;
      }
      if (strcmp(exts[i].extensionName, VK_EXT_RASTERIZATION_ORDER_ATTACHMENT_ACCESS_EXTENSION_NAME) == 0) {
        has_ext_raster_order = true;
      }
      if (strcmp(exts[i].extensionName, VK_ARM_RASTERIZATION_ORDER_ATTACHMENT_ACCESS_EXTENSION_NAME) == 0) {
        has_arm_raster_order = true;
      }
      if (strcmp(exts[i].extensionName, VK_EXT_ATTACHMENT_FEEDBACK_LOOP_LAYOUT_EXTENSION_NAME) == 0) {
        has_ext_fb_loop = true;
      }
      if (strcmp(exts[i].extensionName, VK_KHR_PUSH_DESCRIPTOR_EXTENSION_NAME) == 0) {
        has_ext_push_desc = true;
      }
      if (strcmp(exts[i].extensionName, VK_EXT_SHADER_STENCIL_EXPORT_EXTENSION_NAME) == 0) {
        has_ext_stencil_export = true;
      }
#ifdef VK_EXT_SUBGROUP_SIZE_CONTROL_EXTENSION_NAME
      if (strcmp(exts[i].extensionName, VK_EXT_SUBGROUP_SIZE_CONTROL_EXTENSION_NAME) == 0) {
        has_ext_sg_size_ctrl = true;
      }
#endif
    }
  }
  free(exts);
  (void)has_ext_bf16;
  (void)has_ext_coop_mat;
  (void)has_ext_robust2;
  (void)has_ext_img_robust;
  (void)has_ext_accel_struct;
  (void)has_ext_ray_query;
  (void)has_ext_deferred_host;
  (void)has_ext_buf_dev_addr;
  (void)has_ext_local_read;
  (void)has_ext_stencil_export;
  (void)has_ext_sg_size_ctrl;

  VkPhysicalDeviceSubgroupProperties sg_props = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SUBGROUP_PROPERTIES,
  };
  VkPhysicalDeviceSubgroupSizeControlProperties sg_ctrl_props = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SUBGROUP_SIZE_CONTROL_PROPERTIES,
  };
  VkPhysicalDeviceDepthStencilResolveProperties ds_resolve_props = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DEPTH_STENCIL_RESOLVE_PROPERTIES,
      .pNext = &sg_props,
  };
  VkPhysicalDeviceDriverProperties driver_props = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DRIVER_PROPERTIES,
      .pNext = &ds_resolve_props,
  };
  VkPhysicalDeviceMaintenance3Properties maint3_props = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MAINTENANCE_3_PROPERTIES,
      .pNext = &driver_props,
  };
  VkPhysicalDeviceExternalMemoryHostPropertiesEXT host_mem_props = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_MEMORY_HOST_PROPERTIES_EXT,
  };
  VkPhysicalDevicePCIBusInfoPropertiesEXT pci_props = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PCI_BUS_INFO_PROPERTIES_EXT,
  };
  VkPhysicalDeviceDrmPropertiesEXT drm_props = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DRM_PROPERTIES_EXT,
  };
  VkPhysicalDevicePushDescriptorPropertiesKHR push_desc_props = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PUSH_DESCRIPTOR_PROPERTIES_KHR,
  };
#ifdef VK_KHR_COOPERATIVE_MATRIX_EXTENSION_NAME
  VkPhysicalDeviceCooperativeMatrixPropertiesKHR coop_props = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_COOPERATIVE_MATRIX_PROPERTIES_KHR,
  };
#endif
#ifdef VK_KHR_ACCELERATION_STRUCTURE_EXTENSION_NAME
  VkPhysicalDeviceAccelerationStructurePropertiesKHR as_props = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ACCELERATION_STRUCTURE_PROPERTIES_KHR,
  };
#endif
  void *props_chain = &maint3_props;
  if (dev_is_vk13 || has_ext_sg_size_ctrl) {
    sg_ctrl_props.pNext = props_chain;
    props_chain = &sg_ctrl_props;
  }
  if (has_ext_host_ptr) {
    host_mem_props.pNext = props_chain;
    props_chain = &host_mem_props;
  }
  if (has_ext_pci) {
    pci_props.pNext = props_chain;
    props_chain = &pci_props;
  }
  if (has_ext_drm) {
    drm_props.pNext = props_chain;
    props_chain = &drm_props;
  }
  if (has_ext_push_desc) {
    push_desc_props.pNext = props_chain;
    props_chain = &push_desc_props;
  }
#ifdef VK_KHR_COOPERATIVE_MATRIX_EXTENSION_NAME
  if (has_ext_coop_mat) {
    coop_props.pNext = props_chain;
    props_chain = &coop_props;
  }
#endif
#ifdef VK_KHR_ACCELERATION_STRUCTURE_EXTENSION_NAME
  if (has_ext_accel_struct) {
    as_props.pNext = props_chain;
    props_chain = &as_props;
  }
#endif
  VkPhysicalDeviceProperties2 props2 = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2,
      .pNext = props_chain,
  };
  vkGetPhysicalDeviceProperties2(w->phys_dev, &props2);
  w->max_mem_alloc_size = maint3_props.maxMemoryAllocationSize;
  w->driver_id = driver_props.driverID;
  {
    kmtl_gpu_profile_input_t pin;
    memset(&pin, 0, sizeof(pin));
    pin.props = &w->props;
    pin.mem_props = &w->mem_props;
    pin.driver_id = w->driver_id;
    pin.host_page_size = w->host_page_size;
    pin.shm_size = w->shm_size;
    pin.probed_buf_extra_pad = 0ULL;
    pin.has_dmabuf_ext = (has_ext_mem_fd && has_ext_dmabuf);
    pin.has_host_ptr_ext = has_ext_host_ptr;
#if defined(__aarch64__)
    pin.is_arm64 = true;
#else
    pin.is_arm64 = false;
#endif
    pin.fw_dma_coh = FW_DMA_COH_UNKNOWN;
    pin.dma_coherent_env = getenv("KIDO_VK_DMA_COHERENT");
    (void)vk_build_gpu_profile(&pin, &w->profile);
  }
  if (!w->max_vram_explicit) {
    w->max_vram_bytes = w->profile.vram_budget_bytes;
  }
  w->enable_header_spec =
      (w->profile.air2_quirk_flags & KMTL_AIR2_QUIRK_HEADER_SPEC_OPT) != 0u;
  {
    const char *hspec_env = getenv("KIDO_VK_HEADER_SPEC");
    if (hspec_env) {
      if (strcmp(hspec_env, "1") == 0) w->enable_header_spec = true;
      else if (strcmp(hspec_env, "0") == 0) w->enable_header_spec = false;
    }
  }
  w->subgroup_size = sg_props.subgroupSize ? sg_props.subgroupSize : 16;
  if (dev_is_vk13 || has_ext_sg_size_ctrl) {
    w->min_subgroup_size = sg_ctrl_props.minSubgroupSize;
    w->max_subgroup_size = sg_ctrl_props.maxSubgroupSize;
    w->max_compute_workgroup_subgroups = sg_ctrl_props.maxComputeWorkgroupSubgroups;
    w->required_subgroup_size_stages = sg_ctrl_props.requiredSubgroupSizeStages;
  }
  w->supported_depth_resolve_modes = ds_resolve_props.supportedDepthResolveModes;
  w->supported_stencil_resolve_modes = ds_resolve_props.supportedStencilResolveModes;
  w->independent_ds_resolve = ds_resolve_props.independentResolve != VK_FALSE;
  w->independent_ds_resolve_none = ds_resolve_props.independentResolveNone != VK_FALSE;
  w->subgroup_ops = 0;
  if (sg_props.supportedStages & VK_SHADER_STAGE_COMPUTE_BIT) {
    if (sg_props.supportedOperations & VK_SUBGROUP_FEATURE_BASIC_BIT) w->subgroup_ops |= (1u << 0);
    if (sg_props.supportedOperations & VK_SUBGROUP_FEATURE_VOTE_BIT) w->subgroup_ops |= (1u << 1);
    if (sg_props.supportedOperations & VK_SUBGROUP_FEATURE_ARITHMETIC_BIT) w->subgroup_ops |= (1u << 2);
    if (sg_props.supportedOperations & VK_SUBGROUP_FEATURE_BALLOT_BIT) w->subgroup_ops |= (1u << 3);
    if (sg_props.supportedOperations & VK_SUBGROUP_FEATURE_SHUFFLE_BIT) w->subgroup_ops |= (1u << 4);
    if (sg_props.supportedOperations & VK_SUBGROUP_FEATURE_SHUFFLE_RELATIVE_BIT) w->subgroup_ops |= (1u << 5);
    if (sg_props.supportedOperations & VK_SUBGROUP_FEATURE_CLUSTERED_BIT) w->subgroup_ops |= (1u << 6);
  }
  if (has_ext_host_ptr) {
    w->host_ptr_align = host_mem_props.minImportedHostPointerAlignment;
  }
  if (has_ext_push_desc) {
    w->max_push_descriptors = push_desc_props.maxPushDescriptors;
  }
  if (has_ext_pci) {
    w->has_pci_bus_info = true;
    w->pci_domain = pci_props.pciDomain;
    w->pci_bus = pci_props.pciBus;
    w->pci_device = pci_props.pciDevice;
    w->pci_function = pci_props.pciFunction;
  }
  w->drm_primary_major = -1;
  w->drm_primary_minor = -1;
  w->drm_render_major = -1;
  w->drm_render_minor = -1;
  if (has_ext_drm) {
    w->has_drm_props = true;
    if (drm_props.hasPrimary) {
      w->drm_primary_major = drm_props.primaryMajor;
      w->drm_primary_minor = drm_props.primaryMinor;
    }
    if (drm_props.hasRender) {
      w->drm_render_major = drm_props.renderMajor;
      w->drm_render_minor = drm_props.renderMinor;
    }
  }

  void *feat12_avail_next = NULL;
  VkPhysicalDeviceVulkan13Features feat13_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_3_FEATURES,
  };
  VkPhysicalDeviceDynamicRenderingFeatures dyn_render_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DYNAMIC_RENDERING_FEATURES,
  };
  VkPhysicalDeviceSynchronization2Features sync2_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SYNCHRONIZATION_2_FEATURES,
  };
  VkPhysicalDeviceExtendedDynamicStateFeaturesEXT eds_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTENDED_DYNAMIC_STATE_FEATURES_EXT,
  };
  VkPhysicalDeviceExtendedDynamicState2FeaturesEXT eds2_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTENDED_DYNAMIC_STATE_2_FEATURES_EXT,
  };
  VkPhysicalDeviceSubgroupSizeControlFeatures sg_ctrl_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SUBGROUP_SIZE_CONTROL_FEATURES,
  };
  if (dev_is_vk13) {
    feat13_avail.pNext = feat12_avail_next;
    feat12_avail_next = &feat13_avail;
  } else {
    if (has_ext_dyn_render) {
      dyn_render_avail.pNext = feat12_avail_next;
      feat12_avail_next = &dyn_render_avail;
    }
    if (has_ext_sync2) {
      sync2_avail.pNext = feat12_avail_next;
      feat12_avail_next = &sync2_avail;
    }
    if (has_ext_eds) {
      eds_avail.pNext = feat12_avail_next;
      feat12_avail_next = &eds_avail;
    }
    if (has_ext_eds2) {
      eds2_avail.pNext = feat12_avail_next;
      feat12_avail_next = &eds2_avail;
    }
    if (has_ext_sg_size_ctrl) {
      sg_ctrl_avail.pNext = feat12_avail_next;
      feat12_avail_next = &sg_ctrl_avail;
    }
  }
#ifdef VK_KHR_SHADER_BFLOAT16_EXTENSION_NAME
  VkPhysicalDeviceShaderBfloat16FeaturesKHR bf16_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SHADER_BFLOAT16_FEATURES_KHR,
  };
  if (has_ext_bf16) {
    bf16_avail.pNext = feat12_avail_next;
    feat12_avail_next = &bf16_avail;
  }
#endif
#ifdef VK_KHR_COOPERATIVE_MATRIX_EXTENSION_NAME
  VkPhysicalDeviceCooperativeMatrixFeaturesKHR coop_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_COOPERATIVE_MATRIX_FEATURES_KHR,
  };
  if (has_ext_coop_mat) {
    coop_avail.pNext = feat12_avail_next;
    feat12_avail_next = &coop_avail;
  }
#endif
#if defined(VK_KHR_ACCELERATION_STRUCTURE_EXTENSION_NAME) && defined(VK_KHR_RAY_QUERY_EXTENSION_NAME)
  VkPhysicalDeviceAccelerationStructureFeaturesKHR as_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ACCELERATION_STRUCTURE_FEATURES_KHR,
  };
  VkPhysicalDeviceRayQueryFeaturesKHR rq_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_RAY_QUERY_FEATURES_KHR,
  };
  if (has_ext_accel_struct && has_ext_ray_query && has_ext_deferred_host) {
    as_avail.pNext = feat12_avail_next;
    feat12_avail_next = &as_avail;
    rq_avail.pNext = feat12_avail_next;
    feat12_avail_next = &rq_avail;
  }
#endif
#ifdef VK_EXT_ROBUSTNESS_2_EXTENSION_NAME
  VkPhysicalDeviceRobustness2FeaturesEXT robust2_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ROBUSTNESS_2_FEATURES_EXT,
  };
  if (has_ext_robust2) {
    robust2_avail.pNext = feat12_avail_next;
    feat12_avail_next = &robust2_avail;
  }
#endif
#ifdef VK_EXT_IMAGE_ROBUSTNESS_EXTENSION_NAME
  VkPhysicalDeviceImageRobustnessFeaturesEXT img_robust_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_IMAGE_ROBUSTNESS_FEATURES_EXT,
  };
  if (!dev_is_vk13 && has_ext_img_robust) {
    img_robust_avail.pNext = feat12_avail_next;
    feat12_avail_next = &img_robust_avail;
  }
#endif
  VkPhysicalDeviceDynamicRenderingLocalReadFeaturesKHR local_read_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DYNAMIC_RENDERING_LOCAL_READ_FEATURES_KHR,
  };
  if (has_ext_local_read) {
    local_read_avail.pNext = feat12_avail_next;
    feat12_avail_next = &local_read_avail;
  }
  VkPhysicalDeviceRasterizationOrderAttachmentAccessFeaturesEXT raster_order_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_RASTERIZATION_ORDER_ATTACHMENT_ACCESS_FEATURES_EXT,
  };
  if (has_ext_raster_order || has_arm_raster_order) {
    raster_order_avail.pNext = feat12_avail_next;
    feat12_avail_next = &raster_order_avail;
  }
  VkPhysicalDeviceAttachmentFeedbackLoopLayoutFeaturesEXT fb_loop_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ATTACHMENT_FEEDBACK_LOOP_LAYOUT_FEATURES_EXT,
  };
  if (has_ext_fb_loop) {
    fb_loop_avail.pNext = feat12_avail_next;
    feat12_avail_next = &fb_loop_avail;
  }
  VkPhysicalDeviceVulkan12Features feat12_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_FEATURES,
      .pNext = feat12_avail_next,
  };
  VkPhysicalDeviceVulkan11Features feat11_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_1_FEATURES,
      .pNext = &feat12_avail,
  };
  VkPhysicalDeviceFeatures2 feat2_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2,
      .pNext = &feat11_avail,
  };
  vkGetPhysicalDeviceFeatures2(w->phys_dev, &feat2_avail);

  w->has_fp16 = feat12_avail.shaderFloat16 && feat11_avail.storageBuffer16BitAccess;
  w->has_int16 = feat2_avail.features.shaderInt16 != VK_FALSE;
  w->has_int8 = feat12_avail.shaderInt8 != VK_FALSE;
  w->has_storage_16bit = feat11_avail.storageBuffer16BitAccess != VK_FALSE;
  w->has_storage_8bit = feat12_avail.storageBuffer8BitAccess != VK_FALSE;
  w->has_int64 = feat2_avail.features.shaderInt64 != VK_FALSE;
  w->has_subgroup_extended_types = feat12_avail.shaderSubgroupExtendedTypes != VK_FALSE;
  w->has_mirror_clamp = feat12_avail.samplerMirrorClampToEdge != VK_FALSE;
  w->has_anisotropy = feat2_avail.features.samplerAnisotropy != VK_FALSE;
  w->has_fill_mode_non_solid = feat2_avail.features.fillModeNonSolid != VK_FALSE;
  w->has_depth_clamp = feat2_avail.features.depthClamp != VK_FALSE;
  w->has_depth_bias_clamp = feat2_avail.features.depthBiasClamp != VK_FALSE;
  w->has_independent_blend = feat2_avail.features.independentBlend != VK_FALSE;
  w->has_multi_viewport = feat2_avail.features.multiViewport != VK_FALSE;
  w->has_dual_src_blend = feat2_avail.features.dualSrcBlend != VK_FALSE;
  w->has_image_cube_array = feat2_avail.features.imageCubeArray != VK_FALSE;
  w->has_shader_output_layer = feat12_avail.shaderOutputLayer != VK_FALSE;
  w->has_shader_clip_distance = feat2_avail.features.shaderClipDistance != VK_FALSE;
  w->has_vertex_stores_and_atomics =
      feat2_avail.features.vertexPipelineStoresAndAtomics != VK_FALSE;
  w->has_sample_rate_shading = feat2_avail.features.sampleRateShading != VK_FALSE;
  w->has_occlusion_query_precise = feat2_avail.features.occlusionQueryPrecise != VK_FALSE;
  w->has_storage_image_read_without_format =
      feat2_avail.features.shaderStorageImageReadWithoutFormat != VK_FALSE;
  w->has_storage_image_write_without_format =
      feat2_avail.features.shaderStorageImageWriteWithoutFormat != VK_FALSE;
  w->has_storage_image_extended_formats =
      feat2_avail.features.shaderStorageImageExtendedFormats != VK_FALSE;
  {
    uint64_t resolved_quirks = 0ULL;
    (void)kido_air2_resolve_gpu_quirks(w->props.vendorID, (uint32_t)w->driver_id,
                                       w->props.deviceName, driver_props.driverInfo,
                                       &resolved_quirks);
    if ((w->profile.air2_quirk_flags & KMTL_AIR2_QUIRK_AVOID_LOGICAL_NOT_EQUAL) != 0u) {
      resolved_quirks |= AIR2_QUIRK_AVOID_LOGICAL_NOT_EQUAL;
    }
    if ((w->profile.air2_quirk_flags & KMTL_AIR2_QUIRK_HEADER_SPEC_OPT) != 0u) {
      resolved_quirks |= AIR2_QUIRK_ENABLE_HEADER_SPEC_OPT;
    }
    w->air2_quirk_flags = resolved_quirks;
    if ((resolved_quirks & AIR2_QUIRK_REQUIRE_EXPLICIT_STORAGE_IMAGE_FMT) != 0ULL) {
      w->has_storage_image_read_without_format = false;
      w->has_storage_image_write_without_format = false;
    }
    if ((resolved_quirks & AIR2_QUIRK_DISABLE_CLIP_DISTANCE) != 0ULL) {
      w->has_shader_clip_distance = false;
    }
    if ((resolved_quirks & AIR2_QUIRK_DISABLE_VERTEX_STORES) != 0ULL) {
      w->has_vertex_stores_and_atomics = false;
    }
  }
  {
    const char *sw_bc_env = getenv("KIDO_VK_FORCE_SW_BC");
    w->force_sw_bc = (sw_bc_env && strcmp(sw_bc_env, "1") == 0);
    w->has_texture_compression_bc =
        (feat2_avail.features.textureCompressionBC != VK_FALSE) && !w->force_sw_bc;

    const char *sw_astc_env = getenv("KIDO_VK_FORCE_SW_ASTC");
    w->force_sw_astc = (sw_astc_env && strcmp(sw_astc_env, "1") == 0);
    w->has_texture_compression_astc_ldr =
        (feat2_avail.features.textureCompressionASTC_LDR != VK_FALSE) && !w->force_sw_astc;
    const char *astc_bk_env = getenv("KIDO_VK_ASTC_BACKING");
    if (astc_bk_env && strcmp(astc_bk_env, "bc7") == 0) {
      w->astc_backing_mode = KIDO_VK_ASTC_BACKING_BC7;
    } else if (astc_bk_env && strcmp(astc_bk_env, "rgba8") == 0) {
      w->astc_backing_mode = KIDO_VK_ASTC_BACKING_RGBA8;
    } else {
      w->astc_backing_mode = KIDO_VK_ASTC_BACKING_AUTO;
    }
  }

  VkFormatProperties d24_props, d32s8_props, s8_props;
  vkGetPhysicalDeviceFormatProperties(w->phys_dev, VK_FORMAT_D24_UNORM_S8_UINT, &d24_props);
  vkGetPhysicalDeviceFormatProperties(w->phys_dev, VK_FORMAT_D32_SFLOAT_S8_UINT, &d32s8_props);
  vkGetPhysicalDeviceFormatProperties(w->phys_dev, VK_FORMAT_S8_UINT, &s8_props);
  bool has_d24s8 =
      (d24_props.optimalTilingFeatures & VK_FORMAT_FEATURE_DEPTH_STENCIL_ATTACHMENT_BIT) != 0;
  bool has_d32s8 =
      (d32s8_props.optimalTilingFeatures & VK_FORMAT_FEATURE_DEPTH_STENCIL_ATTACHMENT_BIT) != 0;
  bool has_s8 =
      (s8_props.optimalTilingFeatures & VK_FORMAT_FEATURE_DEPTH_STENCIL_ATTACHMENT_BIT) != 0;
  w->fallback_d32s8 = !has_d24s8 && has_d32s8;
  w->fallback_d24s8 = !has_d32s8 && has_d24s8;
  w->fallback_s8_to_d24s8 = !has_s8 && has_d24s8;

#ifdef VK_KHR_COOPERATIVE_MATRIX_EXTENSION_NAME
  if (has_ext_coop_mat && coop_avail.cooperativeMatrix &&
      (coop_props.cooperativeMatrixSupportedStages & VK_SHADER_STAGE_COMPUTE_BIT) &&
      feat12_avail.vulkanMemoryModel && feat12_avail.vulkanMemoryModelDeviceScope) {
    PFN_vkGetPhysicalDeviceCooperativeMatrixPropertiesKHR pfn_coop =
        (PFN_vkGetPhysicalDeviceCooperativeMatrixPropertiesKHR)vkGetInstanceProcAddr(
            w->instance, "vkGetPhysicalDeviceCooperativeMatrixPropertiesKHR");
    if (pfn_coop) {
      uint32_t cm_count = 0;
      if (pfn_coop(w->phys_dev, &cm_count, NULL) == VK_SUCCESS && cm_count > 0) {
        VkCooperativeMatrixPropertiesKHR *cm_props = calloc(cm_count, sizeof(*cm_props));
        if (cm_props) {
          for (uint32_t i = 0; i < cm_count; i++) {
            cm_props[i].sType = VK_STRUCTURE_TYPE_COOPERATIVE_MATRIX_PROPERTIES_KHR;
          }
          VkResult cmr = pfn_coop(w->phys_dev, &cm_count, cm_props);
          if (cmr == VK_SUCCESS || cmr == VK_INCOMPLETE) {
            bool fp16_f16 = false;
            bool fp16_f32 = false;
            bool fp32_f32 = false;
            for (uint32_t i = 0; i < cm_count; i++) {
              const VkCooperativeMatrixPropertiesKHR *m = &cm_props[i];
              if (m->scope != VK_SCOPE_SUBGROUP_KHR || m->saturatingAccumulation) continue;
              if (m->MSize != 8u || m->NSize != 8u || m->KSize != 8u) continue;
              if (m->AType == VK_COMPONENT_TYPE_FLOAT16_KHR &&
                  m->BType == VK_COMPONENT_TYPE_FLOAT16_KHR &&
                  m->CType == VK_COMPONENT_TYPE_FLOAT16_KHR &&
                  m->ResultType == VK_COMPONENT_TYPE_FLOAT16_KHR) {
                fp16_f16 = true;
              } else if (m->AType == VK_COMPONENT_TYPE_FLOAT16_KHR &&
                         m->BType == VK_COMPONENT_TYPE_FLOAT16_KHR &&
                         m->CType == VK_COMPONENT_TYPE_FLOAT32_KHR &&
                         m->ResultType == VK_COMPONENT_TYPE_FLOAT32_KHR) {
                fp16_f32 = true;
              } else if (m->AType == VK_COMPONENT_TYPE_FLOAT32_KHR &&
                         m->BType == VK_COMPONENT_TYPE_FLOAT32_KHR &&
                         m->CType == VK_COMPONENT_TYPE_FLOAT32_KHR &&
                         m->ResultType == VK_COMPONENT_TYPE_FLOAT32_KHR) {
                fp32_f32 = true;
              }
            }
            w->has_coop_matrix_fp16_8x8 = w->has_fp16 && fp16_f16 && fp16_f32;
            w->has_coop_matrix_fp32_8x8 = fp32_f32;
          }
          free(cm_props);
        }
      }
    }
  }
#endif

  const char *enabled_exts[32];
  uint32_t enabled_ext_count = 0;
  if (has_ext_mem_fd && has_ext_dmabuf) {
    enabled_exts[enabled_ext_count++] = VK_KHR_EXTERNAL_MEMORY_FD_EXTENSION_NAME;
    enabled_exts[enabled_ext_count++] = VK_EXT_EXTERNAL_MEMORY_DMA_BUF_EXTENSION_NAME;
    w->has_dmabuf_ext = true;
    if (has_ext_drm_mod) {
      if (has_ext_img_fmt_list) {
        enabled_exts[enabled_ext_count++] = VK_KHR_IMAGE_FORMAT_LIST_EXTENSION_NAME;
      }
      enabled_exts[enabled_ext_count++] = VK_EXT_IMAGE_DRM_FORMAT_MODIFIER_EXTENSION_NAME;
      w->has_drm_mod_ext = true;
    }
#ifdef VK_EXT_QUEUE_FAMILY_FOREIGN_EXTENSION_NAME
    if (has_ext_qf_foreign) {
      enabled_exts[enabled_ext_count++] = VK_EXT_QUEUE_FAMILY_FOREIGN_EXTENSION_NAME;
      w->has_queue_family_foreign = true;
    }
#endif
  }
  if (has_ext_sem_fd) {
    enabled_exts[enabled_ext_count++] = VK_KHR_EXTERNAL_SEMAPHORE_FD_EXTENSION_NAME;
    w->has_ext_sem_fd = true;
  }
  /* Mesa Lavapipe advertises SYNC_FD exportability but blocks in vkGetFenceFdKHR
   * waiting for completion before returning fd=-1 because CPU drivers lack kernel DRM sync_file FDs. */
  if (kmtl_profile_should_use_sync_fd_fence(w->profile.is_software, has_ext_fence_fd,
                                            getenv("KIDO_VK_NO_FENCE_FD"))) {
    VkPhysicalDeviceExternalFenceInfo efi = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_FENCE_INFO,
        .handleType = VK_EXTERNAL_FENCE_HANDLE_TYPE_SYNC_FD_BIT,
    };
    VkExternalFenceProperties efp = {
        .sType = VK_STRUCTURE_TYPE_EXTERNAL_FENCE_PROPERTIES,
    };
    vkGetPhysicalDeviceExternalFenceProperties(w->phys_dev, &efi, &efp);
    if ((efp.externalFenceFeatures & VK_EXTERNAL_FENCE_FEATURE_EXPORTABLE_BIT) != 0u) {
      enabled_exts[enabled_ext_count++] = VK_KHR_EXTERNAL_FENCE_FD_EXTENSION_NAME;
      w->has_ext_fence_fd = true;
    }
  }
  if (has_ext_host_ptr) {
    enabled_exts[enabled_ext_count++] = VK_EXT_EXTERNAL_MEMORY_HOST_EXTENSION_NAME;
    w->has_host_ptr_ext = true;
  }

  void *feat12_en_next = NULL;
  VkPhysicalDeviceVulkan13Features feat13_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_3_FEATURES,
  };
  VkPhysicalDeviceDynamicRenderingFeatures dyn_render_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DYNAMIC_RENDERING_FEATURES,
  };
  VkPhysicalDeviceSynchronization2Features sync2_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SYNCHRONIZATION_2_FEATURES,
  };
  VkPhysicalDeviceExtendedDynamicStateFeaturesEXT eds_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTENDED_DYNAMIC_STATE_FEATURES_EXT,
  };
  VkPhysicalDeviceExtendedDynamicState2FeaturesEXT eds2_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTENDED_DYNAMIC_STATE_2_FEATURES_EXT,
  };
  VkPhysicalDeviceSubgroupSizeControlFeatures sg_ctrl_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SUBGROUP_SIZE_CONTROL_FEATURES,
  };
  if (dev_is_vk13) {
    if (feat13_avail.dynamicRendering) {
      feat13_en.dynamicRendering = VK_TRUE;
      w->has_dynamic_rendering = true;
    }
    if (feat13_avail.synchronization2) {
      feat13_en.synchronization2 = VK_TRUE;
      w->has_sync2 = true;
    }
    if (feat13_avail.maintenance4) {
      feat13_en.maintenance4 = VK_TRUE;
    }
    if (feat13_avail.robustImageAccess) {
      feat13_en.robustImageAccess = VK_TRUE;
      w->has_robust_image_access = true;
    }
    if (feat13_avail.subgroupSizeControl) {
      feat13_en.subgroupSizeControl = VK_TRUE;
      w->has_subgroup_size_control = true;
    }
    feat13_en.pNext = feat12_en_next;
    feat12_en_next = &feat13_en;
  } else {
    if (has_ext_dyn_render && dyn_render_avail.dynamicRendering) {
      enabled_exts[enabled_ext_count++] = VK_KHR_DYNAMIC_RENDERING_EXTENSION_NAME;
      dyn_render_en.dynamicRendering = VK_TRUE;
      dyn_render_en.pNext = feat12_en_next;
      feat12_en_next = &dyn_render_en;
      w->has_dynamic_rendering = true;
    }
    if (has_ext_sync2 && sync2_avail.synchronization2) {
      enabled_exts[enabled_ext_count++] = VK_KHR_SYNCHRONIZATION_2_EXTENSION_NAME;
      sync2_en.synchronization2 = VK_TRUE;
      sync2_en.pNext = feat12_en_next;
      feat12_en_next = &sync2_en;
      w->has_sync2 = true;
    }
    if (has_ext_eds && eds_avail.extendedDynamicState) {
      enabled_exts[enabled_ext_count++] = VK_EXT_EXTENDED_DYNAMIC_STATE_EXTENSION_NAME;
      eds_en.extendedDynamicState = VK_TRUE;
      eds_en.pNext = feat12_en_next;
      feat12_en_next = &eds_en;
    }
    if (has_ext_eds2 && eds2_avail.extendedDynamicState2) {
      enabled_exts[enabled_ext_count++] = VK_EXT_EXTENDED_DYNAMIC_STATE_2_EXTENSION_NAME;
      eds2_en.extendedDynamicState2 = VK_TRUE;
      eds2_en.pNext = feat12_en_next;
      feat12_en_next = &eds2_en;
    }
#ifdef VK_EXT_SUBGROUP_SIZE_CONTROL_EXTENSION_NAME
    if (has_ext_sg_size_ctrl && sg_ctrl_avail.subgroupSizeControl) {
      enabled_exts[enabled_ext_count++] = VK_EXT_SUBGROUP_SIZE_CONTROL_EXTENSION_NAME;
      sg_ctrl_en.subgroupSizeControl = VK_TRUE;
      sg_ctrl_en.pNext = feat12_en_next;
      feat12_en_next = &sg_ctrl_en;
      w->has_subgroup_size_control = true;
    }
#endif
  }
  /* Prefer 32-lane subgroups to match Apple Metal SIMD width when the driver
   * supports subgroupSizeControl for compute and allows size 32 (e.g. 64-lane
   * default GPUs with minSubgroupSize <= 32). On 64/128-lane GPUs without a
   * 32-lane mode (e.g. Qualcomm Adreno), prefer the smaller min_subgroup_size
   * (64) so 64-bit simd_ballot covers all lanes cleanly. 16-lane GPUs stay untouched. */
  if (w->has_subgroup_size_control &&
      (w->required_subgroup_size_stages & VK_SHADER_STAGE_COMPUTE_BIT) &&
      w->min_subgroup_size > 0u) {
    if (w->min_subgroup_size <= 32u && 32u <= w->max_subgroup_size) {
      w->subgroup_size = 32u;
    } else if (w->min_subgroup_size > 32u && w->min_subgroup_size < w->subgroup_size) {
      w->subgroup_size = w->min_subgroup_size;
    }
  }
#ifdef VK_KHR_SHADER_BFLOAT16_EXTENSION_NAME
  VkPhysicalDeviceShaderBfloat16FeaturesKHR bf16_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SHADER_BFLOAT16_FEATURES_KHR,
  };
  if (has_ext_bf16 && bf16_avail.shaderBFloat16Type) {
    enabled_exts[enabled_ext_count++] = VK_KHR_SHADER_BFLOAT16_EXTENSION_NAME;
    bf16_en.shaderBFloat16Type = VK_TRUE;
    bf16_en.pNext = feat12_en_next;
    feat12_en_next = &bf16_en;
    w->has_bf16 = true;
  }
#endif
#ifdef VK_KHR_COOPERATIVE_MATRIX_EXTENSION_NAME
  VkPhysicalDeviceCooperativeMatrixFeaturesKHR coop_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_COOPERATIVE_MATRIX_FEATURES_KHR,
  };
  if (w->has_coop_matrix_fp16_8x8 || w->has_coop_matrix_fp32_8x8) {
    enabled_exts[enabled_ext_count++] = VK_KHR_COOPERATIVE_MATRIX_EXTENSION_NAME;
    coop_en.cooperativeMatrix = VK_TRUE;
    coop_en.pNext = feat12_en_next;
    feat12_en_next = &coop_en;
  }
#endif
#if defined(VK_KHR_ACCELERATION_STRUCTURE_EXTENSION_NAME) && defined(VK_KHR_RAY_QUERY_EXTENSION_NAME) && \
    defined(VK_KHR_DEFERRED_HOST_OPERATIONS_EXTENSION_NAME)
  VkPhysicalDeviceAccelerationStructureFeaturesKHR as_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ACCELERATION_STRUCTURE_FEATURES_KHR,
  };
  VkPhysicalDeviceRayQueryFeaturesKHR rq_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_RAY_QUERY_FEATURES_KHR,
  };
  bool rt_disabled_env = (getenv("KIDO_VK_NO_RAYTRACING") != NULL);
  if (!rt_disabled_env && has_ext_accel_struct && has_ext_ray_query && has_ext_deferred_host &&
      feat12_avail.bufferDeviceAddress && as_avail.accelerationStructure && rq_avail.rayQuery) {
    enabled_exts[enabled_ext_count++] = VK_KHR_ACCELERATION_STRUCTURE_EXTENSION_NAME;
    enabled_exts[enabled_ext_count++] = VK_KHR_RAY_QUERY_EXTENSION_NAME;
    enabled_exts[enabled_ext_count++] = VK_KHR_DEFERRED_HOST_OPERATIONS_EXTENSION_NAME;
    if (has_ext_buf_dev_addr && !dev_is_vk13) {
      enabled_exts[enabled_ext_count++] = VK_KHR_BUFFER_DEVICE_ADDRESS_EXTENSION_NAME;
    }
    as_en.accelerationStructure = VK_TRUE;
    as_en.pNext = feat12_en_next;
    feat12_en_next = &as_en;
    rq_en.rayQuery = VK_TRUE;
    rq_en.pNext = feat12_en_next;
    feat12_en_next = &rq_en;
    w->has_raytracing = true;
    w->rt_limits.min_scratch_align =
        as_props.minAccelerationStructureScratchOffsetAlignment
            ? as_props.minAccelerationStructureScratchOffsetAlignment
            : 64u;
    w->rt_limits.max_geometry_count = as_props.maxGeometryCount;
    w->rt_limits.max_instance_count = as_props.maxInstanceCount;
    w->rt_limits.max_primitive_count = as_props.maxPrimitiveCount;
  }
#endif

#ifdef VK_EXT_IMAGE_ROBUSTNESS_EXTENSION_NAME
  VkPhysicalDeviceImageRobustnessFeaturesEXT img_robust_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_IMAGE_ROBUSTNESS_FEATURES_EXT,
  };
  if (!dev_is_vk13 && has_ext_img_robust && img_robust_avail.robustImageAccess) {
    enabled_exts[enabled_ext_count++] = VK_EXT_IMAGE_ROBUSTNESS_EXTENSION_NAME;
    img_robust_en.robustImageAccess = VK_TRUE;
    img_robust_en.pNext = feat12_en_next;
    feat12_en_next = &img_robust_en;
    w->has_robust_image_access = true;
  }
#endif
#ifdef VK_EXT_ROBUSTNESS_2_EXTENSION_NAME
  VkPhysicalDeviceRobustness2FeaturesEXT robust2_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ROBUSTNESS_2_FEATURES_EXT,
  };
  if (has_ext_robust2 && (robust2_avail.robustBufferAccess2 || robust2_avail.robustImageAccess2)) {
    enabled_exts[enabled_ext_count++] = VK_EXT_ROBUSTNESS_2_EXTENSION_NAME;
    robust2_en.robustBufferAccess2 = robust2_avail.robustBufferAccess2;
    robust2_en.robustImageAccess2 = robust2_avail.robustImageAccess2;
    robust2_en.nullDescriptor = VK_FALSE;
    robust2_en.pNext = feat12_en_next;
    feat12_en_next = &robust2_en;
    w->has_robust_buffer_access2 = robust2_avail.robustBufferAccess2 != VK_FALSE;
    w->has_robust_image_access2 = robust2_avail.robustImageAccess2 != VK_FALSE;
  }
#endif

  if (!feat2_avail.features.robustBufferAccess && !w->unsafe_allow_no_robust_buffer_access) {
    fprintf(stderr,
            "kido-vk-worker: GPU %s lacks required robustBufferAccess (pass --unsafe-no-robust-buffer-access only for local dev)\n",
            w->props.deviceName);
    return false;
  }
  w->has_robust_buffer_access = feat2_avail.features.robustBufferAccess != VK_FALSE;

  VkPhysicalDeviceDynamicRenderingLocalReadFeaturesKHR local_read_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DYNAMIC_RENDERING_LOCAL_READ_FEATURES_KHR,
  };
  bool no_local_read_env = (getenv("KIDO_VK_NO_LOCAL_READ") != NULL);
  if (!no_local_read_env && w->has_dynamic_rendering && has_ext_local_read &&
      local_read_avail.dynamicRenderingLocalRead) {
    enabled_exts[enabled_ext_count++] = VK_KHR_DYNAMIC_RENDERING_LOCAL_READ_EXTENSION_NAME;
    local_read_en.dynamicRenderingLocalRead = VK_TRUE;
    local_read_en.pNext = feat12_en_next;
    feat12_en_next = &local_read_en;
    w->has_dynamic_rendering_local_read = true;
  }
  VkPhysicalDeviceRasterizationOrderAttachmentAccessFeaturesEXT raster_order_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_RASTERIZATION_ORDER_ATTACHMENT_ACCESS_FEATURES_EXT,
  };
  if ((has_ext_raster_order || has_arm_raster_order) &&
      raster_order_avail.rasterizationOrderColorAttachmentAccess) {
    enabled_exts[enabled_ext_count++] =
        has_ext_raster_order ? VK_EXT_RASTERIZATION_ORDER_ATTACHMENT_ACCESS_EXTENSION_NAME
                             : VK_ARM_RASTERIZATION_ORDER_ATTACHMENT_ACCESS_EXTENSION_NAME;
    raster_order_en.rasterizationOrderColorAttachmentAccess = VK_TRUE;
    raster_order_en.pNext = feat12_en_next;
    feat12_en_next = &raster_order_en;
    w->has_raster_order_color_access = true;
  }
  VkPhysicalDeviceAttachmentFeedbackLoopLayoutFeaturesEXT fb_loop_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ATTACHMENT_FEEDBACK_LOOP_LAYOUT_FEATURES_EXT,
  };
  if (has_ext_fb_loop && fb_loop_avail.attachmentFeedbackLoopLayout) {
    enabled_exts[enabled_ext_count++] = VK_EXT_ATTACHMENT_FEEDBACK_LOOP_LAYOUT_EXTENSION_NAME;
    fb_loop_en.attachmentFeedbackLoopLayout = VK_TRUE;
    fb_loop_en.pNext = feat12_en_next;
    feat12_en_next = &fb_loop_en;
    w->has_att_feedback_loop = true;
  }
  const char *no_push_desc_val = getenv("KIDO_VK_NO_PUSH_DESC");
  bool no_push_desc_env = (no_push_desc_val && no_push_desc_val[0] != '\0' &&
                           strcmp(no_push_desc_val, "0") != 0);
  if (!no_push_desc_env && has_ext_push_desc && w->max_push_descriptors > 0u) {
    enabled_exts[enabled_ext_count++] = VK_KHR_PUSH_DESCRIPTOR_EXTENSION_NAME;
    w->has_push_descriptors = true;
  }
  if (has_ext_stencil_export) {
    enabled_exts[enabled_ext_count++] = VK_EXT_SHADER_STENCIL_EXPORT_EXTENSION_NAME;
    w->has_stencil_export = true;
  }

  bool enable_vk_mem_model = w->has_coop_matrix_fp16_8x8 || w->has_coop_matrix_fp32_8x8;
  VkPhysicalDeviceVulkan12Features feat12_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_FEATURES,
      .pNext = feat12_en_next,
      .shaderFloat16 = feat12_avail.shaderFloat16,
      .shaderInt8 = feat12_avail.shaderInt8,
      .storageBuffer8BitAccess = feat12_avail.storageBuffer8BitAccess,
      .shaderSubgroupExtendedTypes = feat12_avail.shaderSubgroupExtendedTypes,
      .samplerMirrorClampToEdge = feat12_avail.samplerMirrorClampToEdge,
      .shaderOutputLayer = feat12_avail.shaderOutputLayer,
      .bufferDeviceAddress = w->has_raytracing ? VK_TRUE : VK_FALSE,
      .hostQueryReset = feat12_avail.hostQueryReset,
      .vulkanMemoryModel = enable_vk_mem_model ? VK_TRUE : VK_FALSE,
      .vulkanMemoryModelDeviceScope = enable_vk_mem_model ? VK_TRUE : VK_FALSE,
  };
  VkPhysicalDeviceVulkan11Features feat11_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_1_FEATURES,
      .pNext = &feat12_en,
      .storageBuffer16BitAccess = feat11_avail.storageBuffer16BitAccess,
      .uniformAndStorageBuffer16BitAccess = feat11_avail.uniformAndStorageBuffer16BitAccess,
      .shaderDrawParameters = feat11_avail.shaderDrawParameters,
  };
  w->has_shader_draw_parameters = (feat11_en.shaderDrawParameters == VK_TRUE);
  bool want_host_query_reset = (feat12_en.hostQueryReset == VK_TRUE);
  VkPhysicalDeviceFeatures feat10_en = {
      .robustBufferAccess = w->has_robust_buffer_access ? VK_TRUE : VK_FALSE,
      .shaderInt16 = feat2_avail.features.shaderInt16,
      .shaderInt64 = feat2_avail.features.shaderInt64,
      .shaderClipDistance = feat2_avail.features.shaderClipDistance,
      .sampleRateShading = feat2_avail.features.sampleRateShading,
      .occlusionQueryPrecise = feat2_avail.features.occlusionQueryPrecise,
      .samplerAnisotropy = feat2_avail.features.samplerAnisotropy,
      .fillModeNonSolid = feat2_avail.features.fillModeNonSolid,
      .depthClamp = feat2_avail.features.depthClamp,
      .depthBiasClamp = feat2_avail.features.depthBiasClamp,
      .independentBlend = feat2_avail.features.independentBlend,
      .multiViewport = feat2_avail.features.multiViewport,
      .dualSrcBlend = feat2_avail.features.dualSrcBlend,
      .imageCubeArray = feat2_avail.features.imageCubeArray,
      .fragmentStoresAndAtomics = feat2_avail.features.fragmentStoresAndAtomics,
      .vertexPipelineStoresAndAtomics = feat2_avail.features.vertexPipelineStoresAndAtomics,
      .shaderStorageImageExtendedFormats =
          feat2_avail.features.shaderStorageImageExtendedFormats,
      .shaderStorageImageReadWithoutFormat =
          feat2_avail.features.shaderStorageImageReadWithoutFormat,
      .shaderStorageImageWriteWithoutFormat =
          feat2_avail.features.shaderStorageImageWriteWithoutFormat,
      .textureCompressionBC = w->has_texture_compression_bc ? VK_TRUE : VK_FALSE,
      .textureCompressionASTC_LDR = w->has_texture_compression_astc_ldr ? VK_TRUE : VK_FALSE,
      .textureCompressionETC2 = feat2_avail.features.textureCompressionETC2,
  };

  float prio = 1.0f;
  VkDeviceQueueCreateInfo qci = {
      .sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
      .queueFamilyIndex = w->queue_family,
      .queueCount = 1,
      .pQueuePriorities = &prio,
  };
  VkDeviceCreateInfo dci = {
      .sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,
      .pNext = &feat11_en,
      .queueCreateInfoCount = 1,
      .pQueueCreateInfos = &qci,
      .enabledExtensionCount = enabled_ext_count,
      .ppEnabledExtensionNames = enabled_exts,
      .pEnabledFeatures = &feat10_en,
  };
  vr = vkCreateDevice(w->phys_dev, &dci, NULL, &w->device);
  if (vr != VK_SUCCESS) {
    fprintf(stderr, "kido-vk-worker: vkCreateDevice(%s) failed (%d)\n", w->props.deviceName, vr);
    return false;
  }
  vkGetDeviceQueue(w->device, w->queue_family, 0, &w->queue);
  w->sync_epoch = 1ULL;

  {
    kido_vk_cache_key_t cache_key;
    memset(&cache_key, 0, sizeof(cache_key));
    cache_key.vendor_id = w->props.vendorID;
    cache_key.device_id = w->props.deviceID;
    cache_key.driver_version = w->props.driverVersion;
    cache_key.air2_abi_tag = ((uint32_t)KIDO_VK_CACHE_CODEGEN_EPOCH << 24) ^
                             ((uint32_t)KMTL_PROTO_VERSION << 16) ^
                             ((uint32_t)(AIR2_LOCAL_SIZE_ID_BASE & 0xFFFFu)) ^
                             ((w->subgroup_size & 0xFFu) << 8) ^
                             (w->has_subgroup_size_control ? 1u : 0u);
    memcpy(cache_key.pipeline_cache_uuid, w->props.pipelineCacheUUID, VK_UUID_SIZE);
    size_t cache_cap = (w->profile.vendor_kind == KMTL_GPU_VENDOR_MALI)
                           ? KIDO_VK_CACHE_MALI_SOFT_MAX_BYTES
                           : KIDO_VK_CACHE_MAX_BYTES;
    (void)kido_vk_cache_open_capped(&w->pipe_cache, w->device, &cache_key, NULL, cache_cap);
  }

  {
    kmtl_air_cache_mode_t air_mode = KMTL_AIR_CACHE_OFF;
    char air_dir[4096] = {0};
    const char *m_arg = w->air_cache_mode_arg[0] ? w->air_cache_mode_arg : NULL;
    const char *d_arg = w->air_cache_dir_arg[0] ? w->air_cache_dir_arg : NULL;
    if (kmtl_air_cache_resolve_config(m_arg, d_arg, &air_mode, air_dir, sizeof(air_dir)) &&
        air_mode != KMTL_AIR_CACHE_OFF) {
      kmtl_air_cache_vtable_t vt;
      if (kido_air2_bind_cache_vtable(&vt)) {
        kmtl_core_air_cache_open(&w->air_cache, &vt, air_mode, air_dir, 0ULL, false);
        if (w->air_cache.degraded) {
          fprintf(stderr, "kido-vk-worker: AIR cache degraded to bypass (%s)\n",
                  w->air_cache.degraded_reason);
        }
      }
    }
  }

  if (w->has_dmabuf_ext) {
    w->pfn_get_mem_fd_props = (PFN_vkGetMemoryFdPropertiesKHR)vkGetDeviceProcAddr(
        w->device, "vkGetMemoryFdPropertiesKHR");
    w->pfn_get_mem_fd = (PFN_vkGetMemoryFdKHR)vkGetDeviceProcAddr(
        w->device, "vkGetMemoryFdKHR");
    if (!w->pfn_get_mem_fd_props) w->has_dmabuf_ext = false;
  }
  if (w->has_ext_sem_fd) {
    w->pfn_get_sem_fd = (PFN_vkGetSemaphoreFdKHR)vkGetDeviceProcAddr(
        w->device, "vkGetSemaphoreFdKHR");
    if (!w->pfn_get_sem_fd) w->has_ext_sem_fd = false;
  }
  if (w->has_ext_fence_fd) {
    w->pfn_get_fence_fd = (PFN_vkGetFenceFdKHR)vkGetDeviceProcAddr(
        w->device, "vkGetFenceFdKHR");
    if (!w->pfn_get_fence_fd) w->has_ext_fence_fd = false;
  }
  if (w->has_host_ptr_ext) {
    w->pfn_get_mem_host_ptr_props = (PFN_vkGetMemoryHostPointerPropertiesEXT)vkGetDeviceProcAddr(
        w->device, "vkGetMemoryHostPointerPropertiesEXT");
    if (!w->pfn_get_mem_host_ptr_props) w->has_host_ptr_ext = false;
  }
  if (w->has_raytracing) {
    if (!vk_rt_load_funcs(w->device, &w->rt_fn)) {
      w->has_raytracing = false;
    }
  }

  /* Resolve Vulkan 1.3 core (or 1.2 KHR/EXT fallback) dynamic rendering & sync2 entry points. */
  if (w->has_dynamic_rendering) {
    w->pfn_cmd_begin_rendering = (PFN_vkCmdBeginRendering)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdBeginRendering" : "vkCmdBeginRenderingKHR");
    w->pfn_cmd_end_rendering = (PFN_vkCmdEndRendering)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdEndRendering" : "vkCmdEndRenderingKHR");
    if (!w->pfn_cmd_begin_rendering || !w->pfn_cmd_end_rendering) w->has_dynamic_rendering = false;
  }
  if (w->has_sync2) {
    w->pfn_cmd_pipeline_barrier2 = (PFN_vkCmdPipelineBarrier2)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdPipelineBarrier2" : "vkCmdPipelineBarrier2KHR");
    if (!w->pfn_cmd_pipeline_barrier2) w->has_sync2 = false;
  }
  if (w->has_push_descriptors) {
    w->pfn_cmd_push_descriptor_set = (PFN_vkCmdPushDescriptorSetKHR)vkGetDeviceProcAddr(
        w->device, "vkCmdPushDescriptorSetKHR");
    if (!w->pfn_cmd_push_descriptor_set) w->has_push_descriptors = false;
  }
  if (dev_is_vk13 || (eds_en.extendedDynamicState && eds2_en.extendedDynamicState2)) {
    w->pfn_cmd_set_viewport_with_count = (PFN_vkCmdSetViewportWithCount)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdSetViewportWithCount" : "vkCmdSetViewportWithCountEXT");
    w->pfn_cmd_set_scissor_with_count = (PFN_vkCmdSetScissorWithCount)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdSetScissorWithCount" : "vkCmdSetScissorWithCountEXT");
    w->pfn_cmd_set_cull_mode = (PFN_vkCmdSetCullMode)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdSetCullMode" : "vkCmdSetCullModeEXT");
    w->pfn_cmd_set_front_face = (PFN_vkCmdSetFrontFace)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdSetFrontFace" : "vkCmdSetFrontFaceEXT");
    w->pfn_cmd_set_primitive_topology = (PFN_vkCmdSetPrimitiveTopology)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdSetPrimitiveTopology" : "vkCmdSetPrimitiveTopologyEXT");
    w->pfn_cmd_set_depth_test_enable = (PFN_vkCmdSetDepthTestEnable)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdSetDepthTestEnable" : "vkCmdSetDepthTestEnableEXT");
    w->pfn_cmd_set_depth_write_enable = (PFN_vkCmdSetDepthWriteEnable)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdSetDepthWriteEnable" : "vkCmdSetDepthWriteEnableEXT");
    w->pfn_cmd_set_depth_compare_op = (PFN_vkCmdSetDepthCompareOp)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdSetDepthCompareOp" : "vkCmdSetDepthCompareOpEXT");
    w->pfn_cmd_set_stencil_test_enable = (PFN_vkCmdSetStencilTestEnable)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdSetStencilTestEnable" : "vkCmdSetStencilTestEnableEXT");
    w->pfn_cmd_set_stencil_op = (PFN_vkCmdSetStencilOp)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdSetStencilOp" : "vkCmdSetStencilOpEXT");
    w->pfn_cmd_set_depth_bias_enable = (PFN_vkCmdSetDepthBiasEnable)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdSetDepthBiasEnable" : "vkCmdSetDepthBiasEnableEXT");
    w->pfn_cmd_set_primitive_restart_enable = (PFN_vkCmdSetPrimitiveRestartEnable)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdSetPrimitiveRestartEnable" : "vkCmdSetPrimitiveRestartEnableEXT");
    w->pfn_cmd_bind_vertex_buffers2 = (PFN_vkCmdBindVertexBuffers2)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdBindVertexBuffers2" : "vkCmdBindVertexBuffers2EXT");
    w->has_ext_dyn_state =
        w->pfn_cmd_set_viewport_with_count && w->pfn_cmd_set_scissor_with_count &&
        w->pfn_cmd_set_cull_mode && w->pfn_cmd_set_front_face &&
        w->pfn_cmd_set_primitive_topology && w->pfn_cmd_set_depth_test_enable &&
        w->pfn_cmd_set_depth_write_enable && w->pfn_cmd_set_depth_compare_op &&
        w->pfn_cmd_set_stencil_test_enable && w->pfn_cmd_set_stencil_op &&
        w->pfn_cmd_set_depth_bias_enable && w->pfn_cmd_bind_vertex_buffers2;
  }
  w->has_graphics = w->queue_has_graphics && w->has_dynamic_rendering && w->has_sync2 &&
                    w->has_ext_dyn_state && (getenv("KIDO_VK_COMPUTE_ONLY") == NULL);
  if (want_host_query_reset) {
    w->pfn_reset_query_pool = (PFN_vkResetQueryPool)vkGetDeviceProcAddr(
        w->device, "vkResetQueryPool");
    w->has_host_query_reset = (w->pfn_reset_query_pool != NULL);
  }

  {
    uint32_t req_imm = 0u;
    const char *imm_bytes_env = getenv("KIDO_VK_IMMEDIATE_BYTES");
    if (imm_bytes_env && imm_bytes_env[0] != '\0') {
      char *end = NULL;
      unsigned long v = strtoul(imm_bytes_env, &end, 10);
      if (end && *end == '\0' && v <= KIDO_AIR2_MAX_IMMEDIATE_BYTES) {
        req_imm = (uint32_t)v;
      }
    } else {
      const char *imm_env = getenv("KIDO_VK_IMMEDIATE");
      if (imm_env && strcmp(imm_env, "1") == 0) {
        req_imm = KIDO_AIR2_MAX_IMMEDIATE_BYTES;
      }
    }
    w->max_immediate_bytes =
        kido_air2_effective_immediate_bytes(w->props.limits.maxPushConstantsSize, req_imm);
  }

  VkCommandPoolCreateInfo cpci = {
      .sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO,
      .flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT,
      .queueFamilyIndex = w->queue_family,
  };
  if (vkCreateCommandPool(w->device, &cpci, NULL, &w->cmd_pool) != VK_SUCCESS) return false;

  VkCommandBufferAllocateInfo aux_cbai = {
      .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
      .commandPool = w->cmd_pool,
      .level = VK_COMMAND_BUFFER_LEVEL_PRIMARY,
      .commandBufferCount = 1,
  };
  if (vkAllocateCommandBuffers(w->device, &aux_cbai, &w->aux_cmd_buf) != VK_SUCCESS) return false;
  VkFenceCreateInfo fci = {.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO};
  if (vkCreateFence(w->device, &fci, NULL, &w->aux_fence) != VK_SUCCESS) return false;

  w->staging_align = w->props.limits.minStorageBufferOffsetAlignment;
  if (w->staging_align < 16) w->staging_align = 16;

  uint64_t slot_staging = KMTL_STAGING_BYTES;
  for (int attempt = 0; attempt < 2; attempt++) {
    if (alloc_staging_vk_buffer(w, slot_staging, &w->xfer_staging_buf, &w->xfer_staging_mem,
                                &w->xfer_staging_ptr)) {
      w->slot_staging_bytes = slot_staging;
      break;
    }
    slot_staging = KMTL_STAGING_FALLBACK_BYTES;
  }
  if (!w->xfer_staging_ptr) return false;

  uint32_t init_slots = KMTL_INIT_CMD_SLOTS;
  if (w->max_inflight_cmds > 0 && w->max_inflight_cmds < init_slots) {
    init_slots = w->max_inflight_cmds;
  }
  if (!inflight_reserve(w, init_slots)) return false;
  for (uint32_t i = 0; i < init_slots; i++) {
    vk_cmd_slot_t *s = cmd_slot_create(w, true);
    if (!s) return false;
    cmd_slot_release_idle(w, s);
  }

  w->udmabuf_fd = open("/dev/udmabuf", O_RDWR | O_CLOEXEC);
  if (w->shm_base && w->shm_size > 0u) {
    (void)madvise(w->shm_base, (size_t)w->shm_size, MADV_NOHUGEPAGE);
  }
  if (w->udmabuf_fd >= 0) {
    char krel[128] = {0};
    const char *thp_mode = NULL;
    if (kido_vk_zc_linux_udmabuf_thp_bug_active(NULL, krel, sizeof(krel), &thp_mode)) {
      fprintf(stderr,
              "kido-vk-worker: WARNING: Linux %s has shmem THP %s; disabling udmabuf to avoid "
              "THP folio scatterlist corruption (commit 5bf888673e0d)\n",
              krel, thp_mode ? thp_mode : "[forced]");
      close(w->udmabuf_fd);
      w->udmabuf_fd = -1;
    }
  }
  {
    uint64_t pad = kido_vk_zc_probe_buf_extra_pad(
        w->device, w->host_page_size, w->has_dmabuf_ext, w->has_host_ptr_ext,
        VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_TRANSFER_SRC_BIT |
            VK_BUFFER_USAGE_TRANSFER_DST_BIT | VK_BUFFER_USAGE_INDIRECT_BUFFER_BIT |
            VK_BUFFER_USAGE_VERTEX_BUFFER_BIT | VK_BUFFER_USAGE_INDEX_BUFFER_BIT |
            VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT);
    if (pad > w->buf_extra_pad) w->buf_extra_pad = pad;
  }
  w->profile.dmabuf_tail_guard_bytes = vk_profile_compute_tail_guard_bytes(
      w->profile.vendor_kind, w->buf_extra_pad, w->host_page_size);

  if (!probe_gpu_dma_coherency(w)) {
    fprintf(stderr, "kido-vk-worker: GPU coherency probe timed out; aborting init\n");
    return false;
  }

  /* Create fallback zero buffer, default linear/clamp sampler, and 1x1 2D/3D zero
     textures so uber-shaders (e.g. CoreAnimation) with statically-unused unbound
     descriptor slots execute cleanly like Apple Metal. */
  {
    VkSamplerCreateInfo dsci = {
        .sType = VK_STRUCTURE_TYPE_SAMPLER_CREATE_INFO,
        .magFilter = VK_FILTER_LINEAR,
        .minFilter = VK_FILTER_LINEAR,
        .mipmapMode = VK_SAMPLER_MIPMAP_MODE_LINEAR,
        .addressModeU = VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE,
        .addressModeV = VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE,
        .addressModeW = VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE,
        .maxLod = 32.0f,
    };
    (void)vkCreateSampler(w->device, &dsci, NULL, &w->dummy_sampler);

    VkBufferCreateInfo dbci = {
        .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
        .size = 4096u,
        .usage = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT,
        .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
    };
    if (vkCreateBuffer(w->device, &dbci, NULL, &w->dummy_buf) == VK_SUCCESS) {
      VkMemoryRequirements dmr;
      vkGetBufferMemoryRequirements(w->device, w->dummy_buf, &dmr);
      int mt = find_memory_type(&w->mem_props, dmr.memoryTypeBits,
                                VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                                    VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
      if (mt < 0) mt = find_memory_type(&w->mem_props, dmr.memoryTypeBits,
                                        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT);
      if (mt >= 0) {
        VkMemoryAllocateInfo dmai = {
            .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
            .allocationSize = dmr.size,
            .memoryTypeIndex = (uint32_t)mt,
        };
        if (vkAllocateMemory(w->device, &dmai, NULL, &w->dummy_buf_mem) == VK_SUCCESS &&
            vkBindBufferMemory(w->device, w->dummy_buf, w->dummy_buf_mem, 0) == VK_SUCCESS) {
          void *p = NULL;
          if (vkMapMemory(w->device, w->dummy_buf_mem, 0, 4096u, 0, &p) == VK_SUCCESS) {
            memset(p, 0, 4096u);
            vkUnmapMemory(w->device, w->dummy_buf_mem);
          }
        } else {
          vkDestroyBuffer(w->device, w->dummy_buf, NULL);
          w->dummy_buf = VK_NULL_HANDLE;
          if (w->dummy_buf_mem) {
            vkFreeMemory(w->device, w->dummy_buf_mem, NULL);
            w->dummy_buf_mem = VK_NULL_HANDLE;
          }
        }
      }
    }

    for (int is3d = 0; is3d < 2; is3d++) {
      VkImageCreateInfo dici = {
          .sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO,
          .imageType = is3d ? VK_IMAGE_TYPE_3D : VK_IMAGE_TYPE_2D,
          .format = VK_FORMAT_R8G8B8A8_UNORM,
          .extent = {1, 1, 1},
          .mipLevels = 1,
          .arrayLayers = 1,
          .samples = VK_SAMPLE_COUNT_1_BIT,
          .tiling = VK_IMAGE_TILING_OPTIMAL,
          .usage = VK_IMAGE_USAGE_SAMPLED_BIT | VK_IMAGE_USAGE_TRANSFER_DST_BIT,
          .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
          .initialLayout = VK_IMAGE_LAYOUT_UNDEFINED,
      };
      VkImage img = VK_NULL_HANDLE;
      VkDeviceMemory mem = VK_NULL_HANDLE;
      VkImageView view = VK_NULL_HANDLE;
      if (vkCreateImage(w->device, &dici, NULL, &img) == VK_SUCCESS) {
        VkMemoryRequirements imr;
        vkGetImageMemoryRequirements(w->device, img, &imr);
        int mt = find_memory_type(&w->mem_props, imr.memoryTypeBits,
                                  VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
        if (mt < 0) mt = find_memory_type(&w->mem_props, imr.memoryTypeBits, 0);
        if (mt >= 0) {
          VkMemoryAllocateInfo imai = {
              .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
              .allocationSize = imr.size,
              .memoryTypeIndex = (uint32_t)mt,
          };
          if (vkAllocateMemory(w->device, &imai, NULL, &mem) == VK_SUCCESS &&
              vkBindImageMemory(w->device, img, mem, 0) == VK_SUCCESS) {
            VkImageViewCreateInfo ivci = {
                .sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO,
                .image = img,
                .viewType = is3d ? VK_IMAGE_VIEW_TYPE_3D : VK_IMAGE_VIEW_TYPE_2D,
                .format = VK_FORMAT_R8G8B8A8_UNORM,
                .subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1},
            };
            if (vkCreateImageView(w->device, &ivci, NULL, &view) == VK_SUCCESS) {
              if (is3d) {
                w->dummy_img_3d = img;
                w->dummy_img_3d_mem = mem;
                w->dummy_view_3d = view;
              } else {
                w->dummy_img_2d = img;
                w->dummy_img_2d_mem = mem;
                w->dummy_view_2d = view;
              }
              img = VK_NULL_HANDLE;
              mem = VK_NULL_HANDLE;
              view = VK_NULL_HANDLE;
            }
          }
        }
      }
      if (view) vkDestroyImageView(w->device, view, NULL);
      if (img) vkDestroyImage(w->device, img, NULL);
      if (mem) vkFreeMemory(w->device, mem, NULL);
    }

    if ((w->dummy_img_2d || w->dummy_img_3d) && w->aux_cmd_buf && w->aux_fence) {
      vkResetFences(w->device, 1, &w->aux_fence);
      vkResetCommandBuffer(w->aux_cmd_buf, 0);
      VkCommandBufferBeginInfo bi = {
          .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
          .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
      };
      if (vkBeginCommandBuffer(w->aux_cmd_buf, &bi) == VK_SUCCESS) {
        VkImage imgs[2] = {w->dummy_img_2d, w->dummy_img_3d};
        VkClearColorValue zero_col = {{0.0f, 0.0f, 0.0f, 0.0f}};
        VkImageSubresourceRange srr = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1};
        for (int k = 0; k < 2; k++) {
          if (!imgs[k]) continue;
          VkImageMemoryBarrier b1 = {
              .sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER,
              .dstAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT,
              .oldLayout = VK_IMAGE_LAYOUT_UNDEFINED,
              .newLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
              .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
              .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
              .image = imgs[k],
              .subresourceRange = srr,
          };
          vkCmdPipelineBarrier(w->aux_cmd_buf, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT,
                               VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, NULL, 0, NULL, 1, &b1);
          vkCmdClearColorImage(w->aux_cmd_buf, imgs[k], VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                               &zero_col, 1, &srr);
          VkImageMemoryBarrier b2 = {
              .sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER,
              .srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT,
              .dstAccessMask = VK_ACCESS_SHADER_READ_BIT,
              .oldLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
              .newLayout = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL,
              .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
              .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
              .image = imgs[k],
              .subresourceRange = srr,
          };
          vkCmdPipelineBarrier(w->aux_cmd_buf, VK_PIPELINE_STAGE_TRANSFER_BIT,
                               VK_PIPELINE_STAGE_ALL_COMMANDS_BIT, 0, 0, NULL, 0, NULL, 1, &b2);
        }
        if (vkEndCommandBuffer(w->aux_cmd_buf) == VK_SUCCESS) {
          VkSubmitInfo si = {
              .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO,
              .commandBufferCount = 1,
              .pCommandBuffers = &w->aux_cmd_buf,
          };
          if (vkQueueSubmit(w->queue, 1, &si, w->aux_fence) == VK_SUCCESS) {
            (void)vkWaitForFences(w->device, 1, &w->aux_fence, VK_TRUE, 5000000000ULL);
          }
        }
      }
    }
  }

  /* Split compute/gfx chunks only on probed non-preemptive small GPUs (e.g. Broadcom V3D)
     or when an explicit control-plane quota flag is configured; preemptive GPUs run uncapped. */
  w->max_chunk_dispatches =
      w->cfg_chunk_dispatches > 0
          ? w->cfg_chunk_dispatches
          : (w->profile.is_small_gpu ? KMTL_CHUNK_MAX_DISP_SM : 0u);
  w->max_chunk_workgroups =
      w->cfg_chunk_workgroups > 0
          ? w->cfg_chunk_workgroups
          : (w->profile.is_small_gpu ? KMTL_CHUNK_MAX_WG_SM : 0ULL);

  (void)async_compiler_init(w);

  const char *tier_name = (w->buf_tier == KMTL_BUF_TIER_DMABUF)     ? "dmabuf"
                          : (w->buf_tier == KMTL_BUF_TIER_HOST_PTR) ? "host_ptr"
                                                                    : "staging";
  const char *astc_mode_str =
      w->has_texture_compression_astc_ldr
          ? "hw"
          : (w->force_sw_astc
                 ? "sw-forced"
                 : ((w->astc_backing_mode == KIDO_VK_ASTC_BACKING_BC7 &&
                     w->has_texture_compression_bc)
                        ? "sw-bc7"
                        : ((w->astc_backing_mode == KIDO_VK_ASTC_BACKING_AUTO &&
                            w->has_texture_compression_bc)
                               ? "sw-auto"
                               : "sw-rgba8")));
  fprintf(stderr,
          "kido-vk-worker: GPU=%s (vendor=%s driver_id=%u uma=%d sw=%d rebar=%d quirks=0x%x header_spec=%d graphics=%d subgroup=%u fp16=%d bf16=%d coop16=%d coop32=%d bc=%s astc=%s tier=%s dma_coherent=%d vmm_coherent=%d small_gpu=%d timestamps=%d init_slots=%u max_inflight=%u chunk_disp=%u chunk_wg=%llu pad=%llu guard=%u max_vram_mib=%llu)\n",
          w->props.deviceName, kmtl_gpu_vendor_name(w->profile.vendor_kind),
          (unsigned)w->driver_id, w->profile.is_uma ? 1 : 0, w->profile.is_software ? 1 : 0,
          w->profile.rebar_host_visible_vram ? 1 : 0, w->profile.air2_quirk_flags,
          w->enable_header_spec ? 1 : 0,
          w->has_graphics ? 1 : 0, w->subgroup_size, w->has_fp16 ? 1 : 0,
          w->has_bf16 ? 1 : 0, w->has_coop_matrix_fp16_8x8 ? 1 : 0,
          w->has_coop_matrix_fp32_8x8 ? 1 : 0,
          w->has_texture_compression_bc ? "hw" : (w->force_sw_bc ? "sw-forced" : "sw"),
          astc_mode_str,
          tier_name, w->profile.dma_coherent ? 1 : 0,
          w->profile.vmm_dma_coherent ? 1 : 0, w->profile.is_small_gpu ? 1 : 0,
          w->has_timestamps ? 1 : 0,
          init_slots, w->max_inflight_cmds, w->max_chunk_dispatches,
          (unsigned long long)w->max_chunk_workgroups, (unsigned long long)w->buf_extra_pad,
          w->profile.dmabuf_tail_guard_bytes,
          (unsigned long long)(w->max_vram_bytes >> 20));
  return true;
}

/*
 * Precompiled Vulkan 1.3 SPIR-V compute shader expanding 1 Bpp A8Unorm source
 * bytes (binding 0, readonly SSBO) into tightly packed little-endian RGBA8
 * (0,0,0,a) pixels (binding 1, writeonly SSBO) for async buffer-to-texture blits.
 * LocalSize = (8, 8, 1); push constants = 8 x uint32 (32 bytes):
 *   [0] src_byte_off, [1] src_bpr, [2] src_bpi, [3] dst_word_off,
 *   [4] width, [5] height, [6] depth, [7] pad.
 */
static const uint32_t k_a8_b2t_spv[] = {
    0x07230203u, 0x00010300u, 0x00070000u, 0x00000054u, 0x00000000u, 0x00020011u, 0x00000001u, 0x0003000eu,
    0x00000000u, 0x00000001u, 0x0006000fu, 0x00000005u, 0x00000001u, 0x6e69616du, 0x00000000u, 0x00000002u,
    0x00060010u, 0x00000001u, 0x00000011u, 0x00000008u, 0x00000008u, 0x00000001u, 0x00040047u, 0x00000002u,
    0x0000000bu, 0x0000001cu, 0x00040047u, 0x00000003u, 0x00000006u, 0x00000004u, 0x00050048u, 0x00000004u,
    0x00000000u, 0x00000023u, 0x00000000u, 0x00040048u, 0x00000004u, 0x00000000u, 0x00000018u, 0x00030047u,
    0x00000004u, 0x00000002u, 0x00040047u, 0x00000005u, 0x00000022u, 0x00000000u, 0x00040047u, 0x00000005u,
    0x00000021u, 0x00000000u, 0x00050048u, 0x00000006u, 0x00000000u, 0x00000023u, 0x00000000u, 0x00040048u,
    0x00000006u, 0x00000000u, 0x00000019u, 0x00030047u, 0x00000006u, 0x00000002u, 0x00040047u, 0x00000007u,
    0x00000022u, 0x00000000u, 0x00040047u, 0x00000007u, 0x00000021u, 0x00000001u, 0x00050048u, 0x00000008u,
    0x00000000u, 0x00000023u, 0x00000000u, 0x00050048u, 0x00000008u, 0x00000001u, 0x00000023u, 0x00000004u,
    0x00050048u, 0x00000008u, 0x00000002u, 0x00000023u, 0x00000008u, 0x00050048u, 0x00000008u, 0x00000003u,
    0x00000023u, 0x0000000cu, 0x00050048u, 0x00000008u, 0x00000004u, 0x00000023u, 0x00000010u, 0x00050048u,
    0x00000008u, 0x00000005u, 0x00000023u, 0x00000014u, 0x00050048u, 0x00000008u, 0x00000006u, 0x00000023u,
    0x00000018u, 0x00050048u, 0x00000008u, 0x00000007u, 0x00000023u, 0x0000001cu, 0x00030047u, 0x00000008u,
    0x00000002u, 0x00020013u, 0x00000009u, 0x00030021u, 0x0000000au, 0x00000009u, 0x00040015u, 0x0000000bu,
    0x00000020u, 0x00000000u, 0x00040015u, 0x0000000cu, 0x00000020u, 0x00000001u, 0x00020014u, 0x0000000du,
    0x00040017u, 0x0000000eu, 0x0000000bu, 0x00000003u, 0x00040020u, 0x0000000fu, 0x00000001u, 0x0000000eu,
    0x00040020u, 0x00000010u, 0x00000001u, 0x0000000bu, 0x0003001du, 0x00000003u, 0x0000000bu, 0x0003001eu,
    0x00000004u, 0x00000003u, 0x00040020u, 0x00000011u, 0x0000000cu, 0x00000004u, 0x0003001eu, 0x00000006u,
    0x00000003u, 0x00040020u, 0x00000012u, 0x0000000cu, 0x00000006u, 0x00040020u, 0x00000013u, 0x0000000cu,
    0x0000000bu, 0x000a001eu, 0x00000008u, 0x0000000bu, 0x0000000bu, 0x0000000bu, 0x0000000bu, 0x0000000bu,
    0x0000000bu, 0x0000000bu, 0x0000000bu, 0x00040020u, 0x00000014u, 0x00000009u, 0x00000008u, 0x00040020u,
    0x00000015u, 0x00000009u, 0x0000000bu, 0x0004002bu, 0x0000000cu, 0x00000016u, 0x00000000u, 0x0004002bu,
    0x0000000cu, 0x00000017u, 0x00000001u, 0x0004002bu, 0x0000000cu, 0x00000018u, 0x00000002u, 0x0004002bu,
    0x0000000cu, 0x00000019u, 0x00000003u, 0x0004002bu, 0x0000000cu, 0x0000001au, 0x00000004u, 0x0004002bu,
    0x0000000cu, 0x0000001bu, 0x00000005u, 0x0004002bu, 0x0000000cu, 0x0000001cu, 0x00000006u, 0x0004002bu,
    0x0000000bu, 0x0000001du, 0x00000000u, 0x0004002bu, 0x0000000bu, 0x0000001eu, 0x00000001u, 0x0004002bu,
    0x0000000bu, 0x0000001fu, 0x00000002u, 0x0004002bu, 0x0000000bu, 0x00000020u, 0x00000003u, 0x0004002bu,
    0x0000000bu, 0x00000021u, 0x00000018u, 0x0004002bu, 0x0000000bu, 0x00000022u, 0x000000ffu, 0x0004003bu,
    0x0000000fu, 0x00000002u, 0x00000001u, 0x0004003bu, 0x00000011u, 0x00000005u, 0x0000000cu, 0x0004003bu,
    0x00000012u, 0x00000007u, 0x0000000cu, 0x0004003bu, 0x00000014u, 0x00000023u, 0x00000009u, 0x00050036u,
    0x00000009u, 0x00000001u, 0x00000000u, 0x0000000au, 0x000200f8u, 0x00000024u, 0x00050041u, 0x00000010u,
    0x00000025u, 0x00000002u, 0x0000001du, 0x0004003du, 0x0000000bu, 0x00000026u, 0x00000025u, 0x00050041u,
    0x00000010u, 0x00000027u, 0x00000002u, 0x0000001eu, 0x0004003du, 0x0000000bu, 0x00000028u, 0x00000027u,
    0x00050041u, 0x00000010u, 0x00000029u, 0x00000002u, 0x0000001fu, 0x0004003du, 0x0000000bu, 0x0000002au,
    0x00000029u, 0x00050041u, 0x00000015u, 0x0000002bu, 0x00000023u, 0x0000001au, 0x0004003du, 0x0000000bu,
    0x0000002cu, 0x0000002bu, 0x00050041u, 0x00000015u, 0x0000002du, 0x00000023u, 0x0000001bu, 0x0004003du,
    0x0000000bu, 0x0000002eu, 0x0000002du, 0x00050041u, 0x00000015u, 0x0000002fu, 0x00000023u, 0x0000001cu,
    0x0004003du, 0x0000000bu, 0x00000030u, 0x0000002fu, 0x000500aeu, 0x0000000du, 0x00000031u, 0x00000026u,
    0x0000002cu, 0x000500aeu, 0x0000000du, 0x00000032u, 0x00000028u, 0x0000002eu, 0x000500aeu, 0x0000000du,
    0x00000033u, 0x0000002au, 0x00000030u, 0x000500a6u, 0x0000000du, 0x00000034u, 0x00000031u, 0x00000032u,
    0x000500a6u, 0x0000000du, 0x00000035u, 0x00000034u, 0x00000033u, 0x000300f7u, 0x00000036u, 0x00000000u,
    0x000400fau, 0x00000035u, 0x00000037u, 0x00000038u, 0x000200f8u, 0x00000037u, 0x000100fdu, 0x000200f8u,
    0x00000038u, 0x00050041u, 0x00000015u, 0x00000039u, 0x00000023u, 0x00000016u, 0x0004003du, 0x0000000bu,
    0x0000003au, 0x00000039u, 0x00050041u, 0x00000015u, 0x0000003bu, 0x00000023u, 0x00000017u, 0x0004003du,
    0x0000000bu, 0x0000003cu, 0x0000003bu, 0x00050041u, 0x00000015u, 0x0000003du, 0x00000023u, 0x00000018u,
    0x0004003du, 0x0000000bu, 0x0000003eu, 0x0000003du, 0x00050041u, 0x00000015u, 0x0000003fu, 0x00000023u,
    0x00000019u, 0x0004003du, 0x0000000bu, 0x00000040u, 0x0000003fu, 0x00050084u, 0x0000000bu, 0x00000041u,
    0x0000002au, 0x0000003eu, 0x00050084u, 0x0000000bu, 0x00000042u, 0x00000028u, 0x0000003cu, 0x00050080u,
    0x0000000bu, 0x00000043u, 0x00000041u, 0x00000042u, 0x00050080u, 0x0000000bu, 0x00000044u, 0x0000003au,
    0x00000043u, 0x00050080u, 0x0000000bu, 0x00000045u, 0x00000044u, 0x00000026u, 0x000500c2u, 0x0000000bu,
    0x00000046u, 0x00000045u, 0x0000001fu, 0x00060041u, 0x00000013u, 0x00000047u, 0x00000005u, 0x00000016u,
    0x00000046u, 0x0004003du, 0x0000000bu, 0x00000048u, 0x00000047u, 0x000500c7u, 0x0000000bu, 0x00000049u,
    0x00000045u, 0x00000020u, 0x000500c4u, 0x0000000bu, 0x0000004au, 0x00000049u, 0x00000020u, 0x000500c2u,
    0x0000000bu, 0x0000004bu, 0x00000048u, 0x0000004au, 0x000500c7u, 0x0000000bu, 0x0000004cu, 0x0000004bu,
    0x00000022u, 0x000500c4u, 0x0000000bu, 0x0000004du, 0x0000004cu, 0x00000021u, 0x00050084u, 0x0000000bu,
    0x0000004eu, 0x0000002au, 0x0000002eu, 0x00050080u, 0x0000000bu, 0x0000004fu, 0x0000004eu, 0x00000028u,
    0x00050084u, 0x0000000bu, 0x00000050u, 0x0000004fu, 0x0000002cu, 0x00050080u, 0x0000000bu, 0x00000051u,
    0x00000040u, 0x00000050u, 0x00050080u, 0x0000000bu, 0x00000052u, 0x00000051u, 0x00000026u, 0x00060041u,
    0x00000013u, 0x00000053u, 0x00000007u, 0x00000016u, 0x00000052u, 0x0003003eu, 0x00000053u, 0x0000004du,
    0x000200f9u, 0x00000036u, 0x000200f8u, 0x00000036u, 0x000100fdu, 0x00010038u,
};

bool worker_ensure_a8_b2t_pipeline(worker_t *w) {
  if (!w || w->device == VK_NULL_HANDLE) return false;
  if (w->a8_b2t_pipe != VK_NULL_HANDLE) return true;
  if (w->a8_b2t_init_tried) return false;
  w->a8_b2t_init_tried = true;
  if (w->props.apiVersion < VK_API_VERSION_1_1 ||
      w->props.limits.maxPushConstantsSize < 32u ||
      w->props.limits.maxComputeWorkGroupInvocations < 64u ||
      w->props.limits.maxComputeWorkGroupSize[0] < 8u ||
      w->props.limits.maxComputeWorkGroupSize[1] < 8u) {
    return false;
  }

  VkShaderModule sm = VK_NULL_HANDLE;
  VkShaderModuleCreateInfo smci = {
      .sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,
      .codeSize = sizeof(k_a8_b2t_spv),
      .pCode = k_a8_b2t_spv,
  };
  if (vkCreateShaderModule(w->device, &smci, NULL, &sm) != VK_SUCCESS) {
    return false;
  }

  bool use_push = w->has_push_descriptors && w->pfn_cmd_push_descriptor_set != NULL &&
                  w->max_push_descriptors >= 2u;
  VkDescriptorSetLayoutBinding bnds[2] = {
      {
          .binding = 0u,
          .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
          .descriptorCount = 1u,
          .stageFlags = VK_SHADER_STAGE_COMPUTE_BIT,
      },
      {
          .binding = 1u,
          .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
          .descriptorCount = 1u,
          .stageFlags = VK_SHADER_STAGE_COMPUTE_BIT,
      },
  };
  VkDescriptorSetLayoutCreateInfo dslci = {
      .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO,
      .flags = use_push ? VK_DESCRIPTOR_SET_LAYOUT_CREATE_PUSH_DESCRIPTOR_BIT_KHR : 0u,
      .bindingCount = 2u,
      .pBindings = bnds,
  };
  VkDescriptorSetLayout dsl = VK_NULL_HANDLE;
  if (vkCreateDescriptorSetLayout(w->device, &dslci, NULL, &dsl) != VK_SUCCESS) {
    vkDestroyShaderModule(w->device, sm, NULL);
    return false;
  }

  VkPushConstantRange pcr = {
      .stageFlags = VK_SHADER_STAGE_COMPUTE_BIT,
      .offset = 0u,
      .size = 32u,
  };
  VkPipelineLayoutCreateInfo plci = {
      .sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO,
      .setLayoutCount = 1u,
      .pSetLayouts = &dsl,
      .pushConstantRangeCount = 1u,
      .pPushConstantRanges = &pcr,
  };
  VkPipelineLayout pl = VK_NULL_HANDLE;
  if (vkCreatePipelineLayout(w->device, &plci, NULL, &pl) != VK_SUCCESS) {
    vkDestroyDescriptorSetLayout(w->device, dsl, NULL);
    vkDestroyShaderModule(w->device, sm, NULL);
    return false;
  }

  VkComputePipelineCreateInfo cpci = {
      .sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO,
      .stage = {
          .sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO,
          .stage = VK_SHADER_STAGE_COMPUTE_BIT,
          .module = sm,
          .pName = "main",
      },
      .layout = pl,
  };
  VkPipeline pipe = VK_NULL_HANDLE;
  VkResult vr = vkCreateComputePipelines(w->device, kido_vk_cache_handle(&w->pipe_cache), 1u, &cpci,
                                         NULL, &pipe);
  vkDestroyShaderModule(w->device, sm, NULL);
  if (vr != VK_SUCCESS || pipe == VK_NULL_HANDLE) {
    vkDestroyPipelineLayout(w->device, pl, NULL);
    vkDestroyDescriptorSetLayout(w->device, dsl, NULL);
    return false;
  }

  w->a8_b2t_dsl = dsl;
  w->a8_b2t_pl = pl;
  w->a8_b2t_pipe = pipe;
  w->a8_b2t_is_push = use_push;
  return true;
}

void vk_destroy_device_objects(worker_t *w) {
  async_compiler_destroy(w);
  deferred_cb_drop_all(w);
  if (w->device) {
    if (w->slots_in_flight > 0) drain_all_inflight(w);
    vkDeviceWaitIdle(w->device);
    if (w->a8_b2t_pipe) {
      vkDestroyPipeline(w->device, w->a8_b2t_pipe, NULL);
      w->a8_b2t_pipe = VK_NULL_HANDLE;
    }
    if (w->a8_b2t_pl) {
      vkDestroyPipelineLayout(w->device, w->a8_b2t_pl, NULL);
      w->a8_b2t_pl = VK_NULL_HANDLE;
    }
    if (w->a8_b2t_dsl) {
      vkDestroyDescriptorSetLayout(w->device, w->a8_b2t_dsl, NULL);
      w->a8_b2t_dsl = VK_NULL_HANDLE;
    }
    w->a8_b2t_is_push = false;
    w->a8_b2t_init_tried = false;
    worker_destroy_comp_layouts(w);
    if (w->dummy_view_3d) {
      vkDestroyImageView(w->device, w->dummy_view_3d, NULL);
      w->dummy_view_3d = VK_NULL_HANDLE;
    }
    if (w->dummy_img_3d) {
      vkDestroyImage(w->device, w->dummy_img_3d, NULL);
      w->dummy_img_3d = VK_NULL_HANDLE;
    }
    if (w->dummy_img_3d_mem) {
      vkFreeMemory(w->device, w->dummy_img_3d_mem, NULL);
      w->dummy_img_3d_mem = VK_NULL_HANDLE;
    }
    if (w->dummy_view_2d) {
      vkDestroyImageView(w->device, w->dummy_view_2d, NULL);
      w->dummy_view_2d = VK_NULL_HANDLE;
    }
    if (w->dummy_img_2d) {
      vkDestroyImage(w->device, w->dummy_img_2d, NULL);
      w->dummy_img_2d = VK_NULL_HANDLE;
    }
    if (w->dummy_img_2d_mem) {
      vkFreeMemory(w->device, w->dummy_img_2d_mem, NULL);
      w->dummy_img_2d_mem = VK_NULL_HANDLE;
    }
    if (w->dummy_buf) {
      vkDestroyBuffer(w->device, w->dummy_buf, NULL);
      w->dummy_buf = VK_NULL_HANDLE;
    }
    if (w->dummy_buf_mem) {
      vkFreeMemory(w->device, w->dummy_buf_mem, NULL);
      w->dummy_buf_mem = VK_NULL_HANDLE;
    }
    if (w->dummy_sampler) {
      vkDestroySampler(w->device, w->dummy_sampler, NULL);
      w->dummy_sampler = VK_NULL_HANDLE;
    }
    if (w->xfer_staging_ptr && w->xfer_staging_mem) {
      vkUnmapMemory(w->device, w->xfer_staging_mem);
      w->xfer_staging_ptr = NULL;
    }
    if (w->xfer_staging_buf) {
      vkDestroyBuffer(w->device, w->xfer_staging_buf, NULL);
      w->xfer_staging_buf = VK_NULL_HANDLE;
    }
    if (w->xfer_staging_mem) {
      vkFreeMemory(w->device, w->xfer_staging_mem, NULL);
      w->xfer_staging_mem = VK_NULL_HANDLE;
    }
    for (size_t i = 0; i < w->all_slots_len; i++) {
      cmd_slot_destroy(w, w->all_slots[i]);
    }
    free(w->all_slots);
    free(w->free_slots);
    free(w->inflight);
    w->all_slots = NULL;
    w->all_slots_len = 0;
    w->all_slots_cap = 0;
    w->free_slots = NULL;
    w->free_slots_len = 0;
    w->free_slots_cap = 0;
    w->inflight = NULL;
    w->inflight_cap = 0;
    w->slot_head = 0;
    w->slot_tail = 0;
    w->slots_in_flight = 0;
    if (w->aux_fence) {
      vkDestroyFence(w->device, w->aux_fence, NULL);
      w->aux_fence = VK_NULL_HANDLE;
    }
    if (w->aux_cmd_buf && w->cmd_pool) {
      vkFreeCommandBuffers(w->device, w->cmd_pool, 1, &w->aux_cmd_buf);
      w->aux_cmd_buf = VK_NULL_HANDLE;
    }
    if (w->cmd_pool) {
      vkDestroyCommandPool(w->device, w->cmd_pool, NULL);
      w->cmd_pool = VK_NULL_HANDLE;
    }
    for (size_t i = 0; i < w->clients_cap; i++) {
      client_destroy_ro_const(w, &w->clients[i]);
    }
    kmtl_core_air_cache_close(&w->air_cache);
    kido_vk_cache_close(&w->pipe_cache, w->device);
    vkDestroyDevice(w->device, NULL);
    w->device = VK_NULL_HANDLE;
  }
  if (w->instance) {
    vkDestroyInstance(w->instance, NULL);
    w->instance = VK_NULL_HANDLE;
  }
}

