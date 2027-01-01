# Copyright (c) 2026 The kido authors
# SPDX-License-Identifier: Apache-2.0
#
# Builds kido-vk-worker and its standalone tests.
#
# Shader compilation (MSL source via AIR2_INPUT_MSL_SOURCE and Apple AIR
# .metallib) consumes the standalone Apache-2.0 kido-sh/air2 compiler library
# via its C99 ABI (include/air2.h + libair2.{a,so}).
#
# Protocol wire header (kmtl_proto.h) and BAR4 SHM allocator (kmtl_shm.{h,c})
# consume standalone kido-sh/kmtl-proto when available, with clean in-tree
# fallback to ../../vmm.
#
# AIR2 discovery precedence (set ENABLE_AIR2=0 for optional runtime dlopen):
#   1. Explicit AIR2_INCDIR and AIR2_LIBDIR
#   2. Explicit AIR2_DIR (root of a built kido-sh/air2 checkout or install prefix)
#   3. Auto-detected sibling checkout at ../../../air2
#   4. pkg-config air2
#
# KMTL-PROTO discovery precedence:
#   1. Explicit KMTL_PROTO_DIR
#   2. Canonical in-tree ../../vmm (always preferred over stale sibling checkouts)
#   3. pkg-config kmtl-proto (fallback if ../../vmm/kmtl_proto.h is absent)

CC ?= gcc
CFLAGS ?= -O2 -std=c11 -Wall -Wextra -Wno-unused-parameter
LDFLAGS ?= -lvulkan -pthread -lm
OUT ?= kido-vk-worker
PKG_CONFIG ?= pkg-config
LLVM_LINK_STATIC ?= 0

UNAME_S := $(shell uname -s)
OPT_FLAGS := $(filter -O1 -O2 -O3 -Os -Og -Ofast,$(CFLAGS))
FORTIFY_CFLAGS := $(if $(OPT_FLAGS),-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3,)
KIDO_ROOT := $(abspath ../..)
WS_ROOT := $(abspath ../../..)
RELEASE_STRIP_CFLAGS ?= -fvisibility=hidden -ffile-prefix-map=$(HOME)=/build -ffile-prefix-map=$(WS_ROOT)=/ws -ffile-prefix-map=$(KIDO_ROOT)=/src
STRIP ?= strip
ELF_OBJCOPY := $(shell command -v llvm-objcopy 2>/dev/null || (test "$(UNAME_S)" = "Linux" && command -v objcopy 2>/dev/null) || true)
HARDEN_CFLAGS ?= -fstack-protector-strong $(FORTIFY_CFLAGS) -fPIE $(RELEASE_STRIP_CFLAGS)
ifeq ($(UNAME_S),Darwin)
  AIR2_CXXSTDLIB := -lc++
  AIR2_DL_LIB :=
  HARDEN_LDFLAGS ?=
else
  AIR2_CXXSTDLIB := -lstdc++ -ldl
  AIR2_DL_LIB := -ldl
  HARDEN_LDFLAGS ?= -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack
endif

# --- kmtl-proto discovery ---
KMTL_PROTO_DIR ?=
HAS_KMTL_IN_TREE := $(if $(wildcard ../../vmm/kmtl_proto.h),1,0)
HAS_KMTL_PKGCONFIG := $(shell $(PKG_CONFIG) --exists kmtl-proto 2>/dev/null && echo 1 || echo 0)

ifneq ($(KMTL_PROTO_DIR),)
  KMTL_CFLAGS := -I$(KMTL_PROTO_DIR)/include -I../../vmm
  KMTL_PROTO_HDR := $(KMTL_PROTO_DIR)/include/kmtl_proto.h
  KMTL_SHM_HDR := $(KMTL_PROTO_DIR)/include/kmtl_shm.h
  KMTL_LIBS :=
else ifeq ($(HAS_KMTL_IN_TREE),1)
  KMTL_CFLAGS := -I../../vmm
  KMTL_PROTO_HDR := ../../vmm/kmtl_proto.h
  KMTL_SHM_HDR := ../../vmm/kmtl_shm.h
  KMTL_LIBS :=
else ifeq ($(HAS_KMTL_PKGCONFIG),1)
  KMTL_CFLAGS := $(shell $(PKG_CONFIG) --cflags kmtl-proto) -I../../vmm
  KMTL_PROTO_HDR :=
  KMTL_SHM_HDR :=
  KMTL_LIBS := $(shell $(PKG_CONFIG) --libs kmtl-proto)
else
  KMTL_CFLAGS := -I../../vmm
  KMTL_PROTO_HDR := ../../vmm/kmtl_proto.h
  KMTL_SHM_HDR := ../../vmm/kmtl_shm.h
  KMTL_LIBS :=
endif

# --- air2 discovery ---
LLVM_CONFIG ?= $(shell \
	if [ -n "$$AIR2_LLVM_CONFIG" ]; then echo "$$AIR2_LLVM_CONFIG"; \
	elif [ -x /opt/homebrew/opt/llvm/bin/llvm-config ]; then echo /opt/homebrew/opt/llvm/bin/llvm-config; \
	elif [ -x /usr/local/opt/llvm/bin/llvm-config ]; then echo /usr/local/opt/llvm/bin/llvm-config; \
	else command -v llvm-config-23 || command -v llvm-config-22 || command -v llvm-config-21 || command -v llvm-config-20 || command -v llvm-config-19 || command -v llvm-config-18 || command -v llvm-config || true; fi)

AIR2_DIR ?=
AIR2_INCDIR ?=
AIR2_LIBDIR ?=

ifeq ($(and $(AIR2_INCDIR),$(AIR2_LIBDIR)),)
  AIR2_SEARCH_ROOT := $(if $(AIR2_DIR),$(AIR2_DIR),$(if $(wildcard ../../../air2/include/air2.h),../../../air2,))
  ifneq ($(AIR2_SEARCH_ROOT),)
    AIR2_INCDIR := $(AIR2_SEARCH_ROOT)/include
    AIR2_LIBDIR := $(shell \
      if [ -f "$(AIR2_SEARCH_ROOT)/target/release/libair2.a" ]; then echo "$(AIR2_SEARCH_ROOT)/target/release"; \
      elif [ -f "$(AIR2_SEARCH_ROOT)/target/debug/libair2.a" ]; then echo "$(AIR2_SEARCH_ROOT)/target/debug"; \
      elif [ -f "$(AIR2_SEARCH_ROOT)/lib/libair2.a" ]; then echo "$(AIR2_SEARCH_ROOT)/lib"; fi)
  endif
endif

HAS_AIR2_LOCAL := $(if $(and $(wildcard $(AIR2_INCDIR)/air2.h),$(wildcard $(AIR2_LIBDIR)/libair2.a)),1,0)
HAS_AIR2_PKGCONFIG := $(shell $(PKG_CONFIG) --exists air2 2>/dev/null && echo 1 || echo 0)

# Auto-detect whether libair2.a requires LLVM (pure-Rust --no-default-features builds do not).
# Match undefined LLVM/air2spv symbols rather than Rust CGU ".llvm.<hash>" suffixes.
ifeq ($(HAS_AIR2_LOCAL),1)
  AIR2_NEEDS_LLVM ?= $(shell nm -u "$(AIR2_LIBDIR)/libair2.a" 2>/dev/null | grep -Eq '(^|[[:space:]]U[[:space:]]+)_?(_ZNK?4llvm|LLVM|air2spv_compile_bitcode)' && echo 1 || echo 0)
else
  AIR2_NEEDS_LLVM ?= 0
endif

AIR2_LOCAL_LINKABLE := $(if $(filter 1,$(HAS_AIR2_LOCAL)),$(if $(filter 1,$(AIR2_NEEDS_LLVM)),$(if $(LLVM_CONFIG),1,0),1),0)
ENABLE_AIR2 ?= 0

ifeq ($(ENABLE_AIR2),1)
  ifeq ($(HAS_AIR2_LOCAL),1)
    AIR2_CFLAGS := -I$(AIR2_INCDIR)
    ifeq ($(AIR2_NEEDS_LLVM),1)
      ifeq ($(LLVM_CONFIG),)
        $(error ENABLE_AIR2=1 with LLVM-enabled libair2.a requires LLVM_CONFIG in PATH or AIR2_LLVM_CONFIG)
      endif
      LLVM_LDFLAGS := $(shell $(LLVM_CONFIG) --ldflags)
      ifeq ($(LLVM_LINK_STATIC),1)
        LLVM_LIBS := $(shell $(LLVM_CONFIG) --link-static --libs core bitreader scalaropts transformutils analysis passes support)
        LLVM_SYSLIBS := $(shell $(LLVM_CONFIG) --link-static --system-libs)
      else
        LLVM_LIBS := $(shell $(LLVM_CONFIG) --libs core bitreader scalaropts transformutils analysis passes support)
        LLVM_SHARED_MODE := $(shell $(LLVM_CONFIG) --shared-mode 2>/dev/null || echo shared)
        LLVM_SYSLIBS := $(if $(filter static,$(LLVM_SHARED_MODE)),$(shell $(LLVM_CONFIG) --system-libs),)
      endif
      # GNU ld.bfd requires libair2.a before LLVM and C++ runtime libraries.
      AIR2_LIBS := $(AIR2_LIBDIR)/libair2.a $(LLVM_LDFLAGS) $(LLVM_LIBS) $(LLVM_SYSLIBS) $(AIR2_CXXSTDLIB) -lm -lpthread
    else
      AIR2_LIBS := $(AIR2_LIBDIR)/libair2.a $(AIR2_DL_LIB) -lm -lpthread
    endif
  else ifeq ($(HAS_AIR2_PKGCONFIG),1)
    AIR2_CFLAGS := $(shell $(PKG_CONFIG) --cflags air2)
    AIR2_LIBS := $(shell $(PKG_CONFIG) --libs --static air2)
  else
    $(error ENABLE_AIR2=1 requested, but air2 was not found via AIR2_INCDIR/AIR2_LIBDIR, AIR2_DIR, ../../../air2, or pkg-config)
  endif
  AIR_CFLAGS := -DKIDO_HAVE_AIR2 $(AIR2_CFLAGS)
else
  AIR2_CFLAGS :=
  AIR2_LIBS := $(AIR2_DL_LIB)
  AIR_CFLAGS :=
endif

.PHONY: all test clean

all: $(OUT)

CORE_DIR := ../gpu-worker
CORE_LIB := $(CORE_DIR)/libkmtl_worker_core.a
VK_COMMON_DIR := $(CORE_DIR)/backends/vk_common
VK_COMMON_LIB := $(CORE_DIR)/libkido_vk_common.a
VK_COMMON_INC := -I$(VK_COMMON_DIR) -I$(CORE_DIR)/core
CORE_HDRS := $(wildcard $(CORE_DIR)/core/*.h)
VK_COMMON_HDRS := $(wildcard $(VK_COMMON_DIR)/*.h)
VK_COMMON_GFX_SRCS := $(VK_COMMON_DIR)/vk_common_gfx_format.c $(VK_COMMON_DIR)/vk_common_gfx_state.c $(VK_COMMON_DIR)/vk_common_gfx_spv.c

WORKER_HDRS := vk_worker_internal.h vk_gpu_profile.h air2_bridge.h vk_a8_alias.h vk_bc_decode.h vk_cache.h vk_display.h vk_dmabuf_sync.h vk_gfx_align.h vk_gfx_util.h vk_iosurface.h vk_kms.h vk_kmst.h vk_raytracing.h vk_readback_sync.h vk_sb_lib_cache.h vk_spec_const.h vk_spv_link.h vk_spv_storage_fmt.h vk_tg_spec.h vk_tlas_ref_journal.h ../../vmm/kmtl_surface.h $(CORE_HDRS) $(VK_COMMON_HDRS) $(KMTL_PROTO_HDR) $(KMTL_SHM_HDR)
WORKER_HDRS += vk_seamless.h vk_seamless_matte_spv.h
COMMIT_HDRS := vk_commit_internal.h $(WORKER_HDRS)
CKPT_HDRS := vk_checkpoint_internal.h $(WORKER_HDRS)
CORE_OBJS := kido-vk-worker.o vk_device.o vk_gpu_profile.o vk_buffer.o vk_cmd_slot.o vk_selftest.o vk_air_sandbox.o vk_spv_link.o
CORE_OBJS += vk_seamless_core.o vk_seamless.o
EXTRA_WORKER_TESTS :=
EXTRA_WORKER_TESTS += vk_seamless_test vk_seamless_matte_test
CKPT_OBJS := vk_checkpoint_save.o vk_checkpoint_restore.o
COMMIT_OBJS := vk_draw_state.o vk_cmd_validate.o vk_cmd_compute.o vk_cmd_blit.o vk_render_hoist.o vk_cmd_render.o vk_commit.o

kido-vk-worker.o: kido-vk-worker.c $(WORKER_HDRS)
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) $(KMTL_CFLAGS) $(VK_COMMON_INC) -I../../vmm $(AIR_CFLAGS) -c -o $@ kido-vk-worker.c

vk_device.o: vk_device.c $(WORKER_HDRS)
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) $(KMTL_CFLAGS) $(VK_COMMON_INC) -I../../vmm $(AIR_CFLAGS) -c -o $@ vk_device.c

vk_gpu_profile.o: vk_gpu_profile.c vk_gpu_profile.h
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) -c -o $@ vk_gpu_profile.c

vk_buffer.o: vk_buffer.c ../../vmm/kmtl_chunk_hash.h $(WORKER_HDRS)
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) $(KMTL_CFLAGS) $(VK_COMMON_INC) -I../../vmm $(AIR_CFLAGS) -c -o $@ vk_buffer.c

vk_cmd_slot.o: vk_cmd_slot.c $(WORKER_HDRS)
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) $(KMTL_CFLAGS) $(VK_COMMON_INC) -I../../vmm $(AIR_CFLAGS) -c -o $@ vk_cmd_slot.c

vk_selftest.o: vk_selftest.c ../../vmm/kmtl_chunk_hash.h $(WORKER_HDRS)
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) $(KMTL_CFLAGS) $(VK_COMMON_INC) -I../../vmm $(AIR_CFLAGS) -c -o $@ vk_selftest.c

vk_air_sandbox.o: vk_air_sandbox.c $(WORKER_HDRS)
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) $(KMTL_CFLAGS) $(VK_COMMON_INC) -I../../vmm $(AIR_CFLAGS) -c -o $@ vk_air_sandbox.c

vk_spv_link.o: vk_spv_link.c vk_spv_link.h
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) -c -o $@ vk_spv_link.c

vk_seamless_core.o: vk_seamless_core.c vk_seamless.h
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) -DKIDO_VK_SEAMLESS_NO_VULKAN -c -o $@ vk_seamless_core.c

vk_seamless.o: vk_seamless.c $(WORKER_HDRS)
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) $(KMTL_CFLAGS) $(VK_COMMON_INC) -I../../vmm $(AIR_CFLAGS) -c -o $@ vk_seamless.c

vk_checkpoint_save.o: vk_checkpoint_save.c $(CKPT_HDRS)
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) $(KMTL_CFLAGS) $(VK_COMMON_INC) -I../../vmm $(AIR_CFLAGS) -c -o $@ vk_checkpoint_save.c

vk_checkpoint_restore.o: vk_checkpoint_restore.c $(CKPT_HDRS)
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) $(KMTL_CFLAGS) $(VK_COMMON_INC) -I../../vmm $(AIR_CFLAGS) -c -o $@ vk_checkpoint_restore.c

vk_pipeline.o: vk_pipeline.c $(WORKER_HDRS)
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) $(KMTL_CFLAGS) $(VK_COMMON_INC) -I../../vmm $(AIR_CFLAGS) -c -o $@ vk_pipeline.c

vk_texture.o: vk_texture.c $(WORKER_HDRS)
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) $(KMTL_CFLAGS) $(VK_COMMON_INC) -I../../vmm $(AIR_CFLAGS) -c -o $@ vk_texture.c

vk_draw_state.o: vk_draw_state.c $(COMMIT_HDRS)
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) $(KMTL_CFLAGS) $(VK_COMMON_INC) -I../../vmm $(AIR_CFLAGS) -c -o $@ vk_draw_state.c

vk_cmd_validate.o: vk_cmd_validate.c $(COMMIT_HDRS)
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) $(KMTL_CFLAGS) $(VK_COMMON_INC) -I../../vmm $(AIR_CFLAGS) -c -o $@ vk_cmd_validate.c

vk_cmd_compute.o: vk_cmd_compute.c $(COMMIT_HDRS)
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) $(KMTL_CFLAGS) $(VK_COMMON_INC) -I../../vmm $(AIR_CFLAGS) -c -o $@ vk_cmd_compute.c

vk_cmd_blit.o: vk_cmd_blit.c $(COMMIT_HDRS)
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) $(KMTL_CFLAGS) $(VK_COMMON_INC) -I../../vmm $(AIR_CFLAGS) -c -o $@ vk_cmd_blit.c

vk_render_hoist.o: vk_render_hoist.c $(COMMIT_HDRS)
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) $(KMTL_CFLAGS) $(VK_COMMON_INC) -I../../vmm $(AIR_CFLAGS) -c -o $@ vk_render_hoist.c

vk_cmd_render.o: vk_cmd_render.c $(COMMIT_HDRS)
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) $(KMTL_CFLAGS) $(VK_COMMON_INC) -I../../vmm $(AIR_CFLAGS) -c -o $@ vk_cmd_render.c

vk_commit.o: vk_commit.c $(COMMIT_HDRS)
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) $(KMTL_CFLAGS) $(VK_COMMON_INC) -I../../vmm $(AIR_CFLAGS) -c -o $@ vk_commit.c

vk_cache.o: vk_cache.c vk_cache.h
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) -c -o $@ vk_cache.c

vk_tg_spec.o: vk_tg_spec.c vk_tg_spec.h $(KMTL_PROTO_HDR)
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) $(KMTL_CFLAGS) $(VK_COMMON_INC) -c -o $@ vk_tg_spec.c

air2_bridge.o: air2_bridge.c air2_bridge.h $(CORE_DIR)/core/kmtl_core_air_cache.h
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) $(VK_COMMON_INC) $(AIR_CFLAGS) -c -o $@ air2_bridge.c

$(CORE_LIB): $(wildcard $(CORE_DIR)/core/*.c $(CORE_DIR)/core/*.h) $(CORE_DIR)/Makefile ../../vmm/kmtl_surface.c ../../vmm/kmtl_surface.h
	$(MAKE) -C $(CORE_DIR) CC="$(CC)" KMTL_PROTO_DIR="$(KMTL_PROTO_DIR)" libkmtl_worker_core.a

$(VK_COMMON_LIB): $(wildcard $(VK_COMMON_DIR)/*.c $(VK_COMMON_DIR)/*.h) $(CORE_HDRS) $(CORE_DIR)/Makefile
	$(MAKE) -C $(CORE_DIR) CC="$(CC)" KMTL_PROTO_DIR="$(KMTL_PROTO_DIR)" libkido_vk_common.a

$(OUT): $(CORE_OBJS) $(CKPT_OBJS) vk_pipeline.o vk_texture.o $(COMMIT_OBJS) vk_cache.o vk_tg_spec.o air2_bridge.o $(VK_COMMON_LIB) $(CORE_LIB)
	$(CC) $(HARDEN_LDFLAGS) -o $@ $(CORE_OBJS) $(CKPT_OBJS) vk_pipeline.o vk_texture.o $(COMMIT_OBJS) vk_cache.o vk_tg_spec.o air2_bridge.o $(VK_COMMON_LIB) $(CORE_LIB) $(KMTL_LIBS) $(AIR2_LIBS) $(LDFLAGS)
ifeq ($(UNAME_S),Linux)
	@if [ -n "$(ELF_OBJCOPY)" ]; then "$(ELF_OBJCOPY)" --strip-all --remove-section=.comment --remove-section=.note.gnu.build-id $@; else $(STRIP) --strip-all $@; fi
endif

test: vk_a8_alias_test vk_astc_decode_test vk_bc_decode_test vk_cache_test $(EXTRA_WORKER_TESTS) vk_compiler_sandbox_test vk_display_test vk_dmabuf_sync_test vk_gfx_align_test vk_iosurface_test vk_kms_test vk_readback_sync_test vk_sb_lib_cache_test vk_spv_link_test vk_spv_storage_fmt_test vk_spec_const_test vk_tg_spec_test $(if $(filter 1,$(ENABLE_AIR2)),air2_bridge_test)
	./vk_a8_alias_test
	./vk_astc_decode_test
	./vk_bc_decode_test
	./vk_cache_test
	./vk_seamless_test
	./vk_seamless_matte_test
	@if command -v spirv-as >/dev/null 2>&1 && command -v spirv-val >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then \
	  $(MAKE) check-seamless-matte-spv; \
	else \
	  echo "check-seamless-matte-spv skipped (requires spirv-as, spirv-val, and python3)"; \
	fi
	./vk_compiler_sandbox_test
	./vk_display_test
	./vk_dmabuf_sync_test
	./vk_gfx_align_test
	./vk_iosurface_test
	./vk_kms_test
	./vk_readback_sync_test
	./vk_sb_lib_cache_test
	./vk_spv_link_test
	./vk_spv_storage_fmt_test
	./vk_spec_const_test
	./vk_tg_spec_test
ifeq ($(ENABLE_AIR2),1)
	./air2_bridge_test
else
	@echo "air2_bridge_test skipped (ENABLE_AIR2=0; set AIR2_DIR or install pkg-config air2)"
endif

vk_a8_alias_test: vk_a8_alias_test.c $(VK_COMMON_DIR)/vk_common_a8_alias.c $(VK_COMMON_DIR)/vk_common_a8_alias.h
	$(CC) -O1 -g -std=c11 -Wall -Wextra -Werror $(HARDEN_CFLAGS) $(VK_COMMON_INC) $(HARDEN_LDFLAGS) -o $@ vk_a8_alias_test.c $(VK_COMMON_DIR)/vk_common_a8_alias.c -lm

vk_astc_decode_test: vk_astc_decode_test.c $(VK_COMMON_DIR)/vk_astc_decode.c $(VK_COMMON_DIR)/vk_astc_decode.h $(VK_COMMON_DIR)/vk_common_bc_decode.c $(VK_COMMON_DIR)/vk_common_bc_decode.h
	$(CC) -O1 -g -std=c99 -Wall -Wextra -Werror $(HARDEN_CFLAGS) $(VK_COMMON_INC) $(HARDEN_LDFLAGS) -o $@ vk_astc_decode_test.c $(VK_COMMON_DIR)/vk_astc_decode.c $(VK_COMMON_DIR)/vk_common_bc_decode.c -lm

vk_bc_decode_test: vk_bc_decode_test.c $(VK_COMMON_DIR)/vk_common_bc_decode.c $(VK_COMMON_DIR)/vk_common_bc_decode.h
	$(CC) -O1 -g -std=c99 -Wall -Wextra -Werror $(HARDEN_CFLAGS) $(VK_COMMON_INC) $(HARDEN_LDFLAGS) -o $@ vk_bc_decode_test.c $(VK_COMMON_DIR)/vk_common_bc_decode.c

vk_cache_test: vk_cache_test.c vk_cache.c vk_cache.h $(CORE_DIR)/core/kmtl_core_cache.c $(CORE_DIR)/core/kmtl_core_cache.h
	$(CC) -O1 -g -std=c11 -Wall -Wextra -Werror $(HARDEN_CFLAGS) $(HARDEN_LDFLAGS) -o $@ vk_cache_test.c vk_cache.c $(CORE_DIR)/core/kmtl_core_cache.c $(LDFLAGS)

vk_seamless_test: vk_seamless_test.c vk_seamless_core.c vk_seamless.h
	$(CC) -O1 -g -std=c11 -Wall -Wextra -Werror -DKIDO_VK_SEAMLESS_NO_VULKAN $(HARDEN_CFLAGS) $(HARDEN_LDFLAGS) -o $@ vk_seamless_test.c vk_seamless_core.c -lm

vk_seamless_matte_test: vk_seamless_matte_test.c vk_seamless_core.c vk_seamless.h vk_seamless_matte_spv.h
	$(CC) -O1 -g -std=c11 -Wall -Wextra -Werror -DKIDO_VK_SEAMLESS_NO_VULKAN $(HARDEN_CFLAGS) $(HARDEN_LDFLAGS) -o $@ vk_seamless_matte_test.c vk_seamless_core.c -lm

.PHONY: check-seamless-matte-spv
check-seamless-matte-spv: vk_seamless_matte.spvasm vk_seamless_matte_spv.h
	@td=$$(mktemp -d); trap 'rm -rf "$$td"' EXIT; \
	spirv-as --target-env spv1.3 vk_seamless_matte.spvasm -o "$$td/u.spv" && \
	awk '$$0 != "OpCapability StorageImageWriteWithoutFormat" { gsub("2 Unknown", "2 Rgba8"); print }' vk_seamless_matte.spvasm > "$$td/r.spvasm" && \
	spirv-as --target-env spv1.3 "$$td/r.spvasm" -o "$$td/r.spv" && \
	for env in vulkan1.1 vulkan1.2 vulkan1.3; do \
	  spirv-val --target-env "$$env" "$$td/u.spv" && \
	  spirv-val --target-env "$$env" "$$td/r.spv" || exit 1; \
	done && \
	python3 -c 'import struct,sys; \
	fmt=lambda n,p:"static const uint32_t %s[] = {\n%s\n};"%(n,"\n".join("    "+", ".join("0x%08xu"%x for x in w[i:i+8])+"," for w in [struct.unpack("<%dI"%(len(d)//4),d) for d in [open(p,"rb").read()]] for i in range(0,len(w),8))); \
	sys.stdout.write("/*\n * Copyright (c) 2026 The kido authors\n * SPDX-License-Identifier: Apache-2.0\n *\n * Generated from vk_seamless_matte.spvasm via spirv-as (--target-env spv1.3)\n * and verified with spirv-val across vulkan1.1, vulkan1.2, and vulkan1.3.\n */\n#pragma once\n\n#include <stdint.h>\n\n"+fmt("k_seamless_matte_unknown_spv",sys.argv[1])+"\n\n"+fmt("k_seamless_matte_rgba8_spv",sys.argv[2])+"\n")' "$$td/u.spv" "$$td/r.spv" > "$$td/gen.h" && \
	(cmp -s "$$td/gen.h" vk_seamless_matte_spv.h || { echo "check-seamless-matte-spv: FAIL (vk_seamless_matte_spv.h out of date with vk_seamless_matte.spvasm)" >&2; exit 1; }) && \
	echo "check-seamless-matte-spv: PASS"

vk_compiler_sandbox_test: vk_compiler_sandbox_test.c $(VK_COMMON_DIR)/vk_common_compiler_seccomp.c $(VK_COMMON_DIR)/vk_common_compiler_seccomp.h $(VK_COMMON_DIR)/vk_common_compiler_sandbox.c $(VK_COMMON_DIR)/vk_common_compiler_sandbox.h $(KMTL_PROTO_HDR)
	$(CC) -O1 -g -std=c11 -Wall -Wextra -Werror $(HARDEN_CFLAGS) $(KMTL_CFLAGS) $(VK_COMMON_INC) $(HARDEN_LDFLAGS) -o $@ vk_compiler_sandbox_test.c $(VK_COMMON_DIR)/vk_common_compiler_seccomp.c $(VK_COMMON_DIR)/vk_common_compiler_sandbox.c

vk_display_test: vk_display_test.c $(CORE_DIR)/core/kmtl_core_display.c $(CORE_DIR)/core/kmtl_core_display.h vk_display.h
	$(CC) -O1 -g -std=c11 -Wall -Wextra -Werror $(HARDEN_CFLAGS) $(VK_COMMON_INC) $(HARDEN_LDFLAGS) -o $@ vk_display_test.c $(CORE_DIR)/core/kmtl_core_display.c

air2_bridge_test: air2_bridge_test.c air2_bridge.c air2_bridge.h $(CORE_DIR)/core/kmtl_core_air_cache.c $(CORE_DIR)/core/kmtl_core_air_cache.h $(CORE_DIR)/core/kmtl_core_cache.c $(CORE_DIR)/core/kmtl_core_cache.h
	$(CC) -O1 -g -std=c11 -Wall -Wextra -Werror $(HARDEN_CFLAGS) $(VK_COMMON_INC) $(AIR_CFLAGS) $(HARDEN_LDFLAGS) -o $@ air2_bridge_test.c air2_bridge.c $(CORE_DIR)/core/kmtl_core_air_cache.c $(CORE_DIR)/core/kmtl_core_cache.c $(AIR2_LIBS) -pthread

vk_gfx_align_test: vk_gfx_align_test.c $(VK_COMMON_DIR)/vk_common_gfx_align.c $(VK_COMMON_DIR)/vk_common_gfx_align.h
	$(CC) -O1 -g -std=c11 -Wall -Wextra -Werror $(HARDEN_CFLAGS) $(VK_COMMON_INC) $(HARDEN_LDFLAGS) -o $@ vk_gfx_align_test.c $(VK_COMMON_DIR)/vk_common_gfx_align.c

vk_iosurface_test: vk_iosurface_test.c $(CORE_DIR)/core/kmtl_core_iosurface.c $(CORE_DIR)/core/kmtl_core_iosurface.h vk_iosurface.h $(KMTL_PROTO_HDR)
	$(CC) -O1 -g -std=c11 -Wall -Wextra -Werror $(HARDEN_CFLAGS) $(KMTL_CFLAGS) $(VK_COMMON_INC) $(HARDEN_LDFLAGS) -o $@ vk_iosurface_test.c $(CORE_DIR)/core/kmtl_core_iosurface.c

vk_kms_test: vk_kms_test.c $(VK_COMMON_DIR)/vk_common_kms_core.c $(VK_COMMON_DIR)/vk_common_kms_scan.c $(VK_COMMON_DIR)/vk_common_kms.h $(CORE_DIR)/core/kmtl_core_kms.c $(CORE_DIR)/core/kmtl_core_kms.h
	$(CC) -O1 -g -std=c11 -Wall -Wextra -Werror -DKIDO_VK_KMS_NO_VULKAN $(HARDEN_CFLAGS) $(VK_COMMON_INC) $(HARDEN_LDFLAGS) -o $@ vk_kms_test.c $(VK_COMMON_DIR)/vk_common_kms_core.c $(VK_COMMON_DIR)/vk_common_kms_scan.c $(CORE_DIR)/core/kmtl_core_kms.c

vk_readback_sync_test: vk_readback_sync_test.c vk_readback_sync.h
	$(CC) -O1 -g -std=c11 -Wall -Wextra -Werror $(HARDEN_CFLAGS) $(HARDEN_LDFLAGS) -o $@ vk_readback_sync_test.c

vk_dmabuf_sync_test: vk_dmabuf_sync_test.c vk_dmabuf_sync.h vk_readback_sync.h
	$(CC) -O1 -g -std=c11 -Wall -Wextra -Werror $(HARDEN_CFLAGS) $(HARDEN_LDFLAGS) -o $@ vk_dmabuf_sync_test.c

vk_sb_lib_cache_test: vk_sb_lib_cache_test.c vk_sb_lib_cache.h vk_tlas_ref_journal.h $(VK_COMMON_GFX_SRCS) $(VK_COMMON_DIR)/vk_common_a8_alias.c $(VK_COMMON_HDRS) $(KMTL_PROTO_HDR)
	$(CC) -O1 -g -std=c11 -Wall -Wextra -Werror $(HARDEN_CFLAGS) $(KMTL_CFLAGS) $(VK_COMMON_INC) $(HARDEN_LDFLAGS) -o $@ vk_sb_lib_cache_test.c $(VK_COMMON_GFX_SRCS) $(VK_COMMON_DIR)/vk_common_a8_alias.c -lm

vk_spv_link_test: vk_spv_link_test.c vk_spv_link.c vk_spv_link.h
	$(CC) -O1 -g -std=c11 -Wall -Wextra -Werror $(HARDEN_CFLAGS) $(HARDEN_LDFLAGS) -o $@ vk_spv_link_test.c vk_spv_link.c

vk_spv_storage_fmt_test: vk_spv_storage_fmt_test.c $(VK_COMMON_DIR)/vk_common_spv_storage_fmt.c $(VK_COMMON_GFX_SRCS) $(VK_COMMON_DIR)/vk_common_a8_alias.c $(VK_COMMON_HDRS) $(KMTL_PROTO_HDR)
	$(CC) -O1 -g -std=c11 -Wall -Wextra -Werror $(HARDEN_CFLAGS) $(KMTL_CFLAGS) $(VK_COMMON_INC) $(HARDEN_LDFLAGS) -o $@ vk_spv_storage_fmt_test.c $(VK_COMMON_DIR)/vk_common_spv_storage_fmt.c $(VK_COMMON_GFX_SRCS) $(VK_COMMON_DIR)/vk_common_a8_alias.c -lm

vk_spec_const_test: vk_spec_const_test.c $(VK_COMMON_DIR)/vk_common_spec_const.c $(VK_COMMON_GFX_SRCS) $(VK_COMMON_DIR)/vk_common_a8_alias.c $(VK_COMMON_HDRS) $(KMTL_PROTO_HDR)
	$(CC) -O1 -g -std=c11 -Wall -Wextra -Werror $(HARDEN_CFLAGS) $(KMTL_CFLAGS) $(VK_COMMON_INC) $(HARDEN_LDFLAGS) -o $@ vk_spec_const_test.c $(VK_COMMON_DIR)/vk_common_spec_const.c $(VK_COMMON_GFX_SRCS) $(VK_COMMON_DIR)/vk_common_a8_alias.c -lm

vk_tg_spec_test: vk_tg_spec_test.c vk_tg_spec.c vk_tg_spec.h $(KMTL_PROTO_HDR)
	$(CC) -O1 -g -std=c11 -Wall -Wextra -Werror $(HARDEN_CFLAGS) $(KMTL_CFLAGS) $(VK_COMMON_INC) $(HARDEN_LDFLAGS) -o $@ vk_tg_spec_test.c vk_tg_spec.c

vk_graphics_test: vk_graphics_test.c $(VK_COMMON_GFX_SRCS) $(VK_COMMON_DIR)/vk_common_a8_alias.c $(VK_COMMON_HDRS) ../../vmm/kmtl_chunk_hash.h $(KMTL_PROTO_HDR)
	$(CC) -O1 -g -std=gnu11 -Wall -Wextra -Werror $(HARDEN_CFLAGS) $(KMTL_CFLAGS) $(VK_COMMON_INC) $(HARDEN_LDFLAGS) -o $@ vk_graphics_test.c $(VK_COMMON_GFX_SRCS) $(VK_COMMON_DIR)/vk_common_a8_alias.c -lm -pthread

vk_uncap_test: vk_uncap_test.c vk_kmst.c vk_kmst.h ../../vmm/kmtl_chunk_hash.h $(KMTL_PROTO_HDR)
	$(CC) -O1 -g -std=gnu11 -Wall -Wextra -Werror $(HARDEN_CFLAGS) $(KMTL_CFLAGS) -I../../vmm $(HARDEN_LDFLAGS) -o $@ vk_uncap_test.c vk_kmst.c -pthread

vk_raytracing_test: vk_raytracing_test.c $(VK_COMMON_DIR)/vk_common_raytracing.c $(VK_COMMON_GFX_SRCS) $(VK_COMMON_DIR)/vk_common_a8_alias.c $(VK_COMMON_HDRS) $(KMTL_PROTO_HDR)
	$(CC) -O1 -g -std=gnu11 -Wall -Wextra -Werror $(HARDEN_CFLAGS) $(KMTL_CFLAGS) $(VK_COMMON_INC) $(HARDEN_LDFLAGS) -o $@ vk_raytracing_test.c $(VK_COMMON_DIR)/vk_common_raytracing.c $(VK_COMMON_GFX_SRCS) $(VK_COMMON_DIR)/vk_common_a8_alias.c $(LDFLAGS) -lm

vk_dmabuf_test: vk_dmabuf_test.c vk_kmst.c vk_kmst.h ../../vmm/kmtl_chunk_hash.h $(KMTL_PROTO_HDR)
	$(CC) -O2 -g -std=gnu11 -Wall -Wextra -Werror $(HARDEN_CFLAGS) $(KMTL_CFLAGS) -I../../vmm $(HARDEN_LDFLAGS) -o $@ vk_dmabuf_test.c vk_kmst.c -pthread

clean:
	rm -rf kido-vk-worker air2_bridge_test vk_a8_alias_test vk_astc_decode_test vk_bc_decode_test vk_cache_test $(EXTRA_WORKER_TESTS) vk_compiler_sandbox_test vk_display_test vk_dmabuf_sync_test vk_gfx_align_test vk_iosurface_test vk_kms_test vk_readback_sync_test vk_sb_lib_cache_test vk_spv_link_test vk_spv_storage_fmt_test vk_spec_const_test vk_tg_spec_test vk_graphics_test vk_uncap_test vk_raytracing_test vk_dmabuf_test *.o *.dSYM
