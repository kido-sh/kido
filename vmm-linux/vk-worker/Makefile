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
#   2. Auto-detected sibling checkout at ../../../kmtl-proto
#   3. pkg-config kmtl-proto
#   4. In-tree fallback ../../vmm

CC ?= gcc
CFLAGS ?= -O2 -std=c11 -Wall -Wextra -Wno-unused-parameter
LDFLAGS ?= -lvulkan -pthread -lm
OUT ?= kido-vk-worker
PKG_CONFIG ?= pkg-config
LLVM_LINK_STATIC ?= 0

UNAME_S := $(shell uname -s)
OPT_FLAGS := $(filter -O1 -O2 -O3 -Os -Og -Ofast,$(CFLAGS))
FORTIFY_CFLAGS := $(if $(OPT_FLAGS),-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3,)
HARDEN_CFLAGS ?= -fstack-protector-strong $(FORTIFY_CFLAGS) -fPIE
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
KMTL_PROTO_ROOT := $(if $(KMTL_PROTO_DIR),$(KMTL_PROTO_DIR),$(if $(wildcard ../../../kmtl-proto/include/kmtl_proto.h),../../../kmtl-proto,))
HAS_KMTL_PKGCONFIG := $(shell $(PKG_CONFIG) --exists kmtl-proto 2>/dev/null && echo 1 || echo 0)

ifneq ($(KMTL_PROTO_ROOT),)
  KMTL_CFLAGS := -I$(KMTL_PROTO_ROOT)/include
  KMTL_PROTO_HDR := $(KMTL_PROTO_ROOT)/include/kmtl_proto.h
  KMTL_SHM_HDR := $(KMTL_PROTO_ROOT)/include/kmtl_shm.h
  KMTL_SHM_SRC := $(KMTL_PROTO_ROOT)/src/kmtl_shm.c
  KMTL_SHM_OBJ := kmtl_shm.o
  KMTL_LIBS :=
else ifeq ($(HAS_KMTL_PKGCONFIG),1)
  KMTL_CFLAGS := $(shell $(PKG_CONFIG) --cflags kmtl-proto)
  KMTL_PROTO_HDR :=
  KMTL_SHM_HDR :=
  KMTL_SHM_SRC :=
  KMTL_SHM_OBJ :=
  KMTL_LIBS := $(shell $(PKG_CONFIG) --libs kmtl-proto)
else
  KMTL_CFLAGS := -I../../vmm
  KMTL_PROTO_HDR := ../../vmm/kmtl_proto.h
  KMTL_SHM_HDR := ../../vmm/kmtl_shm.h
  KMTL_SHM_SRC := ../../vmm/kmtl_shm.c
  KMTL_SHM_OBJ := kmtl_shm.o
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
ifeq ($(HAS_AIR2_LOCAL),1)
  AIR2_NEEDS_LLVM ?= $(shell nm -u "$(AIR2_LIBDIR)/libair2.a" 2>/dev/null | grep -Eq 'llvm|LLVMContext|LLVMModule|air2spv_compile_bitcode' && echo 1 || echo 0)
else
  AIR2_NEEDS_LLVM ?= 0
endif

AIR2_LOCAL_LINKABLE := $(if $(filter 1,$(HAS_AIR2_LOCAL)),$(if $(filter 1,$(AIR2_NEEDS_LLVM)),$(if $(LLVM_CONFIG),1,0),1),0)
ENABLE_AIR2 ?= $(if $(or $(filter 1,$(AIR2_LOCAL_LINKABLE)),$(filter 1,$(HAS_AIR2_PKGCONFIG))),1,0)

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

WORKER_HDRS := vk_worker_internal.h air2_bridge.h vk_bc_decode.h vk_cache.h vk_display.h vk_gfx_align.h vk_gfx_util.h vk_iosurface.h vk_kms.h vk_kmst.h vk_raytracing.h ../../vmm/kmtl_surface.h $(KMTL_PROTO_HDR) $(KMTL_SHM_HDR)

kido-vk-worker.o: kido-vk-worker.c vk_checkpoint_impl.h $(WORKER_HDRS)
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) $(KMTL_CFLAGS) -I../../vmm $(AIR_CFLAGS) -c -o $@ kido-vk-worker.c

vk_pipeline.o: vk_pipeline.c $(WORKER_HDRS)
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) $(KMTL_CFLAGS) -I../../vmm $(AIR_CFLAGS) -c -o $@ vk_pipeline.c

vk_texture.o: vk_texture.c $(WORKER_HDRS)
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) $(KMTL_CFLAGS) -I../../vmm $(AIR_CFLAGS) -c -o $@ vk_texture.c

vk_render_pass.o: vk_render_pass.c $(WORKER_HDRS)
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) $(KMTL_CFLAGS) -I../../vmm $(AIR_CFLAGS) -c -o $@ vk_render_pass.c

vk_display.o: vk_display.c vk_display.h
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) -c -o $@ vk_display.c

kmtl_surface.o: ../../vmm/kmtl_surface.c ../../vmm/kmtl_surface.h $(KMTL_PROTO_HDR)
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) $(KMTL_CFLAGS) -I../../vmm -c -o $@ ../../vmm/kmtl_surface.c

vk_raytracing.o: vk_raytracing.c vk_raytracing.h $(KMTL_PROTO_HDR)
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) $(KMTL_CFLAGS) -c -o $@ vk_raytracing.c

vk_bc_decode.o: vk_bc_decode.c vk_bc_decode.h
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) -c -o $@ vk_bc_decode.c

vk_cache.o: vk_cache.c vk_cache.h
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) -c -o $@ vk_cache.c

vk_gfx_align.o: vk_gfx_align.c vk_gfx_align.h
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) -c -o $@ vk_gfx_align.c

vk_gfx_util.o: vk_gfx_util.c vk_gfx_util.h $(KMTL_PROTO_HDR)
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) $(KMTL_CFLAGS) -c -o $@ vk_gfx_util.c

vk_iosurface.o: vk_iosurface.c vk_iosurface.h $(KMTL_PROTO_HDR)
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) $(KMTL_CFLAGS) -c -o $@ vk_iosurface.c

vk_kms.o: vk_kms.c vk_kms.h
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) -c -o $@ vk_kms.c

vk_kmst.o: vk_kmst.c vk_kmst.h
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) -c -o $@ vk_kmst.c

ifneq ($(KMTL_SHM_OBJ),)
$(KMTL_SHM_OBJ): $(KMTL_SHM_SRC) $(KMTL_SHM_HDR)
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) $(KMTL_CFLAGS) -c -o $@ $(KMTL_SHM_SRC)
endif

air2_bridge.o: air2_bridge.c air2_bridge.h
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) $(AIR_CFLAGS) -c -o $@ air2_bridge.c

$(OUT): kido-vk-worker.o vk_pipeline.o vk_texture.o vk_render_pass.o vk_bc_decode.o vk_cache.o vk_display.o kmtl_surface.o vk_gfx_align.o vk_gfx_util.o vk_iosurface.o vk_kms.o vk_kmst.o vk_raytracing.o $(KMTL_SHM_OBJ) air2_bridge.o
	$(CC) $(HARDEN_LDFLAGS) -o $@ kido-vk-worker.o vk_pipeline.o vk_texture.o vk_render_pass.o vk_bc_decode.o vk_cache.o vk_display.o kmtl_surface.o vk_gfx_align.o vk_gfx_util.o vk_iosurface.o vk_kms.o vk_kmst.o vk_raytracing.o $(KMTL_SHM_OBJ) air2_bridge.o $(KMTL_LIBS) $(AIR2_LIBS) $(LDFLAGS)

test: vk_bc_decode_test vk_cache_test vk_display_test vk_gfx_align_test vk_iosurface_test vk_kms_test $(if $(filter 1,$(ENABLE_AIR2)),air2_bridge_test)
	./vk_bc_decode_test
	./vk_cache_test
	./vk_display_test
	./vk_gfx_align_test
	./vk_iosurface_test
	./vk_kms_test
ifeq ($(ENABLE_AIR2),1)
	./air2_bridge_test
else
	@echo "air2_bridge_test skipped (ENABLE_AIR2=0; set AIR2_DIR or install pkg-config air2)"
endif

vk_bc_decode_test: vk_bc_decode_test.c vk_bc_decode.c vk_bc_decode.h
	$(CC) -O1 -g -std=c99 -Wall -Wextra -Werror $(HARDEN_CFLAGS) $(HARDEN_LDFLAGS) -o $@ vk_bc_decode_test.c vk_bc_decode.c

vk_cache_test: vk_cache_test.c vk_cache.c vk_cache.h
	$(CC) -O1 -g -std=c11 -Wall -Wextra -Werror $(HARDEN_CFLAGS) $(HARDEN_LDFLAGS) -o $@ vk_cache_test.c vk_cache.c $(LDFLAGS)

vk_display_test: vk_display_test.c vk_display.c vk_display.h
	$(CC) -O1 -g -std=c11 -Wall -Wextra -Werror $(HARDEN_CFLAGS) $(HARDEN_LDFLAGS) -o $@ vk_display_test.c vk_display.c

air2_bridge_test: air2_bridge_test.c air2_bridge.c air2_bridge.h
	$(CC) -O1 -g -std=c99 -Wall -Wextra -Werror $(HARDEN_CFLAGS) $(AIR_CFLAGS) $(HARDEN_LDFLAGS) -o $@ air2_bridge_test.c air2_bridge.c $(AIR2_LIBS) -pthread

vk_gfx_align_test: vk_gfx_align_test.c vk_gfx_align.c vk_gfx_align.h
	$(CC) -O1 -g -std=c11 -Wall -Wextra -Werror $(HARDEN_CFLAGS) $(HARDEN_LDFLAGS) -o $@ vk_gfx_align_test.c vk_gfx_align.c

vk_iosurface_test: vk_iosurface_test.c vk_iosurface.c vk_iosurface.h $(KMTL_PROTO_HDR)
	$(CC) -O1 -g -std=c11 -Wall -Wextra -Werror $(HARDEN_CFLAGS) $(KMTL_CFLAGS) $(HARDEN_LDFLAGS) -o $@ vk_iosurface_test.c vk_iosurface.c

vk_kms_test: vk_kms_test.c vk_kms.c vk_kms.h
	$(CC) -O1 -g -std=c11 -Wall -Wextra -Werror -DKIDO_VK_KMS_NO_VULKAN $(HARDEN_CFLAGS) $(HARDEN_LDFLAGS) -o $@ vk_kms_test.c vk_kms.c

vk_graphics_test: vk_graphics_test.c vk_gfx_util.c vk_gfx_util.h $(KMTL_PROTO_HDR)
	$(CC) -O1 -g -std=gnu11 -Wall -Wextra -Werror $(HARDEN_CFLAGS) $(KMTL_CFLAGS) $(HARDEN_LDFLAGS) -o $@ vk_graphics_test.c vk_gfx_util.c -lm

vk_uncap_test: vk_uncap_test.c vk_kmst.c vk_kmst.h $(KMTL_PROTO_HDR)
	$(CC) -O1 -g -std=gnu11 -Wall -Wextra -Werror $(HARDEN_CFLAGS) $(KMTL_CFLAGS) $(HARDEN_LDFLAGS) -o $@ vk_uncap_test.c vk_kmst.c

vk_raytracing_test: vk_raytracing_test.c vk_raytracing.c vk_raytracing.h vk_gfx_util.c vk_gfx_util.h $(KMTL_PROTO_HDR)
	$(CC) -O1 -g -std=gnu11 -Wall -Wextra -Werror $(HARDEN_CFLAGS) $(KMTL_CFLAGS) $(HARDEN_LDFLAGS) -o $@ vk_raytracing_test.c vk_raytracing.c vk_gfx_util.c $(LDFLAGS) -lm

clean:
	rm -rf kido-vk-worker air2_bridge_test vk_bc_decode_test vk_cache_test vk_display_test vk_gfx_align_test vk_iosurface_test vk_kms_test vk_graphics_test vk_uncap_test vk_raytracing_test *.o *.dSYM
