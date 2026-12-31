# Copyright (c) 2026 The kido authors
# SPDX-License-Identifier: Apache-2.0
#
# Builds the Vulkan/DRM/Mesa-free KMTL worker core library (libkmtl_worker_core.a),
# the in-tree null conformance backend (kido-null-gpu-worker), the kmtl-replay
# capture/replay tool, and the ASan+UBSan conformance suite.

CC ?= cc
AR ?= ar
CFLAGS ?= -O2 -std=c11 -Wall -Wextra -Werror -Wtype-limits
OPT_FLAGS := $(filter -O1 -O2 -O3 -Os -Og -Ofast,$(CFLAGS))
FORTIFY_CFLAGS := $(if $(OPT_FLAGS),-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3,)
KIDO_ROOT := $(abspath ../..)
WS_ROOT := $(abspath ../../..)
UNAME_S := $(shell uname -s)
STRIP ?= strip
ELF_OBJCOPY := $(shell command -v llvm-objcopy 2>/dev/null || (test "$(UNAME_S)" = "Linux" && command -v objcopy 2>/dev/null) || true)
RELEASE_STRIP_CFLAGS ?= -fvisibility=hidden -ffile-prefix-map=$(HOME)=/build -ffile-prefix-map=$(WS_ROOT)=/ws -ffile-prefix-map=$(KIDO_ROOT)=/src
HARDEN_CFLAGS ?= -fstack-protector-strong $(FORTIFY_CFLAGS) -fPIE $(RELEASE_STRIP_CFLAGS)
SAN_CFLAGS ?= -O1 -g -std=c11 -Wall -Wextra -Werror -Wtype-limits -fsanitize=address,undefined
LDFLAGS ?= -pthread

KMTL_PROTO_DIR ?=
ifneq ($(KMTL_PROTO_DIR),)
  KMTL_CFLAGS := -I$(KMTL_PROTO_DIR)/include -I../../vmm
  KMTL_SHM_SRC := $(KMTL_PROTO_DIR)/src/kmtl_shm.c
else
  KMTL_CFLAGS := -I../../vmm
  KMTL_SHM_SRC := ../../vmm/kmtl_shm.c
endif

CORE_INC := -Icore $(KMTL_CFLAGS)

CORE_SRCS := \
	core/kmtl_core_kmst.c \
	core/kmtl_core_cache.c \
	core/kmtl_core_air_cache.c \
	core/kmtl_core_display.c \
	core/kmtl_core_gpu_profile.c \
	core/kmtl_core_iosurface.c \
	core/kmtl_core_kms.c \
	core/kmtl_core_wire.c \
	core/kmtl_core_state.c \
	core/kmtl_core_texfmt.c \
	core/kmtl_core_capture.c \
	core/kmtl_core_worker.c \
	core/kmtl_core_worker_gfx.c \
	core/kmtl_core_worker_disp.c \
	core/kmtl_core_worker_rt.c \
	core/kmtl_core_worker_kmst_save.c \
	core/kmtl_core_worker_kmst_preflight.c \
	core/kmtl_core_worker_kmst_restore.c

SHARED_CORE_SRCS := \
	$(KMTL_SHM_SRC) \
	../../vmm/kmtl_surface.c

CORE_OBJS := \
	build/kmtl_core_kmst.o \
	build/kmtl_core_cache.o \
	build/kmtl_core_air_cache.o \
	build/kmtl_core_gpu_profile.o \
	build/kmtl_core_kms.o \
	build/kmtl_core_wire.o \
	build/kmtl_core_state.o \
	build/kmtl_core_texfmt.o \
	build/kmtl_core_capture.o \
	build/kmtl_core_worker.o \
	build/kmtl_core_worker_gfx.o \
	build/kmtl_core_worker_disp.o \
	build/kmtl_core_worker_rt.o \
	build/kmtl_core_worker_kmst_save.o \
	build/kmtl_core_worker_kmst_preflight.o \
	build/kmtl_core_worker_kmst_restore.o \
	build/kmtl_shm.o \
	build/kmtl_surface.o \
	build/kmtl_core_display.o \
	build/kmtl_core_iosurface.o

CORE_LIB := libkmtl_worker_core.a
VK_COMMON_LIB := libkido_vk_common.a
NULL_WORKER := kido-null-gpu-worker
REPLAY_BIN := kmtl-replay
NULL_TEST := null_backend_test
AIR_CACHE_TEST := kmtl_core_air_cache_test

VK_COMMON_INC := -Ibackends/vk_common
VK_COMMON_OBJS := \
	build/vk_common_a8_alias.o \
	build/vk_astc_decode.o \
	build/vk_common_bc_decode.o \
	build/vk_common_compiler_sandbox.o \
	build/vk_common_compiler_seccomp.o \
	build/vk_common_gfx_align.o \
	build/vk_common_gfx_format.o \
	build/vk_common_gfx_state.o \
	build/vk_common_gfx_spv.o \
	build/vk_common_kms_core.o \
	build/vk_common_kms_scan.o \
	build/vk_common_raytracing.o \
	build/vk_common_spec_const.o \
	build/vk_common_spv_storage_fmt.o \
	build/vk_common_zerocopy.o


.PHONY: all check-symbols test-null test-air-cache test clean

all: $(CORE_LIB) $(NULL_WORKER) $(REPLAY_BIN)

build:
	@mkdir -p build

build/kmtl_core_%.o: core/kmtl_core_%.c core/*.h | build
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) $(CORE_INC) -c -o $@ $<

build/kmtl_shm.o: $(KMTL_SHM_SRC) | build
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) $(CORE_INC) -c -o $@ $<

build/kmtl_surface.o: ../../vmm/kmtl_surface.c ../../vmm/kmtl_surface.h | build
	$(CC) $(CFLAGS) -Wno-type-limits $(HARDEN_CFLAGS) $(CORE_INC) -c -o $@ $<

$(CORE_LIB): $(CORE_OBJS)
	rm -f $@
	$(AR) rcs $@ $(CORE_OBJS)

build/vk_astc_decode.o: backends/vk_common/vk_astc_decode.c backends/vk_common/*.h core/*.h | build
	$(CC) $(CFLAGS) -Wno-unused-parameter -Wno-type-limits $(HARDEN_CFLAGS) $(CORE_INC) $(VK_COMMON_INC) -c -o $@ $<

build/vk_common_%.o: backends/vk_common/vk_common_%.c backends/vk_common/*.h core/*.h | build
	$(CC) $(CFLAGS) -Wno-unused-parameter -Wno-type-limits $(HARDEN_CFLAGS) $(CORE_INC) $(VK_COMMON_INC) -c -o $@ $<

$(VK_COMMON_LIB): $(VK_COMMON_OBJS)
	rm -f $@
	$(AR) rcs $@ $(VK_COMMON_OBJS)

check-symbols: $(CORE_LIB)
	@set -e; \
	nm -u $(CORE_LIB) > build/.nm_undef.txt; \
	bad=$$(grep -v ':$$' build/.nm_undef.txt | grep -Ei '(^|[[:space:]]U?[[:space:]]*)_?(vk[A-Z_]|drm[A-Z_]|gbm_|nir_|mesa_)' || true); \
	rm -f build/.nm_undef.txt; \
	if [ -n "$$bad" ]; then \
	  echo "ERROR: Vulkan/DRM/Mesa undefined symbols found in $(CORE_LIB):" >&2; \
	  echo "$$bad" >&2; \
	  exit 1; \
	fi; \
	echo "check-symbols: OK (0 vk*/drm*/mesa* undefined symbols in $(CORE_LIB))"

build/null_backend.o: backends/null/null_backend.c backends/null/null_backend.h core/*.h | build
	$(CC) $(CFLAGS) $(CORE_INC) -Ibackends/null -c -o $@ $<

$(NULL_WORKER): backends/null/kido_null_gpu_worker.c build/null_backend.o $(CORE_LIB)
	$(CC) $(CFLAGS) $(CORE_INC) -Ibackends/null -o $@ backends/null/kido_null_gpu_worker.c build/null_backend.o $(CORE_LIB) $(LDFLAGS)


$(REPLAY_BIN): tools/kmtl_replay.c build/null_backend.o $(CORE_LIB)
	$(CC) $(CFLAGS) $(CORE_INC) -Ibackends/null -o $@ tools/kmtl_replay.c build/null_backend.o $(CORE_LIB) $(LDFLAGS)

test-null: $(CORE_LIB) $(NULL_WORKER) $(REPLAY_BIN) check-symbols
	$(CC) $(SAN_CFLAGS) -Wno-type-limits $(CORE_INC) -Ibackends/null \
	  -o $(NULL_TEST) \
	  backends/null/null_backend_test.c \
	  backends/null/null_backend.c \
	  $(CORE_SRCS) $(SHARED_CORE_SRCS) $(LDFLAGS)
	./$(NULL_TEST) ./$(NULL_WORKER) ./$(REPLAY_BIN)


test-air-cache: $(CORE_LIB) check-symbols
	$(CC) $(SAN_CFLAGS) $(CORE_INC) \
	  -o $(AIR_CACHE_TEST) \
	  core/kmtl_core_air_cache_test.c \
	  core/kmtl_core_air_cache.c \
	  core/kmtl_core_cache.c $(LDFLAGS)
	./$(AIR_CACHE_TEST)

test: test-null test-air-cache $(EXTRA_GPU_WORKER_TESTS)

clean:
	rm -rf build $(CORE_LIB) $(VK_COMMON_LIB) $(NULL_WORKER) $(REPLAY_BIN) $(NULL_TEST) $(AIR_CACHE_TEST) *.dSYM
