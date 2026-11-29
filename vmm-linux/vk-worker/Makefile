# Copyright (c) 2026 The kido authors
# SPDX-License-Identifier: Apache-2.0
#
# Builds kido-vk-worker and its standalone tests.
#
# Apple AIR (.metallib) compilation consumes the standalone Apache-2.0
# kido-sh/air2 compiler library via its C99 ABI (include/air2.h + libair2.a).
#
# Discovery precedence (set ENABLE_AIR2=0 to build with msl2glsl only):
#   1. Explicit AIR2_INCDIR and AIR2_LIBDIR
#   2. Explicit AIR2_DIR (root of a built kido-sh/air2 checkout or install prefix)
#   3. Auto-detected sibling checkout at ../../../air2
#   4. pkg-config air2

CC ?= gcc
CFLAGS ?= -O2 -std=c11 -Wall -Wextra -Wno-unused-parameter
LDFLAGS ?= -lvulkan -pthread
OUT ?= kido-vk-worker
PKG_CONFIG ?= pkg-config
LLVM_LINK_STATIC ?= 0

UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Darwin)
  AIR2_CXXSTDLIB := -lc++
else
  AIR2_CXXSTDLIB := -lstdc++ -ldl
endif

LLVM_CONFIG ?= $(shell \
	if [ -n "$$AIR2_LLVM_CONFIG" ]; then echo "$$AIR2_LLVM_CONFIG"; \
	elif [ -x /opt/homebrew/opt/llvm/bin/llvm-config ]; then echo /opt/homebrew/opt/llvm/bin/llvm-config; \
	elif [ -x /usr/local/opt/llvm/bin/llvm-config ]; then echo /usr/local/opt/llvm/bin/llvm-config; \
	else command -v llvm-config-23 || command -v llvm-config-22 || command -v llvm-config-21 || command -v llvm-config-20 || command -v llvm-config-19 || command -v llvm-config-18 || command -v llvm-config || true; fi)

AIR2_DIR ?=
AIR2_INCDIR ?=
AIR2_LIBDIR ?=

# Resolve header and library directory from AIR2_DIR or sibling ../../../air2.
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

ENABLE_AIR2 ?= $(if $(or $(and $(filter 1,$(HAS_AIR2_LOCAL)),$(LLVM_CONFIG)),$(filter 1,$(HAS_AIR2_PKGCONFIG))),1,0)

ifeq ($(ENABLE_AIR2),1)
  ifeq ($(HAS_AIR2_LOCAL),1)
    ifeq ($(LLVM_CONFIG),)
      $(error ENABLE_AIR2=1 with local libair2.a requires LLVM_CONFIG in PATH or AIR2_LLVM_CONFIG)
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
    AIR2_CFLAGS := -I$(AIR2_INCDIR)
    # GNU ld.bfd requires libair2.a before LLVM and C++ runtime libraries.
    AIR2_LIBS := $(AIR2_LIBDIR)/libair2.a $(LLVM_LDFLAGS) $(LLVM_LIBS) $(LLVM_SYSLIBS) $(AIR2_CXXSTDLIB) -lm -lpthread
  else ifeq ($(HAS_AIR2_PKGCONFIG),1)
    AIR2_CFLAGS := $(shell $(PKG_CONFIG) --cflags air2)
    AIR2_LIBS := $(shell $(PKG_CONFIG) --libs --static air2)
  else
    $(error ENABLE_AIR2=1 requested, but air2 was not found via AIR2_INCDIR/AIR2_LIBDIR, AIR2_DIR, ../../../air2, or pkg-config)
  endif
  AIR_CFLAGS := -DKIDO_HAVE_AIR2 $(AIR2_CFLAGS)
  AIR_OBJS := air2_bridge.o
else
  AIR2_CFLAGS :=
  AIR2_LIBS :=
  AIR_CFLAGS :=
  AIR_OBJS :=
endif

.PHONY: all test clean

all: $(OUT)

kido-vk-worker.o: kido-vk-worker.c msl2glsl.h vk_gfx_util.h ../../vmm/kmtl_shm.h ../../vmm/kmtl_proto.h $(if $(filter 1,$(ENABLE_AIR2)),air2_bridge.h)
	$(CC) $(CFLAGS) $(AIR_CFLAGS) -c -o $@ kido-vk-worker.c

msl2glsl.o: msl2glsl.c msl2glsl.h
	$(CC) $(CFLAGS) -c -o $@ msl2glsl.c

vk_gfx_util.o: vk_gfx_util.c vk_gfx_util.h ../../vmm/kmtl_proto.h
	$(CC) $(CFLAGS) -c -o $@ vk_gfx_util.c

kmtl_shm.o: ../../vmm/kmtl_shm.c ../../vmm/kmtl_shm.h
	$(CC) $(CFLAGS) -c -o $@ ../../vmm/kmtl_shm.c

air2_bridge.o: air2_bridge.c air2_bridge.h
	$(CC) $(CFLAGS) $(AIR_CFLAGS) -c -o $@ air2_bridge.c

$(OUT): kido-vk-worker.o msl2glsl.o vk_gfx_util.o kmtl_shm.o $(AIR_OBJS)
	$(CC) -o $@ kido-vk-worker.o msl2glsl.o vk_gfx_util.o kmtl_shm.o $(AIR_OBJS) $(AIR2_LIBS) $(LDFLAGS)

test: msl2glsl_test $(if $(filter 1,$(ENABLE_AIR2)),air2_bridge_test)
	./msl2glsl_test
ifeq ($(ENABLE_AIR2),1)
	./air2_bridge_test
endif

msl2glsl_test: msl2glsl_test.c msl2glsl.c msl2glsl.h
	$(CC) -O1 -g -std=c11 -Wall -Wextra -fsanitize=address,undefined -o $@ msl2glsl_test.c msl2glsl.c

air2_bridge_test: air2_bridge_test.c air2_bridge.c air2_bridge.h
	$(CC) -O1 -g -std=c99 -Wall -Wextra -Werror $(AIR2_CFLAGS) -o $@ air2_bridge_test.c air2_bridge.c $(AIR2_LIBS)

vk_graphics_test: vk_graphics_test.c vk_gfx_util.c vk_gfx_util.h msl2glsl.c msl2glsl.h ../../vmm/kmtl_proto.h
	$(CC) -O1 -g -std=gnu11 -Wall -Wextra -Werror -o $@ vk_graphics_test.c vk_gfx_util.c msl2glsl.c -lm

clean:
	rm -rf kido-vk-worker msl2glsl_test air2_bridge_test vk_graphics_test *.o *.dSYM
