# Copyright (c) 2026 The kido authors
# SPDX-License-Identifier: Apache-2.0

CC       ?= cc
CFLAGS   ?= -O2
LDFLAGS  ?=
STATIC   ?= 0
STD      := -std=c11
WARN     := -Wall -Wextra -Werror -Wno-unused-parameter
OUT      ?= kido-launch
TEST_OUT ?= ./kido_launch_test

UNAME_S := $(shell uname -s)
OPT_FLAGS := $(filter -O1 -O2 -O3 -Os -Og -Ofast,$(CFLAGS))
FORTIFY_CFLAGS := $(if $(OPT_FLAGS),-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3,)
LAUNCH_ROOT := $(abspath .)
KIDO_ROOT   := $(abspath ..)
WS_ROOT     := $(abspath ../..)
RELEASE_STRIP_CFLAGS ?= -fvisibility=hidden -ffile-prefix-map=$(HOME)=/build -ffile-prefix-map=$(WS_ROOT)=/ws -ffile-prefix-map=$(KIDO_ROOT)=/src -ffile-prefix-map=$(LAUNCH_ROOT)=/src/launch
STRIP ?= strip
CODESIGN ?= codesign
ELF_OBJCOPY := $(shell command -v llvm-objcopy 2>/dev/null || (test "$(UNAME_S)" = "Linux" && command -v objcopy 2>/dev/null) || true)

ifeq ($(STATIC),1)
HARDEN_CFLAGS  ?= -fstack-protector-strong $(FORTIFY_CFLAGS)
HARDEN_LDFLAGS ?= -static -Wl,-z,noexecstack
else
HARDEN_CFLAGS  ?= -fstack-protector-strong $(FORTIFY_CFLAGS) -fPIE
ifeq ($(UNAME_S),Linux)
HARDEN_LDFLAGS ?= -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack
else
HARDEN_LDFLAGS ?=
endif
endif

LIB_SRCS := kido_launch_args.c kido_launch_cgroup.c
ALL_SRCS := $(LIB_SRCS) main.c

.PHONY: all test clean

all: $(OUT)

$(OUT): $(ALL_SRCS) kido_launch.h
	$(CC) $(STD) $(CFLAGS) $(RELEASE_STRIP_CFLAGS) $(HARDEN_CFLAGS) $(WARN) -o $@ $(ALL_SRCS) $(LDFLAGS) $(HARDEN_LDFLAGS)
ifeq ($(UNAME_S),Darwin)
	$(STRIP) $@
	$(CODESIGN) --force --sign - $@
else
	@if [ -n "$(ELF_OBJCOPY)" ]; then "$(ELF_OBJCOPY)" --strip-all --remove-section=.comment --remove-section=.note.gnu.build-id $@; else $(STRIP) --strip-all $@; fi
endif

test: $(OUT) $(LIB_SRCS) test_kido_launch.c kido_launch.h
	$(CC) $(STD) -O1 -g $(WARN) -fsanitize=address,undefined -o $(TEST_OUT) $(LIB_SRCS) test_kido_launch.c
	KIDO_LAUNCH_BIN=./$(OUT) $(TEST_OUT)

clean:
	rm -rf $(OUT) $(TEST_OUT) $(TEST_OUT).dSYM kido_launch_test.dSYM
