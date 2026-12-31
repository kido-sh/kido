# Copyright (c) 2026 The kido authors
# SPDX-License-Identifier: Apache-2.0

CC ?= cc
CFLAGS ?= -O2 -std=c11 -Wall -Wextra -Wno-unused-parameter
LDFLAGS ?= -ldl
OUT ?= kido-probe
STRIP ?= strip
UNAME_S := $(shell uname -s)
KIDO_ROOT := $(abspath ../..)
WS_ROOT := $(abspath ../../..)
RELEASE_STRIP_CFLAGS ?= -fvisibility=hidden -ffile-prefix-map=$(HOME)=/build -ffile-prefix-map=$(WS_ROOT)=/ws -ffile-prefix-map=$(KIDO_ROOT)=/src
ELF_OBJCOPY := $(shell command -v llvm-objcopy 2>/dev/null || (test "$(UNAME_S)" = "Linux" && command -v objcopy 2>/dev/null) || true)

.PHONY: all clean test

all: $(OUT)

$(OUT): kido-probe.c
	$(CC) $(CFLAGS) $(RELEASE_STRIP_CFLAGS) -o $@ $< $(LDFLAGS)
ifeq ($(UNAME_S),Linux)
	@if [ -n "$(ELF_OBJCOPY)" ]; then "$(ELF_OBJCOPY)" --strip-all --remove-section=.comment --remove-section=.note.gnu.build-id $@; else $(STRIP) --strip-all $@; fi
endif

test: $(OUT)
	./$(OUT)
	./$(OUT) --json >/dev/null

clean:
	rm -f kido-probe
