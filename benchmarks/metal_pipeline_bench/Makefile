# Copyright (c) 2026 The kido authors
# SPDX-License-Identifier: Apache-2.0

CC ?= clang
CFLAGS ?= -O2 -Wall -Wextra -fobjc-arc
LDFLAGS ?= -framework Foundation -framework Metal
OUT ?= metal_pipeline_bench

.PHONY: all run clean

all: $(OUT)

$(OUT): metal_pipeline_bench.m
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

run: $(OUT)
	./$(OUT)

clean:
	rm -f $(OUT)
