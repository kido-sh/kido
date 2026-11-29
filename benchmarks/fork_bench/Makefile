# Copyright (c) 2026 The kido authors
# SPDX-License-Identifier: Apache-2.0

GO ?= go
OUT ?= fork_bench
N ?= 20
POOL_SIZE ?= 4

.PHONY: all run audit test clean

all: $(OUT)

$(OUT): main.go
	$(GO) build -trimpath -o $(OUT) .

run: $(OUT)
	./$(OUT) -n $(N) --pool-size $(POOL_SIZE)

audit: $(OUT)
	./$(OUT) --audit-only --pool-size $(POOL_SIZE)

test:
	$(GO) test -race -v .

clean:
	rm -f $(OUT)
