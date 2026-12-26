# Copyright (c) 2026 The kido and Hikari Linux contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT

CC ?= cc
CFLAGS ?= -O2
WARN_FLAGS := -std=c11 -Wall -Wextra -Werror
SAN_FLAGS := -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer
LDFLAGS ?= -lpthread

HAILO_CFLAGS := -DKNPU_HAVE_HAILORT
HAILO_LIBS := -lhailort -lpthread

COMMON_SRCS := src/knpu_shm.c src/backend_sim.c src/backend_hailort.c

.PHONY: all hailort guest-pci test test-san check-names clean

all: build/kido-npu-worker

build:
	mkdir -p build

build/kido-npu-worker: src/knpu_worker.c $(COMMON_SRCS) include/knpu_proto.h include/knpu_shm.h include/knpu_backend.h | build
	$(CC) $(CFLAGS) $(WARN_FLAGS) -Iinclude -o $@ src/knpu_worker.c $(COMMON_SRCS) $(LDFLAGS)

hailort: build/kido-npu-worker-hailo

build/kido-npu-worker-hailo: src/knpu_worker.c $(COMMON_SRCS) include/knpu_proto.h include/knpu_shm.h include/knpu_backend.h | build
	$(CC) $(CFLAGS) $(WARN_FLAGS) $(HAILO_CFLAGS) -Iinclude -o $@ src/knpu_worker.c $(COMMON_SRCS) $(HAILO_LIBS)

guest-pci: build/knpu-guest-pci

build/knpu-guest-pci: src/knpu_guest_pci.c include/knpu_proto.h | build
	$(CC) $(CFLAGS) $(WARN_FLAGS) -Iinclude -o $@ src/knpu_guest_pci.c $(LDFLAGS)

build/knpu_proto_abi_test: tests/knpu_proto_abi_test.c include/knpu_proto.h | build
	$(CC) $(CFLAGS) $(WARN_FLAGS) -Iinclude -o $@ $<

build/knpu_e2e_test: tests/knpu_e2e_test.c src/knpu_shm.c include/knpu_proto.h include/knpu_shm.h | build
	$(CC) $(CFLAGS) $(WARN_FLAGS) -Iinclude -o $@ tests/knpu_e2e_test.c src/knpu_shm.c $(LDFLAGS)

build/kido-npu-worker-san: src/knpu_worker.c $(COMMON_SRCS) include/knpu_proto.h include/knpu_shm.h include/knpu_backend.h | build
	$(CC) $(SAN_FLAGS) $(WARN_FLAGS) -Iinclude -o $@ src/knpu_worker.c $(COMMON_SRCS) $(LDFLAGS)

build/knpu_e2e_test_san: tests/knpu_e2e_test.c src/knpu_shm.c include/knpu_proto.h include/knpu_shm.h | build
	$(CC) $(SAN_FLAGS) $(WARN_FLAGS) -Iinclude -o $@ tests/knpu_e2e_test.c src/knpu_shm.c $(LDFLAGS)

check-names:
	@python3 -c 'import re, sys; txt=open("include/knpu_proto.h").read(); names=set(re.findall(r"\bKNPU_[A-Z0-9_]+\b", txt)); bad=sorted(n for n in names if len(n)>24); print(f"check-names: {len(names)} KNPU_* constants, max_len={max(len(n) for n in names)}"); sys.exit("TOO LONG: "+str(bad)) if bad else None'

test: check-names build/knpu_proto_abi_test build/kido-npu-worker build/knpu_e2e_test test-san
	./build/knpu_proto_abi_test
	./build/knpu_e2e_test ./build/kido-npu-worker
	./build/kido-npu-worker --backend sim --probe

test-san: build/kido-npu-worker-san build/knpu_e2e_test_san
	./build/knpu_e2e_test_san ./build/kido-npu-worker-san

clean:
	rm -rf build
