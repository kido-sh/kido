# Copyright (c) 2026 The kido authors
# SPDX-License-Identifier: MIT OR Apache-2.0

CLANG ?= clang
LLD ?= ld.lld
OBJCOPY ?= llvm-objcopy
HOST_CC ?= cc
ARCH_FLAGS := -march=armv8.2-a -mgeneral-regs-only -ffixed-x18 -ffreestanding -fno-builtin -fno-pic -fno-stack-protector
WARN_FLAGS := -Wall -Wextra -Werror
OPT_FLAGS  := -O2

BUILD_DIR ?= build

.PHONY: all macho elf vma2-26b131 vma2-26c91 test clean

all: macho elf

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

macho: $(BUILD_DIR)/el1_shim_macho.o $(BUILD_DIR)/el1_fast_path_macho.o

$(BUILD_DIR)/el1_shim_macho.o: el1_shim.c el1_shim.h a76_rewrite.h el1_context.h fp_emulate.h flagm_emulate.h scalar_mem.h | $(BUILD_DIR)
	$(CLANG) -target arm64-apple-darwin $(ARCH_FLAGS) $(OPT_FLAGS) $(WARN_FLAGS) -c el1_shim.c -o $@

$(BUILD_DIR)/el1_fast_path_macho.o: el1_fast_path.S | $(BUILD_DIR)
	$(CLANG) -target arm64-apple-darwin -march=armv8.2-a $(WARN_FLAGS) -c el1_fast_path.S -o $@

elf: $(BUILD_DIR)/el1_shim_elf.o $(BUILD_DIR)/el1_fast_path_elf.o

$(BUILD_DIR)/el1_shim_elf.o: el1_shim.c el1_shim.h a76_rewrite.h el1_context.h fp_emulate.h flagm_emulate.h scalar_mem.h | $(BUILD_DIR)
	$(CLANG) -target aarch64-none-elf $(ARCH_FLAGS) $(OPT_FLAGS) $(WARN_FLAGS) -c el1_shim.c -o $@

$(BUILD_DIR)/el1_fast_path_elf.o: el1_fast_path.S | $(BUILD_DIR)
	$(CLANG) -target aarch64-none-elf -march=armv8.2-a $(WARN_FLAGS) -c el1_fast_path.S -o $@

$(BUILD_DIR)/vma2_gicv2_elf.o: vma2_gicv2.c el1_shim.h | $(BUILD_DIR)
	$(CLANG) -target aarch64-none-elf $(ARCH_FLAGS) $(OPT_FLAGS) $(WARN_FLAGS) -c vma2_gicv2.c -o $@

$(BUILD_DIR)/vma2_routes_elf.o: vma2_routes.S | $(BUILD_DIR)
	$(CLANG) -target aarch64-none-elf -march=armv8.2-a $(WARN_FLAGS) -c vma2_routes.S -o $@

$(BUILD_DIR)/vma2_26b131.elf: $(BUILD_DIR)/el1_shim_elf.o $(BUILD_DIR)/el1_fast_path_elf.o $(BUILD_DIR)/vma2_gicv2_elf.o $(BUILD_DIR)/vma2_routes_elf.o vma2_26b131.ld | $(BUILD_DIR)
	$(LLD) -static --build-id=none -T vma2_26b131.ld \
		$(BUILD_DIR)/vma2_routes_elf.o $(BUILD_DIR)/el1_shim_elf.o \
		$(BUILD_DIR)/el1_fast_path_elf.o $(BUILD_DIR)/vma2_gicv2_elf.o -o $@

$(BUILD_DIR)/vma2_26b131.kshim: $(BUILD_DIR)/vma2_26b131.elf | $(BUILD_DIR)
	$(OBJCOPY) -O binary -j .support $< $(BUILD_DIR)/vma2_26b131.support.bin
	$(OBJCOPY) -O binary -j .dispatch $< $(BUILD_DIR)/vma2_26b131.dispatch.bin
	python3 -c 'import struct, pathlib; s = pathlib.Path("$(BUILD_DIR)/vma2_26b131.support.bin").read_bytes(); d = pathlib.Path("$(BUILD_DIR)/vma2_26b131.dispatch.bin").read_bytes(); assert len(s) <= 0x4000 and len(s) % 4 == 0 and len(d) == 40; uuid = bytes.fromhex("270f6ac51add918968b9c5f940464907"); hdr = struct.pack("<8sIIQII16s", b"KIDOEL1\x00", 2, 13, 0xFFFFFE0008D80000, len(s), len(d), uuid); pathlib.Path("$@").write_bytes(hdr + s + d); print(f"packed $@ ({len(hdr)+len(s)+len(d)} B: support={len(s)} B, dispatch={len(d)} B)")'

vma2-26b131: $(BUILD_DIR)/vma2_26b131.kshim

$(BUILD_DIR)/vma2_26c91.elf: $(BUILD_DIR)/el1_shim_elf.o $(BUILD_DIR)/el1_fast_path_elf.o $(BUILD_DIR)/vma2_gicv2_elf.o $(BUILD_DIR)/vma2_routes_elf.o vma2_26c91.ld | $(BUILD_DIR)
	$(LLD) -static --build-id=none -T vma2_26c91.ld \
		$(BUILD_DIR)/vma2_routes_elf.o $(BUILD_DIR)/el1_shim_elf.o \
		$(BUILD_DIR)/el1_fast_path_elf.o $(BUILD_DIR)/vma2_gicv2_elf.o -o $@

$(BUILD_DIR)/vma2_26c91.kshim: $(BUILD_DIR)/vma2_26c91.elf | $(BUILD_DIR)
	$(OBJCOPY) -O binary -j .support $< $(BUILD_DIR)/vma2_26c91.support.bin
	$(OBJCOPY) -O binary -j .dispatch $< $(BUILD_DIR)/vma2_26c91.dispatch.bin
	python3 -c 'import struct, pathlib; s = pathlib.Path("$(BUILD_DIR)/vma2_26c91.support.bin").read_bytes(); d = pathlib.Path("$(BUILD_DIR)/vma2_26c91.dispatch.bin").read_bytes(); assert len(s) <= 0x4000 and len(s) % 4 == 0 and len(d) == 40; uuid = bytes.fromhex("71b325ec7e98afa38720757ff29e5514"); hdr = struct.pack("<8sIIQII16s", b"KIDOEL1\x00", 2, 13, 0xFFFFFE0008DAC000, len(s), len(d), uuid); pathlib.Path("$@").write_bytes(hdr + s + d); print(f"packed $@ ({len(hdr)+len(s)+len(d)} B: support={len(s)} B, dispatch={len(d)} B)")'

vma2-26c91: $(BUILD_DIR)/vma2_26c91.kshim

test: $(BUILD_DIR)/el1_shim_test
	$(BUILD_DIR)/el1_shim_test

$(BUILD_DIR)/el1_shim_test: el1_shim_test.c el1_shim.c vma2_gicv2.c el1_shim.h a76_rewrite.h el1_context.h fp_emulate.h flagm_emulate.h scalar_mem.h | $(BUILD_DIR)
	$(HOST_CC) -DKIDO_EL1_HOST_TEST -O2 $(WARN_FLAGS) el1_shim_test.c el1_shim.c vma2_gicv2.c -o $@

clean:
	rm -rf $(BUILD_DIR)
