#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 The kido authors
#
# Verify byte-for-byte parity of kmtl_proto.h and the dual-CRC32 chunk-hash
# headers across kido and sibling darwin checkouts, plus numeric constant
# parity against vmm-linux and sibling kido-wasm proto.rs files.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
ref="$root/vmm/kmtl_proto.h"
chunk_ref="$root/vmm/kmtl_chunk_hash.h"
vmm_rust_proto="$root/vmm-linux/src/virtio/metal/proto.rs"

darwin_root="${DARWIN_ROOT:-$(cd "$root/.." && pwd)/darwin}"
wasm_root="${KIDO_WASM_ROOT:-$(cd "$root/.." && pwd)/kido-wasm}"

proto_checks=0
chunk_checks=0
rust_checks=0
require_siblings=0
extra_args=()

for arg in "$@"; do
  if [ "$arg" = "--require-siblings" ]; then
    require_siblings=1
  else
    extra_args+=("$arg")
  fi
done

check_pair() {
  local label="$1"
  local a="$2"
  local b="$3"
  if [ ! -f "$a" ]; then
    echo "check-kmtl-proto: missing reference $a" >&2
    exit 1
  fi
  if [ ! -f "$b" ]; then
    echo "check-kmtl-proto: missing $b" >&2
    exit 1
  fi
  if ! cmp -s "$a" "$b"; then
    echo "check-kmtl-proto: $label drift detected between $a and $b" >&2
    diff -u "$a" "$b" >&2 || true
    exit 1
  fi
}

check_rust_consts() {
  local header="$1"
  local rs_file="$2"
  if ! command -v python3 >/dev/null 2>&1; then
    echo "check-kmtl-proto: python3 unavailable; skipping Rust constant parity for $rs_file" >&2
    return 0
  fi
  python3 - "$header" "$rs_file" <<'PY'
import re
import sys

hdr_path, rs_path = sys.argv[1], sys.argv[2]
with open(hdr_path, "r", encoding="utf-8") as fh:
    hdr = fh.read()
with open(rs_path, "r", encoding="utf-8") as fh:
    rs = fh.read()

c_consts = {}

# Parse #define KMTL_FEAT_* / KMTL_CLIENT_CAP_* / KMTL_MAX_GUEST_DMABUF_EXTENTS (shift or literal).
for m in re.finditer(
    r"^\s*#define\s+(KMTL_(?:FEAT|CLIENT_CAP)_[A-Z0-9_]+)\s+\(?\s*1(?:u|ULL|UL|LL)?\s*<<\s*(\d+)\s*\)?",
    hdr,
    re.M,
):
    c_consts[m.group(1)] = 1 << int(m.group(2))
for m in re.finditer(
    r"^\s*#define\s+(KMTL_(?:FEAT|CLIENT_CAP)_[A-Z0-9_]+|KMTL_MAX_GUEST_DMABUF_EXTENTS)\s+(0x[0-9a-fA-F]+|\d+)(?:u|ULL|UL|LL)?\b",
    hdr,
    re.M,
):
    c_consts[m.group(1)] = int(m.group(2), 0)

# Parse enum kmtl_status { KMTL_ERR_* = -N, ... };
status_m = re.search(r"enum\s+kmtl_status\s*\{([^}]*)\}", hdr, re.S)
if status_m:
    for m in re.finditer(r"\b(KMTL_ERR_[A-Z0-9_]+)\s*=\s*(-?(?:0x[0-9a-fA-F]+|\d+))", status_m.group(1)):
        c_consts[m.group(1)] = int(m.group(2), 0)

# Parse enum kmtl_opcode { KMTL_OP_* = N, ... };
enum_m = re.search(r"enum\s+kmtl_opcode\s*\{([^}]*)\}", hdr, re.S)
if not enum_m:
    sys.stderr.write(f"check-kmtl-proto: failed to locate enum kmtl_opcode in {hdr_path}\n")
    sys.exit(1)
for m in re.finditer(r"\b(KMTL_OP_[A-Z0-9_]+)\s*=\s*(0x[0-9a-fA-F]+|\d+)u?", enum_m.group(1)):
    c_consts[m.group(1)] = int(m.group(2), 0)

def pascal_to_op(name):
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return "KMTL_OP_" + s.upper()

rs_consts = {}
for m in re.finditer(
    r"\bpub\s+const\s+(KMTL_(?:OP|FEAT|CLIENT_CAP|ERR)_[A-Z0-9_]+|KMTL_MAX_GUEST_DMABUF_EXTENTS)\s*:\s*(?:u32|u64|i32)\s*=\s*([^;]+);",
    rs,
):
    name, expr = m.group(1), m.group(2).strip().replace("_", "")
    sh = re.fullmatch(r"1\s*<<\s*(\d+)", expr)
    if sh:
        rs_consts[name] = 1 << int(sh.group(1))
    elif re.fullmatch(r"-?(?:0x[0-9a-fA-F]+|\d+)", expr):
        rs_consts[name] = int(expr, 0)

rs_enum = re.search(r"\bpub\s+enum\s+KmtlOpcode\s*\{([^}]*)\}", rs, re.S)
if rs_enum:
    for m in re.finditer(r"\b([A-Z][A-Za-z0-9]+)\s*=\s*(0x[0-9a-fA-F_]+|\d[0-9_]*)", rs_enum.group(1)):
        rs_consts[pascal_to_op(m.group(1))] = int(m.group(2).replace("_", ""), 0)

if not rs_consts:
    sys.stderr.write(f"check-kmtl-proto: found zero KMTL_OP/KMTL_FEAT constants in {rs_path}\n")
    sys.exit(1)

errors = []
checked = 0
for name, val in sorted(rs_consts.items()):
    if name not in c_consts:
        errors.append(f"  {name} = {val} present in {rs_path} but missing from {hdr_path}")
    elif c_consts[name] != val:
        errors.append(f"  {name}: {hdr_path} has {c_consts[name]} ({c_consts[name]:#x}) vs {rs_path} has {val} ({val:#x})")
    else:
        checked += 1

if errors:
    sys.stderr.write(f"check-kmtl-proto: Rust constant drift in {rs_path}:\n" + "\n".join(errors) + "\n")
    sys.exit(1)
if checked == 0:
    sys.stderr.write(f"check-kmtl-proto: checked 0 shared constants in {rs_path}\n")
    sys.exit(1)
PY
}

# 1. kmtl_proto.h parity (extra args + sibling darwin copies if present).
if [ ! -f "$ref" ]; then
  echo "check-kmtl-proto: missing reference $ref" >&2
  exit 1
fi
for extra in "${extra_args[@]+"${extra_args[@]}"}"; do
  check_pair "kmtl_proto.h" "$ref" "$extra"
  proto_checks=$((proto_checks + 1))
done
if [ -f "$darwin_root/darwin/src/Frameworks/Metal/kmtl_proto.h" ]; then
  check_pair "kmtl_proto.h" "$ref" "$darwin_root/darwin/src/Frameworks/Metal/kmtl_proto.h"
  proto_checks=$((proto_checks + 1))
elif [ "$require_siblings" -eq 1 ]; then
  echo "check-kmtl-proto: missing sibling darwin checkout at $darwin_root" >&2
  exit 1
else
  echo "check-kmtl-proto: notice: sibling darwin checkout not found at $darwin_root; skipping cross-repo checks" >&2
fi
if [ -f "$darwin_root/darwin/src/Kernel/Extensions/VirtioMetal/kmtl_proto.h" ]; then
  check_pair "kmtl_proto.h" "$ref" "$darwin_root/darwin/src/Kernel/Extensions/VirtioMetal/kmtl_proto.h"
  proto_checks=$((proto_checks + 1))
elif [ "$require_siblings" -eq 1 ]; then
  echo "check-kmtl-proto: missing sibling darwin VirtioMetal kmtl_proto.h" >&2
  exit 1
fi

# 2. Chunk-hash header parity (canonical vmm/kmtl_chunk_hash.h vs sibling darwin copy if present).
if [ ! -f "$chunk_ref" ]; then
  echo "check-kmtl-proto: missing reference $chunk_ref" >&2
  exit 1
fi
if [ -f "$darwin_root/darwin/src/Plugins/KidoVirtioMetal/KidoVirtioMTLChunkHash.h" ]; then
  check_pair "chunk_hash.h" "$chunk_ref" "$darwin_root/darwin/src/Plugins/KidoVirtioMetal/KidoVirtioMTLChunkHash.h"
  chunk_checks=$((chunk_checks + 1))
elif [ "$require_siblings" -eq 1 ]; then
  echo "check-kmtl-proto: missing sibling darwin KidoVirtioMTLChunkHash.h" >&2
  exit 1
fi

# 3. Rust KMTL_OP_* / KMTL_FEAT_* / KMTL_CLIENT_CAP_* / KMTL_ERR_* constant parity.
check_rust_consts "$ref" "$vmm_rust_proto"
rust_checks=$((rust_checks + 1))
if [ -f "$wasm_root/crates/virtio-metal/src/proto.rs" ]; then
  check_rust_consts "$ref" "$wasm_root/crates/virtio-metal/src/proto.rs"
  rust_checks=$((rust_checks + 1))
elif [ "$require_siblings" -eq 1 ]; then
  echo "check-kmtl-proto: missing sibling kido-wasm checkout at $wasm_root" >&2
  exit 1
else
  echo "check-kmtl-proto: notice: sibling kido-wasm checkout not found at $wasm_root; skipping wasm Rust parity" >&2
fi

echo "check-kmtl-proto: OK (${proto_checks} proto, ${chunk_checks} chunk-hash, ${rust_checks} rust parity check(s) matched)"
