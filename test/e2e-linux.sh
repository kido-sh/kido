#!/usr/bin/env bash
# End-to-end Linux microVM regression test on a completely blank KIDO_HOME.
# Proves out-of-the-box `kido import-oci` (automatic verified kernel/initrd
# provisioning with zero pre-existing kernels) through images, inspect, run,
# snapshot, 4-way concurrent fork, KIDOCOW3 depth-10 nested chain + O(1)
# intermediate snapshot delete + disk inspect/gc/compact, strict isolation
# ciphertext encryption, strict egress SSRF blocking, and full cleanup.
#
# Usage:
#   test/e2e-linux.sh [OCI_SOURCE]
#
# Environment overrides:
#   KIDO_BIN=/path/to/kido   Use an existing installed kido binary (skip make)
#   KIDO_E2E_KEEP=1          Preserve the temporary KIDO_HOME after exit

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OCI_SOURCE="${1:-alpine:3.21}"
IMG_TAG="e2e-linux-alpine:3.21"
BASE_CTR="e2e-linux-base"
SNAP_NAME="e2e-linux-snap"
FORK_PREFIX="e2e-linux-fork"
STRICT_CTR="e2e-linux-strict"
CHAIN_CTR_PREFIX="e2e-cow3-c"
CHAIN_SNAP_PREFIX="e2e-cow3-s"
CHAIN_DEPTH=10
STRICT_DISK_CTR="e2e-strict-cow3"
STRICT_DISK_SNAP="e2e-strict-cow3-snap"
STRICT_SENTINEL="KIDO-STRICT-CIPHERTEXT-SENTINEL-9f4e2a7c1b8d3e6a0c5f9b2d4e8a1c7f"

HOST_OS="$(uname -s)"
HOST_MACH="$(uname -m)"
case "$HOST_MACH" in
  arm64|aarch64)
    GUEST_ARCH="arm64"
    UNAME_ARCH="aarch64"
    ;;
  x86_64|amd64)
    GUEST_ARCH="amd64"
    UNAME_ARCH="x86_64"
    ;;
  *)
    echo "e2e-linux: unsupported host architecture: $HOST_MACH" >&2
    exit 2
    ;;
esac

# Guarantee a blank KIDO_HOME with no inherited local kernel or policy overrides.
unset KIDO_LINUX_KERNEL KIDO_LINUX_KERNEL_ARM64 KIDO_LINUX_KERNEL_AMD64
unset KIDO_LINUX_INITRD KIDO_LINUX_INITRD_ARM64 KIDO_LINUX_INITRD_AMD64
unset KIDO_OFFLINE KIDO_NET_EGRESS KIDO_ISOLATION

export KIDO_HOME
# macOS TMPDIR (/var/folders/...) can exceed the 104-byte Unix socket sun_path limit
# once /containers/<id>/control.sock is appended; fall back to short /tmp when long.
e2e_tmp="${TMPDIR:-/tmp}"
if [[ "${#e2e_tmp}" -gt 32 && -d /tmp && -w /tmp ]]; then
  e2e_tmp="/tmp"
fi
KIDO_HOME="$(mktemp -d "${e2e_tmp%/}/kido-e2e.XXXXXX")" || exit 1

KIDO="${KIDO_BIN:-$REPO_ROOT/bin/kido}"

file_mode() {
  if [[ "$HOST_OS" == "Darwin" ]]; then
    if [[ -x /usr/bin/stat ]]; then
      /usr/bin/stat -f %Lp "$1" 2>/dev/null || true
    else
      stat -f %Lp "$1" 2>/dev/null || true
    fi
  else
    stat -c %a "$1" 2>/dev/null || true
  fi
}

file_size() {
  if [[ "$HOST_OS" == "Darwin" ]]; then
    if [[ -x /usr/bin/stat ]]; then
      /usr/bin/stat -f %z "$1" 2>/dev/null || true
    else
      stat -f %z "$1" 2>/dev/null || true
    fi
  else
    stat -c %s "$1" 2>/dev/null || true
  fi
}

cleanup() {
  local rc=$?
  if [[ -x "$KIDO" && -n "${KIDO_HOME:-}" && -d "$KIDO_HOME" ]]; then
    local i cid wait_i
    "$KIDO" rm -f "$STRICT_DISK_CTR" "$STRICT_CTR" \
      "${FORK_PREFIX}-1" "${FORK_PREFIX}-2" "${FORK_PREFIX}-3" "${FORK_PREFIX}-4" \
      "$BASE_CTR" >/dev/null 2>&1 || true
    for ((i = 0; i <= CHAIN_DEPTH; i++)); do
      "$KIDO" rm -f "${CHAIN_CTR_PREFIX}${i}" >/dev/null 2>&1 || true
    done
    # Also sweep any anonymous --rm containers left behind if interrupted by signal.
    for cid in $("$KIDO" ps -aq 2>/dev/null || true); do
      "$KIDO" rm -f "$cid" >/dev/null 2>&1 || true
    done
    "$KIDO" snapshot rm "$STRICT_DISK_SNAP" "$SNAP_NAME" >/dev/null 2>&1 || true
    for ((i = 1; i <= CHAIN_DEPTH; i++)); do
      "$KIDO" snapshot rm "${CHAIN_SNAP_PREFIX}${i}" >/dev/null 2>&1 || true
    done
    "$KIDO" rmi -f "$IMG_TAG" >/dev/null 2>&1 || true
    "$KIDO" daemon stop >/dev/null 2>&1 || true
    # kido daemon stop replies before async warm-slot teardown unlinks kido-d.sock.
    wait_i=0
    while [[ $wait_i -lt 30 ]]; do
      if [[ ! -S "$KIDO_HOME/kido-d.sock" ]] && ! "$KIDO" daemon status >/dev/null 2>&1; then
        break
      fi
      sleep 0.1
      wait_i=$((wait_i + 1))
    done
  fi
  if [[ -n "${KIDO_HOME:-}" && -d "$KIDO_HOME" ]]; then
    if [[ -z "${KIDO_E2E_KEEP:-}" ]]; then
      rm -rf "$KIDO_HOME"
    else
      echo "e2e-linux: preserved KIDO_HOME=$KIDO_HOME" >&2
    fi
  fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

if [[ -z "${KIDO_BIN:-}" ]]; then
  echo "==> Building kido toolchain in $REPO_ROOT..."
  if [[ "$HOST_OS" == "Darwin" ]]; then
    (cd "$REPO_ROOT" && make sign) || exit 1
  else
    (cd "$REPO_ROOT" && make build) || exit 1
  fi
fi

if [[ ! -x "$KIDO" ]]; then
  echo "e2e-linux: kido binary not executable: $KIDO" >&2
  exit 1
fi

pass=0
fail=0

check() {
  local name=$1 want=$2
  shift 2
  local out rc
  out="$("$@" 2>&1)"
  rc=$?
  if [[ $rc -eq $want ]]; then
    pass=$((pass + 1))
    printf 'ok   %-36s rc=%d %s\n' "$name" "$rc" "$(printf '%s' "$out" | head -c 120 | tr '\n' ' ')"
  else
    fail=$((fail + 1))
    printf 'FAIL %-36s rc=%d want %d: %s\n' "$name" "$rc" "$want" "$(printf '%s' "$out" | head -c 400 | tr '\n' ' ')"
  fi
}

checko() {
  local name=$1 want=$2 needle=$3
  shift 3
  local out rc
  out="$("$@" 2>&1)"
  rc=$?
  if [[ $rc -eq $want && "$out" == *"$needle"* ]]; then
    pass=$((pass + 1))
    printf 'ok   %-36s rc=%d %s\n' "$name" "$rc" "$(printf '%s' "$out" | head -c 120 | tr '\n' ' ')"
  else
    fail=$((fail + 1))
    printf 'FAIL %-36s rc=%d want %d and "%s": %s\n' "$name" "$rc" "$want" "$needle" "$(printf '%s' "$out" | head -c 400 | tr '\n' ' ')"
  fi
}

# Verify egress firewall fast-fails blocked TCP SYN with immediate RST (ECONNREFUSED).
# Guest wrapper exits 0 and emits NC_RC=<rc> + verbose nc output (-vv required on BusyBox nc
# so ECONNREFUSED is printed), ensuring missing nc or kido exec failures never pass vacuously.
check_egress_blocked() {
  local name=$1 ctr=$2 target_ip=$3 target_port=$4
  local t0 out exec_rc dt
  t0=$SECONDS
  out="$("$KIDO" exec "$ctr" /bin/sh -c \
    "command -v nc >/dev/null 2>&1 || { echo NO_NC; exit 0; }; nc -n -z -vv -w 6 $target_ip $target_port 2>&1; printf 'NC_RC=%d\n' \$?" 2>&1)"
  exec_rc=$?
  dt=$((SECONDS - t0))
  if [[ $exec_rc -eq 0 && $dt -lt 5 && "$out" != *"NO_NC"* ]] && grep -qx 'NC_RC=1' <<<"$out" && grep -iq 'connection refused' <<<"$out"; then
    pass=$((pass + 1))
    printf 'ok   %-36s dt=%ds %s\n' "$name" "$dt" "$(printf '%s' "$out" | head -c 100 | tr '\n' ' ')"
  else
    fail=$((fail + 1))
    printf 'FAIL %-36s exec_rc=%d dt=%ds (want exec_rc=0, dt<5s, NC_RC=1, Connection refused): %s\n' "$name" "$exec_rc" "$dt" "$(printf '%s' "$out" | head -c 260 | tr '\n' ' ')"
  fi
}

echo "==> Running cross-platform Linux E2E (host=$HOST_OS/$HOST_MACH, KIDO_HOME=$KIDO_HOME, source=$OCI_SOURCE)"

# 1. Confirm zero pre-seeded kernels in blank KIDO_HOME before import-oci.
check  "blank KIDO_HOME has no kernels"     1 test -e "$KIDO_HOME/kernels"

# 2. Out-of-the-box OCI import auto-provisions verified kernel + initrd.
checko "import-oci (auto kernel)"           0 "Imported Linux microVM image $IMG_TAG" "$KIDO" import-oci "$OCI_SOURCE" "$IMG_TAG"
check  "auto-provisioned kernel cached"     0 test -s "$KIDO_HOME/kernels/linux-${GUEST_ARCH}/kernel"
check  "auto-provisioned initrd cached"     0 test -s "$KIDO_HOME/kernels/linux-${GUEST_ARCH}/initrd.cpio"

# 3. Verify `kido images` TARGET column and `kido inspect`.
checko "images TARGET header"               0 "TARGET" "$KIDO" images
checko "images shows linux/$GUEST_ARCH"     0 "linux/${GUEST_ARCH}" "$KIDO" images
checko "inspect target schema"              0 "sh.kido.target.v1" "$KIDO" inspect "$IMG_TAG"
checko "inspect linux arch"                 0 "\"$GUEST_ARCH\"" "$KIDO" inspect "$IMG_TAG"

# 4. Run a one-shot Linux microVM directly from the imported OCI image.
checko "run --rm uname -a"                  0 "Linux" "$KIDO" run --rm "$IMG_TAG" /bin/uname -a
checko "run --rm uname -m"                  0 "$UNAME_ARCH" "$KIDO" run --rm "$IMG_TAG" /bin/uname -m

# 5. Start a detached Linux container, seed state, and create a live snapshot.
check  "run -d base container"              0 "$KIDO" run -d --name "$BASE_CTR" -m 256M "$IMG_TAG" /bin/sleep 600
checko "exec seed snapshot marker"          0 "base-ready" "$KIDO" exec "$BASE_CTR" /bin/sh -c 'echo base-ready > /tmp/marker && cat /tmp/marker'
check  "snapshot create"                    0 "$KIDO" snapshot create "$BASE_CTR" "$SNAP_NAME"
checko "snapshot ls lists snap"             0 "$SNAP_NAME" "$KIDO" snapshot ls

# 6. Fork 4 concurrent microVMs from the snapshot and prove CoW + RNG isolation.
check  "fork --count 4"                     0 "$KIDO" fork --count 4 --name-prefix "$FORK_PREFIX" "$SNAP_NAME"

rng_file="$KIDO_HOME/fork-rng.txt"
: > "$rng_file"
for i in 1 2 3 4; do
  cname="${FORK_PREFIX}-${i}"
  checko "fork $i sees snapshot state"      0 "base-ready" "$KIDO" exec "$cname" /bin/cat /tmp/marker
  check  "fork $i writes unique state"      0 "$KIDO" exec "$cname" /bin/sh -c "echo fork-${i} > /tmp/fork-id"
  rng_hex="$("$KIDO" exec "$cname" /bin/sh -c 'head -c 16 /dev/urandom | od -An -tx1 | tr -d " \n"' 2>/dev/null || true)"
  if [[ "${#rng_hex}" -eq 32 ]]; then
    echo "$rng_hex" >> "$rng_file"
  else
    fail=$((fail + 1))
    printf 'FAIL %-36s unexpected /dev/urandom hex len=%d (%s)\n' "fork $i urandom entropy" "${#rng_hex}" "$rng_hex"
  fi
done

for i in 1 2 3 4; do
  cname="${FORK_PREFIX}-${i}"
  checko "fork $i isolated disk write"      0 "fork-${i}" "$KIDO" exec "$cname" /bin/cat /tmp/fork-id
done

unique_rng="$(sort -u "$rng_file" | wc -l | tr -d ' ')"
if [[ "$unique_rng" -eq 4 ]]; then
  pass=$((pass + 1))
  printf 'ok   %-36s unique=%s/4\n' "4-way fork unique /dev/urandom" "$unique_rng"
else
  fail=$((fail + 1))
  printf 'FAIL %-36s unique=%s/4 (expected 4)\n' "4-way fork unique /dev/urandom" "$unique_rng"
fi

# 7. Verify KIDOCOW3 depth-10 nested snapshot/fork chain, O(1) intermediate snapshot delete,
#    and `kido disk inspect`, `kido disk gc`, and `kido disk compact`.
chain_cur="${CHAIN_CTR_PREFIX}0"
check  "cow3 chain boot persistent c0"      0 "$KIDO" run -d --name "$chain_cur" --disk-mode=persistent -m 256M "$IMG_TAG" /bin/sleep 600
checko "cow3 c0 disk inspect KIDOCOW3"      0 "KIDOCOW3" "$KIDO" disk inspect "$chain_cur"
check  "cow3 c0 write persistent d0"        0 "$KIDO" exec "$chain_cur" /bin/sh -c 'mkdir -p /var/kido-chain && echo depth-0 > /var/kido-chain/d0 && sync'

chain_ok=1
for ((d = 1; d <= CHAIN_DEPTH; d++)); do
  snap_d="${CHAIN_SNAP_PREFIX}${d}"
  next_ctr="${CHAIN_CTR_PREFIX}${d}"
  if ! step_err="$("$KIDO" snapshot create "$chain_cur" "$snap_d" 2>&1)"; then
    chain_ok=0
    fail=$((fail + 1))
    printf 'FAIL %-36s snapshot create %s -> %s: %s\n' "cow3 depth-10 chain" "$chain_cur" "$snap_d" "$(printf '%s' "$step_err" | head -c 240 | tr '\n' ' ')"
    break
  fi
  if ! step_err="$("$KIDO" fork --disk-mode=persistent --name "$next_ctr" "$snap_d" 2>&1)"; then
    chain_ok=0
    fail=$((fail + 1))
    printf 'FAIL %-36s fork %s -> %s: %s\n' "cow3 depth-10 chain" "$snap_d" "$next_ctr" "$(printf '%s' "$step_err" | head -c 240 | tr '\n' ' ')"
    break
  fi
  if ! step_err="$("$KIDO" rm -f "$chain_cur" 2>&1)"; then
    chain_ok=0
    fail=$((fail + 1))
    printf 'FAIL %-36s rm -f %s: %s\n' "cow3 depth-10 chain" "$chain_cur" "$(printf '%s' "$step_err" | head -c 240 | tr '\n' ' ')"
    break
  fi
  if ! step_err="$("$KIDO" exec "$next_ctr" /bin/sh -c "echo depth-${d} > /var/kido-chain/d${d} && sync" 2>&1)"; then
    chain_ok=0
    fail=$((fail + 1))
    printf 'FAIL %-36s write d%d in %s: %s\n' "cow3 depth-10 chain" "$d" "$next_ctr" "$(printf '%s' "$step_err" | head -c 240 | tr '\n' ' ')"
    break
  fi
  chain_cur="$next_ctr"
done
if [[ $chain_ok -eq 1 ]]; then
  pass=$((pass + 1))
  printf 'ok   %-36s c0->s1->...->s%d->c%d built\n' "cow3 depth-10 nested chain" "$CHAIN_DEPTH" "$CHAIN_DEPTH"
fi

want_chain_markers="depth-0 depth-1 depth-2 depth-3 depth-4 depth-5 depth-6 depth-7 depth-8 depth-9 depth-10"
checko "cow3 c10 reads all 11 markers"      0 "$want_chain_markers" "$KIDO" exec "$chain_cur" /bin/sh -c \
  'out=""; i=0; while [ $i -le 10 ]; do out="$out $(cat /var/kido-chain/d$i)"; i=$((i+1)); done; echo ${out# }'

# O(1) intermediate snapshot deletions while c10 stays live.
check  "cow3 O(1) delete s2 s4 s6 s8"       0 "$KIDO" snapshot rm \
  "${CHAIN_SNAP_PREFIX}2" "${CHAIN_SNAP_PREFIX}4" "${CHAIN_SNAP_PREFIX}6" "${CHAIN_SNAP_PREFIX}8"
checko "disk inspect --json KIDOCOW3"       0 '"format": "KIDOCOW3"' "$KIDO" disk inspect --json "$chain_cur"
checko "disk gc --json"                     0 '"live_snaps"' "$KIDO" disk gc --grace-epochs 0 --json "$chain_cur"
checko "disk compact --json"                0 '"manifest_bytes_after"' "$KIDO" disk compact --grace-epochs 0 --json "$chain_cur"
# Drop guest page cache so post-compact read-back exercises compacted KIDOCOW3 disk segments.
checko "cow3 c10 intact after compact"      0 "$want_chain_markers" "$KIDO" exec "$chain_cur" /bin/sh -c \
  'sync && echo 3 > /proc/sys/vm/drop_caches && out="" && i=0 && while [ $i -le 10 ]; do out="$out $(cat /var/kido-chain/d$i)"; i=$((i+1)); done && echo ${out# }'

# Clean up chain containers & snapshots before strict checks to keep RAM headroom generous.
check  "rm -f cow3 chain tip"               0 "$KIDO" rm -f "$chain_cur"
check  "snapshot rm remaining cow3 snaps"   0 "$KIDO" snapshot rm \
  "${CHAIN_SNAP_PREFIX}1" "${CHAIN_SNAP_PREFIX}3" "${CHAIN_SNAP_PREFIX}5" \
  "${CHAIN_SNAP_PREFIX}7" "${CHAIN_SNAP_PREFIX}9" "${CHAIN_SNAP_PREFIX}10"

# 8. Verify --isolation=strict on run, snapshot fork, persistent KIDOCOW3 ciphertext,
#    and strict public-only egress SSRF blocking.
checko "run --isolation=strict"             0 "Linux" "$KIDO" run --rm --isolation=strict -m 256M "$IMG_TAG" /bin/uname -a
check  "fork --isolation=strict"            0 "$KIDO" fork --isolation=strict --name "$STRICT_CTR" "$SNAP_NAME"
checko "strict fork exec sees state"        0 "base-ready|strict-ok" "$KIDO" exec "$STRICT_CTR" /bin/sh -c 'printf "%s|strict-ok\n" "$(cat /tmp/marker)"'
checko "strict inspect isolation field"     0 "strict" "$KIDO" inspect -f '{{.Isolation}}' "$STRICT_CTR"

if [[ "$HOST_OS" == "Linux" ]]; then
  strict_id="$("$KIDO" inspect -f '{{.ID}}' "$STRICT_CTR" 2>/dev/null || true)"
  strict_pid="$("$KIDO" inspect -f '{{.PID}}' "$STRICT_CTR" 2>/dev/null || true)"
  if [[ ! "$strict_pid" =~ ^[1-9][0-9]*$ ]]; then
    fail=$((fail + 1))
    printf 'FAIL %-36s invalid strict container PID %q (container %s)\n' "strict smaps anonymous RAM" "$strict_pid" "$strict_id"
  else
    smaps="$(cat "/proc/${strict_pid}/smaps" 2>/dev/null || true)"
    if [[ -z "$smaps" ]]; then
      fail=$((fail + 1))
      printf 'FAIL %-36s unable to read /proc/%s/smaps (container %s)\n' "strict smaps anonymous RAM" "$strict_pid" "$strict_id"
    elif grep -q 'ram\.bin' <<<"$smaps"; then
      fail=$((fail + 1))
      printf 'FAIL %-36s ram.bin VMA found in /proc/%s/smaps (container %s)\n' "strict smaps anonymous RAM" "$strict_pid" "$strict_id"
    else
      pass=$((pass + 1))
      printf 'ok   %-36s pid=%s (0 ram.bin VMAs)\n' "strict smaps anonymous RAM" "$strict_pid"
    fi
  fi
fi

# Strict persistent KIDOCOW3 AES-256-XTS ciphertext verification.
check  "strict persistent cow3 boot"        0 "$KIDO" run -d --name "$STRICT_DISK_CTR" --isolation=strict --disk-mode=persistent -m 256M "$IMG_TAG" /bin/sleep 600
checko "strict cow3 encrypted metadata"     0 "encrypted=true, dedup_offline=false" "$KIDO" disk inspect "$STRICT_DISK_CTR"
check  "strict cow3 write 64KiB sentinel"   0 "$KIDO" exec "$STRICT_DISK_CTR" /bin/sh -c \
  "i=0; : > /var/strict-secret.txt; while [ \$i -lt 1024 ]; do printf '%s\n' '$STRICT_SENTINEL' >> /var/strict-secret.txt; i=\$((i+1)); done; sync"
check  "strict cow3 snapshot flushes seg"   0 "$KIDO" snapshot create "$STRICT_DISK_CTR" "$STRICT_DISK_SNAP"

strict_arena="$(find "$KIDO_HOME/arenas" -maxdepth 1 -type d -name 'strict-*' 2>/dev/null | head -n 1 || true)"
if [[ -z "$strict_arena" || ! -d "$strict_arena" ]]; then
  fail=$((fail + 1))
  printf 'FAIL %-36s strict arena directory not found under %s/arenas\n' "strict cow3 arena ciphertext" "$KIDO_HOME"
else
  key_path="$strict_arena/master.key"
  key_mode="$(file_mode "$key_path")"
  key_size="$(file_size "$key_path")"
  if [[ "$key_mode" == "600" && "$key_size" == "32" ]]; then
    pass=$((pass + 1))
    printf 'ok   %-36s mode=%s size=%sB\n' "strict cow3 master.key 0600/32B" "$key_mode" "$key_size"
  else
    fail=$((fail + 1))
    printf 'FAIL %-36s master.key mode=%s size=%s (want 600/32)\n' "strict cow3 master.key 0600/32B" "$key_mode" "$key_size"
  fi
  seg_count="$(find "$strict_arena/segs" -type f -size +0c 2>/dev/null | wc -l | tr -d ' ')"
  if [[ "$seg_count" -ge 1 ]]; then
    pass=$((pass + 1))
    printf 'ok   %-36s segs=%s\n' "strict cow3 non-empty segments" "$seg_count"
  else
    fail=$((fail + 1))
    printf 'FAIL %-36s expected >=1 non-empty segment in %s/segs\n' "strict cow3 non-empty segments" "$strict_arena"
  fi
  # Scan all strict arena files (excluding base.img hardlink) with NUL->newline translation so
  # BusyBox grep -F cannot truncate at NUL bytes, and require exact grep exit code 1 (no match).
  scan_leak=0
  scan_err=0
  scanned_files=0
  while IFS= read -r f; do
    [[ -n "$f" ]] || continue
    scanned_files=$((scanned_files + 1))
    LC_ALL=C tr '\0' '\n' < "$f" | LC_ALL=C grep -Fq "$STRICT_SENTINEL" >/dev/null 2>&1
    ps=("${PIPESTATUS[@]}")
    tr_rc=${ps[0]}
    grep_rc=${ps[1]}
    if [[ $grep_rc -eq 0 ]]; then
      scan_leak=1
      break
    elif [[ $grep_rc -ne 1 || $tr_rc -ne 0 ]]; then
      scan_err=$grep_rc
      [[ $scan_err -eq 1 ]] && scan_err=$tr_rc
      break
    fi
  done < <(find "$strict_arena" -type f ! -name 'base.img' 2>/dev/null)
  if [[ $scanned_files -gt 0 && $scan_leak -eq 0 && $scan_err -eq 0 ]]; then
    pass=$((pass + 1))
    printf 'ok   %-36s 0 plaintext matches (%d files in %s)\n' "strict cow3 zero plaintext in arena" "$scanned_files" "$(basename "$strict_arena")"
  elif [[ $scan_leak -ne 0 ]]; then
    fail=$((fail + 1))
    printf 'FAIL %-36s plaintext sentinel leaked inside %s\n' "strict cow3 zero plaintext in arena" "$strict_arena"
  else
    fail=$((fail + 1))
    printf 'FAIL %-36s arena scan error (files=%d grep_rc=%d)\n' "strict cow3 zero plaintext in arena" "$scanned_files" "$scan_err"
  fi
fi
checko "strict cow3 reads sentinel back"    0 "$STRICT_SENTINEL" "$KIDO" exec "$STRICT_DISK_CTR" /bin/sh -c \
  'sync && echo 3 > /proc/sys/vm/drop_caches && head -n 1 /var/strict-secret.txt'

# Strict default public-only egress firewall fast-fail SSRF checks (TCP RST in <5s vs 6s timeout).
check_egress_blocked "strict egress blocks IMDS"     "$STRICT_DISK_CTR" "169.254.169.254" 80
check_egress_blocked "strict egress blocks RFC1918"  "$STRICT_DISK_CTR" "10.0.0.1" 80
check_egress_blocked "strict egress blocks TESTNET1" "$STRICT_DISK_CTR" "192.0.2.1" 80
check_egress_blocked "strict fork blocks RFC1918"    "$STRICT_CTR"      "10.0.0.1" 80
check_egress_blocked "strict fork blocks TESTNET1"   "$STRICT_CTR"      "192.0.2.1" 80

# 9. Cleanup all containers, snapshots, and imported image, and assert zero leftovers.
check  "rm -f strict and fork containers"   0 "$KIDO" rm -f "$STRICT_DISK_CTR" "$STRICT_CTR" \
  "${FORK_PREFIX}-1" "${FORK_PREFIX}-2" "${FORK_PREFIX}-3" "${FORK_PREFIX}-4" "$BASE_CTR"
check  "snapshot rm"                        0 "$KIDO" snapshot rm "$STRICT_DISK_SNAP" "$SNAP_NAME"
if [[ -n "$strict_arena" ]]; then
  check "strict arena auto-pruned"          1 test -e "$strict_arena"
fi
check  "rmi imported image"                 0 "$KIDO" rmi "$IMG_TAG"
check  "no containers left after cleanup"   0 sh -c 'test -z "$("$1" ps -aq)"' sh "$KIDO"
check  "no snapshots left after cleanup"    0 sh -c 'test -z "$("$1" snapshot ls -q)"' sh "$KIDO"

echo "==> Summary: passed=$pass failed=$fail"
[[ "$fail" -eq 0 ]]
