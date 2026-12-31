#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 The kido authors
#
# Binary dependency firewall for Linux kido-vmm ELF binaries.
# Inspects DT_NEEDED via readelf -d (plus optional nm -D undefined symbols and
# strings dlopen SONAME probes) and fails if the binary links or references
# desktop, audio, camera, graphics, or other non-minimal shared libraries.
set -euo pipefail

usage() {
  printf '%s\n' \
    "Usage:" \
    "  check-vmm-deps.sh <kido-vmm-elf> [<kido-vmm-elf> ...]" \
    "  check-vmm-deps.sh --self-test" \
    "  check-vmm-deps.sh --help" \
    "" \
    "Checks each ELF binary to verify kido-vmm stays free of desktop/media shared" \
    "library dependencies:" \
    "  1. Static ELF binaries (0 DT_NEEDED entries) pass the DT_NEEDED check." \
    "  2. Dynamic ELF binaries may only reference minimal C/runtime libraries in" \
    "     DT_NEEDED (libc, libm, libdl, libpthread, librt, libgcc_s, ld-linux/ld-musl)." \
    "  3. Any desktop/media DT_NEEDED entry, undefined dynamic symbol (nm -D), or" \
    "     embedded shared-object SONAME string (strings) triggers an immediate failure." \
    "" \
    "Environment overrides:" \
    "  READELF  Path to readelf or llvm-readelf" \
    "  NM       Path to nm or llvm-nm" \
    "  STRINGS  Path to strings or llvm-strings"
}

resolve_tool() {
  local env_val="$1"
  shift
  if [ -n "$env_val" ]; then
    if command -v "$env_val" >/dev/null 2>&1; then
      printf '%s\n' "$env_val"
      return 0
    fi
    echo "check-vmm-deps: FAIL: configured tool not found: $env_val" >&2
    return 1
  fi
  local candidate
  for candidate in "$@"; do
    if command -v "$candidate" >/dev/null 2>&1; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  return 1
}

is_forbidden_soname() {
  case "$1" in
    libwayland*|libpipewire*|libpulse*|libasound*|libcamera*|libdbus*|\
    libgtk*|libgdk*|libglib*|libgio*|libgobject*|\
    libavcodec*|libavformat*|libavutil*|libswscale*|libgstreamer*|\
    libX11*|libxcb*|libxkbcommon*|\
    libGL*|libEGL*|libGLES*|libvulkan*|libdrm*|libgbm*|\
    libudev*|libusb*|libSDL*|libQt*|libspa-*|libjack*|libportaudio*|libopenal*)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

is_allowed_soname() {
  case "$1" in
    libc.so|libc.so.*|libc.musl-*.so.*|libm.so.*|libdl.so.*|libpthread.so.*|\
    librt.so.*|libgcc_s.so.*|ld-linux-*.so.*|ld-musl-*.so.*)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

check_elf_magic() {
  local bin="$1"
  local magic=""
  if ! magic=$(od -An -tx1 -N4 "$bin" 2>/dev/null | tr -d ' \n\r\t'); then
    echo "check-vmm-deps: FAIL $bin: failed to read ELF header" >&2
    return 1
  fi
  if [ "$magic" != "7f454c46" ]; then
    echo "check-vmm-deps: FAIL $bin: not an ELF binary (magic=${magic:-empty})" >&2
    return 1
  fi
}

check_binary() {
  local bin="$1"
  local readelf_bin="$2"
  local nm_bin="$3"
  local strings_bin="$4"
  local failures=0
  local needed_count=0
  local dyn_out=""
  local needed_list=""
  local nl=$'\n'

  if [ ! -f "$bin" ] || [ ! -r "$bin" ]; then
    echo "check-vmm-deps: FAIL $bin: file does not exist or is not readable" >&2
    return 1
  fi

  check_elf_magic "$bin" || return 1

  # readelf -d returns 0 on static ELFs with "There is no dynamic section in this file."
  if ! dyn_out=$("$readelf_bin" -d "$bin" 2>&1); then
    echo "check-vmm-deps: FAIL $bin: $readelf_bin -d failed:" >&2
    printf '%s\n' "$dyn_out" >&2
    return 1
  fi

  if ! needed_list=$(printf '%s\n' "$dyn_out" | awk '
    /NEEDED/ {
      if (match($0, /\[[^]]+\]/)) {
        print substr($0, RSTART + 1, RLENGTH - 2)
      }
    }
  '); then
    echo "check-vmm-deps: FAIL $bin: failed to parse DT_NEEDED entries" >&2
    return 1
  fi

  if [ -n "$needed_list" ]; then
    local needed_rest="$needed_list"
    local soname=""
    while [ -n "$needed_rest" ]; do
      case "$needed_rest" in
        *"$nl"*)
          soname=${needed_rest%%"$nl"*}
          needed_rest=${needed_rest#*"$nl"}
          ;;
        *)
          soname=$needed_rest
          needed_rest=""
          ;;
      esac
      [ -z "$soname" ] && continue
      needed_count=$((needed_count + 1))
      if is_forbidden_soname "$soname"; then
        echo "check-vmm-deps: FAIL $bin: forbidden DT_NEEDED library '$soname'" >&2
        failures=$((failures + 1))
      elif ! is_allowed_soname "$soname"; then
        echo "check-vmm-deps: FAIL $bin: non-allowlisted DT_NEEDED library '$soname'" >&2
        failures=$((failures + 1))
      fi
    done
  fi

  if [ "$needed_count" -gt 0 ] && [ -n "$nm_bin" ]; then
    local nm_out=""
    local bad_syms=""
    if ! nm_out=$("$nm_bin" -D --undefined-only "$bin" 2>&1); then
      echo "check-vmm-deps: FAIL $bin: $nm_bin -D --undefined-only failed:" >&2
      printf '%s\n' "$nm_out" >&2
      return 1
    fi
    if ! bad_syms=$(printf '%s\n' "$nm_out" | awk '
      {
        sym = $NF
        sub(/@.*/, "", sym)
        if (sym ~ /^(wl_display_|pw_init$|pw_main_loop_|pa_simple_|pa_mainloop_|snd_pcm_open$|dbus_bus_get$|gtk_init$|vkCreateInstance$|XOpenDisplay$|xcb_connect$|eglGetDisplay$|glXCreateContext$|avcodec_|libusb_init$|udev_new$)/) {
          if (!seen[sym]++) {
            print sym
          }
        }
      }
    '); then
      echo "check-vmm-deps: FAIL $bin: failed to parse $nm_bin output" >&2
      return 1
    fi
    if [ -n "$bad_syms" ]; then
      local sym_rest="$bad_syms"
      local sym=""
      while [ -n "$sym_rest" ]; do
        case "$sym_rest" in
          *"$nl"*)
            sym=${sym_rest%%"$nl"*}
            sym_rest=${sym_rest#*"$nl"}
            ;;
          *)
            sym=$sym_rest
            sym_rest=""
            ;;
        esac
        [ -z "$sym" ] && continue
        echo "check-vmm-deps: FAIL $bin: forbidden undefined dynamic symbol '$sym'" >&2
        failures=$((failures + 1))
      done
    fi
  fi

  if [ -n "$strings_bin" ]; then
    local str_tokens=""
    if ! str_tokens=$("$strings_bin" "$bin" | awk '
      {
        line = $0
        while (match(line, /\.so(\.[0-9]+)*/)) {
          so_start = RSTART
          so_end = RSTART + RLENGTH
          prefix = substr(line, 1, so_start - 1)
          so_part = substr(line, so_start, RLENGTH)
          if (match(prefix, /[A-Za-z0-9_+.-]+$/)) {
            stem = substr(prefix, RSTART, RLENGTH)
            pos = 1
            while (pos <= length(stem)) {
              idx = index(substr(stem, pos), "lib")
              if (idx == 0) {
                break
              }
              start = pos + idx - 1
              cand = substr(stem, start) so_part
              if (!seen[cand]++) {
                print cand
              }
              pos = start + 1
            }
          }
          line = substr(line, so_end)
        }
      }
    '); then
      echo "check-vmm-deps: FAIL $bin: $strings_bin failed" >&2
      return 1
    fi
    if [ -n "$str_tokens" ]; then
      local str_rest="$str_tokens"
      local token=""
      local str_failures=0
      local max_str_hits=20
      while [ -n "$str_rest" ]; do
        case "$str_rest" in
          *"$nl"*)
            token=${str_rest%%"$nl"*}
            str_rest=${str_rest#*"$nl"}
            ;;
          *)
            token=$str_rest
            str_rest=""
            ;;
        esac
        [ -z "$token" ] && continue
        if is_forbidden_soname "$token"; then
          str_failures=$((str_failures + 1))
          if [ "$str_failures" -le "$max_str_hits" ]; then
            echo "check-vmm-deps: FAIL $bin: forbidden shared-library reference in strings: $token" >&2
          fi
          failures=$((failures + 1))
        fi
      done
      if [ "$str_failures" -gt "$max_str_hits" ]; then
        echo "check-vmm-deps: FAIL $bin: ... and $((str_failures - max_str_hits)) more forbidden shared-library reference(s)" >&2
      fi
    fi
  fi

  if [ "$failures" -gt 0 ]; then
    return 1
  fi

  if [ "$needed_count" -eq 0 ]; then
    echo "check-vmm-deps: OK $bin (static ELF, 0 DT_NEEDED)"
  else
    echo "check-vmm-deps: OK $bin (${needed_count} allowlisted DT_NEEDED)"
  fi
  return 0
}

_SELF_TEST_TMPDIR=""

run_self_test() {
  _SELF_TEST_TMPDIR=$(mktemp -d "${TMPDIR:-/tmp}/check-vmm-deps-test.XXXXXX")
  trap 'rm -rf "${_SELF_TEST_TMPDIR:-}"' EXIT
  local tmpdir="$_SELF_TEST_TMPDIR"

  local mock_readelf="$tmpdir/mock-readelf"
  local mock_nm="$tmpdir/mock-nm"
  local mock_strings="$tmpdir/mock-strings"
  local mock_fail="$tmpdir/mock-fail"

  printf '%s\n' \
    '#!/usr/bin/env bash' \
    'case "$2" in' \
    '  *static.elf)' \
    '    echo "There is no dynamic section in this file."' \
    '    ;;' \
    '  *minimal.elf)' \
    '    printf "%s\n" \' \
    '      "Dynamic section at offset 0x1000 contains 4 entries:" \' \
    '      "  0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]" \' \
    '      "  0x0000000000000001 (NEEDED)             Shared library: [libm.so.6]" \' \
    '      "  0x0000000000000001 (NEEDED)             Shared library: [libgcc_s.so.1]" \' \
    '      "  0x0000000000000001 (NEEDED)             Shared library: [ld-linux-aarch64.so.1]"' \
    '    ;;' \
    '  *musl-dyn.elf)' \
    '    printf "%s\n" \' \
    '      "Dynamic section at offset 0x1000 contains 2 entries:" \' \
    '      "  0x0000000000000001 (NEEDED)             Shared library: [libc.so]" \' \
    '      "  0x0000000000000001 (NEEDED)             Shared library: [ld-musl-aarch64.so.1]"' \
    '    ;;' \
    '  *bad-wayland.elf)' \
    '    printf "%s\n" \' \
    '      "  0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]" \' \
    '      "  0x0000000000000001 (NEEDED)             Shared library: [libwayland-client.so.0]"' \
    '    ;;' \
    '  *bad-pipewire.elf)' \
    '    printf "%s\n" \' \
    '      "  0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]" \' \
    '      "  0x0000000000000001 (NEEDED)             Shared library: [libpipewire-0.3.so.0]"' \
    '    ;;' \
    '  *bad-unknown.elf)' \
    '    printf "%s\n" \' \
    '      "  0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]" \' \
    '      "  0x0000000000000001 (NEEDED)             Shared library: [libunexpected.so.1]"' \
    '    ;;' \
    '  *bad-nm.elf|*str-case.elf)' \
    '    echo "  0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]"' \
    '    ;;' \
    '  *)' \
    '    echo "unexpected mock input: $2" >&2' \
    '    exit 2' \
    '    ;;' \
    'esac' >"$mock_readelf"

  printf '%s\n' \
    '#!/usr/bin/env bash' \
    'case "${@: -1}" in' \
    '  *bad-nm.elf)' \
    '    echo "                 U snd_pcm_open@ALSA_0.9"' \
    '    ;;' \
    '  *)' \
    '    echo "                 U mmap@GLIBC_2.17"' \
    '    ;;' \
    'esac' >"$mock_nm"

  printf '%s\n' \
    '#!/usr/bin/env bash' \
    'if [ -f "$1.strings" ]; then' \
    '  cat "$1.strings"' \
    'else' \
    '  echo "kido-vmm"' \
    'fi' >"$mock_strings"

  printf '%s\n' \
    '#!/usr/bin/env bash' \
    'echo "simulated tool failure" >&2' \
    'exit 1' >"$mock_fail"

  chmod +x "$mock_readelf" "$mock_nm" "$mock_strings" "$mock_fail"

  local f
  for f in static.elf minimal.elf musl-dyn.elf bad-wayland.elf bad-pipewire.elf bad-unknown.elf bad-nm.elf str-case.elf; do
    printf '\177ELF\002\001\001\000' >"$tmpdir/$f"
  done
  printf 'NOTELF' >"$tmpdir/not-elf.bin"

  local allow_cases=0
  local reject_cases=0

  # Verify allowlisted cases, including unversioned musl libc.so and non-writable TMPDIR.
  printf '%s\n' "kido-vmm" "libc.so" "libc.so.6" "libm.so.6" "libgcc_s.so.1" >"$tmpdir/musl-dyn.elf.strings"
  for f in static.elf minimal.elf musl-dyn.elf; do
    TMPDIR="$tmpdir/nonexistent-tmp" check_binary "$tmpdir/$f" "$mock_readelf" "$mock_nm" "$mock_strings" >/dev/null
    allow_cases=$((allow_cases + 1))
  done

  # Verify DT_NEEDED, nm -D, and ELF magic reject cases.
  for f in bad-wayland.elf bad-pipewire.elf bad-unknown.elf bad-nm.elf not-elf.bin; do
    if TMPDIR="$tmpdir/nonexistent-tmp" check_binary "$tmpdir/$f" "$mock_readelf" "$mock_nm" "$mock_strings" >/dev/null 2>&1; then
      echo "check-vmm-deps: self-test FAILED (expected failure for $f)" >&2
      return 1
    fi
    reject_cases=$((reject_cases + 1))
  done

  # Verify strings dlopen probe catches paths, adjacent .rodata strings, and every denylist family.
  local payload
  for payload in \
    "libpipewire-0.3.so.0" \
    "/usr/lib/aarch64-linux-gnu/libasound.so.2" \
    "failedlibwayland-client.so.0" \
    "libasound.sofoo" \
    "libdrm.so.2" \
    "libgbm.so.1" \
    "libudev.so.1" \
    "libusb-1.0.so.0" \
    "libSDL2-2.0.so.0" \
    "libQt6Core.so.6" \
    "libspa-0.2.so" \
    "libjack.so.0" \
    "libportaudio.so.2" \
    "libopenal.so.1" \
    "libGLESv2.so.2" \
    "libxkbcommon.so.0" \
    "libgstreamer-1.0.so.0" \
    "libglib-2.0.so.0" \
    "libgio-2.0.so.0" \
    "libgobject-2.0.so.0" \
    "libgdk-3.so.0" \
    "libavformat.so.60" \
    "libavutil.so.58" \
    "libswscale.so.7"; do
    printf '%s\n' "$payload" >"$tmpdir/str-case.elf.strings"
    if TMPDIR="$tmpdir/nonexistent-tmp" check_binary "$tmpdir/str-case.elf" "$mock_readelf" "$mock_nm" "$mock_strings" >/dev/null 2>&1; then
      echo "check-vmm-deps: self-test FAILED (expected strings failure for '$payload')" >&2
      return 1
    fi
    reject_cases=$((reject_cases + 1))
  done

  # Verify >20 forbidden string hits are capped cleanly without SIGPIPE.
  : >"$tmpdir/str-case.elf.strings"
  local idx=1
  while [ "$idx" -le 25 ]; do
    printf 'libdrm.so.%d\n' "$idx" >>"$tmpdir/str-case.elf.strings"
    idx=$((idx + 1))
  done
  local many_out=""
  if many_out=$(TMPDIR="$tmpdir/nonexistent-tmp" check_binary "$tmpdir/str-case.elf" "$mock_readelf" "$mock_nm" "$mock_strings" 2>&1); then
    echo "check-vmm-deps: self-test FAILED (expected failure for >20 string hits)" >&2
    return 1
  fi
  local hit_lines=""
  hit_lines=$(printf '%s\n' "$many_out" | awk '/forbidden shared-library reference in strings:/ { c++ } END { print c + 0 }')
  if [ "$hit_lines" -ne 20 ] || ! printf '%s\n' "$many_out" | grep -q 'and 5 more forbidden shared-library reference(s)'; then
    echo "check-vmm-deps: self-test FAILED (unexpected capped hit output: lines=$hit_lines)" >&2
    return 1
  fi
  reject_cases=$((reject_cases + 1))

  # Verify tool failures fail closed instead of being swallowed.
  if check_binary "$tmpdir/static.elf" "$mock_readelf" "$mock_nm" "$mock_fail" >/dev/null 2>&1; then
    echo "check-vmm-deps: self-test FAILED (expected failure when strings fails)" >&2
    return 1
  fi
  reject_cases=$((reject_cases + 1))

  if check_binary "$tmpdir/minimal.elf" "$mock_readelf" "$mock_fail" "$mock_strings" >/dev/null 2>&1; then
    echo "check-vmm-deps: self-test FAILED (expected failure when nm fails)" >&2
    return 1
  fi
  reject_cases=$((reject_cases + 1))

  if resolve_tool "/nonexistent/kido-check-tool" >/dev/null 2>&1; then
    echo "check-vmm-deps: self-test FAILED (expected resolve_tool failure for nonexistent override)" >&2
    return 1
  fi
  reject_cases=$((reject_cases + 1))

  if [ -f "$0" ]; then
    if READELF="$mock_readelf" NM="/nonexistent/kido-nm" STRINGS="$mock_strings" \
      "${BASH:-bash}" "$0" "$tmpdir/static.elf" >/dev/null 2>&1; then
      echo "check-vmm-deps: self-test FAILED (expected CLI failure for nonexistent NM)" >&2
      return 1
    fi
    reject_cases=$((reject_cases + 1))

    if READELF="$mock_readelf" NM="$mock_nm" STRINGS="/nonexistent/kido-strings" \
      "${BASH:-bash}" "$0" "$tmpdir/static.elf" >/dev/null 2>&1; then
      echo "check-vmm-deps: self-test FAILED (expected CLI failure for nonexistent STRINGS)" >&2
      return 1
    fi
    reject_cases=$((reject_cases + 1))

    if READELF="$mock_readelf" NM="$mock_nm" STRINGS="$mock_fail" \
      "${BASH:-bash}" "$0" "$tmpdir/static.elf" >/dev/null 2>&1; then
      echo "check-vmm-deps: self-test FAILED (expected CLI failure for failing STRINGS)" >&2
      return 1
    fi
    reject_cases=$((reject_cases + 1))

    if READELF="$mock_readelf" NM="$mock_fail" STRINGS="$mock_strings" \
      "${BASH:-bash}" "$0" "$tmpdir/minimal.elf" >/dev/null 2>&1; then
      echo "check-vmm-deps: self-test FAILED (expected CLI failure for failing NM)" >&2
      return 1
    fi
    reject_cases=$((reject_cases + 1))
  fi

  echo "check-vmm-deps: self-test PASS (${allow_cases} allow cases, ${reject_cases} reject cases)"
}

main() {
  if [ "$#" -eq 0 ]; then
    usage >&2
    exit 2
  fi

  case "$1" in
    --help|-h)
      usage
      exit 0
      ;;
    --self-test)
      run_self_test
      exit 0
      ;;
  esac

  local readelf_bin=""
  local nm_bin=""
  local strings_bin=""

  if ! readelf_bin=$(resolve_tool "${READELF:-}" readelf llvm-readelf greadelf); then
    if [ -z "${READELF:-}" ]; then
      echo "check-vmm-deps: FAIL: readelf (or llvm-readelf) not found in PATH" >&2
    fi
    exit 1
  fi

  if [ -n "${NM:-}" ]; then
    if ! nm_bin=$(resolve_tool "$NM"); then
      exit 1
    fi
  else
    nm_bin=$(resolve_tool "" nm llvm-nm || true)
  fi

  if [ -n "${STRINGS:-}" ]; then
    if ! strings_bin=$(resolve_tool "$STRINGS"); then
      exit 1
    fi
  else
    strings_bin=$(resolve_tool "" strings llvm-strings || true)
  fi

  local rc=0
  local bin
  for bin in "$@"; do
    if ! check_binary "$bin" "$readelf_bin" "$nm_bin" "$strings_bin"; then
      rc=1
    fi
  done
  exit "$rc"
}

main "$@"
