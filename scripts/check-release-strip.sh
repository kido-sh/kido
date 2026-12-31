#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 The kido authors
#
# Release binary stripping and hygiene verifier for Mach-O and ELF binaries.
# Verifies zero DWARF sections, zero local/build path leaks, stripped symbol
# tables, and live runtime execution (--version / --help / --capabilities)
# on host-native binaries. Uses zero temporary files during binary checks.
set -euo pipefail

usage() {
  printf '%s\n' \
    "Usage:" \
    "  check-release-strip.sh [--no-exec] <binary> [<binary> ...]" \
    "  check-release-strip.sh --self-test" \
    "  check-release-strip.sh --help" \
    "" \
    "Checks each Mach-O or ELF release binary for:" \
    "  1. Zero DWARF debug sections (__DWARF / __debug_* / .debug_* / .zdebug_*)." \
    "  2. Zero local/build path leaks (/Users/, /home/, /.cargo/, /.rustup/," \
    "     or *-private/ checkout paths)." \
    "  3. Stripped symbol tables (no ELF .symtab; no Mach-O local or STAB symbols)." \
    "  4. Clean runtime execution (--version / --help / --capabilities) when" \
    "     the binary format and architecture match the current host." \
    "" \
    "Environment overrides:" \
    "  OTOOL    Path to otool (Mach-O)" \
    "  READELF  Path to readelf or llvm-readelf (ELF)" \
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
    echo "check-release-strip: FAIL: configured tool not found: $env_val" >&2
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

host_os_norm() {
  case "$(uname -s)" in
    Darwin) printf 'darwin\n' ;;
    Linux)  printf 'linux\n' ;;
    *)      printf 'other\n' ;;
  esac
}

host_arch_norm() {
  case "$(uname -m)" in
    arm64|aarch64) printf 'arm64\n' ;;
    x86_64|amd64)  printf 'amd64\n' ;;
    *)             printf 'other\n' ;;
  esac
}

# Prints "<format> <arch>" (e.g. "macho arm64", "elf arm64", "elf amd64", "macho unknown").
detect_binary_format() {
  local bin="$1"
  local hdr=""
  if ! hdr=$(od -An -tx1 -N20 "$bin" 2>/dev/null | tr -s ' \n\r\t' ' ' | sed 's/^ //;s/ $//'); then
    return 1
  fi
  local b0 b1 b2 b3 b4 b5 b6 b7 b8 b9 b10 b11 b12 b13 b14 b15 b16 b17 b18 b19
  read -r b0 b1 b2 b3 b4 b5 b6 b7 b8 b9 b10 b11 b12 b13 b14 b15 b16 b17 b18 b19 <<EOF
$hdr
EOF
  local magic="${b0:-}${b1:-}${b2:-}${b3:-}"
  case "$magic" in
    7f454c46)
      # ELF little-endian e_machine at bytes 18..19 (0xb700=aarch64, 0x3e00=x86_64).
      local em="${b18:-}${b19:-}"
      case "$em" in
        b700|00b7) printf 'elf arm64\n' ;;
        3e00|003e) printf 'elf amd64\n' ;;
        *)         printf 'elf unknown\n' ;;
      esac
      return 0
      ;;
    cffaedfe|feedfacf)
      # 64-bit Mach-O cputype at bytes 4..7 (0c 00 00 01 = arm64, 07 00 00 01 = x86_64).
      local ct="${b4:-}${b5:-}${b6:-}${b7:-}"
      case "$ct" in
        0c000001|0100000c) printf 'macho arm64\n' ;;
        07000001|01000007) printf 'macho amd64\n' ;;
        *)                 printf 'macho unknown\n' ;;
      esac
      return 0
      ;;
    cafebabe|bebafeca)
      printf 'macho universal\n'
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

run_strings_scan() {
  local bin="$1"
  local strings_bin="$2"
  local raw=""
  if ! raw=$("$strings_bin" -a "$bin" 2>/dev/null); then
    if ! raw=$("$strings_bin" "$bin" 2>&1); then
      echo "check-release-strip: FAIL $bin: $strings_bin failed" >&2
      return 2
    fi
  fi
  local leak_re='(/Users/|/home/|/\.cargo/|/\.rustup/|(^|[/[:space:]])[a-zA-Z0-9._-]+-private/)'
  local hits=""
  if ! hits=$(printf '%s\n' "$raw" | KIDO_LEAK_RE="$leak_re" awk '
    BEGIN { re = ENVIRON["KIDO_LEAK_RE"] }
    {
      s = $0
      # Rust packs adjacent &str literals without NUL terminators in .rodata, so
      # the runtime path-safety denylist literals ("/home", "/Users", "/root",
      # "/proc", "/sbin") can appear concatenated as a single strings(1) run.
      # Scrub only those exact denylist runs before scanning the rest of the line.
      gsub(/\/home\/Users\/root\/proc\/sbin/, "", s)
      gsub(/\/home\/root\/proc\/sbin/, "", s)
      if (s ~ re) {
        count++
        if (count <= 20) {
          print $0
        }
      }
    }
    END {
      if (count > 20) {
        printf "... and %d more path leak(s)\n", count - 20
      }
    }
  '); then
    echo "check-release-strip: FAIL $bin: failed to scan strings output" >&2
    return 2
  fi
  if [ -n "$hits" ]; then
    local nl=$'\n'
    local rest="$hits"
    local line=""
    while [ -n "$rest" ]; do
      case "$rest" in
        *"$nl"*)
          line=${rest%%"$nl"*}
          rest=${rest#*"$nl"}
          ;;
        *)
          line=$rest
          rest=""
          ;;
      esac
      [ -z "$line" ] && continue
      echo "check-release-strip: FAIL $bin: leaked build path/marker: $line" >&2
    done
    return 1
  fi
  return 0
}

check_macho_dwarf_and_syms() {
  local bin="$1"
  local arch="$2"
  local otool_bin="$3"
  local nm_bin="$4"
  local failures=0

  local load_out=""
  if [ "$arch" = "universal" ]; then
    if ! load_out=$("$otool_bin" -arch all -l "$bin" 2>&1); then
      echo "check-release-strip: FAIL $bin: $otool_bin -arch all -l failed:" >&2
      printf '%s\n' "$load_out" >&2
      return 1
    fi
  else
    if ! load_out=$("$otool_bin" -l "$bin" 2>&1); then
      echo "check-release-strip: FAIL $bin: $otool_bin -l failed:" >&2
      printf '%s\n' "$load_out" >&2
      return 1
    fi
  fi

  local dwarf_hits=""
  dwarf_hits=$(printf '%s\n' "$load_out" | awk '
    /segname[[:space:]]+__DWARF/ || /sectname[[:space:]]+__debug_/ {
      c++
      if (c <= 10) print $0
    }
  ')
  if [ -n "$dwarf_hits" ]; then
    echo "check-release-strip: FAIL $bin: unstripped DWARF section(s) found:" >&2
    printf '%s\n' "$dwarf_hits" >&2
    failures=$((failures + 1))
  fi

  local nm_out=""
  local nm_rc=0
  if [ "$arch" = "universal" ]; then
    nm_out=$("$nm_bin" -arch all -a "$bin" 2>&1) || nm_rc=$?
  else
    nm_out=$("$nm_bin" -a "$bin" 2>&1) || nm_rc=$?
  fi
  if [ "$nm_rc" -ne 0 ]; then
    case "$nm_out" in
      *"no name list"*|*"no symbols"*)
        nm_out=""
        ;;
      *)
        echo "check-release-strip: FAIL $bin: $nm_bin -a failed (rc=$nm_rc):" >&2
        printf '%s\n' "$nm_out" >&2
        return 1
        ;;
    esac
  fi

  if [ -n "$nm_out" ]; then
    local bad_syms=""
    bad_syms=$(printf '%s\n' "$nm_out" | awk '
      {
        # Apple strip(1) intentionally synthesizes a single N_OPT sentinel entry
        # ("OPT radr://5614542") on stripped Mach-O binaries; ignore only that exact entry.
        if ($2 == "-" && $3 == "00" && $4 == "0000" && $5 == "OPT" && $6 == "radr://5614542" && NF == 6) {
          next
        }
        # Mach-O nm -a debug STAB lines have "-" as the type column (e.g. "0000... - 00 0000 SO ...").
        if ($2 == "-" || $1 == "-") {
          c++
          if (c <= 20) print "STAB: " $0
          next
        }
        # Defined local symbols have lowercase type code (t/d/b/s/r/a) in field 2.
        if (NF >= 3 && $2 ~ /^[tdbsra]$/) {
          c++
          if (c <= 20) print "LOCAL: " $0
          next
        }
      }
      END {
        if (c > 20) {
          printf "... and %d more disallowed symbol(s)\n", c - 20
        }
      }
    ')
    if [ -n "$bad_syms" ]; then
      echo "check-release-strip: FAIL $bin: unstripped Mach-O symbols found:" >&2
      printf '%s\n' "$bad_syms" >&2
      failures=$((failures + 1))
    fi
  fi

  [ "$failures" -eq 0 ]
}

check_elf_dwarf_and_syms() {
  local bin="$1"
  local readelf_bin="$2"
  local nm_bin="$3"
  local failures=0

  local sec_out=""
  if ! sec_out=$("$readelf_bin" -S -W "$bin" 2>&1); then
    echo "check-release-strip: FAIL $bin: $readelf_bin -S -W failed:" >&2
    printf '%s\n' "$sec_out" >&2
    return 1
  fi

  local dwarf_hits=""
  dwarf_hits=$(printf '%s\n' "$sec_out" | awk '
    /\.(z)?debug_[A-Za-z0-9_]+/ {
      c++
      if (c <= 10) print $0
    }
  ')
  if [ -n "$dwarf_hits" ]; then
    echo "check-release-strip: FAIL $bin: unstripped ELF DWARF section(s) found:" >&2
    printf '%s\n' "$dwarf_hits" >&2
    failures=$((failures + 1))
  fi

  local symtab_hits=""
  symtab_hits=$(printf '%s\n' "$sec_out" | awk '
    /[[:space:]]\.symtab[[:space:]]/ || /[[:space:]]SYMTAB[[:space:]]/ {
      c++
      if (c <= 5) print $0
    }
  ')
  if [ -n "$symtab_hits" ]; then
    echo "check-release-strip: FAIL $bin: unstripped ELF .symtab section found:" >&2
    printf '%s\n' "$symtab_hits" >&2
    failures=$((failures + 1))
  fi

  if [ -n "$nm_bin" ]; then
    local nm_out=""
    local nm_rc=0
    nm_out=$("$nm_bin" "$bin" 2>&1) || nm_rc=$?
    if [ "$nm_rc" -ne 0 ]; then
      case "$nm_out" in
        *"no symbols"*|*"No symbols"*)
          nm_out=""
          ;;
        *)
          echo "check-release-strip: FAIL $bin: $nm_bin failed (rc=$nm_rc):" >&2
          printf '%s\n' "$nm_out" >&2
          return 1
          ;;
      esac
    fi
    if [ -n "$nm_out" ]; then
      local bad_syms=""
      bad_syms=$(printf '%s\n' "$nm_out" | awk '
        /no symbols|No symbols/ { next }
        NF >= 3 && $2 ~ /^[tTdDbBrRaAwW]$/ {
          c++
          if (c <= 20) print $0
        }
        END {
          if (c > 20) {
            printf "... and %d more unstripped ELF symbol(s)\n", c - 20
          }
        }
      ')
      if [ -n "$bad_syms" ]; then
        echo "check-release-strip: FAIL $bin: unstripped ELF symbol table entries found:" >&2
        printf '%s\n' "$bad_syms" >&2
        failures=$((failures + 1))
      fi
    fi
  fi

  [ "$failures" -eq 0 ]
}

normalize_binary_path() {
  local p="$1"
  case "$p" in
    /*|./*|../*|*/*) printf '%s\n' "$p" ;;
    *)               printf './%s\n' "$p" ;;
  esac
}

check_exec_smoke() {
  local bin=""
  bin=$(normalize_binary_path "$1")
  local fmt="$2"
  local arch="$3"
  local host_os=""
  local host_arch=""
  host_os=$(host_os_norm)
  host_arch=$(host_arch_norm)

  local compatible=0
  if [ "$fmt" = "macho" ] && [ "$host_os" = "darwin" ]; then
    if [ "$arch" = "$host_arch" ] || [ "$arch" = "universal" ]; then
      compatible=1
    fi
  elif [ "$fmt" = "elf" ] && [ "$host_os" = "linux" ] && [ "$arch" = "$host_arch" ]; then
    compatible=1
  fi

  if [ "$compatible" -ne 1 ]; then
    printf 'skipped(cross:%s/%s)\n' "$fmt" "$arch"
    return 0
  fi

  if [ ! -x "$bin" ]; then
    echo "check-release-strip: FAIL $bin: host-native binary is not executable" >&2
    return 1
  fi

  local base=""
  base=$(basename "$bin")
  local out=""

  case "$base" in
    kido|kido-d|kido-launch)
      if ! out=$("$bin" --version 2>&1) || [ -z "$out" ]; then
        echo "check-release-strip: FAIL $bin: --version failed: $out" >&2
        return 1
      fi
      printf 'ok(--version)\n'
      ;;
    kido-vmm-hvf)
      if ! out=$("$bin" --version 2>&1) || [ -z "$out" ]; then
        echo "check-release-strip: FAIL $bin: --version failed: $out" >&2
        return 1
      fi
      if ! out=$("$bin" --capabilities --json 2>&1) || [ "${out#\{}" = "$out" ]; then
        echo "check-release-strip: FAIL $bin: --capabilities --json failed: $out" >&2
        return 1
      fi
      printf 'ok(--version,--capabilities)\n'
      ;;
    kido-vmm)
      if [ "$fmt" = "elf" ]; then
        if ! out=$("$bin" --version 2>&1) || [ -z "$out" ]; then
          echo "check-release-strip: FAIL $bin: --version failed: $out" >&2
          return 1
        fi
        if ! out=$("$bin" --capabilities --json 2>&1) || [ "${out#\{}" = "$out" ]; then
          echo "check-release-strip: FAIL $bin: --capabilities --json failed: $out" >&2
          return 1
        fi
        printf 'ok(--version,--capabilities)\n'
      else
        if ! out=$("$bin" --help 2>&1) || [ -z "$out" ]; then
          echo "check-release-strip: FAIL $bin: --help failed: $out" >&2
          return 1
        fi
        printf 'ok(--help)\n'
      fi
      ;;
    kido-metal-worker|kido-vk-worker|kido-probe|kido-agent*)
      if ! out=$("$bin" --help 2>&1) || [ -z "$out" ]; then
        echo "check-release-strip: FAIL $bin: --help failed: $out" >&2
        return 1
      fi
      printf 'ok(--help)\n'
      ;;
    *)
      if out=$("$bin" --version 2>&1) && [ -n "$out" ]; then
        printf 'ok(--version)\n'
      elif out=$("$bin" --help 2>&1) && [ -n "$out" ]; then
        printf 'ok(--help)\n'
      else
        echo "check-release-strip: FAIL $bin: --version and --help both failed: $out" >&2
        return 1
      fi
      ;;
  esac
  return 0
}

check_binary() {
  local raw_bin="$1"
  local do_exec="$2"
  local otool_bin="$3"
  local readelf_bin="$4"
  local nm_elf_bin="$5"
  local strings_bin="$6"
  local nm_macho_bin="${7:-$nm_elf_bin}"

  local bin=""
  bin=$(normalize_binary_path "$raw_bin")

  if [ ! -f "$bin" ] || [ ! -r "$bin" ]; then
    echo "check-release-strip: FAIL $bin: file does not exist or is not readable" >&2
    return 1
  fi

  local fmt_line=""
  if ! fmt_line=$(detect_binary_format "$bin"); then
    echo "check-release-strip: FAIL $bin: unsupported binary format (expected Mach-O or ELF)" >&2
    return 1
  fi
  local fmt=""
  local arch=""
  read -r fmt arch <<EOF
$fmt_line
EOF

  local failures=0
  if [ "$fmt" = "macho" ]; then
    if [ -z "$otool_bin" ]; then
      echo "check-release-strip: FAIL $bin: otool (or llvm-otool) required to inspect Mach-O binary" >&2
      return 1
    fi
    if [ -z "$nm_macho_bin" ]; then
      echo "check-release-strip: FAIL $bin: nm (or llvm-nm) required to inspect Mach-O binary" >&2
      return 1
    fi
    if ! check_macho_dwarf_and_syms "$bin" "$arch" "$otool_bin" "$nm_macho_bin"; then
      failures=$((failures + 1))
    fi
  elif [ "$fmt" = "elf" ]; then
    if [ -z "$readelf_bin" ]; then
      echo "check-release-strip: FAIL $bin: readelf (or llvm-readelf) required to inspect ELF binary" >&2
      return 1
    fi
    if ! check_elf_dwarf_and_syms "$bin" "$readelf_bin" "$nm_elf_bin"; then
      failures=$((failures + 1))
    fi
  fi

  if ! run_strings_scan "$bin" "$strings_bin"; then
    failures=$((failures + 1))
  fi

  local exec_status="skipped(--no-exec)"
  if [ "$do_exec" -eq 1 ]; then
    if ! exec_status=$(check_exec_smoke "$bin" "$fmt" "$arch"); then
      failures=$((failures + 1))
    fi
  fi

  if [ "$failures" -gt 0 ]; then
    return 1
  fi

  local size_bytes=""
  size_bytes=$(wc -c < "$bin" | tr -d ' ')
  echo "check-release-strip: OK $bin (${fmt}/${arch}, ${size_bytes} bytes, 0 DWARF, 0 leaks, symtab=clean, exec=${exec_status})"
  return 0
}

_SELF_TEST_TMPDIR=""

run_self_test() {
  _SELF_TEST_TMPDIR=$(mktemp -d "${TMPDIR:-/tmp}/check-release-strip-test.XXXXXX")
  trap 'rm -rf "${_SELF_TEST_TMPDIR:-}"' EXIT
  local tmpdir="$_SELF_TEST_TMPDIR"

  local mock_otool="$tmpdir/mock-otool"
  local mock_readelf="$tmpdir/mock-readelf"
  local mock_nm="$tmpdir/mock-nm"
  local mock_strings="$tmpdir/mock-strings"
  local mock_fail="$tmpdir/mock-fail"

  cat >"$mock_otool" <<'EOF'
#!/usr/bin/env bash
target="${@: -1}"
has_arch_all=0
prev=""
for a in "$@"; do
  if [ "$prev" = "-arch" ] && [ "$a" = "all" ]; then
    has_arch_all=1
  fi
  prev="$a"
done
case "$target" in
  *dwarf.macho)
    printf 'Load command 1\n  segname __DWARF\n  sectname __debug_info\n'
    ;;
  *univ-dwarf.macho)
    if [ "$has_arch_all" -eq 1 ]; then
      printf 'Load command 0\n  segname __TEXT\nLoad command 1\n  segname __DWARF\n  sectname __debug_info\n'
    else
      printf 'Load command 0\n  segname __TEXT\n  sectname __text\n'
    fi
    ;;
  *)
    printf 'Load command 0\n  segname __TEXT\n  sectname __text\n'
    ;;
esac
EOF

  cat >"$mock_readelf" <<'EOF'
#!/usr/bin/env bash
target="${@: -1}"
case "$target" in
  *dwarf.elf)
    printf '  [ 1] .text PROGBITS 0000 0000 0010\n  [ 2] .debug_info PROGBITS 0000 0010 0100\n'
    ;;
  *symtab.elf)
    printf '  [ 1] .text PROGBITS 0000 0000 0010\n  [ 2] .symtab SYMTAB 0000 0010 0100\n'
    ;;
  *)
    printf '  [ 1] .text PROGBITS 0000 0000 0010\n  [ 2] .rodata PROGBITS 0000 0010 0040\n'
    ;;
esac
EOF

  cat >"$mock_nm" <<'EOF'
#!/usr/bin/env bash
target="${@: -1}"
has_arch_all=0
prev=""
for a in "$@"; do
  if [ "$prev" = "-arch" ] && [ "$a" = "all" ]; then
    has_arch_all=1
  fi
  prev="$a"
done
case "$target" in
  *local.macho)
    printf '0000000100001000 T _main\n0000000100001040 t _internal_helper\n'
    ;;
  *stab.macho)
    printf '0000000000000000 - 00 0000    SO /src/main.c\n'
    ;;
  *univ-stab.macho)
    if [ "$has_arch_all" -eq 1 ]; then
      printf '0000000000000000 - 00 0000    SO /src/x86_slice.c\n'
    else
      printf '0000000100000000 T __mh_execute_header\n'
    fi
    ;;
  *clean.macho|*univ-clean.macho|*leak.macho|*bad-exec.macho)
    printf '0000000100000000 T __mh_execute_header\n0000000100001000 T _main\n                 U _printf\n0000000005614542 - 00 0000   OPT radr://5614542\n'
    ;;
  *nosym.macho)
    echo "nm: $target: no name list" >&2
    exit 1
    ;;
  *nm-dirty.elf)
    printf '0000000000401000 t helper_fn\n'
    ;;
  *)
    echo "nm: $target: no symbols" >&2
    exit 0
    ;;
esac
EOF

  cat >"$mock_strings" <<'EOF'
#!/usr/bin/env bash
target="${@: -1}"
if [ -f "$target.strings" ]; then
  cat "$target.strings"
else
  printf 'kido release binary\n/src/main.rs\n'
fi
EOF

  cat >"$mock_fail" <<'EOF'
#!/usr/bin/env bash
echo "simulated tool failure" >&2
exit 1
EOF

  chmod +x "$mock_otool" "$mock_readelf" "$mock_nm" "$mock_strings" "$mock_fail"

  # Construct minimal 20-byte ELF (arm64) and Mach-O (arm64) fixtures.
  local f
  for f in clean.elf dwarf.elf symtab.elf nm-dirty.elf leak.elf; do
    printf '\177ELF\002\001\001\000\000\000\000\000\000\000\000\000\002\000\267\000' >"$tmpdir/$f"
  done
  for f in clean.macho nosym.macho dwarf.macho local.macho stab.macho leak.macho; do
    printf '\317\372\355\376\014\000\000\001\000\000\000\000\002\000\000\000\000\000\000\000' >"$tmpdir/$f"
  done
  for f in univ-clean.macho univ-dwarf.macho univ-stab.macho; do
    printf '\312\376\272\276\000\000\000\002\000\000\000\000\000\000\000\000\000\000\000\000' >"$tmpdir/$f"
  done
  printf 'NOTABIN0123456789012' >"$tmpdir/not-a-bin"

  local allow_cases=0
  local reject_cases=0

  # 1. Clean ELF and Mach-O (including universal, empty Go-style symtab, and packed Rust denylist literals) pass with non-writable TMPDIR.
  for f in clean.elf clean.macho univ-clean.macho nosym.macho; do
    TMPDIR="$tmpdir/nonexistent-tmp" check_binary "$tmpdir/$f" 0 "$mock_otool" "$mock_readelf" "$mock_nm" "$mock_strings" >/dev/null
    allow_cases=$((allow_cases + 1))
  done
  printf '%s\n' "/private/etc/home/Users/root/proc/sbin" "/home/root/proc/sbin" >"$tmpdir/leak.elf.strings"
  TMPDIR="$tmpdir/nonexistent-tmp" check_binary "$tmpdir/leak.elf" 0 "$mock_otool" "$mock_readelf" "$mock_nm" "$mock_strings" >/dev/null
  allow_cases=$((allow_cases + 1))

  # 2. DWARF, .symtab, local Mach-O symbols, STAB entries, non-host universal slices, and invalid headers fail closed.
  for f in dwarf.elf symtab.elf nm-dirty.elf dwarf.macho univ-dwarf.macho local.macho stab.macho univ-stab.macho not-a-bin; do
    if TMPDIR="$tmpdir/nonexistent-tmp" check_binary "$tmpdir/$f" 0 "$mock_otool" "$mock_readelf" "$mock_nm" "$mock_strings" >/dev/null 2>&1; then
      echo "check-release-strip: self-test FAILED (expected failure for $f)" >&2
      return 1
    fi
    reject_cases=$((reject_cases + 1))
  done

  # 3. Every forbidden path/marker leak fails closed.
  local leak
  for leak in \
    "/Users/dev/project/src/main.rs" \
    "/home/builder/src/main.rs" \
    "/home/Users/root/proc/sbin/Users/dev/project/src/main.rs" \
    "/build/.cargo/registry/src/crate/lib.rs" \
    "/build/.rustup/toolchains/1.91/lib" \
    "repo-private/src/main.rs" \
    "/workspace/org-private/core/lib.rs"; do
    printf '%s\n' "$leak" >"$tmpdir/leak.elf.strings"
    if TMPDIR="$tmpdir/nonexistent-tmp" check_binary "$tmpdir/leak.elf" 0 "$mock_otool" "$mock_readelf" "$mock_nm" "$mock_strings" >/dev/null 2>&1; then
      echo "check-release-strip: self-test FAILED (expected leak failure for '$leak')" >&2
      return 1
    fi
    reject_cases=$((reject_cases + 1))
  done

  # 4. Failing inspection tools fail closed.
  if check_binary "$tmpdir/clean.elf" 0 "$mock_otool" "$mock_fail" "$mock_nm" "$mock_strings" >/dev/null 2>&1; then
    echo "check-release-strip: self-test FAILED (expected failure when readelf fails)" >&2
    return 1
  fi
  reject_cases=$((reject_cases + 1))

  if check_binary "$tmpdir/clean.macho" 0 "$mock_fail" "$mock_readelf" "$mock_nm" "$mock_strings" >/dev/null 2>&1; then
    echo "check-release-strip: self-test FAILED (expected failure when otool fails)" >&2
    return 1
  fi
  reject_cases=$((reject_cases + 1))

  if check_binary "$tmpdir/clean.elf" 0 "$mock_otool" "$mock_readelf" "$mock_nm" "$mock_fail" >/dev/null 2>&1; then
    echo "check-release-strip: self-test FAILED (expected failure when strings fails)" >&2
    return 1
  fi
  reject_cases=$((reject_cases + 1))

  # 5. Live exec check on real host binary (/bin/echo or fake failing script) when host-compatible.
  local fake_exec_ok="$tmpdir/kido"
  printf '#!/usr/bin/env bash\necho "kido version 0.8.0"\n' >"$fake_exec_ok"
  chmod +x "$fake_exec_ok"
  local host_fmt="elf"
  [ "$(host_os_norm)" = "darwin" ] && host_fmt="macho"
  local host_arch=""
  host_arch=$(host_arch_norm)
  if [ "$host_arch" = "arm64" ] || [ "$host_arch" = "amd64" ]; then
    check_exec_smoke "$fake_exec_ok" "$host_fmt" "$host_arch" >/dev/null
    allow_cases=$((allow_cases + 1))

    local fake_exec_bad="$tmpdir/kido-d"
    printf '#!/usr/bin/env bash\nexit 1\n' >"$fake_exec_bad"
    chmod +x "$fake_exec_bad"
    if check_exec_smoke "$fake_exec_bad" "$host_fmt" "$host_arch" >/dev/null 2>&1; then
      echo "check-release-strip: self-test FAILED (expected exec failure for failing binary)" >&2
      return 1
    fi
    reject_cases=$((reject_cases + 1))

    # Bare relative filename must execute ./kido-d (failing), never a decoy on $PATH.
    mkdir -p "$tmpdir/decoy-path"
    printf '#!/usr/bin/env bash\necho "decoy-from-path"\n' >"$tmpdir/decoy-path/kido-d"
    chmod +x "$tmpdir/decoy-path/kido-d"
    if (cd "$tmpdir" && PATH="$tmpdir/decoy-path:$PATH" check_exec_smoke "kido-d" "$host_fmt" "$host_arch") >/dev/null 2>&1; then
      echo "check-release-strip: self-test FAILED (bare relative name resolved via PATH instead of ./file)" >&2
      return 1
    fi
    reject_cases=$((reject_cases + 1))
  fi

  echo "check-release-strip: self-test PASS (${allow_cases} allow cases, ${reject_cases} reject cases)"
}

main() {
  if [ "$#" -eq 0 ]; then
    usage >&2
    exit 2
  fi

  local do_exec=1
  local bins=()
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --help|-h)
        usage
        exit 0
        ;;
      --self-test)
        run_self_test
        exit 0
        ;;
      --no-exec)
        do_exec=0
        shift
        ;;
      --)
        shift
        while [ "$#" -gt 0 ]; do
          bins+=("$1")
          shift
        done
        ;;
      -*)
        echo "check-release-strip: unknown option: $1" >&2
        usage >&2
        exit 2
        ;;
      *)
        bins+=("$1")
        shift
        ;;
    esac
  done

  if [ "${#bins[@]}" -eq 0 ]; then
    usage >&2
    exit 2
  fi

  local otool_bin=""
  local readelf_bin=""
  local nm_elf_bin=""
  local nm_macho_bin=""
  local strings_bin=""

  if [ -n "${OTOOL:-}" ]; then
    otool_bin=$(resolve_tool "$OTOOL") || exit 1
  else
    otool_bin=$(resolve_tool "" otool llvm-otool /usr/lib/llvm-*/bin/llvm-otool /opt/homebrew/opt/llvm/bin/llvm-otool /usr/local/opt/llvm/bin/llvm-otool || true)
  fi

  if [ -n "${READELF:-}" ]; then
    readelf_bin=$(resolve_tool "$READELF") || exit 1
  else
    readelf_bin=$(resolve_tool "" readelf llvm-readelf greadelf /opt/homebrew/opt/llvm/bin/llvm-readelf /usr/local/opt/llvm/bin/llvm-readelf || true)
  fi

  if [ -n "${NM:-}" ]; then
    nm_elf_bin=$(resolve_tool "$NM") || exit 1
    nm_macho_bin="$nm_elf_bin"
  else
    nm_elf_bin=$(resolve_tool "" nm llvm-nm /opt/homebrew/opt/llvm/bin/llvm-nm /usr/local/opt/llvm/bin/llvm-nm || true)
    if [ "$(host_os_norm)" = "darwin" ]; then
      nm_macho_bin="$nm_elf_bin"
    else
      # On Linux, GNU nm cannot read cross-built Mach-O binaries; prefer llvm-nm.
      nm_macho_bin=$(resolve_tool "" llvm-nm /usr/lib/llvm-*/bin/llvm-nm nm || true)
    fi
  fi

  if [ -n "${STRINGS:-}" ]; then
    strings_bin=$(resolve_tool "$STRINGS") || exit 1
  else
    strings_bin=$(resolve_tool "" strings llvm-strings || true)
  fi
  if [ -z "$strings_bin" ]; then
    echo "check-release-strip: FAIL: strings (or llvm-strings) not found in PATH" >&2
    exit 1
  fi

  local rc=0
  local bin
  for bin in "${bins[@]}"; do
    if ! check_binary "$bin" "$do_exec" "$otool_bin" "$readelf_bin" "$nm_elf_bin" "$strings_bin" "$nm_macho_bin"; then
      rc=1
    fi
  done
  exit "$rc"
}

main "$@"
