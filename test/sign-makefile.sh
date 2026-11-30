#!/bin/sh
# Self-contained test for Makefile macOS code signing tiers, Makefile.local,
# atomic sign-and-replace, failure cleanup, and sign-status.
set -eu

REPO_ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d "${TMPDIR:-/tmp}/kido-sign-makefile-test.XXXXXX")
trap 'rm -rf "$WORK"' EXIT HUP INT TERM

inode_of() {
	if stat -f '%i' "$1" >/dev/null 2>&1; then
		stat -f '%i' "$1"
	else
		stat -c '%i' "$1"
	fi
}

fail() {
	echo "FAIL: $*" >&2
	exit 1
}

assert_contains() {
	file="$1"
	needle="$2"
	if ! grep -F -- "$needle" "$file" >/dev/null 2>&1; then
		echo "--- $file ---" >&2
		cat "$file" >&2
		fail "expected '$needle' in $file"
	fi
}

assert_not_contains() {
	file="$1"
	needle="$2"
	if grep -F -- "$needle" "$file" >/dev/null 2>&1; then
		echo "--- $file ---" >&2
		cat "$file" >&2
		fail "did not expect '$needle' in $file"
	fi
}

# Prepare an isolated copy of Makefile and entitlements so the real checkout is never touched.
cp "$REPO_ROOT/Makefile" "$WORK/Makefile"
mkdir -p "$WORK/packaging/entitlements" "$WORK/out"
cp "$REPO_ROOT/packaging/entitlements/kido-vmm.entitlements" "$WORK/packaging/entitlements/"

MOCK="$WORK/mock-codesign"
LOG="$WORK/codesign.log"
cat > "$MOCK" <<'EOF'
#!/bin/sh
set -eu
log="${MOCK_LOG:?}"
if [ "${1:-}" = "-dvv" ]; then
	echo "Executable=$2" >&2
	echo "Identifier=sh.kido.$(basename "$2")" >&2
	echo "CodeDirectory v=20400 size=100 flags=0x0(none) hashes=1+2 location=embedded" >&2
	echo "Authority=Apple Development: Example Dev (TEAMID1234)" >&2
	echo "TeamIdentifier=TEAMID1234" >&2
	exit 0
fi
printf 'ARGS:' >> "$log"
for arg in "$@"; do
	printf ' [%s]' "$arg" >> "$log"
done
printf '\n' >> "$log"
if [ "${MOCK_FAIL_VERIFY:-0}" = "1" ] && [ "${1:-}" = "--verify" ]; then
	exit 1
fi
if [ -n "${MOCK_FAIL_MATCH:-}" ]; then
	for arg in "$@"; do
		case "$arg" in
			*"$MOCK_FAIL_MATCH"*) exit 1 ;;
		esac
	done
fi
exit 0
EOF
chmod +x "$MOCK"

reset_bins() {
	rm -rf "$WORK/out"
	mkdir -p "$WORK/out"
	printf 'kido-bin\n' > "$WORK/out/kido"
	printf 'kido-agent-bin\n' > "$WORK/out/kido-agent"
	printf 'kido-vmm-bin\n' > "$WORK/out/kido-vmm"
	chmod 0755 "$WORK/out/kido" "$WORK/out/kido-agent" "$WORK/out/kido-vmm"
	: > "$LOG"
}

run_make() {
	env -u DEVELOPER_ID -u SIGN_IDENTITY -u SIGN_ID_PREFIX \
		MOCK_LOG="$LOG" \
		make -C "$WORK" TARGET_OS=darwin OUT="$WORK/out" BUILD_TARGETS= CODESIGN="$MOCK" "$@"
}

# 1. Default ad-hoc fallback + atomic inode replacement + entitlements on kido-vmm only.
reset_bins
ino_before=$(inode_of "$WORK/out/kido-vmm")
run_make sign >/dev/null
ino_after=$(inode_of "$WORK/out/kido-vmm")
[ "$ino_before" != "$ino_after" ] || fail "expected atomic replace to change inode"
set -- "$WORK"/out/*.sign.tmp*
[ ! -e "$1" ] || fail "leftover temp file: $1"
assert_contains "$LOG" "[--force] [--identifier] [sh.kido.kido] [--sign] [-]"
assert_contains "$LOG" "[--force] [--identifier] [sh.kido.kido-agent] [--sign] [-]"
assert_contains "$LOG" "[--force] [--identifier] [sh.kido.kido-vmm] [--entitlements] [packaging/entitlements/kido-vmm.entitlements] [--sign] [-]"
assert_contains "$LOG" "[--verify] [--strict] [$WORK/out/kido-vmm.sign.tmp."
assert_not_contains "$LOG" "[--options]"
assert_not_contains "$LOG" "[--timestamp]"

status_out="$WORK/status.txt"
run_make sign-status > "$status_out"
assert_contains "$status_out" "mode:     ad-hoc"
assert_contains "$status_out" "config:   Makefile.local (not present)"
assert_contains "$status_out" "hint:     set SIGN_IDENTITY"

# 2. Local dev: SIGN_IDENTITY (local dev cert, NO hardened runtime / timestamp).
reset_bins
run_make sign SIGN_IDENTITY="Apple Development: Example Dev (TEAMID1234)" >/dev/null
assert_contains "$LOG" "[--sign] [Apple Development: Example Dev (TEAMID1234)]"
assert_not_contains "$LOG" "[--options]"
assert_not_contains "$LOG" "[--timestamp]"
run_make sign-status SIGN_IDENTITY="Apple Development: Example Dev (TEAMID1234)" > "$status_out"
assert_contains "$status_out" "mode:     local-dev"
assert_contains "$status_out" "identity: Apple Development: Example Dev (TEAMID1234)"
assert_not_contains "$status_out" "hint:     set SIGN_IDENTITY"

# 3. Release: DEVELOPER_ID wins over SIGN_IDENTITY (hardened runtime + timestamp).
reset_bins
run_make sign \
	DEVELOPER_ID="Developer ID Application: Example Corp (TEAMID5678)" \
	SIGN_IDENTITY="Apple Development: Example Dev (TEAMID1234)" >/dev/null
assert_contains "$LOG" "[--sign] [Developer ID Application: Example Corp (TEAMID5678)] [--options] [runtime] [--timestamp]"
assert_not_contains "$LOG" "Apple Development: Example Dev (TEAMID1234)"
run_make sign-status \
	DEVELOPER_ID="Developer ID Application: Example Corp (TEAMID5678)" \
	SIGN_IDENTITY="Apple Development: Example Dev (TEAMID1234)" > "$status_out"
assert_contains "$status_out" "mode:     release"
assert_contains "$status_out" "DEVELOPER_ID takes precedence over SIGN_IDENTITY"

# 4. Makefile.local auto-include, env override, CLI reset to ad-hoc, and SIGN_ID_PREFIX.
cat > "$WORK/Makefile.local" <<'EOF'
SIGN_IDENTITY ?= Apple Development: Local File (LOCAL12345)
EOF

reset_bins
run_make sign >/dev/null
assert_contains "$LOG" "[--sign] [Apple Development: Local File (LOCAL12345)]"
run_make sign-status > "$status_out"
assert_contains "$status_out" "config:   Makefile.local (loaded)"
assert_contains "$status_out" "identity: Apple Development: Local File (LOCAL12345)"

reset_bins
env -u DEVELOPER_ID -u SIGN_ID_PREFIX \
	SIGN_IDENTITY="Apple Development: Env Override (ENV1234567)" \
	MOCK_LOG="$LOG" \
	make -C "$WORK" TARGET_OS=darwin OUT="$WORK/out" BUILD_TARGETS= CODESIGN="$MOCK" sign >/dev/null
assert_contains "$LOG" "[--sign] [Apple Development: Env Override (ENV1234567)]"

reset_bins
run_make sign SIGN_IDENTITY= SIGN_ID_PREFIX=org.example. >/dev/null
assert_contains "$LOG" "[--identifier] [org.example.kido-vmm]"
assert_contains "$LOG" "[--sign] [-]"

rm -f "$WORK/Makefile.local"

# 5. Failure rollback and trap cleanup (both codesign failure and --verify failure).
reset_bins
ino_before=$(inode_of "$WORK/out/kido-vmm")
if MOCK_FAIL_MATCH="kido-vmm" run_make sign >/dev/null 2>&1; then
	fail "expected make sign to fail when codesign fails on kido-vmm"
fi
ino_after=$(inode_of "$WORK/out/kido-vmm")
[ "$ino_before" = "$ino_after" ] || fail "failed codesign must not replace original binary"
[ "$(cat "$WORK/out/kido-vmm")" = "kido-vmm-bin" ] || fail "original binary content changed"
set -- "$WORK"/out/*.sign.tmp*
[ ! -e "$1" ] || fail "leftover temp file after codesign failure: $1"

reset_bins
ino_before=$(inode_of "$WORK/out/kido")
if MOCK_FAIL_VERIFY=1 run_make sign >/dev/null 2>&1; then
	fail "expected make sign to fail when codesign --verify fails"
fi
ino_after=$(inode_of "$WORK/out/kido")
[ "$ino_before" = "$ino_after" ] || fail "failed verify must not replace original binary"
set -- "$WORK"/out/*.sign.tmp*
[ ! -e "$1" ] || fail "leftover temp file after verify failure: $1"

# 6. Non-darwin sign-status exits 0 cleanly.
env -u DEVELOPER_ID -u SIGN_IDENTITY -u SIGN_ID_PREFIX \
	make -C "$WORK" TARGET_OS=linux TARGET_ARCH=arm64 sign-status > "$status_out" 2>&1
assert_contains "$status_out" "codesign is macOS-only"

echo "PASS: all Makefile signing tier, Makefile.local, atomic replace, cleanup, and sign-status tests passed"
