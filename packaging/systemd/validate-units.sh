#!/bin/sh
# Validate packaging/systemd unit syntax, hardening invariants, and systemd-analyze verify.
set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
SERVICE="$SCRIPT_DIR/kido-d.service"
SOCKET="$SCRIPT_DIR/kido-d.socket"
SLICE="$SCRIPT_DIR/kido-vms.slice"

fail() {
    printf 'FAIL: %s\n' "$1" >&2
    exit 1
}

require_line() {
    file="$1"
    pattern="$2"
    desc="$3"
    if ! grep -Eq "$pattern" "$file"; then
        fail "$file missing required directive: $desc ($pattern)"
    fi
}

forbid_line() {
    file="$1"
    pattern="$2"
    desc="$3"
    if grep -Eq "$pattern" "$file"; then
        fail "$file contains forbidden directive: $desc ($pattern)"
    fi
}

[ -f "$SERVICE" ] || fail "missing $SERVICE"
[ -f "$SOCKET" ] || fail "missing $SOCKET"
[ -f "$SLICE" ] || fail "missing $SLICE"

# 1. Verify required sections and directives in kido-d.service.
require_line "$SERVICE" '^\[Unit\]$' '[Unit] section'
require_line "$SERVICE" '^\[Service\]$' '[Service] section'
require_line "$SERVICE" '^\[Install\]$' '[Install] section'
require_line "$SERVICE" '^Type=notify$' 'Type=notify'
require_line "$SERVICE" '^Slice=kido-vms\.slice$' 'Slice=kido-vms.slice'
require_line "$SERVICE" '^Delegate=yes$' 'Delegate=yes'
require_line "$SERVICE" '^User=kido$' 'User=kido'
require_line "$SERVICE" '^Group=kvm$' 'Group=kvm'
require_line "$SERVICE" '^SupplementaryGroups=render$' 'SupplementaryGroups=render'
require_line "$SERVICE" '^RuntimeDirectory=kido$' 'RuntimeDirectory=kido'
require_line "$SERVICE" '^RuntimeDirectoryPreserve=yes$' 'RuntimeDirectoryPreserve=yes'
require_line "$SERVICE" '^StateDirectory=kido$' 'StateDirectory=kido'
require_line "$SERVICE" '^StateDirectoryMode=0700$' 'StateDirectoryMode=0700'
require_line "$SERVICE" '^Environment=XDG_CACHE_HOME=/var/cache/kido$' 'XDG_CACHE_HOME=/var/cache/kido'
require_line "$SERVICE" '^LimitNOFILE=1048576$' 'LimitNOFILE=1048576'
require_line "$SERVICE" '^LimitMEMLOCK=infinity$' 'LimitMEMLOCK=infinity'
require_line "$SERVICE" '^LimitCORE=0$' 'LimitCORE=0'
require_line "$SERVICE" '^TasksMax=infinity$' 'TasksMax=infinity'
require_line "$SERVICE" '^Restart=on-failure$' 'Restart=on-failure'
require_line "$SERVICE" '^KillMode=process$' 'KillMode=process'
require_line "$SERVICE" '^NoNewPrivileges=yes$' 'NoNewPrivileges=yes'
require_line "$SERVICE" '^CapabilityBoundingSet=$' 'empty CapabilityBoundingSet'
require_line "$SERVICE" '^AmbientCapabilities=$' 'empty AmbientCapabilities'
require_line "$SERVICE" '^ProtectSystem=strict$' 'ProtectSystem=strict'
require_line "$SERVICE" '^DevicePolicy=closed$' 'DevicePolicy=closed'
require_line "$SERVICE" '^DeviceAllow=/dev/kvm rw$' 'DeviceAllow=/dev/kvm rw'
require_line "$SERVICE" '^DeviceAllow=char-drm rw$' 'DeviceAllow=char-drm rw'
require_line "$SERVICE" '^UMask=0077$' 'UMask=0077'
forbid_line "$SERVICE" '^PrivateDevices=yes$' 'PrivateDevices=yes blocks /dev/kvm'
forbid_line "$SERVICE" '^ProtectControlGroups=yes$' 'ProtectControlGroups=yes conflicts with Delegate=yes'
forbid_line "$SERVICE" '^KillMode=(control-group|mixed)$' 'KillMode must not SIGKILL live tenant microVMs on daemon restart'

# 1b. Verify required sections and accounting directives in kido-vms.slice.
require_line "$SLICE" '^\[Unit\]$' '[Unit] section'
require_line "$SLICE" '^\[Slice\]$' '[Slice] section'
require_line "$SLICE" '^CPUAccounting=yes$' 'CPUAccounting=yes'
require_line "$SLICE" '^MemoryAccounting=yes$' 'MemoryAccounting=yes'
require_line "$SLICE" '^IOAccounting=yes$' 'IOAccounting=yes'
require_line "$SLICE" '^TasksAccounting=yes$' 'TasksAccounting=yes'

# 2. Verify required sections and directives in kido-d.socket.
require_line "$SOCKET" '^\[Unit\]$' '[Unit] section'
require_line "$SOCKET" '^\[Socket\]$' '[Socket] section'
require_line "$SOCKET" '^\[Install\]$' '[Install] section'
require_line "$SOCKET" '^ListenStream=/run/kido/kido-d\.sock$' 'ListenStream=/run/kido/kido-d.sock'
require_line "$SOCKET" '^SocketUser=kido$' 'SocketUser=kido'
require_line "$SOCKET" '^SocketGroup=kvm$' 'SocketGroup=kvm'
require_line "$SOCKET" '^SocketMode=0600$' 'SocketMode=0600'
require_line "$SOCKET" '^DirectoryMode=0700$' 'DirectoryMode=0700'
require_line "$SOCKET" '^Accept=no$' 'Accept=no'
require_line "$SOCKET" '^RemoveOnStop=yes$' 'RemoveOnStop=yes'
require_line "$SOCKET" '^Service=kido-d\.service$' 'Service=kido-d.service'

# 3. Verify ExecStart socket path matches ListenStream.
svc_sock=$(sed -n 's/^ExecStart=.*--socket \([^ ]*\).*/\1/p' "$SERVICE")
sck_sock=$(sed -n 's/^ListenStream=//p' "$SOCKET")
[ -n "$svc_sock" ] || fail "could not parse --socket from $SERVICE"
[ "$svc_sock" = "$sck_sock" ] || fail "socket mismatch: service=$svc_sock socket=$sck_sock"

# 4. Run systemd-analyze verify in an isolated staging root when available (zero host mutation).
if command -v systemd-analyze >/dev/null 2>&1; then
    stage=$(mktemp -d "${TMPDIR:-/tmp}/kido-systemd-verify.XXXXXX")
    cleanup_stage() { rm -rf "$stage"; }
    trap cleanup_stage EXIT
    trap 'cleanup_stage; exit 129' HUP
    trap 'cleanup_stage; exit 130' INT
    trap 'cleanup_stage; exit 143' TERM
    mkdir -p "$stage/etc/systemd/system" "$stage/usr/local/bin" "$stage/usr/lib/systemd/system"
    for tgt in sysinit.target basic.target network.target multi-user.target sockets.target shutdown.target slices.target; do
        printf '[Unit]\nDescription=%s\n' "$tgt" > "$stage/usr/lib/systemd/system/$tgt"
    done
    for slc in -.slice system.slice; do
        printf '[Unit]\nDescription=%s\n' "$slc" > "$stage/usr/lib/systemd/system/$slc"
    done
    cp "$SLICE" "$stage/etc/systemd/system/kido-vms.slice"
    cp "$SERVICE" "$stage/etc/systemd/system/kido-d.service"
    cp "$SOCKET" "$stage/etc/systemd/system/kido-d.socket"
    # Provide an executable placeholder for offline ExecStart path verification.
    printf '#!/bin/sh\nexit 0\n' > "$stage/usr/local/bin/kido-d"
    chmod 0755 "$stage/usr/local/bin/kido-d"

    out=$(systemd-analyze --root="$stage" --man=no verify \
        kido-vms.slice kido-d.socket kido-d.service 2>&1) || {
        printf '%s\n' "$out" >&2
        fail "systemd-analyze verify returned non-zero"
    }
    if [ -n "$out" ]; then
        printf '%s\n' "$out" >&2
        fail "systemd-analyze verify emitted warnings"
    fi
    printf 'PASS: systemd-analyze verify (0 warnings)\n'
else
    printf 'PASS: static unit validation (systemd-analyze not installed on host)\n'
fi
