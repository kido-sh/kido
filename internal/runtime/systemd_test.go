package runtime

import (
	"path/filepath"
	"slices"
	"testing"
)

func TestSlotDaemonSocketPathEnvOverride(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")

	t.Setenv("KIDO_DAEMON_SOCKET", "")
	wantDefault := filepath.Join(home, "kido-d.sock")
	if len(wantDefault) < 100 {
		if got := SlotDaemonSocketPath(home); got != wantDefault {
			t.Fatalf("default socket = %q, want %q", got, wantDefault)
		}
	}

	t.Setenv("KIDO_DAEMON_SOCKET", "/run/kido/kido-d.sock")
	if got := SlotDaemonSocketPath(home); got != "/run/kido/kido-d.sock" {
		t.Fatalf("override socket = %q, want /run/kido/kido-d.sock", got)
	}

	// Relative paths, root "/", ASCII control characters, and overlong sun_path values are ignored fail-closed.
	overlong := "/run/kido/" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.sock"
	for _, bad := range []string{
		"relative/kido-d.sock",
		"/",
		"///",
		"/run/kido/bad\nsock",
		"/run/kido/bad\rsock",
		"/run/kido/bad\tsock",
		"/run/kido/bad\x1bsock",
		"/run/kido/bad\x7fsock",
		overlong,
	} {
		t.Setenv("KIDO_DAEMON_SOCKET", bad)
		got := SlotDaemonSocketPath(home)
		if got == bad || got == "/" {
			t.Fatalf("SlotDaemonSocketPath accepted invalid override %q -> %q", bad, got)
		}
	}
}

func TestSanitizeDaemonEnvStripsSystemdAndPolicyVars(t *testing.T) {
	in := []string{
		"PATH=/usr/local/bin:/usr/bin",
		"KIDO_HOME=/var/lib/kido",
		"KIDO_NET_EGRESS=public-only",
		"KIDO_ISOLATION=strict",
		"NOTIFY_SOCKET=/run/systemd/notify",
		"LISTEN_PID=1234",
		"LISTEN_FDS=1",
		"LISTEN_FDNAMES=kido-d.sock",
	}
	got := sanitizeDaemonEnv(in)
	for _, stripped := range []string{
		"KIDO_NET_EGRESS=public-only",
		"KIDO_ISOLATION=strict",
		"NOTIFY_SOCKET=/run/systemd/notify",
		"LISTEN_PID=1234",
		"LISTEN_FDS=1",
		"LISTEN_FDNAMES=kido-d.sock",
	} {
		if slices.Contains(got, stripped) {
			t.Fatalf("sanitizeDaemonEnv leaked %q in %v", stripped, got)
		}
	}
	for _, kept := range []string{"PATH=/usr/local/bin:/usr/bin", "KIDO_HOME=/var/lib/kido"} {
		if !slices.Contains(got, kept) {
			t.Fatalf("sanitizeDaemonEnv dropped %q from %v", kept, got)
		}
	}
}
