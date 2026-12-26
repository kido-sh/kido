package runtime

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"
	"testing"

	"github.com/kido-sh/kido/internal/engine"
)

func TestNetEgressSpecValidationAndResolution(t *testing.T) {
	t.Setenv("KIDO_NET_EGRESS", "")
	t.Setenv("KIDO_ISOLATION", "")

	valid := []struct {
		spec string
		mode string
	}{
		{"standard", egressModeStandard},
		{"public-only", egressModePublicOnly},
		{"public-only,allow=10.50.0.0/16,internal=198.51.100.0/24,dns=10.50.0.53,max-conns=64,max-conn-rate=20,max-conn-burst=5", egressModePublicOnly},
		{"standard,internal=203.0.113.0/24", egressModeStandard},
		{"allowlist,allow=1.1.1.1/32,dns=1.1.1.1", egressModeAllowlist},
		{"allowlist,allow=::ffff:10.1.2.0/120,dns=10.1.2.53", egressModeAllowlist},
		{"none", egressModeNone},
		{"none,internal=198.51.100.0/24", egressModeNone},
		// Deduplicated dns= overrides match Rust/C parser semantics.
		{"public-only" + strings.Repeat(",dns=1.1.1.1", 20), egressModePublicOnly},
	}
	for _, tc := range valid {
		got, err := NormalizeNetEgress(tc.spec)
		if err != nil {
			t.Fatalf("NormalizeNetEgress(%q) err = %v", tc.spec, err)
		}
		if got != tc.spec {
			t.Fatalf("NormalizeNetEgress(%q) = %q", tc.spec, got)
		}
		if mode := NetEgressMode(got); mode != tc.mode {
			t.Fatalf("NetEgressMode(%q) = %q, want %q", got, mode, tc.mode)
		}
	}

	invalid := []string{
		"bogus",
		"public-only,",
		"public-only,allow=10.0.0.1/33",
		"public-only,internal=10.0.0.1/33",
		"public-only,internal=",
		"public-only,dns=127.0.0.1",
		"public-only,dns=192.168.1.1",
		"allowlist,allow=93.184.216.34/32,dns=1.1.1.1",
		"none,allow=1.1.1.1/32",
		"public-only,max-conns=-1",
		"public-only\nstandard",
		"public-only,\u00a0allow=1.1.1.1/32",
	}
	for _, bad := range invalid {
		if _, err := NormalizeNetEgress(bad); err == nil {
			t.Fatalf("NormalizeNetEgress(%q) succeeded, want error", bad)
		}
	}

	// Backend-aware validation catches VZ and Rust VMM limits upfront.
	if err := ValidateNetEgressForBackend("public-only,max-conns=64", backendVZ); err == nil {
		t.Fatal("ValidateNetEgressForBackend(vz, max-conns=64) succeeded, want error")
	}
	if err := ValidateNetEgressForBackend("public-only,internal=198.51.100.0/24", backendVZ); err == nil {
		t.Fatal("ValidateNetEgressForBackend(vz, internal=...) succeeded, want error")
	}
	if err := ValidateNetEgressForBackend("public-only,internal=198.51.100.0/24", backendKVM); err != nil {
		t.Fatalf("ValidateNetEgressForBackend(kvm, internal=...) err = %v", err)
	}
	if err := ValidateNetEgressForBackend("public-only,max-conns=64", backendHVF); err != nil {
		t.Fatalf("ValidateNetEgressForBackend(hvf, max-conns=64) err = %v", err)
	}
	var tooManyAllow strings.Builder
	tooManyAllow.WriteString("allowlist")
	for i := 0; i < maxVZEgressAllowCIDRs+1; i++ {
		fmt.Fprintf(&tooManyAllow, ",allow=203.0.113.%d/32", i)
	}
	if err := ValidateNetEgressForBackend(tooManyAllow.String(), backendVZ); err == nil {
		t.Fatal("ValidateNetEgressForBackend(vz, 65 CIDRs) succeeded, want error")
	}
	if err := ValidateNetEgressForBackend("public-only,allow=10.0.2.0/24,dns=10.0.2.3", backendKVM); err == nil {
		t.Fatal("ValidateNetEgressForBackend(kvm, dns=10.0.2.3) succeeded, want error")
	}

	// Upgrading a standard snapshot with explicit standard egress to strict must clear
	// inherited standard so strict defaults to public-only.
	got, err := ResolveNetEgress("", "standard", IsolationStandard, IsolationStrict, "")
	if err != nil || got != "" {
		t.Fatalf("ResolveNetEgress(upgrade to strict) = (%q, %v), want (\"\", nil)", got, err)
	}

	// Explicit override under strict is preserved.
	got, err = ResolveNetEgress("public-only,allow=10.20.0.0/16", "", IsolationStrict, IsolationStrict, "")
	if err != nil || got != "public-only,allow=10.20.0.0/16" {
		t.Fatalf("ResolveNetEgress(explicit strict override) = (%q, %v)", got, err)
	}

	// Explicit non-none egress conflicts with --network none; inherited "none" is preserved.
	if _, err := ResolveNetEgress("public-only", "", IsolationStandard, IsolationStandard, NetworkNone); err == nil {
		t.Fatal("ResolveNetEgress(public-only + network=none) unexpectedly succeeded")
	}
	got, err = ResolveNetEgress("", "public-only", IsolationStandard, IsolationStandard, NetworkNone)
	if err != nil || got != "" {
		t.Fatalf("ResolveNetEgress(inherited public-only + network=none) = (%q, %v), want (\"\", nil)", got, err)
	}
	got, err = ResolveNetEgress("", "none", IsolationStandard, IsolationStandard, NetworkNone)
	if err != nil || got != "none" {
		t.Fatalf("ResolveNetEgress(inherited none + network=none) = (%q, %v), want (\"none\", nil)", got, err)
	}

	// Rollback from standard container (NetEgress=standard) to strict target drops inherited standard
	// so the strict snapshot's egress policy (or strict default public-only) applies.
	stdOld := &Info{Isolation: IsolationStandard, NetEgress: "standard"}
	if rb := resolveRollbackNetEgress(stdOld, IsolationStrict, ""); rb != "" {
		t.Fatalf("resolveRollbackNetEgress(std->strict) = %q, want empty", rb)
	}
	if rb := resolveRollbackNetEgress(&Info{Isolation: IsolationStandard, Network: NetworkNone, NetEgress: "none"}, IsolationStandard, ""); rb != "none" {
		t.Fatalf("resolveRollbackNetEgress(network=none, none) = %q, want none", rb)
	}
}

func TestNetEgressPropagationVZDNSAndStrictDaemonEnforcement(t *testing.T) {
	t.Setenv("KIDO_NET_EGRESS", "")
	t.Setenv("KIDO_ISOLATION", "")

	strictInfo := &Info{
		ID:        "0123456789ab",
		Name:      "strict-vm",
		CPUs:      2,
		MemoryMB:  512,
		Isolation: IsolationStrict,
		NetEgress: "public-only,allow=10.50.0.0/16",
	}
	bootArgs := rustVMMBootArgs(strictInfo, "/tmp/img", "02:dc:72:01:02:03", 12345, nil, nil, false, nil)
	idx := slices.Index(bootArgs, "--net-egress")
	if idx < 0 || idx+1 >= len(bootArgs) || bootArgs[idx+1] != strictInfo.NetEgress {
		t.Fatalf("rustVMMBootArgs missing --net-egress: %v", bootArgs)
	}
	isoIdx := slices.Index(bootArgs, "--isolation")
	if isoIdx < 0 || isoIdx+1 >= len(bootArgs) || bootArgs[isoIdx+1] != IsolationStrict {
		t.Fatalf("rustVMMBootArgs missing --isolation strict: %v", bootArgs)
	}

	restoreArgs := rustVMMRestoreArgs(strictInfo, "/tmp/snap", "02:dc:72:01:02:03", 12345, nil, nil, false, nil, 3)
	rIdx := slices.Index(restoreArgs, "--net-egress")
	if rIdx < 0 || rIdx+1 >= len(restoreArgs) || restoreArgs[rIdx+1] != strictInfo.NetEgress {
		t.Fatalf("rustVMMRestoreArgs missing --net-egress: %v", restoreArgs)
	}

	// VZ defaults strict isolation to public-only and forces --net-proxy even with shares.
	vzStrict := &Info{Isolation: IsolationStrict}
	if got := ResolveVZNetEgress(vzStrict); got != egressModePublicOnly {
		t.Fatalf("ResolveVZNetEgress(strict) = %q, want %q", got, egressModePublicOnly)
	}
	if !VZNeedsNetProxy(vzStrict, 2, 1) {
		t.Fatal("VZNeedsNetProxy(strict with shares) = false, want true")
	}
	if dns := ResolveVZGuestDNS(vzStrict, "192.168.64.1"); dns != defaultPublicDNSV4 {
		t.Fatalf("ResolveVZGuestDNS(strict) = %q, want %q", dns, defaultPublicDNSV4)
	}
	vzCustomDNS := &Info{NetEgress: "allowlist,allow=8.8.8.8/32,dns=8.8.8.8"}
	if dns := ResolveVZGuestDNS(vzCustomDNS, "192.168.64.1"); dns != "8.8.8.8" {
		t.Fatalf("ResolveVZGuestDNS(allowlist+dns) = %q, want 8.8.8.8", dns)
	}
	vzAllowNoDNS := &Info{NetEgress: "allowlist,allow=93.184.216.34/32"}
	if dns := ResolveVZGuestDNS(vzAllowNoDNS, "192.168.64.1"); dns != "" {
		t.Fatalf("ResolveVZGuestDNS(allowlist no dns) = %q, want empty", dns)
	}
	bootNoDNS := guestBootArgs(GuestOSLinux, "hvc0", "11223344-5566-4788-99aa-bbccddeeff01", "192.168.64.20", "192.168.64.1", "", "255.255.255.0", 1760000000, nil)
	if strings.Contains(bootNoDNS, "kido_dns=") {
		t.Fatalf("guestBootArgs emitted empty kido_dns=: %s", bootNoDNS)
	}

	// VZ --network none unconditionally resolves to "none" even when KIDO_NET_EGRESS=standard is set.
	t.Setenv("KIDO_NET_EGRESS", "standard")
	vzNone := &Info{Isolation: IsolationStrict, Network: NetworkNone}
	if got := ResolveVZNetEgress(vzNone); got != egressModeNone {
		t.Fatalf("ResolveVZNetEgress(network=none with KIDO_NET_EGRESS=standard) = %q, want none", got)
	}
	if !VZNeedsNetProxy(&Info{Network: NetworkNone}, 1, 0) {
		t.Fatal("VZNeedsNetProxy(network=none with shares) = false, want true")
	}
	t.Setenv("KIDO_NET_EGRESS", "")

	// KIDO_ISOLATION=strict escalates effectiveVZIsolation for GPU cache isolation.
	t.Setenv("KIDO_ISOLATION", "strict")
	if got := effectiveVZIsolation(&Info{Isolation: IsolationStandard}); got != IsolationStrict {
		t.Fatalf("effectiveVZIsolation(KIDO_ISOLATION=strict) = %q, want strict", got)
	}
	t.Setenv("KIDO_ISOLATION", "")

	// sanitizeDaemonEnv strips per-caller policy variables without dropping KIDO_HOME or PATH.
	sanitized := sanitizeDaemonEnv([]string{"PATH=/usr/bin", "KIDO_NET_EGRESS=public-only", "KIDO_ISOLATION=strict", "HOME=/tmp"})
	if slices.Contains(sanitized, "KIDO_NET_EGRESS=public-only") || slices.Contains(sanitized, "KIDO_ISOLATION=strict") {
		t.Fatalf("sanitizeDaemonEnv leaked policy vars: %v", sanitized)
	}
	if !slices.Contains(sanitized, "PATH=/usr/bin") || !slices.Contains(sanitized, "HOME=/tmp") {
		t.Fatalf("sanitizeDaemonEnv dropped unrelated env vars: %v", sanitized)
	}

	// Slot claim payload serializes net_egress cleanly.
	payload, err := formatSlotClaimPayload(SlotClaimRPC{
		WorkDir:   "/tmp/work",
		DiskMode:  DiskModeEphemeral,
		DiskBase:  "/tmp/base.img",
		Isolation: IsolationStrict,
		NetEgress: "allowlist,allow=1.1.1.1/32",
	}, false, "")
	if err != nil {
		t.Fatalf("formatSlotClaimPayload: %v", err)
	}
	if !strings.Contains(payload, "net_egress=allowlist,allow=1.1.1.1/32\n") {
		t.Fatalf("slot claim payload missing net_egress line:\n%s", payload)
	}

	// Strict kido-d rejects standard egress downgrade even when inherited or NoDaemon=true.
	home := privateTempDir(t)
	d := &SlotPoolDaemon{
		cfg:   SlotPoolConfig{Home: home, Isolation: IsolationStrict},
		cache: NewSnapshotPoolCache(4),
	}
	if _, err := d.enforceDaemonNetEgress("standard", false); !errors.Is(err, ErrStrictIsolationRequired) {
		t.Fatalf("strict daemon allowed standard egress downgrade: err=%v", err)
	}
	if _, err := d.enforceDaemonNetEgress("public-only", true); err == nil {
		t.Fatal("daemon allowed public-only egress with restrict=true")
	}
	if got, err := d.enforceDaemonNetEgress("public-only,allow=10.50.0.0/16", false); err != nil || got != "public-only,allow=10.50.0.0/16" {
		t.Fatalf("strict daemon rejected valid public-only override: (%q, %v)", got, err)
	}
	drt, err := d.daemonRuntime()
	if err != nil {
		t.Fatalf("daemonRuntime: %v", err)
	}
	if !drt.enforceStrictIsolation {
		t.Fatal("strict daemonRuntime did not set enforceStrictIsolation")
	}
	snapDir := filepath.Join(home, "snapshots", "strict-std-egress")
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	snapBackend := backendHVF
	if goruntime.GOOS == "linux" {
		snapBackend = backendKVM
	}
	snap := &Snapshot{
		Name:      "strict-std-egress",
		Backend:   snapBackend,
		Arch:      goruntime.GOARCH,
		Isolation: IsolationStrict,
		NetEgress: "standard",
	}
	if _, err := drt.forkFromSnapshot(context.Background(), snap, snapDir, false, ForkOptions{NoDaemon: true}); !errors.Is(err, ErrStrictIsolationRequired) {
		t.Fatalf("strict daemonRuntime allowed inherited standard egress fork with NoDaemon=true: err=%v", err)
	}

	// QEMU backend fails closed on --net-egress, KIDO_NET_EGRESS, and --isolation=strict with outbound net.
	rt, err := New(privateTempDir(t))
	if err != nil {
		t.Fatal(err)
	}
	rt.Backend = backendQEMU
	rt.BackendExplicit = true
	imgDir := filepath.Join(rt.Home, "images", "darwin", "latest")
	if err := os.MkdirAll(imgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(imgDir, "image.json"), []byte(`{"name":"darwin","tag":"latest","os":"darwin","arch":"arm64","rootUUID":"11223344-5566-4788-99aa-bbccddeeff01"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.prepare(context.Background(), engine.CreateOptions{
		Image:     "darwin:latest",
		NetEgress: "public-only",
	}); err == nil || !strings.Contains(err.Error(), "qemu backend") {
		t.Fatalf("prepare(qemu + --net-egress) err = %v, want qemu backend rejection", err)
	}
	if _, err := rt.prepare(context.Background(), engine.CreateOptions{
		Image:     "darwin:latest",
		Isolation: IsolationStrict,
	}); err == nil || !strings.Contains(err.Error(), "qemu backend") {
		t.Fatalf("prepare(qemu + --isolation=strict outbound) err = %v, want qemu backend rejection", err)
	}
	if err := CheckQEMUEgressSupported(IsolationStrict, NetworkNone, ""); err != nil {
		t.Fatalf("CheckQEMUEgressSupported(strict + network=none) err = %v, want nil", err)
	}
	t.Setenv("KIDO_NET_EGRESS", "public-only")
	if err := CheckQEMUEgressSupported(IsolationStandard, "", ""); err == nil {
		t.Fatal("CheckQEMUEgressSupported(KIDO_NET_EGRESS=public-only) succeeded, want error")
	}
	t.Setenv("KIDO_NET_EGRESS", "")
}

func TestResolveGPUCacheLayoutMissingImageDirAndTenantWhitespace(t *testing.T) {
	home := t.TempDir()
	ctrDir := filepath.Join(home, "containers", "ctr-restore")
	if err := os.MkdirAll(ctrDir, 0o700); err != nil {
		t.Fatal(err)
	}
	missingImg := filepath.Join(home, "images", "deleted", "latest")

	// AllowMissingImageDir handles deleted images atomically without pre-Lstat TOCTOU.
	layout, err := ResolveGPUCacheLayout(GPUCacheOptions{
		Home:                 home,
		ContainerDir:         ctrDir,
		ImageDir:             missingImg,
		AllowMissingImageDir: true,
		Isolation:            IsolationStrict,
	})
	if err != nil {
		t.Fatalf("ResolveGPUCacheLayout(AllowMissingImageDir=true) err = %v", err)
	}
	if layout.BaseArchiveDir != "" || layout.WritableDir != filepath.Join(ctrDir, "metal-cache") {
		t.Fatalf("unexpected layout: %+v", layout)
	}

	// Symlinked ImageDir STILL fails closed even when AllowMissingImageDir is true.
	outside := t.TempDir()
	symParent := filepath.Join(home, "images", "symlinked")
	if err := os.MkdirAll(symParent, 0o700); err != nil {
		t.Fatal(err)
	}
	symImg := filepath.Join(symParent, "latest")
	if err := os.Symlink(outside, symImg); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveGPUCacheLayout(GPUCacheOptions{
		Home:                 home,
		ContainerDir:         ctrDir,
		ImageDir:             symImg,
		AllowMissingImageDir: true,
		Isolation:            IsolationStrict,
	}); err == nil {
		t.Fatal("ResolveGPUCacheLayout(AllowMissingImageDir=true, symlink) succeeded, want fail-closed error")
	}

	// Whitespace-padded sh.kido.tenant label must not silently alias trimmed tenant IDs.
	rawTenant := gpuCacheTenantID(map[string]string{TenantLabel: " tenant-a "})
	if err := ValidateGPUCacheTenantID(rawTenant); err == nil {
		t.Fatalf("ValidateGPUCacheTenantID(%q) succeeded, want rejection", rawTenant)
	}
}
