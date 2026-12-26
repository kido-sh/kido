package runtime

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestValidateTenantID(t *testing.T) {
	valid := []string{
		"a",
		"0",
		"tenant-a",
		"tenant_01",
		"acme-prod_2026",
		strings.Repeat("a", 63),
	}
	for _, id := range valid {
		if err := ValidateTenantID(id); err != nil {
			t.Errorf("ValidateTenantID(%q) unexpected error: %v", id, err)
		}
	}

	invalid := []string{
		"",
		".",
		"..",
		"../evil",
		"a/b",
		`a\b`,
		"a\x00b",
		"Upper",
		"Tenant-1",
		"-leading-dash",
		"_leading_under",
		"has space",
		"has.dot",
		"has:colon",
		strings.Repeat("a", 64),
	}
	for _, id := range invalid {
		if err := ValidateTenantID(id); err == nil {
			t.Errorf("ValidateTenantID(%q) expected error, got nil", id)
		}
	}
}

func TestRuntimeForTenantLayoutAndImmutability(t *testing.T) {
	home := privateTempDir(t)
	rootRT, err := NewWithTenant(home, "")
	if err != nil {
		t.Fatalf("NewWithTenant root: %v", err)
	}
	if rootRT.TenantID() != "" {
		t.Fatalf("root runtime tenantID = %q, want empty", rootRT.TenantID())
	}
	if rootRT.StateRoot() != rootRT.Home {
		t.Fatalf("root runtime StateRoot = %q, want %q", rootRT.StateRoot(), rootRT.Home)
	}
	if rootRT.containersDir() != filepath.Join(rootRT.Home, "containers") {
		t.Fatalf("root containersDir = %q", rootRT.containersDir())
	}

	rtA, err := NewWithTenant(home, "tenant-a")
	if err != nil {
		t.Fatalf("NewWithTenant tenant-a: %v", err)
	}
	if rtA.TenantID() != "tenant-a" {
		t.Fatalf("tenantID = %q, want tenant-a", rtA.TenantID())
	}
	wantStateA := filepath.Join(rootRT.Home, "tenants", "tenant-a")
	if rtA.StateRoot() != wantStateA {
		t.Fatalf("StateRoot = %q, want %q", rtA.StateRoot(), wantStateA)
	}
	for _, sub := range []string{"containers", "snapshots", "arenas", "keys", "networks", "exits"} {
		d := filepath.Join(wantStateA, sub)
		st, err := os.Stat(d)
		if err != nil || !st.IsDir() {
			t.Fatalf("expected tenant subdir %s to exist as directory (err=%v)", d, err)
		}
	}
	// Shared read-only base images remain rooted at Home, not inside tenant StateRoot.
	if rtA.Home != rootRT.Home {
		t.Fatalf("tenant Home = %q, want shared root %q", rtA.Home, rootRT.Home)
	}
	if rtA.KeysDir() != filepath.Join(wantStateA, "keys") {
		t.Fatalf("KeysDir = %q, want %q", rtA.KeysDir(), filepath.Join(wantStateA, "keys"))
	}

	// Re-scoping a tenant runtime to another tenant must fail closed.
	if _, err := rtA.ForTenant("tenant-b"); err == nil {
		t.Fatal("expected error re-scoping tenant-a runtime to tenant-b")
	}
	// Invalid tenant IDs must fail closed.
	if _, err := rootRT.ForTenant("../escape"); err == nil {
		t.Fatal("expected error for traversal tenant ID")
	}
}

func TestVerifyContainedSymlinkEscapeBlocked(t *testing.T) {
	base := t.TempDir()
	rootA := filepath.Join(base, "tenant-a")
	rootB := filepath.Join(base, "tenant-b")
	if err := os.MkdirAll(filepath.Join(rootA, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(rootB, "secret"), 0o700); err != nil {
		t.Fatal(err)
	}
	goodFile := filepath.Join(rootA, "sub", "ok.txt")
	if err := os.WriteFile(goodFile, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	secretFile := filepath.Join(rootB, "secret", "data.txt")
	if err := os.WriteFile(secretFile, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := VerifyContainedDir(rootA, filepath.Join(rootA, "sub")); err != nil {
		t.Fatalf("VerifyContainedDir valid subdir: %v", err)
	}
	if _, err := VerifyContainedFile(rootA, goodFile); err != nil {
		t.Fatalf("VerifyContainedFile valid file: %v", err)
	}
	if _, err := VerifyContainedPathOrParent(rootA, filepath.Join(rootA, "sub", "new-dir", "future.log")); err != nil {
		t.Fatalf("VerifyContainedPathOrParent valid non-existent child: %v", err)
	}

	// Non-existent root must fail closed even in VerifyContainedPathOrParent.
	if _, err := VerifyContainedPathOrParent(filepath.Join(base, "missing-root"), filepath.Join(base, "missing-root", "a")); err == nil {
		t.Fatal("expected VerifyContainedPathOrParent to fail when root does not exist")
	}

	// Lexical traversal escape.
	if _, err := VerifyContainedFile(rootA, filepath.Join(rootA, "..", "tenant-b", "secret", "data.txt")); err == nil {
		t.Fatal("expected .. traversal to fail")
	}

	// Symlinked directory escaping to tenant-b.
	escapeDir := filepath.Join(rootA, "escape-dir")
	if err := os.Symlink(filepath.Join(rootB, "secret"), escapeDir); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyContainedDir(rootA, escapeDir); err == nil {
		t.Fatal("expected symlinked dir escape to fail VerifyContainedDir")
	}
	if _, err := VerifyContainedFile(rootA, filepath.Join(escapeDir, "data.txt")); err == nil {
		t.Fatal("expected file through symlinked dir to fail VerifyContainedFile")
	}
	if _, err := VerifyContainedPathOrParent(rootA, filepath.Join(escapeDir, "future.txt")); err == nil {
		t.Fatal("expected non-existent child through symlinked dir to fail VerifyContainedPathOrParent")
	}

	// Symlinked file escaping to tenant-b.
	escapeFile := filepath.Join(rootA, "sub", "escape.txt")
	if err := os.Symlink(secretFile, escapeFile); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyContainedFile(rootA, escapeFile); err == nil {
		t.Fatal("expected symlinked file escape to fail VerifyContainedFile")
	}
	if _, err := VerifyContainedPath(rootA, escapeFile); err == nil {
		t.Fatal("expected symlinked file escape to fail VerifyContainedPath")
	}

	// Dangling symlink pointing outside root must also be rejected.
	dangling := filepath.Join(rootA, "sub", "dangling")
	if err := os.Symlink(filepath.Join(rootB, "future-secret"), dangling); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyContainedPathOrParent(rootA, dangling); err == nil {
		t.Fatal("expected dangling symlink to fail VerifyContainedPathOrParent")
	}
}

func seedTenantContainer(t *testing.T, rt *Runtime, name string) *Info {
	t.Helper()
	info, err := rt.allocate(name, func(i *Info) error {
		i.Image = "alpine:latest"
		i.OS = GuestOSLinux
		i.Arch = GuestArchARM64
		i.Backend = backendKVM
		i.Isolation = IsolationTenant
		return nil
	})
	if err != nil {
		t.Fatalf("allocate %s in tenant %q: %v", name, rt.TenantID(), err)
	}
	return info
}

func seedTenantSnapshot(t *testing.T, rt *Runtime, snapName string) string {
	t.Helper()
	snapDir := rt.snapshotDir(snapName)
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	snap := &Snapshot{
		Name:      snapName,
		Image:     "alpine:latest",
		OS:        GuestOSLinux,
		Arch:      GuestArchARM64,
		Backend:   backendKVM,
		CPUs:      2,
		MemoryMB:  256,
		Isolation: IsolationTenant,
		Labels:    map[string]string{TenantLabel: rt.TenantID()},
		Created:   time.Now().UTC(),
	}
	if err := writeJSON(filepath.Join(snapDir, "snapshot.json"), snap); err != nil {
		t.Fatal(err)
	}
	return snapDir
}

func TestCrossTenantResolveListSnapshotAndArenaIsolation(t *testing.T) {
	ctx := context.Background()
	home := privateTempDir(t)
	rootRT, err := New(home)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	rtA, err := rootRT.ForTenant("tenant-a")
	if err != nil {
		t.Fatalf("ForTenant a: %v", err)
	}
	rtB, err := rootRT.ForTenant("tenant-b")
	if err != nil {
		t.Fatalf("ForTenant b: %v", err)
	}

	ctrA := seedTenantContainer(t, rtA, "shared-name")
	ctrB := seedTenantContainer(t, rtB, "shared-name")
	if ctrA.ID == ctrB.ID {
		t.Fatal("expected distinct IDs across tenants")
	}
	if ctrA.Labels[TenantLabel] != "tenant-a" {
		t.Fatalf("ctrA tenant label = %q, want tenant-a", ctrA.Labels[TenantLabel])
	}
	if ctrB.Labels[TenantLabel] != "tenant-b" {
		t.Fatalf("ctrB tenant label = %q, want tenant-b", ctrB.Labels[TenantLabel])
	}

	// Exact ID and exact name resolve strictly within each tenant's own namespace.
	gotA, err := rtA.Resolve("shared-name")
	if err != nil || gotA.ID != ctrA.ID {
		t.Fatalf("rtA.Resolve(shared-name) = (%v, %v), want %s", gotA, err, ctrA.ID)
	}
	gotB, err := rtB.Resolve("shared-name")
	if err != nil || gotB.ID != ctrB.ID {
		t.Fatalf("rtB.Resolve(shared-name) = (%v, %v), want %s", gotB, err, ctrB.ID)
	}
	if _, err := rtB.Resolve(ctrA.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("rtB.Resolve(ctrA.ID) = %v, want ErrNotFound", err)
	}
	if _, err := rtA.Resolve(ctrB.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("rtA.Resolve(ctrB.ID) = %v, want ErrNotFound", err)
	}
	// Ambiguous prefix scans are disabled in tenant-scoped runtimes.
	if _, err := rtA.Resolve(ctrA.ID[:6]); !errors.Is(err, ErrNotFound) {
		t.Fatalf("rtA.Resolve(prefix) = %v, want ErrNotFound", err)
	}
	// Root runtime must not see tenant-scoped containers.
	if _, err := rootRT.Resolve(ctrA.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("rootRT.Resolve(ctrA.ID) = %v, want ErrNotFound", err)
	}

	// StrictExactID rejects container names and accepts only exact 12-hex IDs.
	rtA.StrictExactID = true
	if _, err := rtA.Resolve("shared-name"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("StrictExactID Resolve(name) = %v, want ErrNotFound", err)
	}
	if info, err := rtA.Resolve(ctrA.ID); err != nil || info.ID != ctrA.ID {
		t.Fatalf("StrictExactID Resolve(exact ID) = (%v, %v), want %s", info, err, ctrA.ID)
	}
	rtA.StrictExactID = false

	// List() only returns containers belonging to that tenant.
	listA, err := rtA.List(ctx, true)
	if err != nil || len(listA) != 1 || listA[0].ID != ctrA.ID {
		t.Fatalf("rtA.List = (%v, %v), want only %s", listA, err, ctrA.ID)
	}
	listB, err := rtB.List(ctx, true)
	if err != nil || len(listB) != 1 || listB[0].ID != ctrB.ID {
		t.Fatalf("rtB.List = (%v, %v), want only %s", listB, err, ctrB.ID)
	}

	// Cross-tenant snapshot isolation.
	snapDirA := seedTenantSnapshot(t, rtA, "snap-alpha")
	_ = seedTenantSnapshot(t, rtB, "snap-beta")
	if _, err := rtB.GetSnapshot("snap-alpha"); !errors.Is(err, ErrNoSnapshot) {
		t.Fatalf("rtB.GetSnapshot(snap-alpha) = %v, want ErrNoSnapshot", err)
	}
	snapsB, err := rtB.ListSnapshots()
	if err != nil || len(snapsB) != 1 || snapsB[0].Name != "snap-beta" {
		t.Fatalf("rtB.ListSnapshots = (%v, %v), want only snap-beta", snapsB, err)
	}

	// Symlink planted inside tenant-b/snapshots pointing to tenant-a's snapshot must be rejected.
	if err := os.Symlink(snapDirA, filepath.Join(rtB.snapshotsDir(), "stolen-snap")); err != nil {
		t.Fatal(err)
	}
	if _, err := rtB.GetSnapshot("stolen-snap"); err == nil {
		t.Fatal("expected symlinked cross-tenant snapshot to be rejected")
	}

	// Forged container inside tenant-b carrying tenant-a's label must be rejected by load() and Resolve().
	forgedID := "abcdef012345"
	forgedDir := rtB.dir(forgedID)
	if err := os.MkdirAll(forgedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	forged := &Info{
		ID:      forgedID,
		Name:    "forged-ctr",
		Created: time.Now().UTC(),
		Labels:  map[string]string{TenantLabel: "tenant-a"},
	}
	if err := writeJSON(filepath.Join(forgedDir, "container.json"), forged); err != nil {
		t.Fatal(err)
	}
	if _, err := rtB.Resolve(forgedID); err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("expected tenant label mismatch error for forged ID, got %v", err)
	}
	if _, err := rtB.Resolve("forged-ctr"); err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("expected tenant label mismatch error for forged name, got %v", err)
	}

	// Symlink planted inside tenant-b/containers pointing to tenant-a's container must be rejected.
	linkID := "1234567890ab"
	if err := os.Symlink(rtA.dir(ctrA.ID), rtB.dir(linkID)); err != nil {
		t.Fatal(err)
	}
	if _, err := rtB.Resolve(linkID); err == nil {
		t.Fatal("expected symlinked cross-tenant container dir to be rejected")
	}

	// Symlink planted inside tenant-b/arenas pointing to tenant-a's arena must be rejected.
	arenaID := "tenant-0123456789ab"
	arenaA := filepath.Join(rtA.arenasDir(), arenaID)
	if err := os.MkdirAll(arenaA, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(arenaA, filepath.Join(rtB.arenasDir(), arenaID)); err != nil {
		t.Fatal(err)
	}
	if _, err := rtB.cow3ArenaDir(arenaID); err == nil {
		t.Fatal("expected symlinked cross-tenant arena dir to be rejected")
	}

	// Fork / Rollback reject mismatched opts.TenantID against a scoped runtime.
	if _, err := rtA.Fork(ctx, "snap-alpha", ForkOptions{TenantID: "tenant-b"}); err == nil {
		t.Fatal("expected Fork with mismatched TenantID to fail")
	}
	if _, err := rtA.Rollback(ctx, ctrA.ID, "snap-alpha", RollbackOptions{TenantID: "tenant-b"}); err == nil {
		t.Fatal("expected Rollback with mismatched TenantID to fail")
	}
}

func TestIsolationTenantEgressAndCow3Monotonic(t *testing.T) {
	t.Setenv("KIDO_ISOLATION", "")
	t.Setenv("KIDO_NET_EGRESS", "")

	iso, err := NormalizeIsolation("tenant")
	if err != nil || iso != IsolationTenant {
		t.Fatalf("NormalizeIsolation(tenant) = (%q, %v), want tenant", iso, err)
	}
	if _, err := NormalizeIsolation("TENANT"); err == nil {
		t.Fatal("expected NormalizeIsolation to reject uppercase profile")
	}
	if _, err := NormalizeIsolation("invalid-profile"); err == nil {
		t.Fatal("expected NormalizeIsolation to reject invalid profile")
	}

	// Monotonic isolation lattice: standard < tenant < strict.
	allowed := [][2]string{
		{IsolationStandard, IsolationStandard},
		{IsolationStandard, IsolationTenant},
		{IsolationStandard, IsolationStrict},
		{IsolationTenant, IsolationTenant},
		{IsolationTenant, IsolationStrict},
		{IsolationStrict, IsolationStrict},
	}
	for _, pair := range allowed {
		_, _, _, _, eff, err := ResolveCow3DiskSettings(pair[0], pair[1], DiskModePersistent, "", "", nil, false)
		if err != nil {
			t.Errorf("ResolveCow3DiskSettings(%s -> %s) unexpected err: %v", pair[0], pair[1], err)
		}
		if eff != pair[1] {
			t.Errorf("ResolveCow3DiskSettings(%s -> %s) eff = %q, want %q", pair[0], pair[1], eff, pair[1])
		}
	}
	forbidden := [][2]string{
		{IsolationTenant, IsolationStandard},
		{IsolationStrict, IsolationTenant},
		{IsolationStrict, IsolationStandard},
	}
	for _, pair := range forbidden {
		if _, _, _, _, _, err := ResolveCow3DiskSettings(pair[0], pair[1], DiskModePersistent, "", "", nil, false); err == nil {
			t.Errorf("ResolveCow3DiskSettings(%s -> %s) expected downgrade error", pair[0], pair[1])
		}
	}
	// --disk-opt cannot downgrade tenant to standard.
	if _, _, _, _, _, err := ResolveCow3DiskSettings(IsolationTenant, IsolationTenant, DiskModePersistent, "", "", []string{"isolation=standard"}, false); err == nil {
		t.Fatal("expected --disk-opt isolation=standard under tenant to fail")
	}
	// --disk-conf cannot downgrade strict to tenant.
	confPath := filepath.Join(t.TempDir(), "disk.conf")
	if err := os.WriteFile(confPath, []byte("isolation = tenant\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, _, err := ResolveCow3DiskSettings(IsolationStrict, IsolationStrict, DiskModePersistent, "", confPath, nil, false); err == nil {
		t.Fatal("expected --disk-conf isolation=tenant under strict to fail")
	}

	// Egress resolution: upgrading standard -> tenant drops inherited standard egress so public-only applies.
	gotEgress, err := ResolveNetEgress("", "standard", IsolationStandard, IsolationTenant, "")
	if err != nil || gotEgress != "" {
		t.Fatalf("ResolveNetEgress(standard -> tenant) = (%q, %v), want empty (defaults to public-only)", gotEgress, err)
	}
	if err := CheckQEMUEgressSupported(IsolationTenant, "", ""); err == nil {
		t.Fatal("expected QEMU with tenant isolation and outbound networking to be rejected")
	}
	if err := CheckQEMUEgressSupported(IsolationTenant, NetworkNone, ""); err != nil {
		t.Fatalf("expected QEMU with tenant isolation and --network none to be allowed: %v", err)
	}

	tenantInfo := &Info{Isolation: IsolationTenant}
	if got := ResolveVZNetEgress(tenantInfo); got != egressModePublicOnly {
		t.Fatalf("ResolveVZNetEgress(tenant) = %q, want %q", got, egressModePublicOnly)
	}
	if got := ResolveVZGuestDNS(tenantInfo, "192.0.2.1"); got != defaultPublicDNSV4 {
		t.Fatalf("ResolveVZGuestDNS(tenant) = %q, want %q", got, defaultPublicDNSV4)
	}
	if !VZNeedsNetProxy(tenantInfo, 1, 1) {
		t.Fatal("expected VZNeedsNetProxy(tenant) == true")
	}

	// GPU cache scoping treats tenant as hardened like strict.
	gpuHome := t.TempDir()
	gpuLayout, err := ResolveGPUCacheLayout(GPUCacheOptions{
		Home:                 gpuHome,
		Isolation:            IsolationTenant,
		TenantID:             "acme",
		AllowMissingImageDir: true,
	})
	if err != nil {
		t.Fatalf("ResolveGPUCacheLayout(tenant): %v", err)
	}
	if !strings.Contains(gpuLayout.WritableDir, "metal-tenants") || !strings.Contains(gpuLayout.WritableDir, "acme") {
		t.Fatalf("unexpected tenant GPU cache layout: %+v", gpuLayout)
	}

	// CLI arg helper only appends --core-sched-share-pid for tenant with pid > 0.
	if got := appendCoreSchedShareArg(nil, IsolationStrict, 1234); len(got) != 0 {
		t.Fatalf("strict must not emit core-sched-share-pid: %v", got)
	}
	if got := appendCoreSchedShareArg(nil, IsolationStandard, 1234); len(got) != 0 {
		t.Fatalf("standard must not emit core-sched-share-pid: %v", got)
	}
	if got := appendCoreSchedShareArg(nil, IsolationTenant, 0); len(got) != 0 {
		t.Fatalf("tenant with pid=0 must not emit core-sched-share-pid: %v", got)
	}
	wantArg := []string{"--core-sched-share-pid", "4321"}
	if got := appendCoreSchedShareArg(nil, IsolationTenant, 4321); !slices.Equal(got, wantArg) {
		t.Fatalf("tenant with pid=4321 got %v, want %v", got, wantArg)
	}

	// Slot claim payload validation for core_sched_share_pid.
	baseReq := SlotClaimRPC{WorkDir: "/tmp/w", Isolation: IsolationTenant, CoreSchedSharePID: 777}
	payload, err := formatSlotClaimPayload(baseReq, false, "")
	if err != nil {
		t.Fatalf("formatSlotClaimPayload tenant: %v", err)
	}
	if !strings.Contains(payload, "core_sched_share_pid=777\n") {
		t.Fatalf("expected core_sched_share_pid=777 in payload:\n%s", payload)
	}
	strictReq := SlotClaimRPC{WorkDir: "/tmp/w", Isolation: IsolationStrict, CoreSchedSharePID: 777}
	if _, err := formatSlotClaimPayload(strictReq, false, ""); err == nil {
		t.Fatal("expected formatSlotClaimPayload to reject core_sched_share_pid under strict")
	}
	stdReq := SlotClaimRPC{WorkDir: "/tmp/w", Isolation: IsolationStandard, CoreSchedSharePID: 777}
	if _, err := formatSlotClaimPayload(stdReq, false, ""); err == nil {
		t.Fatal("expected formatSlotClaimPayload to reject core_sched_share_pid under standard")
	}
}

func makeTenantSnapFixtures(t *testing.T, rt *Runtime, snapName string, ramSize uint64, cpus uint32) (snapDir, workDir string) {
	t.Helper()
	snapDir = filepath.Join(rt.snapshotsDir(), snapName)
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "state.bin"), makeValidSnapshotStateBytes(ramSize, cpus), 0o600); err != nil {
		t.Fatal(err)
	}
	rf, err := os.OpenFile(filepath.Join(snapDir, "ram.bin"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := rf.Truncate(int64(ramSize)); err != nil {
		rf.Close()
		t.Fatal(err)
	}
	rf.Close()

	workDir = filepath.Join(rt.containersDir(), randomHex(6))
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		t.Fatal(err)
	}
	return snapDir, workDir
}

func TestSlotPoolDaemonTenantScopingAndCoreSchedAnchor(t *testing.T) {
	const ramSize = 64 << 20
	home := privateTempDir(t)
	rootRT, err := New(home)
	if err != nil {
		t.Fatal(err)
	}
	rtA, err := rootRT.ForTenant("tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	rtB, err := rootRT.ForTenant("tenant-b")
	if err != nil {
		t.Fatal(err)
	}
	snapA, workA1 := makeTenantSnapFixtures(t, rtA, "snap-a", ramSize, 2)
	_, workA2 := makeTenantSnapFixtures(t, rtA, "snap-a2", ramSize, 2)
	_, workA3 := makeTenantSnapFixtures(t, rtA, "snap-a3", ramSize, 2)
	snapB, workB1 := makeTenantSnapFixtures(t, rtB, "snap-b", ramSize, 2)

	// Shared read-only base image in root Home/images/.
	sharedImagesDir := filepath.Join(rootRT.Home, "images")
	if err := os.MkdirAll(sharedImagesDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sharedBase := filepath.Join(sharedImagesDir, "alpine.raw")
	if err := os.WriteFile(sharedBase, []byte("base"), 0o600); err != nil {
		t.Fatal(err)
	}
	secretBFile := filepath.Join(rtB.KeysDir(), "b.key")
	if err := os.WriteFile(secretBFile, []byte("secret-b"), 0o600); err != nil {
		t.Fatal(err)
	}
	secretBConf := filepath.Join(rtB.StateRoot(), "disk.conf")
	if err := os.WriteFile(secretBConf, []byte("isolation = strict\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var (
		mu             sync.Mutex
		nextPID        = 40000
		alivePIDs      = map[int]bool{}
		claimedPayload []string
	)

	mockSpawner := func(ctx context.Context, cfg SlotPoolConfig, cpus int) (*WarmSlot, error) {
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
		if err != nil {
			return nil, err
		}
		mu.Lock()
		nextPID++
		pid := nextPID
		alivePIDs[pid] = true
		mu.Unlock()

		// Fake slot child goroutine reading SCM_RIGHTS claim payload and replying CLAIMED ok.
		go func(peerFD int) {
			defer unix.Close(peerFD)
			buf := make([]byte, 8192)
			oob := make([]byte, unix.CmsgSpace(4*4))
			n, oobn, _, _, rerr := unix.Recvmsg(peerFD, buf, oob, 0)
			if rerr != nil {
				return
			}
			msgs, _ := unix.ParseSocketControlMessage(oob[:oobn])
			for _, m := range msgs {
				rfds, _ := unix.ParseUnixRights(&m)
				for _, rfd := range rfds {
					_ = unix.Close(rfd)
				}
			}
			payload := string(buf[:n])
			mu.Lock()
			claimedPayload = append(claimedPayload, payload)
			mu.Unlock()
			_, _ = unix.Write(peerFD, []byte("CLAIMED ok\n"))
		}(fds[1])

		return &WarmSlot{
			CPUs:      cpus,
			MaxRAMMiB: 512,
			PID:       pid,
			PIDStart:  int64(pid) * 10,
			CtrlFD:    fds[0],
		}, nil
	}

	daemon, err := NewSlotPoolDaemon(SlotPoolConfig{
		Home:        rootRT.Home,
		SocketPath:  filepath.Join(home, "kido-d.sock"),
		PoolSize:    0,
		IdleTimeout: 5 * time.Minute,
		Isolation:   IsolationTenant,
		Spawner:     mockSpawner,
	})
	if err != nil {
		t.Fatalf("NewSlotPoolDaemon: %v", err)
	}
	daemon.isProcAlive = func(pid int, _ int64) bool {
		mu.Lock()
		defer mu.Unlock()
		return alivePIDs[pid]
	}

	ctx := context.Background()

	// 1. Daemon enforcing --isolation=tenant rejects standard isolation and standard egress fail-closed.
	resp := daemon.handleClaim(ctx, SlotClaimRPC{
		Op:        "claim",
		TenantID:  "tenant-a",
		SnapDir:   snapA,
		WorkDir:   workA1,
		CPUs:      2,
		Isolation: IsolationStandard,
	})
	if resp.OK || !strings.Contains(resp.Error, tenantDaemonDowngradeMsg) {
		t.Fatalf("expected ErrTenantIsolationRequired on standard claim, got %+v", resp)
	}
	resp = daemon.handleClaim(ctx, SlotClaimRPC{
		Op:        "claim",
		TenantID:  "tenant-a",
		SnapDir:   snapA,
		WorkDir:   workA1,
		CPUs:      2,
		Isolation: IsolationTenant,
		NetEgress: "standard",
	})
	if resp.OK || !strings.Contains(resp.Error, tenantDaemonDowngradeMsg) {
		t.Fatalf("expected ErrTenantIsolationRequired on standard egress, got %+v", resp)
	}

	// 2. Cross-tenant path containment checks fail closed across prewarm, claim, fork, rollback.
	if r := daemon.handlePrewarm(ctx, SlotClaimRPC{Op: "prewarm", TenantID: "tenant-a", SnapDir: snapB, CPUs: 2}); r.OK {
		t.Fatalf("expected prewarm with tenant-b snapDir to fail for tenant-a: %+v", r)
	}
	badClaims := []struct {
		name string
		req  SlotClaimRPC
	}{
		{
			name: "cross-tenant snapDir",
			req:  SlotClaimRPC{Op: "claim", TenantID: "tenant-a", SnapDir: snapB, WorkDir: workA1, CPUs: 2},
		},
		{
			name: "cross-tenant workDir",
			req:  SlotClaimRPC{Op: "claim", TenantID: "tenant-a", SnapDir: snapA, WorkDir: workB1, CPUs: 2},
		},
		{
			name: "cross-tenant diskKeyFile",
			req:  SlotClaimRPC{Op: "claim", TenantID: "tenant-a", SnapDir: snapA, WorkDir: workA1, CPUs: 2, DiskKeyFile: secretBFile},
		},
		{
			name: "cross-tenant diskConf",
			req:  SlotClaimRPC{Op: "claim", TenantID: "tenant-a", SnapDir: snapA, WorkDir: workA1, CPUs: 2, DiskConf: secretBConf},
		},
		{
			name: "cross-tenant consoleLog",
			req:  SlotClaimRPC{Op: "claim", TenantID: "tenant-a", SnapDir: snapA, WorkDir: workA1, CPUs: 2, ConsoleLog: filepath.Join(workB1, "console.log")},
		},
		{
			name: "cross-tenant extraDisk",
			req:  SlotClaimRPC{Op: "claim", TenantID: "tenant-a", SnapDir: snapA, WorkDir: workA1, CPUs: 2, ExtraDisks: []SnapshotDisk{{File: secretBFile}}},
		},
		{
			name: "cross-tenant landlockRw",
			req:  SlotClaimRPC{Op: "claim", TenantID: "tenant-a", SnapDir: snapA, WorkDir: workA1, CPUs: 2, LandlockRW: []string{filepath.Dir(snapB)}},
		},
		{
			name: "root snapshots landlockRw rejected for tenant",
			req:  SlotClaimRPC{Op: "claim", TenantID: "tenant-a", SnapDir: snapA, WorkDir: workA1, CPUs: 2, LandlockRW: []string{filepath.Join(home, "snapshots")}},
		},
		{
			name: "strict rejects coreSchedSharePid",
			req:  SlotClaimRPC{Op: "claim", TenantID: "tenant-a", SnapDir: snapA, WorkDir: workA1, CPUs: 2, Isolation: IsolationStrict, CoreSchedSharePID: 1234},
		},
	}
	for _, tc := range badClaims {
		if r := daemon.handleClaim(ctx, tc.req); r.OK {
			t.Errorf("%s: expected rejection, got OK (%+v)", tc.name, r)
		}
	}
	if r := daemon.handleFork(ctx, SlotClaimRPC{
		Op:       "fork",
		TenantID: "tenant-a",
		Fork:     &ForkRPCRequest{Source: "snap-a", TenantID: "tenant-b"},
	}); r.OK {
		t.Fatalf("expected mismatched fork tenantId to fail: %+v", r)
	}
	if r := daemon.handleFork(ctx, SlotClaimRPC{
		Op:       "fork",
		TenantID: "tenant-a",
		Fork:     &ForkRPCRequest{Source: "snap-a", DiskConf: secretBConf},
	}); r.OK {
		t.Fatalf("expected cross-tenant fork diskConf to fail: %+v", r)
	}
	if r := daemon.handleRollback(ctx, SlotClaimRPC{
		Op:       "rollback",
		TenantID: "tenant-a",
		Rollback: &RollbackRPCRequest{Container: "c1", Snapshot: "snap-a", DiskConf: secretBConf},
	}); r.OK {
		t.Fatalf("expected cross-tenant rollback diskConf to fail: %+v", r)
	}

	// 3. Valid tenant-a claim #1 (with shared read-only images/ diskBase): no anchor yet -> creates new cookie.
	rA1 := daemon.handleClaim(ctx, SlotClaimRPC{
		Op:       "claim",
		TenantID: "tenant-a",
		SnapDir:  snapA,
		WorkDir:  workA1,
		CPUs:     2,
		DiskBase: sharedBase,
	})
	if !rA1.OK || rA1.PID <= 0 {
		t.Fatalf("tenant-a claim #1 failed: %+v", rA1)
	}

	// 4. Valid tenant-a claim #2 while anchor A1 is alive -> shares A1's PR_SCHED_CORE cookie!
	rA2 := daemon.handleClaim(ctx, SlotClaimRPC{
		Op:       "claim",
		TenantID: "tenant-a",
		SnapDir:  snapA,
		WorkDir:  workA2,
		CPUs:     2,
	})
	if !rA2.OK || rA2.PID <= 0 {
		t.Fatalf("tenant-a claim #2 failed: %+v", rA2)
	}

	// 5. Valid tenant-b claim #1 while anchor A1 is alive -> must NOT share A1's cookie!
	rB1 := daemon.handleClaim(ctx, SlotClaimRPC{
		Op:       "claim",
		TenantID: "tenant-b",
		SnapDir:  snapB,
		WorkDir:  workB1,
		CPUs:     2,
	})
	if !rB1.OK || rB1.PID <= 0 {
		t.Fatalf("tenant-b claim #1 failed: %+v", rB1)
	}

	// 6. Kill tenant-a's anchor A1 -> tenant-a claim #3 must fall back to PR_SCHED_CORE_CREATE (no share pid).
	mu.Lock()
	alivePIDs[rA1.PID] = false
	mu.Unlock()

	rA3 := daemon.handleClaim(ctx, SlotClaimRPC{
		Op:       "claim",
		TenantID: "tenant-a",
		SnapDir:  snapA,
		WorkDir:  workA3,
		CPUs:     2,
	})
	if !rA3.OK || rA3.PID <= 0 {
		t.Fatalf("tenant-a claim #3 failed: %+v", rA3)
	}

	mu.Lock()
	payloads := append([]string(nil), claimedPayload...)
	mu.Unlock()
	if len(payloads) != 4 {
		t.Fatalf("expected 4 claim payloads, got %d", len(payloads))
	}

	parseKV := func(p string) map[string]string {
		m := map[string]string{}
		sc := bufio.NewScanner(strings.NewReader(p))
		for sc.Scan() {
			if k, v, ok := strings.Cut(sc.Text(), "="); ok {
				m[k] = v
			}
		}
		return m
	}

	kvA1 := parseKV(payloads[0])
	kvA2 := parseKV(payloads[1])
	kvB1 := parseKV(payloads[2])
	kvA3 := parseKV(payloads[3])

	if kvA1["isolation"] != IsolationTenant {
		t.Fatalf("A1 isolation = %q, want tenant", kvA1["isolation"])
	}
	if _, hasShare := kvA1["core_sched_share_pid"]; hasShare {
		t.Fatalf("A1 should not have core_sched_share_pid: %v", kvA1)
	}
	if kvA1["parent_ram"] == "" {
		t.Fatalf("tenant mode should keep parent_ram CoW path, got empty")
	}
	if kvA2["core_sched_share_pid"] != strconv.Itoa(rA1.PID) {
		t.Fatalf("A2 core_sched_share_pid = %q, want %d", kvA2["core_sched_share_pid"], rA1.PID)
	}
	if _, hasShare := kvB1["core_sched_share_pid"]; hasShare {
		t.Fatalf("B1 must NEVER share tenant-a's cookie: %v", kvB1)
	}
	if _, hasShare := kvA3["core_sched_share_pid"]; hasShare {
		t.Fatalf("A3 after anchor A1 exit must fall back to PR_SCHED_CORE_CREATE: %v", kvA3)
	}
	if got := daemon.liveTenantAnchorPID("tenant-a"); got != rA3.PID {
		t.Fatalf("tenant-a live anchor after A3 = %d, want %d", got, rA3.PID)
	}

	// Verify JSON serialization carries TenantID and CoreSchedSharePID cleanly.
	raw, err := json.Marshal(SlotClaimRPC{Op: "claim", TenantID: "tenant-a", CoreSchedSharePID: rA3.PID})
	if err != nil {
		t.Fatal(err)
	}
	var decoded SlotClaimRPC
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.TenantID != "tenant-a" || decoded.CoreSchedSharePID != rA3.PID {
		t.Fatalf("RPC JSON roundtrip mismatch: %+v", decoded)
	}
	_ = fmt.Sprintf("verified tenant anchors: A1=%d A3=%d B1=%d", rA1.PID, rA3.PID, rB1.PID)
}
