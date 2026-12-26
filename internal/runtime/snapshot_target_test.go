package runtime

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/kido-sh/kido/internal/engine"
)

func testHostBackendAndArch() (string, string) {
	if goruntime.GOOS == "darwin" {
		return backendHVF, goruntime.GOARCH
	}
	return backendKVM, goruntime.GOARCH
}

func makeTestHostTarget(arch string, pinned map[string]any) *engine.TargetDescriptor {
	prov := map[string]any{
		"os.name":    goruntime.GOOS,
		"cpu.arch":   arch,
		"cpu.endian": "le",
	}
	return &engine.TargetDescriptor{
		Schema:         engine.TargetSchemaV1,
		Provides:       prov,
		SnapshotPinned: pinned,
	}
}

func TestSnapshotCreatePersistsHostTargetPinned(t *testing.T) {
	home, err := os.MkdirTemp("/tmp", "kido-snap-tp-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(home) })
	rt, err := New(home)
	if err != nil {
		t.Fatal(err)
	}

	backend, arch := testHostBackendAndArch()
	ctr := makeFakeContainer(t, rt, "000000000101", "pin-box", backend, true, false)
	info, err := rt.load(ctr.ID)
	if err != nil {
		t.Fatal(err)
	}
	info.OS = GuestOSLinux
	info.Arch = arch
	if err := rt.save(info); err != nil {
		t.Fatal(err)
	}

	ctrDir := rt.dir(ctr.ID)
	if err := os.WriteFile(filepath.Join(ctrDir, "disk.img"), make([]byte, 4096), 0o600); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ctrDir, "key"), priv.Seed(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ctrDir, "agent.pub"), pub, 0o600); err != nil {
		t.Fatal(err)
	}

	stop := startMockControlSock(t, ctrDir, func(cmd string) string {
		switch {
		case cmd == "PAUSE", cmd == "RESUME":
			return "OK"
		case strings.HasPrefix(cmd, "SNAPSHOT "):
			arg := strings.TrimPrefix(cmd, "SNAPSHOT ")
			dir, _, _ := strings.Cut(arg, "\t")
			_ = createSparseFile0600(filepath.Join(dir, "ram.bin"), snapshotMinRAMBytes)
			_ = os.WriteFile(filepath.Join(dir, "state.bin"), makeValidSnapshotStateBytes(snapshotMinRAMBytes, 2), 0o600)
			return "OK"
		default:
			return "ERR unknown"
		}
	})
	defer stop()

	snap, err := rt.CreateSnapshot(context.Background(), "pin-box", "snap-pinned", SnapshotOptions{})
	if err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}
	wantHost := ProbeHostTarget()
	if snap.TargetPinned == nil {
		t.Fatal("CreateSnapshot did not populate TargetPinned")
	}
	if snap.TargetPinned.Schema != engine.TargetSchemaV1 {
		t.Fatalf("TargetPinned.Schema = %q, want %q", snap.TargetPinned.Schema, engine.TargetSchemaV1)
	}
	if len(snap.TargetPinned.Requires) != 0 || len(snap.TargetPinned.Provides) != 0 {
		t.Fatalf("TargetPinned should contain only SnapshotPinned, got requires=%d provides=%d", len(snap.TargetPinned.Requires), len(snap.TargetPinned.Provides))
	}
	if len(snap.TargetPinned.SnapshotPinned) != len(wantHost.SnapshotPinned) {
		t.Fatalf("SnapshotPinned keys = %v, want %v", snap.TargetPinned.SnapshotPinned, wantHost.SnapshotPinned)
	}
	if err := engine.MatchSnapshotTarget(wantHost, snap.TargetPinned.SnapshotPinned); err != nil {
		t.Fatalf("in-memory TargetPinned failed MatchSnapshotTarget against ProbeHostTarget(): %v", err)
	}

	// Verify snapshot.json round-trips cleanly from disk.
	got, err := rt.GetSnapshot("snap-pinned")
	if err != nil {
		t.Fatalf("GetSnapshot: %v", err)
	}
	if got.TargetPinned == nil {
		t.Fatal("GetSnapshot returned nil TargetPinned")
	}
	if err := engine.MatchSnapshotTarget(wantHost, got.TargetPinned.SnapshotPinned); err != nil {
		t.Fatalf("reloaded TargetPinned failed MatchSnapshotTarget: %v", err)
	}
	if err := checkSnapshotTarget(got); err != nil {
		t.Fatalf("checkSnapshotTarget(reloaded) = %v", err)
	}

	raw, err := os.ReadFile(filepath.Join(rt.snapshotDir("snap-pinned"), "snapshot.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rawObj map[string]any
	if err := json.Unmarshal(raw, &rawObj); err != nil {
		t.Fatal(err)
	}
	if _, ok := rawObj["targetPinned"]; !ok {
		t.Fatalf("snapshot.json missing targetPinned key: %s", string(raw))
	}
}

func TestSnapshotTargetPinnedCheckAndFailClosedMismatches(t *testing.T) {
	armHost := makeTestHostTarget("arm64", map[string]any{
		"cpu.arch":        "arm64",
		"cpu.endian":      "le",
		"mem.page_size":   int64(16384),
		"mem.pa_bits":     int64(42),
		"machine.irqchip": "gicv3",
	})
	x86Host := makeTestHostTarget("amd64", map[string]any{
		"cpu.arch":        "amd64",
		"cpu.endian":      "le",
		"mem.page_size":   int64(4096),
		"mem.pa_bits":     int64(48),
		"machine.irqchip": "x86-apic",
		"cpu.xsave_mask":  int64(0x2e7),
	})

	// Matching targets pass.
	okArm := &Snapshot{
		Name: "ok-arm",
		TargetPinned: &engine.TargetDescriptor{
			Schema:         engine.TargetSchemaV1,
			SnapshotPinned: armHost.Clone().SnapshotPinned,
		},
	}
	if err := checkSnapshotTargetForHost(armHost, okArm); err != nil {
		t.Fatalf("matching arm64 snapshot rejected: %v", err)
	}
	okX86 := &Snapshot{
		Name: "ok-x86",
		TargetPinned: &engine.TargetDescriptor{
			Schema:         engine.TargetSchemaV1,
			SnapshotPinned: x86Host.Clone().SnapshotPinned,
		},
	}
	if err := checkSnapshotTargetForHost(x86Host, okX86); err != nil {
		t.Fatalf("matching amd64 snapshot rejected: %v", err)
	}

	// Legacy nil TargetPinned remains backwards-compatible.
	if err := checkSnapshotTargetForHost(armHost, &Snapshot{Name: "legacy-nil"}); err != nil {
		t.Fatalf("legacy snapshot with TargetPinned == nil failed: %v", err)
	}

	// Mismatched capabilities fail closed with actionable error mentioning the exact key.
	mismatchCases := []struct {
		name    string
		host    *engine.TargetDescriptor
		target  *engine.TargetDescriptor
		wantSub string
	}{
		{
			name: "arch mismatch",
			host: armHost,
			target: &engine.TargetDescriptor{
				Schema:         engine.TargetSchemaV1,
				SnapshotPinned: map[string]any{"cpu.arch": "amd64"},
			},
			wantSub: "cpu.arch",
		},
		{
			name: "page_size mismatch",
			host: armHost,
			target: &engine.TargetDescriptor{
				Schema:         engine.TargetSchemaV1,
				SnapshotPinned: map[string]any{"mem.page_size": int64(4096)},
			},
			wantSub: "mem.page_size",
		},
		{
			name: "irqchip mismatch",
			host: armHost,
			target: &engine.TargetDescriptor{
				Schema:         engine.TargetSchemaV1,
				SnapshotPinned: map[string]any{"machine.irqchip": "gicv2"},
			},
			wantSub: "machine.irqchip",
		},
		{
			name: "pa_bits mismatch",
			host: armHost,
			target: &engine.TargetDescriptor{
				Schema:         engine.TargetSchemaV1,
				SnapshotPinned: map[string]any{"mem.pa_bits": int64(40)},
			},
			wantSub: "mem.pa_bits",
		},
		{
			name: "xsave_mask mismatch",
			host: x86Host,
			target: &engine.TargetDescriptor{
				Schema:         engine.TargetSchemaV1,
				SnapshotPinned: map[string]any{"cpu.xsave_mask": int64(0xe7)},
			},
			wantSub: "cpu.xsave_mask",
		},
		{
			name: "xsave_mask missing on host",
			host: armHost,
			target: &engine.TargetDescriptor{
				Schema:         engine.TargetSchemaV1,
				SnapshotPinned: map[string]any{"cpu.xsave_mask": int64(0xe7)},
			},
			wantSub: "cpu.xsave_mask",
		},
		{
			name: "unknown pinned key fails closed",
			host: armHost,
			target: &engine.TargetDescriptor{
				Schema:         engine.TargetSchemaV1,
				SnapshotPinned: map[string]any{"future.hw_invariant": "v2"},
			},
			wantSub: "upgrade kido",
		},
		{
			name: "unsupported future target schema fails closed",
			host: armHost,
			target: &engine.TargetDescriptor{
				Schema:         "sh.kido.target.v99",
				SnapshotPinned: map[string]any{"cpu.arch": "arm64"},
			},
			wantSub: "upgrade kido",
		},
		{
			name: "non-nil TargetPinned with empty SnapshotPinned fails closed",
			host: armHost,
			target: &engine.TargetDescriptor{
				Schema: engine.TargetSchemaV1,
			},
			wantSub: "no pinned capabilities",
		},
	}

	for _, tc := range mismatchCases {
		t.Run(tc.name, func(t *testing.T) {
			err := checkSnapshotTargetForHost(tc.host, &Snapshot{Name: "s", TargetPinned: tc.target})
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantSub)
			}
		})
	}
}

func TestSnapshotRestoreAndSlotPoolFailClosedBeforeLaunchingVMM(t *testing.T) {
	home := privateTempDir(t)
	rt, err := New(home)
	if err != nil {
		t.Fatal(err)
	}

	backend, arch := testHostBackendAndArch()
	origHostHook := hostTargetForSnapshot
	t.Cleanup(func() { hostTargetForSnapshot = origHostHook })
	hostTargetForSnapshot = func() *engine.TargetDescriptor {
		return makeTestHostTarget(arch, map[string]any{
			"cpu.arch":        arch,
			"cpu.endian":      "le",
			"mem.page_size":   int64(16384),
			"mem.pa_bits":     int64(42),
			"machine.irqchip": "gicv3",
			"cpu.xsave_mask":  int64(0x2e7),
		})
	}

	// Build a valid on-disk snapshot directory whose TargetPinned has mismatched mem.page_size.
	snapName := "snap-bad-page"
	snapDir := rt.snapshotDir(snapName)
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	badSnap := &Snapshot{
		Name:       snapName,
		Backend:    backend,
		OS:         GuestOSLinux,
		Arch:       arch,
		CPUs:       2,
		MemoryMB:   256,
		DiskFormat: "raw",
		TargetPinned: &engine.TargetDescriptor{
			Schema: engine.TargetSchemaV1,
			SnapshotPinned: map[string]any{
				"cpu.arch":        arch,
				"mem.page_size":   int64(4096),
				"machine.irqchip": "gicv3",
			},
		},
	}
	if err := writeJSON(filepath.Join(snapDir, "snapshot.json"), badSnap); err != nil {
		t.Fatal(err)
	}
	if err := createSparseFile0600(filepath.Join(snapDir, "ram.bin"), snapshotMinRAMBytes); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "state.bin"), makeValidSnapshotStateBytes(snapshotMinRAMBytes, 2), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "disk.img"), make([]byte, 4096), 0o600); err != nil {
		t.Fatal(err)
	}

	// Fork must fail closed before allocating any container or claiming/spawning a VMM.
	if _, err := rt.Fork(context.Background(), snapName, ForkOptions{NoDaemon: true}); err == nil || !strings.Contains(err.Error(), "mem.page_size") {
		t.Fatalf("Fork on mismatched page_size = %v, want mem.page_size mismatch", err)
	}
	if all, _ := rt.all(); len(all) != 0 {
		t.Fatalf("Fork allocated %d container(s) despite TargetPinned mismatch", len(all))
	}

	// ForkMany must fail closed immediately before starting any workers.
	if _, err := rt.ForkMany(context.Background(), snapName, 3, ForkManyOptions{
		ForkOptions: ForkOptions{NoDaemon: true},
	}); err == nil || !strings.Contains(err.Error(), "mem.page_size") {
		t.Fatalf("ForkMany on mismatched page_size = %v, want mem.page_size mismatch", err)
	}

	// Rollback must fail closed before forking or touching the existing container.
	existing := makeFakeContainer(t, rt, "000000000202", "rb-target", backend, false, false)
	existing.OS = GuestOSLinux
	existing.Arch = arch
	if err := rt.save(existing); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.Rollback(context.Background(), "rb-target", snapName, RollbackOptions{NoDaemon: true}); err == nil || !strings.Contains(err.Error(), "mem.page_size") {
		t.Fatalf("Rollback on mismatched page_size = %v, want mem.page_size mismatch", err)
	}

	// SlotPoolDaemon Prewarm and Claim must reject mismatched TargetPinned BEFORE spawning any slot.
	var spawnCalls atomic.Int32
	daemon, err := NewSlotPoolDaemon(SlotPoolConfig{
		Home:     home,
		PoolSize: 1,
		Shapes:   []int{2},
		Spawner: func(ctx context.Context, cfg SlotPoolConfig, cpus int) (*WarmSlot, error) {
			spawnCalls.Add(1)
			return nil, os.ErrPermission
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer daemon.cache.Close()

	preResp := daemon.handlePrewarm(context.Background(), SlotClaimRPC{Op: "prewarm", SnapDir: snapDir})
	if preResp.OK || !strings.Contains(preResp.Error, "mem.page_size") {
		t.Fatalf("handlePrewarm = %+v, want mem.page_size mismatch error", preResp)
	}
	claimResp := daemon.handleClaim(context.Background(), SlotClaimRPC{
		Op:      "claim",
		SnapDir: snapDir,
		WorkDir: t.TempDir(),
		CPUs:    2,
	})
	if claimResp.OK || !strings.Contains(claimResp.Error, "mem.page_size") {
		t.Fatalf("handleClaim = %+v, want mem.page_size mismatch error", claimResp)
	}
	if got := spawnCalls.Load(); got != 0 {
		t.Fatalf("SlotPoolDaemon spawned %d slot(s) despite TargetPinned mismatch", got)
	}

	// Legacy snapshot without TargetPinned loads cleanly into SnapshotPoolCache.
	legacyDir := rt.snapshotDir("snap-legacy-compat")
	if err := os.MkdirAll(legacyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	legacySnap := &Snapshot{
		Name:       "snap-legacy-compat",
		Backend:    backend,
		OS:         GuestOSLinux,
		Arch:       arch,
		CPUs:       2,
		MemoryMB:   256,
		DiskFormat: "raw",
	}
	if err := writeJSON(filepath.Join(legacyDir, "snapshot.json"), legacySnap); err != nil {
		t.Fatal(err)
	}
	if err := createSparseFile0600(filepath.Join(legacyDir, "ram.bin"), snapshotMinRAMBytes); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacyDir, "state.bin"), makeValidSnapshotStateBytes(snapshotMinRAMBytes, 2), 0o600); err != nil {
		t.Fatal(err)
	}
	cached, _, err := daemon.cache.GetOrLoad(legacyDir)
	if err != nil {
		t.Fatalf("legacy snapshot without TargetPinned rejected by SnapshotPoolCache: %v", err)
	}
	if cached.TargetPinned != nil {
		t.Fatalf("expected nil TargetPinned on legacy snapshot, got %+v", cached.TargetPinned)
	}
}

func TestSnapshotEphemeralPromotesToCow3StandardAndStrict(t *testing.T) {
	home, err := os.MkdirTemp("/tmp", "kido-eph-c3-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(home) })
	rt, err := New(home)
	if err != nil {
		t.Fatal(err)
	}

	backend, arch := testHostBackendAndArch()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	// Helper to set up a running ephemeral container backed by a raw base image.
	setupEphemeral := func(id, name, isolation string) (*Info, string) {
		ctr := makeFakeContainer(t, rt, id, name, backend, true, false)
		info, err := rt.load(ctr.ID)
		if err != nil {
			t.Fatal(err)
		}
		info.OS = GuestOSLinux
		info.Arch = arch
		info.DiskMode = DiskModeEphemeral
		info.Isolation = isolation
		ctrDir := rt.dir(info.ID)
		basePath := filepath.Join(ctrDir, "raw-base.img")
		if err := os.WriteFile(basePath, make([]byte, 8192), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(ctrDir, "key"), priv.Seed(), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(ctrDir, "agent.pub"), pub, 0o600); err != nil {
			t.Fatal(err)
		}
		info.DiskBase = basePath
		if err := rt.save(info); err != nil {
			t.Fatal(err)
		}
		return info, ctrDir
	}

	// 1. Standard ephemeral VM -> promotes directly to KIDOCOW3 (no KIDOCOW2 fallback).
	stdInfo, stdDir := setupEphemeral("000000000301", "eph-std", IsolationStandard)
	var mu sync.Mutex
	var stdCmds []string
	var nextSnapID uint64 = 1
	stopStd := startMockControlSock(t, stdDir, func(cmd string) string {
		mu.Lock()
		stdCmds = append(stdCmds, cmd)
		mu.Unlock()
		switch {
		case cmd == "PAUSE", cmd == "RESUME":
			return "OK"
		case strings.HasPrefix(cmd, "PROMOTE_DISK COW3\t"):
			fields := map[string]string{}
			for _, part := range strings.Split(strings.TrimPrefix(cmd, "PROMOTE_DISK COW3\t"), "\t") {
				k, v, ok := strings.Cut(part, "=")
				if ok {
					fields[k] = v
				}
			}
			if fields["isolation"] != IsolationStandard {
				return "ERR unexpected isolation " + fields["isolation"]
			}
			if _, hasKey := fields["key"]; hasKey {
				return "ERR standard promotion must not pass key"
			}
			if err := requireRegularFile(fields["base"]); err != nil {
				return "ERR missing staged base: " + err.Error()
			}
			_ = os.WriteFile(filepath.Join(fields["arena"], cow3HeaderFileName), []byte("KIDOCOW3"), 0o600)
			mu.Lock()
			sid := nextSnapID
			nextSnapID++
			mu.Unlock()
			_ = writeCow3Tip(filepath.Dir(fields["tip"]), sid)
			return "OK"
		case strings.HasPrefix(cmd, "SNAPSHOT "):
			arg := strings.TrimPrefix(cmd, "SNAPSHOT ")
			dir, _, _ := strings.Cut(arg, "\t")
			_ = os.WriteFile(filepath.Join(dir, "ram.bin"), []byte("ram"), 0o600)
			_ = os.WriteFile(filepath.Join(dir, "state.bin"), []byte("state"), 0o600)
			mu.Lock()
			sid := nextSnapID
			nextSnapID++
			mu.Unlock()
			_ = os.WriteFile(filepath.Join(dir, cow3SnapFileName), []byte(strings.TrimSpace(string(rune('0'+sid)))+"\n"), 0o600)
			return "OK"
		default:
			return "ERR unexpected cmd: " + cmd
		}
	})
	defer stopStd()

	s1, err := rt.CreateSnapshot(context.Background(), "eph-std", "eph-std-s1", SnapshotOptions{})
	if err != nil {
		t.Fatalf("CreateSnapshot(eph-std-s1): %v", err)
	}
	if s1.DiskFormat != DiskFormatCow3 {
		t.Fatalf("s1.DiskFormat = %q, want %q (must not fall back to KIDOCOW2)", s1.DiskFormat, DiskFormatCow3)
	}
	if !strings.HasPrefix(s1.DiskArena, "std-") || s1.DiskSnapID != 2 {
		t.Fatalf("unexpected s1 cow3 fields: arena=%q snapID=%d", s1.DiskArena, s1.DiskSnapID)
	}
	if s1.TargetPinned == nil {
		t.Fatal("s1.TargetPinned is nil")
	}
	if _, err := os.Lstat(filepath.Join(rt.snapshotDir("eph-std-s1"), "disk.cow")); !os.IsNotExist(err) {
		t.Fatalf("legacy disk.cow should not exist in promoted KIDOCOW3 snapshot, stat err=%v", err)
	}
	reloadedStd, err := rt.load(stdInfo.ID)
	if err != nil {
		t.Fatal(err)
	}
	if reloadedStd.DiskFormat != DiskFormatCow3 || reloadedStd.DiskArena != s1.DiskArena || reloadedStd.DiskSnapID != 1 {
		t.Fatalf("promoted container info = format:%q arena:%q snap:%d, want cow3/%s/1", reloadedStd.DiskFormat, reloadedStd.DiskArena, reloadedStd.DiskSnapID, s1.DiskArena)
	}

	// Second snapshot on the same container must reuse the promoted KIDOCOW3 arena without re-promoting.
	mu.Lock()
	stdCmds = nil
	mu.Unlock()
	s2, err := rt.CreateSnapshot(context.Background(), "eph-std", "eph-std-s2", SnapshotOptions{})
	if err != nil {
		t.Fatalf("CreateSnapshot(eph-std-s2): %v", err)
	}
	if s2.DiskFormat != DiskFormatCow3 || s2.DiskArena != s1.DiskArena || s2.DiskSnapID != 3 {
		t.Fatalf("unexpected s2 cow3 fields: format=%q arena=%q snapID=%d", s2.DiskFormat, s2.DiskArena, s2.DiskSnapID)
	}
	mu.Lock()
	for _, c := range stdCmds {
		if strings.HasPrefix(c, "PROMOTE_DISK ") {
			mu.Unlock()
			t.Fatalf("second snapshot unexpectedly sent PROMOTE_DISK again: %v", stdCmds)
		}
	}
	mu.Unlock()

	// 2. Strict ephemeral VM -> promotes to strict-* encrypted KIDOCOW3 arena with master.key.
	strictInfo, strictDir := setupEphemeral("000000000302", "eph-strict", IsolationStrict)
	failPromote := true
	writeKeyFile := true
	var strictArenaSeen string
	stopStrict := startMockControlSock(t, strictDir, func(cmd string) string {
		switch {
		case cmd == "PAUSE", cmd == "RESUME":
			return "OK"
		case strings.HasPrefix(cmd, "PROMOTE_DISK COW3\t"):
			fields := map[string]string{}
			for _, part := range strings.Split(strings.TrimPrefix(cmd, "PROMOTE_DISK COW3\t"), "\t") {
				k, v, ok := strings.Cut(part, "=")
				if ok {
					fields[k] = v
				}
			}
			strictArenaSeen = fields["arena"]
			if failPromote {
				return "ERR simulated strict promote failure"
			}
			if fields["isolation"] != IsolationStrict {
				return "ERR expected strict isolation"
			}
			if !strings.HasPrefix(filepath.Base(fields["arena"]), "strict-") {
				return "ERR expected strict-* arena dir"
			}
			if fields["key"] != filepath.Join(fields["arena"], cow3KeyFileName) {
				return "ERR unexpected strict key path: " + fields["key"]
			}
			if writeKeyFile {
				_ = os.WriteFile(fields["key"], make([]byte, 32), 0o600)
			}
			_ = writeCow3Tip(filepath.Dir(fields["tip"]), 1)
			return "OK"
		case strings.HasPrefix(cmd, "SNAPSHOT "):
			arg := strings.TrimPrefix(cmd, "SNAPSHOT ")
			dir, _, _ := strings.Cut(arg, "\t")
			_ = os.WriteFile(filepath.Join(dir, "ram.bin"), []byte("ram"), 0o600)
			_ = os.WriteFile(filepath.Join(dir, "state.bin"), []byte("state"), 0o600)
			_ = os.WriteFile(filepath.Join(dir, cow3SnapFileName), []byte("2\n"), 0o600)
			return "OK"
		default:
			return "ERR unexpected cmd: " + cmd
		}
	})
	defer stopStrict()

	// Failed promotion must clean up staged strict arena dir and leave container info unchanged.
	if _, err := rt.CreateSnapshot(context.Background(), "eph-strict", "eph-strict-fail", SnapshotOptions{}); err == nil {
		t.Fatal("expected strict promote failure")
	}
	if strictArenaSeen == "" {
		t.Fatal("expected PROMOTE_DISK COW3 to run for strict ephemeral container")
	}
	if _, err := os.Lstat(strictArenaSeen); !os.IsNotExist(err) {
		t.Fatalf("failed promotion left staged arena dir %s behind (err=%v)", strictArenaSeen, err)
	}
	afterFail, err := rt.load(strictInfo.ID)
	if err != nil {
		t.Fatal(err)
	}
	if afterFail.DiskFormat != "" || afterFail.DiskArena != "" {
		t.Fatalf("failed promotion mutated container info: format=%q arena=%q", afterFail.DiskFormat, afterFail.DiskArena)
	}

	// Missing master.key after strict promotion must fail closed.
	failPromote = false
	writeKeyFile = false
	if _, err := rt.CreateSnapshot(context.Background(), "eph-strict", "eph-strict-nokey", SnapshotOptions{}); err == nil || !strings.Contains(err.Error(), "key file missing") {
		t.Fatalf("expected missing key file failure, got %v", err)
	}
	_ = os.RemoveAll(strictArenaSeen)
	_ = os.Remove(filepath.Join(strictDir, cow3TipFileName))

	// Valid strict promotion succeeds with strict-* arena and IsolationStrict.
	writeKeyFile = true
	strictSnap, err := rt.CreateSnapshot(context.Background(), "eph-strict", "eph-strict-ok", SnapshotOptions{})
	if err != nil {
		t.Fatalf("CreateSnapshot(eph-strict-ok): %v", err)
	}
	if strictSnap.DiskFormat != DiskFormatCow3 || !cow3ArenaIsStrictID(strictSnap.DiskArena) || strictSnap.Isolation != IsolationStrict || strictSnap.DiskSnapID != 2 {
		t.Fatalf("unexpected strict snapshot: %+v", strictSnap)
	}
}

func TestSnapshotEphemeralPromotesToCow3TenantIsolation(t *testing.T) {
	home, err := os.MkdirTemp("/tmp", "kido-eph-c3-ten-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(home) })
	rt, err := NewWithTenant(home, "acme")
	if err != nil {
		t.Fatal(err)
	}

	backend, arch := testHostBackendAndArch()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	ctr := makeFakeContainer(t, rt, "000000000401", "eph-tenant", backend, true, false)
	info, err := rt.load(ctr.ID)
	if err != nil {
		t.Fatal(err)
	}
	info.OS = GuestOSLinux
	info.Arch = arch
	info.DiskMode = DiskModeEphemeral
	info.Isolation = IsolationTenant
	ctrDir := rt.dir(info.ID)
	basePath := filepath.Join(ctrDir, "raw-base.img")
	if err := os.WriteFile(basePath, make([]byte, 8192), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ctrDir, "key"), priv.Seed(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ctrDir, "agent.pub"), pub, 0o600); err != nil {
		t.Fatal(err)
	}
	info.DiskBase = basePath
	if err := rt.save(info); err != nil {
		t.Fatal(err)
	}

	// Monotonic downgrade checks before calling VMM.
	if err := rt.promoteEphemeralContainerToCow3(info, ctrDir, IsolationStandard, "", "", nil); err == nil || !strings.Contains(err.Error(), "downgrade") {
		t.Fatalf("promoteEphemeralContainerToCow3(tenant->standard) = %v, want downgrade error", err)
	}
	strictCopy := *info
	strictCopy.Isolation = IsolationStrict
	if err := rt.promoteEphemeralContainerToCow3(&strictCopy, ctrDir, IsolationTenant, "", "", nil); err == nil || !strings.Contains(err.Error(), "downgrade") {
		t.Fatalf("promoteEphemeralContainerToCow3(strict->tenant) = %v, want downgrade error", err)
	}

	writeKeyFile := false
	var arenaSeen string
	stop := startMockControlSock(t, ctrDir, func(cmd string) string {
		switch {
		case cmd == "PAUSE", cmd == "RESUME":
			return "OK"
		case strings.HasPrefix(cmd, "PROMOTE_DISK COW3\t"):
			fields := map[string]string{}
			for _, part := range strings.Split(strings.TrimPrefix(cmd, "PROMOTE_DISK COW3\t"), "\t") {
				k, v, ok := strings.Cut(part, "=")
				if ok {
					fields[k] = v
				}
			}
			arenaSeen = fields["arena"]
			if fields["isolation"] != IsolationTenant {
				return "ERR expected tenant isolation, got " + fields["isolation"]
			}
			if !strings.HasPrefix(filepath.Base(fields["arena"]), "tenant-") {
				return "ERR expected tenant-* arena dir"
			}
			if filepath.Dir(fields["arena"]) != rt.arenasDir() {
				return "ERR arena escaped tenant arenasDir: " + fields["arena"]
			}
			if fields["key"] != filepath.Join(fields["arena"], cow3KeyFileName) {
				return "ERR expected tenant master.key path, got " + fields["key"]
			}
			if writeKeyFile {
				_ = os.WriteFile(fields["key"], make([]byte, 32), 0o600)
			}
			_ = writeCow3Tip(filepath.Dir(fields["tip"]), 1)
			return "OK"
		case strings.HasPrefix(cmd, "SNAPSHOT "):
			arg := strings.TrimPrefix(cmd, "SNAPSHOT ")
			dir, _, _ := strings.Cut(arg, "\t")
			_ = os.WriteFile(filepath.Join(dir, "ram.bin"), []byte("ram"), 0o600)
			_ = os.WriteFile(filepath.Join(dir, "state.bin"), []byte("state"), 0o600)
			_ = os.WriteFile(filepath.Join(dir, cow3SnapFileName), []byte("2\n"), 0o600)
			return "OK"
		default:
			return "ERR unexpected cmd: " + cmd
		}
	})
	defer stop()

	// Missing master.key after tenant promotion must fail closed.
	if _, err := rt.CreateSnapshot(context.Background(), "eph-tenant", "eph-tenant-nokey", SnapshotOptions{}); err == nil || !strings.Contains(err.Error(), "key file missing") {
		t.Fatalf("expected missing key file error for tenant promotion, got %v", err)
	}
	_ = os.RemoveAll(arenaSeen)
	_ = os.Remove(filepath.Join(ctrDir, cow3TipFileName))

	// Valid tenant promotion succeeds inside KIDO_HOME/tenants/acme/arenas/tenant-* with encryption key.
	writeKeyFile = true
	snap, err := rt.CreateSnapshot(context.Background(), "eph-tenant", "eph-tenant-ok", SnapshotOptions{})
	if err != nil {
		t.Fatalf("CreateSnapshot(eph-tenant-ok): %v", err)
	}
	if snap.DiskFormat != DiskFormatCow3 || !strings.HasPrefix(snap.DiskArena, "tenant-") || !cow3ArenaIsEncryptedID(snap.DiskArena) || snap.Isolation != IsolationTenant || snap.DiskSnapID != 2 {
		t.Fatalf("unexpected tenant promoted snapshot: %+v", snap)
	}
	if snap.Labels[TenantLabel] != "acme" {
		t.Fatalf("snap tenant label = %q, want %q", snap.Labels[TenantLabel], "acme")
	}
	if snap.TargetPinned == nil {
		t.Fatal("tenant snapshot TargetPinned is nil")
	}
}

func TestTargetPinnedEnforcedInTenantScopedSnapshotsAndSymlinkBlocked(t *testing.T) {
	home, err := os.MkdirTemp("/tmp", "kido-tp-tenant-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(home) })
	rt, err := NewWithTenant(home, "acme")
	if err != nil {
		t.Fatal(err)
	}

	backend, arch := testHostBackendAndArch()
	origProbe := hostTargetForSnapshot
	t.Cleanup(func() { hostTargetForSnapshot = origProbe })
	hostTargetForSnapshot = func() *engine.TargetDescriptor {
		return makeTestHostTarget(arch, map[string]any{
			"cpu.arch":      arch,
			"mem.page_size": 4096,
		})
	}

	writeTenantSnap := func(name string, snap *Snapshot) string {
		dir := rt.snapshotDir(name)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := writeJSON(filepath.Join(dir, "snapshot.json"), snap); err != nil {
			t.Fatal(err)
		}
		if err := createSparseFile0600(filepath.Join(dir, "ram.bin"), snapshotMinRAMBytes); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "state.bin"), makeValidSnapshotStateBytes(snapshotMinRAMBytes, 2), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "disk.img"), make([]byte, 4096), 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}

	okDir := writeTenantSnap("snap-ok", &Snapshot{
		Name:       "snap-ok",
		Backend:    backend,
		OS:         GuestOSLinux,
		Arch:       arch,
		CPUs:       2,
		MemoryMB:   256,
		DiskFormat: "raw",
		Labels:     map[string]string{TenantLabel: "acme"},
		TargetPinned: &engine.TargetDescriptor{
			Schema: engine.TargetSchemaV1,
			SnapshotPinned: map[string]any{
				"cpu.arch":      arch,
				"mem.page_size": 4096,
			},
		},
	})

	badDir := writeTenantSnap("snap-bad-target", &Snapshot{
		Name:       "snap-bad-target",
		Backend:    backend,
		OS:         GuestOSLinux,
		Arch:       arch,
		CPUs:       2,
		MemoryMB:   256,
		DiskFormat: "raw",
		Labels:     map[string]string{TenantLabel: "acme"},
		TargetPinned: &engine.TargetDescriptor{
			Schema: engine.TargetSchemaV1,
			SnapshotPinned: map[string]any{
				"cpu.arch":      arch,
				"mem.page_size": 65536,
			},
		},
	})

	wrongTenantDir := writeTenantSnap("snap-wrong-tenant", &Snapshot{
		Name:       "snap-wrong-tenant",
		Backend:    backend,
		OS:         GuestOSLinux,
		Arch:       arch,
		CPUs:       2,
		MemoryMB:   256,
		DiskFormat: "raw",
		Labels:     map[string]string{TenantLabel: "other"},
		TargetPinned: &engine.TargetDescriptor{
			Schema: engine.TargetSchemaV1,
			SnapshotPinned: map[string]any{
				"cpu.arch":      arch,
				"mem.page_size": 4096,
			},
		},
	})

	// Symlink escape attempt on snapshot.json inside tenant snapshots dir.
	symDir := rt.snapshotDir("snap-sym-json")
	if err := os.MkdirAll(symDir, 0o700); err != nil {
		t.Fatal(err)
	}
	outsideJSON := filepath.Join(home, "outside-snapshot.json")
	if err := writeJSON(outsideJSON, &Snapshot{
		Name:       "snap-sym-json",
		Backend:    backend,
		OS:         GuestOSLinux,
		Arch:       arch,
		CPUs:       2,
		MemoryMB:   256,
		DiskFormat: "raw",
		Labels:     map[string]string{TenantLabel: "acme"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideJSON, filepath.Join(symDir, "snapshot.json")); err != nil {
		t.Fatal(err)
	}
	if err := createSparseFile0600(filepath.Join(symDir, "ram.bin"), snapshotMinRAMBytes); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(symDir, "state.bin"), makeValidSnapshotStateBytes(snapshotMinRAMBytes, 2), 0o600); err != nil {
		t.Fatal(err)
	}

	workDir := filepath.Join(rt.containersDir(), "vm-check")
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. Runtime.ForTenant checks.
	loadedOK, err := rt.GetSnapshot("snap-ok")
	if err != nil || loadedOK.TargetPinned == nil {
		t.Fatalf("tenant GetSnapshot(snap-ok) = (%+v, %v), want valid TargetPinned", loadedOK, err)
	}
	if _, err := rt.Fork(context.Background(), "snap-bad-target", ForkOptions{NoDaemon: true}); err == nil || !strings.Contains(err.Error(), "mem.page_size") {
		t.Fatalf("tenant Fork(snap-bad-target) = %v, want mem.page_size mismatch", err)
	}
	if _, err := rt.GetSnapshot("snap-wrong-tenant"); err == nil || !strings.Contains(err.Error(), "tenant label") {
		t.Fatalf("tenant GetSnapshot(snap-wrong-tenant) = %v, want tenant label mismatch", err)
	}
	if _, err := rt.GetSnapshot("snap-sym-json"); err == nil {
		t.Fatal("tenant GetSnapshot(snap-sym-json) unexpectedly followed symlinked snapshot.json")
	}

	// 2. SlotPoolDaemon tenant-scoped prewarm & claim checks (with zero slots spawned).
	var spawnCalls atomic.Int32
	daemon, err := NewSlotPoolDaemon(SlotPoolConfig{
		Home:     home,
		PoolSize: 1,
		Shapes:   []int{2},
		Spawner: func(ctx context.Context, cfg SlotPoolConfig, cpus int) (*WarmSlot, error) {
			spawnCalls.Add(1)
			return nil, os.ErrPermission
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer daemon.cache.Close()

	cachedOK, _, err := daemon.cache.GetOrLoad(okDir)
	if err != nil || cachedOK.TargetPinned == nil || cachedOK.TenantLabel != "acme" {
		t.Fatalf("tenant cache.GetOrLoad(snap-ok) = (%+v, %v), want TargetPinned + acme label", cachedOK, err)
	}
	if resp := daemon.handlePrewarm(context.Background(), SlotClaimRPC{Op: "prewarm", TenantID: "acme", Source: "snap-bad-target"}); resp.OK || !strings.Contains(resp.Error, "mem.page_size") {
		t.Fatalf("tenant handlePrewarm(snap-bad-target) = %+v, want mem.page_size mismatch", resp)
	}
	if resp := daemon.handleClaim(context.Background(), SlotClaimRPC{Op: "claim", TenantID: "acme", SnapDir: badDir, WorkDir: workDir, CPUs: 2}); resp.OK || !strings.Contains(resp.Error, "mem.page_size") {
		t.Fatalf("tenant handleClaim(snap-bad-target) = %+v, want mem.page_size mismatch", resp)
	}
	if resp := daemon.handlePrewarm(context.Background(), SlotClaimRPC{Op: "prewarm", TenantID: "acme", Source: "snap-wrong-tenant"}); resp.OK || !strings.Contains(resp.Error, "mismatch") {
		t.Fatalf("tenant handlePrewarm(snap-wrong-tenant) = %+v, want tenant label mismatch", resp)
	}
	if resp := daemon.handleClaim(context.Background(), SlotClaimRPC{Op: "claim", TenantID: "acme", SnapDir: wrongTenantDir, WorkDir: workDir, CPUs: 2}); resp.OK || !strings.Contains(resp.Error, "mismatch") {
		t.Fatalf("tenant handleClaim(snap-wrong-tenant) = %+v, want tenant label mismatch", resp)
	}
	if resp := daemon.handlePrewarm(context.Background(), SlotClaimRPC{Op: "prewarm", TenantID: "acme", Source: "snap-sym-json"}); resp.OK {
		t.Fatalf("tenant handlePrewarm(snap-sym-json) unexpectedly succeeded on symlinked snapshot.json: %+v", resp)
	}
	if resp := daemon.handleClaim(context.Background(), SlotClaimRPC{Op: "claim", TenantID: "acme", SnapDir: symDir, WorkDir: workDir, CPUs: 2}); resp.OK {
		t.Fatalf("tenant handleClaim(snap-sym-json) unexpectedly succeeded on symlinked snapshot.json: %+v", resp)
	}
	if got := spawnCalls.Load(); got != 0 {
		t.Fatalf("SlotPoolDaemon spawned %d slot(s) despite tenant target/label/symlink rejections", got)
	}
}
