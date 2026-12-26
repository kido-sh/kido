package runtime

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestResolveCow3DiskSettingsPrecedenceAndMonotonicStrict(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "disk.conf")
	if err := os.WriteFile(conf, []byte("# comment\npreset = \"large-blob\" # inline\nisolation = 'strict'\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Conf sets large-blob + strict; CLI preset overrides preset while isolation stays strict.
	mode, preset, absConf, opts, iso, err := ResolveCow3DiskSettings("", "", DiskModeAuto, DiskPresetEphemeral, conf, []string{"sync_mode=none"}, false)
	if err != nil {
		t.Fatalf("ResolveCow3DiskSettings: %v", err)
	}
	if mode != DiskModeEphemeral || preset != DiskPresetEphemeral || absConf != conf || iso != IsolationStrict {
		t.Fatalf("got (mode=%q preset=%q conf=%q iso=%q), want (ephemeral, ephemeral, %q, strict)", mode, preset, absConf, iso, conf)
	}
	if !slices.Equal(opts, []string{"sync_mode=none"}) {
		t.Fatalf("opts = %v, want [sync_mode=none]", opts)
	}

	// Monotonic strict: base strict inherits strict when requested is empty.
	_, _, _, _, effIso, err := ResolveCow3DiskSettings(IsolationStrict, "", DiskModePersistent, "", "", nil, false)
	if err != nil || effIso != IsolationStrict {
		t.Fatalf("inherit strict = (%q, %v), want (strict, nil)", effIso, err)
	}

	// Monotonic strict: explicit downgrade from base strict fails closed.
	if _, _, _, _, _, err := ResolveCow3DiskSettings(IsolationStrict, IsolationStandard, DiskModePersistent, "", "", nil, false); err == nil {
		t.Fatal("expected downgrade from base strict to standard to fail")
	}

	// Monotonic strict: --disk-conf and --disk-opt (including comma-separated) cannot downgrade strict.
	stdConf := filepath.Join(dir, "std.conf")
	if err := os.WriteFile(stdConf, []byte("isolation = standard\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, _, err := ResolveCow3DiskSettings(IsolationStrict, "", DiskModePersistent, "", stdConf, nil, false); err == nil {
		t.Fatal("expected --disk-conf isolation=standard to fail against strict base")
	}
	if _, _, _, _, _, err := ResolveCow3DiskSettings("", "", DiskModePersistent, "", conf, []string{"isolation=standard"}, false); err == nil {
		t.Fatal("expected --disk-opt isolation=standard to fail against strict conf")
	}
	if _, _, _, _, _, err := ResolveCow3DiskSettings("", IsolationStrict, DiskModePersistent, "", "", []string{"isolation=standard"}, false); err == nil {
		t.Fatal("expected --disk-opt isolation=standard to fail against --isolation=strict")
	}
	if _, _, _, _, _, err := ResolveCow3DiskSettings("", "", DiskModePersistent, "", "", []string{"isolation=strict,isolation=standard"}, false); err == nil {
		t.Fatal("expected comma-separated strict downgrade to fail")
	}
	if _, _, _, _, _, err := ResolveCow3DiskSettings("", IsolationStrict, DiskModePersistent, "", "", []string{"sync_mode=full,isolation=standard"}, false); err == nil {
		t.Fatal("expected comma-separated downgrade after sync_mode to fail")
	}
	_, _, _, expandedOpts, upgradedIso, err := ResolveCow3DiskSettings("", "", DiskModePersistent, "", "", []string{"sync_mode=full,isolation=strict"}, false)
	if err != nil || upgradedIso != IsolationStrict || !slices.Equal(expandedOpts, []string{"sync_mode=full", "isolation=strict"}) {
		t.Fatalf("comma-separated upgrade = (%v, %q, %v), want ([sync_mode=full isolation=strict], strict, nil)", expandedOpts, upgradedIso, err)
	}

	// INI section headers and semicolon comments must be rejected to match Rust parse_conf_str.
	badSectionConf := filepath.Join(dir, "bad-section.conf")
	if err := os.WriteFile(badSectionConf, []byte("[disk]\npreset = balanced\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, _, err := ResolveCow3DiskSettings("", "", DiskModeAuto, "", badSectionConf, nil, false); err == nil {
		t.Fatal("expected INI [section] header in disk.conf to fail")
	}
	badSemiConf := filepath.Join(dir, "bad-semi.conf")
	if err := os.WriteFile(badSemiConf, []byte("; semicolon comment\npreset = balanced\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, _, err := ResolveCow3DiskSettings("", "", DiskModeAuto, "", badSemiConf, nil, false); err == nil {
		t.Fatal("expected semicolon comment in disk.conf to fail")
	}

	// Invalid preset / bad opt syntax rejected.
	if _, _, _, _, _, err := ResolveCow3DiskSettings("", "", DiskModeAuto, "unknown-preset", "", nil, false); err == nil {
		t.Fatal("expected invalid preset error")
	}
	if _, _, _, _, _, err := ResolveCow3DiskSettings("", "", DiskModeAuto, "", "", []string{"no_equals_sign"}, false); err == nil {
		t.Fatal("expected invalid disk-opt error")
	}
}

func TestFormatSlotClaimPayloadCow3FieldsAndValidation(t *testing.T) {
	req := SlotClaimRPC{
		Op:              "claim",
		WorkDir:         "/tmp/ctr",
		DiskMode:        DiskModePersistent,
		DiskBase:        "/tmp/arenas/strict-abcdef123456/base.img",
		DiskPreset:      DiskPresetLargeBlob,
		DiskConf:        "/tmp/disk.conf",
		DiskOpts:        []string{"sync_mode=full", "ram_budget=64MiB"},
		DiskCow3Arena:   "/tmp/arenas/strict-abcdef123456",
		DiskCow3Snap:    19,
		DiskCow3TipFile: "/tmp/ctr/cow3.tip",
		DiskKeyFile:     "/tmp/arenas/strict-abcdef123456/master.key",
		Isolation:       IsolationStrict,
	}
	payload, err := formatSlotClaimPayload(req, false, "")
	if err != nil {
		t.Fatalf("formatSlotClaimPayload: %v", err)
	}
	for _, want := range []string{
		"disk_preset=large-blob\n",
		"disk_conf=/tmp/disk.conf\n",
		"disk_opt=sync_mode=full\n",
		"disk_opt=ram_budget=64MiB\n",
		"disk_cow3_arena=/tmp/arenas/strict-abcdef123456\n",
		"disk_cow3_snap=19\n",
		"disk_cow3_tip_file=/tmp/ctr/cow3.tip\n",
		"disk_key_file=/tmp/arenas/strict-abcdef123456/master.key\n",
		"isolation=strict\n",
	} {
		if !strings.Contains(payload, want) {
			t.Errorf("slot claim payload missing %q:\n%s", want, payload)
		}
	}

	// Explicit zero DiskQuota with DiskQuotaSet=true must still emit disk_quota=0 to override disk.conf.
	zeroQuotaReq := req
	zeroQuotaReq.DiskQuota = 0
	zeroQuotaReq.DiskQuotaSet = true
	zeroPayload, err := formatSlotClaimPayload(zeroQuotaReq, false, "")
	if err != nil {
		t.Fatalf("formatSlotClaimPayload(zero quota): %v", err)
	}
	if !strings.Contains(zeroPayload, "disk_quota=0\n") {
		t.Fatalf("expected disk_quota=0 in payload:\n%s", zeroPayload)
	}

	// Mixing DiskCow3Arena with DiskLayers must fail closed.
	bad := req
	bad.DiskLayers = []string{"layers/layer-0.cow"}
	if _, err := formatSlotClaimPayload(bad, false, ""); err == nil {
		t.Fatal("expected error combining DiskCow3Arena with DiskLayers")
	}

	// Exceeding cow3MaxDiskOpts must fail closed.
	tooMany := req
	tooMany.DiskOpts = make([]string, cow3MaxDiskOpts+1)
	for i := range tooMany.DiskOpts {
		tooMany.DiskOpts[i] = "sync_mode=full"
	}
	if _, err := formatSlotClaimPayload(tooMany, false, ""); err == nil {
		t.Fatal("expected error for >64 disk_opt entries")
	}
}

func TestRustVMMArgsCow3AndLegacyBackwardCompat(t *testing.T) {
	home := privateTempDir(t)
	rt, err := New(home)
	if err != nil {
		t.Fatal(err)
	}
	arenaID := "strict-aabbccddeeff"
	arenaDir := filepath.Join(home, "arenas", arenaID)
	if err := os.MkdirAll(arenaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	basePath := filepath.Join(arenaDir, cow3BaseFileName)
	keyPath := filepath.Join(arenaDir, cow3KeyFileName)
	if err := os.WriteFile(basePath, make([]byte, 4096), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, bytes.Repeat([]byte{0x42}, 32), 0o600); err != nil {
		t.Fatal(err)
	}

	ctrDir := filepath.Join(home, "containers", "0123456789ab")
	if err := os.MkdirAll(ctrDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeCow3Tip(ctrDir, 27); err != nil {
		t.Fatal(err)
	}

	info := &Info{
		ID:         "0123456789ab",
		Name:       "cow3-strict",
		CPUs:       2,
		MemoryMB:   512,
		Backend:    backendHVF,
		DiskFormat: DiskFormatCow3,
		DiskArena:  arenaID,
		DiskSnapID: 1,
		DiskMode:   DiskModePersistent,
		DiskPreset: DiskPresetBalanced,
		DiskOpts:   []string{"sync_mode=full"},
		Isolation:  IsolationStrict,
	}
	cow3Args, err := rt.rustVMMCow3DiskArgs(info, ctrDir)
	if err != nil {
		t.Fatalf("rustVMMCow3DiskArgs: %v", err)
	}
	bootArgs := rustVMMBootArgsWithDisk(info, "/img", "02:dc:72:01:02:03", 40001, nil, nil, false, cow3Args, nil)
	joined := strings.Join(bootArgs, " ")
	for _, want := range []string{
		"--disk-mode persistent",
		"--disk-base " + basePath,
		"--disk-cow3-arena " + arenaDir,
		"--disk-cow3-snap 27",
		"--disk-cow3-tip-file " + filepath.Join(ctrDir, cow3TipFileName),
		"--disk-key-file " + keyPath,
		"--disk-preset balanced",
		"--disk-opt sync_mode=full",
		"--isolation strict",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("boot args missing %q:\n%s", want, joined)
		}
	}

	// Legacy KIDOCOW2 restore args remain unchanged when cow3DiskArgs is nil.
	legacy := &Info{
		ID:         "fedcba987654",
		CPUs:       2,
		MemoryMB:   512,
		DiskMode:   DiskModePersistent,
		DiskLayers: []string{"layers/layer-0.cow"},
	}
	legacyArgs := rustVMMRestoreArgs(legacy, "/snap", "02:dc:72:fe:dc:ba", 40002, nil, nil, true, nil, 3)
	legacyJoined := strings.Join(legacyArgs, " ")
	for _, want := range []string{"--disk-mode persistent", "--disk-base base.img", "--disk disk.cow", "--disk-layer layers/layer-0.cow"} {
		if !strings.Contains(legacyJoined, want) {
			t.Errorf("legacy restore args missing %q:\n%s", want, legacyJoined)
		}
	}
}

func findTestRustVMMBinary(t *testing.T) string {
	t.Helper()
	candidates := []string{
		filepath.Join("..", "..", "vmm-linux", "target", "debug", "kido-vmm"),
		filepath.Join("..", "..", "vmm-linux", "target", "release", "kido-vmm"),
		HVFVMMPath(),
		VMMPath(),
	}
	for _, p := range candidates {
		if p == "" {
			continue
		}
		if abs, err := filepath.Abs(p); err == nil {
			if st, serr := os.Stat(abs); serr == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0 {
				return abs
			}
		}
	}
	return ""
}

func TestCow3RuntimeIntegrationDepth14StrictAndTargetResolution(t *testing.T) {
	vmmBin := findTestRustVMMBinary(t)
	if vmmBin == "" {
		t.Skip("Rust kido-vmm binary not built; skipping live cow3 CLI integration test")
	}

	home := privateTempDir(t)
	rt, err := New(home)
	if err != nil {
		t.Fatal(err)
	}
	rt.vmmPath = vmmBin

	baseImg := filepath.Join(t.TempDir(), "base.img")
	baseData := make([]byte, 256*1024)
	for i := range baseData {
		baseData[i] = byte((i*31 + 7) & 0xff)
	}
	if err := os.WriteFile(baseImg, baseData, 0o600); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()

	// 1. Standard arena: chain 14 nested branches (> old cowMaxChainDepth=8), delete intermediate, inspect, gc, compact, flatten.
	stdID, initRes, err := rt.Cow3InitArena(ctx, backendHVF, baseImg, IsolationStandard, DiskPresetBalanced, "", nil)
	if err != nil {
		t.Fatalf("Cow3InitArena(standard): %v", err)
	}
	if initRes.Format != "KIDOCOW3" || initRes.Encrypted || initRes.Isolation != IsolationStandard {
		t.Fatalf("unexpected standard init result: %+v", initRes)
	}

	var parent uint64
	snaps := make([]uint64, 0, 14)
	for range 14 {
		id, berr := rt.Cow3Branch(ctx, backendHVF, stdID, parent)
		if berr != nil {
			t.Fatalf("Cow3Branch(parent=%d): %v", parent, berr)
		}
		snaps = append(snaps, id)
		parent = id
	}

	// Delete intermediate snapshots in O(1) while leaving leaf snapshot intact.
	for _, mid := range snaps[3:9] {
		if err := rt.Cow3Delete(ctx, backendHVF, stdID, mid); err != nil {
			t.Fatalf("Cow3Delete(%d): %v", mid, err)
		}
	}

	target, err := rt.ResolveCow3Target(stdID)
	if err != nil {
		t.Fatalf("ResolveCow3Target(%s): %v", stdID, err)
	}
	inspectRes, err := rt.Cow3InspectTarget(ctx, target, true)
	if err != nil {
		t.Fatalf("Cow3InspectTarget: %v", err)
	}
	if inspectRes.SnapshotCount != 8 {
		t.Fatalf("SnapshotCount = %d, want 8 after deleting 6 of 14", inspectRes.SnapshotCount)
	}
	zeroGrace := uint64(0)
	if _, err := rt.Cow3GCTarget(ctx, target, &zeroGrace, "", nil); err != nil {
		t.Fatalf("Cow3GCTarget: %v", err)
	}
	ratio := uint8(90)
	cmpRes, err := rt.Cow3CompactTarget(ctx, target, &ratio, &zeroGrace, false, "", nil)
	if err != nil {
		t.Fatalf("Cow3CompactTarget: %v", err)
	}
	if cmpRes.LiveSnaps != 8 || cmpRes.ManifestBytesBefore == 0 || cmpRes.ManifestBytesAfter == 0 {
		t.Fatalf("unexpected Cow3CompactResult fields: %+v", cmpRes)
	}

	// --verify on a target missing base.img must fail closed.
	missingBaseTarget := target
	missingBaseTarget.BasePath = ""
	if _, err := rt.Cow3InspectTarget(ctx, missingBaseTarget, true); err == nil {
		t.Fatal("expected Cow3InspectTarget(verify=true) with empty BasePath to fail closed")
	}

	flatOut := filepath.Join(t.TempDir(), "flat.img")
	if _, err := rt.Cow3Flatten(ctx, backendHVF, stdID, snaps[len(snaps)-1], flatOut); err != nil {
		t.Fatalf("Cow3Flatten: %v", err)
	}
	gotFlat, err := os.ReadFile(flatOut)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotFlat, baseData) {
		t.Fatal("flattened image bytes mismatch base image")
	}

	// 2. Strict arena: verify encrypted flag, 0600 master.key, and standard -> persistent strict fork upgrade.
	strictID, strictInit, err := rt.Cow3InitArena(ctx, backendHVF, baseImg, IsolationStrict, DiskPresetLargeBlob, "", nil)
	if err != nil {
		t.Fatalf("Cow3InitArena(strict): %v", err)
	}
	if !strictInit.Encrypted || strictInit.Isolation != IsolationStrict || strictInit.Profile != DiskPresetLargeBlob {
		t.Fatalf("unexpected strict init result: %+v", strictInit)
	}
	strictDir, err := rt.cow3ArenaDir(strictID)
	if err != nil {
		t.Fatal(err)
	}
	kst, err := os.Stat(filepath.Join(strictDir, cow3KeyFileName))
	if err != nil || kst.Mode().Perm() != 0o600 || kst.Size() != 32 {
		t.Fatalf("strict master.key invalid: stat=%v err=%v", kst, err)
	}

	// Standard -> persistent strict fork upgrade creates a new strict-* arena.
	dstDir := t.TempDir()
	upgradeInfo := &Info{
		ID:         "112233445566",
		Name:       "strict-upgrade",
		Backend:    backendHVF,
		DiskMode:   DiskModePersistent,
		Isolation:  IsolationStrict,
		DiskPreset: DiskPresetBalanced,
	}
	stdSnap := &Snapshot{
		Name:       "std-leaf",
		Backend:    backendHVF,
		DiskFormat: DiskFormatCow3,
		DiskArena:  stdID,
		DiskSnapID: snaps[len(snaps)-1],
		Isolation:  IsolationStandard,
		Created:    time.Now().UTC(),
	}
	cleanupFn, err := rt.forkCow3FromSnapshot(ctx, upgradeInfo, stdSnap, dstDir, false)
	if err != nil {
		t.Fatalf("forkCow3FromSnapshot(strict upgrade): %v", err)
	}
	defer cleanupFn()
	if !cow3ArenaIsStrictID(upgradeInfo.DiskArena) || upgradeInfo.DiskArena == stdID {
		t.Fatalf("expected isolated strict-* arena, got %q", upgradeInfo.DiskArena)
	}

	// Ephemeral fork from a live-container temporary snapshot (ephemSnap=true) branches an owned
	// child tip so deleting the temporary parent snapshot never invalidates the child.
	ephemDst := t.TempDir()
	ephemInfo := &Info{
		ID:        "223344556677",
		Name:      "ephem-live-fork",
		Backend:   backendHVF,
		DiskMode:  DiskModeEphemeral,
		Isolation: IsolationStandard,
	}
	ephemCleanup, err := rt.forkCow3FromSnapshot(ctx, ephemInfo, stdSnap, ephemDst, true)
	if err != nil {
		t.Fatalf("forkCow3FromSnapshot(ephem live): %v", err)
	}
	if ephemInfo.DiskSnapID == 0 || ephemInfo.DiskSnapID == stdSnap.DiskSnapID {
		t.Fatalf("ephemeral live fork must branch distinct child snap, got %d (parent %d)", ephemInfo.DiskSnapID, stdSnap.DiskSnapID)
	}
	if tipID, terr := readCow3SnapFile(filepath.Join(ephemDst, cow3TipFileName)); terr != nil || tipID != ephemInfo.DiskSnapID {
		t.Fatalf("ephemeral live fork missing cow3.tip: id=%d err=%v", tipID, terr)
	}
	_, _, _, tipFile, _, cerr := rt.cow3VMMDiskConfig(ephemInfo, ephemDst)
	if cerr != nil || tipFile != "" {
		t.Fatalf("ephemeral live fork must pass empty tipFile to VMM, got (%q, %v)", tipFile, cerr)
	}
	ephemCleanup()

	// Deleting the sole snapshot in a strict arena with pruneIfEmpty=true zeroizes key and removes dir.
	strictSnap, err := rt.Cow3Branch(ctx, backendHVF, strictID, 0)
	if err != nil {
		t.Fatalf("Cow3Branch(strict): %v", err)
	}
	pruned, err := rt.Cow3DeleteWithPrune(ctx, backendHVF, strictID, strictSnap, true)
	if err != nil || !pruned {
		t.Fatalf("Cow3DeleteWithPrune(strict) = (%v, %v), want (true, nil)", pruned, err)
	}
	if _, serr := os.Lstat(strictDir); !os.IsNotExist(serr) {
		t.Fatalf("expected pruned strict arena dir %s to be removed, lstat err=%v", strictDir, serr)
	}

	// RemoveSnapshot succeeds idempotently even if the underlying COW3 snap ID was already deleted.
	orphanSnapID, err := rt.Cow3Branch(ctx, backendHVF, stdID, 0)
	if err != nil {
		t.Fatalf("Cow3Branch(orphan): %v", err)
	}
	if err := rt.Cow3Delete(ctx, backendHVF, stdID, orphanSnapID); err != nil {
		t.Fatalf("Cow3Delete(orphan): %v", err)
	}
	orphanDir := filepath.Join(home, "snapshots", "orphan-cow3")
	if err := os.MkdirAll(orphanDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeJSON(filepath.Join(orphanDir, "snapshot.json"), &Snapshot{
		Name:       "orphan-cow3",
		OS:         GuestOSLinux,
		Arch:       GuestArchARM64,
		Backend:    backendHVF,
		DiskFormat: DiskFormatCow3,
		DiskArena:  stdID,
		DiskSnapID: orphanSnapID,
		Created:    time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := rt.RemoveSnapshot("orphan-cow3"); err != nil {
		t.Fatalf("RemoveSnapshot on already-deleted COW3 snap_id failed: %v", err)
	}

	// ListCow3Targets discovers the 2 remaining arenas (stdID and upgradeInfo.DiskArena).
	targets, err := rt.ListCow3Targets()
	if err != nil {
		t.Fatalf("ListCow3Targets: %v", err)
	}
	if len(targets) != 2 {
		t.Fatalf("ListCow3Targets len = %d, want 2", len(targets))
	}
}

func TestRollbackRejectsStrictToStandardDowngrade(t *testing.T) {
	home := privateTempDir(t)
	rt, err := New(home)
	if err != nil {
		t.Fatal(err)
	}
	curBackend := backendVZ
	curArch := GuestArchARM64
	if goruntime.GOOS == "linux" {
		curBackend = backendKVM
		curArch = goruntime.GOARCH
	} else if checkSnapshotPlatform(backendHVF, GuestArchARM64) == nil {
		curBackend = backendHVF
	}
	ctrDir := filepath.Join(home, "containers", "abcdef012345")
	if err := os.MkdirAll(ctrDir, 0o700); err != nil {
		t.Fatal(err)
	}
	strictInfo := &Info{
		ID:        "abcdef012345",
		Name:      "strict-ctr",
		OS:        GuestOSLinux,
		Arch:      curArch,
		Backend:   curBackend,
		Isolation: IsolationStrict,
	}
	if err := rt.save(strictInfo); err != nil {
		t.Fatal(err)
	}
	snapDir := filepath.Join(home, "snapshots", "std-snap")
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	stdSnap := &Snapshot{
		Name:      "std-snap",
		OS:        GuestOSLinux,
		Arch:      curArch,
		Backend:   curBackend,
		Isolation: IsolationStandard,
		Created:   time.Now().UTC(),
	}
	if err := writeJSON(filepath.Join(snapDir, "snapshot.json"), stdSnap); err != nil {
		t.Fatal(err)
	}
	_, err = rt.Rollback(context.Background(), "strict-ctr", "std-snap", RollbackOptions{
		Isolation: IsolationStandard,
	})
	if err == nil || !strings.Contains(err.Error(), "cannot downgrade") {
		t.Fatalf("expected strict-to-standard rollback downgrade error, got %v", err)
	}

	// Rolling back a standard container onto a strict snapshot with default (empty) Isolation
	// must inherit strict rather than falsely failing with a downgrade error.
	stdCtrDir := filepath.Join(home, "containers", "fedcba987654")
	if err := os.MkdirAll(stdCtrDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := rt.save(&Info{
		ID:        "fedcba987654",
		Name:      "std-ctr",
		OS:        GuestOSLinux,
		Arch:      curArch,
		Backend:   curBackend,
		Isolation: IsolationStandard,
	}); err != nil {
		t.Fatal(err)
	}
	strictSnapDir := filepath.Join(home, "snapshots", "strict-snap")
	if err := os.MkdirAll(strictSnapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeJSON(filepath.Join(strictSnapDir, "snapshot.json"), &Snapshot{
		Name:       "strict-snap",
		OS:         GuestOSLinux,
		Arch:       curArch,
		Backend:    curBackend,
		DiskFormat: DiskFormatCow3,
		DiskArena:  "strict-000000000000",
		DiskSnapID: 1,
		Isolation:  IsolationStrict,
		Created:    time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	_, err = rt.Rollback(context.Background(), "std-ctr", "strict-snap", RollbackOptions{})
	if err != nil && strings.Contains(err.Error(), "cannot downgrade") {
		t.Fatalf("rollback of standard container to strict snapshot falsely rejected as downgrade: %v", err)
	}
}

func TestSlotDaemonHandleForkPreservesEmptyIsolationAndRejectsStrictDowngrade(t *testing.T) {
	var seenIso string
	stdDaemon, err := NewSlotPoolDaemon(SlotPoolConfig{
		Home:       t.TempDir(),
		SocketPath: filepath.Join(t.TempDir(), "std.sock"),
		Isolation:  IsolationStandard,
		ForkHandler: func(ctx context.Context, req *ForkRPCRequest) (*ForkRPCResult, error) {
			seenIso = req.Isolation
			return &ForkRPCResult{ID: "112233445566", Name: "f1", State: "running"}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp := stdDaemon.handleFork(context.Background(), SlotClaimRPC{
		Op:   "fork",
		Fork: &ForkRPCRequest{Source: "s-strict"},
	})
	if !resp.OK {
		t.Fatalf("standard daemon handleFork failed: %+v", resp)
	}
	if seenIso != "" {
		t.Fatalf("standard daemon handleFork overwrote empty Isolation to %q; strict snapshots must inherit strict", seenIso)
	}

	// Relative diskConf paths must be rejected across claim, fork, and rollback RPCs.
	if r := stdDaemon.handleClaim(context.Background(), SlotClaimRPC{
		Op:       "claim",
		SnapDir:  "/tmp/snap",
		WorkDir:  "/tmp/work",
		DiskConf: "relative.conf",
	}); r.OK || !strings.Contains(r.Error, "absolute path") {
		t.Fatalf("expected handleClaim to reject relative diskConf, got %+v", r)
	}
	if r := stdDaemon.handleFork(context.Background(), SlotClaimRPC{
		Op:   "fork",
		Fork: &ForkRPCRequest{Source: "s1", DiskConf: "relative.conf"},
	}); r.OK || !strings.Contains(r.Error, "absolute path") {
		t.Fatalf("expected handleFork to reject relative diskConf, got %+v", r)
	}
	if r := stdDaemon.handleRollback(context.Background(), SlotClaimRPC{
		Op:       "rollback",
		Rollback: &RollbackRPCRequest{Container: "c1", Snapshot: "s1", DiskConf: "relative.conf"},
	}); r.OK || !strings.Contains(r.Error, "absolute path") {
		t.Fatalf("expected handleRollback to reject relative diskConf, got %+v", r)
	}

	strictDaemon, err := NewSlotPoolDaemon(SlotPoolConfig{
		Home:       t.TempDir(),
		SocketPath: filepath.Join(t.TempDir(), "strict.sock"),
		Isolation:  IsolationStrict,
		ForkHandler: func(ctx context.Context, req *ForkRPCRequest) (*ForkRPCResult, error) {
			return &ForkRPCResult{ID: "112233445566", Name: "f2", State: "running"}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	downgradeResp := strictDaemon.handleFork(context.Background(), SlotClaimRPC{
		Op: "fork",
		Fork: &ForkRPCRequest{
			Source:   "s1",
			DiskOpts: []string{"sync_mode=full,isolation=standard"},
		},
	})
	if downgradeResp.OK || !strings.Contains(downgradeResp.Error, strictDaemonDowngradeMsg) {
		t.Fatalf("strict daemon must fail closed on comma-separated disk-opt downgrade: %+v", downgradeResp)
	}
}
