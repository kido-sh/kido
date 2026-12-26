package runtime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestCgroupManagerCreateAndAttachFormatting(t *testing.T) {
	root := t.TempDir()
	mgr, err := NewCgroupManager(root)
	if err != nil {
		t.Fatalf("NewCgroupManager(%s): %v", root, err)
	}
	if !mgr.Enabled() || mgr.Root() != root {
		t.Fatalf("unexpected manager state: enabled=%v root=%q", mgr.Enabled(), mgr.Root())
	}

	limits := CgroupLimits{
		CPUQuotaUsec:    200_000,
		CPUPeriodUsec:   100_000,
		MemoryMaxBytes:  512 << 20,
		MemoryHighBytes: 448 << 20,
		IOMax: []string{
			"8:0 rbps=104857600 wbps=52428800 riops=2000 wiops=1000",
			"259:0 rbps=max wbps=209715200",
		},
		PidsMax: 256,
	}
	if err := mgr.CreateAndAttach("acme_01", "vm.alpha-1", 4242, limits); err != nil {
		t.Fatalf("CreateAndAttach: %v", err)
	}

	vmDir := filepath.Join(root, "t-acme_01", "vm-vm.alpha-1")
	assertFile := func(name, want string) {
		t.Helper()
		raw, rerr := os.ReadFile(filepath.Join(vmDir, name))
		if rerr != nil {
			t.Fatalf("read %s: %v", name, rerr)
		}
		if string(raw) != want {
			t.Fatalf("%s = %q, want %q", name, string(raw), want)
		}
	}
	assertFile("cpu.max", "200000 100000\n")
	assertFile("memory.max", strconv.FormatInt(512<<20, 10)+"\n")
	assertFile("memory.high", strconv.FormatInt(448<<20, 10)+"\n")
	assertFile("io.max", "8:0 rbps=104857600 wbps=52428800 riops=2000 wiops=1000\n259:0 rbps=max wbps=209715200\n")
	assertFile("pids.max", "256\n")
	assertFile("cgroup.procs", "4242\n")

	// Zero values use standard defaults: unlimited cpu/memory, default period 100000,
	// default pids.max 512, and omit optional memory.high and io.max files.
	if err := mgr.CreateAndAttach("acme_01", "vm-defaults", 5001, CgroupLimits{}); err != nil {
		t.Fatalf("CreateAndAttach defaults: %v", err)
	}
	defDir := filepath.Join(root, "t-acme_01", "vm-vm-defaults")
	for name, want := range map[string]string{
		"cpu.max":      "max 100000\n",
		"memory.max":   "max\n",
		"pids.max":     "512\n",
		"cgroup.procs": "5001\n",
	} {
		raw, rerr := os.ReadFile(filepath.Join(defDir, name))
		if rerr != nil {
			t.Fatalf("read defaults %s: %v", name, rerr)
		}
		if string(raw) != want {
			t.Fatalf("defaults %s = %q, want %q", name, string(raw), want)
		}
	}
	for _, omitted := range []string{"memory.high", "io.max"} {
		if _, statErr := os.Lstat(filepath.Join(defDir, omitted)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected %s to be omitted for zero limits, stat err=%v", omitted, statErr)
		}
	}

	// Negative PidsMax explicitly writes "max" (unlimited).
	if err := mgr.CreateAndAttach("acme_01", "vm-unlim-pids", 5002, CgroupLimits{PidsMax: -1}); err != nil {
		t.Fatalf("CreateAndAttach unlimited pids: %v", err)
	}
	rawPids, err := os.ReadFile(filepath.Join(root, "t-acme_01", "vm-vm-unlim-pids", "pids.max"))
	if err != nil || string(rawPids) != "max\n" {
		t.Fatalf("unlimited pids.max = (%q, %v), want (\"max\\n\", nil)", string(rawPids), err)
	}

	// DefaultCgroupLimits derives CPU quota and RAM + userspace overhead headroom.
	derived := DefaultCgroupLimits(4, 1024)
	if derived.CPUQuotaUsec != 400_000 || derived.CPUPeriodUsec != 100_000 {
		t.Fatalf("derived CPU limits = (%d, %d)", derived.CPUQuotaUsec, derived.CPUPeriodUsec)
	}
	if derived.MemoryMaxBytes != (1024<<20)+DefaultCgroupMemOverheadBytes {
		t.Fatalf("derived MemoryMaxBytes = %d", derived.MemoryMaxBytes)
	}
	if derived.PidsMax != DefaultCgroupPidsMax {
		t.Fatalf("derived PidsMax = %d", derived.PidsMax)
	}
}

func TestCgroupManagerReadStatsParsingAndFallbacks(t *testing.T) {
	root := t.TempDir()
	mgr, err := NewCgroupManager(root)
	if err != nil {
		t.Fatalf("NewCgroupManager: %v", err)
	}
	if err := mgr.CreateAndAttach("tenant1", "vm01", 1010, DefaultCgroupLimits(2, 512)); err != nil {
		t.Fatalf("CreateAndAttach: %v", err)
	}

	vmDir := filepath.Join(root, "t-tenant1", "vm-vm01")
	cpuStat := strings.Join([]string{
		"usage_usec 1234567",
		"user_usec 900000",
		"system_usec 334567",
		"nr_periods 42",
		"nr_throttled 7",
		"throttled_usec 89012",
		"burst_usec 0",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(vmDir, "cpu.stat"), []byte(cpuStat), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vmDir, "memory.current"), []byte("134217728\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vmDir, "memory.peak"), []byte("201326592\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ioStat := strings.Join([]string{
		"8:0 rbytes=1048576 wbytes=2097152 rios=128 wios=256 dbytes=0 dios=0",
		"259:0 rbytes=4096 wbytes=8192 rios=1 wios=2",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(vmDir, "io.stat"), []byte(ioStat), 0o600); err != nil {
		t.Fatal(err)
	}

	t0 := MonotonicBoottimeNs()
	stats, err := mgr.ReadStats("tenant1", "vm01")
	if err != nil {
		t.Fatalf("ReadStats: %v", err)
	}
	t1 := MonotonicBoottimeNs()
	if stats.TimestampBoottimeNs <= 0 || stats.TimestampBoottimeNs < t0 || stats.TimestampBoottimeNs > t1 {
		t.Fatalf("TimestampBoottimeNs = %d, want within [%d, %d]", stats.TimestampBoottimeNs, t0, t1)
	}
	if stats.CPUUsageUsec != 1234567 || stats.CPUUserUsec != 900000 || stats.CPUSystemUsec != 334567 {
		t.Fatalf("CPU usage mismatch: %+v", stats)
	}
	if stats.CPUNrThrottled != 7 || stats.CPUThrottledUsec != 89012 {
		t.Fatalf("CPU throttle mismatch: %+v", stats)
	}
	if stats.MemoryCurrentBytes != 134217728 || stats.MemoryPeakBytes != 201326592 {
		t.Fatalf("memory stats mismatch: %+v", stats)
	}
	if stats.IOReadBytes != 1048576+4096 || stats.IOWriteBytes != 2097152+8192 {
		t.Fatalf("IO byte totals mismatch: %+v", stats)
	}
	if stats.IOReadIOs != 129 || stats.IOWriteIOs != 258 || len(stats.IODevices) != 2 {
		t.Fatalf("IO op totals/devices mismatch: %+v", stats)
	}
	if stats.IODevices[0].Device != "8:0" || stats.IODevices[1].Device != "259:0" {
		t.Fatalf("unexpected IO devices: %+v", stats.IODevices)
	}

	// Optional memory.peak and io.stat may be absent on older kernels or non-io controllers.
	if err := os.Remove(filepath.Join(vmDir, "memory.peak")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(vmDir, "io.stat")); err != nil {
		t.Fatal(err)
	}
	statsFallback, err := mgr.ReadStats("tenant1", "vm01")
	if err != nil {
		t.Fatalf("ReadStats without optional files: %v", err)
	}
	if statsFallback.MemoryPeakBytes != 0 || statsFallback.IOReadBytes != 0 || len(statsFallback.IODevices) != 0 {
		t.Fatalf("expected zeroed optional fields, got %+v", statsFallback)
	}
	if statsFallback.MemoryCurrentBytes != 134217728 {
		t.Fatalf("MemoryCurrentBytes = %d, want 134217728", statsFallback.MemoryCurrentBytes)
	}
}

func TestCgroupManagerPathTraversalSymlinkAndValidationRejection(t *testing.T) {
	if _, err := NewCgroupManager("relative/cgroup"); err == nil {
		t.Fatal("expected relative cgroup root to be rejected")
	}
	if _, err := NewCgroupManager("/"); err == nil {
		t.Fatal("expected filesystem root '/' to be rejected")
	}
	if _, err := NewCgroupManager("/tmp/bad\nroot"); err == nil {
		t.Fatal("expected control character in root to be rejected")
	}

	root := t.TempDir()
	mgr, err := NewCgroupManager(root)
	if err != nil {
		t.Fatal(err)
	}

	badIDs := []string{
		"",
		"..",
		"../escape",
		"a/b",
		"a\\b",
		".leading-dot",
		"-leading-dash",
		"bad space",
		"bad\x00null",
		"bad\nline",
		"a..b",
		strings.Repeat("a", maxCgroupIDLen+1),
	}
	for _, bad := range badIDs {
		if err := mgr.CreateAndAttach(bad, "vm1", 100, CgroupLimits{}); err == nil {
			t.Fatalf("CreateAndAttach(tenant=%q) unexpectedly succeeded", bad)
		}
		if err := mgr.CreateAndAttach("tenant1", bad, 100, CgroupLimits{}); err == nil {
			t.Fatalf("CreateAndAttach(vm=%q) unexpectedly succeeded", bad)
		}
		if _, err := mgr.ReadStats(bad, "vm1"); err == nil {
			t.Fatalf("ReadStats(tenant=%q) unexpectedly succeeded", bad)
		}
		if err := mgr.Remove("tenant1", bad); err == nil {
			t.Fatalf("Remove(vm=%q) unexpectedly succeeded", bad)
		}
	}

	if err := mgr.CreateAndAttach("tenant1", "vm1", 0, CgroupLimits{}); err == nil {
		t.Fatal("expected pid=0 to be rejected")
	}
	if err := mgr.CreateAndAttach("tenant1", "vm1", -5, CgroupLimits{}); err == nil {
		t.Fatal("expected negative pid to be rejected")
	}

	badIO := []string{
		"",
		"8:0",
		"baddev rbps=1024",
		"8:0 unknown=1024",
		"8:0 rbps=-1",
		"8:0 rbps=1024\n259:0 wbps=1024",
	}
	for _, rule := range badIO {
		if err := mgr.CreateAndAttach("tenant1", "vm1", 100, CgroupLimits{IOMax: []string{rule}}); err == nil {
			t.Fatalf("CreateAndAttach(io.max=%q) unexpectedly succeeded", rule)
		}
	}

	// Refuse symlinked tenant directory, VM directory, and control files (O_NOFOLLOW).
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "t-symtenant")); err != nil {
		t.Fatal(err)
	}
	if err := mgr.CreateAndAttach("symtenant", "vm1", 100, CgroupLimits{}); err == nil {
		t.Fatal("expected symlinked tenant directory to be rejected on CreateAndAttach")
	}
	if _, err := mgr.ReadStats("symtenant", "vm1"); err == nil {
		t.Fatal("expected symlinked tenant directory to be rejected on ReadStats")
	}
	if err := mgr.Remove("symtenant", "vm1"); err == nil {
		t.Fatal("expected symlinked tenant directory to be rejected on Remove")
	}

	if err := os.Mkdir(filepath.Join(root, "t-realtenant"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "t-realtenant", "vm-symvm")); err != nil {
		t.Fatal(err)
	}
	if err := mgr.CreateAndAttach("realtenant", "symvm", 100, CgroupLimits{}); err == nil {
		t.Fatal("expected symlinked VM directory to be rejected")
	}

	realVMDir := filepath.Join(root, "t-realtenant", "vm-symfile")
	if err := os.Mkdir(realVMDir, 0o755); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(outside, "victim.txt")
	if err := os.WriteFile(victim, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(realVMDir, "cgroup.procs")); err != nil {
		t.Fatal(err)
	}
	if err := mgr.CreateAndAttach("realtenant", "symfile", 9999, CgroupLimits{}); err == nil {
		t.Fatal("expected symlinked cgroup.procs to be rejected via O_NOFOLLOW")
	}
	if got, _ := os.ReadFile(victim); string(got) != "untouched" {
		t.Fatalf("symlink victim was modified: %q", string(got))
	}
}

func TestCgroupManagerRemoveAndDisabledNoOp(t *testing.T) {
	// Disabled manager is a graceful no-op for CreateAndAttach/Remove and returns ErrCgroupDisabled on ReadStats.
	disabled, err := NewCgroupManager("")
	if err != nil {
		t.Fatalf("NewCgroupManager(\"\"): %v", err)
	}
	if disabled.Enabled() {
		t.Fatal("expected empty-root CgroupManager to be disabled")
	}
	if err := disabled.CreateAndAttach("t1", "v1", 100, CgroupLimits{}); err != nil {
		t.Fatalf("disabled CreateAndAttach: %v", err)
	}
	if _, err := disabled.ReadStats("t1", "v1"); !errors.Is(err, ErrCgroupDisabled) {
		t.Fatalf("disabled ReadStats err = %v, want ErrCgroupDisabled", err)
	}
	if err := disabled.Remove("t1", "v1"); err != nil {
		t.Fatalf("disabled Remove: %v", err)
	}

	var nilMgr *CgroupManager
	if nilMgr.Enabled() || nilMgr.Root() != "" {
		t.Fatal("expected nil CgroupManager to be disabled")
	}
	if err := nilMgr.CreateAndAttach("t1", "v1", 100, CgroupLimits{}); err != nil {
		t.Fatalf("nil CreateAndAttach: %v", err)
	}
	if err := nilMgr.Remove("t1", "v1"); err != nil {
		t.Fatalf("nil Remove: %v", err)
	}

	root := t.TempDir()
	mgr, err := NewCgroupManager(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.CreateAndAttach("acme", "vm1", 111, CgroupLimits{}); err != nil {
		t.Fatal(err)
	}
	if err := mgr.CreateAndAttach("acme", "vm2", 222, CgroupLimits{}); err != nil {
		t.Fatal(err)
	}

	// Removing vm1 deletes vm-vm1 but keeps t-acme because vm-vm2 still exists.
	if err := mgr.Remove("acme", "vm1"); err != nil {
		t.Fatalf("Remove(vm1): %v", err)
	}
	if _, err := os.Lstat(filepath.Join(root, "t-acme", "vm-vm1")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected vm-vm1 to be removed, err=%v", err)
	}
	if _, err := os.Lstat(filepath.Join(root, "t-acme")); err != nil {
		t.Fatalf("expected t-acme to remain while sibling vm2 exists, err=%v", err)
	}

	// Removing vm2 cleans up both vm-vm2 and now-empty t-acme.
	if err := mgr.Remove("acme", "vm2"); err != nil {
		t.Fatalf("Remove(vm2): %v", err)
	}
	if _, err := os.Lstat(filepath.Join(root, "t-acme")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected empty t-acme to be removed, err=%v", err)
	}

	// Idempotent on missing cgroup.
	if err := mgr.Remove("acme", "vm2"); err != nil {
		t.Fatalf("second Remove(vm2): %v", err)
	}
}

func writeTestSnapFiles(t *testing.T, dir string, ramSize uint64, cpus uint32) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "state.bin"), makeValidSnapshotStateBytes(ramSize, cpus), 0o600); err != nil {
		t.Fatal(err)
	}
	ramFile, err := os.OpenFile(filepath.Join(dir, "ram.bin"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := ramFile.Truncate(int64(ramSize)); err != nil {
		ramFile.Close()
		t.Fatal(err)
	}
	if _, err := ramFile.WriteAt([]byte("SNAP_RAM_HDR"), 0); err != nil {
		ramFile.Close()
		t.Fatal(err)
	}
	if err := ramFile.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestSlotPoolDaemonAttachesCgroupBeforeResumeAndCleansUpOnError(t *testing.T) {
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
	rtFail, err := rootRT.ForTenant("tenant-fail")
	if err != nil {
		t.Fatal(err)
	}
	baseImg := filepath.Join(home, "images", "base.img")
	if err := os.WriteFile(baseImg, make([]byte, 4096), 0o600); err != nil {
		t.Fatal(err)
	}

	snapDirA := filepath.Join(rtA.snapshotsDir(), "snap-a")
	writeTestSnapFiles(t, snapDirA, ramSize, 2)
	workDirA := filepath.Join(rtA.containersDir(), "vm-claim-1")
	if err := os.MkdirAll(workDirA, 0o700); err != nil {
		t.Fatal(err)
	}

	snapDirDefault := filepath.Join(rootRT.snapshotsDir(), "snap-default")
	writeTestSnapFiles(t, snapDirDefault, ramSize, 2)
	workDirDefault := filepath.Join(rootRT.containersDir(), "vm-default-1")
	if err := os.MkdirAll(workDirDefault, 0o700); err != nil {
		t.Fatal(err)
	}

	snapDirFail := filepath.Join(rtFail.snapshotsDir(), "snap-fail")
	writeTestSnapFiles(t, snapDirFail, ramSize, 2)
	workDirFail := filepath.Join(rtFail.containersDir(), "vm-fail-1")
	if err := os.MkdirAll(workDirFail, 0o700); err != nil {
		t.Fatal(err)
	}

	cgRoot := t.TempDir()
	cgMgr, err := NewCgroupManager(cgRoot)
	if err != nil {
		t.Fatal(err)
	}

	sockDir, err := os.MkdirTemp("/tmp", "kido-cg-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "kido-d.sock")

	var nextPID atomic.Int32
	nextPID.Store(61000)
	var failNext atomic.Bool
	var sawTenantAttached atomic.Bool
	var sawDefaultAttached atomic.Bool

	mockSpawner := func(_ context.Context, cfg SlotPoolConfig, cpus int) (*WarmSlot, error) {
		pFD, cFD, err := socketpairUnix()
		if err != nil {
			return nil, err
		}
		pid := int(nextPID.Add(1))
		go func(fd, slotPID int) {
			defer unix.Close(fd)
			payload, fds, rerr := recvClaimWithFDsForTest(fd)
			for _, f := range fds {
				_ = unix.Close(f)
			}
			if rerr != nil || payload == "" {
				return
			}
			if failNext.Load() {
				_, _ = unix.Write(fd, []byte("ERR simulated restore failure\n"))
				return
			}
			// Verify cgroup.procs ALREADY contains slotPID before the slot resumes vCPUs!
			procsA := filepath.Join(cgRoot, "t-tenant-a", "vm-vm-claim-1", "cgroup.procs")
			if raw, err := os.ReadFile(procsA); err == nil && strings.TrimSpace(string(raw)) == strconv.Itoa(slotPID) {
				sawTenantAttached.Store(true)
			}
			procsDef := filepath.Join(cgRoot, "t-default", "vm-vm-default-1", "cgroup.procs")
			if raw, err := os.ReadFile(procsDef); err == nil && strings.TrimSpace(string(raw)) == strconv.Itoa(slotPID) {
				sawDefaultAttached.Store(true)
			}
			_, _ = unix.Write(fd, []byte("CLAIMED ok\n"))
		}(cFD, pid)

		return &WarmSlot{
			PID:       pid,
			PIDStart:  int64(pid) * 10,
			CPUs:      cpus,
			GIC:       hostTestSlotIrqChip(),
			IPABits:   40,
			PageSize:  4096,
			MaxRAMMiB: cfg.MaxRAMMiB,
			CtrlFD:    pFD,
			CreatedAt: time.Now().UTC(),
		}, nil
	}

	d, err := NewSlotPoolDaemon(SlotPoolConfig{
		Home:          home,
		SocketPath:    sockPath,
		PoolSize:      1,
		Shapes:        []int{2},
		MaxRAMMiB:     1024,
		Isolation:     IsolationStrict,
		CgroupManager: cgMgr,
		Spawner:       mockSpawner,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- d.Serve(ctx) }()

	deadline := time.Now().Add(3 * time.Second)
	for {
		resp, rerr := SlotDaemonRPC(ctx, sockPath, SlotClaimRPC{Op: "status"})
		if rerr == nil && resp.Status != nil && resp.Status.WarmSlots[2] == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("daemon did not pre-warm slot: err=%v resp=%+v", rerr, resp)
		}
		time.Sleep(10 * time.Millisecond)
	}

	resp, err := SlotDaemonRPC(ctx, sockPath, SlotClaimRPC{
		Op:       "claim",
		SnapDir:  snapDirA,
		WorkDir:  workDirA,
		TenantID: "tenant-a",
		VMID:     "vm-claim-1",
		CgroupLimits: &CgroupLimits{
			CPUQuotaUsec:   150_000,
			CPUPeriodUsec:  100_000,
			MemoryMaxBytes: 256 << 20,
			PidsMax:        128,
		},
		CPUs:      2,
		DiskMode:  DiskModeEphemeral,
		DiskBase:  baseImg,
		MAC:       "02:dc:72:00:00:11",
		Isolation: IsolationStrict,
	})
	if err != nil || !resp.OK {
		t.Fatalf("claim with cgroup failed: err=%v resp=%+v", err, resp)
	}
	if !sawTenantAttached.Load() {
		t.Fatal("slot PID was not attached to tenant-a cgroup.procs before CLAIM payload arrived")
	}
	vmDir := filepath.Join(cgRoot, "t-tenant-a", "vm-vm-claim-1")
	if raw, err := os.ReadFile(filepath.Join(vmDir, "cpu.max")); err != nil || string(raw) != "150000 100000\n" {
		t.Fatalf("cpu.max = (%q, %v), want (\"150000 100000\\n\", nil)", string(raw), err)
	}
	if raw, err := os.ReadFile(filepath.Join(vmDir, "pids.max")); err != nil || string(raw) != "128\n" {
		t.Fatalf("pids.max = (%q, %v), want (\"128\\n\", nil)", string(raw), err)
	}

	// Verify empty TenantID falls back to "default" cgroup subtree before resume.
	defResp, err := SlotDaemonRPC(ctx, sockPath, SlotClaimRPC{
		Op:        "claim",
		SnapDir:   snapDirDefault,
		WorkDir:   workDirDefault,
		VMID:      "vm-default-1",
		CPUs:      2,
		DiskMode:  DiskModeEphemeral,
		DiskBase:  baseImg,
		MAC:       "02:dc:72:00:00:13",
		Isolation: IsolationStrict,
	})
	if err != nil || !defResp.OK {
		t.Fatalf("default-tenant claim with cgroup failed: err=%v resp=%+v", err, defResp)
	}
	if !sawDefaultAttached.Load() {
		t.Fatal("slot PID was not attached to t-default cgroup.procs before CLAIM payload arrived")
	}

	// Verify daemonRuntimeForTenant propagates CgroupManager so Runtime.Remove cleans up the cgroup.
	daemonTenantRT, err := d.daemonRuntimeForTenant("tenant-a")
	if err != nil {
		t.Fatalf("daemonRuntimeForTenant: %v", err)
	}
	if daemonTenantRT.CgroupManager() != cgMgr {
		t.Fatalf("daemonRuntimeForTenant did not propagate CgroupManager")
	}
	ctrInfo, err := daemonTenantRT.allocate("cg-remove-test", func(info *Info) error {
		info.Image = "test"
		return nil
	})
	if err != nil {
		t.Fatalf("allocate tenant container: %v", err)
	}
	if err := cgMgr.CreateAndAttach("tenant-a", ctrInfo.ID, 61999, DefaultCgroupLimits(2, 64)); err != nil {
		t.Fatalf("CreateAndAttach for remove test: %v", err)
	}
	if err := daemonTenantRT.Remove(ctx, ctrInfo.ID, true); err != nil {
		t.Fatalf("Remove tenant container: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(cgRoot, "t-tenant-a", "vm-"+ctrInfo.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected tenant Runtime.Remove to delete VM cgroup, stat err=%v", err)
	}

	// Simulate a failed slot claim and verify the daemon cleans up the newly created cgroup.
	failNext.Store(true)
	failResp, err := SlotDaemonRPC(ctx, sockPath, SlotClaimRPC{
		Op:        "claim",
		SnapDir:   snapDirFail,
		WorkDir:   workDirFail,
		TenantID:  "tenant-fail",
		VMID:      "vm-fail-1",
		CPUs:      2,
		DiskMode:  DiskModeEphemeral,
		DiskBase:  baseImg,
		MAC:       "02:dc:72:00:00:12",
		Isolation: IsolationStrict,
	})
	if err == nil || !strings.Contains(err.Error(), "simulated restore failure") {
		t.Fatalf("failed claim RPC err = %v (resp=%+v), want error containing 'simulated restore failure'", err, failResp)
	}
	if failResp != nil && failResp.OK {
		t.Fatalf("expected simulated failure claim to return OK=false")
	}
	if _, err := os.Lstat(filepath.Join(cgRoot, "t-tenant-fail", "vm-vm-fail-1")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected failed claim cgroup to be cleaned up, stat err=%v", err)
	}

	_, _ = SlotDaemonRPC(ctx, sockPath, SlotClaimRPC{Op: "stop"})
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve error on stop: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("daemon did not exit after stop RPC")
	}
}
