package runtime

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kido-sh/kido/internal/engine"
	"github.com/kido-sh/kido/internal/mount"
)

func TestParseExtraDiskArgs(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "mounts"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "mounts", "in-0.img"), make([]byte, 8192), 0o600); err != nil {
		t.Fatal(err)
	}
	got := parseExtraDiskArgs(dir, []string{
		"--extra-disk-ro", "mounts/in-0.img",
		"--extra-disk", "mounts/out-0.img",
		"--share", "m1=/tmp/foo",
		"--extra-disk", "mounts/out-1.img",
	})
	if len(got) != 3 {
		t.Fatalf("len = %d, want 3: %+v", len(got), got)
	}
	if got[0].File != "mounts/in-0.img" || !got[0].ReadOnly || got[0].SizeBytes != 8192 {
		t.Errorf("got[0] = %+v", got[0])
	}
	if got[1].File != "mounts/out-0.img" || got[1].ReadOnly {
		t.Errorf("got[1] = %+v", got[1])
	}
	if got[2].File != "mounts/out-1.img" || got[2].ReadOnly {
		t.Errorf("got[2] = %+v", got[2])
	}
}

func TestFakeVMMHelper(t *testing.T) {
	if os.Getenv("KIDO_TEST_FAKE_VMM") != "1" {
		return
	}
	time.Sleep(60 * time.Second)
}

func spawnFakeVMM(t *testing.T) (pid int, start int64) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	fakeVMM := filepath.Join(binDir, "kido-vmm")
	if err := hardlinkOrClone(exe, fakeVMM); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(fakeVMM, 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(fakeVMM, "-test.run=^TestFakeVMMHelper$")
	cmd.Env = append(os.Environ(), "KIDO_TEST_FAKE_VMM=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	pid = cmd.Process.Pid
	start = procStart(pid)
	if !processAlive(pid, start) {
		t.Fatalf("fake kido-vmm (pid=%d) is not recognized as alive", pid)
	}
	return pid, start
}

func makeFakeContainer(t *testing.T, rt *Runtime, id, name, backend string, running, gpu bool) *Info {
	t.Helper()
	dir := rt.dir(id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	info := &Info{
		ID:       id,
		Name:     name,
		Image:    "darwin:latest",
		RootUUID: "12345678-1234-1234-1234-1234567890ab",
		Created:  time.Now().UTC(),
		CPUs:     2,
		MemoryMB: 1024,
		GPU:      gpu,
		Backend:  backend,
		GuestIP:  "192.168.64.50",
		GuestGW:  "192.168.64.1",
		GuestMAC: "02:dc:72:a8:40:32",
	}
	if running {
		info.PID, info.PIDStart = spawnFakeVMM(t)
		info.StartedAt = time.Now().UTC()
	} else {
		info.StartedAt = time.Now().UTC().Add(-time.Minute)
		info.FinishedAt = time.Now().UTC()
	}
	if err := rt.save(info); err != nil {
		t.Fatal(err)
	}
	return info
}

func TestCheckForkableInvariants(t *testing.T) {
	home := privateTempDir(t)
	rt, err := New(home)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Stopped container -> rejected.
	stopped := makeFakeContainer(t, rt, "000000000001", "stopped-c", backendVZ, false, false)
	stopped, _ = rt.load(stopped.ID)
	if err := rt.checkForkable(stopped); err == nil || !strings.Contains(err.Error(), "not running") {
		t.Fatalf("stopped container: got err=%v, want not running", err)
	}

	// 2a. VZ GPU container without control.sock -> rejected.
	gpuCtrNoSock := makeFakeContainer(t, rt, "000000000002", "gpu-nosock-c", backendVZ, true, true)
	gpuCtrNoSock, _ = rt.load(gpuCtrNoSock.ID)
	if err := rt.checkForkable(gpuCtrNoSock); err == nil || !strings.Contains(err.Error(), "control socket") {
		t.Fatalf("vz gpu container without sock: got err=%v, want control socket error", err)
	}

	// 2b. VZ GPU container WITH live control.sock -> ALLOWED (live VirtioMetal GPU fork)!
	vzGpuSockDir, err := os.MkdirTemp("/tmp", "kido-vz-gpu-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(vzGpuSockDir) })
	vzRt, err := New(vzGpuSockDir)
	if err != nil {
		t.Fatal(err)
	}
	vzGpuCtr := makeFakeContainer(t, vzRt, "000000000012", "vz-gpu-c", backendVZ, true, true)
	stopVZGpu := startMockControlSock(t, vzRt.dir(vzGpuCtr.ID), func(cmd string) string { return "OK" })
	defer stopVZGpu()
	vzGpuCtr, _ = vzRt.load(vzGpuCtr.ID)
	if err := vzRt.checkForkable(vzGpuCtr); err != nil {
		t.Fatalf("vz gpu container with control.sock should be forkable, got err=%v", err)
	}

	// 2c. KVM GPU container with active GPU and control.sock -> forkable (live GPU checkpoint).
	kvmGpuCtr := makeFakeContainer(t, vzRt, "000000000013", "kvm-gpu-c", backendKVM, true, true)
	stopKvmGpu := startMockControlSock(t, vzRt.dir(kvmGpuCtr.ID), func(cmd string) string {
		if cmd == "GPU_LS" {
			return `OK [{"slot_id":0,"state":"online"}]`
		}
		return "OK"
	})
	defer stopKvmGpu()
	kvmGpuCtr, _ = vzRt.load(kvmGpuCtr.ID)
	if err := vzRt.checkForkable(kvmGpuCtr); err != nil {
		t.Fatalf("kvm active gpu container with control.sock should be forkable, got err=%v", err)
	}

	// 3. QEMU backend -> rejected.
	qemuCtr := makeFakeContainer(t, rt, "000000000003", "qemu-c", backendQEMU, true, false)
	qemuCtr, _ = rt.load(qemuCtr.ID)
	if err := rt.checkForkable(qemuCtr); err == nil || !strings.Contains(err.Error(), "vz") {
		t.Fatalf("qemu container: got err=%v, want backend error", err)
	}

	// 4. Live virtio-fs host directory share -> rejected.
	liveCtr := makeFakeContainer(t, rt, "000000000004", "live-share-c", backendVZ, true, false)
	hostDir := t.TempDir()
	if err := mount.Save(rt.dir(liveCtr.ID), []engine.Mount{{Source: hostDir, Target: "/data"}}, true); err != nil {
		t.Fatal(err)
	}
	liveCtr, _ = rt.load(liveCtr.ID)
	if err := rt.checkForkable(liveCtr); err == nil || !strings.Contains(err.Error(), "virtio-fs") {
		t.Fatalf("live virtio-fs container: got err=%v, want virtio-fs error", err)
	}

	// 5. Missing control.sock -> rejected.
	noSock := makeFakeContainer(t, rt, "000000000005", "nosock-c", backendKVM, true, false)
	noSock, _ = rt.load(noSock.ID)
	if err := rt.checkForkable(noSock); err == nil || !strings.Contains(err.Error(), "control socket") {
		t.Fatalf("no control.sock container: got err=%v, want control socket error", err)
	}

	// 6. Copy mount (not live virtio-fs) + control.sock -> ALLOWED!
	copyCtr := makeFakeContainer(t, rt, "000000000006", "copy-mount-c", backendKVM, true, false)
	if err := mount.Save(rt.dir(copyCtr.ID), []engine.Mount{{Source: hostDir, Target: "/data"}}, false); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rt.file(copyCtr.ID, "control.sock"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	copyCtr, _ = rt.load(copyCtr.ID)
	if err := rt.checkForkable(copyCtr); err != nil {
		t.Fatalf("copy-mount container should be forkable, got err=%v", err)
	}
}

func startMockControlSock(t *testing.T, dir string, handler func(cmd string) string) (stop func()) {
	t.Helper()
	sockPath := filepath.Join(dir, "control.sock")
	l, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(conn).ReadString('\n')
			reply := handler(strings.TrimSpace(line))
			_, _ = io.WriteString(conn, reply+"\n")
			conn.Close()
		}
	}()
	return func() {
		l.Close()
		wg.Wait()
	}
}

func TestSnapshotCreateListInspectRemoveAndResumeOnError(t *testing.T) {
	// Use a short base directory so unix control.sock stays under 104 bytes on macOS.
	home, err := os.MkdirTemp("/tmp", "kido-st-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(home) })
	rt, err := New(home)
	if err != nil {
		t.Fatal(err)
	}

	ctr := makeFakeContainer(t, rt, "00000000000a", "box-a", backendKVM, true, false)
	ctrDir := rt.dir(ctr.ID)
	// Write fake disk + pinned keys.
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

	var mu sync.Mutex
	var cmds []string
	failSnapshot := false
	stop := startMockControlSock(t, ctrDir, func(cmd string) string {
		mu.Lock()
		cmds = append(cmds, cmd)
		shouldFail := failSnapshot
		mu.Unlock()
		switch {
		case cmd == "PAUSE":
			return "OK"
		case cmd == "RESUME":
			return "OK"
		case strings.HasPrefix(cmd, "SNAPSHOT "):
			if shouldFail {
				return "ERR simulated snapshot failure"
			}
			targetDir := strings.TrimPrefix(cmd, "SNAPSHOT ")
			_ = os.WriteFile(filepath.Join(targetDir, "ram.bin"), []byte("ram"), 0o600)
			_ = os.WriteFile(filepath.Join(targetDir, "state.bin"), []byte("state"), 0o600)
			return "OK"
		default:
			return "ERR unknown"
		}
	})
	defer stop()

	// Invalid snapshot name rejected.
	if _, err := rt.CreateSnapshot(context.Background(), "box-a", "../evil", SnapshotOptions{}); err == nil {
		t.Fatal("expected invalid snapshot name to be rejected")
	}

	// Failure during SNAPSHOT must still send RESUME to the paused VM.
	mu.Lock()
	failSnapshot = true
	mu.Unlock()
	if _, err := rt.CreateSnapshot(context.Background(), "box-a", "s-fail", SnapshotOptions{}); err == nil {
		t.Fatal("expected snapshot failure")
	}
	mu.Lock()
	gotFailCmds := append([]string(nil), cmds...)
	cmds = nil
	failSnapshot = false
	mu.Unlock()
	if len(gotFailCmds) != 3 || gotFailCmds[0] != "PAUSE" || !strings.HasPrefix(gotFailCmds[1], "SNAPSHOT ") || gotFailCmds[2] != "RESUME" {
		t.Fatalf("expected PAUSE -> SNAPSHOT -> RESUME on error, got %v", gotFailCmds)
	}

	// Successful snapshot.
	snap, err := rt.CreateSnapshot(context.Background(), "box-a", "s1", SnapshotOptions{})
	if err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}
	if snap.Name != "s1" || snap.SourceID != ctr.ID || snap.Backend != backendKVM || snap.DiskFormat != "raw" {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}

	// Duplicate snapshot name rejected.
	if _, err := rt.CreateSnapshot(context.Background(), "box-a", "s1", SnapshotOptions{}); err == nil {
		t.Fatal("expected duplicate snapshot name to fail")
	}

	// List & Get.
	list, err := rt.ListSnapshots()
	if err != nil || len(list) != 1 || list[0].Name != "s1" {
		t.Fatalf("ListSnapshots = %+v, err=%v", list, err)
	}
	got, err := rt.GetSnapshot("s1")
	if err != nil || got.SourceName != "box-a" {
		t.Fatalf("GetSnapshot = %+v, err=%v", got, err)
	}

	// Remove & verify gone.
	if err := rt.RemoveSnapshot("s1"); err != nil {
		t.Fatalf("RemoveSnapshot: %v", err)
	}
	if _, err := rt.GetSnapshot("s1"); !errors.Is(err, ErrNoSnapshot) {
		t.Fatalf("expected ErrNoSnapshot after removal, got %v", err)
	}
}

func TestVmmControlRejectsLongPathAndNewline(t *testing.T) {
	if _, err := vmmControl("/tmp", "PAUSE\nRESUME", time.Second); err == nil {
		t.Fatal("expected newline in command to be rejected")
	}
	longDir := "/" + strings.Repeat("a", 120)
	if _, err := vmmControl(longDir, "PAUSE", time.Second); err == nil || !strings.Contains(err.Error(), "too long") {
		t.Fatalf("expected long socket path error, got %v", err)
	}
}

func TestSafeSubpathAndSymlinkRejection(t *testing.T) {
	root := t.TempDir()
	for _, bad := range []string{"", "/etc/passwd", "../escape", "a/../../escape", "..", "."} {
		if _, err := safeSubpath(root, bad); err == nil {
			t.Fatalf("safeSubpath(%q) unexpectedly succeeded", bad)
		}
	}
	got, err := safeSubpath(root, "extra/extra-0.img")
	if err != nil || got != filepath.Join(root, "extra", "extra-0.img") {
		t.Fatalf("safeSubpath valid = %q, %v", got, err)
	}

	home := privateTempDir(t)
	rt, err := New(home)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(rt.snapshotsDir(), 0o700); err != nil {
		t.Fatal(err)
	}

	// Symlink snapshot directory must be rejected by GetSnapshot and RemoveSnapshot.
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "snapshot.json"), []byte(`{"name":"sym-dir"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, rt.snapshotDir("sym-dir")); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.GetSnapshot("sym-dir"); err == nil {
		t.Fatal("GetSnapshot followed symlink snapshot directory")
	}
	if err := rt.RemoveSnapshot("sym-dir"); err == nil {
		t.Fatal("RemoveSnapshot accepted symlink snapshot directory")
	}
	if _, err := os.Stat(filepath.Join(outside, "snapshot.json")); err != nil {
		t.Fatal("outside directory was modified by symlink RemoveSnapshot")
	}

	// Symlink snapshot.json inside real snapshot directory must be rejected.
	realSnap := rt.snapshotDir("sym-json")
	if err := os.MkdirAll(realSnap, 0o700); err != nil {
		t.Fatal(err)
	}
	outsideJSON := filepath.Join(outside, "real.json")
	if err := os.WriteFile(outsideJSON, []byte(`{"name":"sym-json"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideJSON, filepath.Join(realSnap, "snapshot.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.GetSnapshot("sym-json"); err == nil {
		t.Fatal("GetSnapshot followed symlink snapshot.json")
	}
}

func TestSnapshotRejectsTraversalExtraDiskAndPreservesSourceOnDuplicateStop(t *testing.T) {
	home, err := os.MkdirTemp("/tmp", "kido-st-sec-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(home) })
	rt, err := New(home)
	if err != nil {
		t.Fatal(err)
	}

	ctr := makeFakeContainer(t, rt, "00000000000b", "box-b", backendKVM, true, false)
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
			targetDir := strings.TrimPrefix(cmd, "SNAPSHOT ")
			_ = os.WriteFile(filepath.Join(targetDir, "ram.bin"), []byte("ram"), 0o600)
			_ = os.WriteFile(filepath.Join(targetDir, "state.bin"), []byte("state"), 0o600)
			return "OK"
		default:
			return "ERR unknown"
		}
	})
	defer stop()

	// Malicious traversal in container ExtraDisks must fail and resume VM.
	loaded, err := rt.load(ctr.ID)
	if err != nil {
		t.Fatal(err)
	}
	loaded.ExtraDisks = []SnapshotDisk{{File: "../outside.img"}}
	if err := rt.save(loaded); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.CreateSnapshot(context.Background(), "box-b", "s-bad-extra", SnapshotOptions{}); err == nil {
		t.Fatal("expected traversal extra disk to be rejected")
	}

	// Clear ExtraDisks, create snapshot s-ok, then attempt duplicate with Stop:true.
	loaded.ExtraDisks = nil
	if err := rt.save(loaded); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.CreateSnapshot(context.Background(), "box-b", "s-ok", SnapshotOptions{}); err != nil {
		t.Fatalf("CreateSnapshot s-ok: %v", err)
	}
	if _, err := rt.CreateSnapshot(context.Background(), "box-b", "s-ok", SnapshotOptions{Stop: true}); err == nil {
		t.Fatal("expected duplicate snapshot name to fail")
	}
	after, err := rt.load(ctr.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.State != engine.StateRunning {
		t.Fatalf("source container should still be running after duplicate snapshot failure, got %s", after.State)
	}
}

func TestVZLiveGPUSnapshotPersistsMetadataAndArtifacts(t *testing.T) {
	home, err := os.MkdirTemp("/tmp", "kido-vz-snap-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(home) })
	rt, err := New(home)
	if err != nil {
		t.Fatal(err)
	}

	ctr := makeFakeContainer(t, rt, "0000000000cc", "gpu-box", backendVZ, true, true)
	ctrDir := rt.dir(ctr.ID)
	loaded, err := rt.load(ctr.ID)
	if err != nil {
		t.Fatal(err)
	}
	loaded.GPUMemoryMB = 256
	loaded.GPUMode = "graphics"
	loaded.Display = true
	loaded.DisplaySize = "960x640"
	if err := rt.save(loaded); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"disk.img", "machine.id", "kernel", "initrd.cpio"} {
		if err := os.WriteFile(filepath.Join(ctrDir, f), []byte("stub-"+f), 0o600); err != nil {
			t.Fatal(err)
		}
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

	writeGPUFiles := true
	stop := startMockControlSock(t, ctrDir, func(cmd string) string {
		switch {
		case cmd == "PAUSE", cmd == "RESUME":
			return "OK"
		case strings.HasPrefix(cmd, "SNAPSHOT "):
			target := strings.TrimPrefix(cmd, "SNAPSHOT ")
			_ = os.WriteFile(target, []byte("vzsave"), 0o600)
			if writeGPUFiles {
				dir := filepath.Dir(target)
				_ = os.WriteFile(filepath.Join(dir, "metal-state.kmst"), []byte("KMST"), 0o600)
				_ = os.WriteFile(filepath.Join(dir, "metal-bar4.shm"), []byte("BAR4"), 0o600)
			}
			return "OK"
		default:
			return "ERR unknown"
		}
	})
	defer stop()

	// 1. Missing GPU checkpoint artifacts must fail snapshot cleanly (and resume source VM).
	writeGPUFiles = false
	if _, err := rt.CreateSnapshot(context.Background(), "gpu-box", "gpu-missing", SnapshotOptions{}); err == nil || !strings.Contains(err.Error(), "metal-state.kmst") {
		t.Fatalf("expected missing metal-state.kmst error, got %v", err)
	}

	// 2. Full live GPU snapshot succeeds and records GPU + Display metadata + artifacts.
	writeGPUFiles = true
	snap, err := rt.CreateSnapshot(context.Background(), "gpu-box", "gpu-live", SnapshotOptions{})
	if err != nil {
		t.Fatalf("CreateSnapshot(live GPU): %v", err)
	}
	if !snap.GPU || snap.GPUMemoryMB != 256 || snap.GPUMode != "graphics" || !snap.Display || snap.DisplaySize != "960x640" {
		t.Fatalf("unexpected GPU snapshot metadata: %+v", snap)
	}
	snapDir := rt.snapshotDir("gpu-live")
	for _, f := range []string{"vm.vzsave", "metal-state.kmst", "metal-bar4.shm", "machine.id", "disk.img"} {
		if err := requireRegularFile(filepath.Join(snapDir, f)); err != nil {
			t.Fatalf("expected snapshot artifact %s: %v", f, err)
		}
	}
}

func TestCreateSnapshotKVMLiveGPU(t *testing.T) {
	home, err := os.MkdirTemp("/tmp", "kido-kvm-gpu-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(home) })
	rt, err := New(home)
	if err != nil {
		t.Fatal(err)
	}
	rt.Backend = backendKVM

	ctr := makeFakeContainer(t, rt, "00000000002d", "kvm-gpu-live", backendKVM, true, true)
	ctrDir := rt.dir(ctr.ID)
	loaded, err := rt.load(ctr.ID)
	if err != nil {
		t.Fatal(err)
	}
	loaded.GPUMemoryMB = 512
	loaded.GPUWorker = "/usr/local/bin/kido-vk-worker"
	loaded.GPUMode = "graphics"
	if err := rt.save(loaded); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ctrDir, "disk.img"), []byte("stub-disk"), 0o600); err != nil {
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

	writeBar4 := true
	stop := startMockControlSock(t, ctrDir, func(cmd string) string {
		switch {
		case cmd == "PAUSE", cmd == "RESUME":
			return "OK"
		case strings.HasPrefix(cmd, "SNAPSHOT "):
			dir := strings.TrimPrefix(cmd, "SNAPSHOT ")
			_ = os.WriteFile(filepath.Join(dir, "ram.bin"), []byte("ram"), 0o600)
			_ = os.WriteFile(filepath.Join(dir, "state.bin"), []byte("state"), 0o600)
			_ = os.WriteFile(filepath.Join(dir, "metal-state.kmst"), []byte("KMST"), 0o600)
			if writeBar4 {
				_ = os.WriteFile(filepath.Join(dir, "metal-bar4.shm"), []byte("BAR4"), 0o600)
			}
			return "OK"
		default:
			return "ERR unknown"
		}
	})
	defer stop()

	// Missing metal-bar4.shm when metal-state.kmst exists must fail cleanly.
	writeBar4 = false
	if _, err := rt.CreateSnapshot(context.Background(), "kvm-gpu-live", "kvm-gpu-bad", SnapshotOptions{}); err == nil || !strings.Contains(err.Error(), "metal-bar4.shm") {
		t.Fatalf("expected missing metal-bar4.shm error, got %v", err)
	}

	// Full live KVM GPU snapshot succeeds and records GPU metadata including GPUWorker.
	writeBar4 = true
	snap, err := rt.CreateSnapshot(context.Background(), "kvm-gpu-live", "kvm-gpu-ok", SnapshotOptions{})
	if err != nil {
		t.Fatalf("CreateSnapshot(kvm live GPU): %v", err)
	}
	if !snap.GPU || snap.GPUMemoryMB != 512 || snap.GPUWorker != "/usr/local/bin/kido-vk-worker" || snap.GPUMode != "graphics" {
		t.Fatalf("unexpected KVM GPU snapshot metadata: %+v", snap)
	}
	snapDir := rt.snapshotDir("kvm-gpu-ok")
	for _, f := range []string{"ram.bin", "state.bin", "metal-state.kmst", "metal-bar4.shm", "disk.img"} {
		if err := requireRegularFile(filepath.Join(snapDir, f)); err != nil {
			t.Fatalf("expected KVM snapshot artifact %s: %v", f, err)
		}
	}
}

func TestSnapshotIncrementalParentRAMProvenanceAndLayers(t *testing.T) {
	home, err := os.MkdirTemp("/tmp", "kido-inc-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(home) })
	rt, err := New(home)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	ctr := makeFakeContainer(t, rt, "00000000002e", "inc-vm", backendHVF, true, false)
	info, err := rt.load(ctr.ID)
	if err != nil {
		t.Fatal(err)
	}
	info.OS = GuestOSLinux
	info.DiskMode = DiskModeEphemeral
	ctrDir := rt.dir(info.ID)
	basePath := filepath.Join(ctrDir, "base.img")
	layer0 := filepath.Join(ctrDir, "l0.cow")
	if err := os.WriteFile(basePath, []byte("base"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(layer0, []byte("layer0"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ctrDir, "key"), priv.Seed(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ctrDir, "agent.pub"), pub, 0o600); err != nil {
		t.Fatal(err)
	}
	info.DiskBase = basePath
	info.DiskLayers = []string{layer0}
	if err := rt.save(info); err != nil {
		t.Fatal(err)
	}

	var gotSnapCmds []string
	stop := startMockControlSock(t, ctrDir, func(cmd string) string {
		switch {
		case cmd == "PAUSE", cmd == "RESUME":
			return "OK"
		case strings.HasPrefix(cmd, "SNAPSHOT "):
			gotSnapCmds = append(gotSnapCmds, cmd)
			arg := strings.TrimPrefix(cmd, "SNAPSHOT ")
			dir, _, _ := strings.Cut(arg, "\t")
			_ = os.WriteFile(filepath.Join(dir, "ram.bin"), []byte("ram-bytes"), 0o600)
			_ = os.WriteFile(filepath.Join(dir, "state.bin"), []byte("state"), 0o600)
			_ = os.WriteFile(filepath.Join(dir, "disk.cow"), []byte("cow"), 0o600)
			return "OK"
		default:
			return "ERR unknown"
		}
	})
	defer stop()

	// 1. First snapshot has no parent RAM: sends plain "SNAPSHOT <tmpDir>" and preserves DiskLayers.
	s1, err := rt.CreateSnapshot(context.Background(), "inc-vm", "s1", SnapshotOptions{})
	if err != nil {
		t.Fatalf("CreateSnapshot(s1): %v", err)
	}
	if len(gotSnapCmds) != 1 || strings.Contains(gotSnapCmds[0], "\t") {
		t.Fatalf("first snapshot should not pass parent_ram, got %q", gotSnapCmds[0])
	}
	if len(s1.DiskLayers) != 1 || s1.DiskLayers[0] != filepath.Join("layers", "layer-0.cow") {
		t.Fatalf("expected preserved DiskLayers, got %v", s1.DiskLayers)
	}
	if err := requireRegularFile(filepath.Join(rt.snapshotDir("s1"), s1.DiskLayers[0])); err != nil {
		t.Fatalf("expected copied layer file in s1: %v", err)
	}

	// 2. Second snapshot of the same running VM automatically passes s1/ram.bin via tab delimiter!
	if _, err := rt.CreateSnapshot(context.Background(), "inc-vm", "s2", SnapshotOptions{}); err != nil {
		t.Fatalf("CreateSnapshot(s2): %v", err)
	}
	wantParent := filepath.Join(rt.snapshotDir("s1"), "ram.bin")
	if len(gotSnapCmds) != 2 || !strings.HasSuffix(gotSnapCmds[1], "\t"+wantParent) {
		t.Fatalf("second snapshot cmd = %q, want suffix %q", gotSnapCmds[1], "\t"+wantParent)
	}

	// 3. Replacing s2/ram.bin with a different inode invalidates ParentRAMIno and falls back cleanly.
	s2RAM := filepath.Join(rt.snapshotDir("s2"), "ram.bin")
	if err := os.Remove(s2RAM); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s2RAM, []byte("different-inode"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.CreateSnapshot(context.Background(), "inc-vm", "s3", SnapshotOptions{}); err != nil {
		t.Fatalf("CreateSnapshot(s3): %v", err)
	}
	if len(gotSnapCmds) != 3 || strings.Contains(gotSnapCmds[2], "\t") {
		t.Fatalf("replaced parent inode must fall back to plain SNAPSHOT, got %q", gotSnapCmds[2])
	}

	// 4. Strict containers must suppress parent_ram to prevent reflink storage extent sharing.
	strictInfo, err := rt.load(info.ID)
	if err != nil {
		t.Fatal(err)
	}
	strictInfo.Isolation = IsolationStrict
	if got := rt.resolveParentRAMPath(strictInfo); got != "" {
		t.Fatalf("strict container resolveParentRAMPath = %q, want empty", got)
	}

	// 5. Layer depth cap enforces max cowMaxChainDepth-1 RO layers (leaving room for disk.cow).
	var eight []string
	for i := range cowMaxChainDepth {
		eight = append(eight, fmt.Sprintf("layers/layer-%d.cow", i))
	}
	if _, err := copySnapshotDiskLayers(eight, ctrDir, t.TempDir()); err == nil {
		t.Fatal("copySnapshotDiskLayers must reject cowMaxChainDepth layers")
	}
	if _, err := saveContainerDiskLayers(eight, ctrDir, t.TempDir()); err == nil {
		t.Fatal("saveContainerDiskLayers must reject cowMaxChainDepth layers")
	}

	// 6. resolveContainerDiskLayers resolves relative persistent layers independent of process CWD
	// and rejects traversal paths.
	relDir := t.TempDir()
	relLayer := filepath.Join("layers", "layer-0.cow")
	if err := os.MkdirAll(filepath.Join(relDir, "layers"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(relDir, relLayer), []byte("layer"), 0o600); err != nil {
		t.Fatal(err)
	}
	resolved, err := resolveContainerDiskLayers(relDir, []string{relLayer, layer0})
	if err != nil {
		t.Fatalf("resolveContainerDiskLayers: %v", err)
	}
	wantRel := filepath.Join(relDir, relLayer)
	if len(resolved) != 2 || resolved[0] != wantRel || resolved[1] != layer0 {
		t.Fatalf("resolveContainerDiskLayers = %v, want [%s %s]", resolved, wantRel, layer0)
	}
	if _, err := resolveContainerDiskLayers(relDir, []string{"../escape.cow"}); err == nil {
		t.Fatal("resolveContainerDiskLayers must reject traversal")
	}
}
