package runtime

import (
	"context"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kido-sh/kido/internal/engine"
	"golang.org/x/sys/unix"
)

func TestBackendHVFEnvAndAutoSelection(t *testing.T) {
	if got, err := backendFromEnv("darwin", "arm64", "hvf", false); err != nil || got != backendHVF {
		t.Fatalf("backendFromEnv(darwin/arm64, hvf) = (%q, %v), want (%q, nil)", got, err, backendHVF)
	}
	if _, err := backendFromEnv("darwin", "amd64", "hvf", false); err == nil {
		t.Fatal("backendFromEnv(darwin/amd64, hvf) unexpectedly succeeded")
	}
	if _, err := backendFromEnv("linux", "arm64", "hvf", true); err == nil {
		t.Fatal("backendFromEnv(linux, hvf) unexpectedly succeeded")
	}

	fakeVMM := filepath.Join(t.TempDir(), "kido-vmm-hvf")
	if err := os.WriteFile(fakeVMM, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KIDO_VMM_HVF", fakeVMM)
	if got := HVFVMMPath(); got != fakeVMM {
		t.Fatalf("HVFVMMPath() = %q, want %q", got, fakeVMM)
	}

	rtAuto := &Runtime{Backend: backendVZ, BackendExplicit: false}
	rtExplicitVZ := &Runtime{Backend: backendVZ, BackendExplicit: true}
	rtExplicitHVF := &Runtime{Backend: backendHVF, BackendExplicit: true}

	if goruntime.GOOS == "darwin" && goruntime.GOARCH == "arm64" {
		if got := rtAuto.resolveContainerBackend(GuestOSLinux, engine.CreateOptions{}); got != backendHVF {
			t.Fatalf("auto Linux on darwin/arm64 = %q, want %q", got, backendHVF)
		}
		if got := rtAuto.resolveContainerBackend(GuestOSLinux, engine.CreateOptions{Network: NetworkNone}); got != backendHVF {
			t.Fatalf("auto Linux --network none = %q, want %q", got, backendHVF)
		}
		if got := rtAuto.resolveContainerBackend(GuestOSLinux, engine.CreateOptions{GPU: true}); got != backendVZ {
			t.Fatalf("auto Linux --gpu = %q, want %q", got, backendVZ)
		}
		if got := rtAuto.resolveContainerBackend(GuestOSLinux, engine.CreateOptions{Display: true}); got != backendVZ {
			t.Fatalf("auto Linux --display = %q, want %q", got, backendVZ)
		}
		if got := rtAuto.resolveContainerBackend(GuestOSLinux, engine.CreateOptions{Network: "mynet"}); got != backendVZ {
			t.Fatalf("auto Linux custom net = %q, want %q", got, backendVZ)
		}
		if got := rtAuto.resolveContainerBackend(GuestOSDarwin, engine.CreateOptions{}); got != backendVZ {
			t.Fatalf("auto Darwin = %q, want %q", got, backendVZ)
		}
		if got := rtExplicitVZ.resolveContainerBackend(GuestOSLinux, engine.CreateOptions{}); got != backendVZ {
			t.Fatalf("explicit vz Linux = %q, want %q", got, backendVZ)
		}
		if got := rtExplicitHVF.resolveContainerBackend(GuestOSDarwin, engine.CreateOptions{}); got != backendHVF {
			t.Fatalf("explicit hvf Darwin = %q, want %q", got, backendHVF)
		}
		if err := checkSnapshotBackendPlatform(backendHVF); err != nil {
			t.Fatalf("checkSnapshotBackendPlatform(hvf) on darwin/arm64 = %v", err)
		}
	} else {
		if err := checkSnapshotBackendPlatform(backendHVF); err == nil {
			t.Fatal("expected checkSnapshotBackendPlatform(hvf) to fail off darwin/arm64")
		}
	}
}

func TestHVFVersionGatingAndVMMPathIsolation(t *testing.T) {
	// Version parser checks macOS 15+ requirement with actionable message.
	for _, bad := range []string{"14.7.1", "13.6", "14", "not-a-version", ""} {
		err := checkHVFMacOSVersion(bad)
		if err == nil || !strings.Contains(err.Error(), "macOS 15 or later") || !strings.Contains(err.Error(), "KIDO_BACKEND=vz") {
			t.Fatalf("checkHVFMacOSVersion(%q) = %v, want actionable macOS 15+ error", bad, err)
		}
	}
	for _, good := range []string{"15.0", "15.4.1", "26.0", "27.2"} {
		if err := checkHVFMacOSVersion(good); err != nil {
			t.Fatalf("checkHVFMacOSVersion(%q) = %v, want nil", good, err)
		}
	}

	// r.vmmPath alone must NOT enable HVF auto-selection when HVFVMMPath() is empty.
	t.Setenv("KIDO_VMM_HVF", filepath.Join(t.TempDir(), "nonexistent-kido-vmm-hvf"))
	rtWithVMMPath := &Runtime{Backend: backendVZ, BackendExplicit: false, vmmPath: "/some/other/vmm"}
	if got := rtWithVMMPath.resolveContainerBackend(GuestOSLinux, engine.CreateOptions{}); got != backendVZ {
		t.Fatalf("resolveContainerBackend with only r.vmmPath = %q, want %q", got, backendVZ)
	}

	// Simulated macOS 14 must fail closed across resolveContainerBackend, snapshot platform,
	// hvfBoot, hvfRestore, and spawnEmptyKVMSlot.
	fakeVMM := filepath.Join(t.TempDir(), "kido-vmm-hvf")
	if err := os.WriteFile(fakeVMM, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KIDO_VMM_HVF", fakeVMM)

	origCheck := hvfSupportedCheck
	hvfSupportedCheck = func() error { return checkHVFMacOSVersion("14.7") }
	t.Cleanup(func() { hvfSupportedCheck = origCheck })

	rtAuto := &Runtime{Backend: backendVZ, BackendExplicit: false}
	if got := rtAuto.resolveContainerBackend(GuestOSLinux, engine.CreateOptions{}); got != backendVZ {
		t.Fatalf("resolveContainerBackend on macOS 14 = %q, want %q", got, backendVZ)
	}
	if err := checkSnapshotPlatformForHost(backendHVF, GuestArchARM64, "darwin", GuestArchARM64); err == nil || !strings.Contains(err.Error(), "macOS 15 or later") {
		t.Fatalf("checkSnapshotPlatformForHost(hvf, darwin/arm64) on macOS 14 = %v, want macOS 15+ error", err)
	}
	if goruntime.GOOS == "darwin" && goruntime.GOARCH == GuestArchARM64 {
		if err := checkSnapshotBackendPlatform(backendHVF); err == nil || !strings.Contains(err.Error(), "macOS 15 or later") {
			t.Fatalf("checkSnapshotBackendPlatform(hvf) on macOS 14 = %v, want macOS 15+ error", err)
		}
	} else if goruntime.GOOS != "darwin" {
		if err := checkSnapshotBackendPlatform(backendHVF); err == nil || !strings.Contains(err.Error(), "Apple Silicon macOS") {
			t.Fatalf("checkSnapshotBackendPlatform(hvf) off darwin = %v, want Apple Silicon macOS error", err)
		}
	}
	if err := rtAuto.hvfBoot(context.Background(), &Info{Image: "linux-alpine:latest"}); err == nil || !strings.Contains(err.Error(), "macOS 15 or later") {
		t.Fatalf("hvfBoot on macOS 14 = %v, want macOS 15+ error", err)
	}
	if err := rtAuto.hvfRestore(context.Background(), &Info{CPUs: 2}, &Snapshot{}, t.TempDir(), ForkOptions{}); err == nil || !strings.Contains(err.Error(), "macOS 15 or later") {
		t.Fatalf("hvfRestore on macOS 14 = %v, want macOS 15+ error", err)
	}
	if goruntime.GOOS == "darwin" {
		if _, err := spawnEmptyKVMSlot(context.Background(), SlotPoolConfig{VMMPath: fakeVMM}, 2); err == nil || !strings.Contains(err.Error(), "macOS 15 or later") {
			t.Fatalf("spawnEmptyKVMSlot on macOS 14 = %v, want macOS 15+ error", err)
		}
	}
}

func TestSocketpairUnixSetsCloseOnExecBothEndsAndReadLineCancels(t *testing.T) {
	if goruntime.GOOS != "darwin" && goruntime.GOOS != "linux" {
		t.Skip("unix socketpair test requires darwin or linux")
	}
	pFD, cFD, err := socketpairUnix()
	if err != nil {
		t.Fatalf("socketpairUnix: %v", err)
	}
	defer unix.Close(pFD)
	defer unix.Close(cFD)

	for name, fd := range map[string]int{"parentFD": pFD, "childFD": cFD} {
		flags, ferr := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
		if ferr != nil {
			t.Fatalf("fcntl(%s, F_GETFD): %v", name, ferr)
		}
		if flags&unix.FD_CLOEXEC == 0 {
			t.Fatalf("%s missing FD_CLOEXEC (flags=%#x)", name, flags)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(25 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	_, rerr := readLineFromFD(ctx, pFD, 10*time.Second)
	elapsed := time.Since(start)
	if !errors.Is(rerr, context.Canceled) {
		t.Fatalf("readLineFromFD canceled err = %v, want context.Canceled", rerr)
	}
	if elapsed > time.Second {
		t.Fatalf("readLineFromFD took %s to observe cancellation (want < 1s)", elapsed)
	}
}

func TestExpectedHostSnapshotArch(t *testing.T) {
	if got, err := expectedHostSnapshotArch("linux", GuestArchARM64); err != nil || got != snapshotArchAArch64 {
		t.Fatalf("expectedHostSnapshotArch(linux/arm64) = (%d, %v), want (%d, nil)", got, err, snapshotArchAArch64)
	}
	if got, err := expectedHostSnapshotArch("linux", GuestArchAMD64); err != nil || got != snapshotArchX86_64 {
		t.Fatalf("expectedHostSnapshotArch(linux/amd64) = (%d, %v), want (%d, nil)", got, err, snapshotArchX86_64)
	}
	if got, err := expectedHostSnapshotArch("darwin", GuestArchARM64); err != nil || got != snapshotArchHVFAArch64 {
		t.Fatalf("expectedHostSnapshotArch(darwin/arm64) = (%d, %v), want (%d, nil)", got, err, snapshotArchHVFAArch64)
	}
	if _, err := expectedHostSnapshotArch("darwin", GuestArchAMD64); err == nil {
		t.Fatal("expectedHostSnapshotArch(darwin/amd64) unexpectedly succeeded")
	}
	if _, err := expectedHostSnapshotArch("windows", GuestArchARM64); err == nil {
		t.Fatal("expectedHostSnapshotArch(windows/arm64) unexpectedly succeeded")
	}
}

func TestValidateSnapshotStateHeaderAcceptsHVFArch(t *testing.T) {
	payload := make([]byte, 57)
	binary.LittleEndian.PutUint32(payload[0:4], snapshotArchHVFAArch64)
	payload[4] = 3 // GICv3
	binary.LittleEndian.PutUint32(payload[5:9], 16384)
	binary.LittleEndian.PutUint32(payload[9:13], 40)
	binary.LittleEndian.PutUint64(payload[13:21], 0x40_1000_0000)
	binary.LittleEndian.PutUint64(payload[21:29], 0x1000_0000)
	binary.LittleEndian.PutUint64(payload[29:37], snapshotRAMBase)
	binary.LittleEndian.PutUint64(payload[37:45], 512<<20)
	binary.LittleEndian.PutUint64(payload[45:53], 1024)
	binary.LittleEndian.PutUint32(payload[53:57], 2)

	crc := crc32.Checksum(payload, castagnoliTable)
	raw := make([]byte, snapshotStateHeaderSize+len(payload))
	copy(raw[0:8], snapshotStateMagic)
	binary.LittleEndian.PutUint32(raw[8:12], snapshotStateVersion)
	binary.LittleEndian.PutUint32(raw[12:16], uint32(len(payload)))
	binary.LittleEndian.PutUint32(raw[16:20], crc)
	copy(raw[20:], payload)

	meta, err := validateSnapshotStateHeaderAndMetaForHost(raw, "darwin", GuestArchARM64)
	if err != nil {
		t.Fatalf("validateSnapshotStateHeaderAndMetaForHost(HVF on darwin/arm64): %v", err)
	}
	if meta.archID != snapshotArchHVFAArch64 || meta.gicVersion != "v3" || meta.pageSize != 16384 || meta.ipaBits != 40 || meta.numCPUs != 2 || meta.ramSize != 512<<20 {
		t.Fatalf("unexpected meta: %+v", meta)
	}
}

func TestRustVMMRestoreArgsEphemeralAndReadyFD(t *testing.T) {
	info := &Info{
		CPUs:       2,
		MemoryMB:   512,
		DiskMode:   DiskModeEphemeral,
		DiskBase:   "/snap/base.img",
		DiskLayers: []string{"/snap/disk.cow"},
		DiskQuota:  "256m",
		Network:    NetworkNone,
	}
	args := rustVMMRestoreArgs(info, "/snap", "02:dc:72:aa:bb:cc", 45678, nil, nil, false, nil, 3)
	for _, want := range []string{"--restore", "/snap", "--disk-mode", "ephemeral", "--disk-base", "/snap/base.img", "--disk-layer", "/snap/disk.cow", "--ready-fd", "3", "--restrict"} {
		if !slices.Contains(args, want) {
			t.Fatalf("args %v missing %q", args, want)
		}
	}
}
