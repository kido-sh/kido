package runtime

import (
	"encoding/binary"
	"hash/crc32"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"testing"

	"github.com/kido-sh/kido/internal/engine"
)

func TestBackendHVFEnvAndAutoSelection(t *testing.T) {
	if got, err := backendFromEnv("darwin", "hvf", false); err != nil || got != backendHVF {
		t.Fatalf("backendFromEnv(darwin, hvf) = (%q, %v), want (%q, nil)", got, err, backendHVF)
	}
	if _, err := backendFromEnv("linux", "hvf", true); err == nil {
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

	meta, err := validateSnapshotStateHeaderAndMeta(raw)
	if err != nil {
		t.Fatalf("validateSnapshotStateHeaderAndMeta(HVF): %v", err)
	}
	if meta.gicVersion != "v3" || meta.pageSize != 16384 || meta.ipaBits != 40 || meta.numCPUs != 2 || meta.ramSize != 512<<20 {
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
