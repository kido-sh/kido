//go:build darwin && arm64

package runtime

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestResolveDarwinCPUsUncappedUpToHostAndSanityMax(t *testing.T) {
	if got, err := resolveDarwinCPUs(32, backendHVF, 64); err != nil || got != 32 {
		t.Fatalf("resolveDarwinCPUs(32, hvf, 64) = (%d, %v), want (32, nil)", got, err)
	}
	if got, err := resolveDarwinCPUs(48, backendHVF, 64); err != nil || got != 48 {
		t.Fatalf("resolveDarwinCPUs(48, hvf, 64) = (%d, %v), want (48, nil)", got, err)
	}
	if got, err := resolveDarwinCPUs(64, backendHVF, 64); err != nil || got != 64 {
		t.Fatalf("resolveDarwinCPUs(64, hvf, 64) = (%d, %v), want (64, nil)", got, err)
	}
	if _, err := resolveDarwinCPUs(kvmMaxCPUs+1, backendHVF, kvmMaxCPUs+128); err == nil {
		t.Fatalf("resolveDarwinCPUs(%d, hvf) unexpectedly succeeded", kvmMaxCPUs+1)
	}
	if got, err := resolveDarwinCPUs(48, backendVZ, 64); err != nil || got != 48 {
		t.Fatalf("resolveDarwinCPUs(48, vz, 64) = (%d, %v), want (48, nil)", got, err)
	}
	if _, err := resolveDarwinCPUs(19, backendHVF, 18); err == nil {
		t.Fatal("resolveDarwinCPUs(19, hvf, 18) unexpectedly succeeded")
	}
}

func TestDetectSnapshotGPUCheckpointAndHVFGPUArgs(t *testing.T) {
	dir := t.TempDir()
	hasGPU, err := detectSnapshotGPUCheckpoint(dir)
	if err != nil || hasGPU {
		t.Fatalf("empty dir: got (%v, %v), want (false, nil)", hasGPU, err)
	}

	if err := os.WriteFile(filepath.Join(dir, "metal-state.kmst"), []byte("KMST"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := detectSnapshotGPUCheckpoint(dir); err == nil {
		t.Fatal("missing metal-bar4.shm should return an error")
	}

	if err := os.WriteFile(filepath.Join(dir, "metal-bar4.shm"), []byte("BAR4"), 0o600); err != nil {
		t.Fatal(err)
	}
	hasGPU, err = detectSnapshotGPUCheckpoint(dir)
	if err != nil || !hasGPU {
		t.Fatalf("complete gpu checkpoint dir: got (%v, %v), want (true, nil)", hasGPU, err)
	}

	drainMs := int64(5000)
	info := &Info{
		GPUMemoryMB:       1024,
		GPUMode:           "graphics",
		GPUDrainTimeoutMs: &drainMs,
	}
	got := appendHVFGPUArgs(nil, info)
	want := []string{"--gpu", "--gpu-memory", "1024", "--gpu-mode", "graphics", "--gpu-drain-timeout", "5000"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("appendHVFGPUArgs = %v, want %v", got, want)
	}
}
