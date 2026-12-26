package runtime

import (
	"context"
	goruntime "runtime"
	"strings"
	"testing"

	"github.com/kido-sh/kido/internal/engine"
)

func TestPrepareNPUValidation(t *testing.T) {
	home := privateTempDir(t)
	seedTestImage(t, home)
	seedTestImageWithPlatform(t, home, "linux-host", GuestOSLinux, goruntime.GOARCH)
	ctx := context.Background()

	rQEMU := &Runtime{Home: home, Backend: backendQEMU}
	if _, err := rQEMU.prepare(ctx, engine.CreateOptions{Image: "darwin", NPUMemoryMB: 128}); err == nil || !strings.Contains(err.Error(), "--npu-memory requires --npu") {
		t.Fatalf("expected --npu-memory requires --npu error, got %v", err)
	}
	if _, err := rQEMU.prepare(ctx, engine.CreateOptions{Image: "darwin", NPUWorker: "/usr/local/libexec/kido/kido-npu-worker"}); err == nil || !strings.Contains(err.Error(), "--npu-worker requires --npu") {
		t.Fatalf("expected --npu-worker requires --npu error, got %v", err)
	}
	if _, err := rQEMU.prepare(ctx, engine.CreateOptions{Image: "darwin", NPU: true}); err == nil || !strings.Contains(err.Error(), "requires the kvm backend") {
		t.Fatalf("expected --npu on qemu to fail cleanly, got %v", err)
	}

	rKVM := &Runtime{Home: home, Backend: backendKVM}
	if _, err := rKVM.prepare(ctx, engine.CreateOptions{Image: "linux-host", NPU: true, NPUMemoryMB: 16}); err == nil || !strings.Contains(err.Error(), "between 64 and 4096") {
		t.Fatalf("expected out-of-range --npu-memory to fail, got %v", err)
	}
	if _, err := rKVM.prepare(ctx, engine.CreateOptions{Image: "linux-host", NPU: true, NPUMemoryMB: 8192}); err == nil || !strings.Contains(err.Error(), "between 64 and 4096") {
		t.Fatalf("expected oversized --npu-memory to fail, got %v", err)
	}
	for _, iso := range []string{IsolationTenant, IsolationStrict} {
		if _, err := rKVM.prepare(ctx, engine.CreateOptions{Image: "linux-host", NPU: true, Isolation: iso}); err == nil || !strings.Contains(err.Error(), "does not permit VirtioNPU") {
			t.Fatalf("expected --isolation=%s + --npu to fail closed, got %v", iso, err)
		}
	}

	info, err := rKVM.prepare(ctx, engine.CreateOptions{
		Image:       "linux-host",
		NPU:         true,
		NPUMemoryMB: 256,
		NPUWorker:   "/usr/local/libexec/kido/kido-npu-worker",
		Isolation:   IsolationStandard,
	})
	if err != nil {
		t.Fatalf("prepare valid --npu on kvm failed: %v", err)
	}
	if !info.NPU || info.NPUMemoryMB != 256 || info.NPUWorker != "/usr/local/libexec/kido/kido-npu-worker" {
		t.Fatalf("unexpected prepared NPU info: %+v", info)
	}
	ctr := info.container()
	if !ctr.NPU || ctr.NPUMemoryMB != 256 || ctr.NPUWorker != info.NPUWorker {
		t.Fatalf("unexpected container NPU projection: %+v", ctr)
	}
}
