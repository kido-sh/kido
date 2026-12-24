package runtime

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"

	"github.com/kido-sh/kido/internal/engine"
)

func seedTestImage(t *testing.T, home string) {
	t.Helper()
	seedTestImageWithPlatform(t, home, "darwin", "", "")
}

func seedTestImageWithPlatform(t *testing.T, home, name, guestOS, guestArch string) {
	t.Helper()
	dir := filepath.Join(home, "images", name, "latest")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, "containers"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, fname := range []string{"disk.img", "kernel", "initrd.cpio"} {
		if err := os.WriteFile(filepath.Join(dir, fname), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	meta, err := json.Marshal(struct {
		Name     string `json:"name"`
		Tag      string `json:"tag"`
		OS       string `json:"os,omitempty"`
		Arch     string `json:"arch,omitempty"`
		RootUUID string `json:"rootUUID"`
		Size     int64  `json:"size"`
	}{
		Name:     name,
		Tag:      "latest",
		OS:       guestOS,
		Arch:     guestArch,
		RootUUID: "11111111-1111-1111-1111-111111111111",
		Size:     1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "image.json"), meta, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestPrepareGPUValidation(t *testing.T) {
	home := t.TempDir()
	seedTestImage(t, home)
	ctx := context.Background()

	// --gpu-memory without --gpu must fail on any backend.
	rQEMU := &Runtime{Home: home, Backend: backendQEMU}
	if _, err := rQEMU.prepare(ctx, engine.CreateOptions{Image: "darwin", GPUMemoryMB: 512}); err == nil || !strings.Contains(err.Error(), "--gpu-memory requires --gpu") {
		t.Fatalf("expected --gpu-memory requires --gpu error, got %v", err)
	}

	// --gpu-worker without --gpu must fail on any backend.
	if _, err := rQEMU.prepare(ctx, engine.CreateOptions{Image: "darwin", GPUWorker: "/usr/libexec/example/metal-worker"}); err == nil || !strings.Contains(err.Error(), "--gpu-worker requires --gpu") {
		t.Fatalf("expected --gpu-worker requires --gpu error, got %v", err)
	}

	// --gpu-trace without --gpu must fail on any backend.
	if _, err := rQEMU.prepare(ctx, engine.CreateOptions{Image: "darwin", GPUTrace: filepath.Join(home, "trace.json")}); err == nil || !strings.Contains(err.Error(), "--gpu-trace requires --gpu") {
		t.Fatalf("expected --gpu-trace requires --gpu error, got %v", err)
	}

	// Capability profile flags without --gpu must fail on any backend.
	for _, tc := range []struct {
		opts engine.CreateOptions
		want string
	}{
		{engine.CreateOptions{Image: "darwin", GPUMode: "compute"}, "--gpu-mode requires --gpu"},
		{engine.CreateOptions{Image: "darwin", GPUMinMetal: "3"}, "--gpu-min-metal requires --gpu"},
		{engine.CreateOptions{Image: "darwin", GPUMaxMetal: "3"}, "--gpu-max-metal requires --gpu"},
		{engine.CreateOptions{Image: "darwin", GPUMinFamily: "apple7"}, "--gpu-min-family requires --gpu"},
		{engine.CreateOptions{Image: "darwin", GPUMaxFamily: "apple7"}, "--gpu-max-family requires --gpu"},
	} {
		if _, err := rQEMU.prepare(ctx, tc.opts); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("expected %q error, got %v", tc.want, err)
		}
	}

	// Contradictory GPU profile flags must fail up front.
	if _, err := rQEMU.prepare(ctx, engine.CreateOptions{Image: "darwin", GPU: true, GPUMinMetal: "4", GPUMaxMetal: "3"}); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected min_metal > max_metal error, got %v", err)
	}
	if _, err := rQEMU.prepare(ctx, engine.CreateOptions{Image: "darwin", GPU: true, GPUMinFamily: "apple9", GPUMaxFamily: "apple7"}); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected min_family > max_family error, got %v", err)
	}

	// --gpu on QEMU must fail cleanly.
	if _, err := rQEMU.prepare(ctx, engine.CreateOptions{Image: "darwin", GPU: true}); err == nil || !strings.Contains(err.Error(), "vz backend") {
		t.Fatalf("expected backend error on qemu, got %v", err)
	}

	nativeBackend := backendVZ
	wrongBackend := backendKVM
	if goruntime.GOOS == "linux" {
		nativeBackend = backendKVM
		wrongBackend = backendVZ
	}
	rWrong := &Runtime{Home: home, Backend: wrongBackend}
	if _, err := rWrong.prepare(ctx, engine.CreateOptions{Image: "darwin", GPU: true}); err == nil {
		t.Fatalf("expected --gpu to fail on mismatched backend %s", wrongBackend)
	}

	// --gpu-worker on vz (macOS) must fail cleanly without touching VZ behavior.
	if goruntime.GOOS == "darwin" {
		rVZ := &Runtime{Home: home, Backend: backendVZ}
		if _, err := rVZ.prepare(ctx, engine.CreateOptions{Image: "darwin", GPU: true, GPUWorker: "/bin/true"}); err == nil || !strings.Contains(err.Error(), "--gpu-worker is only supported on Linux") {
			t.Fatalf("expected --gpu-worker unsupported error on macOS, got %v", err)
		}
	}

	// Range checks on host's native GPU backend (only run if host supports GPU).
	if gpuSupported(nativeBackend, "") == nil {
		rNative := &Runtime{Home: home, Backend: nativeBackend}
		for _, badMem := range []int{-1, 32, 63} {
			if _, err := rNative.prepare(ctx, engine.CreateOptions{Image: "darwin", GPU: true, GPUMemoryMB: badMem}); err == nil || !strings.Contains(err.Error(), "at least 64 MB") {
				t.Fatalf("expected min-bound error for GPUMemoryMB=%d, got %v", badMem, err)
			}
		}
		// > 128 GiB GPU memory (e.g. 192 GiB B200 / 256 GiB M3 Ultra) must be accepted.
		if infoBig, err := rNative.prepare(ctx, engine.CreateOptions{Image: "darwin", GPU: true, GPUMemoryMB: 196608}); err != nil {
			t.Fatalf("prepare --gpu-memory 196608 failed: %v", err)
		} else if infoBig.GPUMemoryMB != 196608 {
			t.Fatalf("GPUMemoryMB = %d, want 196608", infoBig.GPUMemoryMB)
		}
		if _, err := rNative.prepare(ctx, engine.CreateOptions{Image: "darwin", GPU: true, GPUTrace: filepath.Join(home, "no-such-dir", "trace.json")}); err == nil || !strings.Contains(err.Error(), "parent directory") {
			t.Fatalf("expected missing parent dir error for GPUTrace, got %v", err)
		}
		traceOut := filepath.Join(home, "gpu-trace.json")
		info, err := rNative.prepare(ctx, engine.CreateOptions{
			Image:        "darwin",
			GPU:          true,
			GPUMemoryMB:  2048,
			GPUTrace:     traceOut,
			GPUMode:      "compute",
			GPUMinMetal:  "2",
			GPUMaxMetal:  "3",
			GPUMinFamily: "apple7",
			GPUMaxFamily: "apple7",
		})
		if err != nil {
			t.Fatalf("prepare valid --gpu failed: %v", err)
		}
		if !info.GPU || info.GPUMemoryMB != 2048 || info.GPUTrace != traceOut ||
			info.GPUMode != "compute" || info.GPUMinMetal != "metal2" || info.GPUMaxMetal != "metal3" ||
			info.GPUMinFamily != "apple7" || info.GPUMaxFamily != "apple7" {
			t.Fatalf("unexpected info GPU fields: %+v", info)
		}
		c := info.container()
		if !c.GPU || c.GPUMemoryMB != 2048 || c.GPUTrace != traceOut ||
			c.GPUMode != "compute" || c.GPUMinMetal != "metal2" || c.GPUMaxMetal != "metal3" ||
			c.GPUMinFamily != "apple7" || c.GPUMaxFamily != "apple7" {
			t.Fatalf("container() omitted GPU fields: %+v", c)
		}
	}
}

func TestInfoGPUJSONRoundTrip(t *testing.T) {
	in := Info{
		ID:           "abc",
		Image:        "darwin:latest",
		GPU:          true,
		GPUMemoryMB:  4096,
		GPUWorker:    "/usr/libexec/example/metal-worker",
		GPUTrace:     "/tmp/trace.json",
		GPUMode:      "compute",
		GPUMinMetal:  "metal2",
		GPUMaxMetal:  "metal3",
		GPUMinFamily: "apple7",
		GPUMaxFamily: "apple8",
	}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out Info
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if !out.GPU || out.GPUMemoryMB != 4096 || out.GPUWorker != "/usr/libexec/example/metal-worker" || out.GPUTrace != "/tmp/trace.json" ||
		out.GPUMode != "compute" || out.GPUMinMetal != "metal2" || out.GPUMaxMetal != "metal3" ||
		out.GPUMinFamily != "apple7" || out.GPUMaxFamily != "apple8" {
		t.Fatalf("round-trip mismatch: %+v", out)
	}
}

func TestDisplayValidationAndJSONRoundTrip(t *testing.T) {
	home := t.TempDir()
	seedTestImage(t, home)
	seedTestImageWithPlatform(t, home, "linux-host", GuestOSLinux, goruntime.GOARCH)
	ctx := context.Background()

	// ParseDisplaySize checks.
	if got, err := ParseDisplaySize("960X640"); err != nil || got != "960x640" {
		t.Fatalf("ParseDisplaySize(960X640) = (%q, %v), want (960x640, nil)", got, err)
	}
	if got, err := ParseDisplaySize("16384x16384"); err != nil || got != "16384x16384" {
		t.Fatalf("ParseDisplaySize(16384x16384) = (%q, %v), want (16384x16384, nil)", got, err)
	}
	for _, bad := range []string{"63x64", "16385x720", "1280", "1280x", "x720", "axb"} {
		if _, err := ParseDisplaySize(bad); err == nil {
			t.Errorf("ParseDisplaySize(%q) succeeded, want error", bad)
		}
	}

	rVZ := &Runtime{Home: home, Backend: backendVZ}
	rKVM := &Runtime{Home: home, Backend: backendKVM}

	if _, err := rVZ.prepare(ctx, engine.CreateOptions{Image: "darwin", Display: true}); err == nil || !strings.Contains(err.Error(), "--display requires --gpu") {
		t.Fatalf("expected --display requires --gpu, got %v", err)
	}
	if _, err := rVZ.prepare(ctx, engine.CreateOptions{Image: "darwin", GPU: true, DisplaySize: "960x640"}); err == nil || !strings.Contains(err.Error(), "--display-size requires --display") {
		t.Fatalf("expected --display-size requires --display, got %v", err)
	}
	if _, err := rVZ.prepare(ctx, engine.CreateOptions{Image: "darwin", GPU: true, DisplayTitle: "Hi"}); err == nil || !strings.Contains(err.Error(), "--display-title requires --display") {
		t.Fatalf("expected --display-title requires --display, got %v", err)
	}
	if _, err := rVZ.prepare(ctx, engine.CreateOptions{Image: "darwin", GPU: true, DisplayCapture: filepath.Join(home, "out.png")}); err == nil || !strings.Contains(err.Error(), "--display-capture requires --display") {
		t.Fatalf("expected --display-capture requires --display, got %v", err)
	}
	if _, err := rKVM.prepare(ctx, engine.CreateOptions{Image: "linux-host", GPU: true, Display: true}); err == nil || !strings.Contains(err.Error(), "macOS with the vz backend") {
		t.Fatalf("expected macOS vz backend error on kvm, got %v", err)
	}
	if _, err := rVZ.prepare(ctx, engine.CreateOptions{Image: "darwin", GPU: true, GPUMode: "compute", Display: true}); err == nil || !strings.Contains(err.Error(), "cannot be combined with --gpu-mode compute") {
		t.Fatalf("expected compute conflict error, got %v", err)
	}

	if goruntime.GOOS == "darwin" && gpuSupported(backendVZ, "") == nil {
		capPath := filepath.Join(home, "frame.png")
		info, err := rVZ.prepare(ctx, engine.CreateOptions{
			Image:          "darwin",
			GPU:            true,
			Display:        true,
			DisplaySize:    "960X640",
			DisplayTitle:   "Display Demo",
			DisplayCapture: capPath,
		})
		if err != nil {
			t.Fatalf("prepare valid --gpu --display failed: %v", err)
		}
		if !info.Display || info.DisplaySize != "960x640" || info.DisplayTitle != "Display Demo" ||
			info.DisplayCapture != capPath || info.GPUMode != GPUModeGraphics {
			t.Fatalf("unexpected info display fields: %+v", info)
		}
		c := info.container()
		if !c.Display || c.DisplaySize != "960x640" || c.DisplayTitle != "Display Demo" || c.DisplayCapture != capPath {
			t.Fatalf("container() omitted display fields: %+v", c)
		}
	}

	// JSON round-trip.
	in := Info{
		ID:             "disp1",
		Image:          "darwin:latest",
		GPU:            true,
		Display:        true,
		DisplaySize:    "1280x720",
		DisplayTitle:   "Demo",
		DisplayCapture: "/tmp/out.png",
	}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out Info
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if !out.Display || out.DisplaySize != "1280x720" || out.DisplayTitle != "Demo" || out.DisplayCapture != "/tmp/out.png" {
		t.Fatalf("display JSON round-trip mismatch: %+v", out)
	}
}

func TestGPUDrainTimeoutValidationAndJSONRoundTrip(t *testing.T) {
	ms := int64(5000)
	info := Info{
		ID:                "a1b2c3d4e5f6",
		Name:              "gpu-drain-test",
		GPU:               true,
		GPUDrainTimeoutMs: &ms,
	}
	b, err := json.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	var out Info
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.GPUDrainTimeoutMs == nil || *out.GPUDrainTimeoutMs != 5000 {
		t.Fatalf("GPUDrainTimeoutMs round-trip = %v, want 5000", out.GPUDrainTimeoutMs)
	}
	// Mutating original pointer must not alias container() copy.
	c := info.container()
	ms = 999
	if c.GPUDrainTimeoutMs == nil || *c.GPUDrainTimeoutMs != 5000 {
		t.Fatalf("container().GPUDrainTimeoutMs aliased source pointer: %v", c.GPUDrainTimeoutMs)
	}
	// Zero value (unlimited) must be preserved distinct from nil (default 30s).
	zero := int64(0)
	snap := Snapshot{Name: "s1", GPU: true, GPUDrainTimeoutMs: &zero}
	sb, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	var sout Snapshot
	if err := json.Unmarshal(sb, &sout); err != nil {
		t.Fatal(err)
	}
	if sout.GPUDrainTimeoutMs == nil || *sout.GPUDrainTimeoutMs != 0 {
		t.Fatalf("Snapshot zero GPUDrainTimeoutMs round-trip = %v, want non-nil 0", sout.GPUDrainTimeoutMs)
	}
}
