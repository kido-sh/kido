package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"
	"time"

	"github.com/kido-sh/kido/internal/engine"
	"github.com/kido-sh/kido/internal/runtime"
)

func captureCLIOut(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	fn()
	w.Close()
	os.Stdout = old
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, r); err != nil {
		t.Fatal(err)
	}
	r.Close()
	return buf.String()
}

func TestImagesTargetColumnAndLegacyFormatCompat(t *testing.T) {
	home := privateTempDir(t)
	t.Setenv("KIDO_HOME", home)
	rt, err := runtime.New(home)
	if err != nil {
		t.Fatal(err)
	}

	// Seed one legacy darwin image (no target field in image.json) and one explicit linux/amd64/x86-64-v3 image.
	legacyDir := filepath.Join(home, "images", "darwin", "latest")
	if err := os.MkdirAll(legacyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	legacyJSON := `{
  "name": "darwin",
  "tag": "latest",
  "created": "2026-11-28T17:40:16Z",
  "rootUUID": "260a2575-f263-5945-9d65-ddf2d4e215b2",
  "size": 1048576,
  "config": {}
}
`
	if err := os.WriteFile(filepath.Join(legacyDir, "image.json"), []byte(legacyJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	v3Dir := filepath.Join(home, "images", "app", "v3")
	if err := os.MkdirAll(v3Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	v3Meta := map[string]any{
		"name":     "app",
		"tag":      "v3",
		"os":       "linux",
		"arch":     "amd64",
		"created":  time.Now().UTC(),
		"rootUUID": "11223344-5566-4788-99aa-bbccddeeff01",
		"size":     2097152,
		"config":   engine.ImageConfig{},
		"target": &engine.TargetDescriptor{
			Schema: engine.TargetSchemaV1,
			Requires: []engine.TargetRequirement{
				{Key: "os.name", Value: "linux", Critical: true},
				{Key: "cpu.arch", Value: "amd64", Critical: true},
				{Key: "cpu.isa", Value: "x86-64-v3", Critical: true},
			},
			Provides: map[string]any{
				"cpu.verified":      true,
				"cpu.sme_svl_exact": int64(512), // must be stripped on amd64 inspect!
				"mem.tag_bits":      int64(4),   // must be stripped on amd64 inspect!
				"cpu.vendor_ext":    []string{}, // empty must be stripped!
			},
		},
	}
	b, _ := json.MarshalIndent(v3Meta, "", "  ")
	if err := os.WriteFile(filepath.Join(v3Dir, "image.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}

	// Verify ctrImageID matches exact legacy hash (not altered by synthesized target).
	legImg, err := rt.Image(context.Background(), "darwin:latest")
	if err != nil {
		t.Fatal(err)
	}
	idWithTarget := ctrImageID(legImg)
	noTargetCopy := *legImg
	noTargetCopy.Target = nil
	if idWithTarget != ctrImageID(&noTargetCopy) {
		t.Fatal("synthesized Target changed ctrImageID")
	}

	// Default `kido images` prints TARGET column (not bare OS).
	out := captureCLIOut(t, func() {
		if rc := ctrImages(context.Background(), nil); rc != 0 {
			t.Fatalf("ctrImages exited %d", rc)
		}
	})
	if !strings.Contains(out, "TARGET") {
		t.Fatalf("expected TARGET header in default images output:\n%s", out)
	}
	if !strings.Contains(out, "linux/amd64/x86-64-v3") || !strings.Contains(out, "darwin/arm64") {
		t.Fatalf("expected concise target values in images output:\n%s", out)
	}

	// Backward-compatible --format fields: OS, Arch, ISA, Target, Platform.
	fmtOut := captureCLIOut(t, func() {
		if rc := ctrImages(context.Background(), []string{"--format", "{{.Repository}}:{{.Tag}}|{{.OS}}|{{.Arch}}|{{.ISA}}|{{.Target}}|{{.Platform}}"}); rc != 0 {
			t.Fatalf("ctrImages --format exited %d", rc)
		}
	})
	if !strings.Contains(fmtOut, "app:v3|linux|amd64|x86-64-v3|linux/amd64/x86-64-v3|linux/amd64") {
		t.Fatalf("unexpected --format output for app:v3:\n%s", fmtOut)
	}
	if !strings.Contains(fmtOut, "darwin:latest|darwin|arm64||darwin/arm64|darwin/arm64") {
		t.Fatalf("unexpected --format output for darwin:latest:\n%s", fmtOut)
	}

	// `kido inspect` must strictly omit non-applicable cross-arch and empty fields.
	inspOut := captureCLIOut(t, func() {
		if rc := ctrInspect(context.Background(), []string{"--type", "image", "app:v3"}); rc != 0 {
			t.Fatalf("ctrInspect exited %d", rc)
		}
	})
	for _, banned := range []string{"sme_svl", "tag_bits", "vendor_ext"} {
		if strings.Contains(inspOut, banned) {
			t.Fatalf("kido inspect app:v3 leaked %q:\n%s", banned, inspOut)
		}
	}
	if !strings.Contains(inspOut, `"sh.kido.target.v1"`) || !strings.Contains(inspOut, `"x86-64-v3"`) {
		t.Fatalf("kido inspect app:v3 missing target fields:\n%s", inspOut)
	}

	// `kido host caps` text + json output.
	hostOut := captureCLIOut(t, func() {
		if rc := ctrHostCaps(context.Background(), nil); rc != 0 {
			t.Fatalf("ctrHostCaps exited %d", rc)
		}
	})
	if !strings.Contains(hostOut, "Schema: sh.kido.target.v1") {
		t.Fatalf("unexpected host caps output:\n%s", hostOut)
	}
	if goruntime.GOARCH == "arm64" && strings.Contains(hostOut, "xsave_mask") {
		t.Fatalf("arm64 host caps leaked xsave_mask:\n%s", hostOut)
	}
	if goruntime.GOARCH == "amd64" && (strings.Contains(hostOut, "sme_svl") || strings.Contains(hostOut, "tag_bits")) {
		t.Fatalf("amd64 host caps leaked arm64 fields:\n%s", hostOut)
	}

	// `kido snapshot inspect` surfaces TargetPinned and filters cross-arch fields.
	snapDir := filepath.Join(home, "snapshots", "snap-pinned-cli")
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	snapJSON, err := json.Marshal(&runtime.Snapshot{
		Name:       "snap-pinned-cli",
		Backend:    "kvm",
		OS:         "linux",
		Arch:       "amd64",
		DiskFormat: "cow3",
		TargetPinned: &engine.TargetDescriptor{
			Schema: engine.TargetSchemaV1,
			SnapshotPinned: map[string]any{
				"cpu.arch":          "amd64",
				"mem.page_size":     int64(4096),
				"machine.irqchip":   "x86-apic",
				"cpu.xsave_mask":    int64(0x2e7),
				"cpu.sme_svl_exact": int64(512),
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "snapshot.json"), snapJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	snapInspOut := captureCLIOut(t, func() {
		if rc := ctrSnapshotInspect(context.Background(), []string{"snap-pinned-cli"}); rc != 0 {
			t.Fatalf("ctrSnapshotInspect exited %d", rc)
		}
	})
	if !strings.Contains(snapInspOut, `"targetPinned"`) || !strings.Contains(snapInspOut, `"x86-apic"`) || !strings.Contains(snapInspOut, `"cpu.xsave_mask"`) {
		t.Fatalf("kido snapshot inspect missing targetPinned fields:\n%s", snapInspOut)
	}
	if strings.Contains(snapInspOut, "sme_svl") {
		t.Fatalf("kido snapshot inspect leaked arm64 sme_svl field on amd64 snapshot:\n%s", snapInspOut)
	}
}
