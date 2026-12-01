package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/kido-sh/kido/internal/runtime"
)

func TestCow3CLIFlagsAndDiskGroupPresentInSpecs(t *testing.T) {
	specs := ctrCompletionSpecs()
	findOpts := func(cmd string, sub string) map[string]bool {
		out := map[string]bool{}
		for _, c := range specs {
			if c.Name != cmd {
				continue
			}
			if sub == "" {
				for _, o := range c.Options {
					for _, l := range o.Long {
						out[l] = true
					}
				}
				return out
			}
			for _, s := range c.Subs {
				if s.Name == sub {
					for _, o := range s.Options {
						for _, l := range o.Long {
							out[l] = true
						}
					}
					return out
				}
			}
		}
		return out
	}

	for _, cmd := range []string{"run", "fork", "rollback"} {
		opts := findOpts(cmd, "")
		for _, flag := range []string{"disk-preset", "disk-profile", "disk-conf", "disk-opt"} {
			if !opts[flag] {
				t.Errorf("kido %s missing flag --%s", cmd, flag)
			}
		}
	}

	snapCreateOpts := findOpts("snapshot", "create")
	for _, flag := range []string{"disk-preset", "disk-profile", "disk-conf", "disk-opt"} {
		if !snapCreateOpts[flag] {
			t.Errorf("kido snapshot create missing flag --%s", flag)
		}
	}

	var foundDisk bool
	for _, c := range specs {
		if c.Name == "disk" {
			foundDisk = true
			subs := map[string]bool{}
			for _, s := range c.Subs {
				subs[s.Name] = true
			}
			for _, want := range []string{"inspect", "gc", "compact"} {
				if !subs[want] {
					t.Errorf("kido disk missing subcommand %s", want)
				}
			}
		}
	}
	if !foundDisk {
		t.Fatal("kido disk command group not registered")
	}
}

func TestDiskCLIEndToEndWithRealRustVMM(t *testing.T) {
	vmmCand := filepath.Join("..", "..", "vmm-linux", "target", "debug", "kido-vmm")
	absVMM, err := filepath.Abs(vmmCand)
	if err != nil {
		t.Fatal(err)
	}
	if st, serr := os.Stat(absVMM); serr != nil || !st.Mode().IsRegular() {
		t.Skip("Rust kido-vmm debug binary not built; skipping CLI disk test")
	}

	home := t.TempDir()
	t.Setenv("KIDO_HOME", home)
	t.Setenv("KIDO_VMM_HVF", absVMM)
	t.Setenv("KIDO_VMM", absVMM)

	rt, err := runtime.New(home)
	if err != nil {
		t.Fatal(err)
	}
	baseImg := filepath.Join(t.TempDir(), "base.img")
	if err := os.WriteFile(baseImg, bytes.Repeat([]byte{0x5a}, 256*1024), 0o600); err != nil {
		t.Fatal(err)
	}
	arenaID, _, err := rt.Cow3InitArena(context.Background(), "", baseImg, runtime.IsolationStrict, runtime.DiskPresetBalanced, "", nil)
	if err != nil {
		t.Fatalf("Cow3InitArena: %v", err)
	}
	if _, err := rt.Cow3Branch(context.Background(), "", arenaID, 0); err != nil {
		t.Fatalf("Cow3Branch: %v", err)
	}

	captureStdout := func(fn func() int) (int, string) {
		oldOut := os.Stdout
		r, w, _ := os.Pipe()
		os.Stdout = w
		code := fn()
		w.Close()
		os.Stdout = oldOut
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r)
		r.Close()
		return code, buf.String()
	}

	code, out := captureStdout(func() int {
		return ctrDiskInspect(context.Background(), []string{"--json", arenaID})
	})
	if code != 0 {
		t.Fatalf("kido disk inspect failed with code %d: %s", code, out)
	}
	var inspected []*runtime.Cow3InspectResult
	if err := json.Unmarshal([]byte(out), &inspected); err != nil {
		t.Fatalf("decode disk inspect JSON: %v\nraw: %s", err, out)
	}
	if len(inspected) != 1 || inspected[0].ArenaID != arenaID || !inspected[0].Encrypted {
		t.Fatalf("unexpected inspect output: %+v", inspected)
	}

	code, out = captureStdout(func() int {
		return ctrDiskGC(context.Background(), []string{"--json", "--grace-epochs", "0", arenaID})
	})
	if code != 0 {
		t.Fatalf("kido disk gc failed with code %d: %s", code, out)
	}
	var gcRes []*runtime.Cow3GCResult
	if err := json.Unmarshal([]byte(out), &gcRes); err != nil || len(gcRes) != 1 {
		t.Fatalf("decode disk gc JSON: err=%v len=%d raw=%s", err, len(gcRes), out)
	}

	code, out = captureStdout(func() int {
		return ctrDiskCompact(context.Background(), []string{"--json", "--live-ratio", "90", "--grace-epochs", "0", arenaID})
	})
	if code != 0 {
		t.Fatalf("kido disk compact failed with code %d: %s", code, out)
	}
	var cmpRes []*runtime.Cow3CompactResult
	if err := json.Unmarshal([]byte(out), &cmpRes); err != nil || len(cmpRes) != 1 {
		t.Fatalf("decode disk compact JSON: err=%v len=%d raw=%s", err, len(cmpRes), out)
	}
	if cmpRes[0].LiveSnaps != 1 || cmpRes[0].ManifestBytesBefore == 0 || cmpRes[0].ManifestBytesAfter == 0 {
		t.Fatalf("unexpected disk compact JSON fields: %+v\nraw: %s", cmpRes[0], out)
	}

	// Invalid compact live-ratio values (including explicit 0) rejected cleanly.
	if code := ctrDiskCompact(context.Background(), []string{"--live-ratio", "0", arenaID}); code == 0 {
		t.Fatal("expected --live-ratio 0 to fail")
	}
	if code := ctrDiskCompact(context.Background(), []string{"--live-ratio", "99", arenaID}); code == 0 {
		t.Fatal("expected --live-ratio 99 to fail")
	}
}
