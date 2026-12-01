package main

import (
	"context"
	"strings"
	"testing"
)

func TestCtrMemoryFlag(t *testing.T) {
	good := []struct {
		in   string
		want int
	}{
		{"", 0},
		{"64", 64},
		{"512m", 512},
		{"512M", 512},
		{"4g", 4096},
		{"4G", 4096},
	}
	for _, tc := range good {
		got, err := ctrMemoryFlag("--gpu-memory", tc.in)
		if err != nil {
			t.Errorf("ctrMemoryFlag(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ctrMemoryFlag(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}

	bad := []string{
		"0",
		"-1",
		"-4g",
		"g",
		"m",
		"abc",
		"4tb",
		"18014398509481984g",
		"9007199254740992g",
	}
	for _, in := range bad {
		_, err := ctrMemoryFlag("--gpu-memory", in)
		if err == nil {
			t.Errorf("ctrMemoryFlag(%q) succeeded, want error", in)
			continue
		}
		if !strings.Contains(err.Error(), in) {
			t.Errorf("ctrMemoryFlag(%q) error %q does not include original input", in, err.Error())
		}
	}
}

func TestParseGPUMemoryMB(t *testing.T) {
	cases := []struct {
		in   string
		want uint64
		bad  bool
	}{
		{"", 0, false},
		{"512", 512, false},
		{"512m", 512, false},
		{"512MiB", 512, false},
		{"2g", 2048, false},
		{"2GiB", 2048, false},
		{"1T", 1024 * 1024, false},
		{"0", 0, true},
		{"abc", 0, true},
	}
	for _, tc := range cases {
		got, err := parseGPUMemoryMB(tc.in)
		if tc.bad {
			if err == nil {
				t.Errorf("parseGPUMemoryMB(%q) succeeded (%d), want error", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseGPUMemoryMB(%q): unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Errorf("parseGPUMemoryMB(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestGPUCommandRegistrationAndCompletion(t *testing.T) {
	if _, ok := commands["gpu"]; !ok {
		t.Fatal("gpu management command not registered")
	}
	subs := ctrGroups["gpu"]
	if len(subs) != 3 {
		t.Fatalf("gpu subcommands = %d, want 3", len(subs))
	}
	specs := ctrCompletionSpecs()
	var found bool
	for _, c := range specs {
		if c.Name != "gpu" {
			continue
		}
		found = true
		if len(c.Subs) != 3 {
			t.Fatalf("gpu completion subs = %d, want 3", len(c.Subs))
		}
		for _, sc := range c.Subs {
			if sc.Args != "container" {
				t.Errorf("gpu %s completion Args = %q, want container", sc.Name, sc.Args)
			}
			if sc.Name == "attach" {
				foundOpts := map[string]bool{}
				for _, o := range sc.Options {
					for _, n := range o.Names() {
						foundOpts[n] = true
					}
				}
				for _, want := range []string{"--mode", "--min-metal", "--max-metal", "--min-family", "--max-family"} {
					if !foundOpts[want] {
						t.Errorf("gpu attach completion missing %s", want)
					}
				}
			}
		}
	}
	if !found {
		t.Fatal("gpu group missing from completion specs")
	}

	// Missing required args or contradictory profile flags return exit 125 without crashing.
	if code := ctrGPUAttach(context.Background(), nil); code != 125 {
		t.Errorf("gpu attach with no args = %d, want 125", code)
	}
	if code := ctrGPUAttach(context.Background(), []string{"--mode", "invalid", "c1"}); code != 125 {
		t.Errorf("gpu attach with invalid --mode = %d, want 125", code)
	}
	if code := ctrGPUAttach(context.Background(), []string{"--min-metal", "4", "--max-metal", "3", "c1"}); code != 125 {
		t.Errorf("gpu attach with contradictory metal levels = %d, want 125", code)
	}
	if code := ctrGPUAttach(context.Background(), []string{"--min-family", "apple9", "--max-family", "apple7", "c1"}); code != 125 {
		t.Errorf("gpu attach with contradictory families = %d, want 125", code)
	}
	if code := ctrGPUDetach(context.Background(), nil); code != 125 {
		t.Errorf("gpu detach with no args = %d, want 125", code)
	}
	if code := ctrGPULs(context.Background(), nil); code != 125 {
		t.Errorf("gpu ls with no args = %d, want 125", code)
	}
	if code := ctrRun(context.Background(), []string{"--gpu-mode", "compute", "darwin"}); code != 125 {
		t.Errorf("run --gpu-mode without --gpu = %d, want 125", code)
	}
	if code := ctrRun(context.Background(), []string{"--gpu", "--gpu-min-metal", "4", "--gpu-max-metal", "3", "darwin"}); code != 125 {
		t.Errorf("run with contradictory gpu-min/max-metal = %d, want 125", code)
	}
	if code := ctrRun(context.Background(), []string{"--display", "darwin"}); code != 125 {
		t.Errorf("run --display without --gpu = %d, want 125", code)
	}
	if code := ctrRun(context.Background(), []string{"--gpu", "--display", "--gpu-mode", "compute", "darwin"}); code != 125 {
		t.Errorf("run --display with --gpu-mode compute = %d, want 125", code)
	}
	if code := ctrRun(context.Background(), []string{"--gpu", "--display-size", "960x640", "darwin"}); code != 125 {
		t.Errorf("run --display-size without --display = %d, want 125", code)
	}
	if code := ctrRun(context.Background(), []string{"--gpu", "--display", "--display-size", "10x10", "darwin"}); code != 125 {
		t.Errorf("run --display-size out of range = %d, want 125", code)
	}

	// Format helper handles PB-scale 64-bit byte counts cleanly.
	if got := formatBytesIEC(2 << 50); !strings.HasSuffix(got, "PiB") {
		t.Errorf("formatBytesIEC(2PiB) = %q, want PiB suffix", got)
	}
	if got := formatBytesIEC(4 << 40); !strings.HasSuffix(got, "TiB") {
		t.Errorf("formatBytesIEC(4TiB) = %q, want TiB suffix", got)
	}
}

func TestGPUDrainTimeoutCLIFlags(t *testing.T) {
	if got, err := ctrGPUDrainTimeout(""); err != nil || got != nil {
		t.Fatalf("ctrGPUDrainTimeout(\"\") = (%v, %v), want (nil, nil)", got, err)
	}
	if got, err := ctrGPUDrainTimeout("0"); err != nil || got == nil || *got != 0 {
		t.Fatalf("ctrGPUDrainTimeout(\"0\") = (%v, %v), want (0, nil)", got, err)
	}
	if got, err := ctrGPUDrainTimeout("30000"); err != nil || got == nil || *got != 30000 {
		t.Fatalf("ctrGPUDrainTimeout(\"30000\") = (%v, %v), want (30000, nil)", got, err)
	}
	if got, err := ctrGPUDrainTimeout("5s"); err != nil || got == nil || *got != 5000 {
		t.Fatalf("ctrGPUDrainTimeout(\"5s\") = (%v, %v), want (5000, nil)", got, err)
	}
	if got, err := ctrGPUDrainTimeout("250ms"); err != nil || got == nil || *got != 250 {
		t.Fatalf("ctrGPUDrainTimeout(\"250ms\") = (%v, %v), want (250, nil)", got, err)
	}
	for _, bad := range []string{"-1", "-5s", "500us", "invalid"} {
		if _, err := ctrGPUDrainTimeout(bad); err == nil {
			t.Errorf("ctrGPUDrainTimeout(%q) unexpectedly succeeded", bad)
		}
	}
	if code := ctrRun(context.Background(), []string{"--gpu-drain-timeout", "5000", "darwin"}); code != 125 {
		t.Errorf("run --gpu-drain-timeout without --gpu = %d, want 125", code)
	}
	if code := ctrRun(context.Background(), []string{"--gpu", "--gpu-drain-timeout", "-10", "darwin"}); code != 125 {
		t.Errorf("run --gpu-drain-timeout negative = %d, want 125", code)
	}
}
