package main

import (
	"context"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
)

func runCtrCapturingStderr(t *testing.T, args []string) (int, string) {
	t.Helper()
	t.Setenv("KIDO_HOME", t.TempDir())
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldStderr := os.Stderr
	os.Stderr = w
	code := ctrRun(context.Background(), args)
	_ = w.Close()
	os.Stderr = oldStderr
	out, err := io.ReadAll(r)
	_ = r.Close()
	if err != nil {
		t.Fatal(err)
	}
	return code, string(out)
}

func TestRunUSBFlagValidationAndCompletion(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string
	}{
		{
			name: "invalid spec",
			args: []string{"--pull=never", "--usb", "bad-spec", "darwin", "/bin/true"},
			want: "invalid --usb",
		},
		{
			name: "duplicate spec",
			args: []string{"--pull=never", "--usb", "1050:0407", "--usb", "0x1050:0x0407", "darwin", "/bin/true"},
			want: "duplicate --usb",
		},
		{
			name: "overlapping vid:pid and vid:pid:serial",
			args: []string{"--pull=never", "--usb", "1050:0407", "--usb", "1050:0407:SN1", "darwin", "/bin/true"},
			want: "conflicting --usb",
		},
		{
			name: "restart with volatile bus:addr",
			args: []string{"--pull=never", "-d", "--restart=always", "--usb", "1:5", "darwin", "/bin/true"},
			want: "--restart cannot be combined with volatile BUS:ADDR",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, stderr := runCtrCapturingStderr(t, tc.args)
			if code != 125 {
				t.Fatalf("returned %d, want 125 (stderr: %q)", code, stderr)
			}
			if !strings.Contains(stderr, tc.want) {
				t.Fatalf("stderr = %q, want substring %q", stderr, tc.want)
			}
		})
	}

	expanded := ctrExpand([]string{"-it", "--usb", "0403:6001:FT001", "--usb=1:5", "-usb", "1050:0407", "darwin", "/bin/sh"}, "itd", "usb")
	want := []string{"-i", "-t", "--usb", "0403:6001:FT001", "--usb=1:5", "-usb", "1050:0407", "darwin", "/bin/sh"}
	if !slices.Equal(expanded, want) {
		t.Fatalf("ctrExpand(--usb) = %v, want %v", expanded, want)
	}

	bash, err := ctrCompletionScript("bash", ctrCompletionSpecs())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(bash, "--usb") {
		t.Fatalf("bash completion script missing --usb")
	}
}
