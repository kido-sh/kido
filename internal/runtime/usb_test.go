package runtime

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/kido-sh/kido/internal/engine"
)

func decodeUSBFixtureEscapes(t *testing.T, raw string) string {
	t.Helper()
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); {
		if raw[i] == '\\' && i+1 < len(raw) {
			switch raw[i+1] {
			case 'n':
				b.WriteByte('\n')
				i += 2
			case 'r':
				b.WriteByte('\r')
				i += 2
			case 't':
				b.WriteByte('\t')
				i += 2
			case '\\':
				b.WriteByte('\\')
				i += 2
			case 'x':
				if i+3 >= len(raw) {
					t.Fatalf("short \\x escape in %q", raw)
				}
				v, err := strconv.ParseUint(raw[i+2:i+4], 16, 8)
				if err != nil {
					t.Fatalf("bad \\x escape in %q: %v", raw, err)
				}
				b.WriteByte(byte(v))
				i += 4
			case 'u':
				if i+3 >= len(raw) || raw[i+2] != '{' {
					t.Fatalf("bad \\u escape in %q", raw)
				}
				end := strings.IndexByte(raw[i+3:], '}')
				if end < 0 {
					t.Fatalf("unterminated \\u{...} in %q", raw)
				}
				v, err := strconv.ParseUint(raw[i+3:i+3+end], 16, 32)
				if err != nil {
					t.Fatalf("bad \\u escape in %q: %v", raw, err)
				}
				b.WriteRune(rune(v))
				i = i + 3 + end + 1
			default:
				t.Fatalf("unsupported escape \\%c in %q", raw[i+1], raw)
			}
			continue
		}
		b.WriteByte(raw[i])
		i++
	}
	return b.String()
}

func TestParseUSBPassthroughSpecSharedFixture(t *testing.T) {
	fixturePath := filepath.Join("..", "..", "tests", "testdata", "usb_passthrough_specs.txt")
	data, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("read shared USB fixture %s: %v", fixturePath, err)
	}
	okCount := 0
	errCount := 0
	for idx, rawLine := range strings.Split(string(data), "\n") {
		lineNo := idx + 1
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Split(rawLine, "\t")
		switch fields[0] {
		case "OK":
			if len(fields) != 3 {
				t.Fatalf("line %d: malformed OK row %q", lineNo, rawLine)
			}
			in := decodeUSBFixtureEscapes(t, fields[1])
			want := decodeUSBFixtureEscapes(t, fields[2])
			got, err := ParseUSBPassthroughSpec(in)
			if err != nil {
				t.Fatalf("line %d: ParseUSBPassthroughSpec(%q) unexpected error: %v", lineNo, in, err)
			}
			if got != want {
				t.Fatalf("line %d: ParseUSBPassthroughSpec(%q) = %q, want %q", lineNo, in, got, want)
			}
			// Canonical form must be idempotent.
			again, err := ParseUSBPassthroughSpec(got)
			if err != nil || again != got {
				t.Fatalf("line %d: ParseUSBPassthroughSpec(%q) roundtrip = (%q, %v), want %q", lineNo, got, again, err, got)
			}
			okCount++
		case "ERR":
			if len(fields) != 2 {
				t.Fatalf("line %d: malformed ERR row %q", lineNo, rawLine)
			}
			in := decodeUSBFixtureEscapes(t, fields[1])
			if got, err := ParseUSBPassthroughSpec(in); err == nil {
				t.Fatalf("line %d: ParseUSBPassthroughSpec(%q) succeeded with %q, want error", lineNo, in, got)
			}
			errCount++
		default:
			t.Fatalf("line %d: unknown fixture tag %q", lineNo, fields[0])
		}
	}
	if okCount < 10 || errCount < 20 {
		t.Fatalf("fixture loaded unexpectedly few cases: ok=%d err=%d", okCount, errCount)
	}

	// Go strings can also contain raw invalid UTF-8 bytes (Rust strings cannot).
	if got, err := ParseUSBPassthroughSpec("1050:0407:\xff\xfe"); err == nil {
		t.Fatalf("ParseUSBPassthroughSpec(invalid UTF-8) succeeded with %q, want error", got)
	}
}

func TestParseUSBPassthroughSpecsBoundsOverlapAndDedup(t *testing.T) {
	got, err := ParseUSBPassthroughSpecs([]string{
		"0x0403:0x6001:FT001",
		"0403:6001:FT002",
		"001:005",
	})
	if err != nil {
		t.Fatalf("unexpected error for distinct specs: %v", err)
	}
	want := []string{"0403:6001:FT001", "0403:6001:FT002", "1:5"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if !HasUSBBusAddrSpec(got) {
		t.Fatalf("expected HasUSBBusAddrSpec(%v) = true", got)
	}
	if HasUSBBusAddrSpec([]string{"0403:6001:FT001", "1050:0407"}) {
		t.Fatalf("expected HasUSBBusAddrSpec(vid:pid only) = false")
	}

	for _, pair := range [][]string{
		{"0x1050:0x0407", "1050:0407"},
		{"001:005", "1:5"},
		{"0x0403:0x6001:FT001", "0403:6001:FT001"},
	} {
		if _, err := ParseUSBPassthroughSpecs(pair); err == nil || !strings.Contains(err.Error(), "duplicate") {
			t.Fatalf("expected duplicate error for %v, got %v", pair, err)
		}
	}

	for _, overlap := range [][]string{
		{"1050:0407", "1050:0407:SN1"},
		{"0x1050:0x0407:SN1", "1050:0407"},
	} {
		if _, err := ParseUSBPassthroughSpecs(overlap); err == nil || !strings.Contains(err.Error(), "conflicting") {
			t.Fatalf("expected conflicting error for %v, got %v", overlap, err)
		}
	}

	tooMany := make([]string, MaxUSBPassthroughPorts+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("1:%d", i+1)
	}
	if _, err := ParseUSBPassthroughSpecs(tooMany); err == nil || !strings.Contains(err.Error(), "too many --usb") {
		t.Fatalf("expected max-port error, got %v", err)
	}
}

func TestUSBSupportedForPlatform(t *testing.T) {
	if err := usbSupportedForPlatform(backendKVM, "linux", "arm64"); err != nil {
		t.Fatalf("expected linux/arm64 kvm to support --usb, got %v", err)
	}
	for _, tc := range []struct {
		backend string
		goos    string
		goarch  string
		want    string
	}{
		{backendKVM, "linux", "amd64", "linux/amd64"},
		{backendKVM, "linux", "riscv64", "linux/riscv64"},
		{backendKVM, "darwin", "arm64", "darwin/arm64"},
		{backendVZ, "darwin", "arm64", "macOS vz backend"},
		{backendHVF, "darwin", "arm64", "hvf"},
		{backendQEMU, "darwin", "arm64", "qemu"},
	} {
		err := usbSupportedForPlatform(tc.backend, tc.goos, tc.goarch)
		if err == nil || !strings.Contains(err.Error(), "--usb") || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("usbSupportedForPlatform(%s, %s, %s) = %v, want error mentioning --usb and %q", tc.backend, tc.goos, tc.goarch, err, tc.want)
		}
	}
}

func TestPrepareUSBValidation(t *testing.T) {
	home := privateTempDir(t)
	seedTestImage(t, home)
	seedTestImageWithPlatform(t, home, "linux-host", GuestOSLinux, goruntime.GOARCH)
	seedTestImageWithPlatform(t, home, "linux-arm64", GuestOSLinux, GuestArchARM64)
	ctx := context.Background()

	for _, tc := range []struct {
		backend string
		image   string
		want    string
	}{
		{backendQEMU, "darwin", "qemu"},
		{backendVZ, "darwin", "vz"},
		{backendHVF, "linux-arm64", "hvf"},
	} {
		r := &Runtime{Home: home, Backend: tc.backend}
		err := func() error {
			_, err := r.prepare(ctx, engine.CreateOptions{Image: tc.image, USB: []string{"1050:0407"}})
			return err
		}()
		if err == nil || !strings.Contains(err.Error(), "--usb") || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("backend=%s: expected --usb error containing %q, got %v", tc.backend, tc.want, err)
		}
	}

	rKVM := &Runtime{Home: home, Backend: backendKVM}
	if _, err := rKVM.prepare(ctx, engine.CreateOptions{Image: "linux-host", USB: []string{"bad"}}); err == nil || !strings.Contains(err.Error(), "invalid --usb") {
		t.Fatalf("expected invalid --usb error, got %v", err)
	}

	// Container projection cloning and checkForkable rejection work on every platform.
	probeInfo := &Info{
		ID:      "0123456789ab",
		Name:    "usb-probe",
		Backend: backendKVM,
		State:   engine.StateRunning,
		PID:     os.Getpid(),
		USB:     []string{"0403:6001:FT001", "1:5"},
	}
	probeCtr := probeInfo.container()
	if !slices.Equal(probeCtr.USB, probeInfo.USB) {
		t.Fatalf("container.USB = %v, want %v", probeCtr.USB, probeInfo.USB)
	}
	probeCtr.USB[0] = "mutated"
	if probeInfo.USB[0] != "0403:6001:FT001" {
		t.Fatalf("container() aliased info.USB slice")
	}
	if err := rKVM.checkForkable(probeInfo); err == nil || !strings.Contains(err.Error(), "host USB passthrough") {
		t.Fatalf("expected checkForkable to reject --usb container, got %v", err)
	}

	if goruntime.GOOS != "linux" || goruntime.GOARCH != "arm64" {
		if _, err := rKVM.prepare(ctx, engine.CreateOptions{Image: "linux-host", USB: []string{"1050:0407"}}); err == nil || !strings.Contains(err.Error(), "Linux arm64") {
			t.Fatalf("expected non-linux/arm64 KVM --usb error, got %v", err)
		}
		return
	}

	for _, iso := range []string{IsolationTenant, IsolationStrict} {
		if _, err := rKVM.prepare(ctx, engine.CreateOptions{Image: "linux-host", USB: []string{"1050:0407"}, Isolation: iso}); err == nil || !strings.Contains(err.Error(), "does not permit host USB passthrough") {
			t.Fatalf("expected --isolation=%s + --usb to fail closed, got %v", iso, err)
		}
	}

	info, err := rKVM.prepare(ctx, engine.CreateOptions{
		Image:     "linux-host",
		USB:       []string{"0x0403:0x6001:FT001", "001:005"},
		Isolation: IsolationStandard,
	})
	if err != nil {
		t.Fatalf("prepare valid --usb on kvm failed: %v", err)
	}
	want := []string{"0403:6001:FT001", "1:5"}
	if !slices.Equal(info.USB, want) {
		t.Fatalf("info.USB = %v, want %v", info.USB, want)
	}
	ctr := info.container()
	if !slices.Equal(ctr.USB, want) {
		t.Fatalf("container.USB = %v, want %v", ctr.USB, want)
	}
}
