package runtime

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kido-sh/kido/internal/engine"
)

func TestBackendFromEnv(t *testing.T) {
	cases := []struct {
		goos     string
		goarch   string
		env      string
		linuxKVM bool
		want     string
		wantErr  string
	}{
		{"darwin", "arm64", "", false, backendVZ, ""},
		{"darwin", "arm64", "vz", false, backendVZ, ""},
		{"darwin", "arm64", "hvf", false, backendHVF, ""},
		{"darwin", "arm64", "qemu", false, backendQEMU, ""},
		{"darwin", "arm64", "kvm", false, "", "requires Linux"},
		{"darwin", "arm64", "invalid", false, "", "must be vz, hvf, or qemu"},
		{"darwin", "amd64", "hvf", false, "", "not supported on darwin/amd64"},
		{"darwin", "amd64", "invalid", false, "", "must be vz or qemu on darwin/amd64"},
		{"linux", "arm64", "", false, backendQEMU, ""},
		{"linux", "arm64", "", true, backendKVM, ""},
		{"linux", "arm64", "kvm", false, backendKVM, ""},
		{"linux", "arm64", "qemu", true, backendQEMU, ""},
		{"linux", "arm64", "vz", true, "", "requires macOS"},
		{"linux", "arm64", "hvf", true, "", "requires macOS"},
		{"linux", "arm64", "invalid", true, "", "must be kvm or qemu on linux"},
	}
	for _, tc := range cases {
		got, err := backendFromEnv(tc.goos, tc.goarch, tc.env, tc.linuxKVM)
		if tc.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("backendFromEnv(%q, %q, %q, %v) = %q, %v; want error containing %q", tc.goos, tc.goarch, tc.env, tc.linuxKVM, got, err, tc.wantErr)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("backendFromEnv(%q, %q, %q, %v) = %q, %v; want %q, nil", tc.goos, tc.goarch, tc.env, tc.linuxKVM, got, err, tc.want)
		}
	}
}

func TestVMMCandidatesFollowSymlinks(t *testing.T) {
	dir := t.TempDir()
	kido := filepath.Join(dir, "prefix", "bin", "kido")
	link := filepath.Join(dir, "bin", "kido")
	for _, d := range []string{filepath.Dir(kido), filepath.Dir(link)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(kido, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../prefix/bin/kido", link); err != nil {
		t.Fatal(err)
	}
	real, err := filepath.EvalSymlinks(kido)
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(filepath.Dir(real), "..", "libexec", "kido", vmmComm)
	if got := vmmCandidates(link); !slices.Contains(got, want) {
		t.Fatalf("got %q, want %q among them", got, want)
	}
}

func TestVZAddress(t *testing.T) {
	t.Setenv("KIDO_VZ_SUBNET", "")
	r, err := New(privateTempDir(t))
	if err != nil {
		t.Fatal(err)
	}
	mk := func(id string) {
		if err := os.Mkdir(r.dir(id), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := r.save(&Info{ID: id, Name: "c" + id, Backend: backendVZ, Created: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	mk("aaaaaaaaaaaa")
	mk("bbbbbbbbbbbb")
	n1, err := r.vzAddress("aaaaaaaaaaaa")
	if err != nil {
		t.Fatal(err)
	}
	lo, hi := netip.MustParseAddr("192.168.64.128"), netip.MustParseAddr("192.168.64.254")
	if n1.Guest.Less(lo) || hi.Less(n1.Guest) || n1.Gateway.String() != "192.168.64.1" {
		t.Fatalf("got %v via %v", n1.Guest, n1.Gateway)
	}
	if again, _ := r.vzAddress("aaaaaaaaaaaa"); again.Guest != n1.Guest || again.MAC != n1.MAC {
		t.Fatalf("address moved: %v then %v", n1, again)
	}
	// b's fresh vz.ip claims a's address, so a must move; b keeps it.
	if err := os.WriteFile(r.file("bbbbbbbbbbbb", "vz.ip"), []byte(n1.Guest.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if n2, _ := r.vzAddress("aaaaaaaaaaaa"); n2.Guest == n1.Guest {
		t.Fatalf("a kept %v although b holds it", n2.Guest)
	}
	if nb, _ := r.vzAddress("bbbbbbbbbbbb"); nb.Guest != n1.Guest {
		t.Fatalf("b lost its address: %v", nb.Guest)
	}

	t.Setenv("KIDO_VZ_SUBNET", "10.33.0.0/29")
	n3, err := r.vzAddress("aaaaaaaaaaaa")
	if err != nil || n3.Gateway.String() != "10.33.0.1" || !netip.MustParsePrefix("10.33.0.0/29").Contains(n3.Guest) {
		t.Fatalf("small subnet: %v, %v", n3, err)
	}
	t.Setenv("KIDO_VZ_SUBNET", "fd00::/64")
	if _, err := r.vzAddress("aaaaaaaaaaaa"); err == nil {
		t.Fatal("IPv6 subnet accepted")
	}
}

func TestVZGPUDrainTimeoutArgsAndRequiresGPU(t *testing.T) {
	ms := int64(5000)
	args := appendVZGPUArgs(nil, &Info{
		Name:              "gpu-c",
		GPU:               true,
		GPUDrainTimeoutMs: &ms,
	}, GPUCacheLayout{WritableDir: "/tmp/metal-cache"})
	if !slices.Contains(args, "--gpu") {
		t.Fatalf("appendVZGPUArgs(GPU=true) missing --gpu: %v", args)
	}
	idx := slices.Index(args, "--gpu-drain-timeout")
	if idx < 0 || idx+1 >= len(args) || args[idx+1] != "5000" {
		t.Fatalf("appendVZGPUArgs(GPU=true) missing --gpu-drain-timeout 5000: %v", args)
	}

	zero := int64(0)
	argsZero := appendVZGPUArgs(nil, &Info{
		Name:              "gpu-z",
		GPU:               true,
		GPUDrainTimeoutMs: &zero,
	}, GPUCacheLayout{WritableDir: "/tmp/metal-cache"})
	zidx := slices.Index(argsZero, "--gpu-drain-timeout")
	if zidx < 0 || zidx+1 >= len(argsZero) || argsZero[zidx+1] != "0" {
		t.Fatalf("appendVZGPUArgs(zero) missing --gpu-drain-timeout 0: %v", argsZero)
	}

	argsNil := appendVZGPUArgs(nil, &Info{Name: "gpu-def", GPU: true}, GPUCacheLayout{WritableDir: "/tmp/metal-cache"})
	if slices.Contains(argsNil, "--gpu-drain-timeout") {
		t.Fatalf("appendVZGPUArgs(nil timeout) should omit --gpu-drain-timeout: %v", argsNil)
	}

	// Defense-in-depth: never emit --gpu-drain-timeout without --gpu.
	argsNoGPU := appendVZGPUArgs(nil, &Info{
		Name:              "no-gpu",
		GPU:               false,
		GPUDrainTimeoutMs: &ms,
	}, GPUCacheLayout{WritableDir: "/tmp/metal-cache"})
	if len(argsNoGPU) != 0 {
		t.Fatalf("appendVZGPUArgs(GPU=false) = %v, want empty", argsNoGPU)
	}

	// Two-tier RO base archive + per-tenant strict cache wiring into VZ CLI args.
	home := t.TempDir()
	ctrDir := filepath.Join(home, "containers", "ctr-gpu-strict")
	baseImgDir := filepath.Join(home, "images", "darwin", "base")
	baseArchiveDir := filepath.Join(baseImgDir, GPUCacheBaseArchiveName)
	for _, d := range []string{ctrDir, baseArchiveDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(baseArchiveDir, "default.mtla"), []byte("mtla"), 0o600); err != nil {
		t.Fatal(err)
	}
	layout, err := ResolveGPUCacheLayout(GPUCacheOptions{
		Home:         home,
		ContainerDir: ctrDir,
		ImageDir:     baseImgDir,
		Isolation:    IsolationStrict,
		TenantID:     gpuCacheTenantID(map[string]string{TenantLabel: "tenant-a"}),
	})
	if err != nil {
		t.Fatalf("ResolveGPUCacheLayout: %v", err)
	}
	argsTiered := appendVZGPUArgs(nil, &Info{Name: "gpu-tiered", GPU: true, Isolation: IsolationStrict}, layout)
	cidx := slices.Index(argsTiered, "--gpu-cache-dir")
	if cidx < 0 || cidx+1 >= len(argsTiered) || argsTiered[cidx+1] != filepath.Join(home, "cache", "metal-tenants", "tenant-a") {
		t.Fatalf("appendVZGPUArgs missing tenant --gpu-cache-dir: %v", argsTiered)
	}
	bidx := slices.Index(argsTiered, "--gpu-base-archive")
	if bidx < 0 || bidx+1 >= len(argsTiered) || argsTiered[bidx+1] != baseArchiveDir {
		t.Fatalf("appendVZGPUArgs missing --gpu-base-archive %q: %v", baseArchiveDir, argsTiered)
	}

	// prepare() enforces --gpu-drain-timeout requires --gpu and rejects negative values.
	rt, err := New(privateTempDir(t))
	if err != nil {
		t.Fatal(err)
	}
	rt.Backend = backendVZ
	imgDir := filepath.Join(rt.Home, "images", "darwin", "latest")
	if err := os.MkdirAll(imgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(imgDir, "image.json"), []byte(`{"name":"darwin","tag":"latest","os":"darwin","arch":"arm64","rootUUID":"11223344-5566-4788-99aa-bbccddeeff01"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.prepare(context.Background(), engine.CreateOptions{
		Image:             "darwin:latest",
		GPU:               false,
		GPUDrainTimeoutMs: &ms,
	}); err == nil || !strings.Contains(err.Error(), "--gpu-drain-timeout requires --gpu") {
		t.Fatalf("prepare(GPU=false, GPUDrainTimeoutMs=5000) err = %v, want requires --gpu", err)
	}
}
