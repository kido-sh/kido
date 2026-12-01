package runtime

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveGPUCacheLayoutStandardStrictTenantAndPerVM(t *testing.T) {
	home := t.TempDir()
	vm1 := filepath.Join(home, "containers", "vm1")
	vm2 := filepath.Join(home, "containers", "vm2")
	imgDir := filepath.Join(home, "images", "darwin-base")
	baseArch := filepath.Join(imgDir, GPUCacheBaseArchiveName)
	for _, d := range []string{vm1, vm2, baseArch} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	if err := os.WriteFile(filepath.Join(baseArch, "pipelines-1.mtla"), []byte("archive"), 0o444); err != nil {
		t.Fatalf("write base archive: %v", err)
	}

	// Standard isolation shares <Home>/cache/metal and picks up RO base archive.
	stdLayout, err := ResolveGPUCacheLayout(GPUCacheOptions{
		Home:         home,
		ContainerDir: vm1,
		ImageDir:     imgDir,
		Isolation:    IsolationStandard,
	})
	if err != nil {
		t.Fatalf("standard layout: %v", err)
	}
	if want := filepath.Join(home, "cache", "metal"); stdLayout.WritableDir != want {
		t.Fatalf("standard WritableDir = %q, want %q", stdLayout.WritableDir, want)
	}
	if stdLayout.BaseArchiveDir != baseArch {
		t.Fatalf("standard BaseArchiveDir = %q, want %q", stdLayout.BaseArchiveDir, baseArch)
	}

	// Strict with distinct tenants: zero cross-tenant path sharing, both get 0700 perms and shared RO base.
	tA1, err := ResolveGPUCacheLayout(GPUCacheOptions{
		Home:         home,
		ContainerDir: vm1,
		ImageDir:     imgDir,
		Isolation:    IsolationStrict,
		TenantID:     "tenant-alpha",
	})
	if err != nil {
		t.Fatalf("tenant-alpha layout: %v", err)
	}
	tA2, err := ResolveGPUCacheLayout(GPUCacheOptions{
		Home:         home,
		ContainerDir: vm2,
		ImageDir:     imgDir,
		Isolation:    IsolationStrict,
		TenantID:     "tenant-alpha",
	})
	if err != nil {
		t.Fatalf("tenant-alpha fork 2 layout: %v", err)
	}
	tB, err := ResolveGPUCacheLayout(GPUCacheOptions{
		Home:         home,
		ContainerDir: vm2,
		ImageDir:     imgDir,
		Isolation:    IsolationStrict,
		TenantID:     "tenant-beta",
	})
	if err != nil {
		t.Fatalf("tenant-beta layout: %v", err)
	}

	if tA1.WritableDir != tA2.WritableDir {
		t.Fatalf("same-tenant forks should share private tenant cache: %q vs %q", tA1.WritableDir, tA2.WritableDir)
	}
	if tA1.WritableDir == tB.WritableDir {
		t.Fatalf("distinct tenants must never share writable cache dir: %q", tA1.WritableDir)
	}
	if tA1.WritableDir == stdLayout.WritableDir || tB.WritableDir == stdLayout.WritableDir {
		t.Fatalf("strict tenant cache must never overlap standard host cache")
	}
	if tA1.BaseArchiveDir != baseArch || tB.BaseArchiveDir != baseArch {
		t.Fatalf("strict tenants should resolve RO base archive %q", baseArch)
	}

	for _, dir := range []string{tA1.WritableDir, tB.WritableDir, filepath.Dir(tA1.WritableDir)} {
		fi, err := os.Lstat(dir)
		if err != nil {
			t.Fatalf("lstat %s: %v", dir, err)
		}
		if mode := fi.Mode().Perm(); mode != 0o700 {
			t.Fatalf("dir %s mode = %04o, want 0700", dir, mode)
		}
	}

	// Strict without tenant ID isolates strictly per VM (<ContainerDir>/metal-cache).
	perVM1, err := ResolveGPUCacheLayout(GPUCacheOptions{
		Home:         home,
		ContainerDir: vm1,
		Isolation:    IsolationStrict,
	})
	if err != nil {
		t.Fatalf("strict per-VM 1: %v", err)
	}
	perVM2, err := ResolveGPUCacheLayout(GPUCacheOptions{
		Home:         home,
		ContainerDir: vm2,
		Isolation:    IsolationStrict,
	})
	if err != nil {
		t.Fatalf("strict per-VM 2: %v", err)
	}
	if perVM1.WritableDir == perVM2.WritableDir {
		t.Fatalf("distinct strict VMs without tenant ID must not share cache dirs: %q", perVM1.WritableDir)
	}
	if perVM1.BaseArchiveDir != "" {
		t.Fatalf("expected empty BaseArchiveDir when ImageDir is omitted, got %q", perVM1.BaseArchiveDir)
	}
	if fi, err := os.Lstat(perVM1.WritableDir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("per-VM cache dir permissions invalid: fi=%v err=%v", fi, err)
	}

	// Verify VZ CLI arg helper preserves backward compatibility when BaseArchiveDir is empty.
	argsNoBase := AppendVZGPUCacheArgs([]string{"--gpu"}, perVM1)
	if len(argsNoBase) != 3 || argsNoBase[1] != "--gpu-cache-dir" || argsNoBase[2] != perVM1.WritableDir {
		t.Fatalf("unexpected args without base archive: %v", argsNoBase)
	}
	argsWithBase := AppendVZGPUCacheArgs([]string{"--gpu"}, tA1)
	if len(argsWithBase) != 5 || argsWithBase[3] != "--gpu-base-archive" || argsWithBase[4] != baseArch {
		t.Fatalf("unexpected args with base archive: %v", argsWithBase)
	}
}

func TestResolveGPUCacheLayoutRejectsSymlinksAndBadTenantIDs(t *testing.T) {
	home := t.TempDir()
	outside := t.TempDir()
	vmDir := filepath.Join(home, "containers", "vm1")
	if err := os.MkdirAll(vmDir, 0o755); err != nil {
		t.Fatalf("mkdir vmDir: %v", err)
	}

	// 1. Symlink at per-VM metal-cache must fail closed.
	if err := os.Symlink(outside, filepath.Join(vmDir, "metal-cache")); err != nil {
		t.Fatalf("symlink metal-cache: %v", err)
	}
	if _, err := ResolveGPUCacheLayout(GPUCacheOptions{
		Home:         home,
		ContainerDir: vmDir,
		Isolation:    IsolationStrict,
	}); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink rejection for per-VM metal-cache, got %v", err)
	}

	// 2. Symlink at tenant cache dir must fail closed.
	tenantsRoot := filepath.Join(home, "cache", "metal-tenants")
	if err := os.MkdirAll(tenantsRoot, 0o700); err != nil {
		t.Fatalf("mkdir tenantsRoot: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(tenantsRoot, "evil-tenant")); err != nil {
		t.Fatalf("symlink tenant: %v", err)
	}
	if _, err := ResolveGPUCacheLayout(GPUCacheOptions{
		Home:         home,
		ContainerDir: vmDir,
		Isolation:    IsolationStrict,
		TenantID:     "evil-tenant",
	}); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink rejection for tenant dir, got %v", err)
	}

	// 3. Symlink at RO base archive dir or .mtla file must fail closed.
	imgSymDir := filepath.Join(home, "images", "sym-dir")
	if err := os.MkdirAll(imgSymDir, 0o755); err != nil {
		t.Fatalf("mkdir imgSymDir: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(imgSymDir, GPUCacheBaseArchiveName)); err != nil {
		t.Fatalf("symlink base archive dir: %v", err)
	}
	if _, err := ResolveGPUCacheLayout(GPUCacheOptions{
		Home:         home,
		ContainerDir: vmDir,
		ImageDir:     imgSymDir,
		Isolation:    IsolationStandard,
	}); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink rejection for base archive dir, got %v", err)
	}

	imgSymFile := filepath.Join(home, "images", "sym-file")
	baseDir := filepath.Join(imgSymFile, GPUCacheBaseArchiveName)
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		t.Fatalf("mkdir baseDir: %v", err)
	}
	targetFile := filepath.Join(outside, "stolen.mtla")
	if err := os.WriteFile(targetFile, []byte("x"), 0o600); err != nil {
		t.Fatalf("write targetFile: %v", err)
	}
	if err := os.Symlink(targetFile, filepath.Join(baseDir, "pipelines-1.mtla")); err != nil {
		t.Fatalf("symlink mtla file: %v", err)
	}
	if _, err := ResolveGPUCacheLayout(GPUCacheOptions{
		Home:         home,
		ContainerDir: vmDir,
		ImageDir:     imgSymFile,
		Isolation:    IsolationStandard,
	}); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink rejection for base archive .mtla entry, got %v", err)
	}

	// 4. Aliasing writable tenant cache to a 0500 read-only base archive fails without mutating permissions.
	aliasImgDir := filepath.Join(home, "cache", "metal-tenants")
	aliasBaseDir := filepath.Join(aliasImgDir, GPUCacheBaseArchiveName)
	if err := os.MkdirAll(aliasBaseDir, 0o500); err != nil {
		t.Fatalf("mkdir aliasBaseDir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(aliasBaseDir, 0o700) })
	if err := os.Chmod(aliasBaseDir, 0o500); err != nil {
		t.Fatalf("chmod aliasBaseDir 0500: %v", err)
	}
	if _, err := ResolveGPUCacheLayout(GPUCacheOptions{
		Home:         home,
		ContainerDir: vmDir,
		ImageDir:     aliasImgDir,
		Isolation:    IsolationStrict,
		TenantID:     GPUCacheBaseArchiveName,
	}); err == nil || !strings.Contains(err.Error(), "aliases") {
		t.Fatalf("expected alias rejection for RO base archive, got %v", err)
	}
	if fi, err := os.Lstat(aliasBaseDir); err != nil || fi.Mode().Perm() != 0o500 {
		t.Fatalf("rejected alias mutated RO base archive mode: fi=%v err=%v", fi, err)
	}

	// 5. Malformed / traversal tenant IDs fail closed.
	for _, bad := range []string{"..", ".", ".hidden", "../escape", "a/b", "a\\b", "tenant with space", "bad\x00id"} {
		if err := ValidateGPUCacheTenantID(bad); err == nil {
			t.Fatalf("expected tenant ID %q to be rejected", bad)
		}
	}
}
