//go:build darwin

package runtime

import (
	"bytes"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func readTimeMachineExcludeXattr(t *testing.T, dir string) []byte {
	t.Helper()
	buf := make([]byte, 128)
	n, err := unix.Getxattr(dir, timeMachineExcludeXattr, buf)
	if err != nil {
		t.Fatalf("Getxattr(%q, %q): %v", dir, timeMachineExcludeXattr, err)
	}
	return buf[:n]
}

func TestTimeMachineExcludeOnVMStateAndCacheDirs(t *testing.T) {
	home := privateTempDir(t)
	rt, err := New(home)
	if err != nil {
		t.Fatalf("New(%q): %v", home, err)
	}
	for _, sub := range []string{"images", "containers", "snapshots", "arenas"} {
		dir := filepath.Join(rt.Home, sub)
		got := readTimeMachineExcludeXattr(t, dir)
		if !bytes.Equal(got, timeMachineExcludeValue) {
			t.Fatalf("%s xattr = %x, want %x", sub, got, timeMachineExcludeValue)
		}
	}

	// Idempotent re-application on tenant-scoped VM state directories.
	trt, err := rt.ForTenant("acme")
	if err != nil {
		t.Fatalf("ForTenant(acme): %v", err)
	}
	for _, sub := range []string{"containers", "snapshots", "arenas"} {
		dir := filepath.Join(trt.StateRoot(), sub)
		got := readTimeMachineExcludeXattr(t, dir)
		if !bytes.Equal(got, timeMachineExcludeValue) {
			t.Fatalf("tenant %s xattr = %x, want %x", sub, got, timeMachineExcludeValue)
		}
	}

	// Calling excludeFromTimeMachine directly on a cache directory is idempotent.
	cacheDir := t.TempDir()
	excludeFromTimeMachine(cacheDir)
	excludeFromTimeMachine(cacheDir)
	got := readTimeMachineExcludeXattr(t, cacheDir)
	if !bytes.Equal(got, timeMachineExcludeValue) {
		t.Fatalf("cacheDir xattr = %x, want %x", got, timeMachineExcludeValue)
	}
}
