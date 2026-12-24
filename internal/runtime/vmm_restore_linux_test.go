//go:build linux

package runtime

import (
	"context"
	goruntime "runtime"
	"testing"
)

func defaultRestoreTestBackend() string { return backendKVM }

func stubRestoreHostChecks(t *testing.T) {
	t.Helper()
	orig := probeDevKVMCheck
	probeDevKVMCheck = func() (int, error) { return 12, nil }
	t.Cleanup(func() { probeDevKVMCheck = orig })
}

func TestKVMRestoreRetry(t *testing.T) {
	stubRestoreHostChecks(t)
	runRestoreRetrySuite(t, backendKVM, func(rt *Runtime, ctx context.Context, info *Info, snapDir string, opts ForkOptions) error {
		return rt.kvmRestore(ctx, info, &Snapshot{Name: "snap1", Backend: backendKVM, Arch: goruntime.GOARCH, CPUs: info.CPUs, MemoryMB: info.MemoryMB}, snapDir, opts)
	})
}
