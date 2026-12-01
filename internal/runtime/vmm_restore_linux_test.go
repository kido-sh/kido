//go:build linux

package runtime

import (
	"context"
	"testing"
)

func defaultRestoreTestBackend() string { return backendKVM }

func TestKVMRestoreRetry(t *testing.T) {
	runRestoreRetrySuite(t, backendKVM, func(rt *Runtime, ctx context.Context, info *Info, snapDir string, opts ForkOptions) error {
		return rt.kvmRestore(ctx, info, &Snapshot{Name: "snap1", Backend: backendKVM, CPUs: info.CPUs, MemoryMB: info.MemoryMB}, snapDir, opts)
	})
}
