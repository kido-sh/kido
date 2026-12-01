//go:build darwin && arm64

package runtime

import (
	"context"
	"testing"
)

func defaultRestoreTestBackend() string { return backendHVF }

func stubRestoreHostChecks(t *testing.T) {
	t.Helper()
	orig := hvfSupportedCheck
	hvfSupportedCheck = func() error { return nil }
	t.Cleanup(func() { hvfSupportedCheck = orig })
}

func TestHVFRestoreRetry(t *testing.T) {
	stubRestoreHostChecks(t)
	runRestoreRetrySuite(t, backendHVF, func(rt *Runtime, ctx context.Context, info *Info, snapDir string, opts ForkOptions) error {
		return rt.hvfRestore(ctx, info, &Snapshot{Name: "snap1", Backend: backendHVF, CPUs: info.CPUs, MemoryMB: info.MemoryMB}, snapDir, opts)
	})
}
