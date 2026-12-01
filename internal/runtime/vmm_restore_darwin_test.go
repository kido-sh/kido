//go:build darwin

package runtime

import (
	"context"
	"testing"
)

func defaultRestoreTestBackend() string { return backendHVF }

func TestHVFRestoreRetry(t *testing.T) {
	runRestoreRetrySuite(t, backendHVF, func(rt *Runtime, ctx context.Context, info *Info, snapDir string, opts ForkOptions) error {
		return rt.hvfRestore(ctx, info, &Snapshot{Name: "snap1", Backend: backendHVF, CPUs: info.CPUs, MemoryMB: info.MemoryMB}, snapDir, opts)
	})
}
