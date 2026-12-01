//go:build !linux && !(darwin && arm64)

package runtime

import "testing"

func defaultRestoreTestBackend() string { return "" }

func stubRestoreHostChecks(t *testing.T) { t.Helper() }
