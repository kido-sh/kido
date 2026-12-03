//go:build !linux

package runtime

import (
	"time"

	"golang.org/x/sys/unix"
)

// MonotonicBoottimeNs returns a monotonic nanosecond timestamp on non-Linux hosts
// (CLOCK_MONOTONIC on Unix/Darwin, falling back to time.Now()).
func MonotonicBoottimeNs() int64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err == nil {
		return ts.Nano()
	}
	return time.Now().UnixNano()
}

func isCgroup2FS(_ string) bool {
	return false
}

// DetectDefaultCgroupRoot always returns "" on non-Linux hosts where cgroup v2 is absent.
func DetectDefaultCgroupRoot() string {
	return ""
}

func (m *CgroupManager) prepareDelegatedRoot() error {
	return nil
}

func (m *CgroupManager) enableSubtreeControllers(_ string) {}
