//go:build linux

package runtime

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const cgroup2SuperMagic = 0x63677270

// MonotonicBoottimeNs returns the Linux CLOCK_BOOTTIME timestamp in nanoseconds,
// monotonically advancing across NTP steps and host suspend intervals.
func MonotonicBoottimeNs() int64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
			return 0
		}
	}
	return ts.Nano()
}

func isCgroup2FS(path string) bool {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return false
	}
	return uint64(st.Type) == cgroup2SuperMagic
}

func isWritableDelegatedCgroup(dir string) bool {
	if !isCgroup2FS(dir) {
		return false
	}
	if unix.Access(dir, unix.W_OK|unix.X_OK) != nil {
		return false
	}
	if unix.Access(filepath.Join(dir, "cgroup.procs"), unix.W_OK) != nil {
		return false
	}
	if unix.Access(filepath.Join(dir, "cgroup.subtree_control"), unix.W_OK) != nil {
		return false
	}
	return true
}

// DetectDefaultCgroupRoot detects an active delegated cgroup v2 subtree for the current
// process (or an explicit KIDO_CGROUP_ROOT override). Returns "" when cgroup v2 delegation
// is unavailable so developer laptops remain graceful no-ops.
func DetectDefaultCgroupRoot() string {
	if raw := strings.TrimSpace(os.Getenv("KIDO_CGROUP_ROOT")); raw != "" {
		if !hasASCIIControl(raw) && filepath.IsAbs(raw) {
			clean := filepath.Clean(raw)
			if clean != "/" && isWritableDelegatedCgroup(clean) {
				return clean
			}
		}
		return ""
	}
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "0::") {
			continue
		}
		rel := strings.TrimSpace(strings.TrimPrefix(line, "0::"))
		if rel == "" || rel == "/" {
			// Never auto-manage the host root cgroup without explicit KIDO_CGROUP_ROOT.
			return ""
		}
		candidate := filepath.Clean(filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(rel, "/")))
		if !strings.HasPrefix(candidate, "/sys/fs/cgroup/") {
			return ""
		}
		// If the daemon already moved itself into <delegated>/daemon to satisfy the
		// cgroup v2 No Internal Processes rule, anchor at the parent delegated root.
		if filepath.Base(candidate) == "daemon" {
			parent := filepath.Dir(candidate)
			if strings.HasPrefix(parent, "/sys/fs/cgroup/") && isWritableDelegatedCgroup(parent) {
				return parent
			}
		}
		if isWritableDelegatedCgroup(candidate) {
			return candidate
		}
	}
	return ""
}

// prepareDelegatedRoot ensures the delegated root cgroup has no internal processes
// (moving the current daemon process into <root>/daemon if needed) and activates
// cpu, memory, io, and pids controllers in <root>/cgroup.subtree_control.
func (m *CgroupManager) prepareDelegatedRoot() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.rootPrepared {
		return nil
	}
	// Under systemd Delegate=yes, kido-d starts directly inside <root>/cgroup.procs.
	// Cgroup v2 forbids enabling subtree_control while a cgroup has internal processes
	// (EBUSY), so move this process into <root>/daemon first when necessary.
	daemonDir := filepath.Join(m.root, "daemon")
	if err := ensureRealDir(daemonDir); err == nil {
		_ = m.writeControlFile(filepath.Join(daemonDir, "cgroup.procs"), fmt.Sprintf("%d\n", os.Getpid()))
	}
	m.enableSubtreeControllers(m.root)
	m.rootPrepared = true
	return nil
}

func (m *CgroupManager) enableSubtreeControllers(dir string) {
	scPath := filepath.Join(dir, "cgroup.subtree_control")
	if err := m.writeControlFile(scPath, "+cpu +memory +io +pids\n"); err == nil {
		return
	}
	// Fall back individually so an unavailable optional controller (e.g. io on virtual disks)
	// does not block cpu, memory, and pids enforcement.
	for _, ctrl := range []string{"+cpu\n", "+memory\n", "+pids\n", "+io\n"} {
		_ = m.writeControlFile(scPath, ctrl)
	}
}
