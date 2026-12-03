package runtime

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

const (
	// DefaultCgroupCPUPeriodUsec is the standard 100 ms CFS bandwidth period.
	DefaultCgroupCPUPeriodUsec int64 = 100_000
	// DefaultCgroupPidsMax is the default per-VM process/thread ceiling against fork bombs.
	DefaultCgroupPidsMax int64 = 512
	// DefaultCgroupMemOverheadBytes adds VMM userspace headroom on top of guest RAM.
	DefaultCgroupMemOverheadBytes int64 = 128 << 20

	maxCgroupIDLen      = 64
	maxCgroupStatBytes  = 64 << 10
	cgroupDefaultTenant = "default"
)

// ErrCgroupDisabled is returned when cgroup telemetry is queried on a disabled manager.
var ErrCgroupDisabled = errors.New("cgroup v2 manager is not enabled")

// CgroupLimits specifies per-VM resource limits enforced via cgroup v2 control files.
type CgroupLimits struct {
	// CPUQuotaUsec is the allowed CPU time per CPUPeriodUsec in microseconds (<= 0 means "max").
	CPUQuotaUsec int64 `json:"cpuQuotaUsec,omitempty"`
	// CPUPeriodUsec is the CFS bandwidth period in microseconds (<= 0 defaults to 100000).
	CPUPeriodUsec int64 `json:"cpuPeriodUsec,omitempty"`
	// MemoryMaxBytes is the hard cgroup memory limit in bytes (<= 0 means "max").
	MemoryMaxBytes int64 `json:"memoryMaxBytes,omitempty"`
	// MemoryHighBytes is the optional memory throttling threshold in bytes (<= 0 leaves unset).
	MemoryHighBytes int64 `json:"memoryHighBytes,omitempty"`
	// IOMax holds optional per-device io.max rules (each "MAJ:MIN rbps=... wbps=... riops=... wiops=...").
	IOMax []string `json:"ioMax,omitempty"`
	// PidsMax is the maximum number of tasks in the VM cgroup.
	// 0 defaults to DefaultCgroupPidsMax (512); negative values write "max" (unlimited).
	PidsMax int64 `json:"pidsMax,omitempty"`
}

// DefaultCgroupLimits derives baseline cgroup v2 limits from a VM's vCPU count and RAM size in MiB.
func DefaultCgroupLimits(cpus, memoryMB int) CgroupLimits {
	limits := CgroupLimits{
		CPUPeriodUsec: DefaultCgroupCPUPeriodUsec,
		PidsMax:       DefaultCgroupPidsMax,
	}
	if cpus > 0 {
		limits.CPUQuotaUsec = int64(cpus) * DefaultCgroupCPUPeriodUsec
	}
	if memoryMB > 0 {
		limits.MemoryMaxBytes = int64(memoryMB)*(1<<20) + DefaultCgroupMemOverheadBytes
	}
	return limits
}

// CgroupIOStat holds cumulative block I/O counters for a single MAJ:MIN device from io.stat.
type CgroupIOStat struct {
	Device string `json:"device"`
	RBytes uint64 `json:"rbytes"`
	WBytes uint64 `json:"wbytes"`
	RIOs   uint64 `json:"rios"`
	WIOs   uint64 `json:"wios"`
}

// CgroupStats holds a point-in-time cgroup v2 telemetry sample stamped with monotonic boottime.
type CgroupStats struct {
	TimestampBoottimeNs int64          `json:"timestamp_boottime_ns"`
	CPUUsageUsec        uint64         `json:"cpu_usage_usec"`
	CPUUserUsec         uint64         `json:"cpu_user_usec"`
	CPUSystemUsec       uint64         `json:"cpu_system_usec"`
	CPUNrThrottled      uint64         `json:"cpu_nr_throttled"`
	CPUThrottledUsec    uint64         `json:"cpu_throttled_usec"`
	MemoryCurrentBytes  uint64         `json:"memory_current_bytes"`
	MemoryPeakBytes     uint64         `json:"memory_peak_bytes"`
	IOReadBytes         uint64         `json:"io_read_bytes"`
	IOWriteBytes        uint64         `json:"io_write_bytes"`
	IOReadIOs           uint64         `json:"io_read_ios"`
	IOWriteIOs          uint64         `json:"io_write_ios"`
	IODevices           []CgroupIOStat `json:"io_devices,omitempty"`
}

// CgroupManager manages per-tenant/per-VM cgroup v2 subtrees at <root>/t-<tenant>/vm-<vmid>/.
// Root is parameterized so unit tests can run against fake cgroup v2 directory trees without root.
type CgroupManager struct {
	root           string
	isRealCgroupFS bool

	mu           sync.Mutex
	rootPrepared bool
}

// NewCgroupManager constructs a CgroupManager anchored at root.
// An empty root returns a disabled manager whose write/remove methods are graceful no-ops.
func NewCgroupManager(root string) (*CgroupManager, error) {
	trimmed := strings.TrimSpace(root)
	if trimmed == "" {
		return &CgroupManager{}, nil
	}
	if hasASCIIControl(trimmed) {
		return nil, fmt.Errorf("cgroup root %q contains control characters", trimmed)
	}
	clean := filepath.Clean(trimmed)
	if !filepath.IsAbs(clean) || clean == "/" {
		return nil, fmt.Errorf("cgroup root %q must be a non-root absolute path", root)
	}
	return &CgroupManager{
		root:           clean,
		isRealCgroupFS: isCgroup2FS(clean),
	}, nil
}

// DetectDefaultCgroupManager returns a CgroupManager for the host's delegated cgroup v2
// subtree when available, or nil when cgroup v2 delegation is not configured.
func DetectDefaultCgroupManager() *CgroupManager {
	root := DetectDefaultCgroupRoot()
	if root == "" {
		return nil
	}
	mgr, err := NewCgroupManager(root)
	if err != nil {
		return nil
	}
	return mgr
}

// Enabled reports whether this manager is configured with a cgroup root path.
func (m *CgroupManager) Enabled() bool {
	return m != nil && m.root != ""
}

// Root returns the configured cgroup root directory path.
func (m *CgroupManager) Root() string {
	if m == nil {
		return ""
	}
	return m.root
}

func validateCgroupID(kind, raw string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("cgroup %s ID must not be empty", kind)
	}
	if len(raw) > maxCgroupIDLen {
		return "", fmt.Errorf("cgroup %s ID exceeds %d bytes", kind, maxCgroupIDLen)
	}
	if strings.Contains(raw, "..") {
		return "", fmt.Errorf("cgroup %s ID %q must not contain '..'", kind, Sanitize(raw))
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		isAlnum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i == 0 {
			if !isAlnum {
				return "", fmt.Errorf("cgroup %s ID %q must start with an ASCII letter or digit", kind, Sanitize(raw))
			}
			continue
		}
		if !isAlnum && c != '-' && c != '_' && c != '.' {
			return "", fmt.Errorf("cgroup %s ID %q contains invalid character %q", kind, Sanitize(raw), c)
		}
	}
	return raw, nil
}

func (m *CgroupManager) vmPaths(tenantID, vmID string) (tenantDir, vmDir string, err error) {
	tID, err := validateCgroupID("tenant", tenantID)
	if err != nil {
		return "", "", err
	}
	vID, err := validateCgroupID("vm", vmID)
	if err != nil {
		return "", "", err
	}
	tenantDir = filepath.Join(m.root, "t-"+tID)
	vmDir = filepath.Join(tenantDir, "vm-"+vID)
	prefix := m.root + string(os.PathSeparator)
	if !strings.HasPrefix(filepath.Clean(tenantDir), prefix) || !strings.HasPrefix(filepath.Clean(vmDir), prefix) {
		return "", "", fmt.Errorf("cgroup path escapes root %s", m.root)
	}
	return tenantDir, vmDir, nil
}

func validateIOMaxRule(rule string) (string, error) {
	trimmed := strings.TrimSpace(rule)
	if trimmed == "" || strings.ContainsAny(trimmed, "\r\n\x00") {
		return "", fmt.Errorf("invalid io.max rule %q", Sanitize(rule))
	}
	fields := strings.Fields(trimmed)
	if len(fields) < 2 {
		return "", fmt.Errorf("io.max rule %q must contain MAJ:MIN and at least one limit", Sanitize(rule))
	}
	majStr, minStr, ok := strings.Cut(fields[0], ":")
	if !ok || majStr == "" || minStr == "" {
		return "", fmt.Errorf("io.max rule %q has invalid device %q", Sanitize(rule), Sanitize(fields[0]))
	}
	if _, err := strconv.ParseUint(majStr, 10, 32); err != nil {
		return "", fmt.Errorf("io.max rule %q has invalid major number", Sanitize(rule))
	}
	if _, err := strconv.ParseUint(minStr, 10, 32); err != nil {
		return "", fmt.Errorf("io.max rule %q has invalid minor number", Sanitize(rule))
	}
	for _, kv := range fields[1:] {
		k, v, hasEq := strings.Cut(kv, "=")
		if !hasEq || v == "" {
			return "", fmt.Errorf("io.max rule %q has invalid token %q", Sanitize(rule), Sanitize(kv))
		}
		switch k {
		case "rbps", "wbps", "riops", "wiops":
		default:
			return "", fmt.Errorf("io.max rule %q has unsupported key %q", Sanitize(rule), Sanitize(k))
		}
		if v != "max" {
			if _, err := strconv.ParseUint(v, 10, 64); err != nil {
				return "", fmt.Errorf("io.max rule %q has invalid value %q for %s", Sanitize(rule), Sanitize(v), k)
			}
		}
	}
	return strings.Join(fields, " "), nil
}

func formatCPUMax(limits CgroupLimits) string {
	period := limits.CPUPeriodUsec
	if period <= 0 {
		period = DefaultCgroupCPUPeriodUsec
	}
	if limits.CPUQuotaUsec > 0 {
		return fmt.Sprintf("%d %d\n", limits.CPUQuotaUsec, period)
	}
	return fmt.Sprintf("max %d\n", period)
}

func formatMemoryMax(bytes int64) string {
	if bytes > 0 {
		return fmt.Sprintf("%d\n", bytes)
	}
	return "max\n"
}

func formatPidsMax(pids int64) string {
	if pids == 0 {
		return fmt.Sprintf("%d\n", DefaultCgroupPidsMax)
	}
	if pids > 0 {
		return fmt.Sprintf("%d\n", pids)
	}
	return "max\n"
}

func ensureRealDir(path string) error {
	st, err := os.Lstat(path)
	if err == nil {
		if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
			return fmt.Errorf("cgroup path %s exists and is not a real directory", path)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Mkdir(path, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	st, err = os.Lstat(path)
	if err != nil {
		return err
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
		return fmt.Errorf("cgroup path %s is not a real directory", path)
	}
	return nil
}

func (m *CgroupManager) writeControlFile(path, content string) error {
	flags := unix.O_WRONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	var mode uint32
	if !m.isRealCgroupFS {
		flags |= unix.O_CREAT | unix.O_TRUNC
		mode = 0o600
	}
	fd, err := unix.Open(path, flags, mode)
	if err != nil {
		return fmt.Errorf("open %s: %w", filepath.Base(path), err)
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("fstat %s: %w", filepath.Base(path), err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("%s is not a regular file", filepath.Base(path))
	}
	data := []byte(content)
	for len(data) > 0 {
		n, werr := unix.Write(fd, data)
		if werr == unix.EINTR {
			continue
		}
		if werr != nil {
			return fmt.Errorf("write %s: %w", filepath.Base(path), werr)
		}
		data = data[n:]
	}
	return nil
}

func readRegularNoFollowBounded(path string, maxBytes int64) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", filepath.Base(path))
	}
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

// CreateAndAttach creates <root>/t-<tenant>/vm-<vmid>/, writes cgroup v2 resource limits,
// and attaches pid to cgroup.procs before vCPUs are resumed.
func (m *CgroupManager) CreateAndAttach(tenantID, vmID string, pid int, limits CgroupLimits) error {
	if !m.Enabled() {
		return nil
	}
	if pid <= 0 {
		return fmt.Errorf("invalid cgroup target pid %d", pid)
	}
	tenantDir, vmDir, err := m.vmPaths(tenantID, vmID)
	if err != nil {
		return err
	}
	validatedIO := make([]string, 0, len(limits.IOMax))
	for _, r := range limits.IOMax {
		cleanRule, verr := validateIOMaxRule(r)
		if verr != nil {
			return verr
		}
		validatedIO = append(validatedIO, cleanRule)
	}

	// Verify root itself is a real directory (not a symlink).
	rootSt, err := os.Lstat(m.root)
	if err != nil {
		return fmt.Errorf("stat cgroup root %s: %w", m.root, err)
	}
	if rootSt.Mode()&os.ModeSymlink != 0 || !rootSt.IsDir() {
		return fmt.Errorf("cgroup root %s is not a real directory", m.root)
	}

	if m.isRealCgroupFS {
		if err := m.prepareDelegatedRoot(); err != nil {
			return err
		}
	}
	if err := ensureRealDir(tenantDir); err != nil {
		return fmt.Errorf("create tenant cgroup %s: %w", tenantDir, err)
	}
	if m.isRealCgroupFS {
		m.enableSubtreeControllers(tenantDir)
	}
	if err := ensureRealDir(vmDir); err != nil {
		return fmt.Errorf("create vm cgroup %s: %w", vmDir, err)
	}

	if err := m.writeControlFile(filepath.Join(vmDir, "cpu.max"), formatCPUMax(limits)); err != nil {
		return err
	}
	if err := m.writeControlFile(filepath.Join(vmDir, "memory.max"), formatMemoryMax(limits.MemoryMaxBytes)); err != nil {
		return err
	}
	if limits.MemoryHighBytes > 0 {
		if err := m.writeControlFile(filepath.Join(vmDir, "memory.high"), fmt.Sprintf("%d\n", limits.MemoryHighBytes)); err != nil {
			return err
		}
	}
	if len(validatedIO) > 0 {
		ioPath := filepath.Join(vmDir, "io.max")
		if m.isRealCgroupFS {
			for _, rule := range validatedIO {
				if err := m.writeControlFile(ioPath, rule+"\n"); err != nil {
					return err
				}
			}
		} else {
			if err := m.writeControlFile(ioPath, strings.Join(validatedIO, "\n")+"\n"); err != nil {
				return err
			}
		}
	}
	if err := m.writeControlFile(filepath.Join(vmDir, "pids.max"), formatPidsMax(limits.PidsMax)); err != nil {
		return err
	}
	if err := m.writeControlFile(filepath.Join(vmDir, "cgroup.procs"), fmt.Sprintf("%d\n", pid)); err != nil {
		return err
	}
	return nil
}

func verifyRealDir(path string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
		return fmt.Errorf("cgroup path %s is not a real directory", path)
	}
	return nil
}

// ReadStats parses cpu.stat, memory.current, memory.peak, and io.stat from <root>/t-<tenant>/vm-<vmid>/
// and stamps the reading with MonotonicBoottimeNs().
func (m *CgroupManager) ReadStats(tenantID, vmID string) (*CgroupStats, error) {
	if !m.Enabled() {
		return nil, ErrCgroupDisabled
	}
	tenantDir, vmDir, err := m.vmPaths(tenantID, vmID)
	if err != nil {
		return nil, err
	}
	if err := verifyRealDir(m.root); err != nil {
		return nil, fmt.Errorf("stat cgroup root %s: %w", m.root, err)
	}
	if err := verifyRealDir(tenantDir); err != nil {
		return nil, fmt.Errorf("stat tenant cgroup %s: %w", tenantDir, err)
	}
	if err := verifyRealDir(vmDir); err != nil {
		return nil, fmt.Errorf("stat vm cgroup %s: %w", vmDir, err)
	}

	stats := &CgroupStats{
		TimestampBoottimeNs: MonotonicBoottimeNs(),
	}

	cpuRaw, err := readRegularNoFollowBounded(filepath.Join(vmDir, "cpu.stat"), maxCgroupStatBytes)
	if err != nil {
		return nil, fmt.Errorf("read cpu.stat: %w", err)
	}
	if err := parseCgroupCPUStat(cpuRaw, stats); err != nil {
		return nil, fmt.Errorf("parse cpu.stat: %w", err)
	}

	memRaw, err := readRegularNoFollowBounded(filepath.Join(vmDir, "memory.current"), 256)
	if err != nil {
		return nil, fmt.Errorf("read memory.current: %w", err)
	}
	memCur, err := parseCgroupUintFile(memRaw)
	if err != nil {
		return nil, fmt.Errorf("parse memory.current: %w", err)
	}
	stats.MemoryCurrentBytes = memCur

	if peakRaw, perr := readRegularNoFollowBounded(filepath.Join(vmDir, "memory.peak"), 256); perr == nil {
		peak, parseErr := parseCgroupUintFile(peakRaw)
		if parseErr != nil {
			return nil, fmt.Errorf("parse memory.peak: %w", parseErr)
		}
		stats.MemoryPeakBytes = peak
	} else if !errors.Is(perr, os.ErrNotExist) && !errors.Is(perr, unix.ENOENT) {
		return nil, fmt.Errorf("read memory.peak: %w", perr)
	}

	if ioRaw, ierr := readRegularNoFollowBounded(filepath.Join(vmDir, "io.stat"), maxCgroupStatBytes); ierr == nil {
		if err := parseCgroupIOStat(ioRaw, stats); err != nil {
			return nil, fmt.Errorf("parse io.stat: %w", err)
		}
	} else if !errors.Is(ierr, os.ErrNotExist) && !errors.Is(ierr, unix.ENOENT) {
		return nil, fmt.Errorf("read io.stat: %w", ierr)
	}

	return stats, nil
}

var fakeCgroupControlFiles = []string{
	"cpu.max",
	"cpu.stat",
	"memory.max",
	"memory.high",
	"memory.current",
	"memory.peak",
	"io.max",
	"io.stat",
	"pids.max",
	"cgroup.procs",
	"cgroup.subtree_control",
}

// Remove performs best-effort cleanup of an empty VM leaf cgroup (and its parent tenant
// cgroup if also empty). Non-existent cgroups return nil.
func (m *CgroupManager) Remove(tenantID, vmID string) error {
	if !m.Enabled() {
		return nil
	}
	tenantDir, vmDir, err := m.vmPaths(tenantID, vmID)
	if err != nil {
		return err
	}
	if err := verifyRealDir(m.root); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if err := verifyRealDir(tenantDir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	st, err := os.Lstat(vmDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
		return fmt.Errorf("refusing to remove non-directory cgroup path %s", vmDir)
	}
	if !m.isRealCgroupFS {
		// On non-cgroupfs test trees, unlink only known synthetic control/stat regular files
		// before removing the leaf directory (real cgroup2fs removes them atomically on rmdir).
		for _, name := range fakeCgroupControlFiles {
			p := filepath.Join(vmDir, name)
			fst, ferr := os.Lstat(p)
			if ferr == nil && fst.Mode().IsRegular() {
				_ = os.Remove(p)
			}
		}
	}
	if err := os.Remove(vmDir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// Best-effort remove empty tenant parent directory; ignore ENOTEMPTY/EBUSY when sibling VMs exist.
	if tst, terr := os.Lstat(tenantDir); terr == nil && tst.Mode()&os.ModeSymlink == 0 && tst.IsDir() {
		_ = os.Remove(tenantDir)
	}
	return nil
}

func parseCgroupUintFile(raw []byte) (uint64, error) {
	s := strings.TrimSpace(string(raw))
	if s == "" {
		return 0, errors.New("empty numeric value")
	}
	return strconv.ParseUint(s, 10, 64)
}

func parseCgroupCPUStat(raw []byte, out *CgroupStats) error {
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		val, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return fmt.Errorf("invalid value %q for %s", fields[1], fields[0])
		}
		switch fields[0] {
		case "usage_usec":
			out.CPUUsageUsec = val
		case "user_usec":
			out.CPUUserUsec = val
		case "system_usec":
			out.CPUSystemUsec = val
		case "nr_throttled":
			out.CPUNrThrottled = val
		case "throttled_usec":
			out.CPUThrottledUsec = val
		}
	}
	return sc.Err()
}

func parseCgroupIOStat(raw []byte, out *CgroupStats) error {
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		dev := CgroupIOStat{Device: fields[0]}
		for _, tok := range fields[1:] {
			k, v, ok := strings.Cut(tok, "=")
			if !ok {
				continue
			}
			val, err := strconv.ParseUint(v, 10, 64)
			if err != nil {
				return fmt.Errorf("invalid io.stat value %q for %s", v, k)
			}
			switch k {
			case "rbytes":
				dev.RBytes = val
			case "wbytes":
				dev.WBytes = val
			case "rios":
				dev.RIOs = val
			case "wios":
				dev.WIOs = val
			}
		}
		out.IOReadBytes += dev.RBytes
		out.IOWriteBytes += dev.WBytes
		out.IOReadIOs += dev.RIOs
		out.IOWriteIOs += dev.WIOs
		out.IODevices = append(out.IODevices, dev)
	}
	return sc.Err()
}
