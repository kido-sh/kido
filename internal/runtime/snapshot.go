package runtime

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	stdruntime "runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/kido-sh/kido/internal/engine"
	"github.com/kido-sh/kido/internal/imageref"
	"github.com/kido-sh/kido/internal/mount"
	"github.com/kido-sh/kido/internal/proto"
)

const (
	snapshotControlTimeout = 15 * time.Second
	snapshotSaveTimeout    = 120 * time.Second
	forkReadyTimeout       = 30 * time.Second
	// MaxSafeForkCount is the anti-OOM ceiling for ForkMany (matching internal/mcp).
	// OSS default imposes no artificial 256-fork cap; control planes may set ForkManyOptions.MaxForkCount.
	MaxSafeForkCount = 65536
)

func defaultForkWorkers(ncpu int) int {
	return max(8, ncpu)
}

func maxForkWorkersForCPUs(ncpu int) int {
	if ncpu <= 0 {
		return 64
	}
	if ncpu > math.MaxInt/4 {
		return math.MaxInt
	}
	return max(64, ncpu*4)
}

// ErrNoSnapshot is returned when a snapshot name does not exist.
var ErrNoSnapshot = errors.New("no such snapshot")

// SnapshotDisk describes an extra block device attached to a container or snapshot.
type SnapshotDisk struct {
	File      string `json:"file"`
	ReadOnly  bool   `json:"readOnly,omitempty"`
	SizeBytes int64  `json:"sizeBytes,omitempty"`
}

// Snapshot is snapshots/<name>/snapshot.json: metadata for a saved VM memory snapshot.
type Snapshot struct {
	Name              string                   `json:"name"`
	SourceID          string                   `json:"sourceID"`
	SourceName        string                   `json:"sourceName"`
	Image             string                   `json:"image"`
	OS                string                   `json:"os,omitempty"`
	Arch              string                   `json:"arch,omitempty"`
	TargetPinned      *engine.TargetDescriptor `json:"targetPinned,omitempty"`
	RootUUID          string                   `json:"rootUUID"`
	Backend           string                   `json:"backend"`
	DiskFormat        string                   `json:"diskFormat"` // "cow3", "cow", or "raw"
	DiskArena         string                   `json:"diskArena,omitempty"`
	DiskSnapID        uint64                   `json:"diskSnapID,omitempty"`
	DiskLayers        []string                 `json:"diskLayers,omitempty"`
	Isolation         string                   `json:"isolation,omitempty"`
	DiskPreset        string                   `json:"diskPreset,omitempty"`
	DiskConf          string                   `json:"diskConf,omitempty"`
	DiskOpts          []string                 `json:"diskOpts,omitempty"`
	CPUs              int                      `json:"cpus"`
	MemoryMB          int                      `json:"memoryMB"`
	GPU               bool                     `json:"gpu,omitempty"`
	GPUMemoryMB       int                      `json:"gpuMemoryMB,omitempty"`
	GPUWorker         string                   `json:"gpuWorker,omitempty"`
	GPUMode           string                   `json:"gpuMode,omitempty"`
	GPUMinMetal       string                   `json:"gpuMinMetal,omitempty"`
	GPUMaxMetal       string                   `json:"gpuMaxMetal,omitempty"`
	GPUMinFamily      string                   `json:"gpuMinFamily,omitempty"`
	GPUMaxFamily      string                   `json:"gpuMaxFamily,omitempty"`
	GPUDrainTimeoutMs *int64                   `json:"gpuDrainTimeoutMs,omitempty"`
	Display           bool                     `json:"display,omitempty"`
	DisplaySize       string                   `json:"displaySize,omitempty"`
	DisplayTitle      string                   `json:"displayTitle,omitempty"`
	DisplayCapture    string                   `json:"displayCapture,omitempty"`
	Network           string                   `json:"network,omitempty"`
	NetEgress         string                   `json:"netEgress,omitempty"`
	GuestIP           string                   `json:"guestIP,omitempty"`
	GuestGW           string                   `json:"guestGW,omitempty"`
	GuestMask         string                   `json:"guestMask,omitempty"`
	GuestMAC          string                   `json:"guestMAC,omitempty"`
	ExtraDisks        []SnapshotDisk           `json:"extraDisks,omitempty"`
	Labels            map[string]string        `json:"labels,omitempty"`
	Created           time.Time                `json:"created"`
	SizeBytes         int64                    `json:"sizeBytes"`
}

// SnapshotOptions controls CreateSnapshot.
type SnapshotOptions struct {
	Stop       bool     // stop the source container after saving the snapshot instead of resuming it
	DiskPreset string   // optional KIDOCOW3 preset metadata (balanced, large-blob, ephemeral)
	DiskConf   string   // optional path to kido-disk.conf
	DiskOpts   []string // repeatable KEY=VAL overrides for KIDOCOW3
}

// ForkOptions controls Fork.
type ForkOptions struct {
	Name             string
	Ports            []engine.PortMapping
	Network          string
	NetEgress        string
	EnvNetEgress     string        // caller KIDO_NET_EGRESS fallback used only when NetEgress and snap.NetEgress are empty
	AutoRemove       bool          // --rm: routes --disk-mode=auto deterministically to ephemeral
	NoDaemon         bool          // --no-daemon: Mode A cold-process kido-vmm --restore
	DiskMode         string        // auto, ephemeral, or persistent
	DiskPreset       string        // balanced, large-blob, or ephemeral
	DiskConf         string        // optional path to kido-disk.conf
	DiskOpts         []string      // repeatable KEY=VAL overrides for KIDOCOW3
	DiskRAMBudget    string        // soft RAM ceiling for ephemeral MemCowDisk (default 128M)
	DiskQuota        string        // hard write quota for ephemeral MemCowDisk (default 0 = unlimited)
	Hugepages        bool          // opt-in MADV_HUGEPAGE for forked VMs (default MADV_NOHUGEPAGE)
	Isolation        string        // standard, tenant, or strict
	TenantID         string        // optional tenant scope forwarded to kido-d and cgroup subtree
	CgroupLimits     *CgroupLimits // optional per-VM cgroup v2 limits enforced before vCPU resume
	Headless         bool          // --headless/--horizon: Black-Hole offscreen surface rebind for GPU forks
	Display          bool          // --display: open a fresh host window when forking a display-enabled GPU VM
	DisplayCapture   string        // --display-capture: optional PNG capture path for a forked display GPU VM
	hostnameOverride string        // internal: logical hostname injected via OpForkInit during Rollback
}

// ForkManyOptions controls ForkMany.
type ForkManyOptions struct {
	ForkOptions
	NamePrefix   string
	MaxForkCount int // optional control-plane quota (0 = unlimited up to MaxSafeForkCount)
	Workers      int // optional worker concurrency override (0 = auto-scaled from runtime.NumCPU())
}

// RollbackOptions controls Rollback.
type RollbackOptions struct {
	NoDaemon       bool
	NetEgress      string
	EnvNetEgress   string // caller KIDO_NET_EGRESS fallback used only when NetEgress and inherited egress are empty
	DiskMode       string
	DiskPreset     string
	DiskConf       string
	DiskOpts       []string
	DiskRAMBudget  string
	DiskQuota      string
	Hugepages      bool
	Isolation      string
	TenantID       string
	Headless       bool
	Display        bool
	DisplayCapture string
}

// RollbackResult describes the newly restored container after an atomic Rollback.
type RollbackResult struct {
	Container  *engine.Container
	PreviousID string
	Snapshot   string
	Duration   time.Duration
}

func (r *Runtime) snapshotsDir() string           { return filepath.Join(r.StateRoot(), "snapshots") }
func (r *Runtime) snapshotDir(name string) string { return filepath.Join(r.snapshotsDir(), name) }

func safeSubpath(root, rel string) (string, error) {
	if rel == "" || filepath.IsAbs(rel) || !filepath.IsLocal(rel) {
		return "", fmt.Errorf("invalid relative path %q", rel)
	}
	cleanRoot := filepath.Clean(root)
	joined := filepath.Clean(filepath.Join(cleanRoot, rel))
	if joined == cleanRoot || !strings.HasPrefix(joined, cleanRoot+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q escapes %s", rel, cleanRoot)
	}
	return joined, nil
}

func requireRegularFile(path string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	return nil
}

func regularFileIdentity(path string) (dev, ino uint64, uid uint32, ok bool) {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() {
		return 0, 0, 0, false
	}
	sys, sok := st.Sys().(*syscall.Stat_t)
	if !sok {
		return 0, 0, 0, false
	}
	return uint64(sys.Dev), uint64(sys.Ino), sys.Uid, true
}

func (r *Runtime) resolveParentRAMPath(info *Info) string {
	if info == nil || info.Isolation == IsolationStrict || info.ParentSnapshot == "" || !ValidName(info.ParentSnapshot) {
		return ""
	}
	snapDir := r.snapshotDir(info.ParentSnapshot)
	if err := requireRealDir(snapDir); err != nil {
		return ""
	}
	cand := filepath.Clean(filepath.Join(snapDir, "ram.bin"))
	if strings.ContainsAny(cand, "\t\r\n\x00") {
		return ""
	}
	if filepath.Dir(filepath.Dir(cand)) != filepath.Clean(r.snapshotsDir()) {
		return ""
	}
	if r.tenantID != "" {
		if _, err := VerifyContainedFile(r.snapshotsDir(), cand); err != nil {
			return ""
		}
	}
	dev, ino, uid, ok := regularFileIdentity(cand)
	if !ok || int(uid) != os.Geteuid() {
		return ""
	}
	if info.ParentRAMIno != 0 && (dev != info.ParentRAMDev || ino != info.ParentRAMIno) {
		return ""
	}
	return cand
}

func copySnapshotDiskLayers(layerRels []string, srcDir, dstDir string) ([]string, error) {
	if len(layerRels) == 0 {
		return nil, nil
	}
	if len(layerRels) > cowMaxChainDepth-1 {
		return nil, fmt.Errorf("snapshot disk layer count %d exceeds maximum %d", len(layerRels), cowMaxChainDepth-1)
	}
	layersDir := filepath.Join(dstDir, "layers")
	if err := os.MkdirAll(layersDir, 0o700); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(layerRels))
	for i, rel := range layerRels {
		srcPath, err := safeSubpath(srcDir, rel)
		if err != nil {
			return nil, fmt.Errorf("snapshot disk layer %d: %w", i, err)
		}
		if err := requireRegularFile(srcPath); err != nil {
			return nil, fmt.Errorf("snapshot disk layer %d: %w", i, err)
		}
		dstRel := filepath.Join("layers", fmt.Sprintf("layer-%d.cow", i))
		if err := hardlinkOrClone(srcPath, filepath.Join(dstDir, dstRel)); err != nil {
			return nil, fmt.Errorf("snapshot disk layer %d: %w", i, err)
		}
		out = append(out, dstRel)
	}
	return out, nil
}

func saveContainerDiskLayers(infoLayers []string, srcDir, tmpDir string) ([]string, error) {
	if len(infoLayers) == 0 {
		return nil, nil
	}
	if len(infoLayers) > cowMaxChainDepth-1 {
		return nil, fmt.Errorf("container disk layer count %d exceeds maximum %d", len(infoLayers), cowMaxChainDepth-1)
	}
	layersDir := filepath.Join(tmpDir, "layers")
	if err := os.MkdirAll(layersDir, 0o700); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(infoLayers))
	for i, lp := range infoLayers {
		srcPath := lp
		if !filepath.IsAbs(lp) {
			var err error
			srcPath, err = safeSubpath(srcDir, lp)
			if err != nil {
				return nil, fmt.Errorf("container disk layer %d: %w", i, err)
			}
		}
		if err := requireRegularFile(srcPath); err != nil {
			return nil, fmt.Errorf("container disk layer %d: %w", i, err)
		}
		rel := filepath.Join("layers", fmt.Sprintf("layer-%d.cow", i))
		if err := hardlinkOrClone(srcPath, filepath.Join(tmpDir, rel)); err != nil {
			return nil, fmt.Errorf("container disk layer %d: %w", i, err)
		}
		out = append(out, rel)
	}
	return out, nil
}

func requireRealDir(path string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return fmt.Errorf("%s is not a directory", path)
	}
	return nil
}

func (r *Runtime) lockSnapshots() (func(), error) {
	if err := os.MkdirAll(r.snapshotsDir(), 0o700); err != nil {
		return nil, err
	}
	return lock(filepath.Join(r.snapshotsDir(), ".lock"))
}

func parseExtraDiskArgs(dir string, args []string) []SnapshotDisk {
	var out []SnapshotDisk
	for i := 0; i+1 < len(args); i++ {
		var ro bool
		switch args[i] {
		case "--extra-disk":
			ro = false
		case "--extra-disk-ro":
			ro = true
		default:
			continue
		}
		rel := args[i+1]
		var sz int64
		if dir != "" {
			if p, err := safeSubpath(dir, rel); err == nil {
				if st, err := os.Lstat(p); err == nil && st.Mode().IsRegular() {
					sz = st.Size()
				}
			}
		}
		out = append(out, SnapshotDisk{File: rel, ReadOnly: ro, SizeBytes: sz})
		i++
	}
	return out
}

func createSparseFile0600(path string, size int64) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := f.Truncate(size); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	return f.Close()
}

// vmmControl sends a single command line over dir/control.sock and returns the reply body
// after "OK" (or an error when the VMM replies with "ERR ...").
func vmmControl(dir, cmd string, timeout time.Duration) (string, error) {
	if strings.ContainsAny(cmd, "\r\n") {
		return "", errors.New("control command must not contain newlines")
	}
	path := filepath.Join(dir, "control.sock")
	if len(path) >= 104 {
		return "", fmt.Errorf("control socket path %s is too long for a unix socket; use a shorter KIDO_HOME", path)
	}
	conn, err := net.DialTimeout("unix", path, 5*time.Second)
	if err != nil {
		return "", fmt.Errorf("vmm control socket: %w", err)
	}
	defer conn.Close()
	if timeout <= 0 {
		timeout = snapshotControlTimeout
	}
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return "", err
	}
	if _, err := io.WriteString(conn, cmd+"\n"); err != nil {
		return "", fmt.Errorf("vmm control write %s: %w", cmd, err)
	}
	line, err := bufio.NewReader(io.LimitReader(conn, 4096)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("vmm control read %s: %w", cmd, err)
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return "", fmt.Errorf("vmm control %s: empty response", cmd)
	}
	if line == "OK" {
		return "", nil
	}
	if body, ok := strings.CutPrefix(line, "OK "); ok {
		return body, nil
	}
	if msg, ok := strings.CutPrefix(line, "ERR "); ok {
		return "", errors.New(Sanitize(msg))
	}
	return "", fmt.Errorf("vmm control %s: unexpected reply %q", cmd, Sanitize(line))
}

// checkForkable enforces the non-forkable device invariant on a container before snapshot or fork.
func (r *Runtime) checkForkable(info *Info) error {
	if info.State != engine.StateRunning {
		return fmt.Errorf("container %s is not running (state: %s); live memory snapshots require a running container", info.Name, info.State)
	}
	if info.Backend != backendVZ && !isRustVMMBackend(info.Backend) {
		backend := info.Backend
		if backend == "" {
			backend = backendQEMU
		}
		return fmt.Errorf("container %s uses backend %q; memory snapshots and forks require the vz/hvf (macOS) or kvm (Linux) backend", info.Name, backend)
	}
	if len(info.USB) > 0 {
		return fmt.Errorf("container %s has host USB passthrough (--usb); live snapshots and forks are not supported with attached USB devices", info.Name)
	}
	sockPath := r.file(info.ID, "control.sock")
	sockSt, sockErr := os.Lstat(sockPath)
	if info.GPU {
		if sockErr != nil || sockSt.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("container %s uses --gpu and has no VMM control socket; stop and start it again with a snapshot-capable kido", info.Name)
		}
		// Both macOS VZ and Linux KVM support live VirtioMetal GPU checkpoint and CoW fork without detaching.
	}
	mounts, err := r.Mounts(info.ID)
	if err != nil {
		return fmt.Errorf("container %s: check mounts: %w", info.Name, err)
	}
	var liveTargets []string
	for _, m := range mounts {
		if m.Mode == "live" {
			liveTargets = append(liveTargets, m.Target)
		}
	}
	if len(liveTargets) > 0 {
		return fmt.Errorf("container %s has live virtio-fs host mount(s) (%s); recreate with --copy-mounts to allow snapshots and forks", info.Name, strings.Join(liveTargets, ", "))
	}
	if sockErr != nil {
		if errors.Is(sockErr, os.ErrNotExist) {
			return fmt.Errorf("container %s has no VMM control socket; stop and start it again with a snapshot-capable kido", info.Name)
		}
		return sockErr
	}
	return nil
}

// CreateSnapshot pauses a running container, captures full VM memory/device/disk state under
// snapshots/<name>/, and resumes the container (or stops it when opts.Stop is set).
func (r *Runtime) CreateSnapshot(ctx context.Context, containerRef, name string, opts SnapshotOptions) (*Snapshot, error) {
	if !ValidName(name) {
		return nil, fmt.Errorf("invalid snapshot name %q: must match %s", name, nameRE)
	}
	info, err := r.Resolve(containerRef)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(r.snapshotsDir(), 0o700); err != nil {
		return nil, err
	}
	if _, err := os.Lstat(r.snapshotDir(name)); err == nil {
		return nil, fmt.Errorf("snapshot %q already exists", name)
	}
	tmpDir, err := os.MkdirTemp(r.snapshotsDir(), ".snap-"+name+"-*")
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		os.RemoveAll(tmpDir)
		return nil, err
	}
	committed := false
	defer func() {
		if !committed {
			os.RemoveAll(tmpDir)
		}
	}()

	commit := func() error {
		unlockSnaps, err := r.lockSnapshots()
		if err != nil {
			return err
		}
		defer unlockSnaps()
		dst := r.snapshotDir(name)
		if _, err := os.Lstat(dst); err == nil {
			return fmt.Errorf("snapshot %q already exists", name)
		}
		if err := os.Rename(tmpDir, dst); err != nil {
			return err
		}
		committed = true
		return nil
	}

	snap, err := r.createSnapshotToDir(ctx, info.ID, name, tmpDir, opts, commit)
	if err != nil {
		return nil, err
	}
	return snap, nil
}

func copyRegularFile0600(src, dst string, expectSize int64) error {
	f, err := openNoFollowReadOnly(src)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", src)
	}
	if expectSize > 0 && st.Size() != expectSize {
		return fmt.Errorf("%s has unexpected size %d (want %d)", src, st.Size(), expectSize)
	}
	data, err := io.ReadAll(io.LimitReader(f, 4<<20))
	if err != nil {
		return err
	}
	if expectSize > 0 && int64(len(data)) != expectSize {
		return fmt.Errorf("%s has unexpected length %d (want %d)", src, len(data), expectSize)
	}
	return writeFileAtomic(dst, data)
}

func dirAllocatedBytes(dir string) int64 {
	var total int64
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if st, serr := d.Info(); serr == nil {
			total += fileAllocatedBytes(st)
		}
		return nil
	})
	return total
}

func (r *Runtime) createSnapshotToDir(ctx context.Context, containerID, snapName, tmpDir string, opts SnapshotOptions, commitFn func() error) (*Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	unlock, err := r.lockContainer(containerID)
	if err != nil {
		return nil, err
	}
	defer unlock()

	info, err := r.load(containerID)
	if err != nil {
		return nil, err
	}
	if err := r.checkForkable(info); err != nil {
		return nil, err
	}
	if (opts.DiskPreset != "" || opts.DiskConf != "" || len(opts.DiskOpts) > 0) && !isRustVMMBackend(info.Backend) {
		return nil, errors.New("--disk-preset/--disk-conf/--disk-opt require the hvf (macOS) or kvm (Linux) backend")
	}
	effPreset := opts.DiskPreset
	if effPreset == "" {
		effPreset = info.DiskPreset
	}
	effConf := opts.DiskConf
	if effConf == "" {
		effConf = info.DiskConf
	}
	effOpts := opts.DiskOpts
	if len(effOpts) == 0 {
		effOpts = info.DiskOpts
	}
	effBaseIso := info.Isolation
	if cow3ArenaIsStrictID(info.DiskArena) {
		effBaseIso = IsolationStrict
	} else if cow3ArenaIsEncryptedID(info.DiskArena) && isolationRank(effBaseIso) < isolationRank(IsolationTenant) {
		effBaseIso = IsolationTenant
	}
	_, snapDiskPreset, snapDiskConf, snapDiskOpts, snapIsolation, err := ResolveCow3DiskSettings(
		effBaseIso,
		"",
		info.DiskMode,
		effPreset,
		effConf,
		effOpts,
		info.AutoRemove,
	)
	if err != nil {
		return nil, err
	}
	if info.Backend == backendVZ && (info.GuestIP == "" || info.GuestGW == "" || info.GuestMAC == "") {
		return nil, fmt.Errorf("container %s is missing guest network metadata; stop and start it again", info.Name)
	}

	srcDir := r.dir(info.ID)
	if _, err := vmmControl(srcDir, "PAUSE", snapshotControlTimeout); err != nil {
		return nil, fmt.Errorf("pause container %s: %w", info.Name, err)
	}
	needResume := true
	defer func() {
		if needResume {
			_, _ = vmmControl(srcDir, "RESUME", snapshotControlTimeout)
		}
	}()

	// Promote ephemeral Rust-VMM containers backed by a raw base image directly into a fresh
	// KIDOCOW3 arena (with KIDOBLK-SPARSE01 digest and AES-256-XTS encryption in tenant/strict
	// modes) before saving the snapshot so ephemeral snapshots never fall back to legacy KIDOCOW2.
	if info.DiskMode == DiskModeEphemeral && info.DiskFormat != DiskFormatCow3 && len(info.DiskLayers) == 0 && isRustVMMBackend(info.Backend) {
		if err := r.promoteEphemeralContainerToCow3(info, srcDir, snapIsolation, snapDiskPreset, snapDiskConf, snapDiskOpts); err != nil {
			return nil, fmt.Errorf("promote ephemeral container %s to KIDOCOW3: %w", info.Name, err)
		}
	}

	diskFormat := "raw"
	var snapDiskArena string
	var snapDiskSnapID uint64
	var snapDiskLayers []string
	committedCow3Owned := info.DiskFormat == DiskFormatCow3 && isRustVMMBackend(info.Backend)
	var createdStrictArenaDir string
	defer func() {
		if !committedCow3Owned {
			return
		}
		if snapDiskArena == "" && info.DiskFormat == DiskFormatCow3 && isRustVMMBackend(info.Backend) {
			if sid, serr := readCow3SnapFile(filepath.Join(tmpDir, cow3SnapFileName)); serr == nil && sid > 0 {
				snapDiskArena = info.DiskArena
				snapDiskSnapID = sid
			}
		}
		if snapDiskArena != "" && snapDiskSnapID > 0 {
			r.cleanupCow3ContainerTip(context.Background(), info.Backend, snapDiskArena, snapDiskSnapID)
		}
		if createdStrictArenaDir != "" {
			removeArenaDirSecure(createdStrictArenaDir)
		}
	}()

	hasKVMGPUCheckpoint := false
	switch info.Backend {
	case backendVZ:
		if _, err := vmmControl(srcDir, "SNAPSHOT "+filepath.Join(tmpDir, "vm.vzsave"), snapshotSaveTimeout); err != nil {
			return nil, fmt.Errorf("save VM state for %s: %w", info.Name, err)
		}
		if info.GPU {
			for _, gf := range []string{"metal-state.kmst", "metal-bar4.shm"} {
				if err := requireRegularFile(filepath.Join(tmpDir, gf)); err != nil {
					return nil, fmt.Errorf("save GPU state (%s) for %s: %w", gf, info.Name, err)
				}
			}
		}
		if err := copyRegularFile0600(filepath.Join(srcDir, "machine.id"), filepath.Join(tmpDir, "machine.id"), 0); err != nil {
			return nil, fmt.Errorf("copy machine.id: %w", err)
		}
		// Clone kernel and initrd into the snapshot so restore stays self-contained even if
		// the parent image is removed later (zero-copy on APFS).
		if err := r.cloneVZBootFilesToSnapshot(info, srcDir, tmpDir); err != nil {
			return nil, err
		}
	case backendKVM, backendHVF:
		if strings.ContainsAny(tmpDir, "\t\r\n\x00") {
			return nil, fmt.Errorf("snapshot path %q contains invalid control characters", tmpDir)
		}
		snapCmd := "SNAPSHOT " + tmpDir
		if parentRAM := r.resolveParentRAMPath(info); parentRAM != "" {
			snapCmd = "SNAPSHOT " + tmpDir + "\t" + parentRAM
		}
		if _, err := vmmControl(srcDir, snapCmd, snapshotSaveTimeout); err != nil {
			return nil, fmt.Errorf("save %s state for %s: %w", info.Backend, info.Name, err)
		}
		if _, err := os.Lstat(filepath.Join(tmpDir, "metal-state.kmst")); err == nil {
			for _, gf := range []string{"metal-state.kmst", "metal-bar4.shm"} {
				if err := requireRegularFile(filepath.Join(tmpDir, gf)); err != nil {
					return nil, fmt.Errorf("save GPU state (%s) for %s: %w", gf, info.Name, err)
				}
			}
			hasKVMGPUCheckpoint = true
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("stat GPU state for %s: %w", info.Name, err)
		}
	default:
		return nil, fmt.Errorf("unsupported backend %q for snapshot", info.Backend)
	}

	// Copy agent credentials (0600) so forks authenticate immediately against the running agent.
	if err := copyRegularFile0600(filepath.Join(srcDir, "key"), filepath.Join(tmpDir, "key"), ed25519.SeedSize); err != nil {
		return nil, fmt.Errorf("copy host key: %w", err)
	}
	if err := copyRegularFile0600(filepath.Join(srcDir, "agent.pub"), filepath.Join(tmpDir, "agent.pub"), ed25519.PublicKeySize); err != nil {
		return nil, fmt.Errorf("copy agent identity: %w", err)
	}

	// Snapshot root disk.
	promotedCow := filepath.Join(tmpDir, "disk.cow")
	cowPath := filepath.Join(srcDir, "disk.cow")
	if info.DiskFormat == DiskFormatCow3 && isRustVMMBackend(info.Backend) {
		snapMetaPath := filepath.Join(tmpDir, cow3SnapFileName)
		snapID, serr := readCow3SnapFile(snapMetaPath)
		if serr != nil {
			return nil, fmt.Errorf("snapshot KIDOCOW3 metadata: %w", serr)
		}
		if snapID == 0 {
			return nil, errors.New("snapshot KIDOCOW3 returned invalid snap_id 0")
		}
		diskFormat = DiskFormatCow3
		snapDiskArena = info.DiskArena
		snapDiskSnapID = snapID
		needsSnapUpgrade := (snapIsolation == IsolationStrict && !cow3ArenaIsStrictID(info.DiskArena)) ||
			(snapIsolation == IsolationTenant && !cow3ArenaIsEncryptedID(info.DiskArena))
		if needsSnapUpgrade {
			// Explicit tenant/strict upgrade during snapshot creation: materialize into a fresh
			// per-tenant AES-256-XTS encrypted arena and release the temporary lower-isolation snap.
			tmpFlatPath := filepath.Join(tmpDir, ".cow3-"+snapIsolation+"-snap-"+randomHex(8)+".img")
			defer os.Remove(tmpFlatPath)

			if _, ferr := r.Cow3Flatten(ctx, info.Backend, info.DiskArena, snapID, tmpFlatPath); ferr != nil {
				return nil, fmt.Errorf("flatten KIDOCOW3 snapshot for %s upgrade: %w", snapIsolation, ferr)
			}
			newArenaID, _, ierr := r.Cow3InitArena(ctx, info.Backend, tmpFlatPath, snapIsolation, snapDiskPreset, snapDiskConf, snapDiskOpts)
			if ierr != nil {
				return nil, fmt.Errorf("init %s KIDOCOW3 snapshot arena: %w", snapIsolation, ierr)
			}
			newArenaDir, aerr := r.cow3ArenaDir(newArenaID)
			if aerr != nil {
				return nil, aerr
			}
			createdStrictArenaDir = newArenaDir
			newSnapID, berr := r.Cow3Branch(ctx, info.Backend, newArenaID, 0)
			if berr != nil {
				return nil, fmt.Errorf("branch %s KIDOCOW3 snapshot arena: %w", snapIsolation, berr)
			}
			r.cleanupCow3ContainerTip(context.Background(), info.Backend, info.DiskArena, snapID)
			snapDiskArena = newArenaID
			snapDiskSnapID = newSnapID
			if werr := writeFileAtomic(snapMetaPath, []byte(strconv.FormatUint(newSnapID, 10)+"\n")); werr != nil {
				return nil, fmt.Errorf("write upgraded KIDOCOW3 snapshot metadata: %w", werr)
			}
		}
	} else if info.DiskMode == DiskModeEphemeral && isRustVMMBackend(info.Backend) {
		// kido-vmm's SNAPSHOT command already promoted MemCowDisk dirty blocks into tmpDir/disk.cow.
		if err := requireRegularFile(promotedCow); err != nil {
			return nil, fmt.Errorf("snapshot promoted ephemeral disk: %w", err)
		}
		diskFormat = "cow"
		basePath := info.DiskBase
		if basePath == "" {
			basePath = filepath.Join(srcDir, "base.img")
		}
		if err := requireRegularFile(basePath); err != nil {
			return nil, fmt.Errorf("snapshot ephemeral base disk: %w", err)
		}
		if err := hardlinkOrClone(basePath, filepath.Join(tmpDir, "base.img")); err != nil {
			return nil, fmt.Errorf("snapshot ephemeral base disk: %w", err)
		}
		var lerr error
		snapDiskLayers, lerr = saveContainerDiskLayers(info.DiskLayers, srcDir, tmpDir)
		if lerr != nil {
			return nil, fmt.Errorf("snapshot ephemeral disk layers: %w", lerr)
		}
	} else if st, err := os.Lstat(cowPath); err == nil {
		if !st.Mode().IsRegular() {
			return nil, fmt.Errorf("container %s: disk.cow is not a regular file", info.Name)
		}
		diskFormat = "cow"
		basePath := filepath.Join(srcDir, "base.img")
		if info.DiskBase != "" {
			if _, berr := os.Lstat(basePath); errors.Is(berr, os.ErrNotExist) {
				basePath = info.DiskBase
			}
		}
		if err := requireRegularFile(basePath); err != nil {
			return nil, fmt.Errorf("snapshot base disk: %w", err)
		}
		if err := hardlinkOrClone(basePath, filepath.Join(tmpDir, "base.img")); err != nil {
			return nil, fmt.Errorf("snapshot base disk: %w", err)
		}
		var lerr error
		snapDiskLayers, lerr = saveContainerDiskLayers(info.DiskLayers, srcDir, tmpDir)
		if lerr != nil {
			return nil, fmt.Errorf("snapshot disk layers: %w", lerr)
		}
		if err := cloneFile(cowPath, filepath.Join(tmpDir, "disk.cow")); err != nil {
			return nil, fmt.Errorf("snapshot CoW overlay: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	} else {
		rawPath := filepath.Join(srcDir, "disk.img")
		if err := requireRegularFile(rawPath); err != nil {
			return nil, fmt.Errorf("snapshot root disk: %w", err)
		}
		if err := cloneFile(rawPath, filepath.Join(tmpDir, "disk.img")); err != nil {
			return nil, fmt.Errorf("snapshot root disk: %w", err)
		}
	}

	var snapExtras []SnapshotDisk
	if len(info.ExtraDisks) > 0 {
		extraDir := filepath.Join(tmpDir, "extra")
		if err := os.MkdirAll(extraDir, 0o700); err != nil {
			return nil, err
		}
		for i, d := range info.ExtraDisks {
			srcExtra, err := safeSubpath(srcDir, d.File)
			if err != nil {
				return nil, fmt.Errorf("snapshot extra disk %q: %w", d.File, err)
			}
			rel := filepath.Join("extra", fmt.Sprintf("extra-%d.img", i))
			dstExtra := filepath.Join(tmpDir, rel)
			sizeBytes := d.SizeBytes
			if err := requireRegularFile(srcExtra); err != nil {
				if errors.Is(err, os.ErrNotExist) && d.ReadOnly && d.SizeBytes > 0 {
					if err := createSparseFile0600(dstExtra, d.SizeBytes); err != nil {
						return nil, fmt.Errorf("snapshot extra disk %s: %w", d.File, err)
					}
				} else {
					return nil, fmt.Errorf("snapshot extra disk %q: %w", d.File, err)
				}
			} else {
				if st, serr := os.Lstat(srcExtra); serr == nil {
					sizeBytes = st.Size()
				}
				if err := cloneFile(srcExtra, dstExtra); err != nil {
					return nil, fmt.Errorf("snapshot extra disk %s: %w", d.File, err)
				}
			}
			snapExtras = append(snapExtras, SnapshotDisk{File: rel, ReadOnly: d.ReadOnly, SizeBytes: sizeBytes})
		}
	}

	labels := maps.Clone(info.Labels)
	guestIP, guestGW, guestMask, guestMAC := info.GuestIP, info.GuestGW, info.GuestMask, info.GuestMAC
	if isRustVMMBackend(info.Backend) {
		if guestIP == "" {
			guestIP = "10.0.2.15"
		}
		if guestGW == "" {
			guestGW = "10.0.2.2"
		}
		if guestMask == "" {
			guestMask = "255.255.255.0"
		}
	}
	if info.Backend == backendVZ && guestMask == "" {
		guestMask = "255.255.255.0"
	}

	if r.tenantID != "" {
		if labels == nil {
			labels = make(map[string]string, 1)
		}
		labels[TenantLabel] = r.tenantID
	}
	snap := &Snapshot{
		Name:              snapName,
		SourceID:          info.ID,
		SourceName:        info.Name,
		Image:             info.Image,
		OS:                info.OS,
		Arch:              info.Arch,
		TargetPinned:      snapshotPinnedTarget(hostTargetForSnapshot()),
		RootUUID:          info.RootUUID,
		Backend:           info.Backend,
		DiskFormat:        diskFormat,
		DiskArena:         snapDiskArena,
		DiskSnapID:        snapDiskSnapID,
		DiskLayers:        snapDiskLayers,
		Isolation:         snapIsolation,
		DiskPreset:        snapDiskPreset,
		DiskConf:          snapDiskConf,
		DiskOpts:          slices.Clone(snapDiskOpts),
		CPUs:              info.CPUs,
		MemoryMB:          info.MemoryMB,
		GPU:               info.GPU || hasKVMGPUCheckpoint,
		GPUMemoryMB:       info.GPUMemoryMB,
		GPUWorker:         info.GPUWorker,
		GPUMode:           info.GPUMode,
		GPUMinMetal:       info.GPUMinMetal,
		GPUMaxMetal:       info.GPUMaxMetal,
		GPUMinFamily:      info.GPUMinFamily,
		GPUMaxFamily:      info.GPUMaxFamily,
		GPUDrainTimeoutMs: cloneInt64Ptr(info.GPUDrainTimeoutMs),
		Display:           info.Display,
		DisplaySize:       info.DisplaySize,
		DisplayTitle:      info.DisplayTitle,
		DisplayCapture:    info.DisplayCapture,
		Network:           info.Network,
		NetEgress:         info.NetEgress,
		GuestIP:           guestIP,
		GuestGW:           guestGW,
		GuestMask:         guestMask,
		GuestMAC:          guestMAC,
		ExtraDisks:        snapExtras,
		Labels:            labels,
		Created:           time.Now().UTC(),
	}
	snap.SizeBytes = dirAllocatedBytes(tmpDir)
	if err := writeJSON(filepath.Join(tmpDir, "snapshot.json"), snap); err != nil {
		return nil, err
	}
	if commitFn != nil {
		if err := commitFn(); err != nil {
			return nil, err
		}
	}
	committedCow3Owned = false

	if info.DiskFormat == DiskFormatCow3 && info.DiskMode != DiskModeEphemeral {
		info.DiskSnapID = readCow3Tip(srcDir, info.DiskSnapID)
	}

	if opts.Stop {
		if err := killQEMU(info); err != nil {
			return nil, fmt.Errorf("stop container %s after snapshot: %w", info.Name, err)
		}
		needResume = false
		info.PID = 0
		info.FinishedAt = time.Now().UTC()
		info.Stopping = false
		for _, f := range []string{"control.sock", "agent.port"} {
			os.Remove(filepath.Join(srcDir, f))
		}
		if err := r.save(info); err != nil {
			return nil, err
		}
	} else {
		if _, err := vmmControl(srcDir, "RESUME", snapshotControlTimeout); err != nil {
			return nil, fmt.Errorf("resume container %s after snapshot: %w", info.Name, err)
		}
		needResume = false
		needSave := info.DiskFormat == DiskFormatCow3 && info.DiskMode != DiskModeEphemeral
		if snapName != "" && isRustVMMBackend(info.Backend) {
			if dev, ino, _, ok := regularFileIdentity(filepath.Join(r.snapshotDir(snapName), "ram.bin")); ok {
				info.ParentSnapshot = snapName
				info.ParentRAMDev = dev
				info.ParentRAMIno = ino
				needSave = true
			}
		}
		if needSave {
			_ = r.save(info)
		}
	}

	return snap, nil
}

func (r *Runtime) cloneVZBootFilesToSnapshot(info *Info, srcDir, tmpDir string) error {
	var kernelSrc, initrdSrc string
	if ref, err := imageref.Parse(info.Image); err == nil {
		k, i := vzBootFiles(ref.Dir(r.Home))
		if _, kerr := os.Stat(k); kerr == nil {
			kernelSrc = k
		}
		if _, ierr := os.Stat(i); ierr == nil {
			initrdSrc = i
		}
	}
	if kernelSrc == "" {
		cand := filepath.Join(srcDir, "kernel")
		if _, err := os.Stat(cand); err == nil {
			kernelSrc = cand
		}
	}
	if initrdSrc == "" {
		cand := filepath.Join(srcDir, "initrd.cpio")
		if _, err := os.Stat(cand); err == nil {
			initrdSrc = cand
		}
	}
	if kernelSrc == "" || initrdSrc == "" {
		return fmt.Errorf("cannot locate kernel/initrd for image %s", info.Image)
	}
	if err := cloneFile(kernelSrc, filepath.Join(tmpDir, "kernel")); err != nil {
		return fmt.Errorf("snapshot kernel: %w", err)
	}
	if err := cloneFile(initrdSrc, filepath.Join(tmpDir, "initrd.cpio")); err != nil {
		return fmt.Errorf("snapshot initrd: %w", err)
	}
	return nil
}

func decodeSnapshotJSON(b []byte, dst *Snapshot) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("unexpected trailing data in snapshot.json")
	}
	return nil
}

func (r *Runtime) loadSnapshotDir(dir, expectName string) (*Snapshot, error) {
	if r.tenantID != "" {
		if _, err := VerifyContainedDir(r.snapshotsDir(), dir); err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT) {
				return nil, fmt.Errorf("%w: %s", ErrNoSnapshot, expectName)
			}
			return nil, fmt.Errorf("snapshot %s: %w", expectName, err)
		}
		if _, err := VerifyContainedFile(r.snapshotsDir(), filepath.Join(dir, "snapshot.json")); err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT) {
				return nil, fmt.Errorf("%w: %s", ErrNoSnapshot, expectName)
			}
			return nil, fmt.Errorf("snapshot %s: %w", expectName, err)
		}
	}
	if err := requireRealDir(dir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrNoSnapshot, expectName)
		}
		return nil, fmt.Errorf("snapshot %s: %w", expectName, err)
	}
	f, err := openNoFollowReadOnly(filepath.Join(dir, "snapshot.json"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrNoSnapshot, expectName)
		}
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("snapshot %s: snapshot.json is not a regular file", expectName)
	}
	b, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return nil, err
	}
	var snap Snapshot
	if err := decodeSnapshotJSON(b, &snap); err != nil {
		return nil, fmt.Errorf("snapshot %s: %w", expectName, err)
	}
	if expectName != "" && snap.Name != expectName {
		return nil, fmt.Errorf("snapshot %s: snapshot.json names %q", expectName, snap.Name)
	}
	if snap.Name != "" && !ValidName(snap.Name) {
		return nil, fmt.Errorf("snapshot %s: invalid name %q", expectName, snap.Name)
	}
	if r.tenantID != "" {
		if got := snap.Labels[TenantLabel]; got != r.tenantID {
			return nil, fmt.Errorf("snapshot %s: tenant label %q does not match runtime tenant %q", expectName, got, r.tenantID)
		}
	}
	if _, err := NormalizeGuestOS(snap.OS); err != nil {
		return nil, fmt.Errorf("snapshot %s: %w", expectName, err)
	}
	if _, err := NormalizeGuestArch(snap.Arch); err != nil {
		return nil, fmt.Errorf("snapshot %s: %w", expectName, err)
	}
	if err := engine.ValidateTargetDescriptor(snap.TargetPinned); err != nil {
		return nil, fmt.Errorf("snapshot %s: %w", expectName, err)
	}
	return &snap, nil
}

// GetSnapshot loads metadata for a named snapshot.
func (r *Runtime) GetSnapshot(name string) (*Snapshot, error) {
	if !ValidName(name) {
		return nil, fmt.Errorf("%w: %s", ErrNoSnapshot, name)
	}
	return r.loadSnapshotDir(r.snapshotDir(name), name)
}

// ListSnapshots returns all named snapshots, newest first.
func (r *Runtime) ListSnapshots() ([]*Snapshot, error) {
	entries, err := os.ReadDir(r.snapshotsDir())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []*Snapshot
	for _, e := range entries {
		if !e.IsDir() || !ValidName(e.Name()) {
			continue
		}
		snap, err := r.loadSnapshotDir(r.snapshotDir(e.Name()), e.Name())
		if err != nil {
			continue
		}
		out = append(out, snap)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out, nil
}

// RemoveSnapshot deletes a named snapshot atomically.
func (r *Runtime) RemoveSnapshot(name string) error {
	if !ValidName(name) {
		return fmt.Errorf("%w: %s", ErrNoSnapshot, name)
	}
	unlock, err := r.lockSnapshots()
	if err != nil {
		return err
	}
	defer unlock()
	dir := r.snapshotDir(name)
	if err := requireRealDir(dir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %s", ErrNoSnapshot, name)
		}
		return fmt.Errorf("refusing to remove %s: %w", name, err)
	}
	if err := requireRegularFile(filepath.Join(dir, "snapshot.json")); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %s", ErrNoSnapshot, name)
		}
		return err
	}
	if filepath.Dir(filepath.Clean(dir)) != filepath.Clean(r.snapshotsDir()) {
		return fmt.Errorf("refusing to remove %s", dir)
	}
	snap, _ := r.loadSnapshotDir(dir, name)
	if snap != nil && snap.DiskFormat == DiskFormatCow3 && snap.DiskArena != "" && snap.DiskSnapID > 0 {
		if arenaDir, aerr := r.cow3ArenaDir(snap.DiskArena); aerr == nil {
			if _, serr := os.Lstat(filepath.Join(arenaDir, cow3HeaderFileName)); serr == nil {
				if _, derr := r.Cow3DeleteWithPrune(context.Background(), snap.Backend, snap.DiskArena, snap.DiskSnapID, true); derr != nil {
					if !strings.Contains(strings.ToLower(derr.Error()), "not found") {
						return fmt.Errorf("delete KIDOCOW3 snapshot %d in arena %s: %w", snap.DiskSnapID, snap.DiskArena, derr)
					}
				}
			}
		}
	}
	tomb := filepath.Join(r.snapshotsDir(), ".rm-"+name+"-"+randomHex(4))
	if err := os.Rename(dir, tomb); err != nil {
		return err
	}
	return os.RemoveAll(tomb)
}

func checkSnapshotBackendPlatform(backend string) error {
	return checkSnapshotPlatform(backend, "")
}

func checkSnapshotPlatform(backend, guestArch string) error {
	return checkSnapshotPlatformForHost(backend, guestArch, stdruntime.GOOS, stdruntime.GOARCH)
}

func checkSnapshotPlatformForHost(backend, guestArch, hostOS, hostArch string) error {
	normArch, err := NormalizeGuestArch(guestArch)
	if err != nil {
		return err
	}
	switch backend {
	case backendVZ:
		if hostOS != "darwin" {
			return errors.New("vz snapshots can only be forked on macOS")
		}
		if normArch != GuestArchARM64 || normArch != hostArch {
			return fmt.Errorf("vz snapshot arch %q does not match host arch %q", normArch, hostArch)
		}
		return nil
	case backendHVF:
		if hostOS != "darwin" {
			return errors.New("hvf snapshots can only be forked on Apple Silicon macOS")
		}
		if normArch != GuestArchARM64 || normArch != hostArch {
			return fmt.Errorf("hvf snapshot arch %q does not match host arch %q", normArch, hostArch)
		}
		return hvfSupportedCheck()
	case backendKVM:
		if hostOS != "linux" {
			return errors.New("kvm snapshots can only be forked on arm64 or amd64 Linux")
		}
		if hostArch != GuestArchARM64 && hostArch != GuestArchAMD64 {
			return fmt.Errorf("kvm snapshots are not supported on %s Linux", hostArch)
		}
		if normArch != hostArch {
			return fmt.Errorf("kvm snapshot arch %q does not match host arch %q", normArch, hostArch)
		}
		return nil
	default:
		return fmt.Errorf("snapshot backend %q cannot be forked", backend)
	}
}

// checkSnapshotTarget enforces sh.kido.target.v1 snapshotPinned compatibility against the
// current host before launching or claiming a VMM process. Legacy snapshots with TargetPinned == nil
// remain backwards-compatible and rely on existing backend/arch checks.
func checkSnapshotTarget(snap *Snapshot) error {
	if snap == nil || snap.TargetPinned == nil {
		return nil
	}
	return checkSnapshotTargetForHost(hostTargetForSnapshot(), snap)
}

func checkSnapshotTargetForHost(hostTarget *engine.TargetDescriptor, snap *Snapshot) error {
	if snap == nil || snap.TargetPinned == nil {
		return nil
	}
	if err := engine.ValidateTargetDescriptor(snap.TargetPinned); err != nil {
		return fmt.Errorf("snapshot targetPinned invalid: %w", err)
	}
	if snap.TargetPinned.Schema != engine.TargetSchemaV1 {
		return fmt.Errorf("unsupported snapshot target schema %q: upgrade kido to restore this snapshot", Sanitize(snap.TargetPinned.Schema))
	}
	if len(snap.TargetPinned.SnapshotPinned) == 0 {
		return errors.New("snapshot targetPinned descriptor has no pinned capabilities")
	}
	if err := engine.MatchSnapshotTarget(hostTarget, snap.TargetPinned.SnapshotPinned); err != nil {
		return fmt.Errorf("snapshot target incompatible with host: %w", err)
	}
	return nil
}

func (r *Runtime) resolveForkSource(ctx context.Context, sourceRef string) (snap *Snapshot, snapDir string, ephemDir string, err error) {
	if s, serr := r.GetSnapshot(sourceRef); serr == nil {
		return s, r.snapshotDir(s.Name), "", nil
	} else if !errors.Is(serr, ErrNoSnapshot) {
		return nil, "", "", serr
	}

	srcInfo, cerr := r.Resolve(sourceRef)
	if cerr != nil {
		if errors.Is(cerr, ErrNotFound) {
			return nil, "", "", fmt.Errorf("no such snapshot or container: %s", sourceRef)
		}
		return nil, "", "", cerr
	}
	if err := r.checkForkable(srcInfo); err != nil {
		return nil, "", "", err
	}
	if err := os.MkdirAll(r.snapshotsDir(), 0o700); err != nil {
		return nil, "", "", err
	}
	ephemDir, err = os.MkdirTemp(r.snapshotsDir(), ".ephem-*")
	if err != nil {
		return nil, "", "", err
	}
	if err := os.Chmod(ephemDir, 0o700); err != nil {
		os.RemoveAll(ephemDir)
		return nil, "", "", err
	}
	snap, err = r.createSnapshotToDir(ctx, srcInfo.ID, "", ephemDir, SnapshotOptions{}, nil)
	if err != nil {
		os.RemoveAll(ephemDir)
		return nil, "", "", err
	}
	return snap, ephemDir, ephemDir, nil
}

// Fork creates and immediately resumes a new isolated container from either an existing snapshot
// name or a running container reference.
func (r *Runtime) Fork(ctx context.Context, sourceRef string, opts ForkOptions) (*engine.Container, error) {
	if opts.TenantID != "" {
		if r.tenantID != "" {
			if opts.TenantID != r.tenantID {
				return nil, fmt.Errorf("fork tenant %q does not match runtime tenant %q", opts.TenantID, r.tenantID)
			}
		} else {
			scoped, err := r.ForTenant(opts.TenantID)
			if err != nil {
				return nil, err
			}
			return scoped.Fork(ctx, sourceRef, opts)
		}
	}
	if sourceRef == "" {
		return nil, errors.New("fork source must not be empty")
	}
	if opts.Name != "" && !ValidName(opts.Name) {
		return nil, fmt.Errorf("invalid container name %q: must match %s", opts.Name, nameRE)
	}
	if _, err := resolvePorts(opts.Ports); err != nil {
		return nil, err
	}
	if _, err := NormalizeNetEgress(opts.NetEgress); err != nil {
		return nil, err
	}
	if _, err := NormalizeNetEgress(opts.EnvNetEgress); err != nil {
		return nil, err
	}
	if _, _, _, _, _, err := ResolveCow3DiskSettings("", opts.Isolation, opts.DiskMode, opts.DiskPreset, opts.DiskConf, opts.DiskOpts, opts.AutoRemove); err != nil {
		return nil, err
	}
	if _, err := ParseByteSize(opts.DiskRAMBudget, DefaultDiskRAMBudgetBytes); err != nil {
		return nil, fmt.Errorf("--disk-ram-budget: %w", err)
	}
	if _, err := ParseByteSize(opts.DiskQuota, DefaultDiskQuotaBytes); err != nil {
		return nil, fmt.Errorf("--disk-quota: %w", err)
	}

	snap, snapDir, ephemDir, err := r.resolveForkSource(ctx, sourceRef)
	if err != nil {
		return nil, err
	}
	if ephemDir != "" {
		defer func() {
			if snap != nil && snap.DiskFormat == DiskFormatCow3 && snap.DiskSnapID > 0 {
				r.cleanupCow3ContainerTip(context.Background(), snap.Backend, snap.DiskArena, snap.DiskSnapID)
			}
			os.RemoveAll(ephemDir)
		}()
	}
	return r.forkFromSnapshot(ctx, snap, snapDir, ephemDir != "", opts)
}

// ForkMany creates count isolated containers concurrently from a snapshot or running container.
// When sourceRef is a running container, one ephemeral snapshot is captured once and shared across
// all count forks. If any fork fails, partial containers are cleaned up cleanly.
func (r *Runtime) ForkMany(ctx context.Context, sourceRef string, count int, opts ForkManyOptions) ([]*engine.Container, error) {
	if opts.TenantID != "" {
		if r.tenantID != "" {
			if opts.TenantID != r.tenantID {
				return nil, fmt.Errorf("fork tenant %q does not match runtime tenant %q", opts.TenantID, r.tenantID)
			}
		} else {
			scoped, err := r.ForTenant(opts.TenantID)
			if err != nil {
				return nil, err
			}
			return scoped.ForkMany(ctx, sourceRef, count, opts)
		}
	}
	if sourceRef == "" {
		return nil, errors.New("fork source must not be empty")
	}
	if opts.MaxForkCount < 0 {
		return nil, fmt.Errorf("max fork count %d: must be >= 0", opts.MaxForkCount)
	}
	if opts.Workers < 0 {
		return nil, fmt.Errorf("fork workers %d: must be >= 0", opts.Workers)
	}
	limit := MaxSafeForkCount
	if opts.MaxForkCount > 0 && opts.MaxForkCount < limit {
		limit = opts.MaxForkCount
	}
	if count < 1 || count > limit {
		return nil, fmt.Errorf("--count %d: must be between 1 and %d", count, limit)
	}
	if opts.Name != "" && opts.NamePrefix != "" {
		return nil, errors.New("--name cannot be combined with --name-prefix")
	}
	if count == 1 {
		singleOpts := opts.ForkOptions
		if singleOpts.Name == "" && opts.NamePrefix != "" {
			singleOpts.Name = fmt.Sprintf("%s-1", opts.NamePrefix)
		}
		c, err := r.Fork(ctx, sourceRef, singleOpts)
		if err != nil {
			return nil, err
		}
		return []*engine.Container{c}, nil
	}
	if opts.Name != "" {
		return nil, errors.New("--name cannot be combined with --count > 1; use --name-prefix instead")
	}
	if opts.DisplayCapture != "" {
		return nil, errors.New("--display-capture cannot be combined with --count > 1")
	}
	if opts.NamePrefix != "" {
		idx := r.containerIndex()
		for i := 1; i <= count; i++ {
			cand := fmt.Sprintf("%s-%d", opts.NamePrefix, i)
			if !ValidName(cand) {
				return nil, fmt.Errorf("invalid container name %q from --name-prefix %q", cand, opts.NamePrefix)
			}
			if ownerID, dup, cerr := idx.CheckNameAvailable(cand); cerr == nil && dup {
				return nil, fmt.Errorf("container name %q is already in use by container %s", cand, ownerID)
			}
		}
	}
	for _, p := range opts.Ports {
		if p.HostPort > 0 {
			return nil, fmt.Errorf("fixed host port %d cannot be combined with --count > 1; omit host port to allocate ephemeral ports", p.HostPort)
		}
	}
	if _, err := resolvePorts(opts.Ports); err != nil {
		return nil, err
	}
	if _, err := NormalizeNetEgress(opts.NetEgress); err != nil {
		return nil, err
	}
	if _, err := NormalizeNetEgress(opts.EnvNetEgress); err != nil {
		return nil, err
	}
	if _, _, _, _, _, err := ResolveCow3DiskSettings("", opts.Isolation, opts.DiskMode, opts.DiskPreset, opts.DiskConf, opts.DiskOpts, opts.AutoRemove); err != nil {
		return nil, err
	}
	if _, err := ParseByteSize(opts.DiskRAMBudget, DefaultDiskRAMBudgetBytes); err != nil {
		return nil, fmt.Errorf("--disk-ram-budget: %w", err)
	}
	if _, err := ParseByteSize(opts.DiskQuota, DefaultDiskQuotaBytes); err != nil {
		return nil, fmt.Errorf("--disk-quota: %w", err)
	}

	snap, snapDir, ephemDir, err := r.resolveForkSource(ctx, sourceRef)
	if err != nil {
		return nil, err
	}
	if ephemDir != "" {
		defer func() {
			if snap != nil && snap.DiskFormat == DiskFormatCow3 && snap.DiskSnapID > 0 {
				r.cleanupCow3ContainerTip(context.Background(), snap.Backend, snap.DiskArena, snap.DiskSnapID)
			}
			os.RemoveAll(ephemDir)
		}()
	}
	if err := checkSnapshotPlatform(snap.Backend, snap.Arch); err != nil {
		return nil, err
	}
	if err := checkSnapshotTarget(snap); err != nil {
		return nil, err
	}

	ncpu := stdruntime.NumCPU()
	maxW := maxForkWorkersForCPUs(ncpu)
	workers := defaultForkWorkers(ncpu)
	if opts.Workers > 0 {
		workers = min(opts.Workers, maxW)
	}
	if workers > count {
		workers = count
	}
	workerCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var nextIdx atomic.Int64
	results := make([]*engine.Container, count)
	errs := make([]error, count)
	var triggerOnce sync.Once
	var triggerErr error

	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				idx := int(nextIdx.Add(1) - 1)
				if idx >= count {
					return
				}
				if workerCtx.Err() != nil {
					errs[idx] = workerCtx.Err()
					return
				}
				perOpts := opts.ForkOptions
				if opts.NamePrefix != "" {
					perOpts.Name = fmt.Sprintf("%s-%d", opts.NamePrefix, idx+1)
				}
				c, ferr := r.forkFromSnapshot(workerCtx, snap, snapDir, ephemDir != "", perOpts)
				if ferr != nil {
					errs[idx] = ferr
					if ctx.Err() == nil && !errors.Is(ferr, context.Canceled) {
						triggerOnce.Do(func() {
							triggerErr = fmt.Errorf("fork %d/%d: %w", idx+1, count, ferr)
						})
					}
					cancel()
					continue
				}
				results[idx] = c
			}
		}()
	}
	wg.Wait()

	firstErr := triggerErr
	if firstErr == nil {
		for i, ferr := range errs {
			if ferr != nil {
				firstErr = fmt.Errorf("fork %d/%d: %w", i+1, count, ferr)
				break
			}
		}
	}
	if firstErr != nil {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanCancel()
		var cleanWG sync.WaitGroup
		for _, c := range results {
			if c != nil {
				cleanWG.Add(1)
				go func(cid string) {
					defer cleanWG.Done()
					_ = r.Remove(cleanCtx, cid, true)
				}(c.ID)
			}
		}
		cleanWG.Wait()
		return nil, firstErr
	}
	return results, nil
}

// Rollback atomically rewinds containerRef back to snapshotName. It forks a fresh isolated CoW VM
// from snapshotName first (leaving the existing container untouched on any fork error or cancel),
// then atomically swaps out the old container and rebinds its logical name under canonical locking.
func (r *Runtime) Rollback(ctx context.Context, containerRef, snapshotName string, opts RollbackOptions) (*RollbackResult, error) {
	if opts.TenantID != "" {
		if r.tenantID != "" {
			if opts.TenantID != r.tenantID {
				return nil, fmt.Errorf("rollback tenant %q does not match runtime tenant %q", opts.TenantID, r.tenantID)
			}
		} else {
			scoped, err := r.ForTenant(opts.TenantID)
			if err != nil {
				return nil, err
			}
			return scoped.Rollback(ctx, containerRef, snapshotName, opts)
		}
	}
	if containerRef == "" {
		return nil, errors.New("container reference must not be empty")
	}
	if snapshotName == "" {
		return nil, errors.New("snapshot name must not be empty")
	}
	start := time.Now()

	oldInfo, err := r.Resolve(containerRef)
	if err != nil {
		return nil, err
	}
	snap, err := r.GetSnapshot(snapshotName)
	if err != nil {
		return nil, err
	}
	if err := checkSnapshotPlatform(snap.Backend, snap.Arch); err != nil {
		return nil, err
	}
	if err := checkSnapshotTarget(snap); err != nil {
		return nil, err
	}
	if oldInfo.Backend != "" && snap.Backend != "" && oldInfo.Backend != snap.Backend {
		return nil, fmt.Errorf("rollback %s: container backend %q does not match snapshot backend %q", oldInfo.Name, oldInfo.Backend, snap.Backend)
	}
	oldOS, err := NormalizeGuestOS(oldInfo.OS)
	if err != nil {
		return nil, fmt.Errorf("rollback %s: %w", oldInfo.Name, err)
	}
	snapOS, err := NormalizeGuestOS(snap.OS)
	if err != nil {
		return nil, fmt.Errorf("rollback %s: %w", oldInfo.Name, err)
	}
	if oldOS != snapOS {
		return nil, fmt.Errorf("rollback %s: container OS %q does not match snapshot OS %q", oldInfo.Name, oldOS, snapOS)
	}
	oldArch, err := NormalizeGuestArch(oldInfo.Arch)
	if err != nil {
		return nil, fmt.Errorf("rollback %s: %w", oldInfo.Name, err)
	}
	snapArch, err := NormalizeGuestArch(snap.Arch)
	if err != nil {
		return nil, fmt.Errorf("rollback %s: %w", oldInfo.Name, err)
	}
	if oldArch != snapArch {
		return nil, fmt.Errorf("rollback %s: container arch %q does not match snapshot arch %q", oldInfo.Name, oldArch, snapArch)
	}

	var rollbackPorts []engine.PortMapping
	for _, p := range oldInfo.Ports {
		if p.HostPort > 0 {
			return nil, fmt.Errorf("rollback %s: fixed host port %d cannot be preserved during live rollback; remove and recreate container or use ephemeral ports", oldInfo.Name, p.HostPort)
		}
		rollbackPorts = append(rollbackPorts, p)
	}

	diskMode := opts.DiskMode
	if diskMode == "" || diskMode == DiskModeAuto {
		if oldInfo.DiskMode != "" {
			diskMode = oldInfo.DiskMode
		} else {
			diskMode = DiskModeAuto
		}
	}
	isolation := strings.TrimSpace(opts.Isolation)
	if isolation != "" {
		normIso, ierr := NormalizeIsolation(isolation)
		if ierr != nil {
			return nil, fmt.Errorf("rollback %s: %w", oldInfo.Name, ierr)
		}
		if isolationRank(normIso) < isolationRank(oldInfo.Isolation) {
			return nil, fmt.Errorf("rollback %s: cannot downgrade --isolation from %s to %s", oldInfo.Name, oldInfo.Isolation, normIso)
		}
		isolation = normIso
	}
	if isHardenedIsolation(oldInfo.Isolation) {
		isolation = maxIsolation(oldInfo.Isolation, isolation)
	}
	diskPreset := opts.DiskPreset
	if diskPreset == "" {
		diskPreset = oldInfo.DiskPreset
	}
	diskConf := opts.DiskConf
	if diskConf == "" {
		diskConf = oldInfo.DiskConf
	}
	diskOpts := opts.DiskOpts
	if len(diskOpts) == 0 {
		diskOpts = oldInfo.DiskOpts
	}
	ramBudget := opts.DiskRAMBudget
	if ramBudget == "" {
		ramBudget = oldInfo.DiskRAMBudget
	}
	diskQuota := opts.DiskQuota
	if diskQuota == "" {
		diskQuota = oldInfo.DiskQuota
	}

	rbNetwork := oldInfo.Network
	if rbNetwork == "" {
		// Preserve default NAT explicitly so forkFromSnapshot does not inherit a user network from snap.
		rbNetwork = "default"
	}
	explicitNetEgress, err := NormalizeNetEgress(opts.NetEgress)
	if err != nil {
		return nil, fmt.Errorf("rollback %s: %w", oldInfo.Name, err)
	}
	envNetEgress, err := NormalizeNetEgress(opts.EnvNetEgress)
	if err != nil {
		return nil, fmt.Errorf("rollback %s: %w", oldInfo.Name, err)
	}
	// Resolve effective target isolation (including snap.Isolation and --disk-conf/--disk-opt)
	// before deciding whether inherited oldInfo.NetEgress can survive rollback.
	effPresetIn := diskPreset
	if effPresetIn == "" {
		effPresetIn = snap.DiskPreset
	}
	effConfIn := diskConf
	if effConfIn == "" {
		effConfIn = snap.DiskConf
	}
	effOptsIn := diskOpts
	if len(effOptsIn) == 0 {
		effOptsIn = snap.DiskOpts
	}
	_, _, _, _, targetIso, err := ResolveCow3DiskSettings(
		snap.Isolation,
		isolation,
		diskMode,
		effPresetIn,
		effConfIn,
		effOptsIn,
		oldInfo.AutoRemove,
	)
	if err != nil {
		return nil, fmt.Errorf("rollback %s: %w", oldInfo.Name, err)
	}
	rbNetEgress := resolveRollbackNetEgress(oldInfo, targetIso, explicitNetEgress)
	if minIso := r.enforcedMinIsolation(); isHardenedIsolation(minIso) {
		if isolationRank(targetIso) < isolationRank(minIso) || NetEgressMode(rbNetEgress) == egressModeStandard {
			if minIso == IsolationStrict {
				return nil, ErrStrictIsolationRequired
			}
			return nil, ErrTenantIsolationRequired
		}
	}

	rbDisplay := oldInfo.Display
	if opts.Headless {
		rbDisplay = false
	} else if opts.Display {
		rbDisplay = true
	}
	rbCapture := opts.DisplayCapture
	if rbCapture == "" && !opts.Headless {
		rbCapture = oldInfo.DisplayCapture
	}

	// Fork a fresh isolated VM from snapshot first so any error leaves oldInfo untouched.
	forkOpts := ForkOptions{
		Name:             "",
		Ports:            rollbackPorts,
		Network:          rbNetwork,
		NetEgress:        rbNetEgress,
		EnvNetEgress:     envNetEgress,
		AutoRemove:       oldInfo.AutoRemove,
		NoDaemon:         opts.NoDaemon,
		DiskMode:         diskMode,
		DiskPreset:       diskPreset,
		DiskConf:         diskConf,
		DiskOpts:         slices.Clone(diskOpts),
		DiskRAMBudget:    ramBudget,
		DiskQuota:        diskQuota,
		Hugepages:        opts.Hugepages || oldInfo.Hugepages,
		Isolation:        isolation,
		Headless:         opts.Headless,
		Display:          rbDisplay,
		DisplayCapture:   rbCapture,
		hostnameOverride: oldInfo.Name,
	}
	newCtr, err := r.forkFromSnapshot(ctx, snap, r.snapshotDir(snap.Name), false, forkOpts)
	if err != nil {
		return nil, fmt.Errorf("rollback %s to %s: %w", oldInfo.Name, snap.Name, err)
	}

	ctr, err := r.commitRollbackCutover(ctx, oldInfo, newCtr)
	if err != nil {
		return nil, err
	}
	return &RollbackResult{
		Container:  ctr,
		PreviousID: oldInfo.ID,
		Snapshot:   snap.Name,
		Duration:   time.Since(start),
	}, nil
}

// commitRollbackCutover atomically swaps out oldInfo and rebinds newCtr to oldInfo.Name under
// canonical lock order (containers/.lock -> containers/<id>/lock). If ctx was canceled or oldInfo
// disappeared or changed name concurrently, newCtr is cleaned up and oldInfo is left untouched.
func (r *Runtime) commitRollbackCutover(ctx context.Context, oldInfo *Info, newCtr *engine.Container) (*engine.Container, error) {
	if err := ctx.Err(); err != nil {
		_ = r.Remove(context.Background(), newCtr.ID, true)
		return nil, fmt.Errorf("rollback %s canceled before cutover: %w", oldInfo.Name, err)
	}

	unlockAll, err := lock(filepath.Join(r.containersDir(), ".lock"))
	if err != nil {
		_ = r.Remove(context.Background(), newCtr.ID, true)
		return nil, fmt.Errorf("rollback %s: lock containers: %w", oldInfo.Name, err)
	}

	oldDir := r.dir(oldInfo.ID)
	if err := requireRealDir(oldDir); err != nil {
		unlockAll()
		_ = r.Remove(context.Background(), newCtr.ID, true)
		return nil, fmt.Errorf("rollback %s: target container %s no longer exists", oldInfo.Name, oldInfo.ID)
	}

	unlockOld, err := r.lockContainer(oldInfo.ID)
	if err != nil {
		unlockAll()
		_ = r.Remove(context.Background(), newCtr.ID, true)
		return nil, fmt.Errorf("rollback %s: lock container %s: %w", oldInfo.Name, oldInfo.ID, err)
	}

	curOld, err := r.load(oldInfo.ID)
	if err != nil || curOld.Name != oldInfo.Name {
		unlockOld()
		unlockAll()
		_ = r.Remove(context.Background(), newCtr.ID, true)
		if err != nil {
			return nil, fmt.Errorf("rollback %s: target container %s vanished: %w", oldInfo.Name, oldInfo.ID, err)
		}
		return nil, fmt.Errorf("rollback %s: target container %s was renamed concurrently to %q", oldInfo.Name, oldInfo.ID, curOld.Name)
	}

	if curOld.State == engine.StateRunning {
		mount.Collect(ctx, oldDir, r.mountGuest(curOld.ID), os.Stderr)
		if kerr := killQEMU(curOld); kerr != nil {
			unlockOld()
			unlockAll()
			_ = r.Remove(context.Background(), newCtr.ID, true)
			return nil, fmt.Errorf("rollback %s: stop previous container %s: %w", oldInfo.Name, curOld.ID, kerr)
		}
		mount.Apply(oldDir, os.Stderr)
	}

	if filepath.Dir(oldDir) != r.containersDir() || !idRE.MatchString(curOld.ID) {
		unlockOld()
		unlockAll()
		_ = r.Remove(context.Background(), newCtr.ID, true)
		return nil, fmt.Errorf("rollback %s: refusing to remove %s", oldInfo.Name, oldDir)
	}
	tomb := filepath.Join(r.containersDir(), ".rm-"+curOld.ID)
	if err := os.RemoveAll(tomb); err != nil {
		unlockOld()
		unlockAll()
		_ = r.Remove(context.Background(), newCtr.ID, true)
		return nil, fmt.Errorf("rollback %s: clear tombstone: %w", oldInfo.Name, err)
	}
	if err := os.Rename(oldDir, tomb); err != nil {
		unlockOld()
		unlockAll()
		_ = r.Remove(context.Background(), newCtr.ID, true)
		return nil, fmt.Errorf("rollback %s: tombstone previous container %s: %w", oldInfo.Name, curOld.ID, err)
	}
	unlockOld()

	// Rebind newCtr to oldInfo.Name while still holding containers/.lock so no racing caller
	// can claim oldInfo.Name in between. Never destroy newCtr if rebinding fails unexpectedly.
	unlockNew, err := r.lockContainer(newCtr.ID)
	if err != nil {
		_ = os.Rename(tomb, oldDir)
		unlockAll()
		return nil, fmt.Errorf("rollback %s: lock new container %s: %w", oldInfo.Name, newCtr.ID, err)
	}
	newInfo, err := r.load(newCtr.ID)
	if err != nil {
		unlockNew()
		_ = os.Rename(tomb, oldDir)
		unlockAll()
		return nil, fmt.Errorf("rollback %s: load new container %s: %w", oldInfo.Name, newCtr.ID, err)
	}
	if newInfo.Name != oldInfo.Name {
		newInfo.Name = oldInfo.Name
		if serr := r.save(newInfo); serr != nil {
			unlockNew()
			unlockAll()
			_ = os.RemoveAll(tomb)
			return nil, fmt.Errorf("rollback %s: previous container removed; new container %s is running but rebind failed: %w", oldInfo.Name, newCtr.ID, serr)
		}
	}
	ctr := newInfo.container()
	unlockNew()
	unlockAll()
	r.containerIndex().Delete(curOld.ID)
	r.containerIndex().Upsert(newInfo)

	if curOld.DiskFormat == DiskFormatCow3 && curOld.DiskArena != "" {
		if curOld.DiskMode != DiskModeEphemeral {
			tipSnap := readCow3Tip(tomb, curOld.DiskSnapID)
			r.cleanupCow3ContainerTip(context.Background(), curOld.Backend, curOld.DiskArena, tipSnap)
		} else if tipSnap, err := readCow3SnapFile(filepath.Join(tomb, cow3TipFileName)); err == nil && tipSnap > 0 {
			r.cleanupCow3ContainerTip(context.Background(), curOld.Backend, curOld.DiskArena, tipSnap)
		}
	}
	_ = os.RemoveAll(tomb)
	return ctr, nil
}

func (r *Runtime) forkFromSnapshot(ctx context.Context, snap *Snapshot, snapDir string, ephemSnap bool, opts ForkOptions) (*engine.Container, error) {
	if opts.Name != "" && !ValidName(opts.Name) {
		return nil, fmt.Errorf("invalid container name %q: must match %s", opts.Name, nameRE)
	}
	ports, err := resolvePorts(opts.Ports)
	if err != nil {
		return nil, err
	}
	if (opts.DiskPreset != "" || opts.DiskConf != "" || len(opts.DiskOpts) > 0) && !isRustVMMBackend(snap.Backend) {
		return nil, errors.New("--disk-preset/--disk-conf/--disk-opt require the hvf (macOS) or kvm (Linux) backend")
	}
	effPresetIn := opts.DiskPreset
	if effPresetIn == "" {
		effPresetIn = snap.DiskPreset
	}
	effConfIn := opts.DiskConf
	if effConfIn == "" {
		effConfIn = snap.DiskConf
	}
	effOptsIn := opts.DiskOpts
	if len(effOptsIn) == 0 {
		effOptsIn = snap.DiskOpts
	}
	diskMode, effPreset, absDiskConf, cleanDiskOpts, isolation, err := ResolveCow3DiskSettings(
		snap.Isolation,
		opts.Isolation,
		opts.DiskMode,
		effPresetIn,
		effConfIn,
		effOptsIn,
		opts.AutoRemove,
	)
	if err != nil {
		return nil, err
	}
	if _, err := ParseByteSize(opts.DiskRAMBudget, DefaultDiskRAMBudgetBytes); err != nil {
		return nil, fmt.Errorf("--disk-ram-budget: %w", err)
	}
	if _, err := ParseByteSize(opts.DiskQuota, DefaultDiskQuotaBytes); err != nil {
		return nil, fmt.Errorf("--disk-quota: %w", err)
	}

	// Verify backend and pinned host target invariants match the current host.
	if err := checkSnapshotPlatform(snap.Backend, snap.Arch); err != nil {
		return nil, err
	}
	if err := checkSnapshotTarget(snap); err != nil {
		return nil, err
	}

	// Resolve target network: empty inherits source network; "default"/"bridge" selects default NAT.
	targetNet := snap.Network
	switch opts.Network {
	case "":
		// Inherit snap.Network.
	case "default", "bridge":
		targetNet = ""
	case NetworkNone:
		targetNet = NetworkNone
	default:
		targetNet = opts.Network
	}
	if err := checkUnixNetwork(targetNet, snap.Backend); err != nil {
		return nil, err
	}
	if path, ok := UnixNetworkPath(targetNet); ok && r.tenantID != "" {
		if _, cerr := VerifyContainedSocket(filepath.Join(r.StateRoot(), "networks"), path); cerr != nil {
			return nil, fmt.Errorf("--network %s: tenant %q socket containment: %w", targetNet, r.tenantID, cerr)
		}
	}
	if targetNet != "" && targetNet != NetworkNone && !IsUnixNetwork(targetNet) {
		if snap.Backend != backendVZ {
			return nil, fmt.Errorf("--network %s: user networks require the vz backend; the kvm and hvf backends support default, none, and unix:PATH", targetNet)
		}
		n, err := r.GetNetwork(targetNet)
		if err != nil {
			if opts.Network == "" {
				return nil, fmt.Errorf("snapshot network %q no longer exists; pass --network to choose another", targetNet)
			}
			return nil, err
		}
		targetNet = n.Name
	}
	if targetNet != "" && snap.Backend == backendVZ {
		if err := vmnetSupported(); err != nil {
			return nil, fmt.Errorf("--network %s: %w", targetNet, err)
		}
	}
	netEgress, err := ResolveNetEgress(opts.NetEgress, snap.NetEgress, snap.Isolation, isolation, targetNet)
	if err != nil {
		return nil, err
	}
	if netEgress == "" && targetNet != NetworkNone && !IsUnixNetwork(targetNet) && strings.TrimSpace(opts.EnvNetEgress) != "" {
		envNorm, eerr := NormalizeNetEgress(opts.EnvNetEgress)
		if eerr != nil {
			return nil, eerr
		}
		netEgress = envNorm
	}
	if minIso := r.enforcedMinIsolation(); isHardenedIsolation(minIso) {
		if isolationRank(isolation) < isolationRank(minIso) || NetEgressMode(netEgress) == egressModeStandard {
			if minIso == IsolationStrict {
				return nil, ErrStrictIsolationRequired
			}
			return nil, ErrTenantIsolationRequired
		}
	}
	if snap.Backend == backendQEMU {
		if err := CheckQEMUEgressSupported(isolation, targetNet, netEgress); err != nil {
			return nil, err
		}
	} else if err := ValidateNetEgressForBackend(netEgress, snap.Backend); err != nil {
		return nil, err
	}

	labels := maps.Clone(snap.Labels)
	tid := r.tenantID
	if tid == "" {
		tid = strings.TrimSpace(opts.TenantID)
	}
	if tid != "" {
		if labels == nil {
			labels = make(map[string]string, 1)
		}
		labels[TenantLabel] = tid
	}
	info, err := r.allocate(opts.Name, func(info *Info) error {
		info.Image = snap.Image
		info.OS = snap.OS
		info.Arch = snap.Arch
		info.RootUUID = snap.RootUUID
		info.Ports = ports
		info.Network = targetNet
		info.NetEgress = netEgress
		info.CPUs = snap.CPUs
		info.MemoryMB = snap.MemoryMB
		info.GPU = snap.GPU
		info.GPUMemoryMB = snap.GPUMemoryMB
		info.GPUWorker = snap.GPUWorker
		info.GPUMode = snap.GPUMode
		info.GPUMinMetal = snap.GPUMinMetal
		info.GPUMaxMetal = snap.GPUMaxMetal
		info.GPUMinFamily = snap.GPUMinFamily
		info.GPUMaxFamily = snap.GPUMaxFamily
		info.GPUDrainTimeoutMs = cloneInt64Ptr(snap.GPUDrainTimeoutMs)
		if snap.Display {
			info.Display = opts.Display && !opts.Headless
			info.DisplaySize = snap.DisplaySize
			info.DisplayCapture = opts.DisplayCapture
		}
		info.Labels = labels
		info.Backend = snap.Backend
		info.Detached = true
		info.AutoRemove = opts.AutoRemove
		info.DiskMode = diskMode
		info.DiskPreset = effPreset
		info.DiskConf = absDiskConf
		info.DiskOpts = cleanDiskOpts
		info.DiskRAMBudget = opts.DiskRAMBudget
		info.DiskQuota = opts.DiskQuota
		info.Hugepages = opts.Hugepages
		info.Isolation = isolation
		if !ephemSnap && snap.Name != "" && isRustVMMBackend(snap.Backend) {
			if dev, ino, _, ok := regularFileIdentity(filepath.Join(snapDir, "ram.bin")); ok {
				info.ParentSnapshot = snap.Name
				info.ParentRAMDev = dev
				info.ParentRAMIno = ino
			}
		}
		if info.Backend != backendVZ || info.Network == "" {
			return nil
		}
		all, err := r.all()
		if err != nil {
			return err
		}
		return r.vmnetPlace(info, all)
	})
	if err != nil {
		return nil, err
	}

	dstDir := r.dir(info.ID)
	var cow3Cleanup func()
	cleanupOnErr := func() {
		if info.PID > 0 {
			_ = killQEMU(info)
		}
		if cow3Cleanup != nil {
			cow3Cleanup()
			cow3Cleanup = nil
		}
		if idRE.MatchString(info.ID) {
			os.RemoveAll(dstDir)
			r.containerIndex().Delete(info.ID)
		}
	}

	// Prepare root disk:
	// - KIDOCOW3 snapshot: O(1) manifest branch (persistent) or zero-write RO arena + EpochLease (ephemeral),
	//   with unlimited chain depth and strict per-tenant AES-256-XTS arena upgrade when requested.
	// - Legacy Ephemeral KVM mode: zero filesystem disk copy; MemCowDisk layers directly in RAM over RO base.
	// - Legacy Persistent mode: FICLONE reflink or KIDOCOW2 multi-layer overlay.
	if snap.DiskFormat == DiskFormatCow3 && isRustVMMBackend(snap.Backend) {
		var cerr error
		cow3Cleanup, cerr = r.forkCow3FromSnapshot(ctx, info, snap, dstDir, ephemSnap)
		if cerr != nil {
			cleanupOnErr()
			return nil, cerr
		}
	} else if isRustVMMBackend(snap.Backend) && diskMode == DiskModeEphemeral {
		if snap.DiskFormat == "cow" {
			baseSrc := filepath.Join(snapDir, "base.img")
			cowSrc := filepath.Join(snapDir, "disk.cow")
			if err := requireRegularFile(baseSrc); err != nil {
				cleanupOnErr()
				return nil, fmt.Errorf("ephemeral fork base disk: %w", err)
			}
			if err := requireRegularFile(cowSrc); err != nil {
				cleanupOnErr()
				return nil, fmt.Errorf("ephemeral fork parent overlay: %w", err)
			}
			if ephemSnap {
				// Live-container ephemeral fork: ephemDir is removed after Fork returns,
				// so retain hardlinks inside dstDir so base/layers stay accessible for mid-run promote.
				dstBase := filepath.Join(dstDir, "base.img")
				dstLayer := filepath.Join(dstDir, "parent.cow")
				if err := hardlinkOrClone(baseSrc, dstBase); err != nil {
					cleanupOnErr()
					return nil, fmt.Errorf("link ephemeral base disk: %w", err)
				}
				copiedLayers, lerr := copySnapshotDiskLayers(snap.DiskLayers, snapDir, dstDir)
				if lerr != nil {
					cleanupOnErr()
					return nil, fmt.Errorf("link ephemeral parent layers: %w", lerr)
				}
				if err := hardlinkOrClone(cowSrc, dstLayer); err != nil {
					cleanupOnErr()
					return nil, fmt.Errorf("link ephemeral parent layer: %w", err)
				}
				info.DiskBase = dstBase
				absLayers := make([]string, 0, len(copiedLayers)+1)
				for _, rel := range copiedLayers {
					absLayers = append(absLayers, filepath.Join(dstDir, rel))
				}
				info.DiskLayers = append(absLayers, dstLayer)
			} else {
				if len(snap.DiskLayers) > cowMaxChainDepth-1 {
					cleanupOnErr()
					return nil, fmt.Errorf("ephemeral fork parent layer count %d exceeds maximum %d", len(snap.DiskLayers), cowMaxChainDepth-1)
				}
				info.DiskBase = baseSrc
				layers := make([]string, 0, len(snap.DiskLayers)+1)
				for i, rel := range snap.DiskLayers {
					lp, lerr := safeSubpath(snapDir, rel)
					if lerr != nil {
						cleanupOnErr()
						return nil, fmt.Errorf("ephemeral fork parent layer %d: %w", i, lerr)
					}
					if lerr := requireRegularFile(lp); lerr != nil {
						cleanupOnErr()
						return nil, fmt.Errorf("ephemeral fork parent layer %d: %w", i, lerr)
					}
					layers = append(layers, lp)
				}
				info.DiskLayers = append(layers, cowSrc)
			}
		} else {
			rawSrc := filepath.Join(snapDir, "disk.img")
			if err := requireRegularFile(rawSrc); err != nil {
				cleanupOnErr()
				return nil, fmt.Errorf("ephemeral fork raw disk: %w", err)
			}
			if ephemSnap {
				dstBase := filepath.Join(dstDir, "base.img")
				if err := hardlinkOrClone(rawSrc, dstBase); err != nil {
					cleanupOnErr()
					return nil, fmt.Errorf("link ephemeral raw disk: %w", err)
				}
				info.DiskBase = dstBase
			} else {
				info.DiskBase = rawSrc
			}
		}
	} else {
		dstLayers, err := forkDiskFromSnapshot(snap, snapDir, dstDir, info.Isolation)
		if err != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("clone root disk: %w", err)
		}
		info.DiskLayers = dstLayers
	}
	var dstExtras []SnapshotDisk
	if len(snap.ExtraDisks) > 0 {
		extraDir := filepath.Join(dstDir, "extra")
		if err := os.MkdirAll(extraDir, 0o700); err != nil {
			cleanupOnErr()
			return nil, err
		}
		for i, d := range snap.ExtraDisks {
			srcExtra, err := safeSubpath(snapDir, d.File)
			if err != nil {
				cleanupOnErr()
				return nil, fmt.Errorf("clone extra disk %d: %w", i, err)
			}
			if err := requireRegularFile(srcExtra); err != nil {
				cleanupOnErr()
				return nil, fmt.Errorf("clone extra disk %d: %w", i, err)
			}
			rel := filepath.Join("extra", fmt.Sprintf("extra-%d.img", i))
			if err := cloneFile(srcExtra, filepath.Join(dstDir, rel)); err != nil {
				cleanupOnErr()
				return nil, fmt.Errorf("clone extra disk %d: %w", i, err)
			}
			dstExtras = append(dstExtras, SnapshotDisk{File: rel, ReadOnly: d.ReadOnly, SizeBytes: d.SizeBytes})
		}
	}
	info.ExtraDisks = dstExtras

	if snap.Backend == backendVZ {
		// VZ copies pinned agent credentials (0600) before restore.
		if err := copyRegularFile0600(filepath.Join(snapDir, "key"), filepath.Join(dstDir, "key"), ed25519.SeedSize); err != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("copy host key: %w", err)
		}
		if err := copyRegularFile0600(filepath.Join(snapDir, "agent.pub"), filepath.Join(dstDir, "agent.pub"), ed25519.PublicKeySize); err != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("copy agent identity: %w", err)
		}
	}

	switch snap.Backend {
	case backendVZ:
		err = r.vzRestore(ctx, info, snap, snapDir, opts)
	case backendHVF:
		err = r.hvfRestore(ctx, info, snap, snapDir, opts)
	case backendKVM:
		err = r.kvmRestore(ctx, info, snap, snapDir, opts)
	}
	if err != nil {
		cleanupOnErr()
		return nil, err
	}

	loaded, err := r.load(info.ID)
	if err != nil {
		return info.container(), nil
	}
	return loaded.container(), nil
}

func extraDiskVMMArgs(disks []SnapshotDisk) []string {
	var args []string
	for _, d := range disks {
		flag := "--extra-disk"
		if d.ReadOnly {
			flag = "--extra-disk-ro"
		}
		args = append(args, flag, d.File)
	}
	return args
}

// vzRestore launches a restored macOS Virtualization.framework VM with a stateless 1:1 NAT proxy
// so N simultaneous forks keep the frozen guest IP/MAC inside the VM without colliding on vmnet.
func (r *Runtime) vzRestore(ctx context.Context, info *Info, snap *Snapshot, snapDir string, opts ForkOptions) error {
	if err := checkSnapshotPlatform(snap.Backend, snap.Arch); err != nil {
		return err
	}
	if err := checkSnapshotTarget(snap); err != nil {
		return err
	}
	if snap.GuestIP == "" || snap.GuestGW == "" || snap.GuestMAC == "" {
		return errors.New("snapshot is missing guest network parameters (guestIP/guestGW/guestMAC)")
	}
	origMask := snap.GuestMask
	if origMask == "" {
		origMask = "255.255.255.0"
	}
	vmm := VMMPath()
	if vmm == "" {
		return errors.New("the vz backend needs kido-vmm: install it next to kido or in ../libexec/kido (make install does), or set KIDO_VMM")
	}
	dir := r.dir(info.ID)

	if err := copyRegularFile0600(filepath.Join(snapDir, "machine.id"), filepath.Join(dir, "machine.id"), 0); err != nil {
		return fmt.Errorf("copy machine.id: %w", err)
	}
	srcSave := filepath.Join(snapDir, "vm.vzsave")
	if err := requireRegularFile(srcSave); err != nil {
		return fmt.Errorf("clone vm.vzsave: %w", err)
	}
	if err := cloneFile(srcSave, filepath.Join(dir, "vm.vzsave")); err != nil {
		return fmt.Errorf("clone vm.vzsave: %w", err)
	}

	hasGPUCheckpoint := false
	srcMetalState := filepath.Join(snapDir, "metal-state.kmst")
	srcMetalShm := filepath.Join(snapDir, "metal-bar4.shm")
	if snap.GPU {
		if err := requireRegularFile(srcMetalState); err != nil {
			return fmt.Errorf("clone metal-state.kmst: %w", err)
		}
		if err := requireRegularFile(srcMetalShm); err != nil {
			return fmt.Errorf("clone metal-bar4.shm: %w", err)
		}
		if err := cloneFile(srcMetalState, filepath.Join(dir, "metal-state.kmst")); err != nil {
			return fmt.Errorf("clone metal-state.kmst: %w", err)
		}
		if err := cloneFile(srcMetalShm, filepath.Join(dir, "metal-bar4.shm")); err != nil {
			return fmt.Errorf("clone metal-bar4.shm: %w", err)
		}
		hasGPUCheckpoint = true
	} else if err := requireRegularFile(srcMetalState); err == nil {
		if err := requireRegularFile(srcMetalShm); err != nil {
			return fmt.Errorf("clone metal-bar4.shm: %w", err)
		}
		if err := cloneFile(srcMetalState, filepath.Join(dir, "metal-state.kmst")); err != nil {
			return fmt.Errorf("clone metal-state.kmst: %w", err)
		}
		if err := cloneFile(srcMetalShm, filepath.Join(dir, "metal-bar4.shm")); err != nil {
			return fmt.Errorf("clone metal-bar4.shm: %w", err)
		}
		hasGPUCheckpoint = true
	}

	kernelPath := filepath.Join(dir, "kernel")
	initrdPath := filepath.Join(dir, "initrd.cpio")
	srcKernel := filepath.Join(snapDir, "kernel")
	srcInitrd := filepath.Join(snapDir, "initrd.cpio")
	if err := requireRegularFile(srcKernel); err == nil {
		if err := requireRegularFile(srcInitrd); err != nil {
			return fmt.Errorf("clone initrd: %w", err)
		}
		if err := cloneFile(srcKernel, kernelPath); err != nil {
			return fmt.Errorf("clone kernel: %w", err)
		}
		if err := cloneFile(srcInitrd, initrdPath); err != nil {
			return fmt.Errorf("clone initrd: %w", err)
		}
	} else if errors.Is(err, os.ErrNotExist) {
		ref, err := imageref.Parse(info.Image)
		if err != nil {
			return err
		}
		kernelPath, initrdPath = vzBootFiles(ref.Dir(r.Home))
	} else {
		return fmt.Errorf("clone kernel: %w", err)
	}

	var nw *vzNetwork
	var err error
	if info.Network == "" {
		nw, err = r.vzAddress(info.ID)
	} else {
		nw, err = r.vmnetAddress(info)
	}
	if err != nil {
		return err
	}
	var users *os.File
	var netPath string
	if info.Network != "" {
		if users, netPath, err = r.vmnetJoin(ctx, info); err != nil {
			return err
		}
		defer users.Close()
	}

	agentPort, err := freePort("127.0.0.1", "tcp")
	if err != nil {
		return err
	}
	for _, f := range []string{"console.log", "vmm.log"} {
		if err := os.WriteFile(filepath.Join(dir, f), nil, 0o600); err != nil {
			return err
		}
	}
	vlog, err := os.OpenFile(filepath.Join(dir, "vmm.log"), os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer vlog.Close()

	netProxy := fmt.Sprintf("%s:%s:%s:%s:%s", snap.GuestIP, snap.GuestGW, origMask, nw.Guest, nw.Gateway)
	args := []string{
		"--kernel", kernelPath,
		"--initrd", initrdPath,
		"--disk", "disk.img",
		"--restore-state", "vm.vzsave",
		"--machine-id", "machine.id",
		"--control-sock", "control.sock",
		"--cpus", strconv.Itoa(info.CPUs),
		"--memory", strconv.Itoa(info.MemoryMB),
		"--mac", snap.GuestMAC,
		"--net-proxy", netProxy,
		"--console", "console.log",
		"--state-file", "vmm.state",
		"--forward", fmt.Sprintf("tcp:127.0.0.1:%d:%s:%d", agentPort, nw.Guest, proto.DefaultPort),
	}
	for _, p := range info.Ports {
		args = append(args, "--forward", fmt.Sprintf("%s:%s:%d:%s:%d", p.Protocol, p.HostIP, p.HostPort, nw.Guest, p.GuestPort))
	}
	if vzEgress := ResolveVZNetEgress(info); vzEgress != "" {
		args = append(args, "--net-egress", vzEgress)
	}
	if hasGPUCheckpoint {
		gpuImgDir := ""
		if ref, rerr := imageref.Parse(info.Image); rerr == nil {
			gpuImgDir = ref.Dir(r.Home)
		}
		gpuLayout, gerr := ResolveGPUCacheLayout(GPUCacheOptions{
			Home:                 r.Home,
			ContainerDir:         dir,
			ImageDir:             gpuImgDir,
			AllowMissingImageDir: true,
			Isolation:            effectiveVZIsolation(info),
			TenantID:             gpuCacheTenantID(info.Labels),
		})
		if gerr != nil {
			return fmt.Errorf("prepare GPU shader cache: %w", gerr)
		}
		args = append(args,
			"--gpu",
			"--gpu-checkpoint", "metal-state.kmst",
			"--gpu-shm", "metal-bar4.shm",
		)
		args = AppendVZGPUCacheArgs(args, gpuLayout)
		if snap.GPUMemoryMB > 0 {
			args = append(args, "--gpu-memory", strconv.Itoa(snap.GPUMemoryMB))
		}
		if snap.GPUMode != "" {
			args = append(args, "--gpu-mode", snap.GPUMode)
		}
		if snap.GPUMinMetal != "" {
			args = append(args, "--gpu-min-metal", snap.GPUMinMetal)
		}
		if snap.GPUMaxMetal != "" {
			args = append(args, "--gpu-max-metal", snap.GPUMaxMetal)
		}
		if snap.GPUMinFamily != "" {
			args = append(args, "--gpu-min-family", snap.GPUMinFamily)
		}
		if snap.GPUMaxFamily != "" {
			args = append(args, "--gpu-max-family", snap.GPUMaxFamily)
		}
		if snap.GPUDrainTimeoutMs != nil {
			args = append(args, "--gpu-drain-timeout", strconv.FormatInt(*snap.GPUDrainTimeoutMs, 10))
		}
		if snap.Display || opts.Headless || opts.Display {
			if opts.Display && !opts.Headless {
				args = append(args, "--display")
				title := snap.DisplayTitle
				if title == "" {
					title = fmt.Sprintf("Kido Metal Display (%s)", info.Name)
				}
				args = append(args, "--display-title", title)
			} else {
				args = append(args, "--display-headless")
			}
			if snap.DisplaySize != "" {
				args = append(args, "--display-size", snap.DisplaySize)
			}
			if opts.DisplayCapture != "" {
				capPath := opts.DisplayCapture
				if abs, err := filepath.Abs(capPath); err == nil {
					capPath = abs
				}
				args = append(args, "--display-capture", capPath)
			}
		}
	}
	args = append(args, extraDiskVMMArgs(info.ExtraDisks)...)
	var extra []*os.File
	if users != nil {
		args = append(args, "--network", netPath)
		extra = append(extra, users)
	}

	cmd := exec.Command(vmm, args...)
	cmd.Dir = dir
	cmd.Stdout = vlog
	cmd.Stderr = vlog
	cmd.ExtraFiles = extra
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %s: %w", vmm, err)
	}
	exited := make(chan struct{})
	go func() {
		cmd.Wait()
		close(exited)
	}()

	// Preserve in-guest IP/GW/Mask/MAC so nested snapshots of this fork know the guest's frozen address.
	info.PID = cmd.Process.Pid
	info.PIDStart = procStart(info.PID)
	info.AgentPort = agentPort
	info.GuestIP = snap.GuestIP
	info.GuestGW = snap.GuestGW
	info.GuestMask = origMask
	info.GuestMAC = snap.GuestMAC
	info.StartedAt = time.Now().UTC()
	info.FinishedAt = time.Time{}
	info.ExitCode = nil
	info.Error = ""
	info.Stopping = false
	killChild := func() {
		cmd.Process.Kill()
		select {
		case <-exited:
		case <-time.After(5 * time.Second):
		}
		info.PID = 0
	}
	if err := os.WriteFile(filepath.Join(dir, "agent.port"), []byte(strconv.Itoa(agentPort)), 0o600); err != nil {
		killChild()
		return err
	}
	if err := r.save(info); err != nil {
		killChild()
		return err
	}

	forkHostname := info.Name
	if opts.hostnameOverride != "" {
		forkHostname = opts.hostnameOverride
	}
	err = r.waitAgentForkUnique(ctx, info.ID, snapDir, agentPort, forkUniqueParams{
		Hostname: forkHostname,
		GuestIP:  info.GuestIP,
		GuestMAC: info.GuestMAC,
	}, nil, exited, forkReadyTimeout)
	if errors.Is(err, errForkInitUnsupported) && !IsLinuxGuest(info.OS) {
		// Backward compatibility for legacy Darwin snapshots whose kido-agent predates OpForkInit.
		err = r.waitAgentPinned(ctx, info.ID, agentPort, exited, forkReadyTimeout)
	}
	if err == nil {
		os.Remove(filepath.Join(dir, "vm.vzsave"))
		if hasGPUCheckpoint {
			os.Remove(filepath.Join(dir, "metal-state.kmst"))
		}
		return nil
	}
	killChild()
	if ctx.Err() != nil {
		return fmt.Errorf("fork interrupted: %w", ctx.Err())
	}
	return vzFailure(vmm, dir, err.Error())
}
