package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	goruntime "runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// DiskFormatCow3 identifies a KIDOCOW3 arena-backed volume.
	DiskFormatCow3 = "cow3"

	// DiskPresetBalanced is the default 4 KiB KIDOCOW3 preset (64 MiB segments).
	DiskPresetBalanced = "balanced"
	// DiskPresetLargeBlob is the 4 KiB KIDOCOW3 preset tuned with 256 MiB segments and 4 MiB read coalescing.
	DiskPresetLargeBlob = "large-blob"
	// DiskPresetEphemeral routes --disk-mode=auto to ephemeral RAM+spill overlay.
	DiskPresetEphemeral = "ephemeral"

	cow3HeaderFileName = "header.kc3"
	cow3BaseFileName   = "base.img"
	cow3KeyFileName    = "master.key"
	cow3TipFileName    = "cow3.tip"
	cow3SnapFileName   = "cow3.snap"
	cow3MaxDiskOpts    = 64
	cow3MaxConfBytes   = 256 << 10
	cow3CommandTimeout = 120 * time.Second
)

var cow3ArenaIDRE = regexp.MustCompile(`^(std|tenant|strict)-[0-9a-f]{12,32}$`)

// Cow3InitResult is the JSON payload returned by `kido-vmm cow3 init --json`.
type Cow3InitResult struct {
	ArenaDir        string `json:"arena_dir"`
	ArenaUUID       string `json:"arena_uuid"`
	Format          string `json:"format"`
	Version         uint32 `json:"version"`
	Profile         string `json:"profile"`
	Isolation       string `json:"isolation"`
	Encrypted       bool   `json:"encrypted"`
	BlockBytes      uint32 `json:"block_bytes"`
	SubclusterBits  uint8  `json:"subcluster_bits"`
	SegmentMaxBytes uint64 `json:"segment_max_bytes"`
	DiskBytes       uint64 `json:"disk_bytes"`
	BaseSHA256      string `json:"base_sha256"`
	BaseSparseHash  bool   `json:"base_sparse_hash"`
}

// Cow3BranchResult is the JSON payload returned by `kido-vmm cow3 branch --json`.
type Cow3BranchResult struct {
	SnapID   uint64 `json:"snap_id"`
	ParentID uint64 `json:"parent_id"`
	Epoch    uint64 `json:"epoch"`
}

// Cow3DeleteResult is the JSON payload returned by `kido-vmm cow3 delete --json`.
type Cow3DeleteResult struct {
	DeletedSnapID uint64 `json:"deleted_snap_id"`
	Epoch         uint64 `json:"epoch"`
	SnapshotCount int    `json:"snapshot_count"`
	Pruned        bool   `json:"pruned"`
}

// Cow3SnapSummary describes one live snapshot inside a KIDOCOW3 arena.
type Cow3SnapSummary struct {
	SnapID            uint64 `json:"snap_id"`
	ParentID          uint64 `json:"parent_id"`
	Epoch             uint64 `json:"epoch"`
	DeltaBytesWritten uint64 `json:"delta_bytes_written"`
	MerkleRoot        string `json:"merkle_root"`
}

// Cow3InspectResult is the JSON payload returned by `kido-vmm cow3 inspect --json`.
type Cow3InspectResult struct {
	ArenaID             string            `json:"arena_id,omitempty"`
	ArenaDir            string            `json:"arena_dir"`
	ArenaUUID           string            `json:"arena_uuid"`
	Format              string            `json:"format"`
	Version             uint32            `json:"version"`
	Profile             string            `json:"profile"`
	Isolation           string            `json:"isolation"`
	Encrypted           bool              `json:"encrypted"`
	DedupOffline        bool              `json:"dedup_offline"`
	BlockBytes          uint32            `json:"block_bytes"`
	SubclusterBits      uint8             `json:"subcluster_bits"`
	SegmentMaxBytes     uint64            `json:"segment_max_bytes"`
	DiskBytes           uint64            `json:"disk_bytes"`
	BaseSHA256          string            `json:"base_sha256"`
	BaseSparseHash      bool              `json:"base_sparse_hash"`
	Epoch               uint64            `json:"epoch"`
	LatestSnapID        uint64            `json:"latest_snap_id"`
	SnapshotCount       int               `json:"snapshot_count"`
	Snapshots           []Cow3SnapSummary `json:"snapshots"`
	SegmentCount        int               `json:"segment_count"`
	SegmentBytes        uint64            `json:"segment_bytes"`
	AllocatedBytes      uint64            `json:"allocated_bytes"`
	QuarantinedSegments int               `json:"quarantined_segments"`
	ManifestBytes       uint64            `json:"manifest_bytes"`
	ActiveLeases        int               `json:"active_leases"`
	FdLruCap            int               `json:"fd_lru_cap"`
	ReadCoalesceBytes   int               `json:"read_coalesce_bytes"`
	RadixCacheEntries   int               `json:"radix_cache_entries"`
	GcLiveRatioPct      uint8             `json:"gc_live_ratio_pct"`
	GcGeometricRatio    uint32            `json:"gc_geometric_ratio"`
	GcGraceEpochs       uint64            `json:"gc_grace_epochs"`
}

// Cow3GCResult is the JSON payload returned by `kido-vmm cow3 gc --json`.
type Cow3GCResult struct {
	ArenaID                 string `json:"arena_id,omitempty"`
	ArenaDir                string `json:"arena_dir"`
	LiveSnaps               int    `json:"live_snaps"`
	VisitedRadixNodes       uint64 `json:"visited_radix_nodes"`
	LiveDataBytes           uint64 `json:"live_data_bytes"`
	LiveMetaBytes           uint64 `json:"live_meta_bytes"`
	DeadSegmentsQuarantined int    `json:"dead_segments_quarantined"`
	SegmentsCompacted       int    `json:"segments_compacted"`
	SegmentsUnlinked        int    `json:"segments_unlinked"`
	BytesReclaimed          uint64 `json:"bytes_reclaimed"`
	DedupExtentsSaved       uint64 `json:"dedup_extents_saved"`
	DedupBytesSaved         uint64 `json:"dedup_bytes_saved"`
	SegmentBytesBefore      uint64 `json:"segment_bytes_before"`
	SegmentBytesAfter       uint64 `json:"segment_bytes_after"`
}

// Cow3CompactResult is the JSON payload returned by `kido-vmm cow3 compact --json`.
type Cow3CompactResult struct {
	ArenaID                 string `json:"arena_id,omitempty"`
	ArenaDir                string `json:"arena_dir"`
	LiveSnaps               int    `json:"live_snaps"`
	VisitedRadixNodes       uint64 `json:"visited_radix_nodes"`
	LiveDataBytes           uint64 `json:"live_data_bytes"`
	LiveMetaBytes           uint64 `json:"live_meta_bytes"`
	DeadSegmentsQuarantined int    `json:"dead_segments_quarantined"`
	SegmentsCompacted       int    `json:"segments_compacted"`
	SegmentsUnlinked        int    `json:"segments_unlinked"`
	BytesReclaimed          uint64 `json:"bytes_reclaimed"`
	DedupExtentsSaved       uint64 `json:"dedup_extents_saved"`
	DedupBytesSaved         uint64 `json:"dedup_bytes_saved"`
	SegmentBytesBefore      uint64 `json:"segment_bytes_before"`
	SegmentBytesAfter       uint64 `json:"segment_bytes_after"`
	ManifestBytesBefore     uint64 `json:"manifest_bytes_before"`
	ManifestBytesAfter      uint64 `json:"manifest_bytes_after"`
}

// Cow3FlattenResult is the JSON payload returned by `kido-vmm cow3 flatten --json`.
type Cow3FlattenResult struct {
	SnapID       uint64 `json:"snap_id"`
	DiskBytes    uint64 `json:"disk_bytes"`
	WrittenBytes uint64 `json:"written_bytes"`
	Out          string `json:"out"`
}

// Cow3Target identifies a resolved KIDOCOW3 arena for inspect/gc/compact operations.
type Cow3Target struct {
	ArenaID    string
	ArenaDir   string
	BasePath   string
	KeyFile    string
	SourceKind string // "arena", "container", "snapshot", or "path"
	SourceName string
}

// NormalizeDiskPreset validates a --disk-preset / --disk-profile value.
func NormalizeDiskPreset(preset string) (string, error) {
	p := strings.TrimSpace(preset)
	if p == "" {
		return "", nil
	}
	switch strings.ToLower(p) {
	case DiskPresetBalanced:
		return DiskPresetBalanced, nil
	case DiskPresetLargeBlob, "large_blob":
		return DiskPresetLargeBlob, nil
	case DiskPresetEphemeral:
		return DiskPresetEphemeral, nil
	default:
		return "", fmt.Errorf("invalid --disk-preset %q (expected balanced, large-blob, or ephemeral)", preset)
	}
}

// NormalizeDiskConf validates an optional --disk-conf path and returns its clean absolute path.
func NormalizeDiskConf(path string) (string, error) {
	p := strings.TrimSpace(path)
	if p == "" {
		return "", nil
	}
	if strings.ContainsAny(p, "\r\n\x00") {
		return "", errors.New("--disk-conf path contains invalid control characters")
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", fmt.Errorf("--disk-conf %q: %w", path, err)
	}
	if err := requireRegularFile(abs); err != nil {
		return "", fmt.Errorf("--disk-conf %q: %w", path, err)
	}
	return abs, nil
}

func stripCow3ConfComment(line string) string {
	inSingle := false
	inDouble := false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case '#':
			if !inSingle && !inDouble {
				return line[:i]
			}
		}
	}
	return line
}

func unquoteCow3ConfValue(raw string) (string, error) {
	if len(raw) >= 2 && ((raw[0] == '\'' && raw[len(raw)-1] == '\'') || (raw[0] == '"' && raw[len(raw)-1] == '"')) {
		return raw[1 : len(raw)-1], nil
	}
	if len(raw) > 0 && (raw[0] == '\'' || raw[0] == '"') {
		return "", fmt.Errorf("unterminated quote in value %q", raw)
	}
	return raw, nil
}

// ValidateDiskOpts validates repeatable --disk-opt KEY=VAL arguments (including comma-separated
// lists matching Rust Cow3Config::apply_disk_opt) and normalizes them into individual KEY=VAL items.
func ValidateDiskOpts(opts []string) ([]string, error) {
	if len(opts) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(opts))
	for _, raw := range opts {
		if strings.ContainsAny(raw, "\r\n\x00") {
			return nil, errors.New("--disk-opt value contains invalid control characters")
		}
		parts := strings.Split(raw, ",")
		added := 0
		for _, part := range parts {
			trimmed := strings.TrimSpace(part)
			if trimmed == "" {
				continue
			}
			k, v, ok := strings.Cut(trimmed, "=")
			k = strings.TrimSpace(k)
			v = strings.TrimSpace(v)
			if !ok || k == "" || v == "" {
				return nil, fmt.Errorf("invalid --disk-opt %q (expected KEY=VAL)", trimmed)
			}
			unquoted, uerr := unquoteCow3ConfValue(v)
			if uerr != nil {
				return nil, fmt.Errorf("invalid --disk-opt %q: %w", trimmed, uerr)
			}
			if strings.TrimSpace(unquoted) == "" {
				return nil, fmt.Errorf("invalid --disk-opt %q (empty value)", trimmed)
			}
			if len(out) >= cow3MaxDiskOpts {
				return nil, fmt.Errorf("--disk-opt count exceeds maximum %d", cow3MaxDiskOpts)
			}
			out = append(out, k+"="+unquoted)
			added++
		}
		if added == 0 {
			return nil, fmt.Errorf("invalid --disk-opt %q (expected KEY=VAL)", raw)
		}
	}
	return out, nil
}

func scanCow3ConfHints(confPath string) (preset string, iso string, err error) {
	if confPath == "" {
		return "", "", nil
	}
	f, err := openNoFollowReadOnly(confPath)
	if err != nil {
		return "", "", fmt.Errorf("open --disk-conf %q: %w", confPath, err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", "", err
	}
	if !st.Mode().IsRegular() {
		return "", "", fmt.Errorf("--disk-conf %q is not a regular file", confPath)
	}
	if st.Size() > cow3MaxConfBytes {
		return "", "", fmt.Errorf("--disk-conf %q exceeds maximum size (%d bytes)", confPath, cow3MaxConfBytes)
	}
	raw, err := io.ReadAll(io.LimitReader(f, cow3MaxConfBytes+1))
	if err != nil {
		return "", "", fmt.Errorf("read --disk-conf %q: %w", confPath, err)
	}
	if len(raw) > cow3MaxConfBytes {
		return "", "", fmt.Errorf("--disk-conf %q exceeds maximum size (%d bytes)", confPath, cow3MaxConfBytes)
	}
	for lineNo, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(stripCow3ConfComment(line))
		if trimmed == "" {
			continue
		}
		k, v, ok := strings.Cut(trimmed, "=")
		if !ok {
			return "", "", fmt.Errorf("--disk-conf %q line %d: expected key = value", confPath, lineNo+1)
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val, uerr := unquoteCow3ConfValue(strings.TrimSpace(v))
		if uerr != nil {
			return "", "", fmt.Errorf("--disk-conf %q line %d: %w", confPath, lineNo+1, uerr)
		}
		switch key {
		case "profile", "preset":
			p, perr := NormalizeDiskPreset(val)
			if perr != nil {
				return "", "", fmt.Errorf("--disk-conf %q line %d: %w", confPath, lineNo+1, perr)
			}
			preset = p
		case "isolation":
			norm, ierr := NormalizeIsolation(strings.ToLower(val))
			if ierr != nil {
				return "", "", fmt.Errorf("--disk-conf %q line %d: %w", confPath, lineNo+1, ierr)
			}
			if iso != "" && isolationRank(norm) < isolationRank(iso) {
				return "", "", fmt.Errorf("--disk-conf %q line %d: cannot downgrade isolation from %s to %s", confPath, lineNo+1, iso, norm)
			}
			iso = norm
		}
	}
	return preset, iso, nil
}

// ResolveCow3DiskSettings validates and resolves effective (diskMode, preset, absConf, opts, isolation)
// matching the Rust resolve_cow3_cli_patch precedence and monotonic isolation invariant.
func ResolveCow3DiskSettings(baseIso, requestedIso, diskMode, diskPreset, diskConf string, diskOpts []string, autoRemove bool) (effMode, effPreset, absConf string, cleanOpts []string, effIso string, err error) {
	if baseIso != "" {
		baseIso, err = NormalizeIsolation(baseIso)
		if err != nil {
			return "", "", "", nil, "", err
		}
	}
	if requestedIso != "" {
		requestedIso, err = NormalizeIsolation(requestedIso)
		if err != nil {
			return "", "", "", nil, "", err
		}
		if baseIso != "" && isolationRank(requestedIso) < isolationRank(baseIso) {
			return "", "", "", nil, "", fmt.Errorf("cannot downgrade --isolation from %s to %s", baseIso, requestedIso)
		}
	}
	effIso = baseIso
	if effIso == "" {
		effIso = IsolationStandard
	}
	if requestedIso != "" {
		effIso = maxIsolation(effIso, requestedIso)
	}

	normPreset, err := NormalizeDiskPreset(diskPreset)
	if err != nil {
		return "", "", "", nil, "", err
	}
	absConf, err = NormalizeDiskConf(diskConf)
	if err != nil {
		return "", "", "", nil, "", err
	}
	cleanOpts, err = ValidateDiskOpts(diskOpts)
	if err != nil {
		return "", "", "", nil, "", err
	}

	confPreset, confIso, err := scanCow3ConfHints(absConf)
	if err != nil {
		return "", "", "", nil, "", err
	}
	if confIso != "" {
		if isolationRank(confIso) < isolationRank(effIso) {
			return "", "", "", nil, "", fmt.Errorf("--disk-conf cannot downgrade isolation from %s to %s", effIso, confIso)
		}
		effIso = maxIsolation(effIso, confIso)
	}
	effPreset = confPreset
	if normPreset != "" {
		effPreset = normPreset
	}

	for _, opt := range cleanOpts {
		k, v, _ := strings.Cut(opt, "=")
		switch strings.ToLower(k) {
		case "profile", "preset":
			p, perr := NormalizeDiskPreset(v)
			if perr != nil {
				return "", "", "", nil, "", perr
			}
			effPreset = p
		case "isolation":
			norm, ierr := NormalizeIsolation(strings.ToLower(v))
			if ierr != nil {
				return "", "", "", nil, "", ierr
			}
			if isolationRank(norm) < isolationRank(effIso) {
				return "", "", "", nil, "", fmt.Errorf("--disk-opt cannot downgrade isolation from %s to %s", effIso, norm)
			}
			effIso = maxIsolation(effIso, norm)
		}
	}

	normMode, err := NormalizeDiskMode(diskMode)
	if err != nil {
		return "", "", "", nil, "", err
	}
	if normMode == DiskModeAuto && effPreset == DiskPresetEphemeral {
		effMode = DiskModeEphemeral
	} else {
		effMode, err = ResolveDiskMode(normMode, autoRemove)
		if err != nil {
			return "", "", "", nil, "", err
		}
	}
	return effMode, effPreset, absConf, cleanOpts, effIso, nil
}

func (r *Runtime) arenasDir() string {
	return filepath.Join(r.StateRoot(), "arenas")
}

func validCow3ArenaID(id string) bool {
	return cow3ArenaIDRE.MatchString(id)
}

func cow3ArenaIsStrictID(id string) bool {
	return strings.HasPrefix(id, "strict-")
}

func cow3ArenaIsEncryptedID(id string) bool {
	return strings.HasPrefix(id, "strict-") || strings.HasPrefix(id, "tenant-")
}

func (r *Runtime) cow3ArenaDir(arenaID string) (string, error) {
	if !validCow3ArenaID(arenaID) {
		return "", fmt.Errorf("invalid KIDOCOW3 arena ID %q", arenaID)
	}
	dir := filepath.Join(r.arenasDir(), arenaID)
	if filepath.Dir(filepath.Clean(dir)) != filepath.Clean(r.arenasDir()) {
		return "", fmt.Errorf("invalid KIDOCOW3 arena path %q", arenaID)
	}
	if r.tenantID != "" {
		if _, err := VerifyContainedPathOrParent(r.arenasDir(), dir); err != nil {
			return "", fmt.Errorf("invalid KIDOCOW3 arena path %q: %w", arenaID, err)
		}
	}
	return dir, nil
}

func cow3ArenaKeyFile(arenaDir string, arenaID string) (string, error) {
	keyPath := filepath.Join(arenaDir, cow3KeyFileName)
	st, err := os.Lstat(keyPath)
	if err == nil {
		if !st.Mode().IsRegular() {
			return "", fmt.Errorf("KIDOCOW3 key file %s is not a regular file", keyPath)
		}
		return keyPath, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if cow3ArenaIsEncryptedID(arenaID) {
		return "", fmt.Errorf("encrypted KIDOCOW3 arena %s is missing %s", arenaID, cow3KeyFileName)
	}
	return "", nil
}

func readCow3SnapFile(path string) (uint64, error) {
	f, err := openNoFollowReadOnly(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	if !st.Mode().IsRegular() {
		return 0, fmt.Errorf("%s is not a regular file", path)
	}
	raw, err := io.ReadAll(io.LimitReader(f, 64))
	if err != nil {
		return 0, err
	}
	s := strings.TrimSpace(string(raw))
	s = strings.TrimPrefix(s, "snap_id=")
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse KIDOCOW3 snap_id in %s: %w", path, err)
	}
	return v, nil
}

func readCow3Tip(dir string, fallback uint64) uint64 {
	if v, err := readCow3SnapFile(filepath.Join(dir, cow3TipFileName)); err == nil && v > 0 {
		return v
	}
	return fallback
}

func writeCow3Tip(dir string, snapID uint64) error {
	return writeFileAtomic(filepath.Join(dir, cow3TipFileName), []byte(strconv.FormatUint(snapID, 10)+"\n"))
}

// cow3VMMBinary locates the Rust VMM binary exposing the `cow3` subcommand.
// On macOS, VMMPath() is the Objective-C VZ wrapper, so HVFVMMPath() is used instead.
func (r *Runtime) cow3VMMBinary(backend string) string {
	if r.vmmPath != "" {
		if st, err := os.Stat(r.vmmPath); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0 {
			return r.vmmPath
		}
	}
	switch backend {
	case backendHVF:
		return HVFVMMPath()
	case backendKVM:
		return VMMPath()
	default:
		if goruntime.GOOS == "darwin" {
			return HVFVMMPath()
		}
		return VMMPath()
	}
}

func (r *Runtime) runCow3Cmd(ctx context.Context, backend string, args ...string) ([]byte, error) {
	vmm := r.cow3VMMBinary(backend)
	if vmm == "" {
		if goruntime.GOOS == "darwin" {
			return nil, errors.New("KIDOCOW3 operations require kido-vmm-hvf (install next to kido, in ../libexec/kido, or set KIDO_VMM_HVF)")
		}
		return nil, errors.New("KIDOCOW3 operations require kido-vmm (install next to kido, in ../libexec/kido, or set KIDO_VMM)")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		runCtx, cancel = context.WithTimeout(ctx, cow3CommandTimeout)
		defer cancel()
	}
	fullArgs := make([]string, 0, len(args)+1)
	fullArgs = append(fullArgs, "cow3")
	fullArgs = append(fullArgs, args...)
	cmd := exec.CommandContext(runCtx, vmm, fullArgs...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if msg != "" {
			return nil, fmt.Errorf("kido-vmm cow3 %s: %s", args[0], Sanitize(msg))
		}
		return nil, fmt.Errorf("kido-vmm cow3 %s: %w", args[0], err)
	}
	return bytes.TrimSpace(stdout.Bytes()), nil
}

// removeArenaDirSecure best-effort zeroizes any regular 32-byte strict master.key inside
// arenaDir without following symlinks before removing arenaDir.
func removeArenaDirSecure(arenaDir string) {
	if arenaDir == "" {
		return
	}
	keyPath := filepath.Join(arenaDir, cow3KeyFileName)
	if fd, err := unix.Open(keyPath, unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0); err == nil {
		f := os.NewFile(uintptr(fd), keyPath)
		if st, serr := f.Stat(); serr == nil && st.Mode().IsRegular() && st.Size() == 32 {
			var zeros [32]byte
			_, _ = f.WriteAt(zeros[:], 0)
			_ = f.Sync()
		}
		_ = f.Close()
	}
	_ = os.RemoveAll(arenaDir)
}

// Cow3InitArena creates a new KIDOCOW3 arena under $KIDO_HOME/arenas/ backed by backing.
// When isolation is "strict", a per-arena 0600 AES-256-XTS master key is generated inside the arena.
func (r *Runtime) Cow3InitArena(ctx context.Context, backend, backing, isolation, preset, conf string, opts []string) (string, *Cow3InitResult, error) {
	if err := requireRegularFile(backing); err != nil {
		return "", nil, fmt.Errorf("KIDOCOW3 base disk: %w", err)
	}
	if err := os.MkdirAll(r.arenasDir(), 0o700); err != nil {
		return "", nil, fmt.Errorf("create arenas dir: %w", err)
	}
	iso, err := NormalizeIsolation(isolation)
	if err != nil {
		return "", nil, err
	}
	prefix := "std-"
	switch iso {
	case IsolationStrict:
		prefix = "strict-"
	case IsolationTenant:
		prefix = "tenant-"
	}
	var arenaID, arenaDir string
	for range 8 {
		cand := prefix + randomHex(6)
		dir := filepath.Join(r.arenasDir(), cand)
		if err := os.Mkdir(dir, 0o700); err == nil {
			arenaID, arenaDir = cand, dir
			break
		} else if !errors.Is(err, os.ErrExist) {
			return "", nil, fmt.Errorf("create arena dir: %w", err)
		}
	}
	if arenaID == "" {
		return "", nil, errors.New("failed to allocate unique KIDOCOW3 arena ID")
	}
	cleanup := func() {
		removeArenaDirSecure(arenaDir)
	}

	basePath := filepath.Join(arenaDir, cow3BaseFileName)
	if err := hardlinkOrClone(backing, basePath); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("stage KIDOCOW3 base disk: %w", err)
	}

	args := []string{
		"init",
		"--arena", arenaDir,
		"--base", basePath,
		"--isolation", iso,
		"--json",
	}
	if preset != "" {
		args = append(args, "--disk-preset", preset)
	}
	if conf != "" {
		args = append(args, "--disk-conf", conf)
	}
	for _, opt := range opts {
		args = append(args, "--disk-opt", opt)
	}
	if isHardenedIsolation(iso) {
		args = append(args, "--gen-key-file", filepath.Join(arenaDir, cow3KeyFileName))
	}

	raw, err := r.runCow3Cmd(ctx, backend, args...)
	if err != nil {
		cleanup()
		return "", nil, err
	}
	var res Cow3InitResult
	if err := json.Unmarshal(raw, &res); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("decode cow3 init output: %w", err)
	}
	return arenaID, &res, nil
}

// Cow3Branch creates an O(1) child snapshot in arenaID descending from parentSnapID.
func (r *Runtime) Cow3Branch(ctx context.Context, backend, arenaID string, parentSnapID uint64) (uint64, error) {
	arenaDir, err := r.cow3ArenaDir(arenaID)
	if err != nil {
		return 0, err
	}
	keyFile, err := cow3ArenaKeyFile(arenaDir, arenaID)
	if err != nil {
		return 0, err
	}
	args := []string{
		"branch",
		"--arena", arenaDir,
		"--parent", strconv.FormatUint(parentSnapID, 10),
		"--json",
	}
	if keyFile != "" {
		args = append(args, "--key-file", keyFile)
	}
	raw, err := r.runCow3Cmd(ctx, backend, args...)
	if err != nil {
		return 0, err
	}
	var res Cow3BranchResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return 0, fmt.Errorf("decode cow3 branch output: %w", err)
	}
	if res.SnapID == 0 {
		return 0, errors.New("cow3 branch returned invalid snap_id 0")
	}
	return res.SnapID, nil
}

// Cow3Delete deletes a single snapshot ID in O(1) without affecting children or siblings.
func (r *Runtime) Cow3Delete(ctx context.Context, backend, arenaID string, snapID uint64) error {
	_, err := r.Cow3DeleteWithPrune(ctx, backend, arenaID, snapID, false)
	return err
}

// Cow3DeleteWithPrune deletes snapID in O(1), and when pruneIfEmpty is true atomically
// zeroizes any local strict master key and removes the arena directory if zero snapshots
// and zero active VM leases remain.
func (r *Runtime) Cow3DeleteWithPrune(ctx context.Context, backend, arenaID string, snapID uint64, pruneIfEmpty bool) (bool, error) {
	if snapID == 0 {
		return false, nil
	}
	arenaDir, err := r.cow3ArenaDir(arenaID)
	if err != nil {
		return false, err
	}
	keyFile, err := cow3ArenaKeyFile(arenaDir, arenaID)
	if err != nil {
		return false, err
	}
	args := []string{
		"delete",
		"--arena", arenaDir,
		"--snap-id", strconv.FormatUint(snapID, 10),
		"--json",
	}
	if pruneIfEmpty {
		args = append(args, "--prune-if-empty")
	}
	if keyFile != "" {
		args = append(args, "--key-file", keyFile)
	}
	raw, err := r.runCow3Cmd(ctx, backend, args...)
	if err != nil {
		return false, err
	}
	var res Cow3DeleteResult
	if err := json.Unmarshal(raw, &res); err == nil && res.Pruned {
		if filepath.Dir(filepath.Clean(arenaDir)) == filepath.Clean(r.arenasDir()) {
			_ = os.RemoveAll(arenaDir)
		}
		return true, nil
	}
	return false, nil
}

// Cow3Flatten materializes snapID in arenaID into a standalone raw disk image at outPath.
func (r *Runtime) Cow3Flatten(ctx context.Context, backend, arenaID string, snapID uint64, outPath string) (*Cow3FlattenResult, error) {
	arenaDir, err := r.cow3ArenaDir(arenaID)
	if err != nil {
		return nil, err
	}
	basePath := filepath.Join(arenaDir, cow3BaseFileName)
	if err := requireRegularFile(basePath); err != nil {
		return nil, fmt.Errorf("KIDOCOW3 arena %s base.img: %w", arenaID, err)
	}
	keyFile, err := cow3ArenaKeyFile(arenaDir, arenaID)
	if err != nil {
		return nil, err
	}
	args := []string{
		"flatten",
		"--arena", arenaDir,
		"--base", basePath,
		"--snap-id", strconv.FormatUint(snapID, 10),
		"--out", outPath,
		"--json",
	}
	if keyFile != "" {
		args = append(args, "--key-file", keyFile)
	}
	raw, err := r.runCow3Cmd(ctx, backend, args...)
	if err != nil {
		return nil, err
	}
	var res Cow3FlattenResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, fmt.Errorf("decode cow3 flatten output: %w", err)
	}
	return &res, nil
}

// Cow3InspectTarget inspects a resolved KIDOCOW3 arena target.
func (r *Runtime) Cow3InspectTarget(ctx context.Context, target Cow3Target, verifyBase bool) (*Cow3InspectResult, error) {
	args := []string{"inspect", "--arena", target.ArenaDir, "--json"}
	if verifyBase {
		if target.BasePath == "" {
			return nil, fmt.Errorf("KIDOCOW3 arena %s is missing base.img for --verify", target.ArenaID)
		}
		args = append(args, "--base", target.BasePath)
	}
	if target.KeyFile != "" {
		args = append(args, "--key-file", target.KeyFile)
	}
	raw, err := r.runCow3Cmd(ctx, "", args...)
	if err != nil {
		return nil, err
	}
	var res Cow3InspectResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, fmt.Errorf("decode cow3 inspect output: %w", err)
	}
	res.ArenaID = target.ArenaID
	return &res, nil
}

// Cow3GCTarget runs garbage collection on a resolved KIDOCOW3 arena target.
func (r *Runtime) Cow3GCTarget(ctx context.Context, target Cow3Target, graceEpochs *uint64, conf string, opts []string) (*Cow3GCResult, error) {
	absConf, err := NormalizeDiskConf(conf)
	if err != nil {
		return nil, err
	}
	cleanOpts, err := ValidateDiskOpts(opts)
	if err != nil {
		return nil, err
	}
	args := []string{"gc", "--arena", target.ArenaDir, "--json"}
	if target.KeyFile != "" {
		args = append(args, "--key-file", target.KeyFile)
	}
	if graceEpochs != nil {
		args = append(args, "--grace-epochs", strconv.FormatUint(*graceEpochs, 10))
	}
	if absConf != "" {
		args = append(args, "--disk-conf", absConf)
	}
	for _, opt := range cleanOpts {
		args = append(args, "--disk-opt", opt)
	}
	raw, err := r.runCow3Cmd(ctx, "", args...)
	if err != nil {
		return nil, err
	}
	var res Cow3GCResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, fmt.Errorf("decode cow3 gc output: %w", err)
	}
	res.ArenaID = target.ArenaID
	return &res, nil
}

// Cow3CompactTarget runs compaction + GC (and optional offline dedup) on a KIDOCOW3 arena target.
func (r *Runtime) Cow3CompactTarget(ctx context.Context, target Cow3Target, liveRatio *uint8, graceEpochs *uint64, dedup bool, conf string, opts []string) (*Cow3CompactResult, error) {
	absConf, err := NormalizeDiskConf(conf)
	if err != nil {
		return nil, err
	}
	cleanOpts, err := ValidateDiskOpts(opts)
	if err != nil {
		return nil, err
	}
	args := []string{"compact", "--arena", target.ArenaDir, "--json"}
	if target.KeyFile != "" {
		args = append(args, "--key-file", target.KeyFile)
	}
	if liveRatio != nil {
		args = append(args, "--live-ratio", strconv.FormatUint(uint64(*liveRatio), 10))
	}
	if graceEpochs != nil {
		args = append(args, "--grace-epochs", strconv.FormatUint(*graceEpochs, 10))
	}
	if dedup {
		args = append(args, "--dedup")
	}
	if absConf != "" {
		args = append(args, "--disk-conf", absConf)
	}
	for _, opt := range cleanOpts {
		args = append(args, "--disk-opt", opt)
	}
	raw, err := r.runCow3Cmd(ctx, "", args...)
	if err != nil {
		return nil, err
	}
	var res Cow3CompactResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, fmt.Errorf("decode cow3 compact output: %w", err)
	}
	res.ArenaID = target.ArenaID
	return &res, nil
}

func (r *Runtime) makeCow3TargetForArena(arenaID, kind, name string) (Cow3Target, error) {
	arenaDir, err := r.cow3ArenaDir(arenaID)
	if err != nil {
		return Cow3Target{}, err
	}
	if err := requireRegularFile(filepath.Join(arenaDir, cow3HeaderFileName)); err != nil {
		return Cow3Target{}, fmt.Errorf("KIDOCOW3 arena %s: %w", arenaID, err)
	}
	keyFile, err := cow3ArenaKeyFile(arenaDir, arenaID)
	if err != nil {
		return Cow3Target{}, err
	}
	basePath := filepath.Join(arenaDir, cow3BaseFileName)
	if err := requireRegularFile(basePath); err != nil {
		basePath = ""
	}
	return Cow3Target{
		ArenaID:    arenaID,
		ArenaDir:   arenaDir,
		BasePath:   basePath,
		KeyFile:    keyFile,
		SourceKind: kind,
		SourceName: name,
	}, nil
}

// ResolveCow3Target resolves an arena ID, container reference, snapshot name, or explicit arena directory path.
func (r *Runtime) ResolveCow3Target(ref string) (Cow3Target, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return Cow3Target{}, errors.New("target arena, container, or snapshot is required")
	}
	if validCow3ArenaID(ref) {
		if t, err := r.makeCow3TargetForArena(ref, "arena", ref); err == nil {
			return t, nil
		}
	}
	if info, err := r.Resolve(ref); err == nil {
		if info.DiskFormat != DiskFormatCow3 || info.DiskArena == "" {
			fmtName := info.DiskFormat
			if fmtName == "" {
				fmtName = "raw/cow2"
			}
			return Cow3Target{}, fmt.Errorf("container %s uses disk format %q, not KIDOCOW3", info.Name, fmtName)
		}
		return r.makeCow3TargetForArena(info.DiskArena, "container", info.Name)
	}
	if snap, err := r.GetSnapshot(ref); err == nil {
		if snap.DiskFormat != DiskFormatCow3 || snap.DiskArena == "" {
			return Cow3Target{}, fmt.Errorf("snapshot %s uses disk format %q, not KIDOCOW3", snap.Name, snap.DiskFormat)
		}
		return r.makeCow3TargetForArena(snap.DiskArena, "snapshot", snap.Name)
	}
	if abs, err := filepath.Abs(ref); err == nil {
		if err := requireRealDir(abs); err == nil {
			if err := requireRegularFile(filepath.Join(abs, cow3HeaderFileName)); err == nil {
				keyFile, kerr := cow3ArenaKeyFile(abs, filepath.Base(abs))
				if kerr != nil {
					return Cow3Target{}, kerr
				}
				basePath := filepath.Join(abs, cow3BaseFileName)
				if requireRegularFile(basePath) != nil {
					basePath = ""
				}
				return Cow3Target{
					ArenaID:    filepath.Base(abs),
					ArenaDir:   abs,
					BasePath:   basePath,
					KeyFile:    keyFile,
					SourceKind: "path",
					SourceName: abs,
				}, nil
			}
		}
	}
	return Cow3Target{}, fmt.Errorf("no such KIDOCOW3 container, snapshot, or arena: %s", ref)
}

// ListCow3Targets enumerates all KIDOCOW3 arenas under $KIDO_HOME/arenas/.
func (r *Runtime) ListCow3Targets() ([]Cow3Target, error) {
	entries, err := os.ReadDir(r.arenasDir())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Cow3Target
	for _, e := range entries {
		if !e.IsDir() || !validCow3ArenaID(e.Name()) {
			continue
		}
		t, err := r.makeCow3TargetForArena(e.Name(), "arena", e.Name())
		if err != nil {
			continue
		}
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ArenaID < out[j].ArenaID })
	return out, nil
}

// prepareCow3ContainerDisk initializes a KIDOCOW3 arena + exclusive container tip for a persistent
// Rust VMM container. Returns handled=true when KIDOCOW3 was initialized, or handled=false when
// the caller should continue with ephemeral or legacy disk setup.
func (r *Runtime) prepareCow3ContainerDisk(info *Info, backing string) (bool, error) {
	effMode, _, absConf, cleanOpts, effIso, err := ResolveCow3DiskSettings(
		"",
		info.Isolation,
		info.DiskMode,
		info.DiskPreset,
		info.DiskConf,
		info.DiskOpts,
		info.AutoRemove,
	)
	if err != nil {
		return false, err
	}
	info.DiskMode = effMode
	info.DiskConf = absConf
	info.DiskOpts = cleanOpts
	info.Isolation = effIso

	if effMode == DiskModeEphemeral {
		return false, nil
	}

	vmm := r.cow3VMMBinary(info.Backend)
	explicitCow3 := info.DiskPreset != "" || info.DiskConf != "" || len(info.DiskOpts) > 0
	if vmm == "" {
		if isHardenedIsolation(info.Isolation) || explicitCow3 {
			return false, fmt.Errorf("persistent KIDOCOW3 / --isolation=%s requires %s binary", info.Isolation, info.Backend)
		}
		return false, nil
	}

	ctx := context.Background()
	arenaID, _, err := r.Cow3InitArena(ctx, info.Backend, backing, info.Isolation, info.DiskPreset, info.DiskConf, info.DiskOpts)
	if err != nil {
		return false, err
	}
	arenaDir, err := r.cow3ArenaDir(arenaID)
	if err != nil {
		return false, err
	}
	tipSnapID, err := r.Cow3Branch(ctx, info.Backend, arenaID, 0)
	if err != nil {
		removeArenaDirSecure(arenaDir)
		return false, err
	}
	if err := writeCow3Tip(r.dir(info.ID), tipSnapID); err != nil {
		removeArenaDirSecure(arenaDir)
		return false, err
	}
	info.DiskFormat = DiskFormatCow3
	info.DiskArena = arenaID
	info.DiskSnapID = tipSnapID
	info.DiskBase = filepath.Join(arenaDir, cow3BaseFileName)
	if err := r.save(info); err != nil {
		removeArenaDirSecure(arenaDir)
		return false, err
	}
	return true, nil
}

// forkCow3FromSnapshot prepares a KIDOCOW3-backed container disk from a KIDOCOW3 snapshot.
// Returns a cleanup closure that releases any newly created branch/arena if VM restore fails.
func (r *Runtime) forkCow3FromSnapshot(ctx context.Context, info *Info, snap *Snapshot, dstDir string, ephemSnap bool) (func(), error) {
	if snap.DiskArena == "" || !validCow3ArenaID(snap.DiskArena) {
		return nil, fmt.Errorf("snapshot %s has invalid KIDOCOW3 arena %q", snap.Name, snap.DiskArena)
	}
	if snap.DiskSnapID == 0 {
		return nil, fmt.Errorf("snapshot %s has invalid KIDOCOW3 snap_id 0", snap.Name)
	}
	srcArenaDir, err := r.cow3ArenaDir(snap.DiskArena)
	if err != nil {
		return nil, err
	}
	srcBase := filepath.Join(srcArenaDir, cow3BaseFileName)
	if err := requireRegularFile(srcBase); err != nil {
		return nil, fmt.Errorf("KIDOCOW3 arena %s base.img: %w", snap.DiskArena, err)
	}
	if _, err := cow3ArenaKeyFile(srcArenaDir, snap.DiskArena); err != nil {
		return nil, err
	}

	// Persistent strict/tenant fork upgrading out of a lower-isolation KIDOCOW3 arena
	// materializes into a fresh per-tenant AES-256-XTS encrypted arena so hardened writes
	// never land in an unencrypted (or weaker) arena.
	needsEncryptedUpgrade := info.DiskMode == DiskModePersistent &&
		((info.Isolation == IsolationStrict && !cow3ArenaIsStrictID(snap.DiskArena)) ||
			(info.Isolation == IsolationTenant && !cow3ArenaIsEncryptedID(snap.DiskArena)))
	if needsEncryptedUpgrade {
		tmpFlatPath := filepath.Join(dstDir, ".cow3-"+info.Isolation+"-base-"+randomHex(8)+".img")
		defer os.Remove(tmpFlatPath)

		if _, err := r.Cow3Flatten(ctx, snap.Backend, snap.DiskArena, snap.DiskSnapID, tmpFlatPath); err != nil {
			return nil, fmt.Errorf("flatten snapshot for %s arena upgrade: %w", info.Isolation, err)
		}
		newArenaID, _, err := r.Cow3InitArena(ctx, snap.Backend, tmpFlatPath, info.Isolation, info.DiskPreset, info.DiskConf, info.DiskOpts)
		if err != nil {
			return nil, fmt.Errorf("init %s KIDOCOW3 arena: %w", info.Isolation, err)
		}
		newArenaDir, err := r.cow3ArenaDir(newArenaID)
		if err != nil {
			return nil, err
		}
		tipSnapID, err := r.Cow3Branch(ctx, snap.Backend, newArenaID, 0)
		if err != nil {
			removeArenaDirSecure(newArenaDir)
			return nil, fmt.Errorf("branch %s KIDOCOW3 arena: %w", info.Isolation, err)
		}
		if err := writeCow3Tip(dstDir, tipSnapID); err != nil {
			removeArenaDirSecure(newArenaDir)
			return nil, err
		}
		info.DiskFormat = DiskFormatCow3
		info.DiskArena = newArenaID
		info.DiskSnapID = tipSnapID
		info.DiskBase = filepath.Join(newArenaDir, cow3BaseFileName)
		return func() {
			removeArenaDirSecure(newArenaDir)
		}, nil
	}

	if info.DiskMode == DiskModePersistent || ephemSnap {
		// Persistent forks always own a dedicated branch tip. Ephemeral forks from a live
		// container (`ephemSnap == true`) also branch an owned snapshot because the temporary
		// source snapshot is deleted as soon as Fork/ForkMany returns; cow3.tip records the
		// owned snap ID for Remove/rollback cleanup while cow3VMMDiskConfig still opens the
		// VM read-only with ephemeral RAM+spill overlay (`tipFile == ""`).
		tipSnapID, err := r.Cow3Branch(ctx, snap.Backend, snap.DiskArena, snap.DiskSnapID)
		if err != nil {
			return nil, fmt.Errorf("branch KIDOCOW3 snapshot %d: %w", snap.DiskSnapID, err)
		}
		if err := writeCow3Tip(dstDir, tipSnapID); err != nil {
			r.cleanupCow3ContainerTip(context.Background(), snap.Backend, snap.DiskArena, tipSnapID)
			return nil, err
		}
		info.DiskFormat = DiskFormatCow3
		info.DiskArena = snap.DiskArena
		info.DiskSnapID = tipSnapID
		info.DiskBase = srcBase
		return func() {
			r.cleanupCow3ContainerTip(context.Background(), snap.Backend, snap.DiskArena, tipSnapID)
		}, nil
	}

	// Ephemeral KIDOCOW3 fork from a named snapshot: zero manifest writes; VMM opens arena
	// read-only with EpochLease.
	info.DiskFormat = DiskFormatCow3
	info.DiskArena = snap.DiskArena
	info.DiskSnapID = snap.DiskSnapID
	info.DiskBase = srcBase
	return func() {}, nil
}

func (r *Runtime) cleanupCow3ContainerTip(ctx context.Context, backend, arenaID string, snapID uint64) {
	if arenaID == "" || snapID == 0 || !validCow3ArenaID(arenaID) {
		return
	}
	if ctx == nil || ctx.Err() != nil {
		ctx = context.Background()
	}
	_, _ = r.Cow3DeleteWithPrune(ctx, backend, arenaID, snapID, true)
}

// promoteEphemeralContainerToCow3 promotes a paused ephemeral Rust-VMM container directly from
// its in-memory MemCowDisk over a raw base image into a fresh KIDOCOW3 arena (with
// KIDOBLK-SPARSE01 base digest and per-tenant AES-256-XTS encryption in tenant/strict modes).
// On success, the live VMM has switched cleanly onto Cow3Disk and info is updated and saved on disk.
func (r *Runtime) promoteEphemeralContainerToCow3(info *Info, srcDir, isolation, preset, conf string, opts []string) error {
	basePath := info.DiskBase
	if basePath == "" {
		basePath = filepath.Join(srcDir, cow3BaseFileName)
	}
	if err := requireRegularFile(basePath); err != nil {
		return fmt.Errorf("ephemeral base disk: %w", err)
	}
	iso, err := NormalizeIsolation(isolation)
	if err != nil {
		return err
	}
	if info.Isolation != "" {
		baseIso, berr := NormalizeIsolation(info.Isolation)
		if berr != nil {
			return berr
		}
		if isolationRank(iso) < isolationRank(baseIso) {
			return fmt.Errorf("cannot downgrade %s ephemeral disk to %s KIDOCOW3 arena", baseIso, iso)
		}
	}
	if err := os.MkdirAll(r.arenasDir(), 0o700); err != nil {
		return fmt.Errorf("create arenas dir: %w", err)
	}
	prefix := "std-"
	switch iso {
	case IsolationStrict:
		prefix = "strict-"
	case IsolationTenant:
		prefix = "tenant-"
	}
	var arenaID, arenaDir string
	for range 8 {
		cand := prefix + randomHex(6)
		dir := filepath.Join(r.arenasDir(), cand)
		if err := os.Mkdir(dir, 0o700); err == nil {
			arenaID, arenaDir = cand, dir
			break
		} else if !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("create arena dir: %w", err)
		}
	}
	if arenaID == "" {
		return errors.New("failed to allocate unique KIDOCOW3 arena ID")
	}
	cleanupArena := func() {
		removeArenaDirSecure(arenaDir)
	}

	arenaBase := filepath.Join(arenaDir, cow3BaseFileName)
	if err := hardlinkOrClone(basePath, arenaBase); err != nil {
		cleanupArena()
		return fmt.Errorf("stage KIDOCOW3 base disk: %w", err)
	}
	tipPath := filepath.Join(srcDir, cow3TipFileName)

	parts := []string{
		"COW3",
		"arena=" + arenaDir,
		"base=" + arenaBase,
		"tip=" + tipPath,
		"isolation=" + iso,
	}
	keyPath := ""
	if isHardenedIsolation(iso) {
		keyPath = filepath.Join(arenaDir, cow3KeyFileName)
		parts = append(parts, "key="+keyPath)
	}
	if preset != "" {
		parts = append(parts, "preset="+preset)
	}
	if conf != "" {
		parts = append(parts, "conf="+conf)
	}
	for _, opt := range opts {
		parts = append(parts, "opt="+opt)
	}
	for _, part := range parts[1:] {
		if strings.ContainsAny(part, "\t\r\n\x00") {
			cleanupArena()
			return errors.New("KIDOCOW3 promotion argument contains invalid control characters")
		}
	}

	if _, err := vmmControl(srcDir, "PROMOTE_DISK "+strings.Join(parts, "\t"), snapshotSaveTimeout); err != nil {
		cleanupArena()
		_ = os.Remove(tipPath)
		return err
	}

	promotedTipID, err := readCow3SnapFile(tipPath)
	if err != nil {
		return fmt.Errorf("read promoted KIDOCOW3 tip: %w", err)
	}
	if promotedTipID == 0 {
		return errors.New("promoted KIDOCOW3 tip returned invalid snap_id 0")
	}
	if keyPath != "" {
		if err := requireRegularFile(keyPath); err != nil {
			return fmt.Errorf("%s KIDOCOW3 key file missing after promotion: %w", iso, err)
		}
	}

	info.DiskFormat = DiskFormatCow3
	info.DiskArena = arenaID
	info.DiskSnapID = promotedTipID
	info.DiskBase = arenaBase
	info.DiskLayers = nil
	info.Isolation = iso
	if err := r.save(info); err != nil {
		return fmt.Errorf("save promoted KIDOCOW3 metadata: %w", err)
	}
	return nil
}

func (r *Runtime) cow3VMMDiskConfig(info *Info, dir string) (arenaDir, basePath string, snapID uint64, tipFile, keyFile string, err error) {
	arenaDir, err = r.cow3ArenaDir(info.DiskArena)
	if err != nil {
		return "", "", 0, "", "", err
	}
	basePath = filepath.Join(arenaDir, cow3BaseFileName)
	if err = requireRegularFile(basePath); err != nil {
		return "", "", 0, "", "", fmt.Errorf("KIDOCOW3 arena %s base.img: %w", info.DiskArena, err)
	}
	keyFile, err = cow3ArenaKeyFile(arenaDir, info.DiskArena)
	if err != nil {
		return "", "", 0, "", "", err
	}
	snapID = info.DiskSnapID
	if info.DiskMode != DiskModeEphemeral {
		snapID = readCow3Tip(dir, info.DiskSnapID)
		tipFile = filepath.Join(dir, cow3TipFileName)
	}
	return arenaDir, basePath, snapID, tipFile, keyFile, nil
}

func (r *Runtime) populateCow3SlotClaim(req *SlotClaimRPC, info *Info, dir string) error {
	req.DiskPreset = info.DiskPreset
	req.DiskConf = info.DiskConf
	req.DiskOpts = slices.Clone(info.DiskOpts)
	if info.DiskFormat != DiskFormatCow3 {
		return nil
	}
	arenaDir, basePath, snapID, tipFile, keyFile, err := r.cow3VMMDiskConfig(info, dir)
	if err != nil {
		return err
	}
	req.DiskBase = basePath
	req.DiskPath = ""
	req.DiskLayers = nil
	req.CowStore = ""
	req.DiskCow3Arena = arenaDir
	req.DiskCow3Snap = snapID
	req.DiskCow3TipFile = tipFile
	req.DiskKeyFile = keyFile
	return nil
}

func appendCow3OptionArgs(args []string, info *Info) []string {
	if info.DiskPreset != "" {
		args = append(args, "--disk-preset", info.DiskPreset)
	}
	if info.DiskConf != "" {
		args = append(args, "--disk-conf", info.DiskConf)
	}
	for _, opt := range info.DiskOpts {
		args = append(args, "--disk-opt", opt)
	}
	return args
}

func (r *Runtime) rustVMMCow3DiskArgs(info *Info, dir string) ([]string, error) {
	arenaDir, basePath, snapID, tipFile, keyFile, err := r.cow3VMMDiskConfig(info, dir)
	if err != nil {
		return nil, err
	}
	mode := info.DiskMode
	if mode == "" {
		mode = DiskModePersistent
	}
	args := []string{
		"--disk-mode", mode,
		"--disk-base", basePath,
		"--disk-cow3-arena", arenaDir,
		"--disk-cow3-snap", strconv.FormatUint(snapID, 10),
	}
	if tipFile != "" {
		args = append(args, "--disk-cow3-tip-file", tipFile)
	}
	if keyFile != "" {
		args = append(args, "--disk-key-file", keyFile)
	}
	if info.DiskRAMBudget != "" {
		args = append(args, "--disk-ram-budget", info.DiskRAMBudget)
	}
	if info.DiskQuota != "" {
		args = append(args, "--disk-quota", info.DiskQuota)
	}
	args = appendCow3OptionArgs(args, info)
	return args, nil
}
