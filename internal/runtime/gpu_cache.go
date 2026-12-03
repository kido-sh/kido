package runtime

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	// GPUCacheBaseArchiveName is the optional read-only pre-baked Metal binary archive
	// directory inside a base image directory (zero tenant secrets).
	GPUCacheBaseArchiveName = "metal-base-archive"

	maxGPUCacheTenantIDLen = 128
)

// GPUCacheOptions configures Metal shader binary-archive directory resolution.
type GPUCacheOptions struct {
	// Home is the Kido runtime root (e.g. ~/.kido).
	Home string
	// ContainerDir is the per-VM container directory (e.g. ~/.kido/containers/<id>).
	ContainerDir string
	// ImageDir is the optional base image directory that may contain a read-only
	// pre-baked Metal binary archive under GPUCacheBaseArchiveName.
	ImageDir string
	// AllowMissingImageDir treats ENOENT on ImageDir as absent (for example when
	// restoring a snapshot whose source image was later removed), while still
	// failing closed on symlinks or permission errors.
	AllowMissingImageDir bool
	// Isolation selects IsolationStandard or IsolationStrict (empty defaults to standard).
	Isolation string
	// TenantID optionally scopes strict writable shader caches to a single tenant
	// so forks 2..N of the same tenant reuse compiled pipelines without cross-tenant sharing.
	// When empty in strict mode, the writable cache is isolated strictly per VM.
	TenantID string
}

// GPUCacheLayout describes the resolved read-only base archive and private writable
// shader cache directory for a VM.
type GPUCacheLayout struct {
	// WritableDir is passed to kido-vmm --gpu-cache-dir (mode 0700).
	WritableDir string
	// BaseArchiveDir is an optional read-only pre-baked archive passed to
	// kido-vmm --gpu-base-archive (empty when the image has no pre-baked archive).
	BaseArchiveDir string
}

// ValidateGPUCacheTenantID verifies that a tenant identifier is safe as a single
// directory component under the strict per-tenant shader cache root.
func ValidateGPUCacheTenantID(tenantID string) error {
	if tenantID == "" || len(tenantID) > maxGPUCacheTenantIDLen {
		return fmt.Errorf("invalid tenant id %q: length must be 1..%d", tenantID, maxGPUCacheTenantIDLen)
	}
	if tenantID == "." || tenantID == ".." || tenantID[0] == '.' {
		return fmt.Errorf("invalid tenant id %q: leading dot is not allowed", tenantID)
	}
	for i := 0; i < len(tenantID); i++ {
		c := tenantID[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.'
		if !ok {
			return fmt.Errorf("invalid tenant id %q: disallowed character %q", tenantID, c)
		}
	}
	return nil
}

// ResolveGPUCacheLayout resolves and prepares the shader cache directory layout
// for a VM, enforcing 0700 permissions on private caches and rejecting symlinks.
//
// Policy:
//   - standard: writable cache at <Home>/cache/metal (+ optional RO base archive).
//   - strict + TenantID: writable cache at <Home>/cache/metal-tenants/<TenantID>
//     (+ optional RO base archive), never shared across distinct tenants.
//   - strict without TenantID: writable cache at <ContainerDir>/metal-cache
//     (+ optional RO base archive), isolated per VM.
func ResolveGPUCacheLayout(opts GPUCacheOptions) (GPUCacheLayout, error) {
	iso, err := NormalizeIsolation(opts.Isolation)
	if err != nil {
		return GPUCacheLayout{}, err
	}
	if opts.Home == "" || !filepath.IsAbs(opts.Home) {
		return GPUCacheLayout{}, fmt.Errorf("gpu cache requires an absolute Home path, got %q", opts.Home)
	}

	baseArchiveDir, baseStat, err := resolveReadOnlyBaseArchive(opts.ImageDir, opts.AllowMissingImageDir)
	if err != nil {
		return GPUCacheLayout{}, err
	}
	var baseStatPtr *syscall.Stat_t
	if baseArchiveDir != "" {
		baseStatPtr = &baseStat
	}

	var writableDir string
	switch iso {
	case IsolationStandard:
		writableDir, _, err = ensurePrivateRealDir(opts.Home, baseStatPtr, "cache", "metal")
		if err != nil {
			return GPUCacheLayout{}, err
		}
	case IsolationTenant, IsolationStrict:
		if opts.TenantID != "" {
			if err := ValidateGPUCacheTenantID(opts.TenantID); err != nil {
				return GPUCacheLayout{}, err
			}
			writableDir, _, err = ensurePrivateRealDir(opts.Home, baseStatPtr, "cache", "metal-tenants", opts.TenantID)
			if err != nil {
				return GPUCacheLayout{}, err
			}
		} else {
			if opts.ContainerDir == "" || !filepath.IsAbs(opts.ContainerDir) {
				return GPUCacheLayout{}, fmt.Errorf("strict per-VM gpu cache requires an absolute ContainerDir, got %q", opts.ContainerDir)
			}
			writableDir, _, err = ensurePrivateRealDir(opts.ContainerDir, baseStatPtr, "metal-cache")
			if err != nil {
				return GPUCacheLayout{}, err
			}
		}
	default:
		return GPUCacheLayout{}, fmt.Errorf("unsupported isolation profile %q", iso)
	}

	return GPUCacheLayout{
		WritableDir:    writableDir,
		BaseArchiveDir: baseArchiveDir,
	}, nil
}

// AppendVZGPUCacheArgs appends kido-vmm shader binary-archive flags for layout.
// Backward compatible: omits --gpu-base-archive when BaseArchiveDir is empty.
func AppendVZGPUCacheArgs(args []string, layout GPUCacheLayout) []string {
	if layout.WritableDir != "" {
		args = append(args, "--gpu-cache-dir", layout.WritableDir)
	}
	if layout.BaseArchiveDir != "" {
		args = append(args, "--gpu-base-archive", layout.BaseArchiveDir)
	}
	return args
}

func openVerifiedRealDir(path string, checkOwner bool, chmod0700 bool, forbidAlias *syscall.Stat_t) (int, syscall.Stat_t, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return -1, syscall.Stat_t{}, fmt.Errorf("refusing symlink at GPU cache path %q", path)
		}
		return -1, syscall.Stat_t{}, err
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		_ = syscall.Close(fd)
		return -1, syscall.Stat_t{}, fmt.Errorf("fstat GPU cache path %q: %w", path, err)
	}
	if uint32(st.Mode)&syscall.S_IFMT != syscall.S_IFDIR {
		_ = syscall.Close(fd)
		return -1, syscall.Stat_t{}, fmt.Errorf("GPU cache path %q is not a directory", path)
	}
	if checkOwner && st.Uid != uint32(os.Geteuid()) {
		_ = syscall.Close(fd)
		return -1, syscall.Stat_t{}, fmt.Errorf("GPU cache directory %q is not owned by current user (uid %d)", path, st.Uid)
	}
	if forbidAlias != nil && st.Dev == forbidAlias.Dev && st.Ino == forbidAlias.Ino {
		_ = syscall.Close(fd)
		return -1, syscall.Stat_t{}, fmt.Errorf("writable GPU cache %q aliases read-only base archive", path)
	}
	if chmod0700 {
		if err := syscall.Fchmod(fd, 0o700); err != nil {
			_ = syscall.Close(fd)
			return -1, syscall.Stat_t{}, fmt.Errorf("fchmod 0700 GPU cache directory %q: %w", path, err)
		}
	}
	return fd, st, nil
}

func verifyRealRegularFile(path string) error {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return fmt.Errorf("refusing symlink GPU base archive file %q", path)
		}
		return fmt.Errorf("open GPU base archive entry %q: %w", path, err)
	}
	defer func() { _ = syscall.Close(fd) }()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return fmt.Errorf("fstat GPU base archive entry %q: %w", path, err)
	}
	if uint32(st.Mode)&syscall.S_IFMT != syscall.S_IFREG {
		return fmt.Errorf("refusing non-regular GPU base archive file %q", path)
	}
	return nil
}

func ensurePrivateRealDir(anchor string, forbidAlias *syscall.Stat_t, relParts ...string) (string, syscall.Stat_t, error) {
	cleanAnchor := filepath.Clean(anchor)
	anchorFD, st, err := openVerifiedRealDir(cleanAnchor, false, false, nil)
	if err != nil {
		return "", syscall.Stat_t{}, fmt.Errorf("invalid GPU cache root %q: %w", cleanAnchor, err)
	}
	_ = syscall.Close(anchorFD)

	cur := cleanAnchor
	for _, part := range relParts {
		if part == "" || part == "." || part == ".." || strings.ContainsAny(part, "/\\") {
			return "", syscall.Stat_t{}, fmt.Errorf("invalid GPU cache directory component %q", part)
		}
		cur = filepath.Join(cur, part)
		if err := os.Mkdir(cur, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return "", syscall.Stat_t{}, fmt.Errorf("create GPU cache directory %q: %w", cur, err)
		}
		fd, curSt, err := openVerifiedRealDir(cur, true, true, forbidAlias)
		if err != nil {
			return "", syscall.Stat_t{}, err
		}
		_ = syscall.Close(fd)
		st = curSt
	}
	return cur, st, nil
}

func resolveReadOnlyBaseArchive(imageDir string, allowMissing bool) (string, syscall.Stat_t, error) {
	if imageDir == "" {
		return "", syscall.Stat_t{}, nil
	}
	cleanImg := filepath.Clean(imageDir)
	if !filepath.IsAbs(cleanImg) {
		return "", syscall.Stat_t{}, fmt.Errorf("GPU base archive ImageDir must be absolute, got %q", imageDir)
	}
	imgFD, _, err := openVerifiedRealDir(cleanImg, false, false, nil)
	if err != nil {
		if allowMissing && (errors.Is(err, syscall.ENOENT) || errors.Is(err, os.ErrNotExist)) {
			return "", syscall.Stat_t{}, nil
		}
		return "", syscall.Stat_t{}, fmt.Errorf("invalid GPU base image dir %q: %w", cleanImg, err)
	}
	_ = syscall.Close(imgFD)

	cand := filepath.Join(cleanImg, GPUCacheBaseArchiveName)
	fd, candSt, err := openVerifiedRealDir(cand, false, false, nil)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) || errors.Is(err, os.ErrNotExist) {
			return "", syscall.Stat_t{}, nil
		}
		return "", syscall.Stat_t{}, err
	}
	f := os.NewFile(uintptr(fd), cand)
	defer func() { _ = f.Close() }()

	entries, err := f.ReadDir(-1)
	if err != nil {
		return "", syscall.Stat_t{}, fmt.Errorf("read GPU base archive %q: %w", cand, err)
	}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".mtla") {
			continue
		}
		if err := verifyRealRegularFile(filepath.Join(cand, entry.Name())); err != nil {
			return "", syscall.Stat_t{}, err
		}
	}
	return cand, candSt, nil
}
