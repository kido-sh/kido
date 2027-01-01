package runtime

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	maxTenantIDLen = 63
	tenantsDirName = "tenants"
	keysDirName    = "keys"
)

// ValidateTenantID enforces a strict lowercase ASCII tenant identifier:
// [a-z0-9][a-z0-9_-]{0,62}. Rejects empty strings, path separators, dots,
// NUL bytes, uppercase letters, whitespace, and identifiers longer than 63 bytes.
func ValidateTenantID(id string) error {
	if len(id) == 0 {
		return errors.New("invalid tenant ID: must not be empty")
	}
	if len(id) > maxTenantIDLen {
		return fmt.Errorf("invalid tenant ID %q: exceeds maximum length %d", id, maxTenantIDLen)
	}
	c0 := id[0]
	if !((c0 >= 'a' && c0 <= 'z') || (c0 >= '0' && c0 <= '9')) {
		return fmt.Errorf("invalid tenant ID %q: must start with lowercase ASCII letter or digit", id)
	}
	for i := 1; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '_' || c == '-'
		if !ok {
			return fmt.Errorf("invalid tenant ID %q: disallowed character %q at offset %d", id, c, i)
		}
	}
	return nil
}

// NewWithTenant opens a Runtime rooted at home. When tenantID is empty, the
// single-user flat layout under home is preserved. When tenantID is non-empty,
// all mutable state (containers, snapshots, arenas, keys, networks, exits) is
// scoped strictly under <home>/tenants/<tenantID>/ while read-only base images
// and kernels remain shared from <home>.
func NewWithTenant(home, tenantID string) (*Runtime, error) {
	rt, err := New(home)
	if err != nil {
		return nil, err
	}
	if tenantID == "" {
		return rt, nil
	}
	return rt.ForTenant(tenantID)
}

// ForTenant returns a tenant-scoped Runtime whose mutable state lives strictly
// under <Home>/tenants/<tenantID>/{containers,snapshots,arenas,keys,networks,exits}.
// A runtime already scoped to a tenant cannot be re-scoped to another tenant.
func (r *Runtime) ForTenant(tenantID string) (*Runtime, error) {
	if err := ValidateTenantID(tenantID); err != nil {
		return nil, err
	}
	if r.tenantID != "" && r.tenantID != tenantID {
		return nil, fmt.Errorf("cannot re-scope tenant runtime from %q to %q", r.tenantID, tenantID)
	}
	tenantsRoot := filepath.Join(r.Home, tenantsDirName)
	if err := os.MkdirAll(tenantsRoot, 0o700); err != nil {
		return nil, fmt.Errorf("create tenants dir: %w", err)
	}
	if err := checkPrivateDir(tenantsRoot, false); err != nil {
		return nil, err
	}
	if _, err := VerifyContainedDir(r.Home, tenantsRoot); err != nil {
		return nil, fmt.Errorf("verify tenants dir: %w", err)
	}

	tenantDir := filepath.Join(tenantsRoot, tenantID)
	if err := os.MkdirAll(tenantDir, 0o700); err != nil {
		return nil, fmt.Errorf("create tenant dir %q: %w", tenantID, err)
	}
	if err := checkPrivateDir(tenantDir, false); err != nil {
		return nil, err
	}
	if _, err := VerifyContainedDir(tenantsRoot, tenantDir); err != nil {
		return nil, fmt.Errorf("verify tenant dir %q: %w", tenantID, err)
	}

	subdirs := []string{"containers", "snapshots", "arenas", keysDirName, "networks", "exits"}
	for _, sub := range subdirs {
		d := filepath.Join(tenantDir, sub)
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, fmt.Errorf("create tenant %s dir: %w", sub, err)
		}
		if err := checkPrivateDir(d, false); err != nil {
			return nil, err
		}
		if _, err := VerifyContainedDir(tenantDir, d); err != nil {
			return nil, fmt.Errorf("verify tenant %s dir: %w", sub, err)
		}
		if sub == "containers" || sub == "snapshots" || sub == "arenas" {
			excludeFromTimeMachine(d)
		}
	}

	scoped := &Runtime{
		Home:                   r.Home,
		QEMU:                   r.QEMU,
		QEMUImg:                r.QEMUImg,
		QEMUErr:                r.QEMUErr,
		Backend:                r.Backend,
		BackendExplicit:        r.BackendExplicit,
		StrictExactID:          r.StrictExactID,
		slotClaimer:            r.slotClaimer,
		vmmPath:                r.vmmPath,
		enforceStrictIsolation: r.enforceStrictIsolation,
		minIsolation:           r.minIsolation,
		cgroup:                 r.cgroup,
		tenantID:               tenantID,
		stateDir:               tenantDir,
	}
	scoped.index.Store(NewContainerIndex(scoped.containersDir()))
	return scoped, nil
}

// TenantID returns the tenant namespace bound to this Runtime, or "" for root/single-user mode.
func (r *Runtime) TenantID() string {
	return r.tenantID
}

// StateRoot returns the directory rooting mutable state for this Runtime:
// <Home>/tenants/<tenantID> in tenant-scoped mode, or <Home> in single-user mode.
func (r *Runtime) StateRoot() string {
	if r.stateDir != "" {
		return r.stateDir
	}
	return r.Home
}

// KeysDir returns the tenant- or runtime-scoped private key directory (<StateRoot>/keys).
func (r *Runtime) KeysDir() string {
	return filepath.Join(r.StateRoot(), keysDirName)
}

func tenantStateDir(home, tenantID string) (string, error) {
	if err := ValidateTenantID(tenantID); err != nil {
		return "", err
	}
	absHome, err := filepath.Abs(home)
	if err != nil {
		return "", err
	}
	return filepath.Join(absHome, tenantsDirName, tenantID), nil
}

func cleanRelativeUnderRoot(rootDir, targetPath string) (cleanRoot, cleanTarget, rel string, err error) {
	if rootDir == "" || targetPath == "" {
		return "", "", "", errors.New("containment check requires non-empty paths")
	}
	if strings.ContainsRune(rootDir, 0) || strings.ContainsRune(targetPath, 0) {
		return "", "", "", errors.New("containment path contains NUL byte")
	}
	if !filepath.IsAbs(rootDir) || !filepath.IsAbs(targetPath) {
		return "", "", "", fmt.Errorf("containment check requires absolute paths (root=%q target=%q)", rootDir, targetPath)
	}
	cleanRoot = filepath.Clean(rootDir)
	cleanTarget = filepath.Clean(targetPath)
	rel, err = filepath.Rel(cleanRoot, cleanTarget)
	if err != nil {
		return "", "", "", fmt.Errorf("path %q escapes root %q: %w", targetPath, cleanRoot, err)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", "", "", fmt.Errorf("path %q escapes root %q", targetPath, cleanRoot)
	}
	return cleanRoot, cleanTarget, rel, nil
}

// VerifyContainedPath verifies that an existing path targetPath resides strictly
// inside rootDir with zero symlink escapes along any intermediate or final component.
func VerifyContainedPath(rootDir, targetPath string) (string, error) {
	cleanRoot, cleanTarget, rel, err := cleanRelativeUnderRoot(rootDir, targetPath)
	if err != nil {
		return "", err
	}
	fd, _, err := openPathBeneathNoSymlinks(cleanRoot, rel)
	if err != nil {
		return "", fmt.Errorf("path %q escapes or is invalid under %q: %w", targetPath, cleanRoot, err)
	}
	_ = syscall.Close(fd)
	if err := verifyEvalSymlinksPrefix(cleanRoot, cleanTarget); err != nil {
		return "", err
	}
	return cleanTarget, nil
}

// VerifyContainedDir verifies that targetDir exists, is a real directory, and
// resides strictly inside rootDir with zero symlink escapes.
func VerifyContainedDir(rootDir, targetDir string) (string, error) {
	cleanRoot, cleanTarget, rel, err := cleanRelativeUnderRoot(rootDir, targetDir)
	if err != nil {
		return "", err
	}
	fd, mode, err := openPathBeneathNoSymlinks(cleanRoot, rel)
	if err != nil {
		return "", fmt.Errorf("directory %q escapes or is invalid under %q: %w", targetDir, cleanRoot, err)
	}
	_ = syscall.Close(fd)
	if mode&syscall.S_IFMT != syscall.S_IFDIR {
		return "", fmt.Errorf("path %q under %q is not a directory", targetDir, cleanRoot)
	}
	if err := verifyEvalSymlinksPrefix(cleanRoot, cleanTarget); err != nil {
		return "", err
	}
	return cleanTarget, nil
}

// VerifyContainedFile verifies that targetFile exists, is a regular file, and
// resides strictly inside rootDir with zero symlink escapes.
func VerifyContainedFile(rootDir, targetFile string) (string, error) {
	cleanRoot, cleanTarget, rel, err := cleanRelativeUnderRoot(rootDir, targetFile)
	if err != nil {
		return "", err
	}
	fd, mode, err := openPathBeneathNoSymlinks(cleanRoot, rel)
	if err != nil {
		return "", fmt.Errorf("file %q escapes or is invalid under %q: %w", targetFile, cleanRoot, err)
	}
	_ = syscall.Close(fd)
	if mode&syscall.S_IFMT != syscall.S_IFREG {
		return "", fmt.Errorf("path %q under %q is not a regular file", targetFile, cleanRoot)
	}
	if err := verifyEvalSymlinksPrefix(cleanRoot, cleanTarget); err != nil {
		return "", err
	}
	return cleanTarget, nil
}

// VerifyContainedSocket verifies that targetSock is an existing Unix domain
// socket strictly inside rootDir, owned by the current effective UID, with zero
// symlink escapes and private (owner-only, non-group/world-writable) directories
// along the entire path from rootDir down to the socket's parent directory.
func VerifyContainedSocket(rootDir, targetSock string) (string, error) {
	cleanRoot, cleanTarget, rel, err := cleanRelativeUnderRoot(rootDir, targetSock)
	if err != nil {
		return "", err
	}
	if rel == "." {
		return "", fmt.Errorf("socket path %q must be inside %q", targetSock, cleanRoot)
	}
	if err := checkPrivateDir(cleanRoot, false); err != nil {
		return "", fmt.Errorf("socket root %q permissions: %w", cleanRoot, err)
	}
	parentRel := filepath.Dir(rel)
	base := filepath.Base(rel)
	if base == "" || base == "." || base == ".." {
		return "", fmt.Errorf("invalid socket name %q in %q", base, targetSock)
	}

	parentFD, parentMode, err := openPathBeneathNoSymlinks(cleanRoot, parentRel)
	if err != nil {
		return "", fmt.Errorf("socket parent %q escapes or is invalid under %q: %w", targetSock, cleanRoot, err)
	}
	defer syscall.Close(parentFD)
	if parentMode&syscall.S_IFMT != syscall.S_IFDIR {
		return "", fmt.Errorf("socket parent of %q under %q is not a directory", targetSock, cleanRoot)
	}
	var parentSt unix.Stat_t
	if err := unix.Fstat(parentFD, &parentSt); err != nil {
		return "", fmt.Errorf("fstat socket parent of %q: %w", targetSock, err)
	}
	if int(parentSt.Uid) != os.Geteuid() || uint32(parentSt.Mode)&0o022 != 0 {
		return "", fmt.Errorf("socket parent of %q must be owned by uid %d and not group/world writable", targetSock, os.Geteuid())
	}

	if parentRel != "." {
		cur := cleanRoot
		for _, part := range strings.Split(parentRel, string(filepath.Separator)) {
			cur = filepath.Join(cur, part)
			if err := checkPrivateDir(cur, false); err != nil {
				return "", fmt.Errorf("socket parent %q permissions: %w", cur, err)
			}
		}
	}

	var st unix.Stat_t
	if err := unix.Fstatat(parentFD, base, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return "", fmt.Errorf("stat socket %q under %q: %w", targetSock, cleanRoot, err)
	}
	if uint32(st.Mode)&syscall.S_IFMT != syscall.S_IFSOCK {
		return "", fmt.Errorf("path %q under %q is not a unix socket", targetSock, cleanRoot)
	}
	if int(st.Uid) != os.Geteuid() {
		return "", fmt.Errorf("socket %q is owned by uid %d, not daemon uid %d", targetSock, st.Uid, os.Geteuid())
	}
	if err := verifyEvalSymlinksPrefix(cleanRoot, filepath.Dir(cleanTarget)); err != nil {
		return "", err
	}
	return cleanTarget, nil
}

// VerifyContainedPathOrParent verifies that targetPath resides strictly inside
// rootDir and has zero symlinks along its existing prefix (allowing the final
// file or non-existent trailing path components to be created later).
func VerifyContainedPathOrParent(rootDir, targetPath string) (string, error) {
	cleanRoot, cleanTarget, rel, err := cleanRelativeUnderRoot(rootDir, targetPath)
	if err != nil {
		return "", err
	}
	if rel == "." {
		return VerifyContainedDir(cleanRoot, cleanTarget)
	}
	if _, err := VerifyContainedDir(cleanRoot, cleanRoot); err != nil {
		return "", err
	}
	parts := strings.Split(rel, string(filepath.Separator))
	existingPrefix := ""
	for i, p := range parts {
		if p == "" || p == "." || p == ".." {
			return "", fmt.Errorf("invalid path component %q in %q", p, targetPath)
		}
		candRel := p
		if existingPrefix != "" {
			candRel = filepath.Join(existingPrefix, p)
		}
		fd, mode, oerr := openPathBeneathNoSymlinks(cleanRoot, candRel)
		if oerr != nil {
			if errors.Is(oerr, syscall.ENOENT) || errors.Is(oerr, os.ErrNotExist) {
				// Remaining tail does not exist yet; ensure no trailing bad components.
				for _, tail := range parts[i+1:] {
					if tail == "" || tail == "." || tail == ".." {
						return "", fmt.Errorf("invalid path component %q in %q", tail, targetPath)
					}
				}
				return cleanTarget, nil
			}
			return "", fmt.Errorf("path %q escapes or is invalid under %q: %w", targetPath, cleanRoot, oerr)
		}
		_ = syscall.Close(fd)
		if i < len(parts)-1 && mode&syscall.S_IFMT != syscall.S_IFDIR {
			return "", fmt.Errorf("intermediate component %q of %q is not a directory", candRel, targetPath)
		}
		existingPrefix = candRel
	}
	if err := verifyEvalSymlinksPrefix(cleanRoot, cleanTarget); err != nil {
		return "", err
	}
	return cleanTarget, nil
}

func verifyEvalSymlinksPrefix(cleanRoot, cleanTarget string) error {
	realRoot, err := filepath.EvalSymlinks(cleanRoot)
	if err != nil {
		return fmt.Errorf("resolve root %q: %w", cleanRoot, err)
	}
	realTarget, err := filepath.EvalSymlinks(cleanTarget)
	if err != nil {
		return fmt.Errorf("resolve target %q: %w", cleanTarget, err)
	}
	realRoot = filepath.Clean(realRoot)
	realTarget = filepath.Clean(realTarget)
	if realTarget == realRoot {
		return nil
	}
	if !strings.HasPrefix(realTarget, realRoot+string(filepath.Separator)) {
		return fmt.Errorf("resolved path %q escapes root %q", realTarget, realRoot)
	}
	return nil
}
