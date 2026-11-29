// Copyright (c) 2026 The kido authors
// SPDX-License-Identifier: Apache-2.0

package upgrade

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"syscall"
)

const (
	vkWorkerName   = "kido-vk-worker"
	maxWorkerBytes = 128 << 20
)

var ErrWorkerAssetNotFound = errors.New("release does not publish a kido-vk-worker binary for this platform")

// IsReleaseVersion reports whether s is a strict X.Y.Z release version.
func IsReleaseVersion(s string) bool {
	_, ok := parseVersion(s)
	return ok
}

type WorkerOptions struct {
	Version string
	BaseURL string
	Key     string
	GOOS    string
	GOARCH  string
	Client  *Options
	Log     io.Writer
}

func vkWorkerAssetName(version, goos, goarch string) string {
	return fmt.Sprintf("%s-%s-%s-%s", vkWorkerName, version, goos, goarch)
}

// WorkersRoot resolves the user-writable root directory for version-pinned
// auto-downloaded Metal worker binaries:
//  1. $KIDO_HOME/workers when KIDO_HOME is set (must be an absolute path).
//  2. $XDG_DATA_HOME/kido/workers when XDG_DATA_HOME is set and absolute.
//  3. $HOME/.local/share/kido/workers as the XDG Base Directory default.
//
// Relative XDG_DATA_HOME values are ignored per the XDG Base Directory
// specification. If no absolute base directory can be resolved, an explicit
// error is returned instead of falling back to a relative path.
func WorkersRoot() (string, error) {
	if raw := strings.TrimSpace(os.Getenv("KIDO_HOME")); raw != "" {
		if strings.ContainsRune(raw, 0) || !filepath.IsAbs(raw) {
			return "", fmt.Errorf("KIDO_HOME %q must be an absolute path", raw)
		}
		return filepath.Join(filepath.Clean(raw), "workers"), nil
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_DATA_HOME")); xdg != "" {
		if !strings.ContainsRune(xdg, 0) && filepath.IsAbs(xdg) {
			return filepath.Join(filepath.Clean(xdg), "kido", "workers"), nil
		}
	}
	home, err := os.UserHomeDir()
	home = strings.TrimSpace(home)
	if err != nil || home == "" || strings.ContainsRune(home, 0) || !filepath.IsAbs(home) {
		return "", errors.New("cannot resolve worker directory: set XDG_DATA_HOME, KIDO_HOME, or HOME to an absolute path")
	}
	return filepath.Join(filepath.Clean(home), ".local", "share", "kido", "workers"), nil
}

// CachedVKWorkerPath returns the path to a version-pinned cached kido-vk-worker
// if version is a valid release X.Y.Z and the binary exists as an executable
// regular file (not a symlink) inside a private user-owned directory.
func CachedVKWorkerPath(version string) string {
	if _, ok := parseVersion(version); !ok {
		return ""
	}
	root, err := WorkersRoot()
	if err != nil {
		return ""
	}
	verDir := filepath.Join(root, version)
	if err := checkPrivateWorkerDir(root, true); err != nil {
		return ""
	}
	if err := checkPrivateWorkerDir(verDir, false); err != nil {
		return ""
	}
	p := filepath.Join(verDir, vkWorkerName)
	fi, err := os.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 {
		return ""
	}
	return p
}

// HasCachedWorkers reports whether this user previously cached any versioned
// kido-vk-worker under WorkersRoot.
func HasCachedWorkers() bool {
	root, err := WorkersRoot()
	if err != nil {
		return false
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if _, ok := parseVersion(e.Name()); !ok {
			continue
		}
		p := filepath.Join(root, e.Name(), vkWorkerName)
		if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() {
			return true
		}
	}
	return false
}

func checkPrivateWorkerDir(dir string, follow bool) error {
	stat := os.Lstat
	if follow {
		stat = os.Stat
	}
	fi, err := stat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%s is owned by uid %d, not by you (uid %d); refusing to use it", dir, st.Uid, os.Geteuid())
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s is writable by group or others (mode %v); fix it with: chmod go-w %s", dir, fi.Mode().Perm(), dir)
	}
	return nil
}

func ensurePrivateWorkerDir(root, version string) (string, error) {
	if _, ok := parseVersion(version); !ok {
		return "", fmt.Errorf("invalid release version %q", version)
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", fmt.Errorf("create worker directory %s: %w", root, err)
	}
	if err := checkPrivateWorkerDir(root, true); err != nil {
		return "", err
	}
	verDir := filepath.Join(root, version)
	if err := os.MkdirAll(verDir, 0o700); err != nil {
		return "", fmt.Errorf("create worker version directory %s: %w", verDir, err)
	}
	if err := checkPrivateWorkerDir(verDir, false); err != nil {
		return "", err
	}
	return verDir, nil
}

func lookupChecksum(sums []byte, filename string) (string, bool, error) {
	sc := bufio.NewScanner(bytes.NewReader(sums))
	var found string
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 2 {
			continue
		}
		file := strings.TrimPrefix(f[1], "*")
		if file != filename {
			continue
		}
		if found != "" {
			return "", false, fmt.Errorf("%s lists %s more than once", sumsName, filename)
		}
		if len(f[0]) != 64 {
			return "", false, fmt.Errorf("%s: bad checksum for %s", sumsName, filename)
		}
		if _, err := hex.DecodeString(f[0]); err != nil {
			return "", false, fmt.Errorf("%s: bad hex checksum for %s", sumsName, filename)
		}
		found = strings.ToLower(f[0])
	}
	if found == "" {
		return "", false, nil
	}
	return found, true, nil
}

// EnsureVKWorker ensures the signed kido-vk-worker binary matching Version is
// installed under WorkersRoot/<Version>/kido-vk-worker, downloading and
// verifying it against SHA256SUMS.sig on demand if missing.
func EnsureVKWorker(ctx context.Context, o WorkerOptions) (string, error) {
	if _, ok := parseVersion(o.Version); !ok {
		return "", fmt.Errorf("kido version %q is not a release version; build kido-vk-worker from source or set --gpu-worker", o.Version)
	}
	goos := o.GOOS
	if goos == "" {
		goos = goruntime.GOOS
	}
	goarch := o.GOARCH
	if goarch == "" {
		goarch = goruntime.GOARCH
	}
	if goos != "linux" || goarch != "arm64" {
		return "", fmt.Errorf("auto-download of kido-vk-worker is only supported on linux/arm64 (got %s/%s)", goos, goarch)
	}

	root, err := WorkersRoot()
	if err != nil {
		return "", err
	}
	verDir, err := ensurePrivateWorkerDir(root, o.Version)
	if err != nil {
		return "", err
	}
	unlock, err := lockBlocking(root)
	if err != nil {
		return "", err
	}
	defer unlock()

	dst := filepath.Join(verDir, vkWorkerName)
	if fi, err := os.Lstat(dst); err == nil {
		if fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0 {
			return dst, nil
		}
		return "", fmt.Errorf("refusing to use non-regular file at %s", dst)
	}

	opts := Options{
		Current: o.Version,
		BaseURL: o.BaseURL,
		Key:     o.Key,
		Log:     o.Log,
	}
	if o.Client != nil {
		opts.Client = o.Client.Client
	}
	if opts.BaseURL == "" {
		opts.BaseURL = DefaultBaseURL
	}
	if !strings.HasPrefix(opts.BaseURL, "https://") {
		return "", fmt.Errorf("%s: only https is allowed", opts.BaseURL)
	}
	keyLine := opts.Key
	if keyLine == "" {
		keyLine = releaseKey
	}
	key, err := parsePublicKey(keyLine)
	if err != nil {
		return "", err
	}
	dirURL := opts.BaseURL + "/download/v" + o.Version
	sums, err := opts.fetch(ctx, dirURL+"/"+sumsName, maxSums)
	if err != nil {
		return "", err
	}
	sig, err := opts.fetch(ctx, dirURL+"/"+sigName, maxSig)
	if err != nil {
		return "", err
	}
	if err := verifySSHSig(key, sums, sig); err != nil {
		return "", fmt.Errorf("%s: %w", sumsName, err)
	}
	return installVKWorkerFromSums(ctx, &opts, root, verDir, o.Version, goos, goarch, sums)
}

func installVKWorkerFromSums(ctx context.Context, opts *Options, root, verDir, version, goos, goarch string, sums []byte) (string, error) {
	asset := vkWorkerAssetName(version, goos, goarch)
	wantSum, ok, err := lookupChecksum(sums, asset)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", ErrWorkerAssetNotFound
	}
	dst := filepath.Join(verDir, vkWorkerName)
	if fi, err := os.Lstat(dst); err == nil && !fi.Mode().IsRegular() {
		return "", fmt.Errorf("refusing to replace non-regular file at %s", dst)
	}
	opts.logf("Downloading %s\n", asset)
	body, err := opts.get(ctx, opts.BaseURL+"/download/v"+version+"/"+asset)
	if err != nil {
		return "", err
	}
	defer body.Close()

	tmp, err := os.CreateTemp(verDir, ".kido-vk-worker-*")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			os.Remove(tmpPath)
		}
	}()

	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(body, maxWorkerBytes+1))
	if err == nil {
		err = tmp.Chmod(0o755)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil && n > maxWorkerBytes {
		err = fmt.Errorf("%s: larger than %d bytes", asset, maxWorkerBytes)
	}
	if err == nil && hex.EncodeToString(h.Sum(nil)) != wantSum {
		err = fmt.Errorf("%s does not match its SHA-256 in %s", asset, sumsName)
	}
	if err != nil {
		return "", err
	}
	if err := rename(tmpPath, dst); err != nil {
		return "", err
	}
	cleanupTmp = false
	opts.logf("Installed verified %s to %s\n", asset, dst)
	pruneOldWorkers(root, version)
	return dst, nil
}

func lockBlocking(dir string) (func(), error) {
	d, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(d.Fd()), syscall.LOCK_EX); err != nil {
		d.Close()
		return nil, err
	}
	return func() { d.Close() }, nil
}

func pruneOldWorkers(root, keepVersion string) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if name == keepVersion {
			continue
		}
		if _, ok := parseVersion(name); !ok {
			continue
		}
		p := filepath.Join(root, name)
		fi, err := os.Lstat(p)
		if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
			continue
		}
		os.RemoveAll(p)
	}
}

// syncCachedWorkerOnUpgrade updates the XDG versioned kido-vk-worker cache
// during `kido upgrade` when this host already uses a cached worker.
func (o *Options) syncCachedWorkerOnUpgrade(ctx context.Context, version, goos, goarch string, sums []byte) {
	if goos != "linux" || goarch != "arm64" {
		return
	}
	if !HasCachedWorkers() {
		return
	}
	root, err := WorkersRoot()
	if err != nil {
		o.logf("warning: skipping kido-vk-worker upgrade: %v\n", err)
		return
	}
	verDir, err := ensurePrivateWorkerDir(root, version)
	if err != nil {
		o.logf("warning: skipping kido-vk-worker upgrade: %v\n", err)
		return
	}
	unlock, err := lockBlocking(root)
	if err != nil {
		o.logf("warning: skipping kido-vk-worker upgrade: %v\n", err)
		return
	}
	defer unlock()
	base := o.BaseURL
	if base == "" {
		base = DefaultBaseURL
	}
	optsCopy := *o
	optsCopy.BaseURL = base
	if _, err := installVKWorkerFromSums(ctx, &optsCopy, root, verDir, version, goos, goarch, sums); err != nil {
		if !errors.Is(err, ErrWorkerAssetNotFound) {
			o.logf("warning: kido-vk-worker %s sync failed (will retry on next --gpu run): %v\n", version, err)
		}
	}
}
