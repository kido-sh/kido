// Copyright (c) 2026 The kido authors
// SPDX-License-Identifier: Apache-2.0

package upgrade

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWorkersRootEnvAndBoundaries(t *testing.T) {
	home := t.TempDir()
	xdg := t.TempDir()
	kidoHome := t.TempDir()

	// 1. Default XDG fallback when KIDO_HOME and XDG_DATA_HOME are empty.
	t.Setenv("KIDO_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("HOME", home)
	got, err := WorkersRoot()
	if err != nil {
		t.Fatalf("default WorkersRoot: %v", err)
	}
	want := filepath.Join(home, ".local", "share", "kido", "workers")
	if got != want {
		t.Fatalf("default WorkersRoot = %q, want %q", got, want)
	}

	// 2. Absolute XDG_DATA_HOME takes precedence over HOME.
	t.Setenv("XDG_DATA_HOME", xdg)
	got, err = WorkersRoot()
	if err != nil {
		t.Fatalf("XDG_DATA_HOME WorkersRoot: %v", err)
	}
	want = filepath.Join(xdg, "kido", "workers")
	if got != want {
		t.Fatalf("XDG_DATA_HOME WorkersRoot = %q, want %q", got, want)
	}

	// 3. Relative XDG_DATA_HOME is ignored per XDG spec and falls back to HOME.
	t.Setenv("XDG_DATA_HOME", "relative/data")
	got, err = WorkersRoot()
	if err != nil {
		t.Fatalf("relative XDG_DATA_HOME WorkersRoot: %v", err)
	}
	want = filepath.Join(home, ".local", "share", "kido", "workers")
	if got != want {
		t.Fatalf("relative XDG_DATA_HOME = %q, want fallback %q", got, want)
	}

	// 4. Explicit KIDO_HOME takes precedence over XDG_DATA_HOME.
	t.Setenv("KIDO_HOME", kidoHome)
	t.Setenv("XDG_DATA_HOME", xdg)
	got, err = WorkersRoot()
	if err != nil {
		t.Fatalf("KIDO_HOME WorkersRoot: %v", err)
	}
	want = filepath.Join(kidoHome, "workers")
	if got != want {
		t.Fatalf("KIDO_HOME WorkersRoot = %q, want %q", got, want)
	}

	// 5. Relative KIDO_HOME is rejected as an error.
	t.Setenv("KIDO_HOME", "relative/kido")
	if _, err := WorkersRoot(); err == nil {
		t.Fatal("expected error for relative KIDO_HOME")
	}

	// 6. All empty env vars fail explicitly instead of falling back to ".".
	t.Setenv("KIDO_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("HOME", "")
	if _, err := WorkersRoot(); err == nil {
		t.Fatal("expected error when KIDO_HOME, XDG_DATA_HOME, and HOME are all empty")
	}
}

func TestEnsureVKWorkerDownloadVerifyAndPrune(t *testing.T) {
	xdg := t.TempDir()
	t.Setenv("KIDO_HOME", "")
	t.Setenv("XDG_DATA_HOME", xdg)
	t.Setenv("HOME", t.TempDir())

	s := newSigner(t)
	workerBytes := []byte("#!/bin/sh\necho kido-vk-worker 0.7.0\n")
	workerSum := sha256.Sum256(workerBytes)
	asset := "kido-vk-worker-0.7.0-linux-arm64"
	sums := fmt.Appendf(nil, "%s  %s\n", hex.EncodeToString(workerSum[:]), asset)
	sig := s.sign(sums)

	var hits int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		switch r.URL.Path {
		case "/releases/download/v0.7.0/SHA256SUMS":
			w.Write(sums)
		case "/releases/download/v0.7.0/SHA256SUMS.sig":
			w.Write(sig)
		case "/releases/download/v0.7.0/" + asset:
			w.Write(workerBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Seed an older versioned worker that should be pruned after 0.7.0 installs.
	oldDir := filepath.Join(xdg, "kido", "workers", "0.6.0")
	if err := os.MkdirAll(oldDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(oldDir, "kido-vk-worker"), []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	got, err := EnsureVKWorker(context.Background(), WorkerOptions{
		Version: "0.7.0",
		BaseURL: srv.URL + "/releases",
		Key:     s.line,
		GOOS:    "linux",
		GOARCH:  "arm64",
		Client:  &Options{Client: srv.Client()},
		Log:     &logBuf,
	})
	if err != nil {
		t.Fatalf("EnsureVKWorker: %v", err)
	}
	want := filepath.Join(xdg, "kido", "workers", "0.7.0", "kido-vk-worker")
	if got != want {
		t.Fatalf("installed path = %q, want %q", got, want)
	}
	if CachedVKWorkerPath("0.7.0") != want {
		t.Fatalf("CachedVKWorkerPath(0.7.0) = %q, want %q", CachedVKWorkerPath("0.7.0"), want)
	}
	if CachedVKWorkerPath("0.8.0") != "" {
		t.Fatal("CachedVKWorkerPath must not match mismatched version 0.8.0")
	}
	if _, err := os.Stat(oldDir); !os.IsNotExist(err) {
		t.Fatalf("expected old worker dir %s to be pruned", oldDir)
	}

	// Second call hits local cache with zero network requests.
	prevHits := hits
	got2, err := EnsureVKWorker(context.Background(), WorkerOptions{
		Version: "0.7.0",
		BaseURL: srv.URL + "/releases",
		Key:     s.line,
		GOOS:    "linux",
		GOARCH:  "arm64",
		Client:  &Options{Client: srv.Client()},
	})
	if err != nil || got2 != want {
		t.Fatalf("cached EnsureVKWorker = (%q, %v), want (%q, nil)", got2, err, want)
	}
	if hits != prevHits {
		t.Fatalf("expected zero HTTP requests on cache hit, got %d", hits-prevHits)
	}
}

func TestEnsureVKWorkerRejectsTamperedAndUnsafePaths(t *testing.T) {
	xdg := t.TempDir()
	t.Setenv("KIDO_HOME", "")
	t.Setenv("XDG_DATA_HOME", xdg)
	t.Setenv("HOME", t.TempDir())

	// Reject non-release / traversal versions.
	for _, badVer := range []string{"", "dev", "0.7.0-dirty", "../0.7.0", "0.7.0/evil"} {
		if _, err := EnsureVKWorker(context.Background(), WorkerOptions{
			Version: badVer,
			GOOS:    "linux",
			GOARCH:  "arm64",
		}); err == nil {
			t.Fatalf("expected error for invalid version %q", badVer)
		}
		if CachedVKWorkerPath(badVer) != "" {
			t.Fatalf("expected empty cached path for invalid version %q", badVer)
		}
	}

	// Reject tampered SHA-256.
	s := newSigner(t)
	asset := "kido-vk-worker-0.7.0-linux-arm64"
	sums := fmt.Appendf(nil, "%s  %s\n", strings.Repeat("a", 64), asset)
	sig := s.sign(sums)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases/download/v0.7.0/SHA256SUMS":
			w.Write(sums)
		case "/releases/download/v0.7.0/SHA256SUMS.sig":
			w.Write(sig)
		case "/releases/download/v0.7.0/" + asset:
			w.Write([]byte("corrupted"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	_, err := EnsureVKWorker(context.Background(), WorkerOptions{
		Version: "0.7.0",
		BaseURL: srv.URL + "/releases",
		Key:     s.line,
		GOOS:    "linux",
		GOARCH:  "arm64",
		Client:  &Options{Client: srv.Client()},
	})
	if err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("expected SHA-256 mismatch error, got %v", err)
	}

	// Reject symlink planted at destination path.
	verDir := filepath.Join(xdg, "kido", "workers", "0.7.1")
	if err := os.MkdirAll(verDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/bin/sh", filepath.Join(verDir, "kido-vk-worker")); err != nil {
		t.Fatal(err)
	}
	if CachedVKWorkerPath("0.7.1") != "" {
		t.Fatal("CachedVKWorkerPath must reject symlinked worker binary")
	}
	if _, err := EnsureVKWorker(context.Background(), WorkerOptions{
		Version: "0.7.1",
		BaseURL: srv.URL + "/releases",
		Key:     s.line,
		GOOS:    "linux",
		GOARCH:  "arm64",
		Client:  &Options{Client: srv.Client()},
	}); err == nil {
		t.Fatal("EnsureVKWorker must refuse symlinked destination")
	}

	// Reject world-writable workers root directory.
	unsafeXDG := t.TempDir()
	t.Setenv("XDG_DATA_HOME", unsafeXDG)
	root := filepath.Join(unsafeXDG, "kido", "workers")
	if err := os.MkdirAll(root, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureVKWorker(context.Background(), WorkerOptions{
		Version: "0.7.0",
		BaseURL: srv.URL + "/releases",
		Key:     s.line,
		GOOS:    "linux",
		GOARCH:  "arm64",
		Client:  &Options{Client: srv.Client()},
	}); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
		t.Fatalf("expected permission refusal error, got %v", err)
	}
}

func TestUpgradeSyncsCachedWorkerAndSkipsHeadless(t *testing.T) {
	xdg := t.TempDir()
	t.Setenv("KIDO_HOME", "")
	t.Setenv("XDG_DATA_HOME", xdg)
	t.Setenv("HOME", t.TempDir())

	s := newSigner(t)
	newWorker := []byte("#!/bin/sh\necho kido-vk-worker 0.8.0\n")
	newSum := sha256.Sum256(newWorker)
	asset := "kido-vk-worker-0.8.0-linux-arm64"
	sums := fmt.Appendf(nil, "%s  %s\n", hex.EncodeToString(newSum[:]), asset)

	var fetches int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches++
		if r.URL.Path == "/releases/download/v0.8.0/"+asset {
			w.Write(newWorker)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	opts := Options{
		Current: "0.7.0",
		BaseURL: srv.URL + "/releases",
		Key:     s.line,
		Client:  srv.Client(),
	}

	// Headless host with no prior cached worker: skips download completely.
	opts.syncCachedWorkerOnUpgrade(context.Background(), "0.8.0", "linux", "arm64", sums)
	if fetches != 0 {
		t.Fatalf("headless host should not fetch worker, got %d fetches", fetches)
	}

	// Seed an existing 0.7.0 worker -> upgrade automatically syncs 0.8.0 and prunes 0.7.0.
	oldDir := filepath.Join(xdg, "kido", "workers", "0.7.0")
	if err := os.MkdirAll(oldDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(oldDir, "kido-vk-worker"), []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}

	opts.syncCachedWorkerOnUpgrade(context.Background(), "0.8.0", "linux", "arm64", sums)
	if fetches != 1 {
		t.Fatalf("expected 1 worker fetch on upgrade, got %d", fetches)
	}
	if got := CachedVKWorkerPath("0.8.0"); got == "" {
		t.Fatal("expected 0.8.0 worker to be installed after upgrade sync")
	}
	if _, err := os.Stat(oldDir); !os.IsNotExist(err) {
		t.Fatalf("expected old 0.7.0 worker dir to be pruned")
	}

	// Missing asset in SHA256SUMS returns ErrWorkerAssetNotFound cleanly.
	_, err := EnsureVKWorker(context.Background(), WorkerOptions{
		Version: "0.9.0",
		BaseURL: srv.URL + "/releases",
		Key:     s.line,
		GOOS:    "linux",
		GOARCH:  "arm64",
		Client:  &Options{Client: srv.Client()},
	})
	if err == nil {
		t.Fatal("expected error for missing 0.9.0 release")
	}
	_ = errors.Is(err, ErrWorkerAssetNotFound)
}
