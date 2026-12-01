// Copyright (c) 2026 The kido authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/kido-sh/kido/internal/mcp"
)

func init() {
	register("mcp", "Run a standard MCP JSON-RPC 2.0 server over stdio", ctrMCP)
}

func parseMCPConfig(args []string) (mcp.Config, bool, error) {
	fs := ctrFlags("mcp", "[OPTIONS]")
	maxSandboxes := fs.Int("max-sandboxes", mcp.DefMaxSandboxes, "maximum live sandboxes owned by this MCP session (0 = unlimited)")
	maxForkCount := fs.Int("max-fork-count", mcp.DefMaxForkCount, "maximum forks per sandbox_fork_many call (0 = unlimited)")
	maxCPUs := fs.Int("max-cpus", 0, "maximum vCPUs per sandbox_create call (0 = unlimited)")
	maxMemoryMB := fs.Int("max-memory-mb", 0, "maximum guest RAM in MiB per sandbox_create call (0 = unlimited)")
	maxExecMS := fs.Int("max-exec-ms", mcp.DefMaxExecMS, "maximum command execution timeout in milliseconds")
	maxOutBytes := fs.Int("max-output-bytes", mcp.DefMaxOutBytes, "maximum captured output bytes per stream (stdout/stderr)")
	var allowImages ctrList
	fs.Var(&allowImages, "allow-image", "allowed image glob pattern (repeatable, e.g. linux-alpine:*)")
	fs.Var(&allowImages, "allow-images", "same as --allow-image (also accepts comma-separated patterns)")
	cleanupOnExit := fs.Bool("cleanup-on-exit", true, "destroy sandboxes created during this MCP session on EOF/exit")

	if err := fs.Parse(ctrInterspersed(fs, args)); err != nil {
		return mcp.Config{}, true, err
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return mcp.Config{}, true, errors.New("unexpected positional arguments")
	}
	if *maxSandboxes < 0 {
		return mcp.Config{}, false, errors.New("--max-sandboxes must be >= 0 (0 = unlimited)")
	}
	if *maxForkCount < 0 {
		return mcp.Config{}, false, errors.New("--max-fork-count must be >= 0 (0 = unlimited)")
	}
	if *maxForkCount > mcp.MaxSafeForkCount {
		return mcp.Config{}, false, fmt.Errorf("--max-fork-count must be between 0 and %d", mcp.MaxSafeForkCount)
	}
	if *maxCPUs < 0 {
		return mcp.Config{}, false, errors.New("--max-cpus must be >= 0 (0 = unlimited)")
	}
	if *maxMemoryMB < 0 {
		return mcp.Config{}, false, errors.New("--max-memory-mb must be >= 0 (0 = unlimited)")
	}
	if *maxMemoryMB > 0 && *maxMemoryMB < mcp.MinSandboxMemMB {
		return mcp.Config{}, false, fmt.Errorf("--max-memory-mb must be 0 (unlimited) or at least %d", mcp.MinSandboxMemMB)
	}
	if int64(*maxMemoryMB) > mcp.MaxSafeMemMB {
		return mcp.Config{}, false, errors.New("--max-memory-mb exceeds byte-size range")
	}
	if *maxExecMS < 1 {
		return mcp.Config{}, false, errors.New("--max-exec-ms must be at least 1")
	}
	if *maxOutBytes < 1024 || *maxOutBytes > mcp.MaxOutBytesCap {
		return mcp.Config{}, false, fmt.Errorf("--max-output-bytes must be between 1024 and %d", mcp.MaxOutBytesCap)
	}

	var patterns []string
	for _, entry := range allowImages {
		for _, part := range strings.Split(entry, ",") {
			if p := strings.TrimSpace(part); p != "" {
				patterns = append(patterns, p)
			}
		}
	}
	if len(allowImages) > 0 && len(patterns) == 0 {
		return mcp.Config{}, false, errors.New("--allow-image requires at least one non-empty pattern")
	}
	if _, err := mcp.ParseAllowPatterns(patterns); err != nil {
		return mcp.Config{}, false, fmt.Errorf("--allow-image: %w", err)
	}

	ver := version
	if ver == "" {
		ver = mcp.DefServerVer
	}
	return mcp.Config{
		ServerVersion:  ver,
		MaxSandboxes:   *maxSandboxes,
		MaxForkCount:   *maxForkCount,
		MaxCPUs:        *maxCPUs,
		MaxMemoryMB:    *maxMemoryMB,
		MaxExecMS:      *maxExecMS,
		MaxOutputBytes: *maxOutBytes,
		AllowImages:    patterns,
		CleanupOnExit:  *cleanupOnExit,
	}, false, nil
}

func ctrMCP(ctx context.Context, args []string) int {
	cfg, usageErr, err := parseMCPConfig(args)
	if err != nil {
		if usageErr {
			return 125
		}
		return ctrFail(err)
	}

	rt, err := ctrOpen()
	if err != nil {
		return ctrFail(err)
	}
	backend := mcp.NewRuntimeBackend(rt)
	defer backend.Close()

	srv := mcp.NewServer(backend, cfg)

	runCtx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := srv.Serve(runCtx, os.Stdin, os.Stdout); err != nil && !errors.Is(err, context.Canceled) {
		return ctrFail(err)
	}
	return 0
}
