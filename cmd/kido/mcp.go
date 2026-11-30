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

func ctrMCP(ctx context.Context, args []string) int {
	fs := ctrFlags("mcp", "[OPTIONS]")
	maxSandboxes := fs.Int("max-sandboxes", mcp.DefMaxSandboxes, "maximum live sandboxes owned by this MCP session")
	maxExecMS := fs.Int("max-exec-ms", mcp.DefMaxExecMS, "maximum command execution timeout in milliseconds")
	maxOutBytes := fs.Int("max-output-bytes", mcp.DefMaxOutBytes, "maximum captured output bytes per stream (stdout/stderr)")
	var allowImages ctrList
	fs.Var(&allowImages, "allow-image", "allowed image glob pattern (repeatable, e.g. linux-alpine:*)")
	fs.Var(&allowImages, "allow-images", "same as --allow-image (also accepts comma-separated patterns)")
	cleanupOnExit := fs.Bool("cleanup-on-exit", true, "destroy sandboxes created during this MCP session on EOF/exit")

	if err := fs.Parse(ctrInterspersed(fs, args)); err != nil {
		return 125
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return 125
	}
	if *maxSandboxes < 1 {
		return ctrFail(errors.New("--max-sandboxes must be at least 1"))
	}
	if *maxExecMS < 1 {
		return ctrFail(errors.New("--max-exec-ms must be at least 1"))
	}
	if *maxOutBytes < 1024 || *maxOutBytes > mcp.MaxOutBytesCap {
		return ctrFail(fmt.Errorf("--max-output-bytes must be between 1024 and %d", mcp.MaxOutBytesCap))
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
		return ctrFail(errors.New("--allow-image requires at least one non-empty pattern"))
	}
	if _, err := mcp.ParseAllowPatterns(patterns); err != nil {
		return ctrFail(fmt.Errorf("--allow-image: %w", err))
	}

	rt, err := ctrOpen()
	if err != nil {
		return ctrFail(err)
	}
	backend := mcp.NewRuntimeBackend(rt)
	defer backend.Close()

	ver := version
	if ver == "" {
		ver = mcp.DefServerVer
	}
	srv := mcp.NewServer(backend, mcp.Config{
		ServerVersion:  ver,
		MaxSandboxes:   *maxSandboxes,
		MaxExecMS:      *maxExecMS,
		MaxOutputBytes: *maxOutBytes,
		AllowImages:    patterns,
		CleanupOnExit:  *cleanupOnExit,
	})

	runCtx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := srv.Serve(runCtx, os.Stdin, os.Stdout); err != nil && !errors.Is(err, context.Canceled) {
		return ctrFail(err)
	}
	return 0
}
