// Copyright (c) 2026 The kido authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strconv"
	"testing"

	"github.com/kido-sh/kido/internal/mcp"
)

func TestParseMCPConfigDefaultsAndFlags(t *testing.T) {
	cfg, usageErr, err := parseMCPConfig(nil)
	if err != nil || usageErr {
		t.Fatalf("parseMCPConfig(nil) = (%+v, %v, %v), want nil error", cfg, usageErr, err)
	}
	if cfg.MaxSandboxes != 0 || cfg.MaxForkCount != 0 || cfg.MaxCPUs != 0 || cfg.MaxMemoryMB != 0 {
		t.Fatalf("OSS defaults must be 0 (unlimited), got %+v", cfg)
	}

	cfg, usageErr, err = parseMCPConfig([]string{
		"--max-sandboxes", "500",
		"--max-fork-count", "200",
		"--max-cpus", "64",
		"--max-memory-mb", "131072",
	})
	if err != nil || usageErr {
		t.Fatalf("parseMCPConfig(explicit) failed: usage=%v err=%v", usageErr, err)
	}
	if cfg.MaxSandboxes != 500 || cfg.MaxForkCount != 200 || cfg.MaxCPUs != 64 || cfg.MaxMemoryMB != 131072 {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}

	// Explicit 0 = unlimited must be accepted.
	cfg0, usageErr, err := parseMCPConfig([]string{
		"--max-sandboxes", "0",
		"--max-fork-count", "0",
		"--max-cpus", "0",
		"--max-memory-mb", "0",
	})
	if err != nil || usageErr {
		t.Fatalf("parseMCPConfig(zeros) failed: usage=%v err=%v", usageErr, err)
	}
	if cfg0.MaxSandboxes != 0 || cfg0.MaxForkCount != 0 || cfg0.MaxCPUs != 0 || cfg0.MaxMemoryMB != 0 {
		t.Fatalf("expected zero unlimited fields, got %+v", cfg0)
	}

	for _, bad := range [][]string{
		{"--max-sandboxes", "-1"},
		{"--max-fork-count", "-1"},
		{"--max-fork-count", strconv.Itoa(mcp.MaxSafeForkCount + 1)},
		{"--max-cpus", "-1"},
		{"--max-memory-mb", "-1"},
		{"--max-memory-mb", "128"},
		{"--max-memory-mb", strconv.FormatInt(mcp.MaxSafeMemMB+1, 10)},
	} {
		if _, _, err := parseMCPConfig(bad); err == nil {
			t.Fatalf("parseMCPConfig(%v) succeeded, want error", bad)
		}
	}
}
