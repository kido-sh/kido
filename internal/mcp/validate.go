// Copyright (c) 2026 The kido authors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"fmt"
	"path"
	"regexp"
	"strings"
)

const (
	MaxRefLen     = 64
	MaxImageLen   = 255
	MaxWorkdirLen = 4096
	MaxUserLen    = 128
	MaxEnvCount   = 256
	MaxArgCount   = 1024
)

var (
	refRE   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)
	imageRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:/@-]{0,254}$`)
	envKey  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	userRE  = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,63}(:[a-zA-Z0-9_.-]{1,63})?$`)
)

// ValidateRef rejects empty names, path traversal, control chars, and shell metacharacters.
func ValidateRef(label, val string) error {
	if val == "" {
		return fmt.Errorf("%s is required", label)
	}
	if len(val) > MaxRefLen {
		return fmt.Errorf("%s exceeds max length %d", label, MaxRefLen)
	}
	if strings.Contains(val, "..") {
		return fmt.Errorf("%s must not contain '..'", label)
	}
	if !refRE.MatchString(val) {
		return fmt.Errorf("invalid %s %q: allowed chars are [a-zA-Z0-9._-] starting with alphanumeric", label, val)
	}
	return nil
}

// ValidateOptRef validates an optional container/snapshot name or prefix.
func ValidateOptRef(label, val string) error {
	if val == "" {
		return nil
	}
	return ValidateRef(label, val)
}

// ValidateImage validates a container image reference against traversal and metacharacters.
func ValidateImage(img string) error {
	if img == "" {
		return fmt.Errorf("image is required")
	}
	if len(img) > MaxImageLen {
		return fmt.Errorf("image exceeds max length %d", MaxImageLen)
	}
	if strings.Contains(img, "..") || strings.Contains(img, "//") {
		return fmt.Errorf("invalid image %q", img)
	}
	if !imageRE.MatchString(img) {
		return fmt.Errorf("invalid image %q", img)
	}
	return nil
}

// MatchAllowImages reports whether image matches at least one glob pattern in allow.
// When allow is empty, all valid images are allowed.
func MatchAllowImages(image string, allow []string) bool {
	if len(allow) == 0 {
		return true
	}
	canonical := image
	if !strings.Contains(image, ":") && !strings.Contains(image, "@") {
		canonical = image + ":latest"
	}
	for _, pat := range allow {
		pat = strings.TrimSpace(pat)
		if pat == "" {
			continue
		}
		if pat == image || pat == canonical {
			return true
		}
		if ok, err := path.Match(pat, image); err == nil && ok {
			return true
		}
		if ok, err := path.Match(pat, canonical); err == nil && ok {
			return true
		}
		// Prefix wildcard like "ghcr.io/org/*" across nested slash segments.
		if strings.HasSuffix(pat, "*") {
			prefix := strings.TrimSuffix(pat, "*")
			if !strings.ContainsAny(prefix, "*?[") {
				if strings.HasPrefix(image, prefix) || strings.HasPrefix(canonical, prefix) {
					return true
				}
			}
		}
	}
	return false
}

// ValidateNetwork validates a sandbox network value.
func ValidateNetwork(net string) error {
	switch net {
	case "", "default", "bridge", "none":
		return nil
	default:
		return ValidateRef("network", net)
	}
}

// ValidateDiskMode validates a root disk CoW mode.
func ValidateDiskMode(mode string) error {
	switch mode {
	case "", "auto", "ephemeral", "persistent":
		return nil
	default:
		return fmt.Errorf("invalid disk_mode %q: want auto, ephemeral, or persistent", mode)
	}
}

// ValidateIsolation validates a host isolation profile.
func ValidateIsolation(iso string) error {
	switch iso {
	case "", "standard", "strict":
		return nil
	default:
		return fmt.Errorf("invalid isolation %q: want standard or strict", iso)
	}
}

// ValidateEnv validates KEY=VALUE environment variable entries.
func ValidateEnv(env []string) error {
	if len(env) > MaxEnvCount {
		return fmt.Errorf("too many env entries (max %d)", MaxEnvCount)
	}
	for _, e := range env {
		k, v, ok := strings.Cut(e, "=")
		if !ok || !envKey.MatchString(k) {
			return fmt.Errorf("invalid env entry %q: want KEY=VALUE", e)
		}
		if strings.IndexByte(v, 0) >= 0 {
			return fmt.Errorf("env %s contains NUL byte", k)
		}
	}
	return nil
}

// ValidateWorkdir validates an optional guest working directory path.
func ValidateWorkdir(dir string) error {
	if dir == "" {
		return nil
	}
	if len(dir) > MaxWorkdirLen {
		return fmt.Errorf("workdir exceeds max length %d", MaxWorkdirLen)
	}
	if !strings.HasPrefix(dir, "/") {
		return fmt.Errorf("workdir %q must be an absolute path", dir)
	}
	for i := 0; i < len(dir); i++ {
		if dir[i] < 0x20 || dir[i] == 0x7f {
			return fmt.Errorf("workdir contains control character")
		}
	}
	return nil
}

// ValidateUser validates an optional user or uid[:gid] string.
func ValidateUser(user string) error {
	if user == "" {
		return nil
	}
	if len(user) > MaxUserLen || !userRE.MatchString(user) {
		return fmt.Errorf("invalid user %q", user)
	}
	return nil
}

// ValidateArgs validates an exec argv slice.
func ValidateArgs(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("args must contain at least one element")
	}
	if len(args) > MaxArgCount {
		return fmt.Errorf("args exceeds max count %d", MaxArgCount)
	}
	if args[0] == "" {
		return fmt.Errorf("args[0] must not be empty")
	}
	for i, a := range args {
		if strings.IndexByte(a, 0) >= 0 {
			return fmt.Errorf("args[%d] contains NUL byte", i)
		}
	}
	return nil
}
