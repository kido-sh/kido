// Copyright (c) 2026 The kido authors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/kido-sh/kido/internal/imageref"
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
	refRE  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)
	envKey = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	userRE = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,62}(:[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,62})?$`)
)

// AllowPattern is a validated, structurally parsed image allowlist glob.
type AllowPattern struct {
	Raw     string
	RepoPat string
	TagPat  string
}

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

// ValidateImage validates a container image reference using Kido's canonical imageref parser.
func ValidateImage(img string) error {
	if img == "" {
		return fmt.Errorf("image is required")
	}
	if len(img) > MaxImageLen {
		return fmt.Errorf("image exceeds max length %d", MaxImageLen)
	}
	if _, err := imageref.Parse(img); err != nil {
		return err
	}
	return nil
}

// ParseAllowPattern parses and validates a single --allow-image pattern into (repo, tag) globs.
func ParseAllowPattern(raw string) (AllowPattern, error) {
	pat := strings.TrimSpace(raw)
	if pat == "" {
		return AllowPattern{}, errors.New("allow-image pattern must not be empty")
	}
	if len(pat) > MaxImageLen {
		return AllowPattern{}, fmt.Errorf("allow-image pattern exceeds max length %d", MaxImageLen)
	}
	if strings.Contains(pat, "@") || strings.Contains(pat, "..") || strings.Contains(pat, "//") {
		return AllowPattern{}, fmt.Errorf("invalid allow-image pattern %q", raw)
	}
	for i := 0; i < len(pat); i++ {
		if pat[i] <= 0x20 || pat[i] >= 0x7f {
			return AllowPattern{}, fmt.Errorf("invalid allow-image pattern %q", raw)
		}
	}

	var repoPat, tagPat string
	if i := strings.LastIndex(pat, ":"); i > strings.LastIndex(pat, "/") {
		repoPat, tagPat = pat[:i], pat[i+1:]
	} else {
		repoPat = pat
		if pat == "*" || strings.HasSuffix(pat, "/*") {
			tagPat = "*"
		} else {
			tagPat = "latest"
		}
	}
	if repoPat == "" || tagPat == "" {
		return AllowPattern{}, fmt.Errorf("invalid allow-image pattern %q", raw)
	}
	if _, err := path.Match(repoPat, ""); err != nil {
		return AllowPattern{}, fmt.Errorf("invalid allow-image repo glob %q: %w", repoPat, err)
	}
	if _, err := path.Match(tagPat, ""); err != nil {
		return AllowPattern{}, fmt.Errorf("invalid allow-image tag glob %q: %w", tagPat, err)
	}
	return AllowPattern{Raw: pat, RepoPat: repoPat, TagPat: tagPat}, nil
}

// ParseAllowPatterns parses a slice of raw allowlist patterns, failing closed on any invalid entry.
func ParseAllowPatterns(raw []string) ([]AllowPattern, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]AllowPattern, 0, len(raw))
	for _, r := range raw {
		p, err := ParseAllowPattern(r)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// Match reports whether parsed ref matches this pattern structurally on (Name, Tag).
// Cross-segment '/' matching is only allowed for "*" or repo patterns explicitly ending in "/*".
func (p AllowPattern) Match(ref imageref.Ref) bool {
	tagOK, err := path.Match(p.TagPat, ref.Tag)
	if err != nil || !tagOK {
		return false
	}
	if p.RepoPat == "*" {
		return true
	}
	if strings.HasSuffix(p.RepoPat, "/*") {
		prefix := strings.TrimSuffix(p.RepoPat, "*")
		if !strings.ContainsAny(prefix, "*?[") {
			return strings.HasPrefix(ref.Name, prefix) && len(ref.Name) > len(prefix)
		}
	}
	repoOK, err := path.Match(p.RepoPat, ref.Name)
	return err == nil && repoOK
}

// MatchAllowImages reports whether image parses cleanly via imageref.Parse and
// matches at least one structurally validated pattern in allow.
// Fails closed if any allowlist pattern is invalid or image fails imageref.Parse.
func MatchAllowImages(image string, allow []string) bool {
	ref, err := imageref.Parse(image)
	if err != nil {
		return false
	}
	if len(allow) == 0 {
		return true
	}
	patterns, err := ParseAllowPatterns(allow)
	if err != nil || len(patterns) == 0 {
		return false
	}
	for _, p := range patterns {
		if p.Match(ref) {
			return true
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
	case "", "standard", "tenant", "strict":
		return nil
	default:
		return fmt.Errorf("invalid isolation %q: want standard, tenant, or strict", iso)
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

// ValidateUser validates an optional user or uid[:gid] string, rejecting leading hyphens and '..'.
func ValidateUser(user string) error {
	if user == "" {
		return nil
	}
	if len(user) > MaxUserLen || strings.Contains(user, "..") || !userRE.MatchString(user) {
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
