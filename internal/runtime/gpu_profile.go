// Copyright (c) 2026 The kido authors
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// VirtIO-Metal feature and GPU family bitmasks matching vmm/kmtl_proto.h.
const (
	KMTLFeatUnifiedMemory   uint64 = 1 << 0
	KMTLFeatNativeMetallib  uint64 = 1 << 1
	KMTLFeatBFloat16        uint64 = 1 << 2
	KMTLFeatSimdgroupMatrix uint64 = 1 << 3
	KMTLFeatDMACoherent     uint64 = 1 << 4
	KMTLFeatMultiDevice     uint64 = 1 << 5
	KMTLFeatGraphics        uint64 = 1 << 6
	KMTLFeatCompletionPage  uint64 = 1 << 7
	KMTLFeatDisplay         uint64 = 1 << 8

	KMTLFamApple1  uint64 = 1 << 0
	KMTLFamApple2  uint64 = 1 << 1
	KMTLFamApple3  uint64 = 1 << 2
	KMTLFamApple4  uint64 = 1 << 3
	KMTLFamApple5  uint64 = 1 << 4
	KMTLFamApple6  uint64 = 1 << 5
	KMTLFamApple7  uint64 = 1 << 6
	KMTLFamApple8  uint64 = 1 << 7
	KMTLFamApple9  uint64 = 1 << 8
	KMTLFamApple10 uint64 = 1 << 9
	KMTLFamCommon1 uint64 = 1 << 16
	KMTLFamCommon2 uint64 = 1 << 17
	KMTLFamCommon3 uint64 = 1 << 18
	KMTLFamMac2    uint64 = 1 << 20
	KMTLFamMetal3  uint64 = 1 << 24
	KMTLFamMetal4  uint64 = 1 << 25

	kmtlAllAppleFamilyMask uint64 = KMTLFamApple1 | KMTLFamApple2 | KMTLFamApple3 | KMTLFamApple4 |
		KMTLFamApple5 | KMTLFamApple6 | KMTLFamApple7 | KMTLFamApple8 | KMTLFamApple9 | KMTLFamApple10
)

const (
	GPUModeAuto     = "auto"
	GPUModeCompute  = "compute"
	GPUModeGraphics = "graphics"
)

// GPUProfile describes policy selection and monotonic capability capping for a GPU slot.
type GPUProfile struct {
	Mode      string `json:"mode,omitempty"`
	MinMetal  int    `json:"min_metal,omitempty"`
	MaxMetal  int    `json:"max_metal,omitempty"`
	MinFamily string `json:"min_family,omitempty"`
	MaxFamily string `json:"max_family,omitempty"`
}

// ParseGPUMode validates and normalizes a GPU role mode string.
// Empty string means unspecified (defaults to auto).
func ParseGPUMode(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "":
		return "", nil
	case GPUModeAuto, GPUModeCompute, GPUModeGraphics:
		return s, nil
	default:
		return "", fmt.Errorf("invalid GPU mode %q (expected auto, compute, or graphics)", raw)
	}
}

// ParseMetalAPI validates and normalizes a Metal API level string (2/metal2, 3/metal3, 4/metal4).
// Empty string returns 0 (unspecified).
func ParseMetalAPI(raw string) (int, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "":
		return 0, nil
	case "2", "metal2":
		return 2, nil
	case "3", "metal3":
		return 3, nil
	case "4", "metal4":
		return 4, nil
	default:
		return 0, fmt.Errorf("invalid Metal API level %q (expected 2, 3, 4, metal2, metal3, or metal4)", raw)
	}
}

// FormatMetalAPI converts a numeric Metal API level (2, 3, 4) into its canonical name.
func FormatMetalAPI(level int) string {
	switch level {
	case 2:
		return "metal2"
	case 3:
		return "metal3"
	case 4:
		return "metal4"
	default:
		return ""
	}
}

type gpuFamilySpec struct {
	name  string
	bit   uint64
	track string // "apple", "common", "mac"
	rank  int
}

var gpuFamilyTable = []gpuFamilySpec{
	{"apple1", KMTLFamApple1, "apple", 1},
	{"apple2", KMTLFamApple2, "apple", 2},
	{"apple3", KMTLFamApple3, "apple", 3},
	{"apple4", KMTLFamApple4, "apple", 4},
	{"apple5", KMTLFamApple5, "apple", 5},
	{"apple6", KMTLFamApple6, "apple", 6},
	{"apple7", KMTLFamApple7, "apple", 7},
	{"apple8", KMTLFamApple8, "apple", 8},
	{"apple9", KMTLFamApple9, "apple", 9},
	{"apple10", KMTLFamApple10, "apple", 10},
	{"common1", KMTLFamCommon1, "common", 1},
	{"common2", KMTLFamCommon2, "common", 2},
	{"common3", KMTLFamCommon3, "common", 3},
	{"mac2", KMTLFamMac2, "mac", 2},
}

func lookupGPUFamily(raw string) (gpuFamilySpec, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	for _, spec := range gpuFamilyTable {
		if spec.name == s {
			return spec, true
		}
	}
	return gpuFamilySpec{}, false
}

// ParseGPUFamily validates and normalizes a GPU family name (apple1..apple10, common1..common3, mac2).
// Empty string returns "".
func ParseGPUFamily(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	spec, ok := lookupGPUFamily(s)
	if !ok {
		return "", fmt.Errorf("invalid GPU family %q (expected apple1..apple10, common1..common3, or mac2)", raw)
	}
	return spec.name, nil
}

// ParseGPUProfile parses raw string inputs for all five GPU capability profile axes and validates consistency.
func ParseGPUProfile(mode, minMetal, maxMetal, minFamily, maxFamily string) (GPUProfile, error) {
	m, err := ParseGPUMode(mode)
	if err != nil {
		return GPUProfile{}, err
	}
	minM, err := ParseMetalAPI(minMetal)
	if err != nil {
		return GPUProfile{}, fmt.Errorf("min-metal: %w", err)
	}
	maxM, err := ParseMetalAPI(maxMetal)
	if err != nil {
		return GPUProfile{}, fmt.Errorf("max-metal: %w", err)
	}
	minF, err := ParseGPUFamily(minFamily)
	if err != nil {
		return GPUProfile{}, fmt.Errorf("min-family: %w", err)
	}
	maxF, err := ParseGPUFamily(maxFamily)
	if err != nil {
		return GPUProfile{}, fmt.Errorf("max-family: %w", err)
	}
	p := GPUProfile{
		Mode:      m,
		MinMetal:  minM,
		MaxMetal:  maxM,
		MinFamily: minF,
		MaxFamily: maxF,
	}
	if err := p.ValidateConfig(); err != nil {
		return GPUProfile{}, err
	}
	return p, nil
}

// IsZero reports whether no capability constraints or caps are configured.
func (p GPUProfile) IsZero() bool {
	return (p.Mode == "" || p.Mode == GPUModeAuto) &&
		p.MinMetal == 0 && p.MaxMetal == 0 &&
		p.MinFamily == "" && p.MaxFamily == ""
}

// ValidateConfig verifies internal consistency of a GPUProfile independent of host hardware.
func (p GPUProfile) ValidateConfig() error {
	if _, err := ParseGPUMode(p.Mode); err != nil {
		return err
	}
	if p.MinMetal != 0 && p.MinMetal != 2 && p.MinMetal != 3 && p.MinMetal != 4 {
		return fmt.Errorf("invalid min_metal %d (expected 2, 3, or 4)", p.MinMetal)
	}
	if p.MaxMetal != 0 && p.MaxMetal != 2 && p.MaxMetal != 3 && p.MaxMetal != 4 {
		return fmt.Errorf("invalid max_metal %d (expected 2, 3, or 4)", p.MaxMetal)
	}
	if p.MinMetal != 0 && p.MaxMetal != 0 && p.MinMetal > p.MaxMetal {
		return fmt.Errorf("min_metal %s exceeds max_metal %s", FormatMetalAPI(p.MinMetal), FormatMetalAPI(p.MaxMetal))
	}

	var minSpec, maxSpec gpuFamilySpec
	var hasMin, hasMax bool
	if p.MinFamily != "" {
		var ok bool
		minSpec, ok = lookupGPUFamily(p.MinFamily)
		if !ok {
			return fmt.Errorf("invalid min_family %q (expected apple1..apple10, common1..common3, or mac2)", p.MinFamily)
		}
		hasMin = true
	}
	if p.MaxFamily != "" {
		var ok bool
		maxSpec, ok = lookupGPUFamily(p.MaxFamily)
		if !ok {
			return fmt.Errorf("invalid max_family %q (expected apple1..apple10, common1..common3, or mac2)", p.MaxFamily)
		}
		hasMax = true
	}

	if hasMin && hasMax {
		if minSpec.track == maxSpec.track && minSpec.rank > maxSpec.rank {
			return fmt.Errorf("min_family %s exceeds max_family %s", minSpec.name, maxSpec.name)
		}
		allBits := kmtlAllAppleFamilyMask | KMTLFamCommon1 | KMTLFamCommon2 | KMTLFamCommon3 |
			KMTLFamMac2 | KMTLFamMetal3 | KMTLFamMetal4
		_, cappedMask := p.Apply(KMTLFeatGraphics|KMTLFeatBFloat16|KMTLFeatSimdgroupMatrix, allBits)
		if cappedMask&minSpec.bit == 0 {
			return fmt.Errorf("min_family %s is incompatible with max_family %s", minSpec.name, maxSpec.name)
		}
	}

	if p.MinMetal != 0 && hasMax {
		allBits := kmtlAllAppleFamilyMask | KMTLFamCommon1 | KMTLFamCommon2 | KMTLFamCommon3 |
			KMTLFamMac2 | KMTLFamMetal3 | KMTLFamMetal4
		_, cappedMask := p.Apply(KMTLFeatGraphics|KMTLFeatBFloat16|KMTLFeatSimdgroupMatrix, allBits)
		if p.MinMetal == 3 && cappedMask&KMTLFamMetal3 == 0 {
			return fmt.Errorf("min_metal metal3 is incompatible with max_family %s", maxSpec.name)
		}
		if p.MinMetal == 4 && cappedMask&KMTLFamMetal4 == 0 {
			return fmt.Errorf("min_metal metal4 is incompatible with max_family %s", maxSpec.name)
		}
	}

	return nil
}

// ValidateHardware checks that host hardware capabilities satisfy this profile's requirements.
func (p GPUProfile) ValidateHardware(hwFeatures, hwFamilyMask uint64) error {
	if err := p.ValidateConfig(); err != nil {
		return err
	}
	mode := strings.ToLower(strings.TrimSpace(p.Mode))
	if mode == GPUModeGraphics && hwFeatures&KMTLFeatGraphics == 0 {
		return errors.New("GPU does not support required mode 'graphics' (KMTL_FEAT_GRAPHICS unavailable)")
	}
	switch p.MinMetal {
	case 3:
		if hwFamilyMask&KMTLFamMetal3 == 0 {
			return errors.New("GPU does not support required Metal API level 'metal3'")
		}
	case 4:
		if hwFamilyMask&KMTLFamMetal4 == 0 {
			return errors.New("GPU does not support required Metal API level 'metal4'")
		}
	}
	if p.MinFamily != "" {
		spec, ok := lookupGPUFamily(p.MinFamily)
		if !ok {
			return fmt.Errorf("invalid min_family %q", p.MinFamily)
		}
		if hwFamilyMask&spec.bit == 0 {
			return fmt.Errorf("GPU does not support required family '%s'", spec.name)
		}
	}
	return nil
}

// Apply computes effective (features, gpu_family_mask) by applying mode masking and monotonic caps.
// Monotonic family capping rules:
//   - appleN (1..10): clears apple(k) for all k > N; clears SIMDGROUP_MATRIX, BFLOAT16, METAL3, METAL4
//     when N < 7; clears BFLOAT16 and METAL4 when N < 9; apple9 preserves Metal 3/4 unless max_metal caps it.
//   - commonN (1..3): clears common(k) for k > N, all apple* and mac2 bits, and METAL4; when N < 3 also
//     clears METAL3, SIMDGROUP_MATRIX, and BFLOAT16.
//   - mac2: clears all apple* bits and METAL4.
func (p GPUProfile) Apply(hwFeatures, hwFamilyMask uint64) (effFeatures, effFamilyMask uint64) {
	effFeatures = hwFeatures
	effFamilyMask = hwFamilyMask

	if strings.ToLower(strings.TrimSpace(p.Mode)) == GPUModeCompute {
		effFeatures &^= KMTLFeatGraphics | KMTLFeatDisplay
	}

	switch p.MaxMetal {
	case 2:
		effFamilyMask &^= KMTLFamMetal3 | KMTLFamMetal4
	case 3:
		effFamilyMask &^= KMTLFamMetal4
	}

	if p.MaxFamily != "" {
		if spec, ok := lookupGPUFamily(p.MaxFamily); ok {
			switch spec.track {
			case "apple":
				for k := spec.rank + 1; k <= 10; k++ {
					effFamilyMask &^= uint64(1) << uint(k-1)
				}
				if spec.rank < 7 {
					effFeatures &^= KMTLFeatSimdgroupMatrix | KMTLFeatBFloat16
					effFamilyMask &^= KMTLFamMetal3 | KMTLFamMetal4
				} else if spec.rank < 9 {
					effFeatures &^= KMTLFeatBFloat16
					effFamilyMask &^= KMTLFamMetal4
				}
			case "common":
				effFamilyMask &^= kmtlAllAppleFamilyMask | KMTLFamMac2 | KMTLFamMetal4
				for k := spec.rank + 1; k <= 3; k++ {
					effFamilyMask &^= uint64(1) << uint(16+k-1)
				}
				if spec.rank < 3 {
					effFeatures &^= KMTLFeatSimdgroupMatrix | KMTLFeatBFloat16
					effFamilyMask &^= KMTLFamMetal3
				}
			case "mac":
				effFamilyMask &^= kmtlAllAppleFamilyMask | KMTLFamMetal4
			}
		}
	}

	return effFeatures, effFamilyMask
}

// FormatEffectiveMode formats the effective GPU mode ("graphics" or "compute") from effective feature flags.
func FormatEffectiveMode(effFeatures uint64) string {
	if effFeatures&KMTLFeatGraphics != 0 {
		return GPUModeGraphics
	}
	return GPUModeCompute
}

// FormatEffectiveMetalAPI formats the highest effective Metal API level ("metal4", "metal3", or "metal2").
func FormatEffectiveMetalAPI(effFamilyMask uint64) string {
	if effFamilyMask&KMTLFamMetal4 != 0 {
		return "metal4"
	}
	if effFamilyMask&KMTLFamMetal3 != 0 {
		return "metal3"
	}
	return "metal2"
}

// FormatEffectiveFamily formats the highest effective GPU family name from effective family mask bits.
func FormatEffectiveFamily(effFamilyMask uint64) string {
	for k := 10; k >= 1; k-- {
		if effFamilyMask&(uint64(1)<<uint(k-1)) != 0 {
			return fmt.Sprintf("apple%d", k)
		}
	}
	if effFamilyMask&KMTLFamMac2 != 0 {
		return "mac2"
	}
	for k := 3; k >= 1; k-- {
		if effFamilyMask&(uint64(1)<<uint(16+k-1)) != 0 {
			return fmt.Sprintf("common%d", k)
		}
	}
	return "unknown"
}

const (
	DisplayMinDim = 64
	DisplayMaxDim = 16384
)

// ParseDisplaySize validates and normalizes a WxH display size string (e.g. "1280x720").
func ParseDisplaySize(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	low := strings.ToLower(s)
	parts := strings.Split(low, "x")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", fmt.Errorf("--display-size %q: expected WxH (e.g. 1280x720)", raw)
	}
	w, errW := strconv.Atoi(parts[0])
	h, errH := strconv.Atoi(parts[1])
	if errW != nil || errH != nil || w < DisplayMinDim || w > DisplayMaxDim || h < DisplayMinDim || h > DisplayMaxDim {
		return "", fmt.Errorf("--display-size %q: width and height must be between %d and %d", raw, DisplayMinDim, DisplayMaxDim)
	}
	return fmt.Sprintf("%dx%d", w, h), nil
}
