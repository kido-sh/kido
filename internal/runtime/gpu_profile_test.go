// Copyright (c) 2026 The kido authors
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"strings"
	"testing"
)

func fullAppleM5Mask() (uint64, uint64) {
	feats := KMTLFeatUnifiedMemory | KMTLFeatNativeMetallib | KMTLFeatBFloat16 |
		KMTLFeatSimdgroupMatrix | KMTLFeatMultiDevice | KMTLFeatGraphics
	fam := KMTLFamApple1 | KMTLFamApple2 | KMTLFamApple3 | KMTLFamApple4 | KMTLFamApple5 |
		KMTLFamApple6 | KMTLFamApple7 | KMTLFamApple8 | KMTLFamApple9 | KMTLFamApple10 |
		KMTLFamCommon1 | KMTLFamCommon2 | KMTLFamCommon3 | KMTLFamMac2 |
		KMTLFamMetal3 | KMTLFamMetal4
	return feats, fam
}

func TestParseGPUProfileHelpers(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
		bad  bool
	}{
		{"", "", false},
		{"auto", "auto", false},
		{"COMPUTE", "compute", false},
		{" graphics ", "graphics", false},
		{"render", "", true},
	} {
		got, err := ParseGPUMode(tc.in)
		if tc.bad {
			if err == nil {
				t.Errorf("ParseGPUMode(%q) succeeded (%q), want error", tc.in, got)
			}
		} else if err != nil || got != tc.want {
			t.Errorf("ParseGPUMode(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}

	for _, tc := range []struct {
		in   string
		want int
		bad  bool
	}{
		{"", 0, false},
		{"2", 2, false},
		{"metal2", 2, false},
		{"3", 3, false},
		{"METAL3", 3, false},
		{"4", 4, false},
		{"metal4", 4, false},
		{"0", 0, true},
		{"1", 0, true},
		{"5", 0, true},
		{"metal5", 0, true},
	} {
		got, err := ParseMetalAPI(tc.in)
		if tc.bad {
			if err == nil {
				t.Errorf("ParseMetalAPI(%q) succeeded (%d), want error", tc.in, got)
			}
		} else if err != nil || got != tc.want {
			t.Errorf("ParseMetalAPI(%q) = (%d, %v), want (%d, nil)", tc.in, got, err, tc.want)
		}
	}

	for _, tc := range []struct {
		in   string
		want string
		bad  bool
	}{
		{"", "", false},
		{"apple1", "apple1", false},
		{"Apple7", "apple7", false},
		{"APPLE10", "apple10", false},
		{"common1", "common1", false},
		{"common3", "common3", false},
		{"mac2", "mac2", false},
		{"apple0", "", true},
		{"apple11", "", true},
		{"mac1", "", true},
		{"common4", "", true},
	} {
		got, err := ParseGPUFamily(tc.in)
		if tc.bad {
			if err == nil {
				t.Errorf("ParseGPUFamily(%q) succeeded (%q), want error", tc.in, got)
			}
		} else if err != nil || got != tc.want {
			t.Errorf("ParseGPUFamily(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
}

func TestGPUProfileValidationAndContradictions(t *testing.T) {
	if _, err := ParseGPUProfile("auto", "4", "3", "", ""); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected min_metal > max_metal error, got %v", err)
	}
	if _, err := ParseGPUProfile("auto", "", "", "apple9", "apple7"); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected min_family > max_family error, got %v", err)
	}
	if _, err := ParseGPUProfile("auto", "", "", "common3", "common1"); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected common3 > common1 error, got %v", err)
	}
	if _, err := ParseGPUProfile("auto", "4", "", "", "apple7"); err == nil || !strings.Contains(err.Error(), "incompatible") {
		t.Fatalf("expected min_metal=4 + max_family=apple7 error, got %v", err)
	}
	if _, err := ParseGPUProfile("auto", "3", "", "", "apple6"); err == nil || !strings.Contains(err.Error(), "incompatible") {
		t.Fatalf("expected min_metal=3 + max_family=apple6 error, got %v", err)
	}
	if _, err := ParseGPUProfile("auto", "", "", "apple7", "common3"); err == nil || !strings.Contains(err.Error(), "incompatible") {
		t.Fatalf("expected min_family=apple7 + max_family=common3 error, got %v", err)
	}
	if _, err := ParseGPUProfile("auto", "", "", "apple7", "mac2"); err == nil || !strings.Contains(err.Error(), "incompatible") {
		t.Fatalf("expected min_family=apple7 + max_family=mac2 error, got %v", err)
	}

	// Valid combinations must succeed.
	for _, tc := range []struct {
		mode, minM, maxM, minF, maxF string
	}{
		{"compute", "3", "3", "apple7", "apple7"},
		{"auto", "2", "4", "common3", "apple9"},
		{"graphics", "4", "4", "apple9", "apple10"},
		{"compute", "2", "3", "mac2", "apple8"},
	} {
		if _, err := ParseGPUProfile(tc.mode, tc.minM, tc.maxM, tc.minF, tc.maxF); err != nil {
			t.Errorf("ParseGPUProfile(%+v) unexpected error: %v", tc, err)
		}
	}
}

func TestGPUProfileHardwareMatchingAndMonotonicCapping(t *testing.T) {
	m5Feats, m5Fam := fullAppleM5Mask()

	// Simulating Apple M1 compute-only slot on a graphics-capable host GPU.
	p, err := ParseGPUProfile("compute", "", "3", "", "apple7")
	if err != nil {
		t.Fatal(err)
	}
	if err := p.ValidateHardware(m5Feats, m5Fam); err != nil {
		t.Fatalf("ValidateHardware M5 failed: %v", err)
	}
	effFeats, effFam := p.Apply(m5Feats, m5Fam)
	if effFeats&KMTLFeatGraphics != 0 {
		t.Fatal("compute mode must clear KMTL_FEAT_GRAPHICS")
	}
	if effFeats&KMTLFeatBFloat16 != 0 {
		t.Fatal("max_family=apple7 must clear KMTL_FEAT_BFLOAT16")
	}
	if effFeats&KMTLFeatSimdgroupMatrix == 0 {
		t.Fatal("max_family=apple7 must preserve KMTL_FEAT_SIMDGROUP_MATRIX")
	}
	if effFam&KMTLFamApple7 == 0 {
		t.Fatal("max_family=apple7 must preserve KMTL_FAM_APPLE7")
	}
	if effFam&(KMTLFamApple8|KMTLFamApple9|KMTLFamApple10) != 0 {
		t.Fatalf("max_family=apple7 leaked higher Apple bits: %#x", effFam)
	}
	if effFam&KMTLFamMetal3 == 0 || effFam&KMTLFamMetal4 != 0 {
		t.Fatalf("max_family=apple7 + max_metal=3 unexpected Metal API bits: %#x", effFam)
	}
	if got := FormatEffectiveMode(effFeats); got != "compute" {
		t.Fatalf("FormatEffectiveMode = %q, want compute", got)
	}
	if got := FormatEffectiveMetalAPI(effFam); got != "metal3" {
		t.Fatalf("FormatEffectiveMetalAPI = %q, want metal3", got)
	}
	if got := FormatEffectiveFamily(effFam); got != "apple7" {
		t.Fatalf("FormatEffectiveFamily = %q, want apple7", got)
	}

	// Capping below apple7 clears SIMDGROUP_MATRIX, BFLOAT16, and METAL3/METAL4.
	p6, err := ParseGPUProfile("auto", "", "", "", "apple6")
	if err != nil {
		t.Fatal(err)
	}
	f6, fam6 := p6.Apply(m5Feats, m5Fam)
	if f6&(KMTLFeatSimdgroupMatrix|KMTLFeatBFloat16) != 0 {
		t.Fatalf("max_family=apple6 leaked simdgroup/bf16: %#x", f6)
	}
	if fam6&(KMTLFamMetal3|KMTLFamMetal4|KMTLFamApple7|KMTLFamApple8|KMTLFamApple9|KMTLFamApple10) != 0 {
		t.Fatalf("max_family=apple6 leaked higher family/metal bits: %#x", fam6)
	}
	if FormatEffectiveMetalAPI(fam6) != "metal2" || FormatEffectiveFamily(fam6) != "apple6" {
		t.Fatalf("unexpected apple6 summary: api=%s fam=%s", FormatEffectiveMetalAPI(fam6), FormatEffectiveFamily(fam6))
	}

	// Capping at apple9 preserves Metal 4 unless max_metal caps it.
	p9, err := ParseGPUProfile("auto", "", "", "", "apple9")
	if err != nil {
		t.Fatal(err)
	}
	f9, fam9 := p9.Apply(m5Feats, m5Fam)
	if fam9&KMTLFamApple10 != 0 || fam9&KMTLFamApple9 == 0 || fam9&KMTLFamMetal4 == 0 || f9&KMTLFeatBFloat16 == 0 {
		t.Fatalf("unexpected apple9 apply result: feats=%#x fam=%#x", f9, fam9)
	}

	// Compute-only Linux worker rejects mode=graphics cleanly.
	linuxFeats := KMTLFeatUnifiedMemory | KMTLFeatNativeMetallib | KMTLFeatMultiDevice
	linuxFam := KMTLFamCommon1 | KMTLFamCommon2 | KMTLFamCommon3 | KMTLFamMetal3
	pGfx, err := ParseGPUProfile("graphics", "", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := pGfx.ValidateHardware(linuxFeats, linuxFam); err == nil || !strings.Contains(err.Error(), "KMTL_FEAT_GRAPHICS") {
		t.Fatalf("expected graphics rejection on compute-only GPU, got %v", err)
	}
	if FormatEffectiveMode(linuxFeats) != "compute" || FormatEffectiveMetalAPI(linuxFam) != "metal3" || FormatEffectiveFamily(linuxFam) != "common3" {
		t.Fatalf("unexpected linux compute summary: mode=%s api=%s fam=%s",
			FormatEffectiveMode(linuxFeats), FormatEffectiveMetalAPI(linuxFam), FormatEffectiveFamily(linuxFam))
	}
}

func TestParseDisplaySize16K(t *testing.T) {
	if DisplayMaxDim != 16384 {
		t.Fatalf("DisplayMaxDim = %d, want 16384", DisplayMaxDim)
	}
	for _, tc := range []struct {
		in, want string
	}{
		{"", ""},
		{"64x64", "64x64"},
		{"7680x4320", "7680x4320"},
		{"15360x8640", "15360x8640"},
		{"16384X16384", "16384x16384"},
	} {
		got, err := ParseDisplaySize(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("ParseDisplaySize(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
	for _, bad := range []string{"63x64", "64x63", "16385x1080", "1080x16385", "0x0"} {
		if _, err := ParseDisplaySize(bad); err == nil {
			t.Fatalf("ParseDisplaySize(%q) unexpectedly succeeded", bad)
		}
	}
}
