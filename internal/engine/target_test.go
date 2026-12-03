package engine

import (
	"math"
	"strings"
	"testing"
)

func TestSynthesizeLegacyTarget(t *testing.T) {
	darwin := SynthesizeLegacyTarget("", "")
	if darwin.Schema != TargetSchemaV1 {
		t.Fatalf("schema = %q, want %q", darwin.Schema, TargetSchemaV1)
	}
	if darwin.OS() != "darwin" || darwin.Arch() != "arm64" {
		t.Fatalf("legacy darwin got %s/%s", darwin.OS(), darwin.Arch())
	}
	if darwin.Verified() {
		t.Fatal("legacy synthesized target must have cpu.verified=false")
	}
	if darwin.ISA() != "" {
		t.Fatalf("legacy synthesized target must not fabricate cpu.isa, got %q", darwin.ISA())
	}
	if got := darwin.TargetString(); got != "darwin/arm64" {
		t.Fatalf("TargetString = %q, want darwin/arm64", got)
	}

	linX86 := SynthesizeLegacyTarget("linux", "x86_64")
	if linX86.TargetString() != "linux/amd64" {
		t.Fatalf("TargetString = %q, want linux/amd64", linX86.TargetString())
	}
}

func TestTargetStringFormats(t *testing.T) {
	cases := []struct {
		name string
		td   *TargetDescriptor
		want string
	}{
		{
			name: "verified darwin armv8.0-a",
			td: &TargetDescriptor{
				Schema: TargetSchemaV1,
				Requires: []TargetRequirement{
					{Key: "os.name", Value: "darwin", Critical: true},
					{Key: "cpu.arch", Value: "arm64", Critical: true},
					{Key: "cpu.isa", Value: "armv8.0-a", Critical: true},
				},
			},
			want: "darwin/arm64/armv8.0-a",
		},
		{
			name: "unverified oci linux arm64 v8",
			td: &TargetDescriptor{
				Schema: TargetSchemaV1,
				Requires: []TargetRequirement{
					{Key: "os.name", Value: "linux", Critical: true},
					{Key: "cpu.arch", Value: "arm64", Critical: true},
				},
				Provides: map[string]any{
					"cpu.oci_variant": "v8",
					"cpu.verified":    false,
				},
			},
			want: "linux/arm64/v8",
		},
		{
			name: "verified linux amd64 v3",
			td: &TargetDescriptor{
				Schema: TargetSchemaV1,
				Requires: []TargetRequirement{
					{Key: "os.name", Value: "linux", Critical: true},
					{Key: "cpu.arch", Value: "amd64", Critical: true},
					{Key: "cpu.isa", Value: "x86-64-v3", Critical: true},
				},
			},
			want: "linux/amd64/x86-64-v3",
		},
		{
			name: "darwin arm64e abi suffix",
			td: &TargetDescriptor{
				Schema: TargetSchemaV1,
				Requires: []TargetRequirement{
					{Key: "os.name", Value: "darwin", Critical: true},
					{Key: "cpu.arch", Value: "arm64", Critical: true},
					{Key: "cpu.isa", Value: "armv8.5-a", Critical: true},
					{Key: "abi.cc", Value: "arm64e", Critical: true},
				},
			},
			want: "darwin/arm64/armv8.5-a+arm64e",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.td.TargetString(); got != tc.want {
				t.Fatalf("TargetString() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestMatchHostTargetForwardCompatAndThreeClasses(t *testing.T) {
	appleHost := &TargetDescriptor{
		Schema: TargetSchemaV1,
		Provides: map[string]any{
			"os.name":           "darwin",
			"os.guests":         []string{"darwin", "linux"},
			"cpu.arch":          "arm64",
			"cpu.endian":        "le",
			"cpu.isa":           "armv9.2-a",
			"cpu.features":      []string{"lse", "pac", "bti", "bf16", "sme", "sme2", "mte2"},
			"cpu.sme_svl_exact": int64(512),
			"abi.cc":            []string{"lp64", "arm64e"},
			"abi.ptr_bits":      int64(64),
			"mem.page_sizes":    []int64{4096, 16384},
			"mem.va_bits":       int64(47),
			"mem.pa_bits":       int64(42),
			"mem.tag_bits":      []int64{0, 4},
			"mem.model":         []string{"weak", "tso"},
			"machine.irqchip":   []string{"gicv3"},
			"machine.virt_ext":  []string{"hvf", "vz"},
			"machine.timer_hz":  int64(24000000),
		},
		SnapshotPinned: map[string]any{
			"cpu.arch":          "arm64",
			"cpu.sme_svl_exact": int64(512),
			"mem.page_size":     int64(16384),
			"machine.irqchip":   "gicv3",
			"machine.timer_hz":  int64(24000000),
		},
	}

	// Compatible Linux ARM64 image with unknown non-critical hint passes.
	okImg := &TargetDescriptor{
		Schema: TargetSchemaV1,
		Requires: []TargetRequirement{
			{Key: "os.name", Value: "linux", Critical: true},
			{Key: "cpu.arch", Value: "arm64", Critical: true},
			{Key: "cpu.isa", Value: "armv8.5-a", Critical: true},
			{Key: "cpu.features", Value: []string{"lse", "bti"}, Critical: true},
			{Key: "cpu.sme_svl_min", Value: int64(512), Critical: true},
			{Key: "mem.page_sizes", Value: []int64{4096}, Critical: true},
			{Key: "future.opt_accelerator", Value: "amx9", Critical: false},
			{Key: "cpu.features", Value: []string{"sve2"}, Critical: false},
		},
	}
	rep, err := MatchHostTargetWithExtra(appleHost, okImg, nil)
	if err != nil {
		t.Fatalf("expected compatible image to match: %v", err)
	}
	if len(rep.Warnings) != 1 || !strings.Contains(rep.Warnings[0], "sve2") {
		t.Fatalf("expected 1 optional warning for sve2, got %v", rep.Warnings)
	}

	// Unknown critical key fails-closed with clear upgrade message.
	unknownCrit := &TargetDescriptor{
		Schema: TargetSchemaV1,
		Requires: []TargetRequirement{
			{Key: "cpu.arch", Value: "arm64", Critical: true},
			{Key: "sec.quantum_enclave", Value: "v1", Critical: true},
		},
	}
	if err := MatchHostTarget(appleHost, unknownCrit); err == nil || !strings.Contains(err.Error(), "upgrade kido") {
		t.Fatalf("expected upgrade message for unknown critical key, got %v", err)
	}

	// Unsupported future schema fails-closed.
	if err := MatchHostTarget(appleHost, &TargetDescriptor{Schema: "sh.kido.target.v99"}); err == nil || !strings.Contains(err.Error(), "upgrade kido") {
		t.Fatalf("expected upgrade message for unknown schema, got %v", err)
	}

	// 64K-only guest fails on Apple Silicon (only 4K/16K supported).
	guest64K := &TargetDescriptor{
		Schema: TargetSchemaV1,
		Requires: []TargetRequirement{
			{Key: "cpu.arch", Value: "arm64", Critical: true},
			{Key: "mem.page_sizes", Value: []int64{65536}, Critical: true},
		},
	}
	if err := MatchHostTarget(appleHost, guest64K); err == nil {
		t.Fatal("expected 64K-only guest to fail on Apple 4K/16K host")
	}

	// Non-streaming SVE requirement fails on non-SVE Apple Silicon even though ISA is armv9.2-a.
	sveImg := &TargetDescriptor{
		Schema: TargetSchemaV1,
		Requires: []TargetRequirement{
			{Key: "cpu.arch", Value: "arm64", Critical: true},
			{Key: "cpu.isa", Value: "armv9.2-a", Critical: true},
			{Key: "cpu.features", Value: []string{"sve"}, Critical: true},
		},
	}
	if err := MatchHostTarget(appleHost, sveImg); err == nil {
		t.Fatal("expected critical sve requirement to fail on non-SVE Apple Silicon")
	}

	// CHERI Morello purecap fails on stock arm64 host.
	morelloImg := &TargetDescriptor{
		Schema: TargetSchemaV1,
		Requires: []TargetRequirement{
			{Key: "cpu.arch", Value: "arm64", Critical: true},
			{Key: "cpu.isa", Value: "morello", Critical: true},
			{Key: "abi.cc", Value: "purecap128", Critical: true},
			{Key: "abi.ptr_bits", Value: int64(128), Critical: true},
			{Key: "mem.tag_bits", Value: int64(1), Critical: true},
		},
	}
	if err := MatchHostTarget(appleHost, morelloImg); err == nil {
		t.Fatal("expected Morello purecap image to fail on non-CHERI host")
	}

	// Snapshot exact-match: Graviton3 256-bit SVE snapshot must fail on Graviton4 128-bit host.
	g4Host := &TargetDescriptor{
		Schema: TargetSchemaV1,
		SnapshotPinned: map[string]any{
			"cpu.arch":       "arm64",
			"cpu.vlen_exact": int64(128),
			"mem.page_size":  int64(4096),
		},
	}
	if err := MatchSnapshotTarget(g4Host, map[string]any{
		"cpu.arch":       "arm64",
		"cpu.vlen_exact": int64(256),
	}); err == nil {
		t.Fatal("expected vlen_exact 256 -> 128 snapshot mismatch to fail")
	}
	if err := MatchSnapshotTarget(appleHost, map[string]any{
		"cpu.sme_svl_exact": int64(512),
		"machine.timer_hz":  int64(24000000),
		"mem.page_size":     int64(16384),
	}); err != nil {
		t.Fatalf("expected matching snapshot pinned fields to pass: %v", err)
	}
	if err := MatchSnapshotTarget(appleHost, map[string]any{
		"machine.timer_hz": int64(1000000000),
	}); err == nil {
		t.Fatal("expected timer_hz 1GHz vs 24MHz snapshot mismatch to fail")
	}
}

func TestMatchRISCVAndAMD64(t *testing.T) {
	sv39Host := &TargetDescriptor{
		Schema: TargetSchemaV1,
		Provides: map[string]any{
			"os.name":        "linux",
			"cpu.arch":       "riscv64",
			"cpu.endian":     "le",
			"cpu.isa":        "rva22u64",
			"mem.va_bits":    int64(39),
			"mem.page_sizes": []int64{4096},
		},
	}
	va48Img := &TargetDescriptor{
		Schema: TargetSchemaV1,
		Requires: []TargetRequirement{
			{Key: "cpu.arch", Value: "riscv64", Critical: true},
			{Key: "mem.va_bits_min", Value: int64(48), Critical: true},
		},
	}
	if err := MatchHostTarget(sv39Host, va48Img); err == nil {
		t.Fatal("expected Sv39 host to fail mem.va_bits_min=48")
	}

	x86Host := &TargetDescriptor{
		Schema: TargetSchemaV1,
		Provides: map[string]any{
			"os.name":  "linux",
			"cpu.arch": "amd64",
			"cpu.isa":  "x86-64-v3",
		},
	}
	v2Img := &TargetDescriptor{
		Schema:   TargetSchemaV1,
		Requires: []TargetRequirement{{Key: "cpu.arch", Value: "amd64", Critical: true}, {Key: "cpu.isa", Value: "x86-64-v2", Critical: true}},
	}
	if err := MatchHostTarget(x86Host, v2Img); err != nil {
		t.Fatalf("expected x86-64-v3 host to run x86-64-v2 image: %v", err)
	}
	v4Img := &TargetDescriptor{
		Schema:   TargetSchemaV1,
		Requires: []TargetRequirement{{Key: "cpu.arch", Value: "amd64", Critical: true}, {Key: "cpu.isa", Value: "x86-64-v4", Critical: true}},
	}
	if err := MatchHostTarget(x86Host, v4Img); err == nil {
		t.Fatal("expected x86-64-v3 host to reject x86-64-v4 image")
	}
}

func TestFilterForArchOmitsNonApplicableFields(t *testing.T) {
	amd64Raw := &TargetDescriptor{
		Schema: TargetSchemaV1,
		Requires: []TargetRequirement{
			{Key: "os.name", Value: "linux", Critical: true},
			{Key: "cpu.arch", Value: "amd64", Critical: true},
			{Key: "cpu.sme_svl_min", Value: int64(512), Critical: false},
		},
		Provides: map[string]any{
			"cpu.arch":          "amd64",
			"cpu.isa":           "x86-64-v3",
			"cpu.sme_svl_exact": int64(512),
			"cpu.vlen_exact":    int64(256),
			"mem.tag_bits":      int64(4),
			"cpu.vendor_ext":    []string{},
			"sec.tee":           []string{},
			"cpu.xsave_mask":    int64(0xe7),
		},
		SnapshotPinned: map[string]any{
			"cpu.sme_svl_exact": int64(512),
			"mem.tag_bits":      int64(4),
			"mem.page_size":     int64(4096),
		},
	}
	fAMD := amd64Raw.FilterForArch()
	for _, banned := range []string{"cpu.sme_svl_exact", "cpu.vlen_exact", "mem.tag_bits", "cpu.vendor_ext", "sec.tee"} {
		if _, ok := fAMD.Provides[banned]; ok {
			t.Errorf("amd64 FilterForArch leaked %s in Provides", banned)
		}
	}
	if _, ok := fAMD.Provides["cpu.xsave_mask"]; !ok {
		t.Error("amd64 FilterForArch should preserve cpu.xsave_mask")
	}
	for _, banned := range []string{"cpu.sme_svl_exact", "mem.tag_bits"} {
		if _, ok := fAMD.SnapshotPinned[banned]; ok {
			t.Errorf("amd64 FilterForArch leaked %s in SnapshotPinned", banned)
		}
	}

	arm64Raw := &TargetDescriptor{
		Schema: TargetSchemaV1,
		Provides: map[string]any{
			"cpu.arch":       "arm64",
			"cpu.xsave_mask": int64(0xe7),
			"cpu.vendor_ext": []string{},
			"cpu.vlen_exact": int64(0),
			"mem.tag_bits":   int64(0),
		},
	}
	fARM := arm64Raw.FilterForArch()
	for _, banned := range []string{"cpu.xsave_mask", "cpu.vendor_ext", "cpu.vlen_exact", "mem.tag_bits"} {
		if _, ok := fARM.Provides[banned]; ok {
			t.Errorf("arm64 FilterForArch leaked %s", banned)
		}
	}
}

func TestValidateAndParseRequirementFlag(t *testing.T) {
	if err := ValidateTargetDescriptor(&TargetDescriptor{Schema: ""}); err == nil {
		t.Fatal("expected error for empty schema")
	}
	if err := ValidateTargetDescriptor(&TargetDescriptor{
		Schema:   TargetSchemaV1,
		Provides: map[string]any{"cpu.bad": math.NaN()},
	}); err == nil {
		t.Fatal("expected error for NaN value")
	}
	if err := ValidateTargetDescriptor(&TargetDescriptor{
		Schema:   TargetSchemaV1,
		Provides: map[string]any{"cpu.arch": "arm64\x1b[31m"},
	}); err == nil {
		t.Fatal("expected error for control characters")
	}

	r1, err := ParseRequirementFlag("lse")
	if err != nil || !r1.Critical || r1.Key != "cpu.features" {
		t.Fatalf("ParseRequirementFlag(lse) = %+v, %v", r1, err)
	}
	r2, err := ParseRequirementFlag("optional:bf16")
	if err != nil || r2.Critical || r2.Key != "cpu.features" {
		t.Fatalf("ParseRequirementFlag(optional:bf16) = %+v, %v", r2, err)
	}
	r3, err := ParseRequirementFlag("mem.page_sizes=4096,16384")
	if err != nil || !r3.Critical || r3.Key != "mem.page_sizes" {
		t.Fatalf("ParseRequirementFlag(mem.page_sizes) = %+v, %v", r3, err)
	}
	r4, err := ParseRequirementFlag("mem.va_bits_min=48")
	if err != nil || r4.Value.(int64) != 48 {
		t.Fatalf("ParseRequirementFlag(mem.va_bits_min) = %+v, %v", r4, err)
	}
}

func TestFilterForArchPinnedOnlyDescriptor(t *testing.T) {
	amd64Pinned := &TargetDescriptor{
		Schema: TargetSchemaV1,
		SnapshotPinned: map[string]any{
			"cpu.arch":          "amd64",
			"cpu.xsave_mask":    int64(0x2e7),
			"cpu.sme_svl_exact": int64(512),
			"mem.tag_bits":      int64(4),
			"mem.page_size":     int64(4096),
			"machine.irqchip":   "x86-apic",
		},
	}
	if got := amd64Pinned.Arch(); got != "amd64" {
		t.Fatalf("pinned-only amd64 Arch() = %q, want amd64", got)
	}
	fAMD := amd64Pinned.FilterForArch()
	if _, ok := fAMD.SnapshotPinned["cpu.xsave_mask"]; !ok {
		t.Fatal("amd64 pinned-only FilterForArch must preserve cpu.xsave_mask")
	}
	for _, banned := range []string{"cpu.sme_svl_exact", "mem.tag_bits"} {
		if _, ok := fAMD.SnapshotPinned[banned]; ok {
			t.Errorf("amd64 pinned-only FilterForArch leaked %s", banned)
		}
	}

	arm64Pinned := &TargetDescriptor{
		Schema: TargetSchemaV1,
		SnapshotPinned: map[string]any{
			"cpu.arch":          "arm64",
			"cpu.xsave_mask":    int64(0xe7),
			"cpu.sme_svl_exact": int64(512),
			"mem.page_size":     int64(16384),
			"machine.irqchip":   "gicv3",
		},
	}
	fARM := arm64Pinned.FilterForArch()
	if _, ok := fARM.SnapshotPinned["cpu.xsave_mask"]; ok {
		t.Error("arm64 pinned-only FilterForArch leaked cpu.xsave_mask")
	}
	if _, ok := fARM.SnapshotPinned["cpu.sme_svl_exact"]; !ok {
		t.Error("arm64 pinned-only FilterForArch must preserve cpu.sme_svl_exact")
	}
}
