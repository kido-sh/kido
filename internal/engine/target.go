package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

const (
	TargetSchemaV1 = "sh.kido.target.v1"

	maxTargetReqs    = 128
	maxTargetKeys    = 128
	maxTargetStrLen  = 256
	maxTargetListLen = 128
)

var (
	targetKeyRE  = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$`)
	armISALevelR = regexp.MustCompile(`^armv([89])\.([0-9])-a$`)
	x86ISALevelR = regexp.MustCompile(`^x86-64(?:-v([1-4]))?$`)
	rvISALevelR  = regexp.MustCompile(`^rva(20|22|23)([us])64$`)
)

// TargetRequirement declares one namespaced capability requirement.
// Critical=true gates boot/scheduling (fail-closed on mismatch or unknown key);
// Critical=false is an optional runtime-dispatched optimization hint.
type TargetRequirement struct {
	Key      string `json:"key"`
	Value    any    `json:"value"`
	Critical bool   `json:"critical"`
}

// TargetDescriptor is Kido's open capability-vector target model (sh.kido.target.v1).
type TargetDescriptor struct {
	Schema         string              `json:"schema"`
	Requires       []TargetRequirement `json:"requires,omitempty"`
	Provides       map[string]any      `json:"provides,omitempty"`
	SnapshotPinned map[string]any      `json:"snapshotPinned,omitempty"`
}

// TargetMatchReport summarizes the outcome of matching requirements against host capabilities.
type TargetMatchReport struct {
	Warnings []string
}

// NormalizeTargetOS returns canonical lowercase OS name (empty defaults to darwin for legacy images).
func NormalizeTargetOS(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "":
		return "darwin"
	case "macos", "osx":
		return "darwin"
	default:
		return strings.ToLower(strings.TrimSpace(s))
	}
}

// NormalizeTargetArch returns canonical lowercase CPU architecture (empty defaults to arm64).
func NormalizeTargetArch(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "aarch64", "arm64":
		return "arm64"
	case "x86_64", "x64", "amd64":
		return "amd64"
	case "riscv64":
		return "riscv64"
	case "riscv32":
		return "riscv32"
	default:
		return strings.ToLower(strings.TrimSpace(s))
	}
}

// SynthesizeLegacyTarget builds a clean sh.kido.target.v1 descriptor for legacy images that only
// recorded OS and Arch (without fabricating an unverified ISA level).
func SynthesizeLegacyTarget(osName, archName string) *TargetDescriptor {
	normOS := NormalizeTargetOS(osName)
	normArch := NormalizeTargetArch(archName)
	ptrBits := 64
	if normArch == "riscv32" || normArch == "386" || normArch == "arm" {
		ptrBits = 32
	}
	return &TargetDescriptor{
		Schema: TargetSchemaV1,
		Requires: []TargetRequirement{
			{Key: "os.name", Value: normOS, Critical: true},
			{Key: "cpu.arch", Value: normArch, Critical: true},
			{Key: "cpu.endian", Value: "le", Critical: true},
			{Key: "abi.ptr_bits", Value: ptrBits, Critical: true},
		},
		Provides: map[string]any{
			"cpu.verified": false,
		},
	}
}

// EffectiveTarget returns img.Target if present, else a synthesized descriptor from img.OS/img.Arch.
func (i *Image) EffectiveTarget() *TargetDescriptor {
	if i == nil {
		return SynthesizeLegacyTarget("", "")
	}
	if i.Target != nil {
		return i.Target.Clone()
	}
	return SynthesizeLegacyTarget(i.OS, i.Arch)
}

// Clone deep-copies a TargetDescriptor safely via canonical value cloning.
func (t *TargetDescriptor) Clone() *TargetDescriptor {
	if t == nil {
		return nil
	}
	out := &TargetDescriptor{
		Schema: t.Schema,
	}
	if len(t.Requires) > 0 {
		out.Requires = make([]TargetRequirement, len(t.Requires))
		for i, r := range t.Requires {
			out.Requires[i] = TargetRequirement{
				Key:      r.Key,
				Value:    cloneTargetVal(r.Value),
				Critical: r.Critical,
			}
		}
	}
	if len(t.Provides) > 0 {
		out.Provides = make(map[string]any, len(t.Provides))
		for k, v := range t.Provides {
			out.Provides[k] = cloneTargetVal(v)
		}
	}
	if len(t.SnapshotPinned) > 0 {
		out.SnapshotPinned = make(map[string]any, len(t.SnapshotPinned))
		for k, v := range t.SnapshotPinned {
			out.SnapshotPinned[k] = cloneTargetVal(v)
		}
	}
	return out
}

func cloneTargetVal(v any) any {
	switch x := v.(type) {
	case []string:
		return slices.Clone(x)
	case []int:
		return slices.Clone(x)
	case []int64:
		return slices.Clone(x)
	case []any:
		cp := make([]any, len(x))
		for i, e := range x {
			cp[i] = cloneTargetVal(e)
		}
		return cp
	case map[string]any:
		cp := make(map[string]any, len(x))
		for k, e := range x {
			cp[k] = cloneTargetVal(e)
		}
		return cp
	default:
		return v
	}
}

// ValidateTargetDescriptor enforces schema and anti-DoS structural bounds on untrusted descriptors.
func ValidateTargetDescriptor(t *TargetDescriptor) error {
	if t == nil {
		return nil
	}
	if t.Schema == "" {
		return errors.New("target descriptor: missing schema")
	}
	if len(t.Schema) > maxTargetStrLen || hasControlChars(t.Schema) {
		return errors.New("target descriptor: invalid schema")
	}
	if len(t.Requires) > maxTargetReqs {
		return fmt.Errorf("target descriptor: too many requirements (%d > %d)", len(t.Requires), maxTargetReqs)
	}
	if len(t.Provides) > maxTargetKeys {
		return fmt.Errorf("target descriptor: too many provides entries (%d > %d)", len(t.Provides), maxTargetKeys)
	}
	if len(t.SnapshotPinned) > maxTargetKeys {
		return fmt.Errorf("target descriptor: too many snapshotPinned entries (%d > %d)", len(t.SnapshotPinned), maxTargetKeys)
	}
	for _, r := range t.Requires {
		if err := validateTargetKey(r.Key); err != nil {
			return fmt.Errorf("target descriptor requires: %w", err)
		}
		if err := validateTargetValue(r.Value, 0); err != nil {
			return fmt.Errorf("target descriptor requires[%q]: %w", r.Key, err)
		}
	}
	for k, v := range t.Provides {
		if err := validateTargetKey(k); err != nil {
			return fmt.Errorf("target descriptor provides: %w", err)
		}
		if err := validateTargetValue(v, 0); err != nil {
			return fmt.Errorf("target descriptor provides[%q]: %w", k, err)
		}
	}
	for k, v := range t.SnapshotPinned {
		if err := validateTargetKey(k); err != nil {
			return fmt.Errorf("target descriptor snapshotPinned: %w", err)
		}
		if err := validateTargetValue(v, 0); err != nil {
			return fmt.Errorf("target descriptor snapshotPinned[%q]: %w", k, err)
		}
	}
	return nil
}

func validateTargetKey(k string) error {
	if len(k) == 0 || len(k) > maxTargetStrLen || !targetKeyRE.MatchString(k) {
		return fmt.Errorf("invalid key %q", sanitizeTargetStr(k))
	}
	return nil
}

func validateTargetValue(v any, depth int) error {
	if depth > 2 {
		return errors.New("value nested too deeply")
	}
	switch x := v.(type) {
	case nil:
		return errors.New("nil value")
	case string:
		if len(x) > maxTargetStrLen || hasControlChars(x) {
			return errors.New("invalid string value")
		}
		return nil
	case bool, int, int64, uint64:
		return nil
	case json.Number:
		s := string(x)
		if len(s) == 0 || len(s) > maxTargetStrLen || hasControlChars(s) {
			return errors.New("invalid json.Number")
		}
		if _, err := x.Int64(); err != nil {
			f, ferr := x.Float64()
			if ferr != nil || math.IsNaN(f) || math.IsInf(f, 0) {
				return errors.New("non-finite json.Number")
			}
		}
		return nil
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return errors.New("non-finite float value")
		}
		return nil
	case []string:
		if len(x) > maxTargetListLen {
			return fmt.Errorf("list too long (%d > %d)", len(x), maxTargetListLen)
		}
		for _, s := range x {
			if len(s) > maxTargetStrLen || hasControlChars(s) {
				return errors.New("invalid string in list")
			}
		}
		return nil
	case []int:
		if len(x) > maxTargetListLen {
			return fmt.Errorf("list too long (%d > %d)", len(x), maxTargetListLen)
		}
		return nil
	case []int64:
		if len(x) > maxTargetListLen {
			return fmt.Errorf("list too long (%d > %d)", len(x), maxTargetListLen)
		}
		return nil
	case []any:
		if len(x) > maxTargetListLen {
			return fmt.Errorf("list too long (%d > %d)", len(x), maxTargetListLen)
		}
		for _, e := range x {
			if err := validateTargetValue(e, depth+1); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("unsupported value type %T", v)
	}
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return true
		}
	}
	return false
}

func sanitizeTargetStr(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return '?'
		}
		return r
	}, s)
}

// Lookup returns the value for key from Requires (first critical, else any), falling back to Provides.
func (t *TargetDescriptor) Lookup(key string) (any, bool) {
	if t == nil {
		return nil, false
	}
	var nonCrit any
	hasNonCrit := false
	for _, r := range t.Requires {
		if r.Key == key {
			if r.Critical {
				return r.Value, true
			}
			if !hasNonCrit {
				nonCrit = r.Value
				hasNonCrit = true
			}
		}
	}
	if hasNonCrit {
		return nonCrit, true
	}
	if v, ok := t.Provides[key]; ok {
		return v, true
	}
	return nil, false
}

// OS returns the canonical OS name from the descriptor.
func (t *TargetDescriptor) OS() string {
	if v, ok := t.Lookup("os.name"); ok {
		if s, ok := asString(v); ok && s != "" {
			return NormalizeTargetOS(s)
		}
	}
	return "darwin"
}

// Arch returns the canonical CPU architecture from the descriptor.
func (t *TargetDescriptor) Arch() string {
	if v, ok := t.Lookup("cpu.arch"); ok {
		if s, ok := asString(v); ok && s != "" {
			return NormalizeTargetArch(s)
		}
	}
	if t != nil && t.SnapshotPinned != nil {
		if v, ok := t.SnapshotPinned["cpu.arch"]; ok {
			if s, ok := asString(v); ok && s != "" {
				return NormalizeTargetArch(s)
			}
		}
	}
	return "arm64"
}

// ISA returns the declared/verified cpu.isa, falling back to OCI variant if set.
func (t *TargetDescriptor) ISA() string {
	if v, ok := t.Lookup("cpu.isa"); ok {
		if s, ok := asString(v); ok && s != "" {
			return sanitizeTargetStr(s)
		}
	}
	if t != nil {
		if v, ok := t.Provides["cpu.oci_variant"]; ok {
			if s, ok := asString(v); ok && s != "" {
				return sanitizeTargetStr(s)
			}
		}
	}
	return ""
}

// Verified reports whether cpu.verified is explicitly true.
func (t *TargetDescriptor) Verified() bool {
	if t == nil {
		return false
	}
	if v, ok := t.Provides["cpu.verified"]; ok {
		if b, ok := v.(bool); ok {
			return b
		}
	}
	return false
}

// Platform returns the OCI-style <os>/<arch>[/<variant>] string.
func (t *TargetDescriptor) Platform() string {
	base := t.OS() + "/" + t.Arch()
	if t != nil {
		if v, ok := t.Provides["cpu.oci_variant"]; ok {
			if s, ok := asString(v); ok && s != "" {
				return base + "/" + sanitizeTargetStr(s)
			}
		}
	}
	return base
}

// TargetString returns the concise kido images TARGET column string:
// <os>/<arch>[/<isa-or-variant>][+<abi.cc>] (omitting default lp64/sysv ABI).
func (t *TargetDescriptor) TargetString() string {
	if t == nil {
		return "darwin/arm64"
	}
	osName := t.OS()
	arch := t.Arch()
	isa := t.ISA()
	abi := ""
	if v, ok := t.Lookup("abi.cc"); ok {
		if s, ok := asString(v); ok {
			s = strings.ToLower(strings.TrimSpace(s))
			if s != "" && s != "lp64" && s != "sysv" {
				abi = sanitizeTargetStr(s)
			}
		}
	}
	out := osName + "/" + arch
	if isa != "" {
		out += "/" + isa
		if abi != "" {
			out += "+" + abi
		}
	} else if abi != "" {
		out += "/" + abi
	}
	return out
}

// FilterForArch returns a copy of t with non-applicable cross-architecture fields and empty
// optional values omitted for clean display in `kido inspect`, `kido host caps`, and `kido info`.
// Critical requirements are never dropped so incompatible requirements remain visible.
func (t *TargetDescriptor) FilterForArch() *TargetDescriptor {
	if t == nil {
		return nil
	}
	arch := t.Arch()
	out := &TargetDescriptor{
		Schema: t.Schema,
	}
	for _, r := range t.Requires {
		if !r.Critical && (!keyAppliesToArch(r.Key, arch) || isEmptyTargetVal(r.Value)) {
			continue
		}
		out.Requires = append(out.Requires, TargetRequirement{
			Key:      r.Key,
			Value:    cloneTargetVal(r.Value),
			Critical: r.Critical,
		})
	}
	if len(t.Provides) > 0 {
		filtered := filterMapForArch(t.Provides, arch)
		if len(filtered) > 0 {
			out.Provides = filtered
		}
	}
	if len(t.SnapshotPinned) > 0 {
		filtered := filterMapForArch(t.SnapshotPinned, arch)
		if len(filtered) > 0 {
			out.SnapshotPinned = filtered
		}
	}
	return out
}

func filterMapForArch(m map[string]any, arch string) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if !keyAppliesToArch(k, arch) {
			continue
		}
		if isZeroOptionalKey(k, v) {
			continue
		}
		if isEmptyTargetVal(v) {
			continue
		}
		out[k] = cloneTargetVal(v)
	}
	return out
}

func keyAppliesToArch(key, arch string) bool {
	switch arch {
	case "amd64", "386":
		switch key {
		case "cpu.sme_svl", "cpu.sme_svl_min", "cpu.sme_svl_exact",
			"cpu.vlen", "cpu.vlen_min", "cpu.vlen_exact",
			"mem.tag_bits":
			return false
		}
	case "arm64", "arm":
		switch key {
		case "cpu.xsave_mask", "xsave_mask":
			return false
		}
	case "riscv64", "riscv32":
		switch key {
		case "cpu.xsave_mask", "xsave_mask",
			"cpu.sme_svl", "cpu.sme_svl_min", "cpu.sme_svl_exact":
			return false
		}
	}
	return true
}

func isZeroOptionalKey(key string, v any) bool {
	switch key {
	case "cpu.vlen", "cpu.vlen_min", "cpu.vlen_exact",
		"cpu.sme_svl", "cpu.sme_svl_min", "cpu.sme_svl_exact",
		"mem.tag_bits":
		if n, ok := asInt64(v); ok && n <= 0 {
			return true
		}
		if ints, ok := asInt64Slice(v); ok {
			allZero := true
			for _, n := range ints {
				if n > 0 {
					allZero = false
					break
				}
			}
			if allZero {
				return true
			}
		}
	}
	return false
}

func isEmptyTargetVal(v any) bool {
	if v == nil {
		return true
	}
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x) == ""
	case []string:
		return len(x) == 0
	case []int:
		return len(x) == 0
	case []int64:
		return len(x) == 0
	case []any:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	}
	return false
}

// MatchHostTarget checks whether hostCaps satisfies all critical requirements of imageTarget.
// Unknown critical keys fail-closed with a clear upgrade message; non-critical keys are ignored.
func MatchHostTarget(hostCaps, imageTarget *TargetDescriptor) error {
	_, err := MatchHostTargetWithExtra(hostCaps, imageTarget, nil)
	return err
}

// MatchHostTargetWithExtra enforces host.provides |= (image.requires UNION extraReqs).
func MatchHostTargetWithExtra(hostCaps, imageTarget *TargetDescriptor, extraReqs []TargetRequirement) (*TargetMatchReport, error) {
	report := &TargetMatchReport{}
	if imageTarget == nil && len(extraReqs) == 0 {
		return report, nil
	}
	if imageTarget != nil && imageTarget.Schema != "" && imageTarget.Schema != TargetSchemaV1 {
		return nil, fmt.Errorf("unsupported target schema %q: upgrade kido to run this image", sanitizeTargetStr(imageTarget.Schema))
	}
	if hostCaps == nil {
		return nil, errors.New("host target capabilities unavailable")
	}
	var allReqs []TargetRequirement
	if imageTarget != nil {
		allReqs = append(allReqs, imageTarget.Requires...)
	}
	allReqs = append(allReqs, extraReqs...)

	hostArch := hostCaps.Arch()
	for _, req := range allReqs {
		ok, known, reason := evalRequirement(hostCaps, hostArch, req)
		if !known {
			if req.Critical {
				return nil, fmt.Errorf("unsupported critical target requirement %q (%s): upgrade kido to run this image", sanitizeTargetStr(req.Key), sanitizeTargetVal(req.Value))
			}
			continue
		}
		if !ok {
			if req.Critical {
				return nil, fmt.Errorf("target requirement %s unsatisfied: %s", sanitizeTargetStr(req.Key), sanitizeTargetStr(reason))
			}
			report.Warnings = append(report.Warnings, fmt.Sprintf("optional target capability %s: %s", sanitizeTargetStr(req.Key), sanitizeTargetStr(reason)))
		}
	}
	return report, nil
}

func sanitizeTargetVal(v any) string {
	return sanitizeTargetStr(fmt.Sprint(v))
}

// MatchSnapshotTarget verifies live-snapshot exact-match invariants (snapshotPinned).
// Every pinned key MUST match the host's pinned/provided value with strict equality (except
// sec.errata_safe, which requires superset). Unknown keys fail-closed.
func MatchSnapshotTarget(hostCaps *TargetDescriptor, snapPinned map[string]any) error {
	if len(snapPinned) == 0 {
		return nil
	}
	if hostCaps == nil {
		return errors.New("host target capabilities unavailable for snapshot restore")
	}
	keys := make([]string, 0, len(snapPinned))
	for k := range snapPinned {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		want := snapPinned[k]
		if !isKnownSnapshotKey(k) {
			return fmt.Errorf("unsupported snapshot-pinned target key %q: upgrade kido to restore this snapshot", sanitizeTargetStr(k))
		}
		got, ok := lookupHostPinned(hostCaps, k)
		if !ok {
			return fmt.Errorf("snapshot requires pinned %s=%s, but host does not advertise it", sanitizeTargetStr(k), sanitizeTargetVal(want))
		}
		if k == "sec.errata_safe" {
			if !stringSuperset(got, want) {
				return fmt.Errorf("snapshot requires %s=%s, host provides %s", k, sanitizeTargetVal(want), sanitizeTargetVal(got))
			}
			continue
		}
		if !strictValueEqual(got, want) {
			return fmt.Errorf("snapshot pinned %s mismatch: snapshot has %s, host has %s", k, sanitizeTargetVal(want), sanitizeTargetVal(got))
		}
	}
	return nil
}

func lookupHostPinned(host *TargetDescriptor, key string) (any, bool) {
	if host.SnapshotPinned != nil {
		if v, ok := host.SnapshotPinned[key]; ok {
			return v, true
		}
	}
	if host.Provides != nil {
		if v, ok := host.Provides[key]; ok {
			return v, true
		}
		// Map singular snapshot keys to exact host keys when present.
		switch key {
		case "cpu.vlen_exact":
			if v, ok := host.Provides["cpu.vlen"]; ok {
				return v, true
			}
		case "cpu.sme_svl_exact":
			if v, ok := host.Provides["cpu.sme_svl"]; ok {
				return v, true
			}
		}
	}
	return nil, false
}

func isKnownSnapshotKey(key string) bool {
	switch key {
	case "os.name", "os.version", "os.abi",
		"cpu.arch", "cpu.endian", "cpu.isa", "cpu.features", "cpu.vendor_ext",
		"cpu.vlen_exact", "cpu.sme_svl_exact", "cpu.xsave_mask",
		"abi.cc", "abi.ptr_bits",
		"mem.page_size", "mem.page_sizes", "mem.va_bits", "mem.pa_bits", "mem.tag_bits", "mem.model",
		"machine.boot", "machine.irqchip", "machine.virt_ext", "machine.timer_hz", "machine.devices",
		"sec.tee", "sec.errata_safe":
		return true
	default:
		return false
	}
}

func evalRequirement(host *TargetDescriptor, hostArch string, req TargetRequirement) (matched bool, known bool, reason string) {
	prov := host.Provides
	switch req.Key {
	case "os.name":
		want, ok := asString(req.Value)
		if !ok {
			return false, true, fmt.Sprintf("invalid value %v", req.Value)
		}
		want = NormalizeTargetOS(want)
		// Virtualization hosts advertise supported guest OSes in os.guests (e.g., macOS runs darwin+linux).
		if guests, ok := prov["os.guests"]; ok {
			if stringListContainsNorm(guests, want, NormalizeTargetOS) {
				return true, true, ""
			}
			return false, true, fmt.Sprintf("want %q, host supports guests %v", want, guests)
		}
		got, ok := asString(prov["os.name"])
		if !ok || NormalizeTargetOS(got) != want {
			return false, true, fmt.Sprintf("want %q, host is %q", want, got)
		}
		return true, true, ""

	case "os.version", "os.abi":
		want, ok := asString(req.Value)
		if !ok {
			return false, true, fmt.Sprintf("invalid value %v", req.Value)
		}
		got, ok := asString(prov[req.Key])
		if !ok || !strings.EqualFold(strings.TrimSpace(got), strings.TrimSpace(want)) {
			return false, true, fmt.Sprintf("want %q, host has %q", want, got)
		}
		return true, true, ""

	case "cpu.arch":
		want, ok := asString(req.Value)
		if !ok {
			return false, true, fmt.Sprintf("invalid value %v", req.Value)
		}
		want = NormalizeTargetArch(want)
		gotRaw, ok := asString(prov["cpu.arch"])
		if !ok || strings.TrimSpace(gotRaw) == "" {
			return false, true, fmt.Sprintf("want %q, host does not advertise cpu.arch", want)
		}
		got := NormalizeTargetArch(gotRaw)
		if got != want {
			return false, true, fmt.Sprintf("want %q, host is %q", want, got)
		}
		return true, true, ""

	case "cpu.endian":
		want, ok := asString(req.Value)
		if !ok {
			return false, true, fmt.Sprintf("invalid value %v", req.Value)
		}
		got, ok := asString(prov["cpu.endian"])
		if !ok || !strings.EqualFold(got, want) {
			return false, true, fmt.Sprintf("want %q, host is %q", want, got)
		}
		return true, true, ""

	case "cpu.isa":
		want, ok := asString(req.Value)
		if !ok {
			return false, true, fmt.Sprintf("invalid value %v", req.Value)
		}
		got, ok := asString(prov["cpu.isa"])
		if !ok || got == "" {
			return false, true, fmt.Sprintf("want %q, host does not advertise cpu.isa", want)
		}
		if !isaSatisfies(hostArch, got, want) {
			return false, true, fmt.Sprintf("want >= %q, host has %q", want, got)
		}
		return true, true, ""

	case "cpu.features", "cpu.vendor_ext", "machine.virt_ext", "machine.devices", "sec.tee", "sec.errata_safe":
		wantList, ok := asStringSlice(req.Value)
		if !ok {
			return false, true, fmt.Sprintf("invalid list value %v", req.Value)
		}
		gotVal := prov[req.Key]
		missing := missingStrings(gotVal, wantList)
		if len(missing) > 0 {
			return false, true, fmt.Sprintf("missing %v (host provides %v)", missing, gotVal)
		}
		return true, true, ""

	case "cpu.vlen_min":
		want, ok := asInt64(req.Value)
		if !ok {
			return false, true, fmt.Sprintf("invalid integer %v", req.Value)
		}
		got, ok := lookupInt64(prov, "cpu.vlen_exact", "cpu.vlen", "cpu.vlen_min")
		if !ok || got < want {
			return false, true, fmt.Sprintf("want >= %d bits, host has %d", want, got)
		}
		return true, true, ""

	case "cpu.vlen_exact":
		want, ok := asInt64(req.Value)
		if !ok {
			return false, true, fmt.Sprintf("invalid integer %v", req.Value)
		}
		got, ok := lookupInt64(prov, "cpu.vlen_exact", "cpu.vlen")
		if !ok || got != want {
			return false, true, fmt.Sprintf("want exact %d bits, host has %d", want, got)
		}
		return true, true, ""

	case "cpu.sme_svl_min":
		want, ok := asInt64(req.Value)
		if !ok {
			return false, true, fmt.Sprintf("invalid integer %v", req.Value)
		}
		got, ok := lookupInt64(prov, "cpu.sme_svl_exact", "cpu.sme_svl", "cpu.sme_svl_min")
		if !ok || got < want {
			return false, true, fmt.Sprintf("want >= %d bits, host has %d", want, got)
		}
		return true, true, ""

	case "cpu.sme_svl_exact":
		want, ok := asInt64(req.Value)
		if !ok {
			return false, true, fmt.Sprintf("invalid integer %v", req.Value)
		}
		got, ok := lookupInt64(prov, "cpu.sme_svl_exact", "cpu.sme_svl")
		if !ok || got != want {
			return false, true, fmt.Sprintf("want exact %d bits, host has %d", want, got)
		}
		return true, true, ""

	case "cpu.verified":
		want, ok := req.Value.(bool)
		if !ok {
			return false, true, fmt.Sprintf("invalid bool %v", req.Value)
		}
		if !want {
			return true, true, ""
		}
		got, _ := prov["cpu.verified"].(bool)
		if !got {
			return false, true, "requires verified target capabilities"
		}
		return true, true, ""

	case "abi.cc":
		want, ok := asString(req.Value)
		if !ok {
			return false, true, fmt.Sprintf("invalid value %v", req.Value)
		}
		if !stringListContainsFold(prov["abi.cc"], want) {
			return false, true, fmt.Sprintf("want %q, host supports %v", want, prov["abi.cc"])
		}
		return true, true, ""

	case "abi.ptr_bits":
		want, ok := asInt64(req.Value)
		if !ok {
			return false, true, fmt.Sprintf("invalid integer %v", req.Value)
		}
		if !int64ListContains(prov["abi.ptr_bits"], want) {
			return false, true, fmt.Sprintf("want %d-bit pointers, host supports %v", want, prov["abi.ptr_bits"])
		}
		return true, true, ""

	case "abi.slices", "machine.boot", "machine.irqchip":
		wantList, ok := asStringSlice(req.Value)
		if !ok || len(wantList) == 0 {
			return false, true, fmt.Sprintf("invalid list %v", req.Value)
		}
		if !stringIntersectionNonEmpty(prov[req.Key], wantList) {
			return false, true, fmt.Sprintf("want one of %v, host provides %v", wantList, prov[req.Key])
		}
		return true, true, ""

	case "mem.page_sizes":
		wantInts, ok := asInt64Slice(req.Value)
		if !ok || len(wantInts) == 0 {
			return false, true, fmt.Sprintf("invalid page_sizes %v", req.Value)
		}
		if !int64IntersectionNonEmpty(prov["mem.page_sizes"], wantInts) {
			return false, true, fmt.Sprintf("want page size in %v, host supports %v", wantInts, prov["mem.page_sizes"])
		}
		return true, true, ""

	case "mem.va_bits_min":
		want, ok := asInt64(req.Value)
		if !ok {
			return false, true, fmt.Sprintf("invalid integer %v", req.Value)
		}
		got, ok := lookupInt64(prov, "mem.va_bits", "mem.va_bits_min")
		if !ok || got < want {
			return false, true, fmt.Sprintf("want >= %d-bit VA, host has %d", want, got)
		}
		return true, true, ""

	case "mem.pa_bits_min":
		want, ok := asInt64(req.Value)
		if !ok {
			return false, true, fmt.Sprintf("invalid integer %v", req.Value)
		}
		got, ok := lookupInt64(prov, "mem.pa_bits", "mem.pa_bits_min")
		if !ok || got < want {
			return false, true, fmt.Sprintf("want >= %d-bit PA/IPA, host has %d", want, got)
		}
		return true, true, ""

	case "mem.tag_bits":
		want, ok := asInt64(req.Value)
		if !ok {
			return false, true, fmt.Sprintf("invalid integer %v", req.Value)
		}
		if want == 0 {
			if _, exists := prov["mem.tag_bits"]; !exists {
				return true, true, ""
			}
			if int64ListContains(prov["mem.tag_bits"], 0) {
				return true, true, ""
			}
		}
		if !int64ListContains(prov["mem.tag_bits"], want) {
			return false, true, fmt.Sprintf("want tag_bits=%d, host supports %v", want, prov["mem.tag_bits"])
		}
		return true, true, ""

	case "mem.model":
		want, ok := asString(req.Value)
		if !ok {
			return false, true, fmt.Sprintf("invalid value %v", req.Value)
		}
		want = strings.ToLower(strings.TrimSpace(want))
		if stringListContainsFold(prov["mem.model"], want) {
			return true, true, ""
		}
		// TSO is strictly stronger than weak ordering.
		if want == "weak" && stringListContainsFold(prov["mem.model"], "tso") {
			return true, true, ""
		}
		return false, true, fmt.Sprintf("want memory model %q, host provides %v", want, prov["mem.model"])

	case "machine.timer_hz":
		want, ok := asInt64(req.Value)
		if !ok || want <= 0 {
			return false, true, fmt.Sprintf("invalid timer_hz %v", req.Value)
		}
		// Cold boot accepts any positive host timer frequency; exact match is enforced in SnapshotPinned.
		got, ok := lookupInt64(prov, "machine.timer_hz")
		if !ok || got <= 0 {
			return false, true, "host does not provide a valid timer_hz"
		}
		return true, true, ""

	default:
		return false, false, ""
	}
}

// isaSatisfies checks architecture-aware partial order hostISA >= reqISA without assuming
// non-monotonic vendor extensions (which are tracked separately in cpu.features/cpu.vendor_ext).
func isaSatisfies(arch, hostISA, reqISA string) bool {
	h := strings.ToLower(strings.TrimSpace(hostISA))
	r := strings.ToLower(strings.TrimSpace(reqISA))
	if h == r {
		return true
	}
	switch arch {
	case "amd64":
		hl, hok := parseX86ISALevel(h)
		rl, rok := parseX86ISALevel(r)
		if hok && rok {
			return hl >= rl
		}
	case "arm64":
		hmaj, hmin, hok := parseARMISALevel(h)
		rmaj, rmin, rok := parseARMISALevel(r)
		if hok && rok {
			if hmaj == rmaj {
				return hmin >= rmin
			}
			// ARMv9.x base implies ARMv8.(5+x) base (e.g. v9.0 >= v8.5, v9.2 >= v8.7);
			// optional extensions like SVE/SME/MTE are gated separately via cpu.features.
			if hmaj == 9 && rmaj == 8 {
				return (5 + hmin) >= rmin
			}
			return false
		}
	case "riscv64":
		hl, hpriv, hok := parseRVISALevel(h)
		rl, rpriv, rok := parseRVISALevel(r)
		if hok && rok {
			if rpriv == "s" && hpriv != "s" {
				return false
			}
			return hl >= rl
		}
	}
	return false
}

func parseX86ISALevel(s string) (int, bool) {
	m := x86ISALevelR.FindStringSubmatch(s)
	if m == nil {
		return 0, false
	}
	if m[1] == "" {
		return 1, true
	}
	v, err := strconv.Atoi(m[1])
	return v, err == nil
}

func parseARMISALevel(s string) (maj, min int, ok bool) {
	m := armISALevelR.FindStringSubmatch(s)
	if m == nil {
		return 0, 0, false
	}
	maj, _ = strconv.Atoi(m[1])
	min, _ = strconv.Atoi(m[2])
	return maj, min, true
}

func parseRVISALevel(s string) (year int, priv string, ok bool) {
	m := rvISALevelR.FindStringSubmatch(s)
	if m == nil {
		return 0, "", false
	}
	year, _ = strconv.Atoi(m[1])
	return year, m[2], true
}

func asString(v any) (string, bool) {
	s, ok := v.(string)
	return s, ok
}

func asStringSlice(v any) ([]string, bool) {
	switch x := v.(type) {
	case string:
		if strings.TrimSpace(x) == "" {
			return nil, true
		}
		return []string{x}, true
	case []string:
		return x, true
	case []any:
		out := make([]string, 0, len(x))
		for _, e := range x {
			s, ok := e.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	default:
		return nil, false
	}
}

func asInt64(v any) (int64, bool) {
	switch x := v.(type) {
	case int:
		return int64(x), true
	case int64:
		return x, true
	case uint64:
		if x > math.MaxInt64 {
			return 0, false
		}
		return int64(x), true
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || math.Trunc(x) != x || x < math.MinInt64 || x > float64(math.MaxInt64) {
			return 0, false
		}
		return int64(x), true
	case json.Number:
		n, err := x.Int64()
		return n, err == nil
	default:
		return 0, false
	}
}

func asInt64Slice(v any) ([]int64, bool) {
	if n, ok := asInt64(v); ok {
		return []int64{n}, true
	}
	switch x := v.(type) {
	case []int:
		out := make([]int64, len(x))
		for i, n := range x {
			out[i] = int64(n)
		}
		return out, true
	case []int64:
		return x, true
	case []any:
		out := make([]int64, 0, len(x))
		for _, e := range x {
			n, ok := asInt64(e)
			if !ok {
				return nil, false
			}
			out = append(out, n)
		}
		return out, true
	default:
		return nil, false
	}
}

func lookupInt64(m map[string]any, keys ...string) (int64, bool) {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if n, ok := asInt64(v); ok {
				return n, true
			}
		}
	}
	return 0, false
}

func stringListContainsFold(v any, want string) bool {
	list, ok := asStringSlice(v)
	if !ok {
		return false
	}
	for _, s := range list {
		if strings.EqualFold(strings.TrimSpace(s), strings.TrimSpace(want)) {
			return true
		}
	}
	return false
}

func stringListContainsNorm(v any, want string, norm func(string) string) bool {
	list, ok := asStringSlice(v)
	if !ok {
		return false
	}
	for _, s := range list {
		if norm(s) == want {
			return true
		}
	}
	return false
}

func stringIntersectionNonEmpty(hostVal any, want []string) bool {
	got, ok := asStringSlice(hostVal)
	if !ok {
		return false
	}
	for _, w := range want {
		for _, g := range got {
			if strings.EqualFold(strings.TrimSpace(g), strings.TrimSpace(w)) {
				return true
			}
		}
	}
	return false
}

func missingStrings(hostVal any, want []string) []string {
	got, _ := asStringSlice(hostVal)
	have := make(map[string]bool, len(got))
	for _, g := range got {
		have[strings.ToLower(strings.TrimSpace(g))] = true
	}
	var missing []string
	for _, w := range want {
		nw := strings.ToLower(strings.TrimSpace(w))
		if nw == "" {
			continue
		}
		if !have[nw] {
			missing = append(missing, w)
		}
	}
	return missing
}

func stringSuperset(hostVal, wantVal any) bool {
	want, ok := asStringSlice(wantVal)
	if !ok {
		return false
	}
	return len(missingStrings(hostVal, want)) == 0
}

func int64ListContains(v any, want int64) bool {
	list, ok := asInt64Slice(v)
	if !ok {
		return false
	}
	return slices.Contains(list, want)
}

func int64IntersectionNonEmpty(hostVal any, want []int64) bool {
	got, ok := asInt64Slice(hostVal)
	if !ok {
		return false
	}
	for _, w := range want {
		if slices.Contains(got, w) {
			return true
		}
	}
	return false
}

func strictValueEqual(a, b any) bool {
	if an, aok := asInt64(a); aok {
		bn, bok := asInt64(b)
		return bok && an == bn
	}
	if as, aok := asString(a); aok {
		bs, bok := asString(b)
		return bok && strings.EqualFold(strings.TrimSpace(as), strings.TrimSpace(bs))
	}
	if ab, aok := a.(bool); aok {
		bb, bok := b.(bool)
		return bok && ab == bb
	}
	// Reject scalar vs slice mismatches; only compare slice-to-slice below.
	if isSliceVal(a) && isSliceVal(b) {
		if sliceLen(a) == 0 && sliceLen(b) == 0 {
			return true
		}
		if al, aok := asInt64SliceStrict(a); aok {
			bl, bok := asInt64SliceStrict(b)
			if !bok || len(al) != len(bl) {
				return false
			}
			ac := slices.Clone(al)
			bc := slices.Clone(bl)
			slices.Sort(ac)
			slices.Sort(bc)
			return slices.Equal(ac, bc)
		}
		if al, aok := asStringSliceStrict(a); aok {
			bl, bok := asStringSliceStrict(b)
			if !bok || len(al) != len(bl) {
				return false
			}
			ac := make([]string, len(al))
			bc := make([]string, len(bl))
			for i := range al {
				ac[i] = strings.ToLower(strings.TrimSpace(al[i]))
				bc[i] = strings.ToLower(strings.TrimSpace(bl[i]))
			}
			slices.Sort(ac)
			slices.Sort(bc)
			return slices.Equal(ac, bc)
		}
	}
	return false
}

func isSliceVal(v any) bool {
	switch v.(type) {
	case []string, []int, []int64, []any:
		return true
	default:
		return false
	}
}

func sliceLen(v any) int {
	switch x := v.(type) {
	case []string:
		return len(x)
	case []int:
		return len(x)
	case []int64:
		return len(x)
	case []any:
		return len(x)
	default:
		return -1
	}
}

func asInt64SliceStrict(v any) ([]int64, bool) {
	if !isSliceVal(v) {
		return nil, false
	}
	return asInt64Slice(v)
}

func asStringSliceStrict(v any) ([]string, bool) {
	if !isSliceVal(v) {
		return nil, false
	}
	return asStringSlice(v)
}

// ParseRequirementFlag parses a CLI --require-feature specification into a TargetRequirement.
// Forms:
//   - "lse" / "avx2" -> critical cpu.features=["lse"]
//   - "optional:bf16" -> non-critical cpu.features=["bf16"]
//   - "key=value" -> critical typed requirement (e.g., mem.va_bits_min=48, mem.page_sizes=4096,16384)
//   - "optional:key=value" -> non-critical typed requirement
func ParseRequirementFlag(spec string) (TargetRequirement, error) {
	s := strings.TrimSpace(spec)
	if s == "" {
		return TargetRequirement{}, errors.New("empty requirement")
	}
	critical := true
	if rest, ok := strings.CutPrefix(s, "optional:"); ok {
		critical = false
		s = strings.TrimSpace(rest)
	}
	if s == "" {
		return TargetRequirement{}, errors.New("empty requirement after optional:")
	}
	if key, val, ok := strings.Cut(s, "="); ok {
		key = strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(val)
		if err := validateTargetKey(key); err != nil {
			return TargetRequirement{}, err
		}
		if val == "" {
			return TargetRequirement{}, fmt.Errorf("requirement %s requires a value", key)
		}
		parsed, err := parseTypedReqVal(key, val)
		if err != nil {
			return TargetRequirement{}, fmt.Errorf("requirement %s: %w", key, err)
		}
		req := TargetRequirement{Key: key, Value: parsed, Critical: critical}
		if err := validateTargetValue(req.Value, 0); err != nil {
			return TargetRequirement{}, fmt.Errorf("requirement %s: %w", key, err)
		}
		return req, nil
	}
	feat := strings.ToLower(s)
	if len(feat) > maxTargetStrLen || hasControlChars(feat) {
		return TargetRequirement{}, fmt.Errorf("invalid feature name %q", sanitizeTargetStr(s))
	}
	return TargetRequirement{
		Key:      "cpu.features",
		Value:    []string{feat},
		Critical: critical,
	}, nil
}

func parseTypedReqVal(key, raw string) (any, error) {
	switch key {
	case "cpu.vlen_min", "cpu.vlen_exact", "cpu.sme_svl_min", "cpu.sme_svl_exact",
		"abi.ptr_bits", "mem.va_bits_min", "mem.pa_bits_min", "mem.tag_bits", "machine.timer_hz":
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("want integer, got %q", raw)
		}
		return n, nil
	case "mem.page_sizes":
		parts := strings.Split(raw, ",")
		out := make([]int64, 0, len(parts))
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			n, err := strconv.ParseInt(p, 10, 64)
			if err != nil || n <= 0 {
				return nil, fmt.Errorf("invalid page size %q", p)
			}
			out = append(out, n)
		}
		if len(out) == 0 {
			return nil, errors.New("empty page_sizes list")
		}
		return out, nil
	case "cpu.features", "cpu.vendor_ext", "abi.slices",
		"machine.boot", "machine.irqchip", "machine.virt_ext", "machine.devices",
		"sec.tee", "sec.errata_safe":
		parts := strings.Split(raw, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			p = strings.ToLower(strings.TrimSpace(p))
			if p != "" {
				out = append(out, p)
			}
		}
		if len(out) == 0 {
			return nil, errors.New("empty list")
		}
		return out, nil
	case "cpu.verified":
		b, err := strconv.ParseBool(raw)
		if err != nil {
			return nil, fmt.Errorf("want bool, got %q", raw)
		}
		return b, nil
	default:
		return raw, nil
	}
}

// MergeRequirement merges req into desc.Requires, combining list-typed requirements of the same
// key and criticality cleanly and replacing scalar requirements of the same key and criticality.
func (t *TargetDescriptor) MergeRequirement(req TargetRequirement) {
	if t == nil {
		return
	}
	isListKey := func(k string) bool {
		switch k {
		case "cpu.features", "cpu.vendor_ext", "abi.slices",
			"machine.boot", "machine.irqchip", "machine.virt_ext", "machine.devices",
			"sec.tee", "sec.errata_safe":
			return true
		default:
			return false
		}
	}
	for i := range t.Requires {
		if t.Requires[i].Key == req.Key && t.Requires[i].Critical == req.Critical {
			if isListKey(req.Key) {
				existing, _ := asStringSlice(t.Requires[i].Value)
				added, _ := asStringSlice(req.Value)
				merged := slices.Clone(existing)
				for _, a := range added {
					if !stringListContainsFold(merged, a) {
						merged = append(merged, a)
					}
				}
				sort.Strings(merged)
				t.Requires[i].Value = merged
				return
			}
			t.Requires[i].Value = cloneTargetVal(req.Value)
			return
		}
	}
	t.Requires = append(t.Requires, TargetRequirement{
		Key:      req.Key,
		Value:    cloneTargetVal(req.Value),
		Critical: req.Critical,
	})
}
