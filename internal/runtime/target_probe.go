package runtime

import (
	"encoding/binary"
	"sort"
	"sync"
	"unsafe"

	"github.com/kido-sh/kido/internal/engine"
)

var (
	cachedHostTargetOnce sync.Once
	cachedHostTargetVal  *engine.TargetDescriptor
	// hostTargetForSnapshot returns the current host's capabilities for snapshot
	// pinning and restore validation. Tests may replace this hook.
	hostTargetForSnapshot = cachedHostTarget
)

// ProbeHostTarget dynamically probes the running host's hardware, OS, memory, and virtualization
// capabilities into a filtered sh.kido.target.v1 descriptor with zero hardcoded silicon tables.
func ProbeHostTarget() *engine.TargetDescriptor {
	desc := probeHostTargetRaw()
	if desc == nil {
		return nil
	}
	return desc.FilterForArch()
}

func cachedHostTarget() *engine.TargetDescriptor {
	cachedHostTargetOnce.Do(func() {
		cachedHostTargetVal = ProbeHostTarget()
	})
	return cachedHostTargetVal
}

// snapshotPinnedTarget extracts a compact, arch-filtered sh.kido.target.v1 descriptor
// containing only SnapshotPinned invariants for persistence in snapshot.json.
func snapshotPinnedTarget(host *engine.TargetDescriptor) *engine.TargetDescriptor {
	if host == nil {
		return nil
	}
	filtered := host.FilterForArch()
	if filtered == nil || len(filtered.SnapshotPinned) == 0 {
		return nil
	}
	return &engine.TargetDescriptor{
		Schema:         engine.TargetSchemaV1,
		SnapshotPinned: filtered.Clone().SnapshotPinned,
	}
}

func hostEndianness() string {
	var x uint16 = 0x0102
	b := (*[2]byte)(unsafe.Pointer(&x))
	if binary.LittleEndian.Uint16(b[:]) == x {
		return "le"
	}
	return "be"
}

func dedupSortStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func dedupSortInts(in []int64) []int64 {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[int64]bool, len(in))
	out := make([]int64, 0, len(in))
	for _, n := range in {
		if n <= 0 || seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func inferARM64ISA(have map[string]bool) string {
	switch {
	case have["cssc"] && have["hbc"] && (have["sme"] || have["sve2"]):
		return "armv9.2-a"
	case have["sve2"] && have["bti"] && have["bf16"]:
		return "armv9.0-a"
	case have["wfxt"] && have["afp"]:
		return "armv8.7-a"
	case have["bf16"] && have["i8mm"]:
		return "armv8.6-a"
	case have["bti"] || have["frintts"] || have["sb"]:
		return "armv8.5-a"
	case have["dit"] || have["flagm"] || have["lse2"]:
		return "armv8.4-a"
	case have["fcma"] || have["jscvt"] || have["lrcpc"] || have["pac"]:
		return "armv8.3-a"
	case have["dotprod"] || have["fp16"] || have["sha3"] || have["sha512"]:
		return "armv8.2-a"
	case have["lse"] || have["rdm"]:
		return "armv8.1-a"
	default:
		return "armv8.0-a"
	}
}

func inferAMD64ISA(have map[string]bool) string {
	v2 := have["cx16"] && have["lahf_lm"] && have["popcnt"] &&
		have["sse3"] && have["sse4_1"] && have["sse4_2"] && have["ssse3"]
	v3 := v2 && have["avx"] && have["avx2"] && have["bmi1"] && have["bmi2"] &&
		have["f16c"] && have["fma"] && have["movbe"] && (have["abm"] || have["lzcnt"])
	v4 := v3 && have["avx512f"] && have["avx512bw"] && have["avx512cd"] &&
		have["avx512dq"] && have["avx512vl"]
	switch {
	case v4:
		return "x86-64-v4"
	case v3:
		return "x86-64-v3"
	case v2:
		return "x86-64-v2"
	default:
		return "x86-64-v1"
	}
}
