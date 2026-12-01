//go:build darwin

package runtime

import (
	"math/bits"
	"os"
	goruntime "runtime"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/kido-sh/kido/internal/engine"
)

func sysctlStr(name string) string {
	s, err := unix.Sysctl(name)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(s)
}

func sysctlU32(name string) (uint32, bool) {
	v, err := unix.SysctlUint32(name)
	return v, err == nil
}

func sysctlU64(name string) (uint64, bool) {
	v, err := unix.SysctlUint64(name)
	return v, err == nil
}

func probeHostTargetRaw() *engine.TargetDescriptor {
	arch := engine.NormalizeTargetArch(goruntime.GOARCH)
	pageSize := int64(os.Getpagesize())
	if ps, ok := sysctlU64("hw.pagesize"); ok && ps > 0 {
		pageSize = int64(ps)
	} else if ps32, ok := sysctlU32("hw.pagesize"); ok && ps32 > 0 {
		pageSize = int64(ps32)
	}

	prov := map[string]any{
		"os.name":      "darwin",
		"cpu.arch":     arch,
		"cpu.endian":   hostEndianness(),
		"cpu.verified": true,
		"abi.ptr_bits": 64,
	}
	pinned := map[string]any{
		"cpu.arch":      arch,
		"cpu.endian":    hostEndianness(),
		"mem.page_size": pageSize,
	}
	if ver := sysctlStr("kern.osproductversion"); ver != "" {
		prov["os.version"] = ver
	}
	if hz, ok := sysctlU64("hw.tbfrequency"); ok && hz > 0 {
		prov["machine.timer_hz"] = int64(hz)
		pinned["machine.timer_hz"] = int64(hz)
	}
	if va, ok := sysctlU32("machdep.virtual_address_size"); ok && va > 0 {
		prov["mem.va_bits"] = int64(va)
		pinned["mem.va_bits"] = int64(va)
	}

	var virtExt []string
	if hv, ok := sysctlU32("kern.hv_support"); ok && hv == 1 {
		virtExt = append(virtExt, "hvf", "vz")
	}

	switch arch {
	case "arm64":
		prov["os.guests"] = []string{"darwin", "linux"}
		probeDarwinARM64(prov, pinned, pageSize, virtExt)
	case "amd64":
		prov["os.guests"] = []string{"linux"}
		probeDarwinAMD64(prov, pinned, pageSize, virtExt)
	default:
		prov["mem.page_sizes"] = []int64{pageSize}
		if len(virtExt) > 0 {
			prov["machine.virt_ext"] = virtExt
		}
	}

	return &engine.TargetDescriptor{
		Schema:         engine.TargetSchemaV1,
		Provides:       prov,
		SnapshotPinned: pinned,
	}
}

func probeDarwinARM64(prov, pinned map[string]any, hostPage int64, virtExt []string) {
	sysctlFeatures := []struct {
		sysctl string
		feat   string
	}{
		{"hw.optional.arm.FEAT_LSE", "lse"},
		{"hw.optional.armv8_1_atomics", "lse"},
		{"hw.optional.arm.FEAT_CRC32", "crc32"},
		{"hw.optional.armv8_crc32", "crc32"},
		{"hw.optional.arm.FEAT_RDM", "rdm"},
		{"hw.optional.arm.FEAT_AES", "aes"},
		{"hw.optional.arm.FEAT_PMULL", "pmull"},
		{"hw.optional.arm.FEAT_SHA1", "sha1"},
		{"hw.optional.arm.FEAT_SHA256", "sha2"},
		{"hw.optional.arm.FEAT_SHA512", "sha512"},
		{"hw.optional.arm.FEAT_SHA3", "sha3"},
		{"hw.optional.arm.FEAT_FP16", "fp16"},
		{"hw.optional.arm.FEAT_FHM", "fhm"},
		{"hw.optional.arm.FEAT_DotProd", "dotprod"},
		{"hw.optional.arm.FEAT_FCMA", "fcma"},
		{"hw.optional.arm.FEAT_JSCVT", "jscvt"},
		{"hw.optional.arm.FEAT_LRCPC", "lrcpc"},
		{"hw.optional.arm.FEAT_LRCPC2", "lrcpc2"},
		{"hw.optional.arm.FEAT_DPB", "dpb"},
		{"hw.optional.arm.FEAT_DPB2", "dpb2"},
		{"hw.optional.arm.FEAT_FlagM", "flagm"},
		{"hw.optional.arm.FEAT_FlagM2", "flagm2"},
		{"hw.optional.arm.FEAT_FRINTTS", "frintts"},
		{"hw.optional.arm.FEAT_SB", "sb"},
		{"hw.optional.arm.FEAT_PAuth", "pac"},
		{"hw.optional.arm.FEAT_PAuth2", "pauth2"},
		{"hw.optional.arm.FEAT_FPAC", "fpac"},
		{"hw.optional.arm.FEAT_BTI", "bti"},
		{"hw.optional.arm.FEAT_BF16", "bf16"},
		{"hw.optional.arm.FEAT_I8MM", "i8mm"},
		{"hw.optional.arm.FEAT_DIT", "dit"},
		{"hw.optional.arm.FEAT_LSE2", "lse2"},
		{"hw.optional.arm.FEAT_ECV", "ecv"},
		{"hw.optional.arm.FEAT_AFP", "afp"},
		{"hw.optional.arm.FEAT_WFxT", "wfxt"},
		{"hw.optional.arm.FEAT_CSSC", "cssc"},
		{"hw.optional.arm.FEAT_HBC", "hbc"},
		{"hw.optional.arm.FEAT_SVE", "sve"},
		{"hw.optional.arm.FEAT_SVE2", "sve2"},
		{"hw.optional.arm.FEAT_SME", "sme"},
		{"hw.optional.arm.FEAT_SME2", "sme2"},
		{"hw.optional.arm.FEAT_MTE", "mte"},
		{"hw.optional.arm.FEAT_MTE2", "mte2"},
		{"hw.optional.arm.FEAT_RNG", "rng"},
	}
	have := map[string]bool{}
	var feats []string
	for _, sf := range sysctlFeatures {
		if v, ok := sysctlU32(sf.sysctl); ok && v == 1 {
			if !have[sf.feat] {
				have[sf.feat] = true
				feats = append(feats, sf.feat)
			}
		}
	}
	feats = dedupSortStrings(feats)
	if len(feats) > 0 {
		prov["cpu.features"] = feats
	}
	prov["cpu.isa"] = inferARM64ISA(have)

	if svlBytes, ok := sysctlU32("hw.optional.arm.sme_max_svl_b"); ok && svlBytes > 0 {
		svlBits := int64(svlBytes) * 8
		prov["cpu.sme_svl_exact"] = svlBits
		pinned["cpu.sme_svl_exact"] = svlBits
	}

	abiCC := []string{"lp64"}
	if sub, ok := sysctlU32("hw.cpusubtype"); (ok && sub == 2) || have["pac"] {
		abiCC = append(abiCC, "arm64e")
	}
	prov["abi.cc"] = abiCC

	pageSizes := []int64{hostPage}
	var maxIPA uint64
	if sz, ok := sysctlU64("kern.hv.ipa_size_4k"); ok && sz > 0 {
		pageSizes = append(pageSizes, 4096)
		if sz > maxIPA {
			maxIPA = sz
		}
	}
	if sz, ok := sysctlU64("kern.hv.ipa_size_16k"); ok && sz > 0 {
		pageSizes = append(pageSizes, 16384)
		if sz > maxIPA {
			maxIPA = sz
		}
	}
	if sz, ok := sysctlU64("kern.hv.ipa_size_64k"); ok && sz > 0 {
		pageSizes = append(pageSizes, 65536)
		if sz > maxIPA {
			maxIPA = sz
		}
	}
	prov["mem.page_sizes"] = dedupSortInts(pageSizes)
	if maxIPA > 0 {
		paBits := int64(bits.Len64(maxIPA - 1))
		if paBits > 0 {
			prov["mem.pa_bits"] = paBits
			pinned["mem.pa_bits"] = paBits
		}
	}
	if have["mte2"] || have["mte"] {
		prov["mem.tag_bits"] = []int64{0, 4}
	}
	prov["mem.model"] = []string{"weak", "tso"}
	prov["machine.boot"] = []string{"linux-arm64", "xnu-loader"}
	prov["machine.irqchip"] = []string{"gicv3"}
	pinned["machine.irqchip"] = "gicv3"
	if len(virtExt) > 0 {
		prov["machine.virt_ext"] = virtExt
	}
	prov["machine.devices"] = []string{"virtio-blk", "virtio-fs", "virtio-metal", "virtio-net", "virtio-rng"}
}

func probeDarwinAMD64(prov, pinned map[string]any, hostPage int64, virtExt []string) {
	have := map[string]bool{}
	var feats []string
	for _, key := range []string{"machdep.cpu.features", "machdep.cpu.leaf7_features", "machdep.cpu.extfeatures"} {
		raw := sysctlStr(key)
		for _, tok := range strings.Fields(raw) {
			f := normalizeX86Feature(tok)
			if f != "" && !have[f] {
				have[f] = true
				feats = append(feats, f)
			}
		}
	}
	feats = dedupSortStrings(feats)
	if len(feats) > 0 {
		prov["cpu.features"] = feats
	}
	prov["cpu.isa"] = inferAMD64ISA(have)
	prov["abi.cc"] = []string{"sysv", "lp64"}
	prov["mem.page_sizes"] = []int64{hostPage}
	prov["mem.model"] = "tso"
	prov["machine.boot"] = []string{"linux-bzimage"}
	prov["machine.irqchip"] = []string{"x86-apic"}
	pinned["machine.irqchip"] = "x86-apic"
	if len(virtExt) > 0 {
		prov["machine.virt_ext"] = virtExt
	}
	prov["machine.devices"] = []string{"virtio-blk", "virtio-fs", "virtio-net", "virtio-rng"}
}

func normalizeX86Feature(tok string) string {
	switch strings.ToLower(strings.TrimSpace(tok)) {
	case "sse3", "pni":
		return "sse3"
	case "ssse3":
		return "ssse3"
	case "sse4.1", "sse4_1":
		return "sse4_1"
	case "sse4.2", "sse4_2":
		return "sse4_2"
	case "popcnt":
		return "popcnt"
	case "cx16":
		return "cx16"
	case "lahf", "lahf_lm":
		return "lahf_lm"
	case "avx", "avx1.0":
		return "avx"
	case "avx2":
		return "avx2"
	case "bmi1":
		return "bmi1"
	case "bmi2":
		return "bmi2"
	case "f16c":
		return "f16c"
	case "fma":
		return "fma"
	case "movbe":
		return "movbe"
	case "abm":
		return "abm"
	case "lzcnt":
		return "lzcnt"
	case "avx512f":
		return "avx512f"
	case "avx512bw":
		return "avx512bw"
	case "avx512cd":
		return "avx512cd"
	case "avx512dq":
		return "avx512dq"
	case "avx512vl":
		return "avx512vl"
	case "aes":
		return "aes"
	case "sha", "sha_ni":
		return "sha_ni"
	case "pclmulqdq":
		return "pclmulqdq"
	case "vaes":
		return "vaes"
	default:
		return ""
	}
}
