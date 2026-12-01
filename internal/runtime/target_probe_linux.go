//go:build linux

package runtime

import (
	"bufio"
	"os"
	goruntime "runtime"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/kido-sh/kido/internal/engine"
)

func probeHostTargetRaw() *engine.TargetDescriptor {
	arch := engine.NormalizeTargetArch(goruntime.GOARCH)
	pageSize := int64(os.Getpagesize())

	prov := map[string]any{
		"os.name":      "linux",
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
	var uts unix.Utsname
	if unix.Uname(&uts) == nil {
		if rel := strings.TrimSpace(unix.ByteSliceToString(uts.Release[:])); rel != "" {
			prov["os.version"] = rel
		}
	}

	var virtExt []string
	if _, err := os.Stat("/dev/kvm"); err == nil {
		virtExt = append(virtExt, "kvm")
	}

	cpuinfo, _ := os.ReadFile("/proc/cpuinfo")
	switch arch {
	case "arm64":
		prov["os.guests"] = []string{"linux", "darwin"}
		probeLinuxARM64(string(cpuinfo), prov, pinned, pageSize, virtExt)
	case "amd64":
		prov["os.guests"] = []string{"linux"}
		probeLinuxAMD64(string(cpuinfo), prov, pinned, pageSize, virtExt)
	case "riscv64":
		prov["os.guests"] = []string{"linux"}
		probeLinuxRISCV64(string(cpuinfo), prov, pinned, pageSize, virtExt)
	default:
		prov["os.guests"] = []string{"linux"}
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

func probeLinuxARM64(cpuinfo string, prov, pinned map[string]any, hostPage int64, virtExt []string) {
	// Intersect features across all online cores (handles heterogeneous big.LITTLE).
	var coreSets []map[string]bool
	sc := bufio.NewScanner(strings.NewReader(cpuinfo))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok || strings.TrimSpace(k) != "Features" {
			continue
		}
		set := map[string]bool{}
		for _, tok := range strings.Fields(v) {
			if f := normalizeLinuxARM64Feat(tok); f != "" {
				set[f] = true
			}
		}
		coreSets = append(coreSets, set)
	}
	have := map[string]bool{}
	if len(coreSets) > 0 {
		for f := range coreSets[0] {
			all := true
			for _, s := range coreSets[1:] {
				if !s[f] {
					all = false
					break
				}
			}
			if all {
				have[f] = true
			}
		}
	}
	var feats []string
	for f := range have {
		feats = append(feats, f)
	}
	feats = dedupSortStrings(feats)
	if len(feats) > 0 {
		prov["cpu.features"] = feats
	}
	prov["cpu.isa"] = inferARM64ISA(have)
	prov["abi.cc"] = []string{"lp64"}
	prov["mem.page_sizes"] = dedupSortInts([]int64{4096, hostPage})
	if have["mte2"] || have["mte"] {
		prov["mem.tag_bits"] = []int64{0, 4}
	}
	prov["mem.model"] = "weak"
	prov["machine.boot"] = []string{"linux-arm64", "xnu-loader"}
	irq := detectLinuxARM64IRQChip()
	prov["machine.irqchip"] = []string{irq}
	pinned["machine.irqchip"] = irq
	if len(virtExt) > 0 {
		prov["machine.virt_ext"] = virtExt
	}
	prov["machine.devices"] = []string{"virtio-blk", "virtio-fs", "virtio-metal", "virtio-net", "virtio-rng"}
}

func normalizeLinuxARM64Feat(tok string) string {
	switch strings.ToLower(strings.TrimSpace(tok)) {
	case "atomics":
		return "lse"
	case "crc32":
		return "crc32"
	case "asimdrdm":
		return "rdm"
	case "aes":
		return "aes"
	case "pmull":
		return "pmull"
	case "sha1":
		return "sha1"
	case "sha2":
		return "sha2"
	case "sha512":
		return "sha512"
	case "sha3":
		return "sha3"
	case "fphp", "asimdhp":
		return "fp16"
	case "asimdfhm":
		return "fhm"
	case "asimddp":
		return "dotprod"
	case "fcma":
		return "fcma"
	case "jscvt":
		return "jscvt"
	case "lrcpc":
		return "lrcpc"
	case "ilrcpc":
		return "lrcpc2"
	case "dcpop":
		return "dpb"
	case "dcpodp":
		return "dpb2"
	case "flagm":
		return "flagm"
	case "flagm2":
		return "flagm2"
	case "frint":
		return "frintts"
	case "sb":
		return "sb"
	case "paca", "pacg":
		return "pac"
	case "bti":
		return "bti"
	case "bf16":
		return "bf16"
	case "i8mm":
		return "i8mm"
	case "dit":
		return "dit"
	case "uscat":
		return "lse2"
	case "ecv":
		return "ecv"
	case "afp":
		return "afp"
	case "wfxt":
		return "wfxt"
	case "cssc":
		return "cssc"
	case "hbc":
		return "hbc"
	case "sve":
		return "sve"
	case "sve2":
		return "sve2"
	case "sme":
		return "sme"
	case "sme2":
		return "sme2"
	case "mte":
		return "mte"
	case "mte2":
		return "mte2"
	case "rng":
		return "rng"
	default:
		return ""
	}
}

func detectLinuxARM64IRQChip() string {
	if b, err := os.ReadFile("/proc/interrupts"); err == nil {
		s := strings.ToLower(string(b))
		if strings.Contains(s, "gicv3") || strings.Contains(s, "gic-v3") {
			return "gicv3"
		}
		if strings.Contains(s, "gicv2") || strings.Contains(s, "gic-v2") {
			return "gicv2"
		}
	}
	return "gicv3"
}

func probeLinuxAMD64(cpuinfo string, prov, pinned map[string]any, hostPage int64, virtExt []string) {
	have := map[string]bool{}
	var feats []string
	var paBits, vaBits int64
	sc := bufio.NewScanner(strings.NewReader(cpuinfo))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "flags":
			if len(have) > 0 {
				continue
			}
			for _, tok := range strings.Fields(v) {
				switch strings.ToLower(tok) {
				case "vmx":
					virtExt = append(virtExt, "vt-x")
				case "svm":
					virtExt = append(virtExt, "amd-v")
				}
				if f := normalizeLinuxX86Feat(tok); f != "" && !have[f] {
					have[f] = true
					feats = append(feats, f)
				}
			}
		case "address sizes":
			if paBits == 0 {
				paBits, vaBits = parseLinuxAddressSizes(v)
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
	if paBits > 0 {
		prov["mem.pa_bits"] = paBits
		pinned["mem.pa_bits"] = paBits
	}
	if vaBits > 0 {
		prov["mem.va_bits"] = vaBits
		pinned["mem.va_bits"] = vaBits
	}
	prov["mem.model"] = "tso"
	prov["machine.boot"] = []string{"linux-bzimage"}
	prov["machine.irqchip"] = []string{"x86-apic"}
	pinned["machine.irqchip"] = "x86-apic"
	virtExt = dedupSortStrings(virtExt)
	if len(virtExt) > 0 {
		prov["machine.virt_ext"] = virtExt
	}
	prov["machine.devices"] = []string{"virtio-blk", "virtio-fs", "virtio-net", "virtio-rng"}
}

func normalizeLinuxX86Feat(tok string) string {
	switch strings.ToLower(strings.TrimSpace(tok)) {
	case "pni", "sse3":
		return "sse3"
	case "ssse3":
		return "ssse3"
	case "sse4_1":
		return "sse4_1"
	case "sse4_2":
		return "sse4_2"
	case "popcnt":
		return "popcnt"
	case "cx16":
		return "cx16"
	case "lahf_lm":
		return "lahf_lm"
	case "avx":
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
	case "sha_ni":
		return "sha_ni"
	case "pclmulqdq":
		return "pclmulqdq"
	case "vaes":
		return "vaes"
	default:
		return ""
	}
}

func parseLinuxAddressSizes(s string) (paBits, vaBits int64) {
	for _, part := range strings.Split(s, ",") {
		fields := strings.Fields(strings.ToLower(strings.TrimSpace(part)))
		if len(fields) < 3 {
			continue
		}
		n, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil || n <= 0 {
			continue
		}
		if strings.Contains(part, "physical") {
			paBits = n
		} else if strings.Contains(part, "virtual") {
			vaBits = n
		}
	}
	return paBits, vaBits
}

func probeLinuxRISCV64(cpuinfo string, prov, pinned map[string]any, hostPage int64, virtExt []string) {
	var isaLine, mmuLine string
	sc := bufio.NewScanner(strings.NewReader(cpuinfo))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "isa":
			if isaLine == "" {
				isaLine = strings.ToLower(strings.TrimSpace(v))
			}
		case "mmu":
			if mmuLine == "" {
				mmuLine = strings.ToLower(strings.TrimSpace(v))
			}
		}
	}
	var feats, vendorExt []string
	extSet := map[string]bool{}
	if isaLine != "" {
		tokens := strings.Split(isaLine, "_")
		if len(tokens) > 0 {
			// Base ISA token (e.g. "rv64imafdcv" -> single-letter standard extensions after "rv64").
			base := strings.TrimPrefix(tokens[0], "rv64")
			base = strings.TrimPrefix(base, "rv32")
			if strings.ContainsRune(base, 'v') {
				extSet["v"] = true
				feats = append(feats, "v", "v1.0")
			}
		}
		for _, tok := range tokens[1:] {
			if tok == "" {
				continue
			}
			extSet[tok] = true
			switch {
			case tok == "v":
				feats = append(feats, "v", "v1.0")
			case strings.HasPrefix(tok, "z"):
				feats = append(feats, tok)
			case strings.HasPrefix(tok, "x"):
				vendorExt = append(vendorExt, tok)
			case tok == "h" || tok == "sstc" || tok == "svpbmt":
				virtExt = append(virtExt, "rv-"+tok)
			}
		}
	}
	feats = dedupSortStrings(feats)
	vendorExt = dedupSortStrings(vendorExt)
	if len(feats) > 0 {
		prov["cpu.features"] = feats
	}
	if len(vendorExt) > 0 {
		prov["cpu.vendor_ext"] = vendorExt
	}
	switch {
	case extSet["zba"] && extSet["zicond"] && extSet["v"]:
		prov["cpu.isa"] = "rva23u64"
	case extSet["zba"] && extSet["zbb"]:
		prov["cpu.isa"] = "rva22u64"
	default:
		prov["cpu.isa"] = "rva20u64"
	}
	switch mmuLine {
	case "sv39":
		prov["mem.va_bits"] = int64(39)
		pinned["mem.va_bits"] = int64(39)
	case "sv48":
		prov["mem.va_bits"] = int64(48)
		pinned["mem.va_bits"] = int64(48)
	case "sv57":
		prov["mem.va_bits"] = int64(57)
		pinned["mem.va_bits"] = int64(57)
	}
	prov["abi.cc"] = []string{"lp64d", "lp64"}
	prov["mem.page_sizes"] = []int64{hostPage}
	prov["mem.model"] = "weak"
	prov["machine.boot"] = []string{"sbi"}
	virtExt = dedupSortStrings(virtExt)
	if len(virtExt) > 0 {
		prov["machine.virt_ext"] = virtExt
	}
	prov["machine.devices"] = []string{"virtio-blk", "virtio-fs", "virtio-net", "virtio-rng"}
}
