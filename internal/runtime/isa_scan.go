package runtime

import (
	"bytes"
	"debug/elf"
	"debug/macho"
	"encoding/binary"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/kido-sh/kido/internal/engine"
)

const (
	scanMaxFiles    = 64
	scanMaxFatArch  = 16
	scanMaxElfShnum = 4096
	scanMaxElfPhnum = 256
	scanMaxNoteCnt  = 16
	scanMaxNoteSize = 256 << 10
	scanMaxShstrSz  = 1 << 20
	scanMaxMachCmds = 4096
	scanMaxMachSz   = 4 << 20
	scanTimeBudget  = 10 * time.Second

	ntGnuPropertyType0 = 5
	gnuPropAarch64F1   = 0xc0000000
	gnuPropX86Feat1And = 0xc0000002
	gnuPropX86ISA1Need = 0xc0008002

	machoCpuSubArm64E   = 2
	machoCpuSubX8664H   = 8
	machoCpuSubMask     = 0x00ffffff
	elfFlagCheriPurecap = 0x00010000
)

// BinaryScanResult summarizes verified ISA/ABI findings from bounded ELF/Mach-O inspection.
type BinaryScanResult struct {
	ScannedFiles int
	Arch         string
	Endian       string
	PtrBits      int
	ISA          string
	ABICC        string
	Slices       []string
	CritFeatures []string
	OptFeatures  []string
}

// ScanBinaryFile inspects one ELF or Mach-O binary file in bounded memory.
func ScanBinaryFile(path string) (*BinaryScanResult, error) {
	f, st, err := openRegularNoBlock(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ScanBinaryReaderForArch(f, st.Size(), "")
}

// ScanBinaryReader inspects one ELF or Mach-O (including Universal FAT) binary from r.
func ScanBinaryReader(r io.ReaderAt, size int64) (*BinaryScanResult, error) {
	return ScanBinaryReaderForArch(r, size, "")
}

// ScanBinaryReaderForArch inspects r, selecting the matching slice in FAT Universal binaries when
// expectedArch is non-empty while still collecting all slice names.
func ScanBinaryReaderForArch(r io.ReaderAt, size int64, expectedArch string) (*BinaryScanResult, error) {
	if size < 4 {
		return nil, nil
	}
	var magic [4]byte
	if _, err := r.ReadAt(magic[:], 0); err != nil {
		return nil, err
	}
	if magic == [4]byte{0x7f, 'E', 'L', 'F'} {
		return scanELF(r, size)
	}
	be := binary.BigEndian.Uint32(magic[:])
	le := binary.LittleEndian.Uint32(magic[:])
	switch {
	case be == macho.MagicFat:
		return scanMachOFat(r, size, expectedArch)
	case le == macho.Magic64 || le == macho.Magic32 || be == macho.Magic64 || be == macho.Magic32:
		return scanMachOSingle(r, size)
	}
	return nil, nil
}

func precheckELFHeader(r io.ReaderAt, size int64) bool {
	if size < 64 {
		return false
	}
	var hdr [64]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return false
	}
	var bo binary.ByteOrder
	switch elf.Data(hdr[5]) {
	case elf.ELFDATA2LSB:
		bo = binary.LittleEndian
	case elf.ELFDATA2MSB:
		bo = binary.BigEndian
	default:
		return false
	}
	var phnum, shnum, shentsize, shstrndx uint16
	var shoff uint64
	switch elf.Class(hdr[4]) {
	case elf.ELFCLASS64:
		shoff = bo.Uint64(hdr[40:48])
		phnum = bo.Uint16(hdr[56:58])
		shentsize = bo.Uint16(hdr[58:60])
		shnum = bo.Uint16(hdr[60:62])
		shstrndx = bo.Uint16(hdr[62:64])
	case elf.ELFCLASS32:
		shoff = uint64(bo.Uint32(hdr[32:36]))
		phnum = bo.Uint16(hdr[44:46])
		shentsize = bo.Uint16(hdr[46:48])
		shnum = bo.Uint16(hdr[48:50])
		shstrndx = bo.Uint16(hdr[50:52])
	default:
		return false
	}
	if phnum > scanMaxElfPhnum || shnum > scanMaxElfShnum {
		return false
	}
	if shnum > 0 && shstrndx < shnum && shentsize >= 40 {
		if shoff > uint64(size) {
			return false
		}
		strHdrOff := shoff + uint64(shstrndx)*uint64(shentsize)
		if strHdrOff < shoff || strHdrOff+uint64(shentsize) > uint64(size) {
			return false
		}
		var sh [64]byte
		readLen := min(int(shentsize), len(sh))
		if _, err := r.ReadAt(sh[:readLen], int64(strHdrOff)); err != nil {
			return false
		}
		var strSz uint64
		if elf.Class(hdr[4]) == elf.ELFCLASS64 {
			strSz = bo.Uint64(sh[32:40])
		} else {
			strSz = uint64(bo.Uint32(sh[20:24]))
		}
		if strSz > scanMaxShstrSz {
			return false
		}
	}
	return true
}

func precheckMachOHeader(r io.ReaderAt, size int64) bool {
	if size < 28 {
		return false
	}
	var hdr [28]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return false
	}
	var bo binary.ByteOrder
	le := binary.LittleEndian.Uint32(hdr[0:4])
	be := binary.BigEndian.Uint32(hdr[0:4])
	switch {
	case le == macho.Magic64 || le == macho.Magic32:
		bo = binary.LittleEndian
	case be == macho.Magic64 || be == macho.Magic32:
		bo = binary.BigEndian
	default:
		return false
	}
	ncmds := bo.Uint32(hdr[16:20])
	sizeofcmds := bo.Uint32(hdr[20:24])
	if ncmds > scanMaxMachCmds || sizeofcmds > scanMaxMachSz {
		return false
	}
	return true
}

func scanELF(r io.ReaderAt, size int64) (*BinaryScanResult, error) {
	if !precheckELFHeader(r, size) {
		return nil, nil
	}
	ef, err := elf.NewFile(r)
	if err != nil {
		return nil, err
	}
	res := &BinaryScanResult{
		ScannedFiles: 1,
		Endian:       "le",
		PtrBits:      64,
	}
	if ef.Data == elf.ELFDATA2MSB {
		res.Endian = "be"
	}
	if ef.Class == elf.ELFCLASS32 {
		res.PtrBits = 32
	}
	eFlags := readELFFlags(r, ef.Class, ef.ByteOrder)

	optFeats := map[string]bool{}
	critFeats := map[string]bool{}
	switch ef.Machine {
	case elf.EM_X86_64:
		res.Arch = "amd64"
		res.ABICC = "sysv"
		isaLvl := 1
		forEachGnuProperty(ef, func(propType uint32, data []byte) {
			if len(data) < 4 {
				return
			}
			bits := ef.ByteOrder.Uint32(data[:4])
			switch propType {
			case gnuPropX86ISA1Need:
				if bits&0x8 != 0 && isaLvl < 4 {
					isaLvl = 4
				} else if bits&0x4 != 0 && isaLvl < 3 {
					isaLvl = 3
				} else if bits&0x2 != 0 && isaLvl < 2 {
					isaLvl = 2
				}
			case gnuPropX86Feat1And:
				if bits&0x1 != 0 {
					optFeats["ibt"] = true
				}
				if bits&0x2 != 0 {
					optFeats["shstk"] = true
				}
			}
		})
		res.ISA = x86ISALevelName(isaLvl)

	case elf.EM_AARCH64:
		res.Arch = "arm64"
		res.ABICC = "lp64"
		res.ISA = "armv8.0-a"
		if eFlags&elfFlagCheriPurecap != 0 {
			res.ISA = "morello"
			res.ABICC = "purecap128"
			res.PtrBits = 128
		}
		forEachGnuProperty(ef, func(propType uint32, data []byte) {
			if propType == gnuPropAarch64F1 && len(data) >= 4 {
				bits := ef.ByteOrder.Uint32(data[:4])
				if bits&0x1 != 0 {
					optFeats["bti"] = true
				}
				if bits&0x2 != 0 {
					optFeats["pac"] = true
				}
			}
		})

	case elf.EM_RISCV:
		if ef.Class == elf.ELFCLASS32 {
			res.Arch = "riscv32"
			res.ABICC = "ilp32d"
		} else {
			res.Arch = "riscv64"
			res.ISA = "rva20u64"
			res.ABICC = "lp64d"
		}
		if eFlags&0x1 != 0 {
			optFeats["rvc"] = true
		}

	default:
		return nil, nil
	}

	res.CritFeatures = sortedMapKeys(critFeats)
	res.OptFeatures = sortedMapKeys(optFeats)
	return res, nil
}

func readELFFlags(r io.ReaderAt, class elf.Class, bo binary.ByteOrder) uint32 {
	var buf [4]byte
	off := int64(0x30)
	if class == elf.ELFCLASS32 {
		off = 0x24
	}
	if _, err := r.ReadAt(buf[:], off); err != nil {
		return 0
	}
	return bo.Uint32(buf[:])
}

func forEachGnuProperty(ef *elf.File, fn func(propType uint32, data []byte)) {
	align := uint64(4)
	if ef.Class == elf.ELFCLASS64 {
		align = 8
	}
	notesRead := 0
	readNote := func(sr io.Reader, size uint64) {
		if notesRead >= scanMaxNoteCnt || size == 0 || size > scanMaxNoteSize {
			return
		}
		notesRead++
		buf, err := io.ReadAll(io.LimitReader(sr, int64(size)))
		if err != nil {
			return
		}
		parseGnuNoteBuffer(buf, ef.ByteOrder, align, fn)
	}
	foundSection := false
	for _, s := range ef.Sections {
		if notesRead >= scanMaxNoteCnt {
			return
		}
		if s.Type == elf.SHT_NOTE && (s.Name == ".note.gnu.property" || strings.Contains(s.Name, "gnu.property")) {
			foundSection = true
			readNote(s.Open(), s.Size)
		}
	}
	if !foundSection {
		for _, p := range ef.Progs {
			if notesRead >= scanMaxNoteCnt {
				return
			}
			if p.Type == elf.PT_NOTE && p.Filesz > 0 && p.Filesz <= scanMaxNoteSize {
				readNote(p.Open(), p.Filesz)
			}
		}
	}
}

func parseGnuNoteBuffer(buf []byte, bo binary.ByteOrder, align uint64, fn func(uint32, []byte)) {
	off := uint64(0)
	for off+12 <= uint64(len(buf)) {
		nameSz := uint64(bo.Uint32(buf[off : off+4]))
		descSz := uint64(bo.Uint32(buf[off+4 : off+8]))
		noteType := bo.Uint32(buf[off+8 : off+12])
		off += 12
		nameEnd := off + nameSz
		if nameEnd > uint64(len(buf)) || nameSz > 64 {
			return
		}
		name := buf[off:nameEnd]
		off = alignUp(nameEnd, 4)
		descEnd := off + descSz
		if descEnd > uint64(len(buf)) {
			return
		}
		if noteType == ntGnuPropertyType0 && bytes.Equal(bytes.TrimRight(name, "\x00"), []byte("GNU")) {
			parseGnuPropDesc(buf[off:descEnd], bo, align, fn)
		}
		off = alignUp(descEnd, 4)
	}
}

func parseGnuPropDesc(desc []byte, bo binary.ByteOrder, align uint64, fn func(uint32, []byte)) {
	off := uint64(0)
	for off+8 <= uint64(len(desc)) {
		pType := bo.Uint32(desc[off : off+4])
		pDatasz := uint64(bo.Uint32(desc[off+4 : off+8]))
		off += 8
		if off+pDatasz > uint64(len(desc)) {
			return
		}
		fn(pType, desc[off:off+pDatasz])
		off = alignUp(off+pDatasz, align)
	}
}

func alignUp(v, align uint64) uint64 {
	if align <= 1 {
		return v
	}
	return (v + align - 1) &^ (align - 1)
}

func scanMachOSingle(r io.ReaderAt, size int64) (*BinaryScanResult, error) {
	if !precheckMachOHeader(r, size) {
		return nil, nil
	}
	mf, err := macho.NewFile(r)
	if err != nil {
		return nil, err
	}
	res := &BinaryScanResult{ScannedFiles: 1, Endian: "le", PtrBits: 64}
	sliceName := machoSliceName(mf.Cpu, mf.SubCpu)
	if sliceName != "" {
		res.Slices = []string{sliceName}
	}
	applyMachOHeader(res, mf.Cpu, mf.SubCpu)
	return res, nil
}

func scanMachOFat(r io.ReaderAt, size int64, expectedArch string) (*BinaryScanResult, error) {
	if size < 8 {
		return nil, nil
	}
	var hdr [8]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	narch := binary.BigEndian.Uint32(hdr[4:8])
	if narch == 0 || narch > scanMaxFatArch {
		return nil, nil
	}
	// Pre-validate every slice header before macho.NewFatFile parses inner Mach-O load commands.
	const fatArchSz = 20
	if int64(8)+int64(narch)*fatArchSz > size {
		return nil, nil
	}
	for i := uint32(0); i < narch; i++ {
		var entry [fatArchSz]byte
		if _, err := r.ReadAt(entry[:], int64(8+i*fatArchSz)); err != nil {
			return nil, nil
		}
		off := int64(binary.BigEndian.Uint32(entry[8:12]))
		sz := int64(binary.BigEndian.Uint32(entry[12:16]))
		if off < 0 || sz < 28 || off+sz > size {
			return nil, nil
		}
		if !precheckMachOHeader(io.NewSectionReader(r, off, sz), sz) {
			return nil, nil
		}
	}
	ff, err := macho.NewFatFile(r)
	if err != nil {
		return nil, err
	}
	res := &BinaryScanResult{ScannedFiles: 1, Endian: "le", PtrBits: 64}
	sliceSet := map[string]bool{}
	matched := false
	for _, a := range ff.Arches {
		if sn := machoSliceName(a.Cpu, a.SubCpu); sn != "" {
			sliceSet[sn] = true
		}
		sliceArch := machoCPUArch(a.Cpu)
		if expectedArch != "" && sliceArch == expectedArch {
			if !matched || (a.Cpu == macho.CpuArm64 && (a.SubCpu&machoCpuSubMask) == machoCpuSubArm64E) {
				applyMachOHeader(res, a.Cpu, a.SubCpu)
				matched = true
			}
		} else if expectedArch == "" && !matched && sliceArch != "" {
			applyMachOHeader(res, a.Cpu, a.SubCpu)
			matched = true
		}
	}
	res.Slices = sortedMapKeys(sliceSet)
	return res, nil
}

func machoCPUArch(cpu macho.Cpu) string {
	switch cpu {
	case macho.CpuArm64:
		return "arm64"
	case macho.CpuAmd64:
		return "amd64"
	default:
		return ""
	}
}

func applyMachOHeader(res *BinaryScanResult, cpu macho.Cpu, sub uint32) {
	subMasked := sub & machoCpuSubMask
	switch cpu {
	case macho.CpuArm64:
		res.Arch = "arm64"
		res.PtrBits = 64
		if subMasked == machoCpuSubArm64E {
			res.ISA = "armv8.3-a"
			res.ABICC = "arm64e"
			res.CritFeatures = []string{"pac"}
		} else {
			res.ISA = "armv8.0-a"
			res.ABICC = "lp64"
		}
	case macho.CpuAmd64:
		res.Arch = "amd64"
		res.PtrBits = 64
		res.ABICC = "sysv"
		if subMasked == machoCpuSubX8664H {
			res.ISA = "x86-64-v3"
		} else {
			res.ISA = "x86-64-v1"
		}
	}
}

func machoSliceName(cpu macho.Cpu, sub uint32) string {
	subMasked := sub & machoCpuSubMask
	switch cpu {
	case macho.CpuArm64:
		if subMasked == machoCpuSubArm64E {
			return "arm64e"
		}
		return "arm64"
	case macho.CpuAmd64:
		if subMasked == machoCpuSubX8664H {
			return "x86_64h"
		}
		return "x86_64"
	default:
		return ""
	}
}

func x86ISALevelName(lvl int) string {
	switch lvl {
	case 4:
		return "x86-64-v4"
	case 3:
		return "x86-64-v3"
	case 2:
		return "x86-64-v2"
	default:
		return "x86-64-v1"
	}
}

func isaRankForArch(arch, isa string) int {
	low := strings.ToLower(isa)
	switch arch {
	case "amd64":
		switch low {
		case "x86-64-v4":
			return 4
		case "x86-64-v3":
			return 3
		case "x86-64-v2":
			return 2
		case "x86-64-v1", "x86-64":
			return 1
		}
	case "arm64":
		switch low {
		case "morello":
			return 100
		case "armv8.3-a":
			return 83
		case "armv8.0-a":
			return 80
		}
	case "riscv64":
		switch low {
		case "rva23u64":
			return 23
		case "rva22u64":
			return 22
		case "rva20u64":
			return 20
		}
	}
	return 0
}

func sortedMapKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// mergeBinaryScan folds one file's scan result into an aggregate scan result.
func mergeBinaryScan(agg, cur *BinaryScanResult, expectedArch string) *BinaryScanResult {
	if cur == nil || cur.Arch == "" {
		return agg
	}
	if expectedArch != "" && cur.Arch != expectedArch {
		return agg
	}
	if agg == nil {
		cp := *cur
		cp.Slices = append([]string(nil), cur.Slices...)
		cp.CritFeatures = append([]string(nil), cur.CritFeatures...)
		cp.OptFeatures = append([]string(nil), cur.OptFeatures...)
		return &cp
	}
	agg.ScannedFiles += cur.ScannedFiles
	if agg.ISA == "" || isaRankForArch(agg.Arch, cur.ISA) > isaRankForArch(agg.Arch, agg.ISA) {
		agg.ISA = cur.ISA
	}
	if cur.ABICC == "arm64e" || cur.ABICC == "purecap128" {
		agg.ABICC = cur.ABICC
	}
	if cur.PtrBits > agg.PtrBits {
		agg.PtrBits = cur.PtrBits
	}
	agg.Slices = dedupSortStrings(append(agg.Slices, cur.Slices...))
	agg.CritFeatures = dedupSortStrings(append(agg.CritFeatures, cur.CritFeatures...))
	agg.OptFeatures = dedupSortStrings(append(agg.OptFeatures, cur.OptFeatures...))
	return agg
}

// ApplyScanToTarget merges verified binary scan results into a sh.kido.target.v1 descriptor.
func ApplyScanToTarget(td *engine.TargetDescriptor, scan *BinaryScanResult) {
	if td == nil || scan == nil || scan.ScannedFiles == 0 {
		return
	}
	if td.Provides == nil {
		td.Provides = map[string]any{}
	}
	td.Provides["cpu.verified"] = true
	if scan.ISA != "" {
		td.MergeRequirement(engine.TargetRequirement{Key: "cpu.isa", Value: scan.ISA, Critical: true})
	}
	if scan.ABICC != "" && scan.ABICC != "lp64" && scan.ABICC != "sysv" {
		td.MergeRequirement(engine.TargetRequirement{Key: "abi.cc", Value: scan.ABICC, Critical: true})
	}
	if scan.PtrBits > 0 {
		td.MergeRequirement(engine.TargetRequirement{Key: "abi.ptr_bits", Value: scan.PtrBits, Critical: true})
	}
	if len(scan.CritFeatures) > 0 {
		td.MergeRequirement(engine.TargetRequirement{Key: "cpu.features", Value: scan.CritFeatures, Critical: true})
	}
	if len(scan.OptFeatures) > 0 {
		td.MergeRequirement(engine.TargetRequirement{Key: "cpu.features", Value: scan.OptFeatures, Critical: false})
	}
	if len(scan.Slices) > 0 {
		td.Provides["abi.slices"] = scan.Slices
	}
}

// scanVFSTreeBinaries inspects up to scanMaxFiles candidate binaries in tree within scanTimeBudget.
func scanVFSTreeBinaries(tree *vfsTree, expectedArch string, cfg engine.ImageConfig) *BinaryScanResult {
	deadline := time.Now().Add(scanTimeBudget)
	var priorityPaths []string
	for _, arg := range append(append([]string(nil), cfg.Entrypoint...), cfg.Cmd...) {
		if strings.HasPrefix(arg, "/") {
			priorityPaths = append(priorityPaths, strings.TrimPrefix(arg, "/"))
		}
	}
	var candidates []*vfsNode
	seen := map[*vfsNode]bool{}
	addCand := func(n *vfsNode) {
		if n == nil || n.kind != vfsKindReg || n.dataPath == "" || n.size < 64 || seen[n] {
			return
		}
		seen[n] = true
		candidates = append(candidates, n)
	}
	for _, p := range priorityPaths {
		if n, err := tree.resolveNode(p, true); err == nil {
			addCand(n)
		}
	}
	for _, dir := range []string{"bin", "usr/bin", "sbin", "usr/sbin", "lib", "usr/lib", "lib64", "usr/lib64"} {
		dn, err := tree.resolveNode(dir, true)
		if err != nil || dn == nil || dn.kind != vfsKindDir {
			continue
		}
		names := make([]string, 0, len(dn.children))
		for name := range dn.children {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			ch := dn.children[name].node
			if ch.kind == vfsKindReg && (ch.mode&0o111 != 0 || strings.HasSuffix(name, ".so") || strings.Contains(name, ".so.")) {
				addCand(ch)
			}
			if len(candidates) >= scanMaxFiles*2 {
				break
			}
		}
		if len(candidates) >= scanMaxFiles*2 {
			break
		}
	}

	var agg *BinaryScanResult
	scanned := 0
	for _, n := range candidates {
		if scanned >= scanMaxFiles || time.Now().After(deadline) {
			break
		}
		f, st, err := openRegularNoBlock(n.dataPath)
		if err != nil {
			continue
		}
		res, rerr := ScanBinaryReaderForArch(f, st.Size(), expectedArch)
		f.Close()
		if rerr == nil && res != nil && res.ScannedFiles > 0 {
			agg = mergeBinaryScan(agg, res, expectedArch)
			scanned++
		}
	}
	return agg
}
