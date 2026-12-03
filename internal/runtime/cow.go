package runtime

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	cowMagic           = "KIDOCOW1"
	cowVersion         = 1
	cow2Magic          = "KIDOCOW2"
	cow2Version        = 2
	cow2FlagSparseHash = 1 << 0
	cow2FlagsMask      = cow2FlagSparseHash
	cow2SparseDomain   = "KIDOCOW2-SPARSE1"
	cowBlockSize       = 4096
	cowSectorSize      = 512
	cowHeaderSize      = 32
	cow2HeaderSize     = 72
	cow2MaxDiskBytes   = 1 << 40
	cowChunkBlks       = 64
	cowMaxChainDepth   = 8

	cow2StateUnallocated = 0
	cow2StateAllocated   = 1
	cow2StateTombstone   = 2
	cow2StateInvalid     = 3

	DiskModeAuto       = "auto"
	DiskModeEphemeral  = "ephemeral"
	DiskModePersistent = "persistent"

	IsolationStandard = "standard"
	IsolationTenant   = "tenant"
	IsolationStrict   = "strict"

	DefaultDiskRAMBudgetBytes = 128 << 20
	DefaultDiskQuotaBytes     = 0 // 0 = unlimited (OSS default)
)

var castagnoliTable = crc32.MakeTable(crc32.Castagnoli)

// NormalizeDiskMode validates a --disk-mode flag value (empty defaults to "auto").
func NormalizeDiskMode(mode string) (string, error) {
	if mode == "" {
		return DiskModeAuto, nil
	}
	switch mode {
	case DiskModeAuto, DiskModeEphemeral, DiskModePersistent:
		return mode, nil
	default:
		return "", fmt.Errorf("invalid --disk-mode %q (expected auto, ephemeral, or persistent)", mode)
	}
}

// ResolveDiskMode deterministically resolves --disk-mode=auto:
// --rm routes to ephemeral; without --rm routes to persistent.
func ResolveDiskMode(mode string, autoRemove bool) (string, error) {
	norm, err := NormalizeDiskMode(mode)
	if err != nil {
		return "", err
	}
	if norm == DiskModeAuto {
		if autoRemove {
			return DiskModeEphemeral, nil
		}
		return DiskModePersistent, nil
	}
	return norm, nil
}

// NormalizeIsolation validates a --isolation profile (empty defaults to "standard").
func NormalizeIsolation(profile string) (string, error) {
	if profile == "" {
		return IsolationStandard, nil
	}
	switch profile {
	case IsolationStandard, IsolationTenant, IsolationStrict:
		return profile, nil
	default:
		return "", fmt.Errorf("invalid --isolation %q (expected standard, tenant, or strict)", profile)
	}
}

func isolationRank(profile string) int {
	switch profile {
	case IsolationStrict:
		return 2
	case IsolationTenant:
		return 1
	default:
		return 0
	}
}

func isHardenedIsolation(profile string) bool {
	return profile == IsolationTenant || profile == IsolationStrict
}

func maxIsolation(a, b string) string {
	if isolationRank(b) > isolationRank(a) {
		return b
	}
	if a == "" {
		return IsolationStandard
	}
	return a
}

// ParseByteSize parses a size flag such as "128M", "2G", "4096K", or raw bytes.
func ParseByteSize(raw string, defaultVal int64) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return defaultVal, nil
	}
	mult := int64(1)
	switch s[len(s)-1] {
	case 'k', 'K':
		mult, s = 1<<10, s[:len(s)-1]
	case 'm', 'M':
		mult, s = 1<<20, s[:len(s)-1]
	case 'g', 'G':
		mult, s = 1<<30, s[:len(s)-1]
	case 't', 'T':
		mult, s = 1<<40, s[:len(s)-1]
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 || n > math.MaxInt64/mult {
		return 0, fmt.Errorf("invalid byte size %q", raw)
	}
	return n * mult, nil
}

func cowLayout(diskSize int64) (numBlocks, bitmapBytes, dataOffset int64, err error) {
	if diskSize < cowSectorSize || diskSize%cowSectorSize != 0 {
		return 0, 0, 0, fmt.Errorf("invalid CoW disk size %d", diskSize)
	}
	numBlocks = (diskSize-1)/cowBlockSize + 1
	bitmapBytes = (numBlocks-1)/8 + 1
	if bitmapBytes > math.MaxInt64-cowHeaderSize-(cowBlockSize-1) {
		return 0, 0, 0, errors.New("CoW header size overflow")
	}
	dataOffset = ((cowHeaderSize + bitmapBytes + cowBlockSize - 1) / cowBlockSize) * cowBlockSize
	if dataOffset > math.MaxInt64-diskSize {
		return 0, 0, 0, errors.New("CoW file size overflow")
	}
	return numBlocks, bitmapBytes, dataOffset, nil
}

func cow2Layout(diskSize int64) (numBlocks, stateBytes, dataOffset int64, err error) {
	if diskSize < cowSectorSize || diskSize%cowSectorSize != 0 || diskSize > cow2MaxDiskBytes {
		return 0, 0, 0, fmt.Errorf("invalid KIDOCOW2 disk size %d", diskSize)
	}
	numBlocks = (diskSize-1)/cowBlockSize + 1
	// 2 bits per block -> 4 blocks per byte.
	stateBytes = (numBlocks-1)/4 + 1
	if stateBytes > math.MaxInt64-cow2HeaderSize-(cowBlockSize-1) {
		return 0, 0, 0, errors.New("KIDOCOW2 header size overflow")
	}
	dataOffset = ((cow2HeaderSize + stateBytes + cowBlockSize - 1) / cowBlockSize) * cowBlockSize
	if dataOffset > math.MaxInt64-diskSize {
		return 0, 0, 0, errors.New("KIDOCOW2 file size overflow")
	}
	return numBlocks, stateBytes, dataOffset, nil
}

func sha256RegularFile(f *os.File, fileSize int64) ([32]byte, error) {
	var zero [32]byte
	if fileSize < 0 {
		return zero, fmt.Errorf("invalid file size %d", fileSize)
	}
	h := sha256.New()
	n, err := io.Copy(h, io.NewSectionReader(f, 0, fileSize))
	if err != nil {
		return zero, err
	}
	if n != fileSize {
		return zero, io.ErrUnexpectedEOF
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

func sha256FileNoFollow(path string) ([32]byte, error) {
	var zero [32]byte
	f, err := openNoFollowReadOnly(path)
	if err != nil {
		return zero, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return zero, err
	}
	if !st.Mode().IsRegular() {
		return zero, fmt.Errorf("%s is not a regular file", path)
	}
	return sha256RegularFile(f, st.Size())
}

func writeZeroRegion(f *os.File, off, length int64) error {
	var zeros [cowBlockSize]byte
	for done := int64(0); done < length; {
		n := min(int64(len(zeros)), length-done)
		if _, err := f.WriteAt(zeros[:n], off+done); err != nil {
			return err
		}
		done += n
	}
	return nil
}

func createCowOverlay(path string, diskSize int64) error {
	_, bitmapBytes, dataOffset, err := cowLayout(diskSize)
	if err != nil {
		return err
	}
	var hdr [cowHeaderSize]byte
	copy(hdr[0:8], cowMagic)
	binary.LittleEndian.PutUint32(hdr[8:12], cowVersion)
	binary.LittleEndian.PutUint32(hdr[12:16], cowBlockSize)
	binary.LittleEndian.PutUint64(hdr[16:24], uint64(diskSize))
	binary.LittleEndian.PutUint64(hdr[24:32], uint64(dataOffset))

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(hdr[:]); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := preallocateCowBitmap(f, cowHeaderSize, bitmapBytes); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := f.Truncate(dataOffset + diskSize); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return err
	}
	return nil
}

// createCow2Overlay creates a KIDOCOW2 persistent overlay containing a 2-bit block state table
// and a content-addressed SHA-256 parent reference (zero host filesystem paths in the header).
func createCow2Overlay(path string, diskSize int64, parentSHA256 [32]byte) error {
	return createCow2OverlayWithFlags(path, diskSize, parentSHA256, cow2FlagSparseHash)
}

func createCow2OverlayWithFlags(path string, diskSize int64, parentSHA256 [32]byte, flags uint32) error {
	var zero [32]byte
	if parentSHA256 == zero {
		return errors.New("KIDOCOW2 requires non-zero parent SHA-256")
	}
	if (flags &^ uint32(cow2FlagsMask)) != 0 {
		return fmt.Errorf("unsupported KIDOCOW2 flags %#x", flags)
	}
	_, stateBytes, dataOffset, err := cow2Layout(diskSize)
	if err != nil {
		return err
	}
	var hdr [cow2HeaderSize]byte
	copy(hdr[0:8], cow2Magic)
	binary.LittleEndian.PutUint32(hdr[8:12], cow2Version)
	binary.LittleEndian.PutUint32(hdr[12:16], cowBlockSize)
	binary.LittleEndian.PutUint64(hdr[16:24], uint64(diskSize))
	binary.LittleEndian.PutUint64(hdr[24:32], uint64(dataOffset))
	copy(hdr[32:64], parentSHA256[:])
	binary.LittleEndian.PutUint32(hdr[64:68], flags)
	binary.LittleEndian.PutUint32(hdr[68:72], crc32.Checksum(hdr[0:68], castagnoliTable))

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(hdr[:]); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := preallocateCowBitmap(f, cow2HeaderSize, stateBytes); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := f.Truncate(dataOffset + diskSize); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return err
	}
	return nil
}

func openNoFollowReadOnly(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil
}

func validateCow2StateTable(table []byte, numBlocks int64) error {
	expected := (numBlocks-1)/4 + 1
	if int64(len(table)) != expected {
		return fmt.Errorf("KIDOCOW2 state table length %d != %d", len(table), expected)
	}
	fullBytes := numBlocks / 4
	for i := int64(0); i < fullBytes; i++ {
		b := table[i]
		if ((b & (b >> 1)) & 0x55) != 0 {
			return fmt.Errorf("corrupt KIDOCOW2 state table: invalid state 0b11 near block %d", i*4)
		}
	}
	rem := int(numBlocks % 4)
	if rem > 0 {
		last := table[fullBytes]
		for lane := 0; lane < rem; lane++ {
			if ((last >> uint(lane*2)) & 0b11) == cow2StateInvalid {
				return fmt.Errorf("corrupt KIDOCOW2 state table: invalid state 0b11 at block %d", fullBytes*4+int64(lane))
			}
		}
		unusedMask := byte(^((1 << uint(rem*2)) - 1))
		if (last & unusedMask) != 0 {
			return errors.New("corrupt KIDOCOW2 state table: non-zero trailing unused bits")
		}
	}
	return nil
}

func cow2BlockState(table []byte, block int64) byte {
	return (table[block/4] >> uint((block%4)*2)) & 0b11
}

type cow2Meta struct {
	fileSize     int64
	inode        inodeKey
	hasInode     bool
	diskSize     int64
	numBlocks    int64
	dataOffset   int64
	flags        uint32
	rawHdr       [cow2HeaderSize]byte
	parentSHA256 [32]byte
	stateTable   []byte
}

func readCow2Meta(f *os.File, parentSize int64) (*cow2Meta, error) {
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("KIDOCOW2 overlay is not a regular file")
	}
	if st.Size() < cow2HeaderSize {
		return nil, fmt.Errorf("KIDOCOW2 overlay too small (%d bytes)", st.Size())
	}
	var hdr [cow2HeaderSize]byte
	if _, err := f.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if string(hdr[0:8]) != cow2Magic {
		return nil, errors.New("invalid KIDOCOW2 magic")
	}
	if v := binary.LittleEndian.Uint32(hdr[8:12]); v != cow2Version {
		return nil, fmt.Errorf("unsupported KIDOCOW2 version %d", v)
	}
	if bs := binary.LittleEndian.Uint32(hdr[12:16]); bs != cowBlockSize {
		return nil, fmt.Errorf("unsupported KIDOCOW2 block size %d", bs)
	}
	wantCRC := binary.LittleEndian.Uint32(hdr[68:72])
	gotCRC := crc32.Checksum(hdr[0:68], castagnoliTable)
	if gotCRC != wantCRC {
		return nil, fmt.Errorf("KIDOCOW2 header CRC mismatch (got %#08x, want %#08x)", gotCRC, wantCRC)
	}
	flags := binary.LittleEndian.Uint32(hdr[64:68])
	if (flags &^ uint32(cow2FlagsMask)) != 0 {
		return nil, fmt.Errorf("unsupported KIDOCOW2 flags %#x", flags)
	}
	rawSize := binary.LittleEndian.Uint64(hdr[16:24])
	rawOff := binary.LittleEndian.Uint64(hdr[24:32])
	if rawSize > math.MaxInt64 || rawOff > math.MaxInt64 {
		return nil, errors.New("KIDOCOW2 header size out of range")
	}
	diskSize := int64(rawSize)
	dataOffset := int64(rawOff)
	if parentSize > 0 && diskSize > parentSize {
		return nil, fmt.Errorf("parent disk (%d B) smaller than KIDOCOW2 disk size (%d B)", parentSize, diskSize)
	}
	var parentSHA [32]byte
	copy(parentSHA[:], hdr[32:64])
	var zero [32]byte
	if parentSHA == zero {
		return nil, errors.New("KIDOCOW2 header missing content-addressed parent SHA-256")
	}
	numBlocks, stateBytes, minDataOff, err := cow2Layout(diskSize)
	if err != nil {
		return nil, err
	}
	if dataOffset < minDataOff || dataOffset%cowBlockSize != 0 {
		return nil, fmt.Errorf("invalid KIDOCOW2 data offset %d", dataOffset)
	}
	if dataOffset > math.MaxInt64-diskSize || st.Size() < dataOffset+diskSize {
		return nil, fmt.Errorf("KIDOCOW2 overlay truncated (%d < %d)", st.Size(), dataOffset+diskSize)
	}
	stateTable := make([]byte, stateBytes)
	if _, err := io.ReadFull(io.NewSectionReader(f, cow2HeaderSize, stateBytes), stateTable); err != nil {
		return nil, err
	}
	if err := validateCow2StateTable(stateTable, numBlocks); err != nil {
		return nil, err
	}
	ino, hasIno := statInodeKey(st)
	return &cow2Meta{
		fileSize:     st.Size(),
		inode:        ino,
		hasInode:     hasIno,
		diskSize:     diskSize,
		numBlocks:    numBlocks,
		dataOffset:   dataOffset,
		flags:        flags,
		rawHdr:       hdr,
		parentSHA256: parentSHA,
		stateTable:   stateTable,
	}, nil
}

func cow2SparseDigest(f *os.File, meta *cow2Meta) ([32]byte, error) {
	var zero [32]byte
	h := sha256.New()
	h.Write([]byte(cow2SparseDomain))
	h.Write(meta.rawHdr[:])
	h.Write(meta.stateTable)

	var idxBuf [8]byte
	var blkBuf [cowBlockSize]byte
	for byteIdx, b := range meta.stateTable {
		if b == 0 {
			continue
		}
		baseBlk := int64(byteIdx) * 4
		for lane := int64(0); lane < 4; lane++ {
			bits := (b >> uint(lane*2)) & 0b11
			if bits != cow2StateAllocated {
				continue
			}
			blk := baseBlk + lane
			if blk >= meta.numBlocks {
				break
			}
			off := blk * cowBlockSize
			blen := min(int64(cowBlockSize), meta.diskSize-off)
			if _, err := io.ReadFull(io.NewSectionReader(f, meta.dataOffset+off, blen), blkBuf[:blen]); err != nil {
				return zero, fmt.Errorf("read KIDOCOW2 allocated block %d for digest: %w", blk, err)
			}
			binary.LittleEndian.PutUint64(idxBuf[:], uint64(blk))
			h.Write(idxBuf[:])
			h.Write(blkBuf[:blen])
		}
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

func cow2LayerDigest(f *os.File, meta *cow2Meta) ([32]byte, error) {
	if (meta.flags & cow2FlagSparseHash) != 0 {
		return cow2SparseDigest(f, meta)
	}
	return sha256RegularFile(f, meta.fileSize)
}

func cow2LayerDigestFile(path string) ([32]byte, error) {
	var zero [32]byte
	f, err := openNoFollowReadOnly(path)
	if err != nil {
		return zero, err
	}
	defer f.Close()
	meta, err := readCow2Meta(f, 0)
	if err != nil {
		return zero, err
	}
	return cow2LayerDigest(f, meta)
}

func readCowMeta(f *os.File, baseSize int64) (diskSize, numBlocks, dataOffset int64, bitmap []byte, err error) {
	st, err := f.Stat()
	if err != nil {
		return 0, 0, 0, nil, err
	}
	if !st.Mode().IsRegular() {
		return 0, 0, 0, nil, errors.New("CoW overlay is not a regular file")
	}
	if st.Size() < cowHeaderSize {
		return 0, 0, 0, nil, fmt.Errorf("CoW overlay too small (%d bytes)", st.Size())
	}
	var hdr [cowHeaderSize]byte
	if _, err := f.ReadAt(hdr[:], 0); err != nil {
		return 0, 0, 0, nil, err
	}
	if string(hdr[0:8]) != cowMagic {
		return 0, 0, 0, nil, errors.New("invalid CoW magic")
	}
	if v := binary.LittleEndian.Uint32(hdr[8:12]); v != cowVersion {
		return 0, 0, 0, nil, fmt.Errorf("unsupported CoW version %d", v)
	}
	if bs := binary.LittleEndian.Uint32(hdr[12:16]); bs != cowBlockSize {
		return 0, 0, 0, nil, fmt.Errorf("unsupported CoW block size %d", bs)
	}
	rawSize := binary.LittleEndian.Uint64(hdr[16:24])
	rawOff := binary.LittleEndian.Uint64(hdr[24:32])
	if rawSize > math.MaxInt64 || rawOff > math.MaxInt64 {
		return 0, 0, 0, nil, errors.New("CoW header size out of range")
	}
	diskSize = int64(rawSize)
	dataOffset = int64(rawOff)
	if diskSize > baseSize {
		return 0, 0, 0, nil, fmt.Errorf("base disk (%d B) smaller than CoW disk size (%d B)", baseSize, diskSize)
	}
	numBlocks, bitmapBytes, minDataOff, err := cowLayout(diskSize)
	if err != nil {
		return 0, 0, 0, nil, err
	}
	if dataOffset < minDataOff || dataOffset%cowBlockSize != 0 {
		return 0, 0, 0, nil, fmt.Errorf("invalid CoW data offset %d", dataOffset)
	}
	if dataOffset > math.MaxInt64-diskSize || st.Size() < dataOffset+diskSize {
		return 0, 0, 0, nil, fmt.Errorf("CoW overlay truncated (%d < %d)", st.Size(), dataOffset+diskSize)
	}
	bitmap = make([]byte, bitmapBytes)
	if _, err := io.ReadFull(io.NewSectionReader(f, cowHeaderSize, bitmapBytes), bitmap); err != nil {
		return 0, 0, 0, nil, err
	}
	return diskSize, numBlocks, dataOffset, bitmap, nil
}

func isAllZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func cowBlockDirty(bitmap []byte, block int64) bool {
	return (bitmap[block/8] & (1 << uint(block%8))) != 0
}

func flattenCowOverlay(basePath, cowPath, dstPath string) error {
	probe, err := openNoFollowReadOnly(cowPath)
	if err != nil {
		return err
	}
	var magic [8]byte
	_, rerr := probe.ReadAt(magic[:], 0)
	probe.Close()
	if rerr == nil && string(magic[:]) == cow2Magic {
		return flattenCow2Chain(basePath, []string{cowPath}, dstPath)
	}
	return flattenCow1Overlay(basePath, cowPath, dstPath)
}

func flattenCow1Overlay(basePath, cowPath, dstPath string) error {
	base, err := openNoFollowReadOnly(basePath)
	if err != nil {
		return err
	}
	defer base.Close()
	baseSt, err := base.Stat()
	if err != nil {
		return err
	}
	if !baseSt.Mode().IsRegular() {
		return errors.New("CoW base disk is not a regular file")
	}

	cow, err := openNoFollowReadOnly(cowPath)
	if err != nil {
		return err
	}
	defer cow.Close()

	diskSize, numBlocks, dataOffset, bitmap, err := readCowMeta(cow, baseSt.Size())
	if err != nil {
		return err
	}

	dst, err := os.OpenFile(dstPath, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	fail := func(err error) error {
		dst.Close()
		os.Remove(dstPath)
		return err
	}

	if err := copySparse(dst, base); err != nil {
		return fail(err)
	}
	if baseSt.Size() != diskSize {
		if err := dst.Truncate(diskSize); err != nil {
			return fail(err)
		}
	}

	buf := make([]byte, cowChunkBlks*cowBlockSize)
	for blk := int64(0); blk < numBlocks; {
		if !cowBlockDirty(bitmap, blk) {
			blk++
			continue
		}
		runStart := blk
		for blk < numBlocks && blk-runStart < cowChunkBlks && cowBlockDirty(bitmap, blk) {
			blk++
		}
		runOff := runStart * cowBlockSize
		runLen := (blk - runStart) * cowBlockSize
		if runOff+runLen > diskSize {
			runLen = diskSize - runOff
		}
		chunk := buf[:runLen]
		if _, err := io.ReadFull(io.NewSectionReader(cow, dataOffset+runOff, runLen), chunk); err != nil {
			return fail(err)
		}
		if err := applyCowChunk(dst, runOff, chunk); err != nil {
			return fail(err)
		}
	}

	if err := dst.Truncate(diskSize); err != nil {
		return fail(err)
	}
	if err := dst.Close(); err != nil {
		os.Remove(dstPath)
		return err
	}
	return nil
}

type inodeKey struct {
	dev uint64
	ino uint64
}

func statInodeKey(st os.FileInfo) (inodeKey, bool) {
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return inodeKey{}, false
	}
	return inodeKey{dev: uint64(sys.Dev), ino: uint64(sys.Ino)}, true
}

// flattenCow2Chain validates and flattens `basePath <- layerPaths[0] <- ... <- layerPaths[k-1]`
// into a single sparse raw disk image at dstPath, enforcing MAX_COW_CHAIN_DEPTH, SHA-256 parent
// links, cycle detection, and 2-bit Tombstone zeroing (no parent block resurrection).
func flattenCow2Chain(basePath string, layerPaths []string, dstPath string) error {
	if len(layerPaths) == 0 {
		return errors.New("KIDOCOW2 chain requires at least one overlay layer")
	}
	if len(layerPaths) > cowMaxChainDepth {
		return fmt.Errorf("KIDOCOW2 chain depth %d exceeds maximum %d", len(layerPaths), cowMaxChainDepth)
	}

	base, err := openNoFollowReadOnly(basePath)
	if err != nil {
		return err
	}
	defer base.Close()
	baseSt, err := base.Stat()
	if err != nil {
		return err
	}
	if !baseSt.Mode().IsRegular() {
		return errors.New("KIDOCOW2 base disk is not a regular file")
	}
	baseSHA, err := sha256RegularFile(base, baseSt.Size())
	if err != nil {
		return err
	}

	seenInodes := map[inodeKey]bool{}
	seenHashes := map[[32]byte]bool{baseSHA: true}
	if k, ok := statInodeKey(baseSt); ok {
		seenInodes[k] = true
	}

	type openedLayer struct {
		file *os.File
		meta *cow2Meta
	}
	layers := make([]openedLayer, 0, len(layerPaths))
	defer func() {
		for _, l := range layers {
			l.file.Close()
		}
	}()

	expectedParentSHA := baseSHA
	parentSize := baseSt.Size()
	for _, lp := range layerPaths {
		f, err := openNoFollowReadOnly(lp)
		if err != nil {
			return err
		}
		meta, err := readCow2Meta(f, parentSize)
		if err != nil {
			f.Close()
			return err
		}
		if meta.hasInode {
			if seenInodes[meta.inode] {
				f.Close()
				return fmt.Errorf("circular KIDOCOW2 backing chain at %s", lp)
			}
			seenInodes[meta.inode] = true
		}
		if meta.parentSHA256 != expectedParentSHA {
			f.Close()
			return fmt.Errorf("KIDOCOW2 layer %s parent SHA-256 mismatch (got %s, want %s)",
				lp, hex.EncodeToString(meta.parentSHA256[:]), hex.EncodeToString(expectedParentSHA[:]))
		}
		layerSHA, err := cow2LayerDigest(f, meta)
		if err != nil {
			f.Close()
			return err
		}
		if seenHashes[layerSHA] || meta.parentSHA256 == layerSHA {
			f.Close()
			return fmt.Errorf("circular KIDOCOW2 backing chain detected at %s", lp)
		}
		seenHashes[layerSHA] = true
		expectedParentSHA = layerSHA
		parentSize = meta.diskSize
		layers = append(layers, openedLayer{file: f, meta: meta})
	}

	diskSize := layers[len(layers)-1].meta.diskSize
	numBlocks := layers[len(layers)-1].meta.numBlocks

	dst, err := os.OpenFile(dstPath, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	fail := func(err error) error {
		dst.Close()
		os.Remove(dstPath)
		return err
	}

	if err := copySparse(dst, base); err != nil {
		return fail(err)
	}
	if baseSt.Size() != diskSize {
		if err := dst.Truncate(diskSize); err != nil {
			return fail(err)
		}
	}

	// Apply layers from oldest to newest so newer Allocated/Tombstone states override older ones.
	buf := make([]byte, cowBlockSize)
	zeros := make([]byte, cowBlockSize)
	for _, layer := range layers {
		for blk := int64(0); blk < numBlocks; blk++ {
			st := cow2BlockState(layer.meta.stateTable, blk)
			off := blk * cowBlockSize
			blen := min(int64(cowBlockSize), diskSize-off)
			switch st {
			case cow2StateUnallocated:
				continue
			case cow2StateAllocated:
				chunk := buf[:blen]
				if _, err := io.ReadFull(io.NewSectionReader(layer.file, layer.meta.dataOffset+off, blen), chunk); err != nil {
					return fail(err)
				}
				if err := applyCowChunk(dst, off, chunk); err != nil {
					return fail(err)
				}
			case cow2StateTombstone:
				if blen == cowBlockSize && ociPunchHole(dst, off, blen) == nil {
					continue
				}
				if _, err := dst.WriteAt(zeros[:blen], off); err != nil {
					return fail(err)
				}
			default:
				return fail(fmt.Errorf("corrupt KIDOCOW2 block state %d at block %d", st, blk))
			}
		}
	}

	if err := dst.Truncate(diskSize); err != nil {
		return fail(err)
	}
	if err := dst.Close(); err != nil {
		os.Remove(dstPath)
		return err
	}
	return nil
}

func applyCowChunk(dst *os.File, baseOff int64, chunk []byte) error {
	for pos := 0; pos < len(chunk); {
		end := min(pos+cowBlockSize, len(chunk))
		if isAllZero(chunk[pos:end]) {
			zeroStart := pos
			for pos < len(chunk) {
				bEnd := min(pos+cowBlockSize, len(chunk))
				if !isAllZero(chunk[pos:bEnd]) {
					break
				}
				pos = bEnd
			}
			spanOff := baseOff + int64(zeroStart)
			spanLen := int64(pos - zeroStart)
			if spanLen%cowBlockSize == 0 && ociPunchHole(dst, spanOff, spanLen) == nil {
				continue
			}
			if _, err := dst.WriteAt(chunk[zeroStart:pos], spanOff); err != nil {
				return err
			}
			continue
		}
		dataStart := pos
		for pos < len(chunk) {
			bEnd := min(pos+cowBlockSize, len(chunk))
			if isAllZero(chunk[pos:bEnd]) {
				break
			}
			pos = bEnd
		}
		if _, err := dst.WriteAt(chunk[dataStart:pos], baseOff+int64(dataStart)); err != nil {
			return err
		}
	}
	return nil
}
