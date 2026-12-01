package runtime

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestCowCreateAndFlatten(t *testing.T) {
	dir := t.TempDir()
	const diskSize = 10*cowBlockSize + 512

	baseData := make([]byte, diskSize)
	for i := range baseData {
		baseData[i] = byte((i*31 + 7) & 0xff)
	}
	clear(baseData[4*cowBlockSize : 6*cowBlockSize])

	imgDisk := filepath.Join(dir, "image-disk.img")
	if err := os.WriteFile(imgDisk, baseData, 0o600); err != nil {
		t.Fatal(err)
	}
	baseLink := filepath.Join(dir, "base.img")
	if err := os.Link(imgDisk, baseLink); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(imgDisk); err != nil {
		t.Fatal(err)
	}

	cowPath := filepath.Join(dir, "disk.cow")
	if err := createCowOverlay(cowPath, diskSize); err != nil {
		t.Fatalf("createCowOverlay: %v", err)
	}

	cowFile, err := os.OpenFile(cowPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	var hdr [cowHeaderSize]byte
	if _, err := cowFile.ReadAt(hdr[:], 0); err != nil {
		t.Fatal(err)
	}
	if string(hdr[0:8]) != cowMagic {
		t.Fatalf("magic = %q, want %q", hdr[0:8], cowMagic)
	}
	dataOff := int64(binary.LittleEndian.Uint64(hdr[24:32]))
	if dataOff != cowBlockSize {
		t.Fatalf("dataOffset = %d, want %d", dataOff, cowBlockSize)
	}

	want := append([]byte(nil), baseData...)
	setDirty := func(blk int64, data []byte) {
		off := blk * cowBlockSize
		if _, err := cowFile.WriteAt(data, dataOff+off); err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		if _, err := cowFile.ReadAt(b[:], cowHeaderSize+blk/8); err != nil {
			t.Fatal(err)
		}
		b[0] |= 1 << uint(blk%8)
		if _, err := cowFile.WriteAt(b[:], cowHeaderSize+blk/8); err != nil {
			t.Fatal(err)
		}
		copy(want[off:off+int64(len(data))], data)
	}

	blk1 := bytes.Repeat([]byte{0xA5}, cowBlockSize)
	setDirty(1, blk1)

	blk2 := make([]byte, cowBlockSize)
	setDirty(2, blk2)

	blk5 := bytes.Repeat([]byte{0x5A}, cowBlockSize)
	setDirty(5, blk5)

	blk10 := bytes.Repeat([]byte{0xCC}, 512)
	setDirty(10, blk10)

	if err := cowFile.Close(); err != nil {
		t.Fatal(err)
	}

	flatPath := filepath.Join(dir, "flat.img")
	if err := flattenCowOverlay(baseLink, cowPath, flatPath); err != nil {
		t.Fatalf("flattenCowOverlay: %v", err)
	}
	got, err := os.ReadFile(flatPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		for i := range want {
			if i >= len(got) || got[i] != want[i] {
				t.Fatalf("flattened mismatch at offset %d (len got=%d want=%d): got 0x%02x want 0x%02x", i, len(got), len(want), got[i], want[i])
			}
		}
		t.Fatalf("flattened length mismatch: got %d want %d", len(got), len(want))
	}
	fi, err := os.Stat(flatPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("flattened mode = %o, want 0600", fi.Mode().Perm())
	}
}

func TestCowRejectsSymlinkAndBadHeaders(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "base.img")
	if err := os.WriteFile(base, make([]byte, 2*cowBlockSize), 0o600); err != nil {
		t.Fatal(err)
	}
	cow := filepath.Join(dir, "disk.cow")
	if err := createCowOverlay(cow, 2*cowBlockSize); err != nil {
		t.Fatal(err)
	}

	link := filepath.Join(dir, "link.cow")
	if err := os.Symlink(cow, link); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "out.img")
	if err := flattenCowOverlay(base, link, dst); !errors.Is(err, unix.ELOOP) {
		t.Fatalf("symlink cow err = %v, want ELOOP", err)
	}

	bad := filepath.Join(dir, "bad.cow")
	if err := os.WriteFile(bad, []byte("NOTACOW1"+string(make([]byte, 64))), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := flattenCowOverlay(base, bad, dst); err == nil {
		t.Fatal("flattenCowOverlay accepted bad magic")
	}
	if err := createCowOverlay(filepath.Join(dir, "unaligned.cow"), 513); err == nil {
		t.Fatal("createCowOverlay accepted unaligned disk size")
	}
}

func TestCow2CreateTombstoneAndMultiLayerFlatten(t *testing.T) {
	dir := t.TempDir()
	const numBlocks = 12
	const diskSize = numBlocks * cowBlockSize

	// Build raw base disk with distinct non-zero byte pattern per block.
	baseData := make([]byte, diskSize)
	for blk := range numBlocks {
		fill := byte(0x10 + blk)
		for i := range cowBlockSize {
			baseData[blk*cowBlockSize+i] = fill
		}
	}
	basePath := filepath.Join(dir, "base.img")
	if err := os.WriteFile(basePath, baseData, 0o600); err != nil {
		t.Fatal(err)
	}
	baseSHA, err := sha256FileNoFollow(basePath)
	if err != nil {
		t.Fatal(err)
	}

	// Build an 8-layer KIDOCOW2 chain (maximum allowed depth = 8).
	parentSHA := baseSHA
	layers := make([]string, cowMaxChainDepth)
	setStateAndData := func(cowPath string, blk int64, state byte, data []byte) {
		f, err := os.OpenFile(cowPath, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil {
			t.Fatal(err)
		}
		meta, err := readCow2Meta(f, st.Size())
		if err != nil {
			t.Fatal(err)
		}
		if data != nil {
			if _, err := f.WriteAt(data, meta.dataOffset+blk*cowBlockSize); err != nil {
				t.Fatal(err)
			}
		}
		byteIdx := cow2HeaderSize + blk/4
		shift := uint((blk % 4) * 2)
		var b [1]byte
		if _, err := f.ReadAt(b[:], byteIdx); err != nil {
			t.Fatal(err)
		}
		b[0] = (b[0] &^ (0x03 << shift)) | ((state & 0x03) << shift)
		if _, err := f.WriteAt(b[:], byteIdx); err != nil {
			t.Fatal(err)
		}
	}

	for i := range cowMaxChainDepth {
		lp := filepath.Join(dir, "layer-"+string(rune('0'+i))+".cow")
		if err := createCow2Overlay(lp, diskSize, parentSHA); err != nil {
			t.Fatalf("create layer %d: %v", i, err)
		}
		// Header must contain ONLY content-addressed SHA-256 parent reference, ZERO host paths!
		hdrBytes, err := os.ReadFile(lp)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(hdrBytes[:cow2HeaderSize], []byte(dir)) || bytes.Contains(hdrBytes[:cow2HeaderSize], []byte("base.img")) {
			t.Fatalf("KIDOCOW2 header leaked host filesystem path")
		}
		// Layer i writes block i with 0x80+i.
		setStateAndData(lp, int64(i), cow2StateAllocated, bytes.Repeat([]byte{byte(0x80 + i)}, cowBlockSize))
		if i == cowMaxChainDepth-1 {
			// Top layer discards (Tombstone 10) block 2 (written by layer 2) and block 10 (parent raw base).
			setStateAndData(lp, 2, cow2StateTombstone, nil)
			setStateAndData(lp, 10, cow2StateTombstone, nil)
		}
		parentSHA, err = cow2LayerDigestFile(lp)
		if err != nil {
			t.Fatal(err)
		}
		layers[i] = lp
	}

	flatPath := filepath.Join(dir, "flat2.img")
	if err := flattenCow2Chain(basePath, layers, flatPath); err != nil {
		t.Fatalf("flattenCow2Chain(depth=8): %v", err)
	}
	got, err := os.ReadFile(flatPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != diskSize {
		t.Fatalf("flattened size = %d, want %d", len(got), diskSize)
	}

	for blk := range numBlocks {
		seg := got[blk*cowBlockSize : (blk+1)*cowBlockSize]
		var want byte
		switch {
		case blk == 2 || blk == 10:
			// Tombstoned blocks MUST return all zeros (zero parent resurrection!).
			want = 0x00
		case blk < cowMaxChainDepth:
			want = byte(0x80 + blk)
		default:
			want = byte(0x10 + blk)
		}
		if !bytes.Equal(seg, bytes.Repeat([]byte{want}, cowBlockSize)) {
			t.Fatalf("block %d first byte = 0x%02x, want 0x%02x", blk, seg[0], want)
		}
	}
}

func TestCow2AdversarialRejections(t *testing.T) {
	dir := t.TempDir()
	const diskSize = 5 * cowBlockSize // 5 blocks -> byte 1 has 3 unused trailing 2-bit slots
	basePath := filepath.Join(dir, "base.img")
	if err := os.WriteFile(basePath, bytes.Repeat([]byte{0x44}, diskSize), 0o600); err != nil {
		t.Fatal(err)
	}
	baseSHA, err := sha256FileNoFollow(basePath)
	if err != nil {
		t.Fatal(err)
	}

	out := filepath.Join(dir, "out.img")

	// 1. Invalid 0b11 block state rejected.
	invPath := filepath.Join(dir, "invalid11.cow")
	if err := createCow2Overlay(invPath, diskSize, baseSHA); err != nil {
		t.Fatal(err)
	}
	f, _ := os.OpenFile(invPath, os.O_RDWR, 0)
	_, _ = f.WriteAt([]byte{0x03}, cow2HeaderSize) // block 0 = 11 (invalid)
	f.Close()
	if err := flattenCowOverlay(basePath, invPath, out); err == nil {
		t.Fatal("expected invalid 0b11 block state to be rejected")
	}

	// 2. Non-zero unused trailing bits rejected.
	trailPath := filepath.Join(dir, "trailing.cow")
	if err := createCow2Overlay(trailPath, diskSize, baseSHA); err != nil {
		t.Fatal(err)
	}
	f, _ = os.OpenFile(trailPath, os.O_RDWR, 0)
	_, _ = f.WriteAt([]byte{0x04}, cow2HeaderSize+1) // bit 2 of byte 1 is unused (block 5)
	f.Close()
	if err := flattenCowOverlay(basePath, trailPath, out); err == nil {
		t.Fatal("expected non-zero trailing state bits to be rejected")
	}

	// 3. Parent SHA-256 mismatch rejected.
	var wrongSHA [32]byte
	wrongSHA[0] = 0xFF
	mismatchPath := filepath.Join(dir, "mismatch.cow")
	if err := createCow2Overlay(mismatchPath, diskSize, wrongSHA); err != nil {
		t.Fatal(err)
	}
	if err := flattenCowOverlay(basePath, mismatchPath, out); err == nil {
		t.Fatal("expected parent SHA-256 mismatch to be rejected")
	}

	// 4. Depth > 8 rejected.
	var nine []string
	pSHA := baseSHA
	for i := range cowMaxChainDepth + 1 {
		lp := filepath.Join(dir, "d-"+string(rune('a'+i))+".cow")
		if err := createCow2Overlay(lp, diskSize, pSHA); err != nil {
			t.Fatal(err)
		}
		pSHA, err = cow2LayerDigestFile(lp)
		if err != nil {
			t.Fatal(err)
		}
		nine = append(nine, lp)
	}
	if err := flattenCow2Chain(basePath, nine, out); err == nil {
		t.Fatal("expected backing chain depth 9 (> 8) to be rejected")
	}

	// 5. Circular backing chain (same file repeated) rejected.
	if err := flattenCow2Chain(basePath, []string{nine[0], nine[0]}, out); err == nil {
		t.Fatal("expected circular backing chain to be rejected")
	}

	// 6. Symlink layer rejected with ELOOP.
	sym := filepath.Join(dir, "sym.cow")
	if err := os.Symlink(nine[0], sym); err != nil {
		t.Fatal(err)
	}
	if err := flattenCowOverlay(basePath, sym, out); !errors.Is(err, unix.ELOOP) {
		t.Fatalf("symlink cow2 err = %v, want ELOOP", err)
	}
}

func TestCow2SparseHashGoldenParityAndLegacyMixedChain(t *testing.T) {
	dir := t.TempDir()

	// 1. Cross-language golden vector matching Rust vmm-linux/src/virtio/cow.rs byte-for-byte.
	const goldenDisk = 5*cowBlockSize + 512
	var parentSHA [32]byte
	for i := range parentSHA {
		parentSHA[i] = 0x42
	}
	goldenPath := filepath.Join(dir, "golden.cow")
	if err := createCow2Overlay(goldenPath, goldenDisk, parentSHA); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(goldenPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _, dataOff, err := cow2Layout(goldenDisk)
	if err != nil {
		f.Close()
		t.Fatal(err)
	}
	if _, err := f.WriteAt(bytes.Repeat([]byte{0xA5}, cowBlockSize), dataOff); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if _, err := f.WriteAt(bytes.Repeat([]byte{0xEE}, cowBlockSize), dataOff+3*cowBlockSize); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if _, err := f.WriteAt(bytes.Repeat([]byte{0x5A}, 512), dataOff+5*cowBlockSize); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte{0x21, 0x04}, cow2HeaderSize); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()

	gotDigest, err := cow2LayerDigestFile(goldenPath)
	if err != nil {
		t.Fatalf("cow2LayerDigestFile(golden): %v", err)
	}
	const wantGoldenHex = "e9365415630d8303158c75e132a952d0c460cbd4fb0407f966ea75592e449996"
	if gotHex := fmt.Sprintf("%x", gotDigest); gotHex != wantGoldenHex {
		t.Fatalf("golden sparse digest = %s, want %s", gotHex, wantGoldenHex)
	}

	badFlag := filepath.Join(dir, "badflag.cow")
	if err := createCow2OverlayWithFlags(badFlag, 8192, parentSHA, 0x2); err == nil {
		t.Fatal("expected createCow2OverlayWithFlags(0x2) to fail")
	}

	// Crafted on-disk flags=0x2 with valid CRC32C must be rejected by readCow2Meta.
	craftedFlag := filepath.Join(dir, "crafted-flag.cow")
	if err := createCow2Overlay(craftedFlag, 8192, parentSHA); err != nil {
		t.Fatal(err)
	}
	cf, err := os.OpenFile(craftedFlag, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	var chdr [cow2HeaderSize]byte
	if _, err := cf.ReadAt(chdr[:], 0); err != nil {
		cf.Close()
		t.Fatal(err)
	}
	binary.LittleEndian.PutUint32(chdr[64:68], 0x2)
	binary.LittleEndian.PutUint32(chdr[68:72], crc32.Checksum(chdr[0:68], castagnoliTable))
	if _, err := cf.WriteAt(chdr[:], 0); err != nil {
		cf.Close()
		t.Fatal(err)
	}
	if _, err := readCow2Meta(cf, 8192); err == nil {
		cf.Close()
		t.Fatal("expected readCow2Meta to reject unknown flags 0x2 with valid CRC")
	}
	cf.Close()

	// cow2Layout rejects diskSize > 1 TiB parity cap with Rust MAX_COW_DISK_BYTES.
	if _, _, _, err := cow2Layout(cow2MaxDiskBytes + cowSectorSize); err == nil {
		t.Fatal("expected cow2Layout to reject disk size > 1 TiB")
	}

	// sha256RegularFile fails closed on negative size or concurrent truncation (short read).
	shortFile := filepath.Join(dir, "short.bin")
	if err := os.WriteFile(shortFile, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	sf, err := os.Open(shortFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sha256RegularFile(sf, -1); err == nil {
		sf.Close()
		t.Fatal("expected sha256RegularFile(-1) to fail")
	}
	if _, err := sha256RegularFile(sf, 100); !errors.Is(err, io.ErrUnexpectedEOF) {
		sf.Close()
		t.Fatalf("sha256RegularFile(short) err = %v, want io.ErrUnexpectedEOF", err)
	}
	sf.Close()

	// 2. Mixed chain: raw base -> legacy flags=0 layer -> sparse flags=1 layer flattens cleanly.
	const diskSize = 4 * cowBlockSize
	basePath := filepath.Join(dir, "base.img")
	if err := os.WriteFile(basePath, bytes.Repeat([]byte{0x11}, diskSize), 0o600); err != nil {
		t.Fatal(err)
	}
	baseSHA, err := sha256FileNoFollow(basePath)
	if err != nil {
		t.Fatal(err)
	}
	legacyPath := filepath.Join(dir, "legacy.cow")
	if err := createCow2OverlayWithFlags(legacyPath, diskSize, baseSHA, 0); err != nil {
		t.Fatal(err)
	}
	legacySHA, err := cow2LayerDigestFile(legacyPath)
	if err != nil {
		t.Fatal(err)
	}
	fullLegacySHA, err := sha256FileNoFollow(legacyPath)
	if err != nil || legacySHA != fullLegacySHA {
		t.Fatalf("legacy layer digest mismatch: got %x, want full-file %x (err=%v)", legacySHA, fullLegacySHA, err)
	}
	sparsePath := filepath.Join(dir, "sparse.cow")
	if err := createCow2Overlay(sparsePath, diskSize, legacySHA); err != nil {
		t.Fatal(err)
	}
	flatOut := filepath.Join(dir, "mixed-flat.img")
	if err := flattenCow2Chain(basePath, []string{legacyPath, sparsePath}, flatOut); err != nil {
		t.Fatalf("flattenCow2Chain(mixed legacy -> sparse): %v", err)
	}
}

func TestDiskModeIsolationAndByteSizeParsing(t *testing.T) {
	if got, err := ResolveDiskMode("", true); err != nil || got != DiskModeEphemeral {
		t.Fatalf("ResolveDiskMode('', true) = %q, %v", got, err)
	}
	if got, err := ResolveDiskMode("auto", true); err != nil || got != DiskModeEphemeral {
		t.Fatalf("ResolveDiskMode(auto, true) = %q, %v", got, err)
	}
	if got, err := ResolveDiskMode("auto", false); err != nil || got != DiskModePersistent {
		t.Fatalf("ResolveDiskMode(auto, false) = %q, %v", got, err)
	}
	if got, err := ResolveDiskMode("ephemeral", false); err != nil || got != DiskModeEphemeral {
		t.Fatalf("ResolveDiskMode(ephemeral, false) = %q, %v", got, err)
	}
	if _, err := ResolveDiskMode("bogus", false); err == nil {
		t.Fatal("expected invalid disk mode to fail")
	}

	if got, err := NormalizeIsolation(""); err != nil || got != IsolationStandard {
		t.Fatalf("NormalizeIsolation('') = %q, %v", got, err)
	}
	if got, err := NormalizeIsolation("strict"); err != nil || got != IsolationStrict {
		t.Fatalf("NormalizeIsolation(strict) = %q, %v", got, err)
	}
	if _, err := NormalizeIsolation("paranoid"); err == nil {
		t.Fatal("expected invalid isolation to fail")
	}

	if DefaultDiskQuotaBytes != 0 {
		t.Fatalf("DefaultDiskQuotaBytes = %d, want 0 (unlimited)", DefaultDiskQuotaBytes)
	}
	if got, err := ParseByteSize("", DefaultDiskQuotaBytes); err != nil || got != 0 {
		t.Fatalf("ParseByteSize('', DefaultDiskQuotaBytes) = %d, %v", got, err)
	}
	if got, err := ParseByteSize("0", DefaultDiskQuotaBytes); err != nil || got != 0 {
		t.Fatalf("ParseByteSize('0', DefaultDiskQuotaBytes) = %d, %v", got, err)
	}
	if got, err := ParseByteSize("", DefaultDiskRAMBudgetBytes); err != nil || got != DefaultDiskRAMBudgetBytes {
		t.Fatalf("ParseByteSize default = %d, %v", got, err)
	}
	if got, err := ParseByteSize("128M", 0); err != nil || got != 128<<20 {
		t.Fatalf("ParseByteSize(128M) = %d, %v", got, err)
	}
	if got, err := ParseByteSize("2G", 0); err != nil || got != 2<<30 {
		t.Fatalf("ParseByteSize(2G) = %d, %v", got, err)
	}
	if _, err := ParseByteSize("-5M", 0); err == nil {
		t.Fatal("expected negative byte size to fail")
	}
	if _, err := ParseByteSize("999999999999T", 0); err == nil {
		t.Fatal("expected overflowing byte size to fail")
	}
}
