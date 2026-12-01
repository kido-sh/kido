package runtime

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"time"
)

const (
	ext4BlkSize    = 4096
	ext4LogBlkSize = 2 // 1024 << 2 = 4096
	ext4InoSize    = 256
	ext4ExtraIsize = 32
	ext4BlksPerGrp = 32768 // 4096 * 8 = 128 MiB per block group
	ext4MinInoGrp  = 8192
	ext4MaxInoGrp  = 32768
	ext4FirstIno   = 11
	ext4RootIno    = 2
	ext4DescSize   = 32
	ext4ValidFS    = 1
	ext4ErrCont    = 1
	ext4OSLinux    = 0
	ext4DynRev     = 1

	ext4IncompatFiletype = 0x0002
	ext4IncompatExtents  = 0x0040
	ext4RoSparseSuper    = 0x0001
	ext4RoLargeFile      = 0x0002
	ext4RoDirNlink       = 0x0020
	ext4RoExtraIsize     = 0x0040

	ext4ExtentsFlag = 0x00080000
	ext4ExtentMagic = 0xf30a
	ext4MaxExtLen   = 32768
	ext4LeafMaxExts = (ext4BlkSize - 12) / 12 // 340
	ext4InlineMax   = 4

	ext4SIFMask = 0xf000
	ext4SIFReg  = 0x8000
	ext4SIFDir  = 0x4000
	ext4SIFLnk  = 0xa000

	ext4FTReg = 1
	ext4FTDir = 2
	ext4FTLnk = 7

	// Linux ext4_inode_is_fast_symlink requires i_size < 60 (reserving trailing NUL in i_block[60]).
	ext4FastSymMax  = 59
	ext4MaxLinks    = 65000
	ext4MaxBlks     = 0x7fffffff
	ext4MinDiskSz   = 64 << 20
	ext4DefDiskSz   = 2 << 30
	ext4MaxDiskSize = int64(ext4MaxBlks) * ext4BlkSize
)

type ext4BlkRun struct {
	start uint32
	count uint32
}

type ext4Group struct {
	idx          uint32
	startBlk     uint32
	totalBlks    uint32
	hasSuper     bool
	blkBitmapBlk uint32
	inoBitmapBlk uint32
	inoTableBlk  uint32
	dataStartBlk uint32
	nextDataBlk  uint32
	freeBlks     uint32
	freeInos     uint32
	usedDirs     uint16
	blkBitmap    []byte
	inoBitmap    []byte
}

type ext4DirRec struct {
	ino      uint32
	fileType uint8
	name     string
}

type ext4Builder struct {
	f           *os.File
	totalBlks   uint32
	numGroups   uint32
	inosPerGrp  uint32
	gdtBlks     uint32
	inoTblBlks  uint32
	groups      []*ext4Group
	nextIno     uint32
	allocGrp    int
	now         uint32
	uuid        [16]byte
	hashSeed    [16]byte
	zeroBlk     [ext4BlkSize]byte
	inodeNums   map[*vfsNode]uint32
	liveRefs    map[*vfsNode]uint32
	writtenInos map[*vfsNode]bool
	totalInos   uint32
}

// buildExt4FromVFS writes a sparse, Linux-kernel-mountable, e2fsck-clean ext4 image of tree to
// diskPath and returns the generated lowercase RFC 4122 v4 root UUID.
func buildExt4FromVFS(tree *vfsTree, diskPath string, requestedSize int64) (string, error) {
	if tree == nil || tree.root == nil {
		return "", errors.New("empty virtual rootfs")
	}

	// Ensure /lost+found exists so e2fsck reports zero warnings.
	if err := tree.EnsureDir("lost+found", 0o700); err != nil {
		return "", err
	}

	// Count unique inodes, exact live directory references per non-directory, and needed data blocks.
	seen := map[*vfsNode]bool{}
	liveRefs := map[*vfsNode]uint32{}
	var neededInos uint64 = ext4FirstIno
	var neededDataBlks uint64
	var countWalk func(n *vfsNode) error
	countWalk = func(n *vfsNode) error {
		if seen[n] {
			return nil
		}
		seen[n] = true
		neededInos++
		switch n.kind {
		case vfsKindReg:
			if n.size > 0 {
				blks := uint64((n.size + ext4BlkSize - 1) / ext4BlkSize)
				neededDataBlks += blks + (blks / ext4MaxExtLen / ext4LeafMaxExts) + 2
			}
		case vfsKindSymlink:
			if len(n.linkDest) >= ext4BlkSize {
				return fmt.Errorf("symlink target length %d exceeds ext4 4 KiB block limit", len(n.linkDest))
			}
			if len(n.linkDest) > ext4FastSymMax {
				neededDataBlks += 1
			}
		case vfsKindDir:
			var dirBytes uint64 = 24 // "." + ".."
			for name, de := range n.children {
				dirBytes += uint64(align4(8 + len(name)))
				if de.node.kind != vfsKindDir {
					liveRefs[de.node]++
					if liveRefs[de.node] > ext4MaxLinks {
						return fmt.Errorf("file exceeds ext4 hard link limit (%d)", ext4MaxLinks)
					}
				}
			}
			neededDataBlks += (dirBytes+ext4BlkSize-1)/ext4BlkSize + 2
			for _, de := range n.children {
				if err := countWalk(de.node); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := countWalk(tree.root); err != nil {
		return "", err
	}

	// Bound requestedSize BEFORE alignment/block arithmetic to prevent overflow.
	const sizeAlign = int64(4 << 20)
	maxAlignedDisk := (ext4MaxDiskSize / sizeAlign) * sizeAlign
	if requestedSize > maxAlignedDisk {
		return "", fmt.Errorf("--size %d bytes exceeds ext4 32-bit block limit", requestedSize)
	}

	minDataBytes := int64(neededDataBlks)*ext4BlkSize*2 + (128 << 20)
	diskSize := requestedSize
	if diskSize <= 0 {
		diskSize = max(ext4DefDiskSz, minDataBytes)
		if diskSize > maxAlignedDisk {
			return "", errors.New("ext4 disk exceeds 32-bit block limit")
		}
	} else if diskSize < ext4MinDiskSz {
		return "", fmt.Errorf("--size %d bytes is smaller than minimum %d bytes", diskSize, ext4MinDiskSz)
	}

	diskSize = ((diskSize + sizeAlign - 1) / sizeAlign) * sizeAlign
	totalBlks64 := uint64(diskSize) / ext4BlkSize
	if totalBlks64 > ext4MaxBlks {
		return "", errors.New("ext4 disk exceeds 32-bit block limit")
	}

	// Choose inosPerGrp and numGroups FIRST, then ensure any trailing block group fits metadata.
	numGroups64 := (totalBlks64 + ext4BlksPerGrp - 1) / ext4BlksPerGrp
	inosPerGrp := uint32(ext4MinInoGrp)
	minTotalInos := neededInos + 4096
	for numGroups64*uint64(inosPerGrp) < minTotalInos {
		if inosPerGrp < ext4MaxInoGrp {
			inosPerGrp += 1024
		} else {
			if requestedSize > 0 {
				return "", fmt.Errorf("--size %d bytes does not fit %d inodes", requestedSize, neededInos)
			}
			numGroups64++
			totalBlks64 = numGroups64 * ext4BlksPerGrp
			if totalBlks64 > ext4MaxBlks {
				return "", errors.New("ext4 disk exceeds 32-bit block limit")
			}
		}
	}

	inoTblBlks := (inosPerGrp*ext4InoSize + ext4BlkSize - 1) / ext4BlkSize
	gdtBlks := uint32((numGroups64*ext4DescSize + ext4BlkSize - 1) / ext4BlkSize)
	minTailBlks := uint64(max(uint32(2048), 2+inoTblBlks+1+gdtBlks+256))
	if rem := totalBlks64 % ext4BlksPerGrp; rem > 0 && rem < minTailBlks {
		totalBlks64 += minTailBlks - rem
		if totalBlks64 > ext4MaxBlks {
			return "", errors.New("ext4 disk exceeds 32-bit block limit")
		}
		numGroups64 = (totalBlks64 + ext4BlksPerGrp - 1) / ext4BlksPerGrp
		gdtBlks = uint32((numGroups64*ext4DescSize + ext4BlkSize - 1) / ext4BlkSize)
	}
	diskSize = int64(totalBlks64) * ext4BlkSize

	// Verify exact usable data blocks across all groups before allocating the image file.
	usableDataBlks := computeUsableDataBlocks(uint32(totalBlks64), uint32(numGroups64), gdtBlks, inoTblBlks)
	if usableDataBlks < neededDataBlks+256 {
		if requestedSize > 0 {
			return "", fmt.Errorf("--size %d bytes is too small for unpacked rootfs (%d usable data blocks, need %d)", requestedSize, usableDataBlks, neededDataBlks+256)
		}
		extraGrps := ((neededDataBlks + 256 - usableDataBlks) / (ext4BlksPerGrp - uint64(inoTblBlks) - 16)) + 1
		numGroups64 += extraGrps
		totalBlks64 = numGroups64 * ext4BlksPerGrp
		if totalBlks64 > ext4MaxBlks {
			return "", errors.New("ext4 disk exceeds 32-bit block limit")
		}
		gdtBlks = uint32((numGroups64*ext4DescSize + ext4BlkSize - 1) / ext4BlkSize)
		diskSize = int64(totalBlks64) * ext4BlkSize
	}

	f, err := os.OpenFile(diskPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	cleanup := true
	defer func() {
		f.Close()
		if cleanup {
			_ = os.Remove(diskPath)
		}
	}()
	if err := f.Truncate(diskSize); err != nil {
		return "", err
	}

	var uuidBytes, seedBytes [16]byte
	if _, err := rand.Read(uuidBytes[:]); err != nil {
		return "", err
	}
	// RFC 4122 version 4 UUID bits.
	uuidBytes[6] = (uuidBytes[6] & 0x0f) | 0x40
	uuidBytes[8] = (uuidBytes[8] & 0x3f) | 0x80
	if _, err := rand.Read(seedBytes[:]); err != nil {
		return "", err
	}

	b := &ext4Builder{
		f:           f,
		totalBlks:   uint32(totalBlks64),
		numGroups:   uint32(numGroups64),
		inosPerGrp:  inosPerGrp,
		gdtBlks:     gdtBlks,
		inoTblBlks:  inoTblBlks,
		nextIno:     ext4FirstIno,
		now:         uint32(time.Now().Unix()),
		uuid:        uuidBytes,
		hashSeed:    seedBytes,
		inodeNums:   make(map[*vfsNode]uint32, len(seen)),
		liveRefs:    liveRefs,
		writtenInos: make(map[*vfsNode]bool, len(seen)),
		totalInos:   uint32(numGroups64) * inosPerGrp,
	}
	if err := b.initGroups(); err != nil {
		return "", err
	}

	// Assign inode 2 to root, inode 11 to /lost+found, and sequential inodes to all other nodes.
	b.inodeNums[tree.root] = ext4RootIno
	b.groups[0].usedDirs++
	if lf, ok := tree.root.children["lost+found"]; ok && lf.node.kind == vfsKindDir {
		ino, err := b.allocInode(true)
		if err != nil {
			return "", err
		}
		b.inodeNums[lf.node] = ino
	}
	if err := b.assignInodes(tree.root); err != nil {
		return "", err
	}
	if err := b.writeTree(tree.root, ext4RootIno); err != nil {
		return "", err
	}
	if err := b.writeMetadata(); err != nil {
		return "", err
	}
	if err := f.Sync(); err != nil {
		return "", err
	}
	cleanup = false
	uuidStr := fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		uuidBytes[0:4], uuidBytes[4:6], uuidBytes[6:8], uuidBytes[8:10], uuidBytes[10:16])
	return uuidStr, nil
}

func computeUsableDataBlocks(totalBlks, numGroups, gdtBlks, inoTblBlks uint32) uint64 {
	var total uint64
	for g := uint32(0); g < numGroups; g++ {
		start := g * ext4BlksPerGrp
		blks := min(uint32(ext4BlksPerGrp), totalBlks-start)
		meta := uint32(2) + inoTblBlks
		if isSparseSuperGroup(g) {
			meta += 1 + gdtBlks
		}
		if blks > meta {
			total += uint64(blks - meta)
		}
	}
	return total
}

func isSparseSuperGroup(g uint32) bool {
	if g == 0 || g == 1 {
		return true
	}
	for _, base := range []uint32{3, 5, 7} {
		v := base
		for v < g && v <= g/base {
			v *= base
		}
		if v == g {
			return true
		}
	}
	return false
}

func (b *ext4Builder) initGroups() error {
	b.groups = make([]*ext4Group, b.numGroups)
	for g := uint32(0); g < b.numGroups; g++ {
		start := g * ext4BlksPerGrp
		rem := b.totalBlks - start
		blks := min(uint32(ext4BlksPerGrp), rem)
		hasSuper := isSparseSuperGroup(g)
		metaBlks := uint32(2) + b.inoTblBlks
		if hasSuper {
			metaBlks += 1 + b.gdtBlks
		}
		if metaBlks >= blks {
			return fmt.Errorf("block group %d too small (%d blocks, need > %d)", g, blks, metaBlks)
		}
		blkBmp := start
		if hasSuper {
			blkBmp = start + 1 + b.gdtBlks
		}
		inoBmp := blkBmp + 1
		inoTbl := inoBmp + 1
		dataStart := inoTbl + b.inoTblBlks

		grp := &ext4Group{
			idx:          g,
			startBlk:     start,
			totalBlks:    blks,
			hasSuper:     hasSuper,
			blkBitmapBlk: blkBmp,
			inoBitmapBlk: inoBmp,
			inoTableBlk:  inoTbl,
			dataStartBlk: dataStart,
			nextDataBlk:  dataStart,
			freeBlks:     blks - metaBlks,
			freeInos:     b.inosPerGrp,
			blkBitmap:    make([]byte, ext4BlkSize),
			inoBitmap:    make([]byte, ext4BlkSize),
		}
		for i := uint32(0); i < metaBlks; i++ {
			setBit(grp.blkBitmap, i)
		}
		for i := blks; i < ext4BlkSize*8; i++ {
			setBit(grp.blkBitmap, i)
		}
		for i := b.inosPerGrp; i < ext4BlkSize*8; i++ {
			setBit(grp.inoBitmap, i)
		}
		if g == 0 {
			for ino := uint32(1); ino < ext4FirstIno; ino++ {
				setBit(grp.inoBitmap, ino-1)
				grp.freeInos--
			}
		}
		b.groups[g] = grp
	}
	return nil
}

func (b *ext4Builder) allocInode(isDir bool) (uint32, error) {
	if b.nextIno > b.totalInos {
		return 0, errors.New("ext4 out of inodes")
	}
	ino := b.nextIno
	b.nextIno++
	gIdx := (ino - 1) / b.inosPerGrp
	local := (ino - 1) % b.inosPerGrp
	grp := b.groups[gIdx]
	setBit(grp.inoBitmap, local)
	grp.freeInos--
	if isDir {
		grp.usedDirs++
	}
	return ino, nil
}

func (b *ext4Builder) allocBlocks(count uint32) ([]ext4BlkRun, error) {
	if count == 0 {
		return nil, nil
	}
	var runs []ext4BlkRun
	rem := count
	for rem > 0 {
		for b.allocGrp < len(b.groups) && b.groups[b.allocGrp].freeBlks == 0 {
			b.allocGrp++
		}
		if b.allocGrp >= len(b.groups) {
			return nil, errors.New("ext4 disk image out of space")
		}
		grp := b.groups[b.allocGrp]
		take := min(rem, grp.freeBlks)
		start := grp.nextDataBlk
		localStart := start - grp.startBlk
		for i := uint32(0); i < take; i++ {
			setBit(grp.blkBitmap, localStart+i)
		}
		grp.nextDataBlk += take
		grp.freeBlks -= take
		runs = append(runs, ext4BlkRun{start: start, count: take})
		rem -= take
	}
	return runs, nil
}

func (b *ext4Builder) assignInodes(dir *vfsNode) error {
	names := sortedDirNames(dir)
	for _, name := range names {
		ch := dir.children[name].node
		if _, exists := b.inodeNums[ch]; !exists {
			ino, err := b.allocInode(ch.kind == vfsKindDir)
			if err != nil {
				return err
			}
			b.inodeNums[ch] = ino
		}
		if ch.kind == vfsKindDir {
			if err := b.assignInodes(ch); err != nil {
				return err
			}
		}
	}
	return nil
}

func (b *ext4Builder) writeTree(dir *vfsNode, parentIno uint32) error {
	dirIno := b.inodeNums[dir]
	names := sortedDirNames(dir)
	recs := make([]ext4DirRec, 0, len(names)+2)
	recs = append(recs,
		ext4DirRec{ino: dirIno, fileType: ext4FTDir, name: "."},
		ext4DirRec{ino: parentIno, fileType: ext4FTDir, name: ".."},
	)
	var subdirCount uint32
	for _, name := range names {
		ch := dir.children[name].node
		chIno := b.inodeNums[ch]
		ft := uint8(ext4FTReg)
		switch ch.kind {
		case vfsKindDir:
			ft = ext4FTDir
			subdirCount++
		case vfsKindSymlink:
			ft = ext4FTLnk
		}
		recs = append(recs, ext4DirRec{ino: chIno, fileType: ft, name: name})
	}

	dirBlocks := encodeDirBlocks(recs)
	runs, err := b.allocBlocks(uint32(len(dirBlocks)))
	if err != nil {
		return err
	}
	blkIdx := 0
	for _, r := range runs {
		for i := uint32(0); i < r.count; i++ {
			if err := b.writeBlock(r.start+i, dirBlocks[blkIdx]); err != nil {
				return err
			}
			blkIdx++
		}
	}

	linkCount := uint32(2) + subdirCount
	if linkCount >= ext4MaxLinks {
		linkCount = 1
	}
	iBlock, metaBlks, err := b.buildExtents(runs)
	if err != nil {
		return err
	}
	totalDataBlks := uint64(len(dirBlocks)) + uint64(metaBlks)
	if err := b.writeInode(dirIno, dir, ext4SIFDir|(dir.mode&0o7777), uint16(linkCount), uint64(len(dirBlocks))*ext4BlkSize, totalDataBlks*8, ext4ExtentsFlag, iBlock); err != nil {
		return err
	}

	for _, name := range names {
		ch := dir.children[name].node
		if ch.kind == vfsKindDir {
			if err := b.writeTree(ch, dirIno); err != nil {
				return err
			}
			continue
		}
		if b.writtenInos[ch] {
			continue
		}
		b.writtenInos[ch] = true
		if err := b.writeLeafNode(b.inodeNums[ch], ch); err != nil {
			return err
		}
	}
	return nil
}

func (b *ext4Builder) writeLeafNode(ino uint32, n *vfsNode) error {
	nlink := b.liveRefs[n]
	if nlink == 0 {
		nlink = 1
	}
	if nlink > ext4MaxLinks {
		return fmt.Errorf("inode %d link count %d exceeds ext4 limit %d", ino, nlink, ext4MaxLinks)
	}
	switch n.kind {
	case vfsKindSymlink:
		target := []byte(n.linkDest)
		if len(target) >= ext4BlkSize {
			return fmt.Errorf("symlink target length %d exceeds ext4 block limit", len(target))
		}
		if len(target) <= ext4FastSymMax {
			var iBlock [60]byte
			copy(iBlock[:], target)
			return b.writeInode(ino, n, ext4SIFLnk|0o777, uint16(nlink), uint64(len(target)), 0, 0, iBlock)
		}
		runs, err := b.allocBlocks(1)
		if err != nil {
			return err
		}
		var blk [ext4BlkSize]byte
		copy(blk[:], target) // remaining byte(s) are NUL terminator
		if err := b.writeBlock(runs[0].start, blk[:]); err != nil {
			return err
		}
		iBlock, metaBlks, err := b.buildExtents(runs)
		if err != nil {
			return err
		}
		return b.writeInode(ino, n, ext4SIFLnk|0o777, uint16(nlink), uint64(len(target)), (1+uint64(metaBlks))*8, ext4ExtentsFlag, iBlock)

	case vfsKindReg:
		if n.size == 0 || n.dataPath == "" {
			iBlock, _, err := b.buildExtents(nil)
			if err != nil {
				return err
			}
			return b.writeInode(ino, n, ext4SIFReg|(n.mode&0o7777), uint16(nlink), 0, 0, ext4ExtentsFlag, iBlock)
		}
		numBlks := uint32((n.size + ext4BlkSize - 1) / ext4BlkSize)
		runs, err := b.allocBlocks(numBlks)
		if err != nil {
			return err
		}
		if err := b.writeFileBlocks(n.dataPath, n.size, runs); err != nil {
			return err
		}
		iBlock, metaBlks, err := b.buildExtents(runs)
		if err != nil {
			return err
		}
		return b.writeInode(ino, n, ext4SIFReg|(n.mode&0o7777), uint16(nlink), uint64(n.size), (uint64(numBlks)+uint64(metaBlks))*8, ext4ExtentsFlag, iBlock)
	default:
		return fmt.Errorf("unsupported vfs node kind %d", n.kind)
	}
}

func (b *ext4Builder) writeFileBlocks(srcPath string, size int64, runs []ext4BlkRun) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()

	var buf [ext4BlkSize]byte
	rem := size
	for _, r := range runs {
		for i := uint32(0); i < r.count && rem > 0; i++ {
			want := min(int64(ext4BlkSize), rem)
			n, rerr := io.ReadFull(src, buf[:want])
			if rerr != nil {
				return fmt.Errorf("read %s: %w", srcPath, rerr)
			}
			if want < ext4BlkSize {
				clear(buf[want:])
			}
			rem -= int64(n)
			if !bytes.Equal(buf[:], b.zeroBlk[:]) {
				if err := b.writeBlock(r.start+i, buf[:]); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

type ext4Extent struct {
	logical uint32
	length  uint16
	phys    uint32
}

func (b *ext4Builder) buildExtents(runs []ext4BlkRun) (iBlock [60]byte, metaBlks uint32, err error) {
	var exts []ext4Extent
	var logical uint32
	for _, r := range runs {
		rem := r.count
		phys := r.start
		for rem > 0 {
			chunk := min(rem, uint32(ext4MaxExtLen))
			exts = append(exts, ext4Extent{logical: logical, length: uint16(chunk), phys: phys})
			logical += chunk
			phys += chunk
			rem -= chunk
		}
	}
	if len(exts) <= ext4InlineMax {
		putExtentHeader(iBlock[0:12], uint16(len(exts)), ext4InlineMax, 0)
		for i, e := range exts {
			putExtent(iBlock[12+i*12:24+i*12], e)
		}
		return iBlock, 0, nil
	}

	type idxEntry struct {
		logical uint32
		leafBlk uint32
	}
	var leaves []idxEntry
	for off := 0; off < len(exts); off += ext4LeafMaxExts {
		end := min(off+ext4LeafMaxExts, len(exts))
		chunk := exts[off:end]
		leafRun, aerr := b.allocBlocks(1)
		if aerr != nil {
			return iBlock, 0, aerr
		}
		leafBlk := leafRun[0].start
		metaBlks++
		var blk [ext4BlkSize]byte
		putExtentHeader(blk[0:12], uint16(len(chunk)), ext4LeafMaxExts, 0)
		for i, e := range chunk {
			putExtent(blk[12+i*12:24+i*12], e)
		}
		if werr := b.writeBlock(leafBlk, blk[:]); werr != nil {
			return iBlock, 0, werr
		}
		leaves = append(leaves, idxEntry{logical: chunk[0].logical, leafBlk: leafBlk})
	}

	if len(leaves) <= ext4InlineMax {
		putExtentHeader(iBlock[0:12], uint16(len(leaves)), ext4InlineMax, 1)
		for i, lf := range leaves {
			putExtentIdx(iBlock[12+i*12:24+i*12], lf.logical, lf.leafBlk)
		}
		return iBlock, metaBlks, nil
	}

	var midNodes []idxEntry
	for off := 0; off < len(leaves); off += ext4LeafMaxExts {
		end := min(off+ext4LeafMaxExts, len(leaves))
		chunk := leaves[off:end]
		midRun, aerr := b.allocBlocks(1)
		if aerr != nil {
			return iBlock, 0, aerr
		}
		midBlk := midRun[0].start
		metaBlks++
		var blk [ext4BlkSize]byte
		putExtentHeader(blk[0:12], uint16(len(chunk)), ext4LeafMaxExts, 1)
		for i, lf := range chunk {
			putExtentIdx(blk[12+i*12:24+i*12], lf.logical, lf.leafBlk)
		}
		if werr := b.writeBlock(midBlk, blk[:]); werr != nil {
			return iBlock, 0, werr
		}
		midNodes = append(midNodes, idxEntry{logical: chunk[0].logical, leafBlk: midBlk})
	}
	if len(midNodes) > ext4InlineMax {
		return iBlock, 0, errors.New("ext4 extent tree exceeds depth-2 capacity")
	}
	putExtentHeader(iBlock[0:12], uint16(len(midNodes)), ext4InlineMax, 2)
	for i, mn := range midNodes {
		putExtentIdx(iBlock[12+i*12:24+i*12], mn.logical, mn.leafBlk)
	}
	return iBlock, metaBlks, nil
}

func putExtentHeader(dst []byte, entries, maxEntries, depth uint16) {
	binary.LittleEndian.PutUint16(dst[0:2], ext4ExtentMagic)
	binary.LittleEndian.PutUint16(dst[2:4], entries)
	binary.LittleEndian.PutUint16(dst[4:6], maxEntries)
	binary.LittleEndian.PutUint16(dst[6:8], depth)
	binary.LittleEndian.PutUint32(dst[8:12], 0)
}

func putExtent(dst []byte, e ext4Extent) {
	binary.LittleEndian.PutUint32(dst[0:4], e.logical)
	binary.LittleEndian.PutUint16(dst[4:6], e.length)
	binary.LittleEndian.PutUint16(dst[6:8], 0)
	binary.LittleEndian.PutUint32(dst[8:12], e.phys)
}

func putExtentIdx(dst []byte, logical, leafBlk uint32) {
	binary.LittleEndian.PutUint32(dst[0:4], logical)
	binary.LittleEndian.PutUint32(dst[4:8], leafBlk)
	binary.LittleEndian.PutUint16(dst[8:10], 0)
	binary.LittleEndian.PutUint16(dst[10:12], 0)
}

func encodeDirBlocks(recs []ext4DirRec) [][]byte {
	var blocks [][]byte
	cur := make([]byte, ext4BlkSize)
	off := 0
	lastOff := -1
	for _, r := range recs {
		recLen := align4(8 + len(r.name))
		if off+recLen > ext4BlkSize {
			if lastOff >= 0 {
				binary.LittleEndian.PutUint16(cur[lastOff+4:lastOff+6], uint16(ext4BlkSize-lastOff))
			}
			blocks = append(blocks, cur)
			cur = make([]byte, ext4BlkSize)
			off = 0
			lastOff = -1
		}
		binary.LittleEndian.PutUint32(cur[off:off+4], r.ino)
		binary.LittleEndian.PutUint16(cur[off+4:off+6], uint16(recLen))
		cur[off+6] = uint8(len(r.name))
		cur[off+7] = r.fileType
		copy(cur[off+8:], r.name)
		lastOff = off
		off += recLen
	}
	if lastOff >= 0 {
		binary.LittleEndian.PutUint16(cur[lastOff+4:lastOff+6], uint16(ext4BlkSize-lastOff))
	}
	blocks = append(blocks, cur)
	return blocks
}

func (b *ext4Builder) writeInode(ino uint32, n *vfsNode, mode uint32, links uint16, size uint64, sectors512 uint64, flags uint32, iBlock [60]byte) error {
	var buf [ext4InoSize]byte
	mtime := uint32(n.mtime)
	if mtime == 0 {
		mtime = b.now
	}
	binary.LittleEndian.PutUint16(buf[0x00:0x02], uint16(mode))
	binary.LittleEndian.PutUint16(buf[0x02:0x04], uint16(n.uid&0xffff))
	binary.LittleEndian.PutUint32(buf[0x04:0x08], uint32(size&0xffffffff))
	binary.LittleEndian.PutUint32(buf[0x08:0x0c], mtime)
	binary.LittleEndian.PutUint32(buf[0x0c:0x10], mtime)
	binary.LittleEndian.PutUint32(buf[0x10:0x14], mtime)
	binary.LittleEndian.PutUint16(buf[0x18:0x1a], uint16(n.gid&0xffff))
	binary.LittleEndian.PutUint16(buf[0x1a:0x1c], links)
	binary.LittleEndian.PutUint32(buf[0x1c:0x20], uint32(sectors512&0xffffffff))
	binary.LittleEndian.PutUint32(buf[0x20:0x24], flags)
	copy(buf[0x28:0x64], iBlock[:])
	if mode&ext4SIFMask == ext4SIFReg {
		binary.LittleEndian.PutUint32(buf[0x6c:0x70], uint32(size>>32))
	}
	binary.LittleEndian.PutUint16(buf[0x78:0x7a], uint16((n.uid>>16)&0xffff))
	binary.LittleEndian.PutUint16(buf[0x7a:0x7c], uint16((n.gid>>16)&0xffff))
	binary.LittleEndian.PutUint16(buf[0x80:0x82], ext4ExtraIsize)
	binary.LittleEndian.PutUint32(buf[0x90:0x94], mtime)

	gIdx := (ino - 1) / b.inosPerGrp
	local := (ino - 1) % b.inosPerGrp
	grp := b.groups[gIdx]
	byteOff := int64(grp.inoTableBlk)*ext4BlkSize + int64(local)*ext4InoSize
	_, err := b.f.WriteAt(buf[:], byteOff)
	return err
}

func (b *ext4Builder) writeMetadata() error {
	var totalFreeBlks, totalFreeInos uint32
	gdt := make([]byte, int(b.gdtBlks)*ext4BlkSize)
	for g, grp := range b.groups {
		totalFreeBlks += grp.freeBlks
		totalFreeInos += grp.freeInos
		off := g * ext4DescSize
		binary.LittleEndian.PutUint32(gdt[off+0x00:off+0x04], grp.blkBitmapBlk)
		binary.LittleEndian.PutUint32(gdt[off+0x04:off+0x08], grp.inoBitmapBlk)
		binary.LittleEndian.PutUint32(gdt[off+0x08:off+0x0c], grp.inoTableBlk)
		binary.LittleEndian.PutUint16(gdt[off+0x0c:off+0x0e], uint16(grp.freeBlks))
		binary.LittleEndian.PutUint16(gdt[off+0x0e:off+0x10], uint16(grp.freeInos))
		binary.LittleEndian.PutUint16(gdt[off+0x10:off+0x12], grp.usedDirs)
		if err := b.writeBlock(grp.blkBitmapBlk, grp.blkBitmap); err != nil {
			return err
		}
		if err := b.writeBlock(grp.inoBitmapBlk, grp.inoBitmap); err != nil {
			return err
		}
	}

	var sb [1024]byte
	binary.LittleEndian.PutUint32(sb[0x00:0x04], b.totalInos)
	binary.LittleEndian.PutUint32(sb[0x04:0x08], b.totalBlks)
	binary.LittleEndian.PutUint32(sb[0x08:0x0c], 0)
	binary.LittleEndian.PutUint32(sb[0x0c:0x10], totalFreeBlks)
	binary.LittleEndian.PutUint32(sb[0x10:0x14], totalFreeInos)
	binary.LittleEndian.PutUint32(sb[0x14:0x18], 0)
	binary.LittleEndian.PutUint32(sb[0x18:0x1c], ext4LogBlkSize)
	binary.LittleEndian.PutUint32(sb[0x1c:0x20], ext4LogBlkSize)
	binary.LittleEndian.PutUint32(sb[0x20:0x24], ext4BlksPerGrp)
	binary.LittleEndian.PutUint32(sb[0x24:0x28], ext4BlksPerGrp)
	binary.LittleEndian.PutUint32(sb[0x28:0x2c], b.inosPerGrp)
	binary.LittleEndian.PutUint32(sb[0x2c:0x30], 0)
	binary.LittleEndian.PutUint32(sb[0x30:0x34], b.now)
	binary.LittleEndian.PutUint16(sb[0x34:0x36], 0)
	binary.LittleEndian.PutUint16(sb[0x36:0x38], 0xffff)
	binary.LittleEndian.PutUint16(sb[0x38:0x3a], ext4Magic)
	binary.LittleEndian.PutUint16(sb[0x3a:0x3c], ext4ValidFS)
	binary.LittleEndian.PutUint16(sb[0x3c:0x3e], ext4ErrCont)
	binary.LittleEndian.PutUint32(sb[0x40:0x44], b.now)
	binary.LittleEndian.PutUint32(sb[0x48:0x4c], ext4OSLinux)
	binary.LittleEndian.PutUint32(sb[0x4c:0x50], ext4DynRev)
	binary.LittleEndian.PutUint32(sb[0x54:0x58], ext4FirstIno)
	binary.LittleEndian.PutUint16(sb[0x58:0x5a], ext4InoSize)
	binary.LittleEndian.PutUint32(sb[0x5c:0x60], 0)
	binary.LittleEndian.PutUint32(sb[0x60:0x64], ext4IncompatFiletype|ext4IncompatExtents)
	binary.LittleEndian.PutUint32(sb[0x64:0x68], ext4RoSparseSuper|ext4RoLargeFile|ext4RoDirNlink|ext4RoExtraIsize)
	copy(sb[0x68:0x78], b.uuid[:])
	copy(sb[0x78:0x88], "kido-root")
	copy(sb[0xec:0xfc], b.hashSeed[:])
	sb[0xfc] = 1
	binary.LittleEndian.PutUint32(sb[0x108:0x10c], b.now)
	binary.LittleEndian.PutUint16(sb[0x15c:0x15e], ext4ExtraIsize)
	binary.LittleEndian.PutUint16(sb[0x15e:0x160], ext4ExtraIsize)

	for _, grp := range b.groups {
		if !grp.hasSuper {
			continue
		}
		binary.LittleEndian.PutUint16(sb[0x5a:0x5c], uint16(grp.idx))
		sbOff := int64(grp.startBlk) * ext4BlkSize
		if grp.idx == 0 {
			sbOff += ext4SuperOffset
		}
		if _, err := b.f.WriteAt(sb[:], sbOff); err != nil {
			return err
		}
		gdtOff := int64(grp.startBlk+1) * ext4BlkSize
		if _, err := b.f.WriteAt(gdt, gdtOff); err != nil {
			return err
		}
	}
	return nil
}

func (b *ext4Builder) writeBlock(blk uint32, data []byte) error {
	_, err := b.f.WriteAt(data, int64(blk)*ext4BlkSize)
	return err
}

func setBit(bmp []byte, bit uint32) {
	bmp[bit>>3] |= 1 << (bit & 7)
}

func align4(n int) int {
	return (n + 3) &^ 3
}

func sortedDirNames(dir *vfsNode) []string {
	names := make([]string, 0, len(dir.children))
	for name := range dir.children {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
