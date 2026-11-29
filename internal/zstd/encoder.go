// Copyright (c) 2026 The kido authors
// SPDX-License-Identifier: Apache-2.0

package zstd

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math/bits"
)

// EncoderLevel selects speed vs compression ratio.
type EncoderLevel int

const (
	SpeedFastest EncoderLevel = iota + 1
	SpeedDefault
	SpeedBetterCompression
	SpeedBestCompression
)

// EOption configures an Encoder.
type EOption func(*encoderOpts) error

type encoderOpts struct {
	level      EncoderLevel
	windowSize int
}

const (
	defEncWindow  = 8 << 20
	encHashLog    = 17
	encHashSize   = 1 << encHashLog
	encHashMask   = encHashSize - 1
	encLongLog    = 16
	encLongSize   = 1 << encLongLog
	encLongMask   = encLongSize - 1
	encChainLimit = 1 << 23 // max 8 MiB chain ring
	encMinMatch   = 4
	encRebaseCap  = 0x70000000 // rebase int32 offsets every ~1.75 GiB
)

// WithEncoderLevel sets the compression effort level.
func WithEncoderLevel(l EncoderLevel) EOption {
	return func(o *encoderOpts) error {
		o.level = l
		return nil
	}
}

// WithWindowSize sets the LZ77 sliding window size (power of two in [1 KiB, 128 MiB]).
func WithWindowSize(n int) EOption {
	return func(o *encoderOpts) error {
		if n < minWindowSize || n > int(defMaxWindow) {
			return errors.New("zstd: invalid encoder window size")
		}
		o.windowSize = n
		return nil
	}
}

// WithEncoderConcurrency is accepted for API compatibility.
func WithEncoderConcurrency(n int) EOption {
	return func(*encoderOpts) error {
		if n < 0 {
			return errors.New("zstd: negative encoder concurrency")
		}
		return nil
	}
}

// WithConcurrentBlocks is accepted for API compatibility.
func WithConcurrentBlocks(bool) EOption {
	return func(*encoderOpts) error { return nil }
}

type lzSeq struct {
	litLen uint32
	matLen uint32
	ofVal  uint32 // encoded RFC 8878 offset value (1..3 repeat, >3 actual+3)
}

// Encoder is a pure-Go, zero-dependency RFC 8878 Zstandard encoder.
type Encoder struct {
	w          io.Writer
	level      EncoderLevel
	windowSize int
	maxProbes  int
	lazyMatch  bool

	// Streaming state
	started bool
	closed  bool
	hash    xxh64
	pending []byte // buffered uncompressed bytes up to maxBlockSize

	// Sliding window buffer holding up to 2*windowSize bytes
	win     []byte
	winOff  int64 // stream offset of win[0]
	baseOff int64 // base offset for int32 entries in hashTbl/longTbl/chain
	hashTbl []int32
	longTbl []int32
	chain   []int32
	chainSz int
	chainMk int

	// Frame-persistent repeat state
	rep     [3]uint32
	prevHuf hufEncTable
	prevLL  fseEncTable
	prevOF  fseEncTable
	prevML  fseEncTable
	hasLL   bool
	hasOF   bool
	hasML   bool

	// Per-block scratch
	seqs   []lzSeq
	lits   []byte
	blkOut []byte
	litOut []byte
	seqOut []byte
	bitWr  revBitWriter
}

// NewWriter creates a Zstandard streaming Encoder writing to w.
// If w is nil, the Encoder may be used with EncodeAll.
func NewWriter(w io.Writer, opts ...EOption) (*Encoder, error) {
	cfg := encoderOpts{
		level:      SpeedDefault,
		windowSize: defEncWindow,
	}
	for _, opt := range opts {
		if err := opt(&cfg); err != nil {
			return nil, err
		}
	}
	// Round windowSize up to power of two for compact RFC 8878 descriptor.
	ws := roundUpPow2(cfg.windowSize)
	if ws < minWindowSize {
		ws = minWindowSize
	}
	if ws > int(defMaxWindow) {
		ws = int(defMaxWindow)
	}

	probes := 8
	lazy := false
	switch cfg.level {
	case SpeedFastest:
		probes = 2
	case SpeedDefault:
		probes = 8
	case SpeedBetterCompression:
		probes = 20
		lazy = true
	case SpeedBestCompression:
		probes = 32
		lazy = true
	}

	chainSz := ws
	if chainSz > encChainLimit {
		chainSz = encChainLimit
	}
	return &Encoder{
		w:          w,
		level:      cfg.level,
		windowSize: ws,
		maxProbes:  probes,
		lazyMatch:  lazy,
		chainSz:    chainSz,
		chainMk:    chainSz - 1,
		pending:    make([]byte, 0, maxBlockSize),
	}, nil
}

func roundUpPow2(v int) int {
	if v <= 1 {
		return 1
	}
	return 1 << bits.Len(uint(v-1))
}

func (e *Encoder) resetFrame(singleSeg bool, fcs uint64) []byte {
	e.hash.reset()
	e.rep = [3]uint32{1, 4, 8}
	e.prevHuf.valid = false
	e.hasLL = false
	e.hasOF = false
	e.hasML = false
	e.win = e.win[:0]
	e.winOff = 0
	e.baseOff = 0
	if e.hashTbl == nil {
		e.hashTbl = make([]int32, encHashSize)
	}
	for i := range e.hashTbl {
		e.hashTbl[i] = -1
	}
	if e.lazyMatch {
		if e.longTbl == nil {
			e.longTbl = make([]int32, encLongSize)
		}
		for i := range e.longTbl {
			e.longTbl[i] = -1
		}
	}
	if e.chain == nil {
		e.chain = make([]int32, e.chainSz)
	}

	var hdr [14]byte
	binary.LittleEndian.PutUint32(hdr[0:4], zstdMagic)
	pos := 4
	if singleSeg {
		// Single_Segment_Flag=1, Content_Checksum_Flag=1
		var fcsFlag byte
		switch {
		case fcs < 256:
			fcsFlag = 0
		case fcs < 65536+256:
			fcsFlag = 1
		case fcs <= 0xFFFFFFFF:
			fcsFlag = 2
		default:
			fcsFlag = 3
		}
		hdr[pos] = (fcsFlag << 6) | (1 << 5) | (1 << 2)
		pos++
		switch fcsFlag {
		case 0:
			hdr[pos] = byte(fcs)
			pos++
		case 1:
			binary.LittleEndian.PutUint16(hdr[pos:], uint16(fcs-256))
			pos += 2
		case 2:
			binary.LittleEndian.PutUint32(hdr[pos:], uint32(fcs))
			pos += 4
		case 3:
			binary.LittleEndian.PutUint64(hdr[pos:], fcs)
			pos += 8
		}
	} else {
		// Streaming frame: Single_Segment=0, Content_Checksum=1, Window_Descriptor
		hdr[pos] = 1 << 2
		pos++
		exp := bits.TrailingZeros(uint(e.windowSize)) - 10
		if exp < 0 {
			exp = 0
		}
		hdr[pos] = byte(exp << 3)
		pos++
	}
	return append([]byte(nil), hdr[:pos]...)
}

// EncodeAll compresses src into a single RFC 8878 frame appended to dst.
func (e *Encoder) EncodeAll(src, dst []byte) []byte {
	var buf bytes.Buffer
	if len(dst) > 0 {
		buf.Write(dst)
	}
	oldW := e.w
	oldStarted := e.started
	oldClosed := e.closed
	e.w = &buf
	e.started = true
	e.closed = false
	defer func() {
		e.w = oldW
		e.started = oldStarted
		e.closed = oldClosed
	}()

	useSingle := len(src) <= e.windowSize
	hdr := e.resetFrame(useSingle, uint64(len(src)))
	buf.Write(hdr)
	e.hash.write(src)

	if len(src) == 0 {
		// Empty last raw block (3 zero bytes with last=1).
		buf.Write([]byte{1, 0, 0})
	} else {
		for off := 0; off < len(src); off += maxBlockSize {
			end := off + maxBlockSize
			if end > len(src) {
				end = len(src)
			}
			last := end == len(src)
			_ = e.emitBlock(src[off:end], last)
		}
	}

	var cs [4]byte
	binary.LittleEndian.PutUint32(cs[:], uint32(e.hash.sum64()))
	buf.Write(cs[:])
	return buf.Bytes()
}

// Write compresses p into the stream.
func (e *Encoder) Write(p []byte) (int, error) {
	if e.closed {
		return 0, errors.New("zstd: write after close")
	}
	if !e.started {
		hdr := e.resetFrame(false, 0)
		if _, err := e.w.Write(hdr); err != nil {
			return 0, err
		}
		e.started = true
	}
	written := 0
	for len(p) > 0 {
		// Keep at least 1 byte pending when possible so Close marks the real last block.
		if len(e.pending) == maxBlockSize {
			if err := e.flushPending(false); err != nil {
				return written, err
			}
		}
		take := maxBlockSize - len(e.pending)
		if take > len(p) {
			take = len(p)
		}
		e.pending = append(e.pending, p[:take]...)
		p = p[take:]
		written += take
	}
	return written, nil
}

// ReadFrom copies from r until io.EOF and compresses into the stream.
func (e *Encoder) ReadFrom(r io.Reader) (int64, error) {
	buf := make([]byte, maxBlockSize)
	var total int64
	for {
		n, rerr := r.Read(buf)
		if n > 0 {
			wn, werr := e.Write(buf[:n])
			total += int64(wn)
			if werr != nil {
				return total, werr
			}
		}
		if rerr == io.EOF {
			return total, nil
		}
		if rerr != nil {
			return total, rerr
		}
	}
}

// Close flushes remaining buffered data and writes the frame checksum.
func (e *Encoder) Close() error {
	if e.closed {
		return nil
	}
	e.closed = true
	if e.w == nil {
		return nil
	}
	if !e.started {
		hdr := e.resetFrame(true, 0)
		if _, err := e.w.Write(hdr); err != nil {
			return err
		}
		e.started = true
	}
	if err := e.flushPending(true); err != nil {
		return err
	}
	var cs [4]byte
	binary.LittleEndian.PutUint32(cs[:], uint32(e.hash.sum64()))
	_, err := e.w.Write(cs[:])
	return err
}

func (e *Encoder) flushPending(last bool) error {
	blk := e.pending
	e.hash.write(blk)
	err := e.emitBlock(blk, last)
	e.pending = e.pending[:0]
	return err
}

func allBytesEqual(b []byte) bool {
	if len(b) <= 1 {
		return true
	}
	v := b[0]
	word := uint64(v) * 0x0101010101010101
	i := 0
	for i+8 <= len(b) {
		if binary.LittleEndian.Uint64(b[i:]) != word {
			return false
		}
		i += 8
	}
	for ; i < len(b); i++ {
		if b[i] != v {
			return false
		}
	}
	return true
}

func (e *Encoder) emitBlock(blk []byte, last bool) error {
	lastBit := uint32(0)
	if last {
		lastBit = 1
	}
	if len(blk) == 0 {
		var bh [3]byte
		bh[0] = byte(lastBit)
		_, err := e.w.Write(bh[:])
		return err
	}

	// Fast RLE detection (crucial for sparse zero blocks in disk.img).
	allSame := allBytesEqual(blk)

	// Slide window and record block bytes in win before match finding.
	blkStart := e.appendWindow(blk)
	if allSame {
		// Index sparse boundary positions for future matches and emit 4-byte RLE block.
		e.indexBlockSparse(blkStart, len(blk))
		hdr := lastBit | (blkRLE << 1) | (uint32(len(blk)) << 3)
		var out [4]byte
		out[0] = byte(hdr)
		out[1] = byte(hdr >> 8)
		out[2] = byte(hdr >> 16)
		out[3] = blk[0]
		_, err := e.w.Write(out[:])
		return err
	}

	// Snapshot repeat/table state in case compressed block is larger than raw.
	savedRep := e.rep
	savedHuf := e.prevHuf
	savedLL, savedHasLL := e.prevLL, e.hasLL
	savedOF, savedHasOF := e.prevOF, e.hasOF
	savedML, savedHasML := e.prevML, e.hasML

	comp := e.compressBlock(blkStart, len(blk))
	if len(comp) > 0 && len(comp) < len(blk) {
		hdr := lastBit | (blkCompressed << 1) | (uint32(len(comp)) << 3)
		var bh [3]byte
		bh[0] = byte(hdr)
		bh[1] = byte(hdr >> 8)
		bh[2] = byte(hdr >> 16)
		if _, err := e.w.Write(bh[:]); err != nil {
			return err
		}
		_, err := e.w.Write(comp)
		return err
	}

	// Fall back to Raw block and restore persistent repeat state.
	e.rep = savedRep
	e.prevHuf = savedHuf
	e.prevLL, e.hasLL = savedLL, savedHasLL
	e.prevOF, e.hasOF = savedOF, savedHasOF
	e.prevML, e.hasML = savedML, savedHasML

	hdr := lastBit | (blkRaw << 1) | (uint32(len(blk)) << 3)
	var bh [3]byte
	bh[0] = byte(hdr)
	bh[1] = byte(hdr >> 8)
	bh[2] = byte(hdr >> 16)
	if _, err := e.w.Write(bh[:]); err != nil {
		return err
	}
	_, err := e.w.Write(blk)
	return err
}

func (e *Encoder) appendWindow(blk []byte) int {
	maxKeep := e.windowSize
	limit := maxKeep * 2
	if limit < maxKeep+maxBlockSize {
		limit = maxKeep + maxBlockSize
	}
	if len(e.win)+len(blk) > limit {
		shift := len(e.win) - maxKeep
		if shift > 0 {
			copy(e.win, e.win[shift:])
			e.win = e.win[:maxKeep]
			e.winOff += int64(shift)
		}
	}
	// Rebase int32 hash/chain offsets only once every ~1.75 GiB instead of every 8 MiB.
	if e.winOff+int64(len(e.win))+int64(len(blk))-e.baseOff > encRebaseCap {
		delta := e.winOff - e.baseOff
		if delta > 0 {
			d32 := int32(delta)
			for i, v := range e.hashTbl {
				if v >= d32 {
					e.hashTbl[i] = v - d32
				} else {
					e.hashTbl[i] = -1
				}
			}
			for i, v := range e.longTbl {
				if v >= d32 {
					e.longTbl[i] = v - d32
				} else {
					e.longTbl[i] = -1
				}
			}
			for i, v := range e.chain {
				if v >= d32 {
					e.chain[i] = v - d32
				} else {
					e.chain[i] = -1
				}
			}
			e.baseOff = e.winOff
		}
	}
	start := len(e.win)
	e.win = append(e.win, blk...)
	return start
}

func (e *Encoder) indexBlockSparse(start, n int) {
	if n < encMinMatch {
		return
	}
	// Index start and end of an RLE block without polluting hash chains.
	e.insertHash(start)
	if n > 16 {
		e.insertHash(start + n - encMinMatch)
	}
}

func hash4(b []byte, pos int) uint32 {
	v := binary.LittleEndian.Uint32(b[pos:])
	return (v * 2654435761) >> (32 - encHashLog)
}

func hash6(b []byte, pos int) uint32 {
	v := binary.LittleEndian.Uint64(b[pos:]) & 0x0000ffffffffffff
	return uint32((v * 58295818150454627) >> (64 - encLongLog))
}

func (e *Encoder) insertHash(pos int) (int32, int32) {
	rel := int32(e.winOff + int64(pos) - e.baseOff)
	h := hash4(e.win, pos) & encHashMask
	prev := e.hashTbl[h]
	if prev != rel {
		e.hashTbl[h] = rel
		e.chain[int(rel)&e.chainMk] = prev
	} else {
		prev = e.chain[int(rel)&e.chainMk]
	}
	longPrev := int32(-1)
	if e.longTbl != nil && pos+8 <= len(e.win) {
		lh := hash6(e.win, pos) & encLongMask
		longPrev = e.longTbl[lh]
		e.longTbl[lh] = rel
	}
	return prev, longPrev
}

func matchLen(b []byte, a, c, limit int) int {
	n := 0
	for c+n+8 <= limit {
		va := binary.LittleEndian.Uint64(b[a+n:])
		vc := binary.LittleEndian.Uint64(b[c+n:])
		if va != vc {
			return n + bits.TrailingZeros64(va^vc)>>3
		}
		n += 8
	}
	for c+n < limit && b[a+n] == b[c+n] {
		n++
	}
	return n
}

func (e *Encoder) findMatch(pos, end, minPos int, rep [3]uint32, llZero bool) (bestLen, bestDist int, bestOfVal uint32) {
	win := e.win
	if pos+encMinMatch > end {
		return 0, 0, 0
	}

	// Check repeat offsets first: high match probability and cheap encoding.
	checkRep := func(idx int, dist int) {
		if dist <= 0 || dist > e.windowSize || pos-dist < minPos {
			return
		}
		if binary.LittleEndian.Uint32(win[pos-dist:]) != binary.LittleEndian.Uint32(win[pos:]) {
			return
		}
		ml := 4 + matchLen(win, pos-dist+4, pos+4, end)
		if ml > bestLen {
			bestLen = ml
			bestDist = dist
			if llZero {
				bestOfVal = uint32(idx) // idx in {1,2,3} maps to ofVal {1,2,3} when ll==0
			} else {
				bestOfVal = uint32(idx + 1) // idx in {0,1,2} maps to ofVal {1,2,3}
			}
		}
	}
	if llZero {
		checkRep(1, int(rep[1]))
		checkRep(2, int(rep[2]))
		if rep[0] > 1 {
			checkRep(3, int(rep[0]-1))
		}
	} else {
		checkRep(0, int(rep[0]))
		checkRep(1, int(rep[1]))
		checkRep(2, int(rep[2]))
	}
	if bestLen >= 64 {
		e.insertHash(pos)
		return bestLen, bestDist, bestOfVal
	}

	cur, longCand := e.insertHash(pos)
	winDelta := e.winOff - e.baseOff
	want := binary.LittleEndian.Uint32(win[pos:])

	// Check 6-byte long-range hash match first when enabled.
	if longCand >= 0 {
		cand := int(int64(longCand) - winDelta)
		if cand >= minPos && cand < pos {
			dist := pos - cand
			if dist <= e.windowSize && binary.LittleEndian.Uint32(win[cand:]) == want {
				ml := 4 + matchLen(win, cand+4, pos+4, end)
				if ml > bestLen {
					bestLen = ml
					bestDist = dist
					bestOfVal = uint32(dist) + 3
				}
			}
		}
	}

	probes := e.maxProbes
	for probes > 0 && cur >= 0 {
		cand := int(int64(cur) - winDelta)
		if cand < minPos {
			break
		}
		probes--
		dist := pos - cand
		if dist > 0 && dist <= e.windowSize && binary.LittleEndian.Uint32(win[cand:]) == want {
			ml := 4 + matchLen(win, cand+4, pos+4, end)
			if ml > bestLen || (ml == bestLen && bestOfVal > 3 && dist < bestDist) {
				bestLen = ml
				bestDist = dist
				bestOfVal = uint32(dist) + 3
				if bestLen >= 128 {
					break
				}
			}
		}
		next := e.chain[int(cur)&e.chainMk]
		if next >= cur {
			break
		}
		cur = next
	}

	// Prefer repeat offset encoding if bestDist happens to match a repeat slot.
	if bestLen >= encMinMatch && bestOfVal > 3 {
		d := uint32(bestDist)
		if llZero {
			switch {
			case d == rep[1]:
				bestOfVal = 1
			case d == rep[2]:
				bestOfVal = 2
			case rep[0] > 1 && d == rep[0]-1:
				bestOfVal = 3
			}
		} else {
			switch d {
			case rep[0]:
				bestOfVal = 1
			case rep[1]:
				bestOfVal = 2
			case rep[2]:
				bestOfVal = 3
			}
		}
	}
	return bestLen, bestDist, bestOfVal
}

func updateRep(rep *[3]uint32, ofVal uint32, ll uint32) {
	if ofVal > 3 {
		off := ofVal - 3
		rep[2] = rep[1]
		rep[1] = rep[0]
		rep[0] = off
		return
	}
	idx := ofVal - 1
	if ll == 0 {
		idx++
	}
	switch idx {
	case 0:
	case 1:
		off := rep[1]
		rep[1] = rep[0]
		rep[0] = off
	case 2:
		off := rep[2]
		rep[2] = rep[1]
		rep[1] = rep[0]
		rep[0] = off
	case 3:
		off := rep[0] - 1
		rep[2] = rep[1]
		rep[1] = rep[0]
		rep[0] = off
	}
}

func (e *Encoder) compressBlock(blkStart, blkLen int) []byte {
	win := e.win
	end := blkStart + blkLen
	minPos := end - e.windowSize
	if minPos < 0 {
		minPos = 0
	}

	e.seqs = e.seqs[:0]
	e.lits = e.lits[:0]
	anchor := blkStart
	pos := blkStart
	rep := e.rep

	for pos+encMinMatch <= end {
		ll := uint32(pos - anchor)
		ml, dist, ofVal := e.findMatch(pos, end, minPos, rep, ll == 0)
		if ml < encMinMatch || (ml == 4 && ofVal > 3 && dist > 65536) {
			pos++
			continue
		}

		// Lazy match check at pos+1 for better compression levels.
		if e.lazyMatch && ml < 64 && pos+1+encMinMatch <= end {
			ml2, dist2, ofVal2 := e.findMatch(pos+1, end, minPos, rep, false)
			if ml2 >= ml+2 || (ml2 >= ml+1 && ofVal2 <= 3 && ofVal > 3) {
				pos++
				ll = uint32(pos - anchor)
				ml, dist, ofVal = ml2, dist2, ofVal2
			}
		}
		_ = dist

		if ll > 0 {
			e.lits = append(e.lits, win[anchor:pos]...)
		}
		e.seqs = append(e.seqs, lzSeq{
			litLen: ll,
			matLen: uint32(ml),
			ofVal:  ofVal,
		})
		updateRep(&rep, ofVal, ll)

		// Index interior positions of short matches for denser chains.
		limitIdx := pos + ml
		step := 1
		if ml > 16 {
			step = 2
		}
		if ml > 64 {
			step = 4
		}
		for p := pos + 1; p+encMinMatch <= end && p < limitIdx; p += step {
			e.insertHash(p)
		}
		pos += ml
		anchor = pos
	}

	if anchor < end {
		e.lits = append(e.lits, win[anchor:end]...)
	}
	e.rep = rep

	// Encode Literals section.
	litBytes := e.encodeLiterals(e.lits)
	// Encode Sequences section.
	seqBytes := e.encodeSequences(e.seqs)
	if seqBytes == nil {
		return nil
	}

	e.blkOut = append(e.blkOut[:0], litBytes...)
	e.blkOut = append(e.blkOut, seqBytes...)
	return e.blkOut
}

func (e *Encoder) encodeLiterals(lits []byte) []byte {
	n := len(lits)
	// Raw literals helper
	writeRawOrRLE := func(ltype byte, body []byte) []byte {
		var dst []byte
		switch {
		case n < 32:
			dst = append(e.litOut[:0], ltype|byte(n<<3))
		case n < 4096:
			dst = append(e.litOut[:0], ltype|(1<<2)|byte((n&0xf)<<4), byte(n>>4))
		default:
			dst = append(e.litOut[:0], ltype|(3<<2)|byte((n&0xf)<<4), byte(n>>4), byte(n>>12))
		}
		return append(dst, body...)
	}

	if n == 0 {
		return writeRawOrRLE(litRaw, nil)
	}
	// Check RLE literals
	first := lits[0]
	same := true
	for i := 1; i < n; i++ {
		if lits[i] != first {
			same = false
			break
		}
	}
	if same {
		return writeRawOrRLE(litRLE, lits[:1])
	}
	if n < 32 {
		return writeRawOrRLE(litRaw, lits)
	}

	var counts [256]uint32
	for _, b := range lits {
		counts[b]++
	}

	var tbl hufEncTable
	useTreeless := false
	rawEstBits := n * 8

	// Build fresh Huffman table.
	hasNew := tbl.build(&counts)
	var newHdr []byte
	newBits := 1 << 30
	if hasNew {
		newHdr = tbl.writeWeights(nil)
		if len(newHdr) > 0 {
			newBits = len(newHdr)*8 + tbl.bitCost(&counts) + 64
		}
	}

	// Check if previous block's Huffman table (Treeless) is smaller.
	if e.prevHuf.covers(&counts) {
		prevBits := e.prevHuf.bitCost(&counts) + 64
		if prevBits < newBits && prevBits+32 < rawEstBits {
			useTreeless = true
		}
	}

	if !useTreeless && newBits+32 >= rawEstBits {
		return writeRawOrRLE(litRaw, lits)
	}

	active := &tbl
	if useTreeless {
		active = &e.prevHuf
	}

	fourStream := n >= 256
	var stream []byte
	if fourStream {
		var ok bool
		stream, ok = active.encode4X(lits, nil)
		if !ok {
			fourStream = false
		}
	}
	if !fourStream {
		stream = active.encode1X(lits, nil)
	}

	compSize := len(stream)
	if !useTreeless {
		compSize += len(newHdr)
	}
	if compSize+5 >= n {
		return writeRawOrRLE(litRaw, lits)
	}

	ltype := byte(litCompressed)
	if useTreeless {
		ltype = litTreeless
	} else {
		e.prevHuf = tbl
	}

	out := e.litOut[:0]
	switch {
	case !fourStream && n < 1024 && compSize < 1024:
		v := uint32(ltype) | (0 << 2) | (uint32(n) << 4) | (uint32(compSize) << 14)
		out = append(out, byte(v), byte(v>>8), byte(v>>16))
	case fourStream && n < 1024 && compSize < 1024:
		v := uint32(ltype) | (1 << 2) | (uint32(n) << 4) | (uint32(compSize) << 14)
		out = append(out, byte(v), byte(v>>8), byte(v>>16))
	case fourStream && n < 16384 && compSize < 16384:
		v := uint32(ltype) | (2 << 2) | (uint32(n) << 4) | (uint32(compSize) << 18)
		out = append(out, byte(v), byte(v>>8), byte(v>>16), byte(v>>24))
	case fourStream && n < 262144 && compSize < 262144:
		v := uint64(ltype) | (3 << 2) | (uint64(n) << 4) | (uint64(compSize) << 22)
		out = append(out, byte(v), byte(v>>8), byte(v>>16), byte(v>>24), byte(v>>32))
	default:
		// 1-stream with >= 1024 bytes cannot use sf=0; fall back to raw.
		return writeRawOrRLE(litRaw, lits)
	}

	if !useTreeless {
		out = append(out, newHdr...)
	}
	out = append(out, stream...)
	e.litOut = out
	return out
}

type seqEncPlan struct {
	mode   uint8
	rleSym uint8
	fseHdr []byte
	tbl    *fseEncTable
	owned  fseEncTable
}

func chooseSeqPlan(
	counts []uint32, total uint32, maxLog uint8,
	predef *fseEncTable, prev *fseEncTable, hasPrev bool,
) seqEncPlan {
	// Check if single distinct symbol -> RLE mode (1 byte header, 0 stream bits).
	distinct := 0
	onlySym := uint8(0)
	for s, c := range counts {
		if c > 0 {
			distinct++
			onlySym = uint8(s)
		}
	}
	if distinct == 1 {
		return seqEncPlan{mode: seqModeRLE, rleSym: onlySym}
	}

	bestMode := uint8(255)
	bestCost := 1 << 30
	var plan seqEncPlan

	if predef.covers(counts) {
		cost := predef.estimateBits(counts)
		if cost < bestCost {
			bestCost = cost
			bestMode = seqModePredef
			plan.tbl = predef
		}
	}
	if hasPrev && prev.covers(counts) {
		cost := prev.estimateBits(counts)
		if cost < bestCost {
			bestCost = cost
			bestMode = seqModeRepeat
			plan.tbl = prev
		}
	}

	// Custom FSE table
	norm, accLog := normalizeFSE(counts, total, maxLog)
	if len(norm) > 0 {
		plan.owned.build(norm, accLog)
		hdr := writeFSEHeader(nil, norm, accLog)
		cost := len(hdr)*8 + plan.owned.estimateBits(counts)
		if cost < bestCost || bestMode == 255 {
			bestCost = cost
			bestMode = seqModeFSE
			plan.fseHdr = hdr
			plan.tbl = &plan.owned
		}
	}
	plan.mode = bestMode
	return plan
}

func (e *Encoder) encodeSequences(seqs []lzSeq) []byte {
	n := len(seqs)
	out := e.seqOut[:0]
	switch {
	case n == 0:
		e.seqOut = append(out, 0)
		return e.seqOut
	case n < 128:
		out = append(out, byte(n))
	case n < 0x7F00:
		out = append(out, byte((n>>8)+128), byte(n))
	default:
		rem := n - 0x7F00
		out = append(out, 255, byte(rem), byte(rem>>8))
	}

	var llCnt [llMaxSym + 1]uint32
	var ofCnt [ofMaxSym + 1]uint32
	var mlCnt [mlMaxSym + 1]uint32

	type symRec struct {
		llS, ofS, mlS uint8
		llE, ofE, mlE uint32
		llB, ofB, mlB uint8
	}
	recs := make([]symRec, n)
	for i, s := range seqs {
		ls, le, lb := llCode(s.litLen)
		os, oe, ob := ofCode(s.ofVal)
		ms, me, mb := mlCode(s.matLen)
		recs[i] = symRec{ls, os, ms, le, oe, me, lb, ob, mb}
		llCnt[ls]++
		ofCnt[os]++
		mlCnt[ms]++
	}

	llPlan := chooseSeqPlan(llCnt[:], uint32(n), llMaxLog, &llPredefEnc, &e.prevLL, e.hasLL)
	ofPlan := chooseSeqPlan(ofCnt[:], uint32(n), ofMaxLog, &ofPredefEnc, &e.prevOF, e.hasOF)
	mlPlan := chooseSeqPlan(mlCnt[:], uint32(n), mlMaxLog, &mlPredefEnc, &e.prevML, e.hasML)
	if llPlan.mode == 255 || ofPlan.mode == 255 || mlPlan.mode == 255 {
		return nil
	}

	modes := (llPlan.mode << 6) | (ofPlan.mode << 4) | (mlPlan.mode << 2)
	out = append(out, modes)

	emitTbl := func(p *seqEncPlan, prev *fseEncTable, hasPrev *bool) {
		switch p.mode {
		case seqModePredef:
			*prev = *p.tbl
			*hasPrev = true
		case seqModeRLE:
			out = append(out, p.rleSym)
			// Mark repeat unavailable for RLE in encoder simplicity (RLE header is only 1 byte).
			*hasPrev = false
		case seqModeFSE:
			out = append(out, p.fseHdr...)
			*prev = *p.tbl
			*hasPrev = true
		case seqModeRepeat:
			// Keep prev unchanged.
		}
	}
	emitTbl(&llPlan, &e.prevLL, &e.hasLL)
	emitTbl(&ofPlan, &e.prevOF, &e.hasOF)
	emitTbl(&mlPlan, &e.prevML, &e.hasML)

	// Encode sequence bitstream in reverse (RFC 8878 Section 3.1.1.3.2).
	e.bitWr.reset(nil)
	last := recs[n-1]
	var llSt, ofSt, mlSt uint16
	if llPlan.mode != seqModeRLE {
		llSt = llPlan.tbl.initState(last.llS)
	}
	if ofPlan.mode != seqModeRLE {
		ofSt = ofPlan.tbl.initState(last.ofS)
	}
	if mlPlan.mode != seqModeRLE {
		mlSt = mlPlan.tbl.initState(last.mlS)
	}
	// Extra bits for last sequence (reverse of decoder's OF -> ML -> LL order).
	e.bitWr.writeBits(last.llE, last.llB)
	e.bitWr.writeBits(last.mlE, last.mlB)
	e.bitWr.writeBits(last.ofE, last.ofB)

	for i := n - 2; i >= 0; i-- {
		r := recs[i]
		// State transitions (reverse of decoder's LL -> ML -> OF order).
		if ofPlan.mode != seqModeRLE {
			ofSt = ofPlan.tbl.encode(&e.bitWr, ofSt, r.ofS)
		}
		if mlPlan.mode != seqModeRLE {
			mlSt = mlPlan.tbl.encode(&e.bitWr, mlSt, r.mlS)
		}
		if llPlan.mode != seqModeRLE {
			llSt = llPlan.tbl.encode(&e.bitWr, llSt, r.llS)
		}
		// Extra bits (reverse of decoder's OF -> ML -> LL order).
		e.bitWr.writeBits(r.llE, r.llB)
		e.bitWr.writeBits(r.mlE, r.mlB)
		e.bitWr.writeBits(r.ofE, r.ofB)
	}

	// Initial states (reverse of decoder's LL -> OF -> ML order).
	if mlPlan.mode != seqModeRLE {
		mlPlan.tbl.flushState(&e.bitWr, mlSt)
	}
	if ofPlan.mode != seqModeRLE {
		ofPlan.tbl.flushState(&e.bitWr, ofSt)
	}
	if llPlan.mode != seqModeRLE {
		llPlan.tbl.flushState(&e.bitWr, llSt)
	}

	stream := e.bitWr.finish()
	out = append(out, stream...)
	e.seqOut = out
	return out
}
