// Copyright (c) 2026 The kido authors
// SPDX-License-Identifier: Apache-2.0

package zstd

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
)

// DOption configures a Decoder.
type DOption func(*decoderOpts) error

type decoderOpts struct {
	maxWindow uint64
}

// WithDecoderMaxWindow caps the maximum frame window size accepted by Decoder.
func WithDecoderMaxWindow(n uint64) DOption {
	return func(o *decoderOpts) error {
		if n < minWindowSize || n > maxWindowLimit {
			return errors.New("zstd: invalid max window size")
		}
		o.maxWindow = n
		return nil
	}
}

// WithDecoderConcurrency is accepted for API compatibility; this pure-Go
// decoder runs synchronously on the caller goroutine.
func WithDecoderConcurrency(n int) DOption {
	return func(*decoderOpts) error {
		if n < 0 {
			return errors.New("zstd: negative decoder concurrency")
		}
		return nil
	}
}

// WithDecoderLowmem is accepted for API compatibility.
func WithDecoderLowmem(bool) DOption {
	return func(*decoderOpts) error { return nil }
}

// Decoder is a pure-Go, zero-dependency streaming RFC 8878 Zstandard decoder.
type Decoder struct {
	r         io.Reader
	maxWindow uint64

	// Active frame state
	inFrame    bool
	lastBlock  bool
	hasFCS     bool
	fcs        uint64
	decoded    uint64
	hasCheck   bool
	hash       xxh64
	windowSize uint64
	maxBlkOut  int

	// Sliding window history buffer (at most windowSize bytes retained)
	hist []byte

	// Per-frame repeat state
	rep    [3]uint32
	hufTbl hufDecTable
	llTbl  fseDecTable
	ofTbl  fseDecTable
	mlTbl  fseDecTable
	hasLL  bool
	hasOF  bool
	hasML  bool

	// Reusable scratch buffers
	compBuf []byte
	litBuf  []byte
	outBuf  []byte
	outPos  int
	err     error
}

// NewReader creates a streaming Zstandard decoder reading from r.
// If r is nil, the Decoder may be used with DecodeAll or Reset.
func NewReader(r io.Reader, opts ...DOption) (*Decoder, error) {
	cfg := decoderOpts{maxWindow: defMaxWindow}
	for _, opt := range opts {
		if err := opt(&cfg); err != nil {
			return nil, err
		}
	}
	return &Decoder{
		r:         r,
		maxWindow: cfg.maxWindow,
	}, nil
}

// Reset switches the Decoder to read from a new io.Reader.
func (d *Decoder) Reset(r io.Reader) error {
	d.r = r
	d.inFrame = false
	d.outBuf = d.outBuf[:0]
	d.outPos = 0
	d.err = nil
	return nil
}

// Close releases internal scratch references.
func (d *Decoder) Close() {
	d.r = nil
	d.hist = nil
	d.compBuf = nil
	d.litBuf = nil
	d.outBuf = nil
	d.outPos = 0
}

// DecodeAll decompresses all concatenated Zstd frames in src and appends the
// uncompressed bytes to dst.
func (d *Decoder) DecodeAll(src, dst []byte) ([]byte, error) {
	if err := d.Reset(bytes.NewReader(src)); err != nil {
		return dst, err
	}
	var buf bytes.Buffer
	if len(dst) > 0 {
		buf.Write(dst)
	}
	if _, err := io.Copy(&buf, d); err != nil {
		return dst, err
	}
	return buf.Bytes(), nil
}

// Read implements io.Reader for streaming decompression.
func (d *Decoder) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for d.outPos >= len(d.outBuf) {
		if d.err != nil {
			return 0, d.err
		}
		if err := d.nextBlock(); err != nil {
			d.err = err
			return 0, err
		}
	}
	n := copy(p, d.outBuf[d.outPos:])
	d.outPos += n
	return n, nil
}

func (d *Decoder) readFull(buf []byte) error {
	_, err := io.ReadFull(d.r, buf)
	return err
}

func (d *Decoder) nextBlock() error {
	for {
		if !d.inFrame {
			if err := d.startFrame(); err != nil {
				return err
			}
		}

		var bh [3]byte
		if err := d.readFull(bh[:]); err != nil {
			if err == io.EOF {
				return io.ErrUnexpectedEOF
			}
			return err
		}
		hdr := uint32(bh[0]) | uint32(bh[1])<<8 | uint32(bh[2])<<16
		d.lastBlock = (hdr & 1) != 0
		btype := (hdr >> 1) & 3
		bsize := int(hdr >> 3)

		if btype == blkReserved {
			return ErrCorruptStream
		}

		d.outBuf = d.outBuf[:0]
		d.outPos = 0

		switch btype {
		case blkRaw:
			if bsize > d.maxBlkOut {
				return ErrCorruptStream
			}
			d.outBuf = growSlice(d.outBuf, bsize)
			if bsize > 0 {
				if err := d.readFull(d.outBuf); err != nil {
					if err == io.EOF {
						return io.ErrUnexpectedEOF
					}
					return err
				}
			}

		case blkRLE:
			if bsize > d.maxBlkOut {
				return ErrCorruptStream
			}
			var b [1]byte
			if err := d.readFull(b[:]); err != nil {
				if err == io.EOF {
					return io.ErrUnexpectedEOF
				}
				return err
			}
			d.outBuf = growSlice(d.outBuf, bsize)
			for i := range d.outBuf {
				d.outBuf[i] = b[0]
			}

		case blkCompressed:
			if bsize > maxBlockSize || bsize > d.maxBlkOut {
				return ErrCorruptStream
			}
			d.compBuf = growSlice(d.compBuf, bsize)
			if bsize > 0 {
				if err := d.readFull(d.compBuf); err != nil {
					if err == io.EOF {
						return io.ErrUnexpectedEOF
					}
					return err
				}
			}
			if err := d.decodeCompressedBlock(d.compBuf); err != nil {
				return err
			}
		}

		d.decoded += uint64(len(d.outBuf))
		if d.hasFCS && d.decoded > d.fcs {
			return ErrCorruptStream
		}
		if d.hasCheck && len(d.outBuf) > 0 {
			d.hash.write(d.outBuf)
		}
		if !d.lastBlock && len(d.outBuf) > 0 {
			d.appendHistory(d.outBuf)
		}

		if d.lastBlock {
			if d.hasFCS && d.decoded != d.fcs {
				return ErrCorruptStream
			}
			if d.hasCheck {
				var cs [4]byte
				if err := d.readFull(cs[:]); err != nil {
					if err == io.EOF {
						return io.ErrUnexpectedEOF
					}
					return err
				}
				want := binary.LittleEndian.Uint32(cs[:])
				got := uint32(d.hash.sum64())
				if want != got {
					return ErrChecksumFailed
				}
			}
			d.inFrame = false
		}

		if len(d.outBuf) > 0 {
			return nil
		}
		// Empty block (0 bytes produced): loop to decode next block/frame.
	}
}

func (d *Decoder) startFrame() error {
	for {
		var mb [4]byte
		n, err := io.ReadFull(d.r, mb[:])
		if err == io.EOF && n == 0 {
			return io.EOF
		}
		if err != nil {
			if err == io.EOF {
				return io.ErrUnexpectedEOF
			}
			return err
		}
		magic := binary.LittleEndian.Uint32(mb[:])
		if (magic & skipMagicMask) == skipMagicBase {
			var sb [4]byte
			if err := d.readFull(sb[:]); err != nil {
				if err == io.EOF {
					return io.ErrUnexpectedEOF
				}
				return err
			}
			skipLen := int64(binary.LittleEndian.Uint32(sb[:]))
			if _, err := io.CopyN(io.Discard, d.r, skipLen); err != nil {
				if err == io.EOF {
					return io.ErrUnexpectedEOF
				}
				return err
			}
			continue
		}
		if magic != zstdMagic {
			return ErrMagicMismatch
		}

		var fhdBuf [1]byte
		if err := d.readFull(fhdBuf[:]); err != nil {
			if err == io.EOF {
				return io.ErrUnexpectedEOF
			}
			return err
		}
		fhd := fhdBuf[0]
		fcsFlag := (fhd >> 6) & 3
		singleSeg := ((fhd >> 5) & 1) != 0
		reserved := (fhd >> 3) & 1
		checksum := ((fhd >> 2) & 1) != 0
		dictFlag := fhd & 3
		if reserved != 0 {
			return ErrCorruptStream
		}

		var winSize uint64
		if !singleSeg {
			var wd [1]byte
			if err := d.readFull(wd[:]); err != nil {
				if err == io.EOF {
					return io.ErrUnexpectedEOF
				}
				return err
			}
			exp := wd[0] >> 3
			mant := uint64(wd[0] & 7)
			if exp > 31 {
				return ErrCorruptStream
			}
			base := uint64(1) << (10 + exp)
			winSize = base + (base>>3)*mant
		}

		dictLen := 0
		switch dictFlag {
		case 1:
			dictLen = 1
		case 2:
			dictLen = 2
		case 3:
			dictLen = 4
		}
		if dictLen > 0 {
			var db [4]byte
			if err := d.readFull(db[:dictLen]); err != nil {
				if err == io.EOF {
					return io.ErrUnexpectedEOF
				}
				return err
			}
			dictID := uint32(0)
			for i := 0; i < dictLen; i++ {
				dictID |= uint32(db[i]) << (uint(i) * 8)
			}
			if dictID != 0 {
				return ErrUnsupportedDic
			}
		}

		var fcs uint64
		hasFCS := false
		switch {
		case fcsFlag == 0 && singleSeg:
			var b [1]byte
			if err := d.readFull(b[:]); err != nil {
				return io.ErrUnexpectedEOF
			}
			fcs = uint64(b[0])
			hasFCS = true
		case fcsFlag == 1:
			var b [2]byte
			if err := d.readFull(b[:]); err != nil {
				return io.ErrUnexpectedEOF
			}
			fcs = uint64(binary.LittleEndian.Uint16(b[:])) + 256
			hasFCS = true
		case fcsFlag == 2:
			var b [4]byte
			if err := d.readFull(b[:]); err != nil {
				return io.ErrUnexpectedEOF
			}
			fcs = uint64(binary.LittleEndian.Uint32(b[:]))
			hasFCS = true
		case fcsFlag == 3:
			var b [8]byte
			if err := d.readFull(b[:]); err != nil {
				return io.ErrUnexpectedEOF
			}
			fcs = binary.LittleEndian.Uint64(b[:])
			hasFCS = true
		}

		if singleSeg {
			winSize = fcs
		}
		if winSize > d.maxWindow {
			return ErrWindowExceeded
		}
		maxBlk := maxBlockSize
		if !singleSeg && winSize < uint64(maxBlk) {
			maxBlk = int(winSize)
		}

		d.inFrame = true
		d.lastBlock = false
		d.hasFCS = hasFCS
		d.fcs = fcs
		d.decoded = 0
		d.hasCheck = checksum
		d.hash.reset()
		d.windowSize = winSize
		d.maxBlkOut = maxBlk
		d.hist = d.hist[:0]
		d.rep = [3]uint32{1, 4, 8}
		d.hufTbl.valid = false
		d.hasLL = false
		d.hasOF = false
		d.hasML = false
		return nil
	}
}

func (d *Decoder) appendHistory(blk []byte) {
	if d.windowSize == 0 || len(blk) == 0 {
		return
	}
	w := int(d.windowSize)
	if len(blk) >= w {
		d.hist = growSlice(d.hist, w)
		copy(d.hist, blk[len(blk)-w:])
		return
	}
	// Amortized 2x window buffer avoids sliding 8 MiB on every 128 KiB block.
	limit := w * 2
	if limit < w+maxBlockSize {
		limit = w + maxBlockSize
	}
	if len(d.hist)+len(blk) <= limit {
		d.hist = append(d.hist, blk...)
		return
	}
	keep := w - len(blk)
	if keep > len(d.hist) {
		keep = len(d.hist)
	}
	copy(d.hist[:keep], d.hist[len(d.hist)-keep:])
	d.hist = append(d.hist[:keep], blk...)
}

func (d *Decoder) decodeCompressedBlock(src []byte) error {
	if len(src) == 0 {
		return ErrCorruptStream
	}
	litConsumed, err := d.decodeLiterals(src)
	if err != nil {
		return err
	}
	return d.decodeSequences(src[litConsumed:])
}

func (d *Decoder) decodeLiterals(src []byte) (int, error) {
	if len(src) == 0 {
		return 0, ErrCorruptStream
	}
	b0 := src[0]
	ltype := b0 & 3
	sf := (b0 >> 2) & 3

	switch ltype {
	case litRaw, litRLE:
		var regenSize, hdrLen int
		switch sf {
		case 0, 2:
			regenSize = int(b0 >> 3)
			hdrLen = 1
		case 1:
			if len(src) < 2 {
				return 0, ErrCorruptStream
			}
			regenSize = int(b0>>4) | (int(src[1]) << 4)
			hdrLen = 2
		case 3:
			if len(src) < 3 {
				return 0, ErrCorruptStream
			}
			regenSize = int(b0>>4) | (int(src[1]) << 4) | (int(src[2]) << 12)
			hdrLen = 3
		}
		if regenSize > d.maxBlkOut {
			return 0, ErrCorruptStream
		}
		if ltype == litRaw {
			if len(src) < hdrLen+regenSize {
				return 0, ErrCorruptStream
			}
			d.litBuf = growSlice(d.litBuf, regenSize)
			copy(d.litBuf, src[hdrLen:hdrLen+regenSize])
			return hdrLen + regenSize, nil
		}
		if len(src) < hdrLen+1 {
			return 0, ErrCorruptStream
		}
		d.litBuf = growSlice(d.litBuf, regenSize)
		val := src[hdrLen]
		for i := range d.litBuf {
			d.litBuf[i] = val
		}
		return hdrLen + 1, nil

	case litCompressed, litTreeless:
		var regenSize, compSize, hdrLen int
		fourStreams := sf != 0
		switch sf {
		case 0, 1:
			if len(src) < 3 {
				return 0, ErrCorruptStream
			}
			v := uint32(b0) | uint32(src[1])<<8 | uint32(src[2])<<16
			regenSize = int((v >> 4) & 0x3ff)
			compSize = int((v >> 14) & 0x3ff)
			hdrLen = 3
		case 2:
			if len(src) < 4 {
				return 0, ErrCorruptStream
			}
			v := binary.LittleEndian.Uint32(src[:4])
			regenSize = int((v >> 4) & 0x3fff)
			compSize = int((v >> 18) & 0x3fff)
			hdrLen = 4
		case 3:
			if len(src) < 5 {
				return 0, ErrCorruptStream
			}
			v := uint64(binary.LittleEndian.Uint32(src[:4])) | uint64(src[4])<<32
			regenSize = int((v >> 4) & 0x3ffff)
			compSize = int((v >> 22) & 0x3ffff)
			hdrLen = 5
		}
		if regenSize > d.maxBlkOut || len(src) < hdrLen+compSize {
			return 0, ErrCorruptStream
		}
		payload := src[hdrLen : hdrLen+compSize]
		if ltype == litCompressed {
			treeLen, err := d.hufTbl.readHeader(payload)
			if err != nil {
				return 0, err
			}
			payload = payload[treeLen:]
		} else if !d.hufTbl.valid {
			return 0, ErrCorruptStream
		}
		d.litBuf = growSlice(d.litBuf, regenSize)
		if fourStreams {
			if err := d.hufTbl.decode4X(payload, d.litBuf); err != nil {
				return 0, err
			}
		} else {
			if err := d.hufTbl.decode1X(payload, d.litBuf); err != nil {
				return 0, err
			}
		}
		return hdrLen + compSize, nil
	}
	return 0, ErrCorruptStream
}

func (d *Decoder) decodeSequences(src []byte) error {
	if len(src) == 0 {
		return ErrCorruptStream
	}
	pos := 0
	b0 := src[pos]
	pos++
	var numSeq int
	switch {
	case b0 == 0:
		if pos != len(src) {
			return ErrCorruptStream
		}
		if len(d.litBuf) > d.maxBlkOut {
			return ErrCorruptStream
		}
		d.outBuf = append(d.outBuf[:0], d.litBuf...)
		return nil
	case b0 < 128:
		numSeq = int(b0)
	case b0 < 255:
		if pos >= len(src) {
			return ErrCorruptStream
		}
		numSeq = (int(b0-128) << 8) + int(src[pos])
		pos++
	default:
		if pos+2 > len(src) {
			return ErrCorruptStream
		}
		numSeq = int(src[pos]) + (int(src[pos+1]) << 8) + 0x7F00
		pos += 2
	}

	if pos >= len(src) {
		return ErrCorruptStream
	}
	modes := src[pos]
	pos++
	if (modes & 3) != 0 {
		return ErrCorruptStream
	}
	llMode := (modes >> 6) & 3
	ofMode := (modes >> 4) & 3
	mlMode := (modes >> 2) & 3

	var err error
	pos, err = d.loadSeqTable(src, pos, llMode, &llPredefDec, &d.llTbl, &d.hasLL, llMaxSym, llMaxLog)
	if err != nil {
		return err
	}
	pos, err = d.loadSeqTable(src, pos, ofMode, &ofPredefDec, &d.ofTbl, &d.hasOF, ofMaxSym, ofMaxLog)
	if err != nil {
		return err
	}
	pos, err = d.loadSeqTable(src, pos, mlMode, &mlPredefDec, &d.mlTbl, &d.hasML, mlMaxSym, mlMaxLog)
	if err != nil {
		return err
	}

	br, err := initRevBitReader(src[pos:])
	if err != nil {
		return err
	}
	llSt := br.readBits(d.llTbl.accLog)
	ofSt := br.readBits(d.ofTbl.accLog)
	mlSt := br.readBits(d.mlTbl.accLog)
	if br.over {
		return ErrCorruptStream
	}

	litPos := 0
	lits := d.litBuf
	hist := d.hist
	histLen := len(hist)
	out := d.outBuf[:0]
	maxOut := d.maxBlkOut
	winLimit := d.windowSize
	rep := d.rep

	for i := 0; i < numSeq; i++ {
		ofEnt := d.ofTbl.entries[ofSt]
		mlEnt := d.mlTbl.entries[mlSt]
		llEnt := d.llTbl.entries[llSt]

		ofSym := ofEnt.sym
		mlSym := mlEnt.sym
		llSym := llEnt.sym
		if ofSym > ofMaxSym || mlSym > mlMaxSym || llSym > llMaxSym {
			return ErrCorruptStream
		}

		ofExtra := br.readBits(ofSym)
		mlExtra := br.readBits(mlBits[mlSym])
		llExtra := br.readBits(llBits[llSym])

		ll := int(llBase[llSym] + llExtra)
		ml := int(mlBase[mlSym] + mlExtra)
		ofVal := (uint32(1) << ofSym) + ofExtra

		if i < numSeq-1 {
			llSt = uint32(llEnt.baseLine) + br.readBits(llEnt.nbBits)
			mlSt = uint32(mlEnt.baseLine) + br.readBits(mlEnt.nbBits)
			ofSt = uint32(ofEnt.baseLine) + br.readBits(ofEnt.nbBits)
		}
		if br.over {
			return ErrCorruptStream
		}

		// Resolve offset and update repeat-offset history (RFC 8878 Section 3.1.1.5).
		var offset uint32
		if ofVal > 3 {
			offset = ofVal - 3
			rep[2] = rep[1]
			rep[1] = rep[0]
			rep[0] = offset
		} else {
			idx := ofVal - 1
			if ll == 0 {
				idx++
			}
			switch idx {
			case 0:
				offset = rep[0]
			case 1:
				offset = rep[1]
				rep[1] = rep[0]
				rep[0] = offset
			case 2:
				offset = rep[2]
				rep[2] = rep[1]
				rep[1] = rep[0]
				rep[0] = offset
			case 3:
				if rep[0] <= 1 {
					return ErrCorruptStream
				}
				offset = rep[0] - 1
				rep[2] = rep[1]
				rep[1] = rep[0]
				rep[0] = offset
			}
		}

		if litPos+ll > len(lits) {
			return ErrCorruptStream
		}
		if len(out)+ll+ml > maxOut {
			return ErrCorruptStream
		}
		if ll > 0 {
			out = append(out, lits[litPos:litPos+ll]...)
			litPos += ll
		}

		off := int(offset)
		totalAvail := histLen + len(out)
		if off == 0 || off > totalAvail || uint64(off) > winLimit {
			return ErrCorruptStream
		}

		// Copy match bytes, supporting history->current span and overlapping RLE copies.
		if off <= len(out) {
			start := len(out) - off
			if off >= ml {
				out = append(out, out[start:start+ml]...)
			} else {
				// Overlapping match (distance < length)
				dstStart := len(out)
				out = growSliceKeep(out, dstStart+ml)
				for k := 0; k < ml; k++ {
					out[dstStart+k] = out[start+k]
				}
			}
		} else {
			fromHist := off - len(out)
			hStart := histLen - fromHist
			take := ml
			if take > fromHist {
				take = fromHist
			}
			out = append(out, hist[hStart:hStart+take]...)
			rem := ml - take
			if rem > 0 {
				dstStart := len(out)
				out = growSliceKeep(out, dstStart+rem)
				// Bytes past the end of history begin at out[0] (including overlaps).
				for k := 0; k < rem; k++ {
					out[dstStart+k] = out[k]
				}
			}
		}
	}

	if !br.done() {
		return ErrCorruptStream
	}
	if litPos < len(lits) {
		rem := len(lits) - litPos
		if len(out)+rem > maxOut {
			return ErrCorruptStream
		}
		out = append(out, lits[litPos:]...)
	}

	d.rep = rep
	d.outBuf = out
	return nil
}

func (d *Decoder) loadSeqTable(
	src []byte, pos int, mode uint8,
	predef *fseDecTable, dst *fseDecTable, hasPrev *bool,
	maxSym int, maxLog uint8,
) (int, error) {
	switch mode {
	case seqModePredef:
		dst.accLog = predef.accLog
		dst.entries = append(dst.entries[:0], predef.entries...)
		*hasPrev = true
		return pos, nil
	case seqModeRLE:
		if pos >= len(src) || int(src[pos]) > maxSym {
			return 0, ErrCorruptStream
		}
		dst.buildRLE(src[pos])
		*hasPrev = true
		return pos + 1, nil
	case seqModeFSE:
		n, err := readFSEHeader(src[pos:], maxSym, maxLog, dst)
		if err != nil {
			return 0, err
		}
		*hasPrev = true
		return pos + n, nil
	case seqModeRepeat:
		if !*hasPrev {
			return 0, ErrCorruptStream
		}
		return pos, nil
	}
	return 0, ErrCorruptStream
}

func growSlice(b []byte, n int) []byte {
	if cap(b) >= n {
		return b[:n]
	}
	return make([]byte, n)
}

func growSliceKeep(b []byte, n int) []byte {
	if cap(b) >= n {
		return b[:n]
	}
	nc := cap(b) * 2
	if nc < n {
		nc = n
	}
	if nc < maxBlockSize {
		nc = maxBlockSize
	}
	nb := make([]byte, n, nc)
	copy(nb, b)
	return nb
}
