// Copyright (c) 2026 The kido authors
// SPDX-License-Identifier: Apache-2.0

package zstd

import (
	"encoding/binary"
	"math/bits"
)

// revBitReader reads an RFC 8878 reverse bitstream (MSB-to-LSB starting just
// below the highest 1-bit in the last byte).
type revBitReader struct {
	src     []byte
	bytePos int // next unread byte index + 1 (counts down to 0)
	buf     uint64
	bitsRem uint8 // valid unread bits in top-aligned or low-aligned buf
	over    bool
}

func initRevBitReader(src []byte) (revBitReader, error) {
	if len(src) == 0 {
		return revBitReader{}, ErrCorruptStream
	}
	last := src[len(src)-1]
	if last == 0 {
		return revBitReader{}, ErrCorruptStream
	}
	sentinel := uint8(bits.Len8(last) - 1) // bit index of sentinel 1-bit
	r := revBitReader{
		src:     src,
		bytePos: len(src) - 1,
		buf:     uint64(last & ((1 << sentinel) - 1)),
		bitsRem: sentinel,
	}
	r.refill()
	return r, nil
}

func (r *revBitReader) refill() {
	for r.bitsRem <= 56 && r.bytePos > 0 {
		r.bytePos--
		r.buf = (r.buf << 8) | uint64(r.src[r.bytePos])
		r.bitsRem += 8
	}
}

func (r *revBitReader) refillFast() {
	if r.bitsRem <= 56 && r.bytePos >= 8 {
		// Load as many full bytes as fit without overflowing 64 bits.
		need := int((64 - r.bitsRem) >> 3)
		if need > r.bytePos {
			need = r.bytePos
		}
		for i := 0; i < need; i++ {
			r.bytePos--
			r.buf = (r.buf << 8) | uint64(r.src[r.bytePos])
			r.bitsRem += 8
		}
		return
	}
	r.refill()
}

func (r *revBitReader) readBits(n uint8) uint32 {
	if n == 0 {
		return 0
	}
	if r.bitsRem < n {
		r.refill()
	}
	if r.bitsRem < n {
		r.over = true
		return 0
	}
	r.bitsRem -= n
	v := uint32((r.buf >> r.bitsRem) & ((uint64(1) << n) - 1))
	return v
}

// peekBits returns the next n bits (padded with zeros if fewer remain), used
// by Huffman decoding where the last symbol may be shorter than tableLog.
func (r *revBitReader) peekBits(n uint8) uint32 {
	if r.bitsRem < n {
		r.refill()
	}
	if r.bitsRem >= n {
		return uint32((r.buf >> (r.bitsRem - n)) & ((uint64(1) << n) - 1))
	}
	if r.bitsRem == 0 {
		return 0
	}
	mask := (uint64(1) << r.bitsRem) - 1
	return uint32((r.buf & mask) << (n - r.bitsRem))
}

func (r *revBitReader) consume(n uint8) {
	if r.bitsRem < n {
		r.refill()
	}
	if r.bitsRem < n {
		r.over = true
		r.bitsRem = 0
		return
	}
	r.bitsRem -= n
}

func (r *revBitReader) remainingBits() int {
	return r.bytePos*8 + int(r.bitsRem)
}

func (r *revBitReader) done() bool {
	return !r.over && r.bytePos == 0 && r.bitsRem == 0
}

// revBitWriter writes an RFC 8878 reverse bitstream (LSB-to-MSB into growing
// byte slice, finishing with the sentinel 1-bit at the MSB of the last byte).
type revBitWriter struct {
	dst   []byte
	acc   uint64
	nbits uint8
}

func (w *revBitWriter) reset(dst []byte) {
	w.dst = dst[:0]
	w.acc = 0
	w.nbits = 0
}

func (w *revBitWriter) writeBits(v uint32, n uint8) {
	if n == 0 {
		return
	}
	if w.nbits+n > 64 {
		w.flushBytes()
	}
	w.acc |= (uint64(v) & ((uint64(1) << n) - 1)) << w.nbits
	w.nbits += n
	if w.nbits >= 32 {
		w.flushBytes()
	}
}

func (w *revBitWriter) flushBytes() {
	for w.nbits >= 8 {
		w.dst = append(w.dst, byte(w.acc))
		w.acc >>= 8
		w.nbits -= 8
	}
}

func (w *revBitWriter) finish() []byte {
	w.writeBits(1, 1) // RFC 8878 sentinel 1-bit
	w.flushBytes()
	if w.nbits > 0 {
		w.dst = append(w.dst, byte(w.acc))
		w.acc = 0
		w.nbits = 0
	}
	return w.dst
}

// fseDecEntry is one entry in an FSE decoding table.
type fseDecEntry struct {
	sym      uint8
	nbBits   uint8
	baseLine uint16
}

// fseDecTable holds a built FSE (or RLE) decoding table.
type fseDecTable struct {
	accLog  uint8
	entries []fseDecEntry
}

func (t *fseDecTable) buildRLE(sym uint8) {
	t.accLog = 0
	if cap(t.entries) < 1 {
		t.entries = make([]fseDecEntry, 1)
	} else {
		t.entries = t.entries[:1]
	}
	t.entries[0] = fseDecEntry{sym: sym, nbBits: 0, baseLine: 0}
}

func (t *fseDecTable) build(norm []int16, accLog uint8) error {
	if accLog > 12 {
		return ErrCorruptStream
	}
	size := 1 << accLog
	if cap(t.entries) < size {
		t.entries = make([]fseDecEntry, size)
	} else {
		t.entries = t.entries[:size]
	}
	t.accLog = accLog

	var symNext [256]uint16
	highThreshold := size - 1
	for s, p := range norm {
		if p == -1 {
			if highThreshold < 0 {
				return ErrCorruptStream
			}
			t.entries[highThreshold].sym = uint8(s)
			highThreshold--
			symNext[s] = 1
		} else if p > 0 {
			symNext[s] = uint16(p)
		}
	}

	step := (size >> 1) + (size >> 3) + 3
	mask := size - 1
	pos := 0
	for s, p := range norm {
		if p <= 0 {
			continue
		}
		for i := int16(0); i < p; i++ {
			t.entries[pos].sym = uint8(s)
			pos = (pos + step) & mask
			for pos > highThreshold {
				pos = (pos + step) & mask
			}
		}
	}
	if pos != 0 {
		return ErrCorruptStream
	}

	for i := 0; i < size; i++ {
		s := t.entries[i].sym
		next := symNext[s]
		symNext[s] = next + 1
		nb := accLog - uint8(bits.Len16(next)-1)
		t.entries[i].nbBits = nb
		t.entries[i].baseLine = (next << nb) - uint16(size)
	}
	return nil
}

// readFSEHeader parses an RFC 8878 Section 4.1.1 FSE distribution header.
// Returns the number of bytes consumed from src.
func readFSEHeader(src []byte, maxSym int, maxLog uint8, dst *fseDecTable) (int, error) {
	if len(src) == 0 {
		return 0, ErrCorruptStream
	}
	bitPos := 0
	readBits := func(n int) (uint32, bool) {
		if n == 0 {
			return 0, true
		}
		byteOff := bitPos >> 3
		bitOff := uint(bitPos & 7)
		if byteOff >= len(src) {
			return 0, false
		}
		var v uint64
		avail := len(src) - byteOff
		if avail >= 8 {
			v = binary.LittleEndian.Uint64(src[byteOff:])
		} else {
			for i := 0; i < avail; i++ {
				v |= uint64(src[byteOff+i]) << (uint(i) * 8)
			}
		}
		if bitPos+n > len(src)*8 {
			return 0, false
		}
		bitPos += n
		return uint32((v >> bitOff) & ((uint64(1) << uint(n)) - 1)), true
	}

	peekBits := func(n int) uint32 {
		byteOff := bitPos >> 3
		bitOff := uint(bitPos & 7)
		var v uint64
		avail := len(src) - byteOff
		if avail >= 8 {
			v = binary.LittleEndian.Uint64(src[byteOff:])
		} else {
			for i := 0; i < avail; i++ {
				v |= uint64(src[byteOff+i]) << (uint(i) * 8)
			}
		}
		return uint32((v >> bitOff) & ((uint64(1) << uint(n)) - 1))
	}

	rawLog, ok := readBits(4)
	if !ok {
		return 0, ErrCorruptStream
	}
	accLog := uint8(rawLog) + 5
	if accLog > maxLog {
		return 0, ErrCorruptStream
	}

	var norm [256]int16
	remaining := (1 << accLog) + 1
	threshold := 1 << accLog
	nbBits := int(accLog) + 1
	sym := 0
	prevZero := false

	for remaining > 1 && sym <= maxSym {
		if prevZero {
			for {
				rep, ok := readBits(2)
				if !ok {
					return 0, ErrCorruptStream
				}
				sym += int(rep)
				if sym > maxSym+1 {
					return 0, ErrCorruptStream
				}
				if rep < 3 {
					break
				}
			}
			prevZero = false
			if sym > maxSym {
				break
			}
		}

		maxVal := 2*threshold - 1 - remaining
		if bitPos+nbBits-1 > len(src)*8 {
			return 0, ErrCorruptStream
		}
		low := int(peekBits(nbBits - 1))
		var count int
		if low < maxVal {
			bitPos += nbBits - 1
			count = low
		} else {
			if bitPos+nbBits > len(src)*8 {
				return 0, ErrCorruptStream
			}
			full := int(peekBits(nbBits))
			bitPos += nbBits
			if full >= threshold {
				full -= maxVal
			}
			count = full
		}

		count-- // 0 => -1, 1 => 0, 2 => 1, ...
		if count < 0 {
			remaining--
		} else {
			remaining -= count
		}
		if remaining < 1 {
			return 0, ErrCorruptStream
		}
		norm[sym] = int16(count)
		sym++
		prevZero = (count == 0)

		for remaining < threshold {
			nbBits--
			threshold >>= 1
		}
	}

	if remaining != 1 {
		return 0, ErrCorruptStream
	}
	if err := dst.build(norm[:sym], accLog); err != nil {
		return 0, err
	}
	return (bitPos + 7) >> 3, nil
}

// fseEncSym holds encoding transition parameters for one symbol.
type fseEncSym struct {
	deltaFind  int32
	deltaNbBit uint32
}

// fseEncTable holds a built FSE encoding table (exact dual of fseDecTable).
type fseEncTable struct {
	accLog  uint8
	norm    []int16
	syms    []fseEncSym
	stateTb []uint16
}

func (e *fseEncTable) build(norm []int16, accLog uint8) {
	e.accLog = accLog
	e.norm = append(e.norm[:0], norm...)
	size := 1 << accLog
	if cap(e.stateTb) < size {
		e.stateTb = make([]uint16, size)
	} else {
		e.stateTb = e.stateTb[:size]
	}
	if cap(e.syms) < len(norm) {
		e.syms = make([]fseEncSym, len(norm))
	} else {
		e.syms = e.syms[:len(norm)]
	}

	// Compute cumulative symbol offsets in stateTb.
	var cum [257]uint32
	highThreshold := size - 1
	var tableSym [4096]uint8
	for s, p := range norm {
		if p == -1 {
			tableSym[highThreshold] = uint8(s)
			highThreshold--
			cum[s+1] = cum[s] + 1
		} else if p > 0 {
			cum[s+1] = cum[s] + uint32(p)
		} else {
			cum[s+1] = cum[s]
		}
	}
	// Spread symbols identically to fseDecTable.build.
	step := (size >> 1) + (size >> 3) + 3
	mask := size - 1
	pos := 0
	for s, p := range norm {
		if p <= 0 {
			continue
		}
		for i := int16(0); i < p; i++ {
			tableSym[pos] = uint8(s)
			pos = (pos + step) & mask
			for pos > highThreshold {
				pos = (pos + step) & mask
			}
		}
	}

	var cur [256]uint32
	copy(cur[:len(norm)], cum[:len(norm)])
	for i := 0; i < size; i++ {
		s := tableSym[i]
		e.stateTb[cur[s]] = uint16(size + i)
		cur[s]++
	}

	var total int32
	for s, p := range norm {
		switch {
		case p == 0:
			e.syms[s] = fseEncSym{}
		case p == -1, p == 1:
			e.syms[s] = fseEncSym{
				deltaNbBit: (uint32(accLog) << 16) - (1 << accLog),
				deltaFind:  total - 1,
			}
			total++
		default:
			maxBitsOut := uint32(accLog) - uint32(bits.Len16(uint16(p-1))-1)
			minStatePlus := uint32(p) << maxBitsOut
			e.syms[s] = fseEncSym{
				deltaNbBit: (maxBitsOut << 16) - minStatePlus,
				deltaFind:  total - int32(p),
			}
			total += int32(p)
		}
	}
}

func (e *fseEncTable) initState(sym uint8) uint16 {
	tt := e.syms[sym]
	nb := (tt.deltaNbBit + (1 << 15)) >> 16
	st := int32((nb << 16) - tt.deltaNbBit)
	return e.stateTb[(st>>nb)+tt.deltaFind]
}

func (e *fseEncTable) encode(bw *revBitWriter, state uint16, sym uint8) uint16 {
	tt := e.syms[sym]
	nb := uint8((uint32(state) + tt.deltaNbBit) >> 16)
	bw.writeBits(uint32(state), nb)
	return e.stateTb[int32(state>>nb)+tt.deltaFind]
}

func (e *fseEncTable) flushState(bw *revBitWriter, state uint16) {
	bw.writeBits(uint32(state), e.accLog)
}

func (e *fseEncTable) covers(counts []uint32) bool {
	for s, c := range counts {
		if c > 0 && (s >= len(e.norm) || e.norm[s] == 0) {
			return false
		}
	}
	return true
}

// estimateBits returns approximate compressed bit cost of counts under e.
func (e *fseEncTable) estimateBits(counts []uint32) int {
	if !e.covers(counts) {
		return 1 << 30
	}
	total := int(e.accLog)
	log := int(e.accLog)
	for s, c := range counts {
		if c == 0 {
			continue
		}
		p := int(e.norm[s])
		if p < 0 {
			p = 1
		}
		// Each occurrence costs roughly log - log2(p) bits.
		b := log - (bits.Len(uint(p)) - 1)
		if b < 1 {
			b = 1
		}
		total += int(c) * b
	}
	return total
}

// normalizeFSE builds a valid RFC 8878 normalized distribution summing to 1<<accLog.
func normalizeFSE(counts []uint32, total uint32, maxLog uint8) ([]int16, uint8) {
	// Trim trailing zero symbols.
	nSym := len(counts)
	for nSym > 0 && counts[nSym-1] == 0 {
		nSym--
	}
	if nSym == 0 || total == 0 {
		return nil, 0
	}
	// Pick compact accuracy log in [5, maxLog].
	accLog := maxLog
	if total < 128 && accLog > 5 {
		accLog = 5
	} else if total < 512 && accLog > 6 {
		accLog = 6
	} else if total < 2048 && accLog > 7 {
		accLog = 7
	}
	if accLog < 5 {
		accLog = 5
	}
	nonZero := 0
	for i := 0; i < nSym; i++ {
		if counts[i] > 0 {
			nonZero++
		}
	}
	for (1<<accLog) < nonZero && accLog < maxLog {
		accLog++
	}

	tableSize := 1 << accLog
	norm := make([]int16, nSym)
	sum := 0
	largestIdx := 0
	largestCnt := uint32(0)
	for i := 0; i < nSym; i++ {
		c := counts[i]
		if c == 0 {
			continue
		}
		if c > largestCnt {
			largestCnt = c
			largestIdx = i
		}
		scaled := int((uint64(c)*uint64(tableSize) + uint64(total)/2) / uint64(total))
		if scaled == 0 {
			norm[i] = -1
			sum++
		} else {
			norm[i] = int16(scaled)
			sum += scaled
		}
	}

	// Adjust sum to exactly tableSize.
	diff := tableSize - sum
	if diff > 0 {
		if norm[largestIdx] < 0 {
			norm[largestIdx] = int16(1 + diff)
		} else {
			norm[largestIdx] += int16(diff)
		}
	} else if diff < 0 {
		need := -diff
		// First trim from largest symbol if possible.
		if int(norm[largestIdx]) > need+1 {
			norm[largestIdx] -= int16(need)
			need = 0
		}
		for need > 0 {
			// Find symbol with largest positive count > 1.
			best := -1
			bestV := int16(1)
			for i := 0; i < nSym; i++ {
				if norm[i] > bestV {
					bestV = norm[i]
					best = i
				}
			}
			if best < 0 {
				break
			}
			take := int(norm[best] - 1)
			if take > need {
				take = need
			}
			norm[best] -= int16(take)
			need -= take
		}
	}
	return norm, accLog
}

// writeFSEHeader encodes a normalized FSE distribution in RFC 8878 Section 4.1.1 format.
func writeFSEHeader(dst []byte, norm []int16, accLog uint8) []byte {
	var acc uint64
	nbits := uint(0)
	putBits := func(v uint32, n uint) {
		acc |= (uint64(v) & ((uint64(1) << n) - 1)) << nbits
		nbits += n
		for nbits >= 8 {
			dst = append(dst, byte(acc))
			acc >>= 8
			nbits -= 8
		}
	}

	putBits(uint32(accLog-5), 4)
	remaining := (1 << accLog) + 1
	threshold := 1 << accLog
	nb := uint(accLog) + 1
	prevZero := false

	for i := 0; i < len(norm) && remaining > 1; {
		if prevZero {
			run := 0
			for i < len(norm) && norm[i] == 0 {
				run++
				i++
			}
			for run >= 24 {
				putBits(0xFFFF, 16)
				run -= 24
			}
			for run >= 3 {
				putBits(3, 2)
				run -= 3
			}
			putBits(uint32(run), 2)
			prevZero = false
			if i >= len(norm) {
				break
			}
		}

		c := int(norm[i])
		i++
		maxVal := 2*threshold - 1 - remaining
		val := c + 1 // -1 -> 0, 0 -> 1, 1 -> 2, ...
		if val < maxVal {
			putBits(uint32(val), nb-1)
		} else {
			if val >= threshold {
				val += maxVal
			}
			putBits(uint32(val), nb)
		}

		if c < 0 {
			remaining--
		} else {
			remaining -= c
		}
		prevZero = (c == 0)
		for remaining < threshold {
			nb--
			threshold >>= 1
		}
	}
	if nbits > 0 {
		dst = append(dst, byte(acc))
	}
	return dst
}
