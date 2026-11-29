// Copyright (c) 2026 The kido authors
// SPDX-License-Identifier: Apache-2.0

package zstd

import (
	"container/heap"
	"encoding/binary"
	"math/bits"
)

type hufDecEntry struct {
	sym    uint8
	nbBits uint8
}

type hufDecTable struct {
	tableLog uint8
	entries  []hufDecEntry
	weights  [256]uint8
	valid    bool
}

// readHeader parses an RFC 8878 Section 4.2.1 Huffman tree description and
// populates t. Returns bytes consumed from src.
func (t *hufDecTable) readHeader(src []byte) (int, error) {
	if len(src) == 0 {
		return 0, ErrCorruptStream
	}
	hdr := src[0]
	var weights [256]uint8
	nWeights := 0
	consumed := 0

	if hdr >= 128 {
		nWeights = int(hdr) - 127
		need := 1 + (nWeights+1)/2
		if len(src) < need || nWeights > 255 {
			return 0, ErrCorruptStream
		}
		for i := 0; i < nWeights; i += 2 {
			b := src[1+i/2]
			weights[i] = b >> 4
			if i+1 < nWeights {
				weights[i+1] = b & 0x0f
			}
		}
		consumed = need
	} else {
		compSize := int(hdr)
		if compSize == 0 || len(src) < 1+compSize {
			return 0, ErrCorruptStream
		}
		payload := src[1 : 1+compSize]
		var fse fseDecTable
		hdrLen, err := readFSEHeader(payload, 12, hufWtLog, &fse)
		if err != nil {
			return 0, err
		}
		if hdrLen >= len(payload) {
			return 0, ErrCorruptStream
		}
		br, err := initRevBitReader(payload[hdrLen:])
		if err != nil {
			return 0, err
		}
		state1 := br.readBits(fse.accLog)
		state2 := br.readBits(fse.accLog)
		if br.over {
			return 0, ErrCorruptStream
		}
		for {
			if nWeights >= 255 {
				return 0, ErrCorruptStream
			}
			e1 := fse.entries[state1]
			weights[nWeights] = e1.sym
			nWeights++
			if br.remainingBits() < int(e1.nbBits) {
				if nWeights >= 255 {
					return 0, ErrCorruptStream
				}
				weights[nWeights] = fse.entries[state2].sym
				nWeights++
				break
			}
			state1 = uint32(e1.baseLine) + br.readBits(e1.nbBits)

			if nWeights >= 255 {
				return 0, ErrCorruptStream
			}
			e2 := fse.entries[state2]
			weights[nWeights] = e2.sym
			nWeights++
			if br.remainingBits() < int(e2.nbBits) {
				if nWeights >= 255 {
					return 0, ErrCorruptStream
				}
				weights[nWeights] = fse.entries[state1].sym
				nWeights++
				break
			}
			state2 = uint32(e2.baseLine) + br.readBits(e2.nbBits)
		}
		if !br.done() {
			return 0, ErrCorruptStream
		}
		consumed = 1 + compSize
	}

	if err := t.buildFromWeights(weights[:nWeights]); err != nil {
		return 0, err
	}
	return consumed, nil
}

func (t *hufDecTable) buildFromWeights(w []uint8) error {
	if len(w) == 0 || len(w) > 255 {
		return ErrCorruptStream
	}
	var weightSum uint32
	for _, wt := range w {
		if wt > hufMaxLog {
			return ErrCorruptStream
		}
		if wt > 0 {
			weightSum += uint32(1) << (wt - 1)
		}
	}
	if weightSum == 0 {
		return ErrCorruptStream
	}
	tableLog := uint8(bits.Len32(weightSum))
	if tableLog > hufMaxLog {
		return ErrCorruptStream
	}
	total := uint32(1) << tableLog
	leftover := total - weightSum
	if leftover == 0 || (leftover&(leftover-1)) != 0 {
		return ErrCorruptStream
	}
	lastWt := uint8(bits.TrailingZeros32(leftover) + 1)
	if lastWt > hufMaxLog {
		return ErrCorruptStream
	}

	t.weights = [256]uint8{}
	copy(t.weights[:len(w)], w)
	t.weights[len(w)] = lastWt
	nSyms := len(w) + 1

	var rankCount [hufMaxLog + 2]uint32
	for i := 0; i < nSyms; i++ {
		if wt := t.weights[i]; wt > 0 {
			rankCount[wt]++
		}
	}

	var rankStart [hufMaxLog + 2]uint32
	idx := uint32(0)
	for wt := uint8(1); wt <= tableLog; wt++ {
		rankStart[wt] = idx
		idx += rankCount[wt] << (wt - 1)
	}
	if idx != total {
		return ErrCorruptStream
	}

	if cap(t.entries) < int(total) {
		t.entries = make([]hufDecEntry, total)
	} else {
		t.entries = t.entries[:total]
	}
	t.tableLog = tableLog
	t.valid = true

	for s := 0; s < nSyms; s++ {
		wt := t.weights[s]
		if wt == 0 {
			continue
		}
		nb := tableLog + 1 - wt
		span := uint32(1) << (wt - 1)
		start := rankStart[wt]
		entry := hufDecEntry{sym: uint8(s), nbBits: nb}
		for j := uint32(0); j < span; j++ {
			t.entries[start+j] = entry
		}
		rankStart[wt] = start + span
	}
	return nil
}

func (t *hufDecTable) decode1X(src []byte, dst []byte) error {
	if !t.valid {
		return ErrCorruptStream
	}
	br, err := initRevBitReader(src)
	if err != nil {
		return err
	}
	tl := t.tableLog
	entries := t.entries
	for i := range dst {
		e := entries[br.peekBits(tl)]
		br.consume(e.nbBits)
		dst[i] = e.sym
	}
	if !br.done() {
		return ErrCorruptStream
	}
	return nil
}

func (t *hufDecTable) decode4X(src []byte, dst []byte) error {
	if !t.valid || len(src) < 6 {
		return ErrCorruptStream
	}
	s1 := int(binary.LittleEndian.Uint16(src[0:2]))
	s2 := int(binary.LittleEndian.Uint16(src[2:4]))
	s3 := int(binary.LittleEndian.Uint16(src[4:6]))
	data := src[6:]
	if s1+s2+s3 > len(data) {
		return ErrCorruptStream
	}
	seg := (len(dst) + 3) / 4
	if 3*seg > len(dst) {
		return ErrCorruptStream
	}
	p1 := data[:s1]
	p2 := data[s1 : s1+s2]
	p3 := data[s1+s2 : s1+s2+s3]
	p4 := data[s1+s2+s3:]

	if err := t.decode1X(p1, dst[:seg]); err != nil {
		return err
	}
	if err := t.decode1X(p2, dst[seg:2*seg]); err != nil {
		return err
	}
	if err := t.decode1X(p3, dst[2*seg:3*seg]); err != nil {
		return err
	}
	return t.decode1X(p4, dst[3*seg:])
}

// --- Huffman Encoder ---

type hufEncSym struct {
	code   uint16
	nbBits uint8
}

type hufEncTable struct {
	tableLog uint8
	nWeights int // number of weights including implicit last symbol
	weights  [256]uint8
	syms     [256]hufEncSym
	valid    bool
}

type hufNode struct {
	freq  uint32
	sym   int
	left  int
	right int
}

type hufHeap struct {
	nodes []hufNode
	idx   []int
}

func (h hufHeap) Len() int { return len(h.idx) }
func (h hufHeap) Less(i, j int) bool {
	ni, nj := h.nodes[h.idx[i]], h.nodes[h.idx[j]]
	if ni.freq != nj.freq {
		return ni.freq < nj.freq
	}
	return ni.sym < nj.sym
}
func (h hufHeap) Swap(i, j int) { h.idx[i], h.idx[j] = h.idx[j], h.idx[i] }
func (h *hufHeap) Push(x any)   { h.idx = append(h.idx, x.(int)) }
func (h *hufHeap) Pop() any {
	n := len(h.idx) - 1
	v := h.idx[n]
	h.idx = h.idx[:n]
	return v
}

// buildHuffman builds a length-limited (<= 11 bits) canonical Huffman encoder
// from symbol frequencies. Returns false if fewer than 2 distinct symbols exist.
func (e *hufEncTable) build(counts *[256]uint32) bool {
	var nodes []hufNode
	var pq hufHeap
	nSym := 0
	for s := 0; s < 256; s++ {
		if counts[s] > 0 {
			nSym++
		}
	}
	if nSym < 2 {
		return false
	}

	nodes = make([]hufNode, 0, 2*nSym)
	pq.idx = make([]int, 0, nSym)
	for s := 0; s < 256; s++ {
		if counts[s] > 0 {
			id := len(nodes)
			nodes = append(nodes, hufNode{freq: counts[s], sym: s, left: -1, right: -1})
			pq.idx = append(pq.idx, id)
		}
	}
	pq.nodes = nodes
	heap.Init(&pq)

	for pq.Len() > 1 {
		a := heap.Pop(&pq).(int)
		b := heap.Pop(&pq).(int)
		id := len(pq.nodes)
		pq.nodes = append(pq.nodes, hufNode{
			freq:  pq.nodes[a].freq + pq.nodes[b].freq,
			sym:   -1,
			left:  a,
			right: b,
		})
		heap.Push(&pq, id)
	}
	root := heap.Pop(&pq).(int)

	var lengths [256]uint8
	maxLen := uint8(0)
	var walk func(id int, depth uint8)
	walk = func(id int, depth uint8) {
		nd := pq.nodes[id]
		if nd.sym >= 0 {
			lengths[nd.sym] = depth
			if depth > maxLen {
				maxLen = depth
			}
			return
		}
		walk(nd.left, depth+1)
		walk(nd.right, depth+1)
	}
	walk(root, 0)

	// Cap depths to hufMaxLog (11) while maintaining exact Kraft equality.
	if maxLen > hufMaxLog {
		maxLen = hufMaxLog
		target := uint32(1) << hufMaxLog
		var kraft uint32
		for s := 0; s < 256; s++ {
			if lengths[s] == 0 {
				continue
			}
			if lengths[s] > hufMaxLog {
				lengths[s] = hufMaxLog
			}
			kraft += uint32(1) << (hufMaxLog - lengths[s])
		}
		for kraft > target {
			// Lengthen the longest symbol < hufMaxLog (tie-break by lowest freq).
			best := -1
			for s := 0; s < 256; s++ {
				if lengths[s] == 0 || lengths[s] >= hufMaxLog {
					continue
				}
				if best < 0 || lengths[s] > lengths[best] ||
					(lengths[s] == lengths[best] && counts[s] < counts[best]) {
					best = s
				}
			}
			if best < 0 {
				return false
			}
			kraft -= uint32(1) << (hufMaxLog - lengths[best] - 1)
			lengths[best]++
		}
		for kraft < target {
			gap := target - kraft
			best := -1
			for s := 0; s < 256; s++ {
				if lengths[s] <= 1 {
					continue
				}
				gain := uint32(1) << (hufMaxLog - lengths[s])
				if gain <= gap {
					if best < 0 || counts[s] > counts[best] {
						best = s
					}
				}
			}
			if best < 0 {
				return false
			}
			kraft += uint32(1) << (hufMaxLog - lengths[best])
			lengths[best]--
		}
	}

	e.tableLog = maxLen
	e.weights = [256]uint8{}
	e.syms = [256]hufEncSym{}
	lastSym := 0
	var rankCount [hufMaxLog + 2]uint32
	for s := 0; s < 256; s++ {
		if lengths[s] > 0 {
			wt := maxLen + 1 - lengths[s]
			e.weights[s] = wt
			rankCount[wt]++
			lastSym = s
		}
	}
	e.nWeights = lastSym + 1

	var rankStart [hufMaxLog + 2]uint32
	idx := uint32(0)
	for wt := uint8(1); wt <= maxLen; wt++ {
		rankStart[wt] = idx
		idx += rankCount[wt] << (wt - 1)
	}
	if idx != uint32(1)<<maxLen {
		return false
	}
	for s := 0; s <= lastSym; s++ {
		wt := e.weights[s]
		if wt == 0 {
			continue
		}
		nb := maxLen + 1 - wt
		code := uint16(rankStart[wt] >> (wt - 1))
		e.syms[s] = hufEncSym{code: code, nbBits: nb}
		rankStart[wt] += uint32(1) << (wt - 1)
	}
	e.valid = true
	return true
}

func (e *hufEncTable) covers(counts *[256]uint32) bool {
	if !e.valid {
		return false
	}
	for s := 0; s < 256; s++ {
		if counts[s] > 0 && e.syms[s].nbBits == 0 {
			return false
		}
	}
	return true
}

func (e *hufEncTable) bitCost(counts *[256]uint32) int {
	total := 0
	for s := 0; s < 256; s++ {
		if counts[s] > 0 {
			total += int(counts[s]) * int(e.syms[s].nbBits)
		}
	}
	return total
}

func (e *hufEncTable) writeWeights(dst []byte) []byte {
	explicit := e.nWeights - 1 // last symbol weight is reconstructed implicitly
	directLen := 1 + (explicit+1)/2

	// Try FSE-compressing weights when explicit >= 16.
	var fseBuf []byte
	if explicit >= 16 {
		var wCounts [13]uint32
		nDist := 0
		for i := 0; i < explicit; i++ {
			w := e.weights[i]
			if wCounts[w] == 0 {
				nDist++
			}
			wCounts[w]++
		}
		if nDist >= 2 {
			norm, accLog := normalizeFSE(wCounts[:], uint32(explicit), hufWtLog)
			if len(norm) > 0 {
				var enc fseEncTable
				enc.build(norm, accLog)
				hdr := writeFSEHeader(nil, norm, accLog)
				var bw revBitWriter
				// Encode weights in reverse using 2 interleaved FSE states.
				// Even indices -> state1, odd indices -> state2.
				lastIdx := explicit - 1
				var st1, st2 uint16
				if lastIdx%2 == 0 {
					// Last emitted is state1 (even); state2's last is lastIdx-1.
					st1 = enc.initState(e.weights[lastIdx])
					st2 = enc.initState(e.weights[lastIdx-1])
					for i := lastIdx - 2; i >= 0; i -= 2 {
						st1 = enc.encode(&bw, st1, e.weights[i])
						if i-1 >= 0 {
							st2 = enc.encode(&bw, st2, e.weights[i-1])
						}
					}
				} else {
					// Last emitted is state2 (odd); state1's last is lastIdx-1.
					st2 = enc.initState(e.weights[lastIdx])
					st1 = enc.initState(e.weights[lastIdx-1])
					for i := lastIdx - 2; i >= 0; i -= 2 {
						st2 = enc.encode(&bw, st2, e.weights[i])
						if i-1 >= 0 {
							st1 = enc.encode(&bw, st1, e.weights[i-1])
						}
					}
				}
				enc.flushState(&bw, st2)
				enc.flushState(&bw, st1)
				stream := bw.finish()
				compLen := len(hdr) + len(stream)
				if compLen < 128 && 1+compLen < directLen {
					fseBuf = make([]byte, 0, 1+compLen)
					fseBuf = append(fseBuf, byte(compLen))
					fseBuf = append(fseBuf, hdr...)
					fseBuf = append(fseBuf, stream...)
				}
			}
		}
	}

	if len(fseBuf) > 0 {
		return append(dst, fseBuf...)
	}
	if explicit <= 128 {
		dst = append(dst, byte(127+explicit))
		for i := 0; i < explicit; i += 2 {
			hi := e.weights[i] << 4
			lo := uint8(0)
			if i+1 < explicit {
				lo = e.weights[i+1]
			}
			dst = append(dst, hi|lo)
		}
		return dst
	}
	// If explicit > 128 and FSE did not beat directLen, we still need FSE (direct caps at 128).
	var wCounts [13]uint32
	for i := 0; i < explicit; i++ {
		wCounts[e.weights[i]]++
	}
	norm, accLog := normalizeFSE(wCounts[:], uint32(explicit), hufWtLog)
	var enc fseEncTable
	enc.build(norm, accLog)
	hdr := writeFSEHeader(nil, norm, accLog)
	var bw revBitWriter
	lastIdx := explicit - 1
	var st1, st2 uint16
	if lastIdx%2 == 0 {
		st1 = enc.initState(e.weights[lastIdx])
		st2 = enc.initState(e.weights[lastIdx-1])
		for i := lastIdx - 2; i >= 0; i -= 2 {
			st1 = enc.encode(&bw, st1, e.weights[i])
			if i-1 >= 0 {
				st2 = enc.encode(&bw, st2, e.weights[i-1])
			}
		}
	} else {
		st2 = enc.initState(e.weights[lastIdx])
		st1 = enc.initState(e.weights[lastIdx-1])
		for i := lastIdx - 2; i >= 0; i -= 2 {
			st2 = enc.encode(&bw, st2, e.weights[i])
			if i-1 >= 0 {
				st1 = enc.encode(&bw, st1, e.weights[i-1])
			}
		}
	}
	enc.flushState(&bw, st2)
	enc.flushState(&bw, st1)
	stream := bw.finish()
	compLen := len(hdr) + len(stream)
	if compLen >= 128 {
		return nil // caller falls back to raw literals
	}
	dst = append(dst, byte(compLen))
	dst = append(dst, hdr...)
	return append(dst, stream...)
}

func (e *hufEncTable) encode1X(src []byte, dst []byte) []byte {
	var bw revBitWriter
	bw.reset(dst)
	for i := len(src) - 1; i >= 0; i-- {
		s := e.syms[src[i]]
		bw.writeBits(uint32(s.code), s.nbBits)
	}
	return bw.finish()
}

func (e *hufEncTable) encode4X(src []byte, dst []byte) ([]byte, bool) {
	seg := (len(src) + 3) / 4
	if 3*seg >= len(src) {
		return nil, false
	}
	s1 := e.encode1X(src[:seg], nil)
	s2 := e.encode1X(src[seg:2*seg], nil)
	s3 := e.encode1X(src[2*seg:3*seg], nil)
	s4 := e.encode1X(src[3*seg:], nil)
	if len(s1) > 65535 || len(s2) > 65535 || len(s3) > 65535 {
		return nil, false
	}
	out := append(dst[:0],
		byte(len(s1)), byte(len(s1)>>8),
		byte(len(s2)), byte(len(s2)>>8),
		byte(len(s3)), byte(len(s3)>>8),
	)
	out = append(out, s1...)
	out = append(out, s2...)
	out = append(out, s3...)
	out = append(out, s4...)
	return out, true
}
