// Copyright (c) 2026 The kido authors
// SPDX-License-Identifier: Apache-2.0

package zstd

import (
	"encoding/binary"
	"math/bits"
)

const (
	xxhPrime1 uint64 = 11400714785074694791
	xxhPrime2 uint64 = 14029467366897019727
	xxhPrime3 uint64 = 1609587929392839161
	xxhPrime4 uint64 = 9650029242287828579
	xxhPrime5 uint64 = 2870177450012600261
)

// xxh64 computes streaming xxHash64 with seed 0 (RFC 8878 content checksum).
type xxh64 struct {
	v1, v2, v3, v4 uint64
	total          uint64
	buf            [32]byte
	n              int
}

func (x *xxh64) reset() {
	x.v1 = xxhPrime1
	x.v1 += xxhPrime2
	x.v2 = xxhPrime2
	x.v3 = 0
	x.v4 = ^xxhPrime1 + 1
	x.total = 0
	x.n = 0
}

func xxhRound(acc, input uint64) uint64 {
	acc += input * xxhPrime2
	acc = bits.RotateLeft64(acc, 31)
	return acc * xxhPrime1
}

func xxhMerge(acc, val uint64) uint64 {
	val = xxhRound(0, val)
	acc ^= val
	return acc*xxhPrime1 + xxhPrime4
}

func (x *xxh64) write(p []byte) {
	x.total += uint64(len(p))
	if x.n+len(p) < 32 {
		copy(x.buf[x.n:], p)
		x.n += len(p)
		return
	}
	if x.n > 0 {
		fill := 32 - x.n
		copy(x.buf[x.n:], p[:fill])
		p = p[fill:]
		x.v1 = xxhRound(x.v1, binary.LittleEndian.Uint64(x.buf[0:8]))
		x.v2 = xxhRound(x.v2, binary.LittleEndian.Uint64(x.buf[8:16]))
		x.v3 = xxhRound(x.v3, binary.LittleEndian.Uint64(x.buf[16:24]))
		x.v4 = xxhRound(x.v4, binary.LittleEndian.Uint64(x.buf[24:32]))
		x.n = 0
	}
	for len(p) >= 32 {
		x.v1 = xxhRound(x.v1, binary.LittleEndian.Uint64(p[0:8]))
		x.v2 = xxhRound(x.v2, binary.LittleEndian.Uint64(p[8:16]))
		x.v3 = xxhRound(x.v3, binary.LittleEndian.Uint64(p[16:24]))
		x.v4 = xxhRound(x.v4, binary.LittleEndian.Uint64(p[24:32]))
		p = p[32:]
	}
	if len(p) > 0 {
		copy(x.buf[:], p)
		x.n = len(p)
	}
}

func (x *xxh64) sum64() uint64 {
	var h uint64
	if x.total >= 32 {
		h = bits.RotateLeft64(x.v1, 1) +
			bits.RotateLeft64(x.v2, 7) +
			bits.RotateLeft64(x.v3, 12) +
			bits.RotateLeft64(x.v4, 18)
		h = xxhMerge(h, x.v1)
		h = xxhMerge(h, x.v2)
		h = xxhMerge(h, x.v3)
		h = xxhMerge(h, x.v4)
	} else {
		h = xxhPrime5
	}
	h += x.total
	p := x.buf[:x.n]
	for len(p) >= 8 {
		k1 := xxhRound(0, binary.LittleEndian.Uint64(p[:8]))
		h ^= k1
		h = bits.RotateLeft64(h, 27)*xxhPrime1 + xxhPrime4
		p = p[8:]
	}
	for len(p) >= 4 {
		h ^= uint64(binary.LittleEndian.Uint32(p[:4])) * xxhPrime1
		h = bits.RotateLeft64(h, 23)*xxhPrime2 + xxhPrime3
		p = p[4:]
	}
	for len(p) > 0 {
		h ^= uint64(p[0]) * xxhPrime5
		h = bits.RotateLeft64(h, 11) * xxhPrime1
		p = p[1:]
	}
	h ^= h >> 33
	h *= xxhPrime2
	h ^= h >> 29
	h *= xxhPrime3
	h ^= h >> 32
	return h
}
