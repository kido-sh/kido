// Copyright (c) 2026 The kido authors
// SPDX-License-Identifier: Apache-2.0

package zstd

import (
	"errors"
	"math/bits"
)

const (
	zstdMagic      uint32 = 0xFD2FB528
	skipMagicMask  uint32 = 0xFFFFFFF0
	skipMagicBase  uint32 = 0x184D2A50
	maxBlockSize          = 1 << 17 // 128 KiB RFC 8878 block cap
	minWindowSize         = 1 << 10 // 1 KiB
	defMaxWindow   uint64 = 128 << 20
	maxWindowLimit uint64 = 1 << 31

	blkRaw        = 0
	blkRLE        = 1
	blkCompressed = 2
	blkReserved   = 3

	litRaw        = 0
	litRLE        = 1
	litCompressed = 2
	litTreeless   = 3

	seqModePredef = 0
	seqModeRLE    = 1
	seqModeFSE    = 2
	seqModeRepeat = 3

	llMaxSym = 35
	mlMaxSym = 52
	ofMaxSym = 31

	llMaxLog  = 9
	mlMaxLog  = 9
	ofMaxLog  = 8
	hufWtLog  = 6
	hufMaxLog = 11
	hufMaxSym = 255
)

var (
	ErrMagicMismatch  = errors.New("zstd: invalid frame magic")
	ErrCorruptStream  = errors.New("zstd: corrupt stream")
	ErrWindowExceeded = errors.New("zstd: window size exceeds configured limit")
	ErrUnsupportedDic = errors.New("zstd: dictionaries are not supported")
	ErrChecksumFailed = errors.New("zstd: content checksum mismatch")
)

// RFC 8878 Section 3.1.1.3.2.1 literal length baseline and extra-bits tables.
var llBase = [llMaxSym + 1]uint32{
	0, 1, 2, 3, 4, 5, 6, 7,
	8, 9, 10, 11, 12, 13, 14, 15,
	16, 18, 20, 22, 24, 28, 32, 40,
	48, 64, 128, 256, 512, 1024, 2048, 4096,
	8192, 16384, 32768, 65536,
}

var llBits = [llMaxSym + 1]uint8{
	0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0,
	1, 1, 1, 1, 2, 2, 3, 3,
	4, 6, 7, 8, 9, 10, 11, 12,
	13, 14, 15, 16,
}

// RFC 8878 Section 3.1.1.3.2.1 match length baseline and extra-bits tables.
var mlBase = [mlMaxSym + 1]uint32{
	3, 4, 5, 6, 7, 8, 9, 10,
	11, 12, 13, 14, 15, 16, 17, 18,
	19, 20, 21, 22, 23, 24, 25, 26,
	27, 28, 29, 30, 31, 32, 33, 34,
	35, 37, 39, 41, 43, 47, 51, 59,
	67, 83, 99, 131, 259, 515, 1027, 2051,
	4099, 8195, 16387, 32771, 65539,
}

var mlBits = [mlMaxSym + 1]uint8{
	0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0,
	1, 1, 1, 1, 2, 2, 3, 3,
	4, 4, 5, 7, 8, 9, 10, 11,
	12, 13, 14, 15, 16,
}

// RFC 8878 Appendix A predefined FSE distributions.
var llPredefDist = []int16{
	4, 3, 2, 2, 2, 2, 2, 2,
	2, 2, 2, 2, 2, 1, 1, 1,
	2, 2, 2, 2, 2, 2, 2, 2,
	2, 3, 2, 1, 1, 1, 1, 1,
	-1, -1, -1, -1,
}

var mlPredefDist = []int16{
	1, 4, 3, 2, 2, 2, 2, 2,
	2, 1, 1, 1, 1, 1, 1, 1,
	1, 1, 1, 1, 1, 1, 1, 1,
	1, 1, 1, 1, 1, 1, 1, 1,
	1, 1, 1, 1, 1, 1, 1, 1,
	1, 1, 1, 1, 1, 1, -1, -1,
	-1, -1, -1, -1, -1,
}

var ofPredefDist = []int16{
	1, 1, 1, 1, 1, 1, 2, 2,
	2, 1, 1, 1, 1, 1, 1, 1,
	1, 1, 1, 1, 1, 1, 1, 1,
	-1, -1, -1, -1, -1,
}

const (
	llPredefLog uint8 = 6
	mlPredefLog uint8 = 6
	ofPredefLog uint8 = 5
)

var (
	llPredefDec fseDecTable
	mlPredefDec fseDecTable
	ofPredefDec fseDecTable

	llPredefEnc fseEncTable
	mlPredefEnc fseEncTable
	ofPredefEnc fseEncTable
)

func init() {
	if err := llPredefDec.build(llPredefDist, llPredefLog); err != nil {
		panic(err)
	}
	if err := mlPredefDec.build(mlPredefDist, mlPredefLog); err != nil {
		panic(err)
	}
	if err := ofPredefDec.build(ofPredefDist, ofPredefLog); err != nil {
		panic(err)
	}
	llPredefEnc.build(llPredefDist, llPredefLog)
	mlPredefEnc.build(mlPredefDist, mlPredefLog)
	ofPredefEnc.build(ofPredefDist, ofPredefLog)
}

func llCode(v uint32) (uint8, uint32, uint8) {
	if v < 16 {
		return uint8(v), 0, 0
	}
	if v < 24 {
		c := uint8(16 + (v-16)>>1)
		return c, v - llBase[c], 1
	}
	if v < 32 {
		c := uint8(20 + (v-24)>>2)
		return c, v - llBase[c], 2
	}
	if v < 48 {
		c := uint8(22 + (v-32)>>3)
		return c, v - llBase[c], 3
	}
	if v < 64 {
		return 24, v - 48, 4
	}
	hb := bits.Len32(v) - 1
	c := uint8(hb + 19)
	if c > llMaxSym {
		c = llMaxSym
	}
	return c, v - llBase[c], llBits[c]
}

func mlCode(v uint32) (uint8, uint32, uint8) {
	m := v - 3
	if m < 32 {
		return uint8(m), 0, 0
	}
	if m < 40 {
		c := uint8(32 + (m-32)>>1)
		return c, v - mlBase[c], 1
	}
	if m < 48 {
		c := uint8(36 + (m-40)>>2)
		return c, v - mlBase[c], 2
	}
	if m < 64 {
		c := uint8(38 + (m-48)>>3)
		return c, v - mlBase[c], 3
	}
	if m < 96 {
		c := uint8(40 + (m-64)>>4)
		return c, v - mlBase[c], 4
	}
	if m < 128 {
		return 42, v - mlBase[42], 5
	}
	hb := bits.Len32(m) - 1
	c := uint8(hb + 36)
	if c > mlMaxSym {
		c = mlMaxSym
	}
	return c, v - mlBase[c], mlBits[c]
}

func ofCode(v uint32) (uint8, uint32, uint8) {
	hb := uint8(bits.Len32(v) - 1)
	return hb, v - (uint32(1) << hb), hb
}
