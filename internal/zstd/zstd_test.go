// Copyright (c) 2026 The kido authors
// SPDX-License-Identifier: Apache-2.0

package zstd

import (
	"archive/tar"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mrand "math/rand"
	"os"
	"os/exec"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

func TestXXHash64Vectors(t *testing.T) {
	cases := []struct {
		in   string
		want uint64
	}{
		{"", 0xef46db3751d8e999},
		{"a", 0xd24ec4f1a98c6e5b},
		{"abc", 0x44bc2cf5ad770999},
		{"The quick brown fox jumps over the lazy dog", 0x0b242d361fda71bc},
	}
	for _, tc := range cases {
		var h xxh64
		h.reset()
		h.write([]byte(tc.in))
		if got := h.sum64(); got != tc.want {
			t.Fatalf("xxh64(%q) = %#016x, want %#016x", tc.in, got, tc.want)
		}
		// Chunked write must match single write.
		h.reset()
		for i := 0; i < len(tc.in); i += 5 {
			end := i + 5
			if end > len(tc.in) {
				end = len(tc.in)
			}
			h.write([]byte(tc.in[i:end]))
		}
		if got := h.sum64(); got != tc.want {
			t.Fatalf("chunked xxh64(%q) = %#016x, want %#016x", tc.in, got, tc.want)
		}
	}
}

func makeRealisticPayload(size int, seed int64) []byte {
	rng := mrand.New(mrand.NewSource(seed))
	raw := make([]byte, size)
	phrases := make([][]byte, 256)
	for i := range phrases {
		p := make([]byte, 128)
		for j := range p {
			r := rng.Intn(100)
			if r < 40 {
				p[j] = byte(rng.Intn(16))
			} else if r < 80 {
				p[j] = byte(32 + rng.Intn(64))
			} else {
				p[j] = byte(rng.Intn(256))
			}
		}
		phrases[i] = p
	}
	for off := 0; off < len(raw); {
		if off%(256*1024) == 0 && off+16384 <= len(raw) {
			// Insert zero hole (exercises RLE blocks)
			off += 16384
			continue
		}
		n := 16 + rng.Intn(112)
		if off+n > len(raw) {
			n = len(raw) - off
		}
		p := phrases[rng.Intn(len(phrases))]
		copy(raw[off:off+n], p[:n])
		for k := 0; k < n; k += 11 {
			raw[off+k] ^= byte(rng.Intn(256))
		}
		off += n
	}
	return raw
}

func TestRoundTripSelf(t *testing.T) {
	incomp := make([]byte, 200*1024)
	if _, err := rand.Read(incomp); err != nil {
		t.Fatal(err)
	}
	rle := bytes.Repeat([]byte{0x42}, 300*1024)
	rep := bytes.Repeat([]byte("kido-darwin-arm64-virtiometal-"), 20000)
	mixed := makeRealisticPayload(1<<20+12345, 7)

	payloads := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"one-byte", []byte{0x7f}},
		{"small-ascii", []byte("hello zstd world")},
		{"rle-300k", rle},
		{"repetitive", rep},
		{"incompressible", incomp},
		{"mixed-1m", mixed},
	}

	levels := []EncoderLevel{
		SpeedFastest,
		SpeedDefault,
		SpeedBetterCompression,
		SpeedBestCompression,
	}

	dec, err := NewReader(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer dec.Close()

	for _, lvl := range levels {
		for _, tc := range payloads {
			enc, err := NewWriter(nil, WithEncoderLevel(lvl), WithWindowSize(1<<20))
			if err != nil {
				t.Fatal(err)
			}
			comp := enc.EncodeAll(tc.data, nil)
			got, err := dec.DecodeAll(comp, nil)
			if err != nil {
				t.Fatalf("level=%d %s EncodeAll/DecodeAll: %v", lvl, tc.name, err)
			}
			if !bytes.Equal(got, tc.data) {
				t.Fatalf("level=%d %s mismatch: got %d want %d", lvl, tc.name, len(got), len(tc.data))
			}

			// Streaming ReadFrom -> streaming NewReader with small read chunks
			var sbuf bytes.Buffer
			senc, err := NewWriter(&sbuf, WithEncoderLevel(lvl), WithWindowSize(1<<20))
			if err != nil {
				t.Fatal(err)
			}
			n, err := senc.ReadFrom(bytes.NewReader(tc.data))
			if err != nil || n != int64(len(tc.data)) {
				t.Fatalf("level=%d %s ReadFrom: n=%d err=%v", lvl, tc.name, n, err)
			}
			if err := senc.Close(); err != nil {
				t.Fatalf("level=%d %s Close: %v", lvl, tc.name, err)
			}
			sdec, err := NewReader(bytes.NewReader(sbuf.Bytes()))
			if err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			chunk := make([]byte, 4093)
			for {
				rn, rerr := sdec.Read(chunk)
				if rn > 0 {
					out.Write(chunk[:rn])
				}
				if rerr == io.EOF {
					break
				}
				if rerr != nil {
					t.Fatalf("level=%d %s stream Read: %v", lvl, tc.name, rerr)
				}
			}
			sdec.Close()
			if !bytes.Equal(out.Bytes(), tc.data) {
				t.Fatalf("level=%d %s stream mismatch: got %d want %d", lvl, tc.name, out.Len(), len(tc.data))
			}
		}
	}
}

func TestConcatenatedAndSkippableFrames(t *testing.T) {
	enc, err := NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	p1 := []byte("first frame payload ")
	p2 := bytes.Repeat([]byte("second-frame-"), 1000)
	p3 := []byte(" third!")

	var stream bytes.Buffer
	// Leading skippable frame
	var hdr [8]byte
	binary.LittleEndian.PutUint32(hdr[0:4], 0x184D2A53)
	binary.LittleEndian.PutUint32(hdr[4:8], 5)
	stream.Write(hdr[:])
	stream.WriteString("hello")

	stream.Write(enc.EncodeAll(p1, nil))

	// Middle skippable frame (0 bytes payload)
	binary.LittleEndian.PutUint32(hdr[0:4], 0x184D2A5F)
	binary.LittleEndian.PutUint32(hdr[4:8], 0)
	stream.Write(hdr[:])

	stream.Write(enc.EncodeAll(p2, nil))
	stream.Write(enc.EncodeAll(p3, nil))

	dec, err := NewReader(bytes.NewReader(stream.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	defer dec.Close()
	got, err := io.ReadAll(dec)
	if err != nil {
		t.Fatalf("decode concatenated: %v", err)
	}
	want := append(append(append([]byte(nil), p1...), p2...), p3...)
	if !bytes.Equal(got, want) {
		t.Fatalf("concatenated mismatch: got %d want %d", len(got), len(want))
	}
}

func TestErrorHandling(t *testing.T) {
	enc, _ := NewWriter(nil, WithWindowSize(1<<20))
	raw := makeRealisticPayload(256*1024, 99)
	valid := enc.EncodeAll(raw, nil)

	// Bad magic
	dec, _ := NewReader(nil)
	if _, err := dec.DecodeAll([]byte{0, 1, 2, 3, 4}, nil); !errors.Is(err, ErrMagicMismatch) {
		t.Fatalf("bad magic = %v, want ErrMagicMismatch", err)
	}

	// Corrupt checksum (flip last byte)
	badCS := append([]byte(nil), valid...)
	badCS[len(badCS)-1] ^= 0xff
	if _, err := dec.DecodeAll(badCS, nil); !errors.Is(err, ErrChecksumFailed) {
		t.Fatalf("bad checksum = %v, want ErrChecksumFailed", err)
	}

	// Max window rejection on streaming frame with 1 MiB window
	var sbuf bytes.Buffer
	senc, _ := NewWriter(&sbuf, WithWindowSize(1<<20))
	senc.Write(raw)
	senc.Close()
	smallDec, _ := NewReader(bytes.NewReader(sbuf.Bytes()), WithDecoderMaxWindow(64<<10))
	if _, err := io.ReadAll(smallDec); !errors.Is(err, ErrWindowExceeded) {
		t.Fatalf("oversized window = %v, want ErrWindowExceeded", err)
	}

	// Truncated stream
	for _, cut := range []int{2, 5, 10, len(valid) / 2, len(valid) - 1} {
		if _, err := dec.DecodeAll(valid[:cut], nil); err == nil {
			t.Fatalf("truncated at %d unexpectedly succeeded", cut)
		}
	}

	// Unsupported dictionary ID
	var dictFrame [12]byte
	binary.LittleEndian.PutUint32(dictFrame[0:4], zstdMagic)
	dictFrame[4] = 0x21 // singleSegment=1, dictIDFlag=1 (1 byte)
	dictFrame[5] = 0x42 // non-zero dict ID
	dictFrame[6] = 0    // fcs=0
	dictFrame[7] = 1    // empty last block
	if _, err := dec.DecodeAll(dictFrame[:10], nil); !errors.Is(err, ErrUnsupportedDic) {
		t.Fatalf("dict frame = %v, want ErrUnsupportedDic", err)
	}
}

func TestCLIInterop(t *testing.T) {
	zstdBin, err := exec.LookPath("zstd")
	if err != nil {
		t.Skip("zstd CLI not installed")
	}

	payloads := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"tiny", []byte("a")},
		{"short", []byte("kido pure-Go RFC 8878 zstd codec interop check")},
		{"rle", bytes.Repeat([]byte{0xab}, 200*1024)},
		{"mixed-2m", makeRealisticPayload(2<<20+777, 123)},
		{"high-entropy", func() []byte {
			b := make([]byte, 300*1024)
			rand.Read(b)
			return b
		}()},
	}

	// 1. zstd CLI (levels 1, 3, 9, 15, 19) -> our Decoder
	for _, lvl := range []string{"-1", "-3", "-9", "-15", "-19"} {
		for _, tc := range payloads {
			cmd := exec.Command(zstdBin, lvl, "-c", "--check")
			cmd.Stdin = bytes.NewReader(tc.data)
			comp, err := cmd.Output()
			if err != nil {
				t.Fatalf("zstd %s %s failed: %v", lvl, tc.name, err)
			}
			dec, err := NewReader(bytes.NewReader(comp))
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(dec)
			dec.Close()
			if err != nil {
				t.Fatalf("decode zstd %s %s: %v", lvl, tc.name, err)
			}
			if !bytes.Equal(got, tc.data) {
				t.Fatalf("decode zstd %s %s mismatch: got %d want %d", lvl, tc.name, len(got), len(tc.data))
			}
		}
	}

	// 2. Our Encoder -> zstd -d CLI
	for _, lvl := range []EncoderLevel{SpeedFastest, SpeedDefault, SpeedBestCompression} {
		for _, tc := range payloads {
			var buf bytes.Buffer
			enc, err := NewWriter(&buf, WithEncoderLevel(lvl), WithWindowSize(8<<20))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := enc.ReadFrom(bytes.NewReader(tc.data)); err != nil {
				t.Fatal(err)
			}
			if err := enc.Close(); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(zstdBin, "-d", "-c")
			cmd.Stdin = bytes.NewReader(buf.Bytes())
			got, err := cmd.Output()
			if err != nil {
				t.Fatalf("zstd -d on our lvl=%d %s failed: %v", lvl, tc.name, err)
			}
			if !bytes.Equal(got, tc.data) {
				t.Fatalf("zstd -d mismatch on lvl=%d %s: got %d want %d", lvl, tc.name, len(got), len(tc.data))
			}
		}
	}
}

func TestRealDarwinOCILayers(t *testing.T) {
	const tarPath = "/tmp/v0.7.0-release-staging/darwin-26.5/darwin-26.5-oci.tar"
	if _, err := os.Stat(tarPath); err != nil {
		t.Skipf("staging OCI archive not present at %s", tarPath)
	}
	zstdBin, err := exec.LookPath("zstd")
	if err != nil {
		t.Skip("zstd CLI not installed")
	}

	f, err := os.Open(tarPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	tr := tar.NewReader(f)
	tested := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if hdr.Size < 4 {
			continue
		}
		var magic [4]byte
		if _, err := io.ReadFull(tr, magic[:]); err != nil {
			t.Fatal(err)
		}
		if binary.LittleEndian.Uint32(magic[:]) != zstdMagic {
			continue
		}
		blob, err := io.ReadAll(io.MultiReader(bytes.NewReader(magic[:]), tr))
		if err != nil {
			t.Fatal(err)
		}

		// Decode with our pure-Go decoder and hash output.
		t0 := time.Now()
		dec, err := NewReader(bytes.NewReader(blob), WithDecoderMaxWindow(128<<20))
		if err != nil {
			t.Fatal(err)
		}
		hGot := sha256.New()
		nGot, err := io.Copy(hGot, dec)
		dec.Close()
		if err != nil {
			t.Fatalf("layer %s (%d bytes): decode failed: %v", hdr.Name, len(blob), err)
		}
		dt := time.Since(t0)

		// Cross-check exact SHA-256 against reference zstd -d CLI.
		cmd := exec.Command(zstdBin, "-d", "-c")
		cmd.Stdin = bytes.NewReader(blob)
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		hWant := sha256.New()
		nWant, copyErr := io.Copy(hWant, stdout)
		waitErr := cmd.Wait()
		if copyErr != nil || waitErr != nil {
			t.Fatalf("zstd CLI decode %s: copy=%v wait=%v", hdr.Name, copyErr, waitErr)
		}
		if nGot != nWant || !bytes.Equal(hGot.Sum(nil), hWant.Sum(nil)) {
			t.Fatalf("layer %s mismatch: got %d (%x) want %d (%x)",
				hdr.Name, nGot, hGot.Sum(nil), nWant, hWant.Sum(nil))
		}
		t.Logf("layer %s: %d -> %d bytes verified in %v (%.1f MiB/s)",
			hdr.Name, len(blob), nGot, dt, float64(nGot)/(1024*1024)/dt.Seconds())

		// Re-compress layers up to 64 MiB uncompressed with our pure-Go encoder and
		// cross-check exact SHA-256 with reference zstd -d CLI.
		if nWant <= 64<<20 {
			t1 := time.Now()
			dec2, err := NewReader(bytes.NewReader(blob), WithDecoderMaxWindow(128<<20))
			if err != nil {
				t.Fatal(err)
			}
			var recomp bytes.Buffer
			enc, err := NewWriter(&recomp, WithEncoderLevel(SpeedBestCompression), WithWindowSize(8<<20))
			if err != nil {
				t.Fatal(err)
			}
			rn, err := enc.ReadFrom(dec2)
			if err != nil {
				t.Fatalf("recompress %s ReadFrom: %v", hdr.Name, err)
			}
			if err := enc.Close(); err != nil {
				t.Fatalf("recompress %s Close: %v", hdr.Name, err)
			}
			dec2.Close()
			encDt := time.Since(t1)
			if rn != nWant {
				t.Fatalf("recompress %s raw=%d want %d", hdr.Name, rn, nWant)
			}
			vcmd := exec.Command(zstdBin, "-d", "-c")
			vcmd.Stdin = bytes.NewReader(recomp.Bytes())
			vout, err := vcmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := vcmd.Start(); err != nil {
				t.Fatal(err)
			}
			hRe := sha256.New()
			nRe, rcErr := io.Copy(hRe, vout)
			rwErr := vcmd.Wait()
			if rcErr != nil || rwErr != nil {
				t.Fatalf("zstd -d on recompressed %s: copy=%v wait=%v", hdr.Name, rcErr, rwErr)
			}
			if nRe != nWant || !bytes.Equal(hRe.Sum(nil), hWant.Sum(nil)) {
				t.Fatalf("recompressed %s sha256 mismatch", hdr.Name)
			}
			t.Logf("layer %s re-encode: orig=%d our_purego=%d (%.1f%% of orig) in %v",
				hdr.Name, len(blob), recomp.Len(), 100.0*float64(recomp.Len())/float64(len(blob)), encDt)
		}
		tested++
	}
	if tested == 0 {
		t.Fatal("expected at least one zstd layer in darwin-26.5-oci.tar")
	}
}

// TestZstdLoadNoAsyncPreemptDeadlock repeatedly decompresses a realistic zstd
// stream while aggressively triggering concurrent runtime.GC() and scheduler
// preemption on ARM64, verifying zero runtime.suspendG deadlocks without
// requiring GODEBUG=asyncpreemptoff=1 or -tags noasm.
func TestZstdLoadNoAsyncPreemptDeadlock(t *testing.T) {
	raw := makeRealisticPayload(8<<20, 2026)
	var comp bytes.Buffer
	enc, err := NewWriter(&comp,
		WithEncoderLevel(SpeedBestCompression),
		WithWindowSize(8<<20),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := enc.ReadFrom(bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	if err := enc.Close(); err != nil {
		t.Fatal(err)
	}
	zdata := comp.Bytes()
	wantSum := sha256.Sum256(raw)

	var done atomic.Bool
	var lastProgress atomic.Int64
	lastProgress.Store(time.Now().UnixNano())

	// Aggressive concurrent GC and allocation pressure to force async preemption.
	for g := 0; g < 2; g++ {
		go func() {
			for !done.Load() {
				_ = make([]byte, 512*1024)
				runtime.GC()
			}
		}()
	}

	// Watchdog detects any suspendG stall quickly instead of waiting for test timeout.
	watchdogErr := make(chan error, 1)
	go func() {
		for !done.Load() {
			time.Sleep(100 * time.Millisecond)
			if elapsed := time.Since(time.Unix(0, lastProgress.Load())); elapsed > 10*time.Second {
				watchdogErr <- fmt.Errorf("zstd decode stalled for %v under concurrent GC", elapsed)
				return
			}
		}
		watchdogErr <- nil
	}()

	for iter := 0; iter < 12; iter++ {
		dec, err := NewReader(bytes.NewReader(zdata), WithDecoderMaxWindow(128<<20))
		if err != nil {
			done.Store(true)
			t.Fatal(err)
		}
		h := sha256.New()
		n, err := io.Copy(h, dec)
		dec.Close()
		if err != nil || n != int64(len(raw)) {
			done.Store(true)
			t.Fatalf("iter %d: n=%d err=%v", iter, n, err)
		}
		if !bytes.Equal(h.Sum(nil), wantSum[:]) {
			done.Store(true)
			t.Fatalf("iter %d: sha256 mismatch", iter)
		}
		lastProgress.Store(time.Now().UnixNano())
	}

	done.Store(true)
	if err := <-watchdogErr; err != nil {
		t.Fatal(err)
	}
}
