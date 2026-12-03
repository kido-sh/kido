package proto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha512"
	"encoding/binary"
	"testing"
)

// TestPQAuthV3WireParity verifies Go stdlib FIPS 203 ML-KEM-1024 and HKDF-SHA512
// parameters match the Rust kido-auth-v3 (kido-auth-pq) wire specification.
func TestPQAuthV3WireParity(t *testing.T) {
	if FrameRekey != 10 {
		t.Fatalf("FrameRekey = %d, want 10", FrameRekey)
	}
	if mlkem.EncapsulationKeySize1024 != 1568 {
		t.Fatalf("ML-KEM-1024 ek size = %d, want 1568", mlkem.EncapsulationKeySize1024)
	}
	if mlkem.CiphertextSize1024 != 1568 {
		t.Fatalf("ML-KEM-1024 ct size = %d, want 1568", mlkem.CiphertextSize1024)
	}
	if mlkem.SharedKeySize != 32 {
		t.Fatalf("ML-KEM-1024 shared key size = %d, want 32", mlkem.SharedKeySize)
	}

	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		t.Fatalf("GenerateKey1024: %v", err)
	}
	ekBytes := dk.EncapsulationKey().Bytes()
	ek, err := mlkem.NewEncapsulationKey1024(ekBytes)
	if err != nil {
		t.Fatalf("NewEncapsulationKey1024: %v", err)
	}
	ssEnc, ct := ek.Encapsulate()
	ssDec, err := dk.Decapsulate(ct)
	if err != nil {
		t.Fatalf("Decapsulate: %v", err)
	}
	if !bytes.Equal(ssEnc, ssDec) {
		t.Fatal("ML-KEM-1024 shared secret mismatch")
	}

	// Verify HKDF-SHA512 key schedule + epoch 1 ratchet produces distinct AES-256-GCM keys.
	var ssX25519 [32]byte
	for i := range ssX25519 {
		ssX25519[i] = byte(i + 1)
	}
	ikm := append(bytes.Clone(ssDec), ssX25519[:]...)
	transcript := sha512.Sum512([]byte("kido-auth-v3 transcript\x003parity"))
	okm0, err := hkdf.Key(sha512.New, ikm, transcript[:], "kido-aead-v3 client to agent", 64)
	if err != nil {
		t.Fatalf("hkdf epoch 0: %v", err)
	}
	var salt1 [8]byte
	binary.BigEndian.PutUint64(salt1[:], 1)
	okm1, err := hkdf.Key(sha512.New, okm0[32:64], salt1[:], "kido-aead-v3 rekey client to agent", 64)
	if err != nil {
		t.Fatalf("hkdf epoch 1: %v", err)
	}
	if bytes.Equal(okm0[:32], okm1[:32]) {
		t.Fatal("ratchet produced identical AES-256-GCM key")
	}
	block, err := aes.NewCipher(okm1[:32])
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("cipher.NewGCM: %v", err)
	}
	nonce := make([]byte, aead.NonceSize())
	hdr := []byte{FrameStdin, 0, 0, 0, 4}
	sealed := aead.Seal(nil, nonce, []byte("test"), hdr)
	opened, err := aead.Open(nil, nonce, sealed, hdr)
	if err != nil || string(opened) != "test" {
		t.Fatalf("ratcheted AES-256-GCM roundtrip failed: %q %v", opened, err)
	}
}
