package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func captureCLIErr(t *testing.T, fn func() int) (int, string) {
	t.Helper()
	old := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	rc := fn()
	w.Close()
	os.Stderr = old
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, r); err != nil {
		t.Fatal(err)
	}
	r.Close()
	return rc, buf.String()
}

func writeMinimalTestOCIDir(t *testing.T, dir, arch string) {
	t.Helper()
	blobs := filepath.Join(dir, "blobs", "sha256")
	if err := os.MkdirAll(blobs, 0o700); err != nil {
		t.Fatal(err)
	}
	put := func(b []byte) (string, int64) {
		s := sha256.Sum256(b)
		h := hex.EncodeToString(s[:])
		if err := os.WriteFile(filepath.Join(blobs, h), b, 0o600); err != nil {
			t.Fatal(err)
		}
		return "sha256:" + h, int64(len(b))
	}
	var layerBuf bytes.Buffer
	gz := gzip.NewWriter(&layerBuf)
	tw := tar.NewWriter(gz)
	body := []byte("hello-oci\n")
	if err := tw.WriteHeader(&tar.Header{Name: "etc/hello.txt", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	_ = tw.Close()
	_ = gz.Close()
	layerDig, layerSz := put(layerBuf.Bytes())

	cfgBytes, _ := json.Marshal(map[string]any{
		"os":           "linux",
		"architecture": arch,
		"config":       map[string]any{"Cmd": []string{"/bin/sh"}},
	})
	cfgDig, cfgSz := put(cfgBytes)

	manBytes, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"config":        map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cfgDig, "size": cfgSz},
		"layers":        []any{map[string]any{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": layerDig, "size": layerSz}},
	})
	manDig, manSz := put(manBytes)

	idxBytes, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.index.v1+json",
		"manifests": []any{map[string]any{
			"mediaType": "application/vnd.oci.image.manifest.v1+json",
			"digest":    manDig,
			"size":      manSz,
			"platform":  map[string]any{"os": "linux", "architecture": arch},
		}},
	})
	if err := os.WriteFile(filepath.Join(dir, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "index.json"), idxBytes, 0o600); err != nil {
		t.Fatal(err)
	}
}

func makeTestStaticELF(machine elf.Machine) []byte {
	buf := make([]byte, 0x100)
	copy(buf[0:4], []byte{0x7f, 'E', 'L', 'F'})
	buf[4] = byte(elf.ELFCLASS64)
	buf[5] = byte(elf.ELFDATA2LSB)
	buf[6] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(buf[16:18], uint16(elf.ET_EXEC))
	binary.LittleEndian.PutUint16(buf[18:20], uint16(machine))
	binary.LittleEndian.PutUint32(buf[20:24], uint32(elf.EV_CURRENT))
	binary.LittleEndian.PutUint64(buf[32:40], 0x40)
	binary.LittleEndian.PutUint16(buf[52:54], 64)
	binary.LittleEndian.PutUint16(buf[54:56], 56)
	binary.LittleEndian.PutUint16(buf[56:58], 1)
	binary.LittleEndian.PutUint32(buf[0x40:0x44], uint32(elf.PT_LOAD))
	return buf
}

func TestCLIImportOCINoKernelDownloadAndCustomVerifiedKernel(t *testing.T) {
	home := privateTempDir(t)
	t.Setenv("KIDO_HOME", home)
	t.Setenv("KIDO_LINUX_KERNEL", "")
	t.Setenv("KIDO_LINUX_KERNEL_AMD64", "")
	t.Setenv("KIDO_OFFLINE", "")

	assets := t.TempDir()
	ociDir := filepath.Join(assets, "oci-amd64")
	writeMinimalTestOCIDir(t, ociDir, "amd64")
	agentPath := filepath.Join(assets, "kido-agent-linux-amd64")
	if err := os.WriteFile(agentPath, makeTestStaticELF(elf.EM_X86_64), 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. --no-kernel-download fails cleanly on blank KIDO_HOME.
	rc, stderr := captureCLIErr(t, func() int {
		return ctrImportOCI(context.Background(), []string{
			"--platform", "linux/amd64",
			"--agent", agentPath,
			"--no-kernel-download",
			ociDir,
			"cli-offline:v1",
		})
	})
	if rc == 0 || !strings.Contains(stderr, "--no-kernel-download") {
		t.Fatalf("expected non-zero offline error, rc=%d stderr=%q", rc, stderr)
	}

	// 2. Verified KIDO_KERNEL_URL auto-provisions kernel into KIDO_HOME/kernels/linux-amd64/.
	bz := make([]byte, 8192)
	bz[0x1f1] = 1
	binary.LittleEndian.PutUint16(bz[0x1fe:], 0xaa55)
	copy(bz[0x202:], "HdrS")
	binary.LittleEndian.PutUint16(bz[0x206:], 0x020f)
	binary.LittleEndian.PutUint16(bz[0x236:], 0x0001)
	bzSum := sha256.Sum256(bz)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bz)
	}))
	defer srv.Close()

	t.Setenv("KIDO_KERNEL_URL_AMD64", srv.URL+"/bzImage")
	t.Setenv("KIDO_KERNEL_SHA256_AMD64", hex.EncodeToString(bzSum[:]))

	var outRC int
	out := captureCLIOut(t, func() {
		outRC = ctrImportOCI(context.Background(), []string{
			"--platform", "linux/amd64",
			"--agent", agentPath,
			"--size", "64M",
			ociDir,
			"cli-auto:v1",
		})
	})
	if outRC != 0 || !strings.Contains(out, "cli-auto:v1") || !strings.Contains(out, "linux/amd64") {
		t.Fatalf("ctrImportOCI auto-fetch failed: rc=%d out=%q", outRC, out)
	}
	if _, err := os.Stat(filepath.Join(home, "kernels", "linux-amd64", "kernel")); err != nil {
		t.Fatalf("expected cached kernel in KIDO_HOME/kernels/linux-amd64/kernel: %v", err)
	}
}
