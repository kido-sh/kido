package runtime

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"debug/elf"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func makeARM64ZbootKernel(t *testing.T) ([]byte, []byte) {
	t.Helper()
	rawImg := make([]byte, 4096)
	binary.LittleEndian.PutUint32(rawImg[arm64MagicOffset:], arm64Magic)
	copy(rawImg[64:], []byte("test-arm64-image-payload"))

	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	if _, err := gz.Write(rawImg); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	comp := gzBuf.Bytes()

	const payloadOff = 64
	zboot := make([]byte, payloadOff+len(comp))
	copy(zboot[zbootMagicOffset:zbootMagicOffset+4], "zimg")
	binary.LittleEndian.PutUint32(zboot[zbootOffsetField:zbootOffsetField+4], payloadOff)
	binary.LittleEndian.PutUint32(zboot[zbootSizeField:zbootSizeField+4], uint32(len(comp)))
	copy(zboot[zbootCompField:], "gzip\x00")
	copy(zboot[payloadOff:], comp)
	return zboot, rawImg
}

func makeAMD64BzImageBytes() []byte {
	buf := make([]byte, 8192)
	buf[x86SetupSectsOff] = 1
	binary.LittleEndian.PutUint16(buf[x86BootFlagOff:], x86BootFlag)
	copy(buf[x86HdrMagicOff:], "HdrS")
	binary.LittleEndian.PutUint16(buf[x86ProtocolOff:], 0x020f)
	binary.LittleEndian.PutUint16(buf[x86XloadFlagsOff:], x86XlfKernel64)
	return buf
}

func gzipBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func makeSignedAPK(t *testing.T, priv *rsa.PrivateKey, keyName, pkgName, pkgVer string, dataEntries []struct {
	hdr  *tar.Header
	body []byte
}) (apkBytes []byte, controlC string) {
	t.Helper()
	dataTarGz := makeTarLayer(t, true, dataEntries...)
	dataSum := sha256.Sum256(dataTarGz)
	pkgInfo := fmt.Sprintf("pkgname = %s\npkgver = %s\ndatahash = %s\n", pkgName, pkgVer, hex.EncodeToString(dataSum[:]))

	ctlTarGz := makeTarLayer(t, true, struct {
		hdr  *tar.Header
		body []byte
	}{&tar.Header{Name: ".PKGINFO", Typeflag: tar.TypeReg, Mode: 0o644}, []byte(pkgInfo)})

	ctlSHA1 := sha1.Sum(ctlTarGz)
	controlC = "Q1" + base64.StdEncoding.EncodeToString(ctlSHA1[:])
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA1, ctlSHA1[:])
	if err != nil {
		t.Fatal(err)
	}
	sigTarGz := makeTarLayer(t, true, struct {
		hdr  *tar.Header
		body []byte
	}{&tar.Header{Name: ".SIGN.RSA." + keyName, Typeflag: tar.TypeReg, Mode: 0o644}, sig})

	apkBytes = append(append(append([]byte(nil), sigTarGz...), ctlTarGz...), dataTarGz...)
	return apkBytes, controlC
}

func makeSignedAPKIndex(t *testing.T, priv *rsa.PrivateKey, keyName string, entries []alpineIndexEntry) []byte {
	t.Helper()
	var sb strings.Builder
	for _, e := range entries {
		fmt.Fprintf(&sb, "C:%s\nP:%s\nV:%s\nS:%d\n\n", e.Checksum, e.Name, e.Version, e.PackageSize)
	}
	idxTarGz := makeTarLayer(t, true, struct {
		hdr  *tar.Header
		body []byte
	}{&tar.Header{Name: "APKINDEX", Typeflag: tar.TypeReg, Mode: 0o644}, []byte(sb.String())})

	idxSHA1 := sha1.Sum(idxTarGz)
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA1, idxSHA1[:])
	if err != nil {
		t.Fatal(err)
	}
	sigTarGz := makeTarLayer(t, true, struct {
		hdr  *tar.Header
		body []byte
	}{&tar.Header{Name: ".SIGN.RSA." + keyName, Typeflag: tar.TypeReg, Mode: 0o644}, sig})
	return append(append([]byte(nil), sigTarGz...), idxTarGz...)
}

func parseNewcCpioNames(t *testing.T, gzCpio []byte) map[string][]byte {
	t.Helper()
	raw, err := gunzipBounded(gzCpio, 32<<20)
	if err != nil {
		t.Fatalf("gunzip initrd: %v", err)
	}
	files := make(map[string][]byte)
	pos := 0
	for pos+110 <= len(raw) {
		if string(raw[pos:pos+6]) != "070701" {
			t.Fatalf("unexpected cpio magic %q at %d", string(raw[pos:pos+6]), pos)
		}
		fsize, err := strconv.ParseUint(string(raw[pos+54:pos+62]), 16, 32)
		if err != nil {
			t.Fatal(err)
		}
		nsize, err := strconv.ParseUint(string(raw[pos+94:pos+102]), 16, 32)
		if err != nil {
			t.Fatal(err)
		}
		nameStart := pos + 110
		nameEnd := nameStart + int(nsize)
		name := strings.TrimSuffix(string(raw[nameStart:nameEnd]), "\x00")
		dataStart := (nameEnd + 3) &^ 3
		dataEnd := dataStart + int(fsize)
		if name == "TRAILER!!!" {
			return files
		}
		files[name] = append([]byte(nil), raw[dataStart:dataEnd]...)
		pos = (dataEnd + 3) &^ 3
	}
	t.Fatal("missing TRAILER!!! in cpio archive")
	return nil
}

func makeDynamicELF(machine elf.Machine) []byte {
	buf := makeMinimalStaticELF(machine, 0, 0)
	// Convert the single PT_LOAD at offset 0x40 into PT_INTERP.
	binary.LittleEndian.PutUint32(buf[0x40:0x44], uint32(elf.PT_INTERP))
	return buf
}

func TestEnsureLinuxKernelCustomURLVerifiedAndCached(t *testing.T) {
	zbootARM, wantARM := makeARM64ZbootKernel(t)
	bzX86 := makeAMD64BzImageBytes()

	// Build a tar.gz bundle for arm64 containing EFI zboot kernel + custom initrd.
	wantInitrd := emptyInitrdCpio()
	armBundle := makeTarLayer(t, true,
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "kernel", Typeflag: tar.TypeReg, Mode: 0o644}, zbootARM},
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "initrd.cpio", Typeflag: tar.TypeReg, Mode: 0o644}, wantInitrd},
	)
	armBundleSum := sha256.Sum256(armBundle)
	x86Sum := sha256.Sum256(bzX86)
	initrdSum := sha256.Sum256(wantInitrd)

	var armHits, x86Hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/arm64-bundle.tar.gz":
			armHits.Add(1)
			_, _ = w.Write(armBundle)
		case "/x86-bzImage":
			x86Hits.Add(1)
			_, _ = w.Write(bzX86)
		case "/x86-initrd.cpio":
			_, _ = w.Write(wantInitrd)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	home := privateTempDir(t)
	rt, err := New(home)
	if err != nil {
		t.Fatal(err)
	}

	// ARM64 bundle via KIDO_KERNEL_URL_ARM64 + KIDO_KERNEL_SHA256_ARM64.
	t.Setenv("KIDO_KERNEL_URL_ARM64", srv.URL+"/arm64-bundle.tar.gz")
	t.Setenv("KIDO_KERNEL_SHA256_ARM64", hex.EncodeToString(armBundleSum[:]))
	kp, ip, err := rt.ensureLinuxKernel(context.Background(), GuestArchARM64, nil)
	if err != nil {
		t.Fatalf("ensureLinuxKernel(arm64) failed: %v", err)
	}
	gotARM, err := os.ReadFile(kp)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotARM, wantARM) {
		t.Fatalf("extracted arm64 kernel mismatch (got %d bytes, want %d bytes)", len(gotARM), len(wantARM))
	}
	if ip == "" || !isRegularFile(ip) {
		t.Fatalf("expected installed initrd.cpio, got %q", ip)
	}
	// Second call must hit local cache without another HTTP download.
	if _, _, err := rt.ensureLinuxKernel(context.Background(), GuestArchARM64, nil); err != nil {
		t.Fatalf("cached ensureLinuxKernel(arm64) failed: %v", err)
	}
	if armHits.Load() != 1 {
		t.Fatalf("expected exactly 1 download hit (cached on 2nd call), got %d", armHits.Load())
	}

	// AMD64 raw bzImage + separate verified initrd.
	t.Setenv("KIDO_KERNEL_URL_AMD64", srv.URL+"/x86-bzImage")
	t.Setenv("KIDO_KERNEL_SHA256_AMD64", "sha256:"+hex.EncodeToString(x86Sum[:]))
	t.Setenv("KIDO_INITRD_URL_AMD64", srv.URL+"/x86-initrd.cpio")
	t.Setenv("KIDO_INITRD_SHA256_AMD64", hex.EncodeToString(initrdSum[:]))
	kpX86, ipX86, err := rt.ensureLinuxKernel(context.Background(), GuestArchAMD64, nil)
	if err != nil {
		t.Fatalf("ensureLinuxKernel(amd64) failed: %v", err)
	}
	det, err := DetectLinuxKernelArch(kpX86)
	if err != nil || det != GuestArchAMD64 {
		t.Fatalf("DetectLinuxKernelArch(amd64) = %q (%v)", det, err)
	}
	if !isRegularFile(ipX86) || x86Hits.Load() != 1 {
		t.Fatalf("amd64 initrd=%q hits=%d", ipX86, x86Hits.Load())
	}
}

func TestEnsureLinuxKernelAlpinePinnedAndRSAApkindexFallback(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	const testKeyName = "test-alpine-key.rsa.pub"

	for _, tc := range []struct {
		arch      string
		apkArch   string
		machine   elf.Machine
		vmlinuz   []byte
		wantKern  []byte
		extraMods []string
	}{
		{
			arch:    GuestArchARM64,
			apkArch: "aarch64",
			machine: elf.EM_AARCH64,
			vmlinuz: func() []byte { z, _ := makeARM64ZbootKernel(t); return z }(),
		},
		{
			arch:    GuestArchAMD64,
			apkArch: "x86_64",
			machine: elf.EM_X86_64,
			vmlinuz: makeAMD64BzImageBytes(),
		},
	} {
		t.Run(tc.arch, func(t *testing.T) {
			kEntries := []struct {
				hdr  *tar.Header
				body []byte
			}{
				{&tar.Header{Name: "boot/vmlinuz-virt", Typeflag: tar.TypeReg, Mode: 0o644}, tc.vmlinuz},
				{&tar.Header{Name: "lib/modules/6.12.119-0-virt/kernel/drivers/block/virtio_blk.ko.gz", Typeflag: tar.TypeReg, Mode: 0o644}, gzipBytes(t, []byte("virtio-blk-ko"))},
				{&tar.Header{Name: "lib/modules/6.12.119-0-virt/kernel/fs/ext4/ext4.ko.gz", Typeflag: tar.TypeReg, Mode: 0o644}, gzipBytes(t, []byte("ext4-ko"))},
			}
			kAPK, kC := makeSignedAPK(t, priv, testKeyName, "linux-virt", "6.12.119-r0", kEntries)
			kSum := sha256.Sum256(kAPK)

			bbELF := makeMinimalStaticELF(tc.machine, 0, 0)
			bbAPK, bbC := makeSignedAPK(t, priv, testKeyName, "busybox-static", "1.37.0-r14", []struct {
				hdr  *tar.Header
				body []byte
			}{
				{&tar.Header{Name: "bin/busybox.static", Typeflag: tar.TypeReg, Mode: 0o755}, bbELF},
			})
			bbSum := sha256.Sum256(bbAPK)

			// Newer patch release for 404 -> RSA-verified APKINDEX fallback test.
			kNewAPK, kNewC := makeSignedAPK(t, priv, testKeyName, "linux-virt", "6.12.120-r0", kEntries)
			idxBytes := makeSignedAPKIndex(t, priv, testKeyName, []alpineIndexEntry{
				{Name: "linux-virt", Version: "6.12.120-r0", Checksum: kNewC, PackageSize: int64(len(kNewAPK))},
				{Name: "busybox-static", Version: "1.37.0-r14", Checksum: bbC, PackageSize: int64(len(bbAPK))},
			})

			var mode atomic.Int32 // 0=pinned, 1=rotated-404, 2=corrupt-pinned, 3=corrupt-rsa-sig
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/" + tc.apkArch + "/linux-virt-6.12.119-r0.apk":
					switch mode.Load() {
					case 0:
						_, _ = w.Write(kAPK)
					case 1, 3:
						http.NotFound(w, r)
					case 2:
						corrupt := append([]byte(nil), kAPK...)
						corrupt[len(corrupt)-1] ^= 0xff
						_, _ = w.Write(corrupt)
					}
				case "/" + tc.apkArch + "/busybox-static-1.37.0-r14.apk":
					_, _ = w.Write(bbAPK)
				case "/" + tc.apkArch + "/APKINDEX.tar.gz":
					if mode.Load() == 3 {
						otherPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
						badIdx := makeSignedAPKIndex(t, otherPriv, testKeyName, []alpineIndexEntry{
							{Name: "linux-virt", Version: "6.12.120-r0", Checksum: kNewC, PackageSize: int64(len(kNewAPK))},
						})
						_, _ = w.Write(badIdx)
						return
					}
					_, _ = w.Write(idxBytes)
				case "/" + tc.apkArch + "/linux-virt-6.12.120-r0.apk":
					_, _ = w.Write(kNewAPK)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			spec := alpineArchSpec{
				APKArch:    tc.apkArch,
				KeyName:    testKeyName,
				PubKeyPEM:  pubPEM,
				KernelPkg:  alpinePinnedPkg{Name: "linux-virt", Version: "6.12.119-r0", SHA256: hex.EncodeToString(kSum[:])},
				BusyboxPkg: alpinePinnedPkg{Name: "busybox-static", Version: "1.37.0-r14", SHA256: hex.EncodeToString(bbSum[:])},
			}
			client := newKernelHTTPClient()

			// 1) Pinned SHA-256 direct fetch succeeds and builds valid initrd.
			mode.Store(0)
			kb, ib, err := fetchAlpineLinuxKernelWithSpec(context.Background(), client, tc.arch, srv.URL, spec, nil)
			if err != nil {
				t.Fatalf("pinned Alpine fetch failed: %v", err)
			}
			tmpKern := filepath.Join(t.TempDir(), "kernel")
			if err := os.WriteFile(tmpKern, kb, 0o600); err != nil {
				t.Fatal(err)
			}
			if det, err := DetectLinuxKernelArch(tmpKern); err != nil || det != tc.arch {
				t.Fatalf("DetectLinuxKernelArch = %q (%v), want %s", det, err, tc.arch)
			}
			initrdFiles := parseNewcCpioNames(t, ib)
			for _, want := range []string{"init", "bin/busybox", "bin/sh", "lib/modules/01-virtio_blk.ko", "lib/modules/14-ext4.ko"} {
				if _, ok := initrdFiles[want]; !ok {
					t.Fatalf("initrd missing %q", want)
				}
			}
			if string(initrdFiles["lib/modules/01-virtio_blk.ko"]) != "virtio-blk-ko" {
				t.Fatalf("unexpected virtio_blk.ko content: %q", string(initrdFiles["lib/modules/01-virtio_blk.ko"]))
			}

			// 2) HTTP 404 falls back to RSA-signed APKINDEX and verifies C: + datahash.
			mode.Store(1)
			if _, _, err := fetchAlpineLinuxKernelWithSpec(context.Background(), client, tc.arch, srv.URL, spec, nil); err != nil {
				t.Fatalf("RSA APKINDEX fallback failed: %v", err)
			}

			// 3) Corrupted SHA-256 on pinned package fails closed (does NOT fall back).
			mode.Store(2)
			if _, _, err := fetchAlpineLinuxKernelWithSpec(context.Background(), client, tc.arch, srv.URL, spec, nil); err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
				t.Fatalf("expected SHA-256 mismatch failure, got %v", err)
			}

			// 4) Untrusted RSA signature on APKINDEX fails closed.
			mode.Store(3)
			if _, _, err := fetchAlpineLinuxKernelWithSpec(context.Background(), client, tc.arch, srv.URL, spec, nil); err == nil || !strings.Contains(err.Error(), "signature") {
				t.Fatalf("expected RSA signature rejection, got %v", err)
			}

			// 5) Control checksum mismatch fails closed even on signed APK.
			if _, err := verifyAndExtractAPKData(kAPK, maxAPKDataUncompBytes, "linux-virt", "6.12.119-r0", true, testKeyName, &priv.PublicKey, "Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA="); err == nil || !strings.Contains(err.Error(), "control checksum mismatch") {
				t.Fatalf("expected control checksum mismatch, got %v", err)
			}
			_ = kC
		})
	}
}

func TestKernelFetchURLSecurityAndDigestValidation(t *testing.T) {
	// Non-loopback HTTP and non-HTTP schemes must be rejected.
	for _, badURL := range []string{
		"http://dl-cdn.alpinelinux.org/alpine/v3.21/main",
		"file:///etc/passwd",
		"ftp://example.com/kernel",
		"https:///missing-host",
	} {
		if _, err := validateDownloadURL(badURL); err == nil {
			t.Fatalf("expected validateDownloadURL(%q) to fail", badURL)
		}
	}
	if _, err := validateDownloadURL("https://dl-cdn.alpinelinux.org/alpine/v3.21/main"); err != nil {
		t.Fatalf("valid HTTPS URL rejected: %v", err)
	}
	if _, err := validateDownloadURL("http://127.0.0.1:8080/kernel"); err != nil {
		t.Fatalf("loopback HTTP URL rejected: %v", err)
	}

	// Custom KIDO_KERNEL_URL without KIDO_KERNEL_SHA256 must fail closed.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(makeAMD64BzImageBytes())
	}))
	defer srv.Close()

	home := privateTempDir(t)
	rt, err := New(home)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("KIDO_KERNEL_URL_AMD64", srv.URL+"/kernel")
	t.Setenv("KIDO_KERNEL_SHA256_AMD64", "")
	t.Setenv("KIDO_KERNEL_SHA256", "")
	if _, _, err := rt.ensureLinuxKernel(context.Background(), GuestArchAMD64, nil); err == nil || !strings.Contains(err.Error(), "KIDO_KERNEL_SHA256") {
		t.Fatalf("expected missing KIDO_KERNEL_SHA256 error, got %v", err)
	}

	// Corrupted SHA-256 must fail closed and leave no kernel installed.
	t.Setenv("KIDO_KERNEL_SHA256_AMD64", strings.Repeat("0", 64))
	if _, _, err := rt.ensureLinuxKernel(context.Background(), GuestArchAMD64, nil); err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("expected SHA-256 mismatch error, got %v", err)
	}
	if isRegularFile(filepath.Join(home, "kernels", "linux-amd64", "kernel")) {
		t.Fatal("corrupted kernel must not be installed")
	}

	// HTTPS -> HTTP redirect downgrade must be blocked by CheckRedirect.
	httpDest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("downgraded"))
	}))
	defer httpDest.Close()
	httpsSrc := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, httpDest.URL+"/payload", http.StatusFound)
	}))
	defer httpsSrc.Close()
	client := httpsSrc.Client()
	client.CheckRedirect = newKernelHTTPClient().CheckRedirect
	if _, err := downloadVerifiedBytes(context.Background(), client, httpsSrc.URL+"/start", 1024, ""); err == nil || !strings.Contains(err.Error(), "downgrade") {
		t.Fatalf("expected HTTPS-to-HTTP downgrade rejection, got %v", err)
	}
}

func TestKernelFetchZipBombAndPathTraversalDefense(t *testing.T) {
	// 1. Gzip zip-bomb exceeding bounded decompression cap.
	bombPayload := bytes.Repeat([]byte("A"), 2<<20)
	bombGz := gzipBytes(t, bombPayload)
	if _, err := gunzipBounded(bombGz, 64<<10); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected gunzipBounded zip-bomb error, got %v", err)
	}
	if _, err := splitGzipStreams(bombGz, 1, []int64{64 << 10}); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected splitGzipStreams zip-bomb error, got %v", err)
	}

	// 2. End-to-end production-limit gzip bomb (>16 MiB decompressed busybox-static APK over httptest).
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	hugeDataTar := makeTarLayer(t, false, struct {
		hdr  *tar.Header
		body []byte
	}{&tar.Header{Name: "bin/busybox.static", Typeflag: tar.TypeReg, Mode: 0o755}, make([]byte, maxBusyboxUncompBytes+1024*1024)})
	hugeDataGz := gzipBytes(t, hugeDataTar)
	hugeDataSum := sha256.Sum256(hugeDataGz)
	pkgInfo := fmt.Sprintf("pkgname = busybox-static\npkgver = 1.0\ndatahash = %s\n", hex.EncodeToString(hugeDataSum[:]))
	ctlGz := makeTarLayer(t, true, struct {
		hdr  *tar.Header
		body []byte
	}{&tar.Header{Name: ".PKGINFO", Typeflag: tar.TypeReg, Mode: 0o644}, []byte(pkgInfo)})
	ctlSum := sha1.Sum(ctlGz)
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA1, ctlSum[:])
	if err != nil {
		t.Fatal(err)
	}
	sigGz := makeTarLayer(t, true, struct {
		hdr  *tar.Header
		body []byte
	}{&tar.Header{Name: ".SIGN.RSA.k", Typeflag: tar.TypeReg, Mode: 0o644}, sig})
	bombAPK := append(append(append([]byte(nil), sigGz...), ctlGz...), hugeDataGz...)
	bombAPKSum := sha256.Sum256(bombAPK)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bombAPK)
	}))
	defer srv.Close()
	t.Setenv("KIDO_BUSYBOX_URL_ARM64", srv.URL+"/bomb.apk")
	t.Setenv("KIDO_BUSYBOX_SHA256_ARM64", hex.EncodeToString(bombAPKSum[:]))
	if _, err := fetchCustomOrAlpineBusybox(context.Background(), newKernelHTTPClient(), GuestArchARM64); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected busybox zip-bomb rejection, got %v", err)
	}

	// 3. Path traversal and disallowed tar member types in kernel bundle and APK tar.
	badPaths := []string{
		"../escape",
		"boot/../../escape",
		"/etc/passwd",
		"boot\\vmlinuz-virt",
	}
	for _, p := range badPaths {
		if _, err := cleanArchiveMemberPath(p); err == nil {
			t.Fatalf("expected cleanArchiveMemberPath(%q) to fail", p)
		}
		badTar := makeTarLayer(t, true,
			struct {
				hdr  *tar.Header
				body []byte
			}{&tar.Header{Name: p, Typeflag: tar.TypeReg, Mode: 0o644}, []byte("evil")},
			struct {
				hdr  *tar.Header
				body []byte
			}{&tar.Header{Name: "kernel", Typeflag: tar.TypeReg, Mode: 0o644}, makeAMD64BzImageBytes()},
		)
		if _, _, err := extractKernelTarBundle(badTar, GuestArchAMD64); err == nil {
			t.Fatalf("expected extractKernelTarBundle to reject path %q", p)
		}
	}
	symTar := makeTarLayer(t, true,
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "kernel", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}, nil},
	)
	if _, _, err := extractKernelTarBundle(symTar, GuestArchAMD64); err == nil {
		t.Fatal("expected extractKernelTarBundle to reject symlink entry")
	}

	// 4. Out-of-bounds EFI zboot offsets must fail closed.
	badZboot := make([]byte, 64)
	copy(badZboot[zbootMagicOffset:zbootMagicOffset+4], "zimg")
	binary.LittleEndian.PutUint32(badZboot[zbootOffsetField:zbootOffsetField+4], 0xfffffff0)
	binary.LittleEndian.PutUint32(badZboot[zbootSizeField:zbootSizeField+4], 64)
	copy(badZboot[zbootCompField:], "gzip\x00")
	if _, err := extractLinuxKernelImage(badZboot, GuestArchARM64); err == nil {
		t.Fatal("expected out-of-bounds EFI zboot header to fail")
	}
}

func TestImportOCIOfflineModeDisablesKernelDownload(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "should not be called", http.StatusInternalServerError)
	}))
	defer srv.Close()

	home := privateTempDir(t)
	rt, err := New(home)
	if err != nil {
		t.Fatal(err)
	}
	assets := t.TempDir()
	agentARM := filepath.Join(assets, "kido-agent-linux-arm64")
	if err := os.WriteFile(agentARM, makeMinimalStaticELF(elf.EM_AARCH64, 0, 0), 0o755); err != nil {
		t.Fatal(err)
	}
	layer := makeTarLayer(t, true, struct {
		hdr  *tar.Header
		body []byte
	}{&tar.Header{Name: "etc/hello", Typeflag: tar.TypeReg, Mode: 0o644}, []byte("hi")})
	ociDir := filepath.Join(assets, "oci")
	writeTestOCILayoutDir(t, ociDir, "linux", "arm64", "v8", "offline-app:v1", [][]byte{layer}, "application/vnd.oci.image.layer.v1.tar+gzip")

	// Clear any inherited kernel env overrides so resolution reaches auto-provision.
	t.Setenv("KIDO_LINUX_KERNEL", "")
	t.Setenv("KIDO_LINUX_KERNEL_ARM64", "")
	t.Setenv("KIDO_ALPINE_MIRROR", srv.URL)

	// 1) Explicit NoKernelDownload flag.
	_, err = rt.ImportOCI(context.Background(), OCIImportOptions{
		Source:           ociDir,
		TargetRef:        "offline-app:flag",
		Platform:         "linux/arm64",
		AgentPath:        agentARM,
		NoKernelDownload: true,
	})
	if err == nil || !strings.Contains(err.Error(), "--no-kernel-download") {
		t.Fatalf("expected clear offline error with --no-kernel-download, got %v", err)
	}

	// 2) KIDO_OFFLINE=1 environment variable.
	t.Setenv("KIDO_OFFLINE", "1")
	_, err = rt.ImportOCI(context.Background(), OCIImportOptions{
		Source:    ociDir,
		TargetRef: "offline-app:env",
		Platform:  "linux/arm64",
		AgentPath: agentARM,
	})
	if err == nil || !strings.Contains(err.Error(), "KIDO_OFFLINE") {
		t.Fatalf("expected clear offline error with KIDO_OFFLINE=1, got %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("offline mode made %d unexpected HTTP requests", hits.Load())
	}
}

func TestEnsureLinuxKernelConcurrentFlockSerialization(t *testing.T) {
	bzX86 := makeAMD64BzImageBytes()
	bzSum := sha256.Sum256(bzX86)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.Copy(w, bytes.NewReader(bzX86))
	}))
	defer srv.Close()

	home := privateTempDir(t)
	rt, err := New(home)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("KIDO_KERNEL_URL_AMD64", srv.URL+"/bzImage")
	t.Setenv("KIDO_KERNEL_SHA256_AMD64", hex.EncodeToString(bzSum[:]))

	const workers = 4
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			kp, _, err := rt.ensureLinuxKernel(context.Background(), GuestArchAMD64, nil)
			if err != nil {
				errs <- err
				return
			}
			if det, derr := DetectLinuxKernelArch(kp); derr != nil || det != GuestArchAMD64 {
				errs <- fmt.Errorf("bad kernel arch %q (%v)", det, derr)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected flock to serialize concurrent downloads to 1 HTTP hit, got %d", hits.Load())
	}
	entries, err := os.ReadDir(filepath.Join(home, "kernels", "linux-amd64"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Fatalf("leftover temp file %s", e.Name())
		}
	}
}

func TestFindLinuxAgentBinaryARM64AndAMD64(t *testing.T) {
	t.Setenv("KIDO_AGENT_LINUX", "")
	t.Setenv("KIDO_AGENT_LINUX_ARM64", "")
	t.Setenv("KIDO_AGENT_LINUX_AMD64", "")

	armELF := makeMinimalStaticELF(elf.EM_AARCH64, 0, 0)
	amdELF := makeMinimalStaticELF(elf.EM_X86_64, 0, 0)
	dynARM := makeDynamicELF(elf.EM_AARCH64)

	// 1. Installed prefix layout: <prefix>/bin/kido + <prefix>/libexec/kido/kido-agent-linux{,-amd64}.
	prefix := t.TempDir()
	binDir := filepath.Join(prefix, "bin")
	libexecDir := filepath.Join(prefix, "libexec", "kido")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(libexecDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fakeExe := filepath.Join(binDir, "kido")
	if err := os.WriteFile(fakeExe, []byte("exe"), 0o755); err != nil {
		t.Fatal(err)
	}
	libARM := filepath.Join(libexecDir, "kido-agent-linux")
	libAMD := filepath.Join(libexecDir, "kido-agent-linux-amd64")
	if err := os.WriteFile(libARM, armELF, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(libAMD, amdELF, 0o755); err != nil {
		t.Fatal(err)
	}

	home := t.TempDir()
	gotARM, err := findLinuxAgentBinary(home, fakeExe, GuestArchARM64)
	if err != nil || gotARM != libARM {
		t.Fatalf("findLinuxAgentBinary(arm64, libexec) = %q (%v), want %q", gotARM, err, libARM)
	}
	gotAMD, err := findLinuxAgentBinary(home, fakeExe, GuestArchAMD64)
	if err != nil || gotAMD != libAMD {
		t.Fatalf("findLinuxAgentBinary(amd64, libexec) = %q (%v), want %q", gotAMD, err, libAMD)
	}

	// 2. Arch-specific libexec/kido/kido-agent-linux-arm64 takes precedence over generic kido-agent-linux.
	libARMArch := filepath.Join(libexecDir, "kido-agent-linux-arm64")
	if err := os.WriteFile(libARMArch, armELF, 0o755); err != nil {
		t.Fatal(err)
	}
	gotARM, err = findLinuxAgentBinary(home, fakeExe, GuestArchARM64)
	if err != nil || gotARM != libARMArch {
		t.Fatalf("expected arch-specific %q over generic, got %q (%v)", libARMArch, gotARM, err)
	}

	// 3. Checkout bin/ layout (<exe_dir>/kido-agent-linux and <exe_dir>/kido-agent-linux-amd64)
	// and skipping a dynamically-linked PT_INTERP binary at higher priority.
	devDir := t.TempDir()
	devExe := filepath.Join(devDir, "kido")
	if err := os.WriteFile(devExe, []byte("exe"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(devDir, "kido-agent-linux-arm64"), dynARM, 0o755); err != nil {
		t.Fatal(err)
	}
	devGenericARM := filepath.Join(devDir, "kido-agent-linux")
	if err := os.WriteFile(devGenericARM, armELF, 0o755); err != nil {
		t.Fatal(err)
	}
	devAMD := filepath.Join(devDir, "kido-agent-linux-amd64")
	if err := os.WriteFile(devAMD, amdELF, 0o755); err != nil {
		t.Fatal(err)
	}

	gotARM, err = findLinuxAgentBinary(home, devExe, GuestArchARM64)
	if err != nil || gotARM != devGenericARM {
		t.Fatalf("expected dynamic ELF skipped and static %q selected, got %q (%v)", devGenericARM, gotARM, err)
	}
	gotAMD, err = findLinuxAgentBinary(home, devExe, GuestArchAMD64)
	if err != nil || gotAMD != devAMD {
		t.Fatalf("expected dev amd64 %q, got %q (%v)", devAMD, gotAMD, err)
	}

	// 4. Generic kido-agent-linux containing amd64 ELF is accepted for amd64 and skipped for arm64.
	onlyGenericDir := t.TempDir()
	onlyExe := filepath.Join(onlyGenericDir, "kido")
	_ = os.WriteFile(onlyExe, []byte("exe"), 0o755)
	onlyGen := filepath.Join(onlyGenericDir, "kido-agent-linux")
	_ = os.WriteFile(onlyGen, amdELF, 0o755)
	if got, err := findLinuxAgentBinary(home, onlyExe, GuestArchAMD64); err != nil || got != onlyGen {
		t.Fatalf("expected amd64 generic fallback %q, got %q (%v)", onlyGen, got, err)
	}
	if _, err := findLinuxAgentBinary(home, onlyExe, GuestArchARM64); err == nil {
		t.Fatal("expected arm64 lookup to reject amd64-only generic kido-agent-linux")
	}
}

func TestKernelFetchSecurityHardeningRegressions(t *testing.T) {
	// 1. Multi-hop HTTP -> HTTPS -> HTTP redirect downgrade must be blocked.
	httpFinal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("downgraded"))
	}))
	defer httpFinal.Close()
	httpsMid := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, httpFinal.URL+"/final", http.StatusFound)
	}))
	defer httpsMid.Close()
	httpStart := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, httpsMid.URL+"/mid", http.StatusFound)
	}))
	defer httpStart.Close()
	client := httpsMid.Client()
	client.CheckRedirect = newKernelHTTPClient().CheckRedirect
	if _, err := downloadVerifiedBytes(context.Background(), client, httpStart.URL+"/start", 1024, ""); err == nil || !strings.Contains(err.Error(), "downgrade") {
		t.Fatalf("expected multi-hop HTTPS-to-HTTP downgrade error, got %v", err)
	}

	// 2. Embedded URL userinfo and opaque URLs must be rejected; presigned query params work.
	for _, bad := range []string{
		"https://user:pass@example.com/kernel.tar.gz",
		"https:opaque-path",
		"http://127.0.0.1.evil.com/kernel",
	} {
		if _, err := validateDownloadURL(bad); err == nil {
			t.Fatalf("expected validateDownloadURL(%q) to fail", bad)
		}
	}

	// 3. 2-stream unsigned APK with >4 MiB decompressed payload succeeds when SHA-256 verified.
	bigKern := make([]byte, 5<<20)
	binary.LittleEndian.PutUint32(bigKern[arm64MagicOffset:], arm64Magic)
	dataGz := makeTarLayer(t, true,
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "boot/vmlinuz-virt", Typeflag: tar.TypeReg, Mode: 0o644}, bigKern},
	)
	dataSum := sha256.Sum256(dataGz)
	pkgInfo := fmt.Sprintf("pkgname = linux-virt\npkgver = 6.12.119-r0\ndatahash = %s\n", hex.EncodeToString(dataSum[:]))
	ctlGz := makeTarLayer(t, true, struct {
		hdr  *tar.Header
		body []byte
	}{&tar.Header{Name: ".PKGINFO", Typeflag: tar.TypeReg, Mode: 0o644}, []byte(pkgInfo)})
	twoStreamAPK := append(append([]byte(nil), ctlGz...), dataGz...)
	extractedTar, err := verifyAndExtractAPKData(twoStreamAPK, maxAPKDataUncompBytes, "linux-virt", "6.12.119-r0", false, "", nil, "")
	if err != nil {
		t.Fatalf("2-stream >4 MiB unsigned APK failed: %v", err)
	}
	extKern, err := extractAlpineKernelDataTar(extractedTar)
	if err != nil || len(extKern.Vmlinuz) != len(bigKern) {
		t.Fatalf("extractAlpineKernelDataTar(2-stream >4 MiB) failed: %v", err)
	}

	// 4. PAX GNU.sparse.* record rejected across tar parsers (crafted raw TypeXHeader block).
	paxRec := func(kv string) string {
		n := len(kv) + 3
		for {
			s := fmt.Sprintf("%d %s\n", n, kv)
			if len(s) == n {
				return s
			}
			n = len(s)
		}
	}
	rawTarBlk := func(name string, typeflag byte, body []byte) []byte {
		var blk [512]byte
		copy(blk[0:100], name)
		copy(blk[100:108], "0000644\x00")
		copy(blk[108:116], "0000000\x00")
		copy(blk[116:124], "0000000\x00")
		copy(blk[124:136], fmt.Sprintf("%011o\x00", len(body)))
		copy(blk[136:148], "00000000000\x00")
		for i := 148; i < 156; i++ {
			blk[i] = ' '
		}
		blk[156] = typeflag
		copy(blk[257:263], "ustar\x00")
		copy(blk[263:265], "00")
		var sum int
		for _, b := range blk {
			sum += int(b)
		}
		copy(blk[148:156], fmt.Sprintf("%06o\x00 ", sum))
		out := append([]byte(nil), blk[:]...)
		out = append(out, body...)
		if rem := len(body) % 512; rem != 0 {
			out = append(out, make([]byte, 512-rem)...)
		}
		return out
	}
	paxPayload := []byte(paxRec("GNU.sparse.major=1") + paxRec("GNU.sparse.minor=0") + paxRec("GNU.sparse.realsize=1024") + paxRec("GNU.sparse.name=kernel"))
	sparseMapBlk := make([]byte, 512)
	copy(sparseMapBlk, "0\n")
	var sparseTar []byte
	sparseTar = append(sparseTar, rawTarBlk("PaxHeaders/kernel", tar.TypeXHeader, paxPayload)...)
	sparseTar = append(sparseTar, rawTarBlk("kernel", tar.TypeReg, sparseMapBlk)...)
	sparseTar = append(sparseTar, make([]byte, 1024)...)
	if _, _, err := extractKernelTarBundle(sparseTar, GuestArchAMD64); err == nil || !strings.Contains(err.Error(), "sparse") {
		t.Fatalf("expected PAX GNU.sparse rejection in kernel bundle, got %v", err)
	}

	// 5. Duplicate initrd.cpio and trailing traversal after busybox.static rejected.
	dupInitrdTar := makeTarLayer(t, true,
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "kernel", Typeflag: tar.TypeReg, Mode: 0o644}, makeAMD64BzImageBytes()},
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "initrd.cpio", Typeflag: tar.TypeReg, Mode: 0o644}, emptyInitrdCpio()},
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "initrd.cpio", Typeflag: tar.TypeReg, Mode: 0o644}, emptyInitrdCpio()},
	)
	if _, _, err := extractKernelTarBundle(dupInitrdTar, GuestArchAMD64); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("expected duplicate initrd.cpio rejection, got %v", err)
	}
	trailingTravTar := makeTarLayer(t, false,
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "bin/busybox.static", Typeflag: tar.TypeReg, Mode: 0o755}, makeMinimalStaticELF(elf.EM_AARCH64, 0, 0)},
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "../escape", Typeflag: tar.TypeReg, Mode: 0o644}, []byte("x")},
	)
	if _, err := extractBusyboxStaticDataTar(trailingTravTar); err == nil || !strings.Contains(err.Error(), "traversal") {
		t.Fatalf("expected trailing traversal rejection after busybox.static, got %v", err)
	}

	// 6. Alpine version comparison rejects downgrades on 404 APKINDEX fallback.
	if compareAlpineVersion("6.12.120-r0", "6.12.119-r0") <= 0 ||
		compareAlpineVersion("6.12.119-r1", "6.12.119-r0") <= 0 ||
		compareAlpineVersion("6.12.118-r9", "6.12.119-r0") >= 0 ||
		compareAlpineVersion("1.37.0-r14", "1.37.0-r14") != 0 ||
		compareAlpineVersion("1.37.0-r9", "1.37.0-r14") >= 0 {
		t.Fatal("compareAlpineVersion ordering invariant failed")
	}

	// 7. Presigned query parameters on .tar.gz custom URL work cleanly and produce 0600 files.
	bundle := makeTarLayer(t, true, struct {
		hdr  *tar.Header
		body []byte
	}{&tar.Header{Name: "kernel", Typeflag: tar.TypeReg, Mode: 0o644}, makeAMD64BzImageBytes()})
	bundleSum := sha256.Sum256(bundle)
	qsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bundle)
	}))
	defer qsSrv.Close()
	home := privateTempDir(t)
	rt, err := New(home)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("KIDO_KERNEL_URL_AMD64", qsSrv.URL+"/release/kernel.tar.gz?X-Amz-Signature=deadbeef")
	t.Setenv("KIDO_KERNEL_SHA256_AMD64", hex.EncodeToString(bundleSum[:]))
	kp, ip, err := rt.ensureLinuxKernel(context.Background(), GuestArchAMD64, nil)
	if err != nil {
		t.Fatalf("presigned .tar.gz kernel fetch failed: %v", err)
	}
	for _, p := range []string{kp, ip} {
		st, serr := os.Stat(p)
		if serr != nil {
			t.Fatal(serr)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %#o, want 0600", p, st.Mode().Perm())
		}
	}

	// 8. Symlinked or group-writable KIDO_HOME/kernels is refused fail-closed.
	symHome := privateTempDir(t)
	symRT, err := New(symHome)
	if err != nil {
		t.Fatal(err)
	}
	external := t.TempDir()
	if err := os.Symlink(external, filepath.Join(symHome, "kernels")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := symRT.ensureLinuxKernel(context.Background(), GuestArchAMD64, nil); err == nil {
		t.Fatal("expected symlinked KIDO_HOME/kernels to fail closed")
	}
	if _, _, err := symRT.resolveLinuxBootAssets(context.Background(), GuestArchAMD64, "", "", true, nil); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("expected resolveLinuxBootAssets to reject symlinked kernels dir, got %v", err)
	}

	// 9. KIDO_OFFLINE=1 blocks outbound remote OCI pulls before contacting registry.
	var ociHits atomic.Int32
	ociSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ociHits.Add(1)
		http.Error(w, "unexpected network hit", http.StatusInternalServerError)
	}))
	defer ociSrv.Close()
	t.Setenv("KIDO_OFFLINE", "1")
	host := strings.TrimPrefix(ociSrv.URL, "http://")
	if _, err := rt.ImportOCI(context.Background(), OCIImportOptions{Source: host + "/test/offline:v1"}); err == nil || !strings.Contains(err.Error(), "KIDO_OFFLINE") {
		t.Fatalf("expected KIDO_OFFLINE to block remote OCI pull, got %v", err)
	}
	if ociHits.Load() != 0 {
		t.Fatalf("KIDO_OFFLINE made %d unexpected OCI registry requests", ociHits.Load())
	}
}

func TestValidateStaticELFHardening(t *testing.T) {
	// Static ET_EXEC and static-PIE ET_DYN (no PT_INTERP, no DT_NEEDED) pass.
	if err := validateStaticELFBytes(makeMinimalStaticELF(elf.EM_AARCH64, 0, 0), GuestArchARM64, "static-exec"); err != nil {
		t.Fatalf("valid static ET_EXEC rejected: %v", err)
	}
	pie := makeMinimalStaticELF(elf.EM_X86_64, 0, 0)
	binary.LittleEndian.PutUint16(pie[16:18], uint16(elf.ET_DYN))
	if err := validateStaticELFBytes(pie, GuestArchAMD64, "static-pie"); err != nil {
		t.Fatalf("valid static-PIE ET_DYN rejected: %v", err)
	}

	// 32-bit ELFCLASS32 rejected.
	elf32 := makeMinimalStaticELF(elf.EM_X86_64, 0, 0)
	elf32[4] = byte(elf.ELFCLASS32)
	if err := validateStaticELFBytes(elf32, GuestArchAMD64, "elf32"); err == nil {
		t.Fatal("expected ELFCLASS32 to be rejected")
	}

	// Relocatable ET_REL rejected.
	rel := makeMinimalStaticELF(elf.EM_AARCH64, 0, 0)
	binary.LittleEndian.PutUint16(rel[16:18], uint16(elf.ET_REL))
	if err := validateStaticELFBytes(rel, GuestArchARM64, "et-rel"); err == nil {
		t.Fatal("expected ET_REL to be rejected")
	}

	// Shared object with PT_DYNAMIC + DT_NEEDED (no PT_INTERP) rejected.
	soBuf := make([]byte, 0x200)
	copy(soBuf[0:4], []byte{0x7f, 'E', 'L', 'F'})
	soBuf[4] = byte(elf.ELFCLASS64)
	soBuf[5] = byte(elf.ELFDATA2LSB)
	soBuf[6] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(soBuf[16:18], uint16(elf.ET_DYN))
	binary.LittleEndian.PutUint16(soBuf[18:20], uint16(elf.EM_X86_64))
	binary.LittleEndian.PutUint32(soBuf[20:24], uint32(elf.EV_CURRENT))
	binary.LittleEndian.PutUint64(soBuf[32:40], 0x40) // e_phoff
	binary.LittleEndian.PutUint16(soBuf[52:54], 64)
	binary.LittleEndian.PutUint16(soBuf[54:56], 56)
	binary.LittleEndian.PutUint16(soBuf[56:58], 2) // 2 phdrs: PT_LOAD + PT_DYNAMIC
	// phdr 0: PT_LOAD
	binary.LittleEndian.PutUint32(soBuf[0x40:0x44], uint32(elf.PT_LOAD))
	binary.LittleEndian.PutUint64(soBuf[0x60:0x68], 0x200)
	binary.LittleEndian.PutUint64(soBuf[0x68:0x70], 0x200)
	// phdr 1: PT_DYNAMIC pointing to 0x100
	binary.LittleEndian.PutUint32(soBuf[0x78:0x7c], uint32(elf.PT_DYNAMIC))
	binary.LittleEndian.PutUint64(soBuf[0x80:0x88], 0x100) // p_offset
	binary.LittleEndian.PutUint64(soBuf[0x98:0xa0], 32)    // p_filesz
	binary.LittleEndian.PutUint64(soBuf[0xa0:0xa8], 32)    // p_memsz
	// Elf64_Dyn entry 0: DT_NEEDED
	binary.LittleEndian.PutUint64(soBuf[0x100:0x108], uint64(elf.DT_NEEDED))
	binary.LittleEndian.PutUint64(soBuf[0x108:0x110], 1)
	if err := validateStaticELFBytes(soBuf, GuestArchAMD64, "shared-lib"); err == nil || !strings.Contains(err.Error(), "DT_NEEDED") {
		t.Fatalf("expected DT_NEEDED shared object rejection, got %v", err)
	}
}

func TestAlpineV321PinnedSpecsValid(t *testing.T) {
	for _, arch := range []string{GuestArchARM64, GuestArchAMD64} {
		spec, ok := alpineV321Specs[arch]
		if !ok {
			t.Fatalf("missing alpineV321Specs entry for %s", arch)
		}
		pub, err := parseRSAPublicKeyPEM(spec.PubKeyPEM)
		if err != nil {
			t.Fatalf("alpineV321Specs[%s] invalid RSA PEM: %v", arch, err)
		}
		if pub.N.BitLen() < 4096 {
			t.Fatalf("alpineV321Specs[%s] RSA key too small: %d bits", arch, pub.N.BitLen())
		}
		if _, err := parseSHA256Hex(spec.KernelPkg.SHA256); err != nil {
			t.Fatalf("alpineV321Specs[%s] invalid kernel SHA-256: %v", arch, err)
		}
		if _, err := parseSHA256Hex(spec.BusyboxPkg.SHA256); err != nil {
			t.Fatalf("alpineV321Specs[%s] invalid busybox SHA-256: %v", arch, err)
		}
	}
}

func TestAlpineInitrdStagesHostPubKeyBeforeSwitchRoot(t *testing.T) {
	bb := makeMinimalStaticELF(elf.EM_AARCH64, 0, 0)
	mods := map[string][]byte{
		"01-virtio_blk.ko": []byte("blk"),
		"14-ext4.ko":       []byte("ext4"),
	}
	cpioGz, err := buildMinimalLinuxInitrd(bb, mods)
	if err != nil {
		t.Fatalf("buildMinimalLinuxInitrd: %v", err)
	}
	files := parseNewcCpioNames(t, cpioGz)
	for _, want := range []string{"init", "bin/busybox", "bin/cp", "bin/chmod", "bin/rm", "bin/mkdir", "bin/mount", "bin/switch_root"} {
		if _, ok := files[want]; !ok {
			t.Fatalf("initrd missing %q", want)
		}
	}
	script := string(files["init"])
	required := []string{
		"if [ -f /kido/host.pub ] && [ ! -L /kido/host.pub ]; then",
		"mount -t tmpfs -o mode=0755,nosuid,nodev,noexec tmpfs /newroot/run",
		"mkdir -p /newroot/run/kido",
		"cp /kido/host.pub /newroot/run/kido/host.pub",
		"chmod 0444 /newroot/run/kido/host.pub",
		"rm -f /kido/host.pub",
	}
	switchIdx := strings.Index(script, "switch_root /newroot")
	if switchIdx < 0 {
		t.Fatalf("initrd /init missing switch_root:\n%s", script)
	}
	for _, needle := range required {
		idx := strings.Index(script, needle)
		if idx < 0 {
			t.Fatalf("initrd /init missing %q:\n%s", needle, script)
		}
		if idx > switchIdx {
			t.Fatalf("initrd /init places %q after switch_root", needle)
		}
	}

	// Verify scripts/build-linux-image.sh embeds the exact same initrd /init script.
	shBytes, err := os.ReadFile(filepath.Join("..", "..", "scripts", "build-linux-image.sh"))
	if err != nil {
		t.Fatalf("read scripts/build-linux-image.sh: %v", err)
	}
	const startMarker = "cat > /tmp/initrd/init <<\"INITEOF\"\n"
	const endMarker = "\nINITEOF\n"
	shText := string(shBytes)
	sIdx := strings.Index(shText, startMarker)
	if sIdx < 0 {
		t.Fatal("scripts/build-linux-image.sh missing INITEOF start marker")
	}
	rest := shText[sIdx+len(startMarker):]
	eIdx := strings.Index(rest, endMarker)
	if eIdx < 0 {
		t.Fatal("scripts/build-linux-image.sh missing INITEOF end marker")
	}
	scriptFromShell := rest[:eIdx] + "\n"
	if scriptFromShell != alpineInitrdInitScript {
		t.Fatalf("scripts/build-linux-image.sh initrd /init diverged from alpineInitrdInitScript")
	}
}

func TestAlpineInitrdModulesIncludeVsockInDependencyOrder(t *testing.T) {
	want := []struct {
		relPath  string
		fileName string
	}{
		{"kernel/net/vmw_vsock/vsock.ko", "15-vsock.ko"},
		{"kernel/net/vmw_vsock/vmw_vsock_virtio_transport_common.ko", "16-vmw_vsock_virtio_transport_common.ko"},
		{"kernel/net/vmw_vsock/vmw_vsock_virtio_transport.ko", "17-vmw_vsock_virtio_transport.ko"},
	}

	// Verify alpineInitrdModules lists the three virtio-vsock modules in strict
	// dependency load order (both slice index and lexicographical insmod filename).
	pos := make([]int, len(want))
	names := make([]string, len(want))
	for i, w := range want {
		pos[i] = -1
		for idx, spec := range alpineInitrdModules {
			if spec.RelPath == w.relPath {
				pos[i] = idx
				names[i] = spec.Order + "-" + filepath.Base(spec.RelPath)
				break
			}
		}
		if pos[i] < 0 {
			t.Fatalf("alpineInitrdModules missing %q", w.relPath)
		}
		if names[i] != w.fileName {
			t.Fatalf("alpineInitrdModules[%d] initrd name = %q, want %q", pos[i], names[i], w.fileName)
		}
	}
	if !(pos[0] < pos[1] && pos[1] < pos[2]) {
		t.Fatalf("vsock modules out of slice dependency order: positions=%v", pos)
	}
	if !(names[0] < names[1] && names[1] < names[2]) {
		t.Fatalf("vsock modules out of lexicographical insmod order: names=%v", names)
	}

	// Verify extractAlpineKernelDataTar + buildMinimalLinuxInitrd extracts all three
	// compressed modules and writes them into /lib/modules in dependency load order.
	dataTar := makeTarLayer(t, false,
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "boot/vmlinuz-virt", Typeflag: tar.TypeReg, Mode: 0o644}, makeAMD64BzImageBytes()},
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "lib/modules/6.12.119-0-virt/kernel/drivers/block/virtio_blk.ko.gz", Typeflag: tar.TypeReg, Mode: 0o644}, gzipBytes(t, []byte("blk-ko"))},
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "lib/modules/6.12.119-0-virt/kernel/fs/ext4/ext4.ko.gz", Typeflag: tar.TypeReg, Mode: 0o644}, gzipBytes(t, []byte("ext4-ko"))},
		// Deliberately place tar members in reverse order to verify initrd sorting.
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "lib/modules/6.12.119-0-virt/kernel/net/vmw_vsock/vmw_vsock_virtio_transport.ko.gz", Typeflag: tar.TypeReg, Mode: 0o644}, gzipBytes(t, []byte("vsock-virtio-ko"))},
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "lib/modules/6.12.119-0-virt/kernel/net/vmw_vsock/vmw_vsock_virtio_transport_common.ko.gz", Typeflag: tar.TypeReg, Mode: 0o644}, gzipBytes(t, []byte("vsock-common-ko"))},
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "lib/modules/6.12.119-0-virt/kernel/net/vmw_vsock/vsock.ko.gz", Typeflag: tar.TypeReg, Mode: 0o644}, gzipBytes(t, []byte("vsock-core-ko"))},
	)
	ext, err := extractAlpineKernelDataTar(dataTar)
	if err != nil {
		t.Fatalf("extractAlpineKernelDataTar: %v", err)
	}
	bb := makeMinimalStaticELF(elf.EM_X86_64, 0, 0)
	initrdGz, err := buildMinimalLinuxInitrd(bb, ext.Modules)
	if err != nil {
		t.Fatalf("buildMinimalLinuxInitrd: %v", err)
	}
	files := parseNewcCpioNames(t, initrdGz)
	wantPayloads := map[string]string{
		"lib/modules/15-vsock.ko":                             "vsock-core-ko",
		"lib/modules/16-vmw_vsock_virtio_transport_common.ko": "vsock-common-ko",
		"lib/modules/17-vmw_vsock_virtio_transport.ko":        "vsock-virtio-ko",
	}
	for path, body := range wantPayloads {
		got, ok := files[path]
		if !ok {
			t.Fatalf("initrd missing %q", path)
		}
		if string(got) != body {
			t.Fatalf("initrd %q = %q, want %q", path, string(got), body)
		}
	}

	// Verify scripts/build-linux-image.sh keeps the same vsock module load order.
	shBytes, err := os.ReadFile(filepath.Join("..", "..", "scripts", "build-linux-image.sh"))
	if err != nil {
		t.Fatalf("read scripts/build-linux-image.sh: %v", err)
	}
	shText := string(shBytes)
	shIdx0 := strings.Index(shText, "add_mod 15 kernel/net/vmw_vsock/vsock.ko.gz")
	shIdx1 := strings.Index(shText, "add_mod 16 kernel/net/vmw_vsock/vmw_vsock_virtio_transport_common.ko.gz")
	shIdx2 := strings.Index(shText, "add_mod 17 kernel/net/vmw_vsock/vmw_vsock_virtio_transport.ko.gz")
	if shIdx0 < 0 || shIdx1 < 0 || shIdx2 < 0 || !(shIdx0 < shIdx1 && shIdx1 < shIdx2) {
		t.Fatalf("scripts/build-linux-image.sh missing or misordered vsock modules: %d %d %d", shIdx0, shIdx1, shIdx2)
	}
}
