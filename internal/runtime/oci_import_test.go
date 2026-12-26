package runtime

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"debug/elf"
	"debug/macho"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kido-sh/kido/internal/engine"
)

func makeTarLayer(t *testing.T, compressGzip bool, entries ...struct {
	hdr  *tar.Header
	body []byte
}) []byte {
	t.Helper()
	var buf bytes.Buffer
	var tw *tar.Writer
	var gz *gzip.Writer
	if compressGzip {
		gz = gzip.NewWriter(&buf)
		tw = tar.NewWriter(gz)
	} else {
		tw = tar.NewWriter(&buf)
	}
	for _, e := range entries {
		h := *e.hdr
		if h.Typeflag == tar.TypeReg || h.Typeflag == 0 {
			h.Typeflag = tar.TypeReg
			h.Size = int64(len(e.body))
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if len(e.body) > 0 {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if gz != nil {
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

func makeFakeLinuxKernel(t *testing.T, dir, arch string) string {
	t.Helper()
	p := filepath.Join(dir, "kernel-"+arch)
	if arch == GuestArchAMD64 {
		buf := make([]byte, 8192)
		buf[x86SetupSectsOff] = 1
		binary.LittleEndian.PutUint16(buf[x86BootFlagOff:], x86BootFlag)
		copy(buf[x86HdrMagicOff:], "HdrS")
		binary.LittleEndian.PutUint16(buf[x86ProtocolOff:], 0x020f)
		binary.LittleEndian.PutUint16(buf[x86XloadFlagsOff:], x86XlfKernel64)
		if err := os.WriteFile(p, buf, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	buf := make([]byte, 4096)
	binary.LittleEndian.PutUint32(buf[arm64MagicOffset:], arm64Magic)
	if err := os.WriteFile(p, buf, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// makeMinimalStaticELF builds a valid static 64-bit little-endian ELF with an optional
// .note.gnu.property section (for testing both agent validation and --scan-isa).
func makeMinimalStaticELF(machine elf.Machine, propType uint32, propBits uint32) []byte {
	// Layout:
	//   0x000..0x040: ELF64 header (64 bytes)
	//   0x040..0x078: 1 PT_LOAD program header (56 bytes)
	//   0x080..0x0c0: optional .note.gnu.property payload
	//   0x0c0..0x0e0: .shstrtab ("\x00.note.gnu.property\x00.shstrtab\x00")
	//   0x100..0x1c0: 3 section headers (null, .note.gnu.property, .shstrtab)
	const (
		noteOff   = 0x080
		shstrOff  = 0x0c0
		shdrOff   = 0x100
		totalSize = 0x200
	)
	buf := make([]byte, totalSize)
	// e_ident
	copy(buf[0:4], []byte{0x7f, 'E', 'L', 'F'})
	buf[4] = byte(elf.ELFCLASS64)
	buf[5] = byte(elf.ELFDATA2LSB)
	buf[6] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(buf[16:18], uint16(elf.ET_EXEC))
	binary.LittleEndian.PutUint16(buf[18:20], uint16(machine))
	binary.LittleEndian.PutUint32(buf[20:24], uint32(elf.EV_CURRENT))
	binary.LittleEndian.PutUint64(buf[32:40], 0x40) // e_phoff
	binary.LittleEndian.PutUint64(buf[40:48], shdrOff)
	binary.LittleEndian.PutUint16(buf[52:54], 64) // e_ehsize
	binary.LittleEndian.PutUint16(buf[54:56], 56) // e_phentsize
	binary.LittleEndian.PutUint16(buf[56:58], 1)  // e_phnum
	binary.LittleEndian.PutUint16(buf[58:60], 64) // e_shentsize
	binary.LittleEndian.PutUint16(buf[60:62], 3)  // e_shnum
	binary.LittleEndian.PutUint16(buf[62:64], 2)  // e_shstrndx

	// PT_LOAD
	binary.LittleEndian.PutUint32(buf[0x40:0x44], uint32(elf.PT_LOAD))
	binary.LittleEndian.PutUint32(buf[0x44:0x48], uint32(elf.PF_R|elf.PF_X))
	binary.LittleEndian.PutUint64(buf[0x50:0x58], 0x400000)
	binary.LittleEndian.PutUint64(buf[0x60:0x68], totalSize)
	binary.LittleEndian.PutUint64(buf[0x68:0x70], totalSize)
	binary.LittleEndian.PutUint64(buf[0x70:0x78], 0x1000)

	// .note.gnu.property (aligned to 8 bytes for ELF64)
	noteLen := uint64(0)
	if propType != 0 {
		// Note header: namesz=4 ("GNU\x00"), descsz=16, type=5
		binary.LittleEndian.PutUint32(buf[noteOff+0:noteOff+4], 4)
		binary.LittleEndian.PutUint32(buf[noteOff+4:noteOff+8], 16)
		binary.LittleEndian.PutUint32(buf[noteOff+8:noteOff+12], ntGnuPropertyType0)
		copy(buf[noteOff+12:noteOff+16], []byte("GNU\x00"))
		// Property descriptor: pr_type(4), pr_datasz=4(4), data(4), pad(4)
		binary.LittleEndian.PutUint32(buf[noteOff+16:noteOff+20], propType)
		binary.LittleEndian.PutUint32(buf[noteOff+20:noteOff+24], 4)
		binary.LittleEndian.PutUint32(buf[noteOff+24:noteOff+28], propBits)
		noteLen = 32
	}

	shstr := "\x00.note.gnu.property\x00.shstrtab\x00"
	copy(buf[shstrOff:], shstr)

	// Section 1: .note.gnu.property
	s1 := shdrOff + 64
	binary.LittleEndian.PutUint32(buf[s1+0:s1+4], 1) // name offset
	binary.LittleEndian.PutUint32(buf[s1+4:s1+8], uint32(elf.SHT_NOTE))
	binary.LittleEndian.PutUint64(buf[s1+24:s1+32], noteOff)
	binary.LittleEndian.PutUint64(buf[s1+32:s1+40], noteLen)
	binary.LittleEndian.PutUint64(buf[s1+48:s1+56], 8)

	// Section 2: .shstrtab
	s2 := shdrOff + 128
	binary.LittleEndian.PutUint32(buf[s2+0:s2+4], uint32(len("\x00.note.gnu.property\x00")))
	binary.LittleEndian.PutUint32(buf[s2+4:s2+8], uint32(elf.SHT_STRTAB))
	binary.LittleEndian.PutUint64(buf[s2+24:s2+32], shstrOff)
	binary.LittleEndian.PutUint64(buf[s2+32:s2+40], uint64(len(shstr)))
	binary.LittleEndian.PutUint64(buf[s2+48:s2+56], 1)
	return buf
}

func makeMinimalMachOFat(slices []struct {
	cpu macho.Cpu
	sub uint32
}) []byte {
	const headerSz = 8
	const archSz = 20
	const sliceOffStart = 4096
	const sliceSize = 64

	total := sliceOffStart + len(slices)*sliceSize
	buf := make([]byte, total)
	binary.BigEndian.PutUint32(buf[0:4], macho.MagicFat)
	binary.BigEndian.PutUint32(buf[4:8], uint32(len(slices)))
	for i, s := range slices {
		off := headerSz + i*archSz
		dataOff := uint32(sliceOffStart + i*sliceSize)
		binary.BigEndian.PutUint32(buf[off+0:off+4], uint32(s.cpu))
		binary.BigEndian.PutUint32(buf[off+4:off+8], s.sub)
		binary.BigEndian.PutUint32(buf[off+8:off+12], dataOff)
		binary.BigEndian.PutUint32(buf[off+12:off+16], sliceSize)
		binary.BigEndian.PutUint32(buf[off+16:off+20], 12)
		// Write minimal Mach-O 64-bit little-endian header at dataOff.
		binary.LittleEndian.PutUint32(buf[dataOff+0:dataOff+4], macho.Magic64)
		binary.LittleEndian.PutUint32(buf[dataOff+4:dataOff+8], uint32(s.cpu))
		binary.LittleEndian.PutUint32(buf[dataOff+8:dataOff+12], s.sub)
		binary.LittleEndian.PutUint32(buf[dataOff+12:dataOff+16], uint32(macho.TypeExec))
	}
	return buf
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

func writeTestOCILayoutDir(t *testing.T, dir, osName, archName, variant, refAnn string, layers [][]byte, mediaType string) {
	t.Helper()
	blobsDir := filepath.Join(dir, "blobs", "sha256")
	if err := os.MkdirAll(blobsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	putBlob := func(b []byte) (string, int64) {
		d := sha256Hex(b)
		p := filepath.Join(blobsDir, strings.TrimPrefix(d, "sha256:"))
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return d, int64(len(b))
	}

	cfgObj := map[string]any{
		"os":           osName,
		"architecture": archName,
		"variant":      variant,
		"config": map[string]any{
			"Env":          []string{"PATH=/usr/local/bin:/usr/bin:/bin", "FOO=bar"},
			"WorkingDir":   "/work",
			"Entrypoint":   []string{"/bin/sh"},
			"Cmd":          []string{"-c", "id"},
			"User":         "appuser",
			"ExposedPorts": map[string]any{"80/tcp": struct{}{}},
			"Labels":       map[string]string{"maintainer": "kido"},
		},
	}
	cfgBytes, _ := json.Marshal(cfgObj)
	cfgDig, cfgSz := putBlob(cfgBytes)

	var layerDescs []localOCIDesc
	for _, lb := range layers {
		ld, lsz := putBlob(lb)
		layerDescs = append(layerDescs, localOCIDesc{MediaType: mediaType, Digest: ld, Size: lsz})
	}
	manBytes, _ := json.Marshal(localOCIManifest{
		SchemaVersion: 2,
		MediaType:     ociMediaTypeManifest,
		Config:        localOCIDesc{MediaType: "application/vnd.oci.image.config.v1+json", Digest: cfgDig, Size: cfgSz},
		Layers:        layerDescs,
	})
	manDig, manSz := putBlob(manBytes)

	ann := map[string]string{}
	if refAnn != "" {
		ann[ociAnnotationImageName] = refAnn
	}
	idxBytes, _ := json.Marshal(localOCIIndex{
		SchemaVersion: 2,
		MediaType:     ociMediaTypeIndex,
		Manifests: []localOCIDesc{{
			MediaType:   ociMediaTypeManifest,
			Digest:      manDig,
			Size:        manSz,
			Platform:    &localOCIPlatform{OS: osName, Architecture: archName, Variant: variant},
			Annotations: ann,
		}},
	})
	if err := os.WriteFile(filepath.Join(dir, ociLayoutFile), []byte(ociLayout), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ociIndexFile), idxBytes, 0o600); err != nil {
		t.Fatal(err)
	}
}

func tarDirectory(t *testing.T, dir, dstTar string) {
	t.Helper()
	f, err := os.Create(dstTar)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	tw := tar.NewWriter(f)
	err = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil || p == dir {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if info.IsDir() {
			return tw.WriteHeader(&tar.Header{Name: rel + "/", Typeflag: tar.TypeDir, Mode: 0o755})
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if err := tw.WriteHeader(&tar.Header{Name: rel, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(b))}); err != nil {
			return err
		}
		_, err = tw.Write(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestVFSWhiteoutAndOpaqueSemantics(t *testing.T) {
	tree, err := newVFSTree(filepath.Join(t.TempDir(), "data"), 32<<20)
	if err != nil {
		t.Fatal(err)
	}
	layer0 := makeTarLayer(t, true,
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "etc/", Typeflag: tar.TypeDir, Mode: 0o755}, nil},
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "etc/keep.txt", Typeflag: tar.TypeReg, Mode: 0o644}, []byte("keep")},
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "etc/remove.txt", Typeflag: tar.TypeReg, Mode: 0o644}, []byte("gone")},
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "var/cache/", Typeflag: tar.TypeDir, Mode: 0o755}, nil},
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "var/cache/old1", Typeflag: tar.TypeReg, Mode: 0o644}, []byte("1")},
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "var/cache/old2", Typeflag: tar.TypeReg, Mode: 0o644}, []byte("2")},
	)
	// Second OCI tar layer deletes etc/remove.txt and replaces var/cache opaquely with new1 (placed BEFORE .wh..wh..opq to verify order-independence).
	layer1 := makeTarLayer(t, false,
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "etc/.wh.remove.txt", Typeflag: tar.TypeReg, Mode: 0o644}, nil},
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "var/cache/new1", Typeflag: tar.TypeReg, Mode: 0o644}, []byte("fresh")},
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "var/cache/.wh..wh..opq", Typeflag: tar.TypeReg, Mode: 0o644}, nil},
	)
	if err := tree.ApplyTarLayer(context.Background(), bytes.NewReader(layer0), "application/vnd.oci.image.layer.v1.tar+gzip", 0); err != nil {
		t.Fatal(err)
	}
	if err := tree.ApplyTarLayer(context.Background(), bytes.NewReader(layer1), "application/vnd.oci.image.layer.v1.tar", 1); err != nil {
		t.Fatal(err)
	}

	if _, err := tree.resolveNode("etc/keep.txt", false); err != nil {
		t.Fatalf("expected etc/keep.txt to survive: %v", err)
	}
	if _, err := tree.resolveNode("etc/remove.txt", false); err == nil {
		t.Fatal("expected etc/remove.txt to be removed by whiteout")
	}
	if _, err := tree.resolveNode("etc/.wh.remove.txt", false); err == nil {
		t.Fatal("whiteout marker must not be materialized")
	}
	if _, err := tree.resolveNode("var/cache/old1", false); err == nil {
		t.Fatal("expected var/cache/old1 to be removed by opaque whiteout")
	}
	if _, err := tree.resolveNode("var/cache/old2", false); err == nil {
		t.Fatal("expected var/cache/old2 to be removed by opaque whiteout")
	}
	if _, err := tree.resolveNode("var/cache/new1", false); err != nil {
		t.Fatalf("expected var/cache/new1 from current layer to remain: %v", err)
	}
}

func TestVFSHostileTarRejected(t *testing.T) {
	cases := []struct {
		name    string
		entries []struct {
			hdr  *tar.Header
			body []byte
		}
	}{
		{
			name: "dotdot traversal",
			entries: []struct {
				hdr  *tar.Header
				body []byte
			}{{&tar.Header{Name: "../escape.txt", Typeflag: tar.TypeReg, Mode: 0o644}, []byte("x")}},
		},
		{
			name: "nested dotdot traversal",
			entries: []struct {
				hdr  *tar.Header
				body []byte
			}{{&tar.Header{Name: "a/b/../../../escape.txt", Typeflag: tar.TypeReg, Mode: 0o644}, []byte("x")}},
		},
		{
			name: "symlink escapes virtual root",
			entries: []struct {
				hdr  *tar.Header
				body []byte
			}{
				{&tar.Header{Name: "x/l", Typeflag: tar.TypeSymlink, Linkname: "../../victim"}, nil},
				{&tar.Header{Name: "x/l/pwn", Typeflag: tar.TypeReg, Mode: 0o644}, []byte("x")},
			},
		},
		{
			name: "hardlink traversal",
			entries: []struct {
				hdr  *tar.Header
				body []byte
			}{{&tar.Header{Name: "bin/h", Typeflag: tar.TypeLink, Linkname: "../../etc/passwd"}, nil}},
		},
		{
			name: "hardlink to directory",
			entries: []struct {
				hdr  *tar.Header
				body []byte
			}{
				{&tar.Header{Name: "d/", Typeflag: tar.TypeDir, Mode: 0o755}, nil},
				{&tar.Header{Name: "h", Typeflag: tar.TypeLink, Linkname: "d"}, nil},
			},
		},
		{
			name: "char device refused",
			entries: []struct {
				hdr  *tar.Header
				body []byte
			}{{&tar.Header{Name: "dev/null", Typeflag: tar.TypeChar, Mode: 0o666}, nil}},
		},
		{
			name: "block device refused",
			entries: []struct {
				hdr  *tar.Header
				body []byte
			}{{&tar.Header{Name: "dev/sda", Typeflag: tar.TypeBlock, Mode: 0o600}, nil}},
		},
		{
			name: "fifo refused",
			entries: []struct {
				hdr  *tar.Header
				body []byte
			}{{&tar.Header{Name: "tmp/pipe", Typeflag: tar.TypeFifo, Mode: 0o644}, nil}},
		},
		{
			name: "invalid whiteout target",
			entries: []struct {
				hdr  *tar.Header
				body []byte
			}{{&tar.Header{Name: "etc/.wh..wh.bad", Typeflag: tar.TypeReg, Mode: 0o644}, nil}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree, err := newVFSTree(filepath.Join(t.TempDir(), "data"), 16<<20)
			if err != nil {
				t.Fatal(err)
			}
			layer := makeTarLayer(t, false, tc.entries...)
			if err := tree.ApplyTarLayer(context.Background(), bytes.NewReader(layer), "", 0); err == nil {
				t.Fatalf("expected hostile tar case %q to fail", tc.name)
			}
		})
	}
}

func TestBinaryISAScanELFAndMachO(t *testing.T) {
	// ELF x86-64-v3 (.note.gnu.property ISA_1_NEEDED bit 2 = 0x4)
	elfV3 := makeMinimalStaticELF(elf.EM_X86_64, gnuPropX86ISA1Need, 0x4)
	resX86, err := ScanBinaryReader(bytes.NewReader(elfV3), int64(len(elfV3)))
	if err != nil || resX86 == nil {
		t.Fatalf("ScanBinaryReader(x86-64-v3) = %+v, %v", resX86, err)
	}
	if resX86.Arch != "amd64" || resX86.ISA != "x86-64-v3" {
		t.Fatalf("got arch=%q isa=%q, want amd64/x86-64-v3", resX86.Arch, resX86.ISA)
	}

	// ELF ARM64 with BTI+PAC property hints
	elfARM := makeMinimalStaticELF(elf.EM_AARCH64, gnuPropAarch64F1, 0x3)
	resARM, err := ScanBinaryReader(bytes.NewReader(elfARM), int64(len(elfARM)))
	if err != nil || resARM == nil {
		t.Fatalf("ScanBinaryReader(arm64) = %+v, %v", resARM, err)
	}
	if resARM.Arch != "arm64" || resARM.ISA != "armv8.0-a" {
		t.Fatalf("got arch=%q isa=%q, want arm64/armv8.0-a", resARM.Arch, resARM.ISA)
	}
	if strings.Join(resARM.OptFeatures, ",") != "bti,pac" {
		t.Fatalf("got opt features %v, want [bti pac]", resARM.OptFeatures)
	}

	// Mach-O FAT (arm64 + arm64e)
	fat := makeMinimalMachOFat([]struct {
		cpu macho.Cpu
		sub uint32
	}{
		{macho.CpuArm64, 0},
		{macho.CpuArm64, machoCpuSubArm64E},
	})
	resFat, err := ScanBinaryReader(bytes.NewReader(fat), int64(len(fat)))
	if err != nil || resFat == nil {
		t.Fatalf("ScanBinaryReader(fat) = %+v, %v", resFat, err)
	}
	if strings.Join(resFat.Slices, ",") != "arm64,arm64e" {
		t.Fatalf("got slices %v, want [arm64 arm64e]", resFat.Slices)
	}

	// Hostile Mach-O FAT nfat_arch cap (anti-OOM)
	badFat := make([]byte, 32)
	binary.BigEndian.PutUint32(badFat[0:4], macho.MagicFat)
	binary.BigEndian.PutUint32(badFat[4:8], 0x7fffffff)
	resBad, err := ScanBinaryReader(bytes.NewReader(badFat), int64(len(badFat)))
	if err != nil || resBad != nil {
		t.Fatalf("expected hostile fat header to be ignored safely, got %+v, %v", resBad, err)
	}
}

func TestImportOCIZeroScanDefaultAndOptInScan(t *testing.T) {
	home := privateTempDir(t)
	rt, err := New(home)
	if err != nil {
		t.Fatal(err)
	}
	assets := t.TempDir()
	kernelX86 := makeFakeLinuxKernel(t, assets, GuestArchAMD64)
	agentX86 := filepath.Join(assets, "kido-agent-amd64")
	if err := os.WriteFile(agentX86, makeMinimalStaticELF(elf.EM_X86_64, 0, 0), 0o755); err != nil {
		t.Fatal(err)
	}

	// Build OCI layout tar containing a real x86-64-v3 binary inside /bin/app.
	appELF := makeMinimalStaticELF(elf.EM_X86_64, gnuPropX86ISA1Need, 0x4)
	layer := makeTarLayer(t, true,
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "bin/", Typeflag: tar.TypeDir, Mode: 0o755}, nil},
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "bin/app", Typeflag: tar.TypeReg, Mode: 0o755}, appELF},
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "bin/app-hardlink", Typeflag: tar.TypeLink, Linkname: "bin/app"}, nil},
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "sbin", Typeflag: tar.TypeSymlink, Linkname: "usr/sbin"}, nil},
	)
	ociDir := filepath.Join(assets, "oci-layout")
	writeTestOCILayoutDir(t, ociDir, "linux", "amd64", "", "demo-x86:v1", [][]byte{layer}, "application/vnd.oci.image.layer.v1.tar+gzip")
	ociTar := filepath.Join(assets, "demo-x86.tar")
	tarDirectory(t, ociDir, ociTar)

	// Default zero-scan import: ScannedBins MUST be 0, cpu.verified MUST be false, cpu.isa MUST NOT be fabricated.
	resZero, err := rt.ImportOCI(context.Background(), OCIImportOptions{
		Source:        ociTar,
		TargetRef:     "demo-x86:noscan",
		Platform:      "linux/amd64",
		KernelPath:    kernelX86,
		AgentPath:     agentX86,
		DiskSizeBytes: 64 << 20,
		ScanISA:       false,
	})
	if err != nil {
		t.Fatalf("ImportOCI (zero-scan) failed: %v", err)
	}
	if resZero.ScannedBins != 0 {
		t.Fatalf("expected 0 scanned binaries by default, got %d", resZero.ScannedBins)
	}
	if resZero.Target.Verified() {
		t.Fatal("default import-oci must set cpu.verified=false")
	}
	if resZero.Target.ISA() != "" {
		t.Fatalf("default import-oci must not fabricate cpu.isa, got %q", resZero.Target.ISA())
	}
	if resZero.Target.TargetString() != "linux/amd64" {
		t.Fatalf("TargetString = %q, want linux/amd64", resZero.Target.TargetString())
	}
	if resZero.Image.Config.WorkingDir != "/work" || resZero.Image.Config.User != "appuser" || len(resZero.Image.Config.ExposedPorts) != 1 {
		t.Fatalf("OCI config not preserved: %+v", resZero.Image.Config)
	}
	// Verify ext4 superblock UUID matches stored RootUUID.
	imgDir, err := rt.ImageDir("demo-x86:noscan")
	if err != nil {
		t.Fatal(err)
	}
	gotUUID, err := DetectExt4UUID(filepath.Join(imgDir, "disk.img"))
	if err != nil || gotUUID != resZero.Image.RootUUID {
		t.Fatalf("DetectExt4UUID = %q (%v), want %q", gotUUID, err, resZero.Image.RootUUID)
	}

	// Opt-in --scan-isa import: detects x86-64-v3 and sets cpu.verified=true.
	resScan, err := rt.ImportOCI(context.Background(), OCIImportOptions{
		Source:          ociDir,
		TargetRef:       "demo-x86:scanned",
		Platform:        "linux/amd64",
		KernelPath:      kernelX86,
		AgentPath:       agentX86,
		DiskSizeBytes:   64 << 20,
		ScanISA:         true,
		RequireFeatures: []string{"avx2", "mem.va_bits_min=48"},
	})
	if err != nil {
		t.Fatalf("ImportOCI (--scan-isa) failed: %v", err)
	}
	if resScan.ScannedBins == 0 {
		t.Fatal("expected --scan-isa to scan /bin/app")
	}
	if !resScan.Target.Verified() {
		t.Fatal("expected cpu.verified=true after --scan-isa")
	}
	if resScan.Target.TargetString() != "linux/amd64/x86-64-v3" {
		t.Fatalf("TargetString = %q, want linux/amd64/x86-64-v3", resScan.Target.TargetString())
	}
}

func TestImportOCIDockerSaveAndRemoteRegistry(t *testing.T) {
	home := privateTempDir(t)
	rt, err := New(home)
	if err != nil {
		t.Fatal(err)
	}
	assets := t.TempDir()
	kernelARM := makeFakeLinuxKernel(t, assets, GuestArchARM64)
	agentARM := filepath.Join(assets, "kido-agent-arm64")
	if err := os.WriteFile(agentARM, makeMinimalStaticELF(elf.EM_AARCH64, 0, 0), 0o755); err != nil {
		t.Fatal(err)
	}

	// 1) Classic docker save tar
	layerBytes := makeTarLayer(t, false,
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "etc/os-release", Typeflag: tar.TypeReg, Mode: 0o644}, []byte("ID=alpine\n")},
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "bin/longlink", Typeflag: tar.TypeSymlink, Linkname: strings.Repeat("a/", 40) + "target"}, nil},
	)
	cfgBytes, _ := json.Marshal(map[string]any{
		"os":           "linux",
		"architecture": "arm64",
		"variant":      "v8",
		"config":       map[string]any{"Cmd": []string{"/bin/sh"}, "Env": []string{"K=V"}},
	})
	manBytes, _ := json.Marshal([]dockerSaveEntry{{
		Config:   "config.json",
		RepoTags: []string{"docker-alpine:3.21"},
		Layers:   []string{"layer0/layer.tar"},
	}})
	dockerTar := filepath.Join(assets, "docker-save.tar")
	outerBytes := makeTarLayer(t, false,
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "manifest.json", Typeflag: tar.TypeReg, Mode: 0o644}, manBytes},
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "config.json", Typeflag: tar.TypeReg, Mode: 0o644}, cfgBytes},
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "layer0/layer.tar", Typeflag: tar.TypeReg, Mode: 0o644}, layerBytes},
	)
	if err := os.WriteFile(dockerTar, outerBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	resDocker, err := rt.ImportOCI(context.Background(), OCIImportOptions{
		Source:        dockerTar,
		Platform:      "linux/arm64",
		KernelPath:    kernelARM,
		AgentPath:     agentARM,
		DiskSizeBytes: 64 << 20,
	})
	if err != nil {
		t.Fatalf("ImportOCI(docker save) failed: %v", err)
	}
	if resDocker.Image.Name != "docker-alpine" || resDocker.Image.Tag != "3.21" {
		t.Fatalf("derived ref = %s:%s, want docker-alpine:3.21", resDocker.Image.Name, resDocker.Image.Tag)
	}
	if resDocker.Target.TargetString() != "linux/arm64/v8" {
		t.Fatalf("TargetString = %q, want linux/arm64/v8", resDocker.Target.TargetString())
	}

	// 2) Remote mock OCI registry (reusing kernel auto-discovered from imported image!)
	gzLayer := makeTarLayer(t, true, struct {
		hdr  *tar.Header
		body []byte
	}{&tar.Header{Name: "hello.txt", Typeflag: tar.TypeReg, Mode: 0o644}, []byte("remote")})
	gzDig := sha256Hex(gzLayer)
	cfgDig := sha256Hex(cfgBytes)
	ociMan, _ := json.Marshal(localOCIManifest{
		SchemaVersion: 2,
		MediaType:     ociMediaTypeManifest,
		Config:        localOCIDesc{MediaType: "application/vnd.oci.image.config.v1+json", Digest: cfgDig, Size: int64(len(cfgBytes))},
		Layers:        []localOCIDesc{{MediaType: "application/vnd.oci.image.layer.v1.tar+gzip", Digest: gzDig, Size: int64(len(gzLayer))}},
	})
	ociManDig := sha256Hex(ociMan)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/":
			w.WriteHeader(http.StatusOK)
		case "/v2/test/app/manifests/latest":
			w.Header().Set("Content-Type", ociMediaTypeManifest)
			w.Header().Set("Docker-Content-Digest", ociManDig)
			w.Write(ociMan)
		case "/v2/test/app/blobs/" + cfgDig:
			w.Write(cfgBytes)
		case "/v2/test/app/blobs/" + gzDig:
			w.Write(gzLayer)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "http://")
	resRemote, err := rt.ImportOCI(context.Background(), OCIImportOptions{
		Source:        host + "/test/app:latest",
		TargetRef:     "remote-app:v1",
		Platform:      "linux/arm64",
		AgentPath:     agentARM,
		DiskSizeBytes: 64 << 20,
	})
	if err != nil {
		t.Fatalf("ImportOCI(remote + auto-kernel) failed: %v", err)
	}
	if resRemote.Target.TargetString() != "linux/arm64/v8" {
		t.Fatalf("TargetString = %q, want linux/arm64/v8", resRemote.Target.TargetString())
	}

	// Verify ProbeHostTarget returns valid arch-filtered capabilities.
	hostCaps := ProbeHostTarget()
	if hostCaps == nil || hostCaps.Schema != engine.TargetSchemaV1 {
		t.Fatalf("ProbeHostTarget() invalid: %+v", hostCaps)
	}
	if err := engine.ValidateTargetDescriptor(hostCaps); err != nil {
		t.Fatalf("ProbeHostTarget() failed validation: %v", err)
	}
}

func TestImportOCISecurityHardeningAndEdgeCases(t *testing.T) {
	// 1. Self-hardlink must preserve file contents, not delete the backing file.
	tree, err := newVFSTree(filepath.Join(t.TempDir(), "data"), 16<<20)
	if err != nil {
		t.Fatal(err)
	}
	selfLinkLayer := makeTarLayer(t, false,
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "bin/tool", Typeflag: tar.TypeReg, Mode: 0o755}, []byte("payload-bytes")},
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "bin/tool", Typeflag: tar.TypeLink, Linkname: "bin/tool"}, nil},
	)
	if err := tree.ApplyTarLayer(context.Background(), bytes.NewReader(selfLinkLayer), "", 0); err != nil {
		t.Fatalf("self-hardlink layer failed: %v", err)
	}
	n, err := tree.resolveNode("bin/tool", false)
	if err != nil || n.size != int64(len("payload-bytes")) || n.dataPath == "" {
		t.Fatalf("self-hardlink corrupted node: %+v (%v)", n, err)
	}
	if b, rerr := os.ReadFile(n.dataPath); rerr != nil || string(b) != "payload-bytes" {
		t.Fatalf("self-hardlink backing file damaged: %q (%v)", string(b), rerr)
	}

	// 2. Whiteout subdirectory ordering & non-creation of missing parent dirs.
	wtree, err := newVFSTree(filepath.Join(t.TempDir(), "wdata"), 16<<20)
	if err != nil {
		t.Fatal(err)
	}
	wl0 := makeTarLayer(t, false,
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "var/cache/sub/old.txt", Typeflag: tar.TypeReg, Mode: 0o644}, []byte("old")},
	)
	wl1 := makeTarLayer(t, false,
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "var/cache/sub/new.txt", Typeflag: tar.TypeReg, Mode: 0o644}, []byte("new")},
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "var/cache/.wh..wh..opq", Typeflag: tar.TypeReg, Mode: 0o644}, nil},
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "no-such-dir/.wh.ghost", Typeflag: tar.TypeReg, Mode: 0o644}, nil},
	)
	if err := wtree.ApplyTarLayer(context.Background(), bytes.NewReader(wl0), "", 0); err != nil {
		t.Fatal(err)
	}
	if err := wtree.ApplyTarLayer(context.Background(), bytes.NewReader(wl1), "", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := wtree.resolveNode("var/cache/sub/old.txt", false); err == nil {
		t.Fatal("expected lower-layer var/cache/sub/old.txt to be removed by opaque whiteout")
	}
	if _, err := wtree.resolveNode("var/cache/sub/new.txt", false); err != nil {
		t.Fatalf("expected current-layer var/cache/sub/new.txt to survive opaque whiteout: %v", err)
	}
	if _, err := wtree.resolveNode("no-such-dir", false); err == nil {
		t.Fatal("whiteout under missing directory must not create orphan directory")
	}

	// 3. Reject 4096-byte symlink, PAX uid overflow, and PAX sparse entries.
	badSym := makeTarLayer(t, false, struct {
		hdr  *tar.Header
		body []byte
	}{&tar.Header{Name: "badlink", Typeflag: tar.TypeSymlink, Linkname: strings.Repeat("a", 4096)}, nil})
	if err := wtree.ApplyTarLayer(context.Background(), bytes.NewReader(badSym), "", 2); err == nil {
		t.Fatal("expected 4096-byte symlink to be rejected")
	}
	badUID := makeTarLayer(t, false, struct {
		hdr  *tar.Header
		body []byte
	}{&tar.Header{Name: "suid", Typeflag: tar.TypeReg, Mode: 0o4755, Uid: 1 << 32}, []byte("x")})
	if err := wtree.ApplyTarLayer(context.Background(), bytes.NewReader(badUID), "", 3); err == nil {
		t.Fatal("expected uid=1<<32 wrap-to-root to be rejected")
	}
	// Craft a raw PAX TypeXHeader tar block with GNU.sparse.* records (tar.Writer forbids manual TypeXHeader).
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
	paxPayload := []byte(paxRec("GNU.sparse.major=1") + paxRec("GNU.sparse.minor=0") + paxRec("GNU.sparse.realsize=1024") + paxRec("GNU.sparse.name=sparse.bin"))
	rawTarBlock := func(name string, typeflag byte, body []byte) []byte {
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
		for _, c := range blk {
			sum += int(c)
		}
		copy(blk[148:156], fmt.Sprintf("%06o\x00 ", sum))
		out := append([]byte(nil), blk[:]...)
		out = append(out, body...)
		if rem := len(body) % 512; rem != 0 {
			out = append(out, make([]byte, 512-rem)...)
		}
		return out
	}
	var sparseLayer []byte
	sparseLayer = append(sparseLayer, rawTarBlock("PaxHeaders/sparse.bin", tar.TypeXHeader, paxPayload)...)
	sparseLayer = append(sparseLayer, rawTarBlock("sparse.bin", tar.TypeReg, []byte("0\n"))...)
	sparseLayer = append(sparseLayer, make([]byte, 1024)...)
	if err := wtree.ApplyTarLayer(context.Background(), bytes.NewReader(sparseLayer), "", 4); err == nil {
		t.Fatal("expected GNU.sparse PAX entry to be rejected")
	}

	// 4. Exact 59-byte fast symlink, 60-byte slow symlink, and 4095-byte slow symlink build cleanly in ext4.
	symTree, err := newVFSTree(filepath.Join(t.TempDir(), "sdata"), 16<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := symTree.InstallSymlink("link59", strings.Repeat("a", 59)); err != nil {
		t.Fatal(err)
	}
	if err := symTree.InstallSymlink("link60", strings.Repeat("b", 60)); err != nil {
		t.Fatal(err)
	}
	if err := symTree.InstallSymlink("link4095", strings.Repeat("c", 4095)); err != nil {
		t.Fatal(err)
	}
	diskPath := filepath.Join(t.TempDir(), "sym.img")
	uuid, err := buildExt4FromVFS(symTree, diskPath, 64<<20)
	if err != nil {
		t.Fatalf("buildExt4FromVFS with 59/60/4095 symlinks failed: %v", err)
	}
	if got, err := DetectExt4UUID(diskPath); err != nil || got != uuid {
		t.Fatalf("DetectExt4UUID = %q (%v), want %q", got, err, uuid)
	}

	// 5. Universal Mach-O [x86_64, arm64] scanned with expectedArch="arm64" selects arm64 slice.
	univ := makeMinimalMachOFat([]struct {
		cpu macho.Cpu
		sub uint32
	}{
		{macho.CpuAmd64, 3},
		{macho.CpuArm64, 0},
	})
	resU, err := ScanBinaryReaderForArch(bytes.NewReader(univ), int64(len(univ)), "arm64")
	if err != nil || resU == nil || resU.Arch != "arm64" || strings.Join(resU.Slices, ",") != "arm64,x86_64" {
		t.Fatalf("Universal Mach-O scan for arm64 = %+v, %v", resU, err)
	}

	// 6. Missing local .tar path must fail locally without hitting remote registry.
	rt, err := New(privateTempDir(t))
	if err != nil {
		t.Fatal(err)
	}
	_, err = rt.ImportOCI(context.Background(), OCIImportOptions{
		Source:    "definitely-missing-local.tar",
		TargetRef: "test:v1",
	})
	if err == nil || !strings.Contains(err.Error(), "local OCI source") {
		t.Fatalf("expected local OCI source error for missing .tar, got %v", err)
	}

	// 7. Duplicate outer tar entry must be rejected.
	dupTar := filepath.Join(t.TempDir(), "dup.tar")
	dupBytes := makeTarLayer(t, false,
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "oci-layout", Typeflag: tar.TypeReg, Mode: 0o644}, []byte(ociLayout)},
		struct {
			hdr  *tar.Header
			body []byte
		}{&tar.Header{Name: "oci-layout", Typeflag: tar.TypeReg, Mode: 0o644}, []byte(ociLayout)},
	)
	if err := os.WriteFile(dupTar, dupBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadLocalOCITar(context.Background(), dupTar, "linux", "arm64", "", t.TempDir()); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("expected duplicate outer tar entry rejection, got %v", err)
	}

	// 8. Symlink whiteout entry in tar layer must be rejected.
	symWhTree, err := newVFSTree(filepath.Join(t.TempDir(), "symwh"), 16<<20)
	if err != nil {
		t.Fatal(err)
	}
	symWhLayer := makeTarLayer(t, false, struct {
		hdr  *tar.Header
		body []byte
	}{&tar.Header{Name: "etc/.wh.passwd", Typeflag: tar.TypeSymlink, Linkname: "/etc/shadow"}, nil})
	if err := symWhTree.ApplyTarLayer(context.Background(), bytes.NewReader(symWhLayer), "", 0); err == nil || !strings.Contains(err.Error(), "must be a regular file") {
		t.Fatalf("expected symlink whiteout rejection, got %v", err)
	}

	// 9. Local OCI directory blob symlink must be rejected via O_NOFOLLOW (TOCTOU hardening).
	ociDir := t.TempDir()
	secretFile := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(secretFile, []byte("top-secret-host-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	secretDigest := ociDigest([]byte("top-secret-host-data"))
	secretHex := strings.TrimPrefix(secretDigest, "sha256:")
	blobsDir := filepath.Join(ociDir, "blobs", "sha256")
	if err := os.MkdirAll(blobsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secretFile, filepath.Join(blobsDir, secretHex)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ociDir, "oci-layout"), []byte(ociLayout), 0o600); err != nil {
		t.Fatal(err)
	}
	idxJSON := fmt.Sprintf(`{"schemaVersion":2,"manifests":[{"mediaType":"%s","digest":"%s","size":20,"platform":{"os":"linux","architecture":"arm64"}}]}`, ociMediaTypeManifest, secretDigest)
	if err := os.WriteFile(filepath.Join(ociDir, "index.json"), []byte(idxJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadLocalOCIDir(ociDir, "linux", "arm64", ""); err == nil {
		t.Fatal("expected symlink inside local OCI blobs/sha256 to be rejected via O_NOFOLLOW")
	}

	// 10. ociOpenRegular must reject symlinks atomically via O_NOFOLLOW.
	symLink := filepath.Join(t.TempDir(), "link.img")
	if err := os.Symlink(secretFile, symLink); err != nil {
		t.Fatal(err)
	}
	if f, err := ociOpenRegular(symLink); err == nil {
		f.Close()
		t.Fatal("expected ociOpenRegular to reject symlink")
	}
}
