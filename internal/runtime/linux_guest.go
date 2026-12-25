package runtime

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	goruntime "runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

const (
	GuestOSDarwin  = "darwin"
	GuestOSLinux   = "linux"
	GuestArchARM64 = "arm64"
	GuestArchAMD64 = "amd64"

	ext4SuperOffset  = 0x400
	ext4MagicOffset  = 0x38
	ext4UUIDOffset   = 0x68
	ext4Magic        = 0xef53
	arm64FlagsOffset = 0x18 // flags at 0x18..0x20 (image_size is 0x10..0x18)
	arm64MagicOffset = 0x38
	arm64Magic       = 0x644d5241
	x86SetupSectsOff = 0x1f1
	x86BootFlagOff   = 0x1fe
	x86BootFlag      = 0xaa55
	x86HdrMagicOff   = 0x202
	x86ProtocolOff   = 0x206
	x86XloadFlagsOff = 0x236
	x86HeaderMinLen  = 0x268
	x86MinProtocol   = 0x0206
	x86ProtoXload    = 0x020c
	x86XlfKernel64   = 0x0001
	x86Startup64Off  = 0x200
	gptHeaderOffset  = 512
	gptMaxEntries    = 128
	cpioBlockSize    = 512
)

func openRegularNoBlock(path string) (*os.File, os.FileInfo, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	if !st.Mode().IsRegular() {
		f.Close()
		return nil, nil, fmt.Errorf("%s is not a regular file", path)
	}
	return f, st, nil
}

func openRegularNoFollowNoBlock(path string) (*os.File, os.FileInfo, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	if !st.Mode().IsRegular() {
		f.Close()
		return nil, nil, fmt.Errorf("%s is not a regular file", path)
	}
	return f, st, nil
}

// NormalizeGuestOS validates and normalizes an image or container OS string.
// Empty defaults to "darwin" for backward compatibility with existing images.
func NormalizeGuestOS(s string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", GuestOSDarwin:
		return GuestOSDarwin, nil
	case GuestOSLinux:
		return GuestOSLinux, nil
	default:
		return "", fmt.Errorf("unsupported guest OS %q (want darwin or linux)", s)
	}
}

// IsLinuxGuest reports whether an OS string selects Linux guest boot behavior.
func IsLinuxGuest(s string) bool {
	return strings.EqualFold(strings.TrimSpace(s), GuestOSLinux)
}

// NormalizeGuestArch validates and normalizes an image or container architecture string.
// Empty defaults to "arm64" for backward compatibility with existing images.
func NormalizeGuestArch(s string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", GuestArchARM64, "aarch64":
		return GuestArchARM64, nil
	case GuestArchAMD64, "x86_64":
		return GuestArchAMD64, nil
	default:
		return "", fmt.Errorf("unsupported guest arch %q (want arm64 or amd64)", s)
	}
}

// checkGuestPlatform validates that guestOS/guestArch can run on backend and host arch.
func checkGuestPlatform(backend, guestOS, guestArch string) error {
	return checkGuestPlatformForHost(backend, guestOS, guestArch, goruntime.GOARCH)
}

func checkGuestPlatformForHost(backend, guestOS, guestArch, hostArch string) error {
	normOS, err := NormalizeGuestOS(guestOS)
	if err != nil {
		return err
	}
	normArch, err := NormalizeGuestArch(guestArch)
	if err != nil {
		return err
	}
	switch backend {
	case backendVZ, backendQEMU:
		if normArch != GuestArchARM64 {
			return fmt.Errorf("%s backend only supports arm64 guests (got %q)", backend, normArch)
		}
		return nil
	case backendHVF:
		if normArch != GuestArchARM64 {
			return fmt.Errorf("hvf backend only supports arm64 guests (got %q)", normArch)
		}
		if !IsLinuxGuest(normOS) {
			return fmt.Errorf("hvf backend only supports linux guests (got OS %q)", normOS)
		}
		return nil
	case backendKVM:
		if normArch != hostArch {
			return fmt.Errorf("guest arch %q does not match host arch %q", normArch, hostArch)
		}
		if hostArch == GuestArchAMD64 && !IsLinuxGuest(normOS) {
			return fmt.Errorf("x86_64 Linux KVM currently runs Linux x86_64 guests (got OS %q)", normOS)
		}
		return nil
	default:
		return nil
	}
}

// DetectLinuxKernelArch inspects kernelPath and returns "arm64" for a little-endian ARM64 Image
// or "amd64" for a 64-bit x86_64 bzImage.
func DetectLinuxKernelArch(kernelPath string) (string, error) {
	f, st, err := openRegularNoBlock(kernelPath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	var hdr [x86HeaderMinLen]byte
	n, err := io.ReadFull(f, hdr[:])
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read kernel %s: %w", kernelPath, err)
	}
	if n >= 64 {
		magic := binary.LittleEndian.Uint32(hdr[arm64MagicOffset : arm64MagicOffset+4])
		if magic == arm64Magic {
			flags := binary.LittleEndian.Uint64(hdr[arm64FlagsOffset : arm64FlagsOffset+8])
			if flags&1 != 0 {
				return "", fmt.Errorf("%s is a big-endian ARM64 Linux Image (only little-endian is supported)", kernelPath)
			}
			return GuestArchARM64, nil
		}
	}
	if n >= x86HeaderMinLen {
		bootFlag := binary.LittleEndian.Uint16(hdr[x86BootFlagOff : x86BootFlagOff+2])
		if bootFlag == x86BootFlag && string(hdr[x86HdrMagicOff:x86HdrMagicOff+4]) == "HdrS" {
			proto := binary.LittleEndian.Uint16(hdr[x86ProtocolOff : x86ProtocolOff+2])
			if proto < x86MinProtocol {
				return "", fmt.Errorf("%s x86_64 bzImage boot protocol %#04x too old (need >= %#04x)", kernelPath, proto, x86MinProtocol)
			}
			setupSects := int64(hdr[x86SetupSectsOff])
			if setupSects == 0 {
				setupSects = 4
			}
			if (setupSects+1)*512+x86Startup64Off >= st.Size() {
				return "", fmt.Errorf("%s x86_64 bzImage payload is truncated before 64-bit entry", kernelPath)
			}
			if proto >= x86ProtoXload {
				xload := binary.LittleEndian.Uint16(hdr[x86XloadFlagsOff : x86XloadFlagsOff+2])
				if xload&x86XlfKernel64 == 0 {
					return "", fmt.Errorf("%s x86_64 bzImage does not advertise XLF_KERNEL_64 (64-bit entry)", kernelPath)
				}
			}
			return GuestArchAMD64, nil
		}
	}
	return "", fmt.Errorf("%s is neither an uncompressed ARM64 Linux Image nor an x86_64 bzImage", kernelPath)
}

// ValidateLinuxKernel verifies that kernelPath is a regular ARM64 Image or x86_64 bzImage.
func ValidateLinuxKernel(kernelPath string) error {
	_, err := DetectLinuxKernelArch(kernelPath)
	return err
}

// ValidateARM64Kernel verifies that kernelPath is a regular little-endian ARM64 Linux Image.
func ValidateARM64Kernel(kernelPath string) error {
	f, _, err := openRegularNoBlock(kernelPath)
	if err != nil {
		return err
	}
	defer f.Close()
	var hdr [64]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return fmt.Errorf("%s is too small to be an ARM64 Linux Image: %w", kernelPath, err)
	}
	magic := binary.LittleEndian.Uint32(hdr[arm64MagicOffset : arm64MagicOffset+4])
	if magic != arm64Magic {
		return fmt.Errorf("%s is not an uncompressed ARM64 Linux Image (magic %#08x, want %#08x)", kernelPath, magic, arm64Magic)
	}
	flags := binary.LittleEndian.Uint64(hdr[arm64FlagsOffset : arm64FlagsOffset+8])
	if flags&1 != 0 {
		return fmt.Errorf("%s is a big-endian ARM64 Linux Image (only little-endian is supported)", kernelPath)
	}
	return nil
}

func readExt4UUIDAt(f *os.File, partOffset int64) (string, bool, error) {
	if partOffset < 0 || partOffset > math.MaxInt64-ext4SuperOffset-ext4UUIDOffset-16 {
		return "", false, nil
	}
	var sb [256]byte
	n, err := f.ReadAt(sb[:], partOffset+ext4SuperOffset)
	if err != nil && !errors.Is(err, io.EOF) {
		return "", false, err
	}
	if n < ext4UUIDOffset+16 {
		return "", false, nil
	}
	if binary.LittleEndian.Uint16(sb[ext4MagicOffset:ext4MagicOffset+2]) != ext4Magic {
		return "", false, nil
	}
	u := sb[ext4UUIDOffset : ext4UUIDOffset+16]
	allZero := true
	for _, b := range u {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return "", false, errors.New("ext4 superblock has an all-zero UUID")
	}
	uuid := fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
	return uuid, true, nil
}

// DetectExt4UUID inspects a raw ext4 disk image (or GPT-partitioned disk containing an ext4
// partition) and returns the canonical lowercase UUID from the ext4 superblock at offset 0x468.
func DetectExt4UUID(diskPath string) (string, error) {
	f, st, err := openRegularNoBlock(diskPath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if uuid, ok, err := readExt4UUIDAt(f, 0); err != nil {
		return "", fmt.Errorf("%s: %w", diskPath, err)
	} else if ok {
		return uuid, nil
	}
	// Fallback: check GPT partitions if the disk is GPT-partitioned.
	var gptHdr [92]byte
	if n, err := f.ReadAt(gptHdr[:], gptHeaderOffset); (err == nil || errors.Is(err, io.EOF)) && n == len(gptHdr) &&
		string(gptHdr[0:8]) == "EFI PART" {
		partLBA := binary.LittleEndian.Uint64(gptHdr[72:80])
		numParts := binary.LittleEndian.Uint32(gptHdr[80:84])
		entrySize := binary.LittleEndian.Uint32(gptHdr[84:88])
		if numParts > gptMaxEntries {
			numParts = gptMaxEntries
		}
		maxLBA := uint64(0)
		if st.Size() > 0 {
			maxLBA = uint64(st.Size()) / 512
		}
		const maxSafeLBA = uint64(math.MaxInt64-ext4SuperOffset-ext4UUIDOffset-16) / 512
		if entrySize >= 128 && entrySize <= 512 && partLBA > 0 && partLBA < maxLBA && partLBA <= maxSafeLBA {
			entry := make([]byte, entrySize)
			for i := uint32(0); i < numParts; i++ {
				off := int64(partLBA)*512 + int64(i)*int64(entrySize)
				if _, rerr := f.ReadAt(entry, off); rerr != nil {
					break
				}
				firstLBA := binary.LittleEndian.Uint64(entry[32:40])
				lastLBA := binary.LittleEndian.Uint64(entry[40:48])
				if firstLBA == 0 || lastLBA < firstLBA || firstLBA >= maxLBA || firstLBA > maxSafeLBA {
					continue
				}
				if uuid, ok, uerr := readExt4UUIDAt(f, int64(firstLBA)*512); uerr == nil && ok {
					return uuid, nil
				}
			}
		}
	}
	return "", fmt.Errorf("%s: no valid ext4 superblock found (expected magic 0xef53 at offset 0x438)", diskPath)
}

// emptyInitrdCpio returns a valid 512-byte SVR4 newc empty cpio archive ("TRAILER!!!").
// Both macOS Virtualization.framework (VZLinuxBootLoader) and Linux KVM accept it cleanly,
// and kido save/load can store it as a non-empty regular initrd.cpio layer.
func emptyInitrdCpio() []byte {
	const header = "070701" +
		"00000000" + // ino
		"00000000" + // mode
		"00000000" + // uid
		"00000000" + // gid
		"00000001" + // nlink
		"00000000" + // mtime
		"00000000" + // filesize
		"00000000" + // devmajor
		"00000000" + // devminor
		"00000000" + // rdevmajor
		"00000000" + // rdevminor
		"0000000b" + // namesize = len("TRAILER!!!\x00")
		"00000000" + // check
		"TRAILER!!!\x00"
	buf := make([]byte, cpioBlockSize)
	copy(buf, header)
	return buf
}

// guestBootArgs formats the kernel command line for either a Darwin or Linux guest.
func guestBootArgs(guestOS, consoleDev, rootUUID, guestIP, guestGW, guestDNS, guestMask string, nowUnix int64, authArgs []string) string {
	netArgs := []string{
		"kido_ip=" + guestIP,
		"kido_gw=" + guestGW,
	}
	if guestDNS != "" {
		netArgs = append(netArgs, "kido_dns="+guestDNS)
	}
	if guestMask != "" {
		netArgs = append(netArgs, "kido_mask="+guestMask)
	}
	if IsLinuxGuest(guestOS) {
		head := []string{
			"console=" + consoleDev,
			"root=UUID=" + rootUUID,
			"rw",
			"rootwait",
			"quiet",
			"panic=-1",
			"init=/sbin/kido-init",
			"kido_time=" + strconv.FormatInt(nowUnix, 10),
		}
		return strings.Join(slices.Concat(head, netArgs, authArgs), " ")
	}
	head := []string{
		"serial=3",
		"kido_rtc_wait=5",
		"kido_rtc_delay=0",
		"kido_quiet_wait=0",
		"ext4-uuid=" + rootUUID,
		"kido_time=" + strconv.FormatInt(nowUnix, 10),
	}
	return strings.Join(slices.Concat(head, netArgs, authArgs), " ")
}
