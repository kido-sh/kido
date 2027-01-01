package runtime

import (
	"fmt"
	goruntime "runtime"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxUSBPassthroughPorts matches XHCI_MAX_PORTS in vmm-linux/src/usb/xhci.rs
// (4 USB 2.0 root-hub ports + 4 USB 3.0 root-hub ports).
const MaxUSBPassthroughPorts = 8

type parsedUSBSpec struct {
	canonical string
	isBusAddr bool
	vendorID  uint16
	productID uint16
	hasSerial bool
}

func (s parsedUSBSpec) conflictsWith(other parsedUSBSpec) bool {
	if s.canonical == other.canonical {
		return true
	}
	if !s.isBusAddr && !other.isBusAddr &&
		s.vendorID == other.vendorID && s.productID == other.productID &&
		(!s.hasSerial || !other.hasSerial) {
		return true
	}
	return false
}

func isBidiControl(r rune) bool {
	return r == 0x061c || r == 0x200e || r == 0x200f ||
		(r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069)
}

func hasDisallowedControl(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) || isBidiControl(r) {
			return true
		}
	}
	return false
}

func isASCIIDigitString(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isBusAddrShape(lhs, rhs string) bool {
	return len(lhs) >= 1 && len(lhs) <= 3 &&
		len(rhs) >= 1 && len(rhs) <= 3 &&
		isASCIIDigitString(lhs) && isASCIIDigitString(rhs)
}

func isASCIIHexDigit(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func parseHexU16(raw string) (uint16, bool) {
	s := raw
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		s = s[2:]
	}
	if len(s) == 0 || len(s) > 4 {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if !isASCIIHexDigit(s[i]) {
			return 0, false
		}
	}
	v, err := strconv.ParseUint(s, 16, 16)
	if err != nil {
		return 0, false
	}
	return uint16(v), true
}

func parseDecU8(raw string) (uint8, bool) {
	if len(raw) == 0 || len(raw) > 3 || !isASCIIDigitString(raw) {
		return 0, false
	}
	v, err := strconv.ParseUint(raw, 10, 8)
	if err != nil {
		return 0, false
	}
	return uint8(v), true
}

func parseUSBVidPid(raw, lhs, rhs string) (uint16, uint16, error) {
	vid, ok := parseHexU16(lhs)
	if !ok {
		return 0, 0, fmt.Errorf("invalid vendor ID in --usb %q (expected hex u16)", raw)
	}
	pid, ok := parseHexU16(rhs)
	if !ok {
		return 0, 0, fmt.Errorf("invalid product ID in --usb %q (expected hex u16)", raw)
	}
	if vid == 0 && pid == 0 {
		return 0, 0, fmt.Errorf("invalid --usb %q (0000:0000 is not a valid USB ID)", raw)
	}
	return vid, pid, nil
}

func parseUSBPassthroughSpecDetailed(raw string) (parsedUSBSpec, error) {
	if !utf8.ValidString(raw) || hasDisallowedControl(raw) {
		return parsedUSBSpec{}, fmt.Errorf("invalid --usb %q (control characters and invalid UTF-8 are not allowed)", raw)
	}
	if raw == "" || strings.TrimSpace(raw) != raw {
		return parsedUSBSpec{}, fmt.Errorf("invalid --usb %q (expected VID:PID[:SERIAL] or BUS:ADDR without edge whitespace)", raw)
	}
	lhs, rest, ok := strings.Cut(raw, ":")
	if !ok {
		return parsedUSBSpec{}, fmt.Errorf("invalid --usb %q (expected VID:PID[:SERIAL] or BUS:ADDR)", raw)
	}
	rhs, serial, hasSerial := strings.Cut(rest, ":")
	if lhs == "" || rhs == "" {
		return parsedUSBSpec{}, fmt.Errorf("invalid --usb %q (expected VID:PID[:SERIAL] or BUS:ADDR)", raw)
	}

	busAddrShape := isBusAddrShape(lhs, rhs)

	if hasSerial {
		if busAddrShape {
			return parsedUSBSpec{}, fmt.Errorf("invalid --usb %q (expected VID:PID:SERIAL with hex vendor/product IDs)", raw)
		}
		if serial == "" || strings.TrimSpace(serial) != serial {
			return parsedUSBSpec{}, fmt.Errorf("invalid serial number in --usb %q (must be non-empty without edge whitespace)", raw)
		}
		vid, pid, err := parseUSBVidPid(raw, lhs, rhs)
		if err != nil {
			return parsedUSBSpec{}, err
		}
		return parsedUSBSpec{
			canonical: fmt.Sprintf("%04x:%04x:%s", vid, pid, serial),
			vendorID:  vid,
			productID: pid,
			hasSerial: true,
		}, nil
	}

	if !busAddrShape {
		vid, pid, err := parseUSBVidPid(raw, lhs, rhs)
		if err != nil {
			return parsedUSBSpec{}, err
		}
		return parsedUSBSpec{
			canonical: fmt.Sprintf("%04x:%04x", vid, pid),
			vendorID:  vid,
			productID: pid,
		}, nil
	}

	bus, ok := parseDecU8(lhs)
	if !ok {
		return parsedUSBSpec{}, fmt.Errorf("invalid bus number in --usb %q (expected 1..255)", raw)
	}
	addr, ok := parseDecU8(rhs)
	if !ok {
		return parsedUSBSpec{}, fmt.Errorf("invalid device address in --usb %q (expected 1..127)", raw)
	}
	if bus == 0 || addr == 0 || addr > 127 {
		return parsedUSBSpec{}, fmt.Errorf("invalid --usb %q (bus must be 1..255 and addr 1..127)", raw)
	}
	return parsedUSBSpec{
		canonical: fmt.Sprintf("%d:%d", bus, addr),
		isBusAddr: true,
	}, nil
}

// ParseUSBPassthroughSpec validates and normalizes a --usb selector matching
// kido-vmm's UsbPassthroughSpec grammar: VID:PID, VID:PID:SERIAL, or BUS:ADDR.
func ParseUSBPassthroughSpec(raw string) (string, error) {
	parsed, err := parseUSBPassthroughSpecDetailed(raw)
	if err != nil {
		return "", err
	}
	return parsed.canonical, nil
}

// ParseUSBPassthroughSpecs validates, normalizes, bounds, and checks duplicates/overlaps
// across --usb selectors.
func ParseUSBPassthroughSpecs(specs []string) ([]string, error) {
	if len(specs) == 0 {
		return nil, nil
	}
	if len(specs) > MaxUSBPassthroughPorts {
		return nil, fmt.Errorf("too many --usb devices (%d, max %d)", len(specs), MaxUSBPassthroughPorts)
	}
	parsedList := make([]parsedUSBSpec, 0, len(specs))
	out := make([]string, 0, len(specs))
	for _, raw := range specs {
		parsed, err := parseUSBPassthroughSpecDetailed(raw)
		if err != nil {
			return nil, err
		}
		for _, existing := range parsedList {
			if parsed.conflictsWith(existing) {
				if parsed.canonical == existing.canonical {
					return nil, fmt.Errorf("duplicate --usb entry %q", parsed.canonical)
				}
				return nil, fmt.Errorf("conflicting --usb entries %q and %q", existing.canonical, parsed.canonical)
			}
		}
		parsedList = append(parsedList, parsed)
		out = append(out, parsed.canonical)
	}
	return out, nil
}

// HasUSBBusAddrSpec reports whether any normalized or raw selector targets a volatile BUS:ADDR.
func HasUSBBusAddrSpec(specs []string) bool {
	for _, raw := range specs {
		parsed, err := parseUSBPassthroughSpecDetailed(raw)
		if err == nil && parsed.isBusAddr {
			return true
		}
	}
	return false
}

func usbSupported(backend string) error {
	return usbSupportedForPlatform(backend, goruntime.GOOS, goruntime.GOARCH)
}

func usbSupportedForPlatform(backend, goos, goarch string) error {
	if backend == backendKVM && goos == "linux" && goarch == "arm64" {
		return nil
	}
	if backend == backendVZ {
		return fmt.Errorf("--usb is not supported on the macOS %s backend (host USB passthrough requires Linux arm64 kvm)", backend)
	}
	return fmt.Errorf("--usb requires the kvm backend on Linux arm64 (got %s/%s %s)", goos, goarch, backend)
}
