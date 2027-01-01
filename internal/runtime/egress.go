package runtime

import (
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
)

const (
	TenantLabel = "sh.kido.tenant"

	egressModeStandard   = "standard"
	egressModePublicOnly = "public-only"
	egressModeAllowlist  = "allowlist"
	egressModeNone       = "none"

	maxEgressAllowCIDRs   = 4096
	maxVZEgressAllowCIDRs = 64
	maxVZEgressCIDRLen    = 127
	maxEgressDNS          = 16
	defaultPublicDNSV4    = "1.1.1.1"
)

type parsedNetEgress struct {
	mode             string
	allowV4          []netip.Prefix
	allowV4Count     int
	allowV6Count     int
	internalCount    int
	maxAllowTokenLen int
	dnsList          []netip.Addr
	maxConns         uint64
}

func trimASCIIEgressSpace(s string) string {
	return strings.Trim(s, " \t")
}

func hasDisallowedEgressChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r > 0x7e {
			return true
		}
	}
	return false
}

func envIsolation() string {
	raw := strings.TrimSpace(os.Getenv("KIDO_ISOLATION"))
	switch {
	case strings.EqualFold(raw, IsolationStrict):
		return IsolationStrict
	case strings.EqualFold(raw, IsolationTenant):
		return IsolationTenant
	default:
		return ""
	}
}

func envStrictIsolation() bool {
	return envIsolation() == IsolationStrict
}

func envHardenedIsolation() bool {
	return isHardenedIsolation(envIsolation())
}

func effectiveVZIsolation(info *Info) string {
	iso := IsolationStandard
	if info != nil && info.Isolation != "" {
		iso = info.Isolation
	}
	return maxIsolation(iso, envIsolation())
}

// NormalizeNetEgress validates an outbound egress policy specification against the
// VMM firewall grammar ("standard", "public-only", "allowlist", "none", plus optional
// allow=<cidr>, dns=<ipv4>, max-conns=<N>, max-conn-rate=<N>, max-conn-burst=<N>).
func NormalizeNetEgress(spec string) (string, error) {
	if hasDisallowedEgressChars(spec) {
		return "", fmt.Errorf("--net-egress %q contains control or non-ASCII characters", spec)
	}
	trimmed := trimASCIIEgressSpace(spec)
	if trimmed == "" {
		return "", nil
	}
	if _, err := parseNetEgressSpec(trimmed); err != nil {
		return "", fmt.Errorf("--net-egress %q: %w", spec, err)
	}
	return trimmed, nil
}

// ValidateNetEgressForBackend enforces backend-specific firewall limits upfront so
// unsupported combinations fail before container directories or disks are created.
func ValidateNetEgressForBackend(spec, backend string) error {
	norm, err := NormalizeNetEgress(spec)
	if err != nil {
		return err
	}
	if norm == "" {
		return nil
	}
	parsed, err := parseNetEgressSpec(norm)
	if err != nil {
		return fmt.Errorf("--net-egress %q: %w", spec, err)
	}
	switch backend {
	case backendQEMU:
		return fmt.Errorf("--net-egress is not supported on the qemu backend; use hvf, kvm, or vz")
	case backendVZ:
		if parsed.maxConns > 0 {
			return fmt.Errorf("--net-egress %q: max-conns is not supported on the vz backend", spec)
		}
		if parsed.internalCount > 0 {
			return fmt.Errorf("--net-egress %q: internal= CIDRs are not supported on the vz backend", spec)
		}
		if parsed.allowV4Count > maxVZEgressAllowCIDRs || parsed.allowV6Count > maxVZEgressAllowCIDRs {
			return fmt.Errorf("--net-egress %q: vz supports at most %d IPv4 and %d IPv6 allow= entries", spec, maxVZEgressAllowCIDRs, maxVZEgressAllowCIDRs)
		}
		if parsed.maxAllowTokenLen > maxVZEgressCIDRLen {
			return fmt.Errorf("--net-egress %q: allow= CIDR exceeds vz limit of %d bytes", spec, maxVZEgressCIDRLen)
		}
	case backendHVF, backendKVM:
		for _, ip := range parsed.dnsList {
			o := ip.As4()
			if o[0] == 10 && o[1] == 0 && o[2] == 2 {
				return fmt.Errorf("--net-egress %q: forbidden dns resolver %q on %s backend", spec, ip, backend)
			}
		}
	}
	return nil
}

// CheckQEMUEgressSupported fails closed when QEMU would otherwise boot without a
// requested or strict-default egress firewall.
func CheckQEMUEgressSupported(isolation, network, netEgress string) error {
	if strings.TrimSpace(netEgress) != "" {
		return fmt.Errorf("--net-egress is not supported on the qemu backend; use hvf, kvm, or vz")
	}
	if envSpec := strings.TrimSpace(os.Getenv("KIDO_NET_EGRESS")); envSpec != "" {
		mode := NetEgressMode(envSpec)
		if network != NetworkNone || mode != egressModeNone {
			return fmt.Errorf("KIDO_NET_EGRESS is not supported on the qemu backend; use hvf, kvm, or vz")
		}
	}
	if (isHardenedIsolation(isolation) || envHardenedIsolation()) && network != NetworkNone {
		eff := maxIsolation(isolation, envIsolation())
		return fmt.Errorf("--isolation=%s with outbound networking is not supported on the qemu backend; use --network none or the hvf, kvm, or vz backend", eff)
	}
	return nil
}

// NetEgressMode returns the canonical mode ("standard", "public-only", "allowlist",
// "none") of a validated egress spec, or "" when spec is empty or invalid.
func NetEgressMode(spec string) string {
	if hasDisallowedEgressChars(spec) {
		return ""
	}
	trimmed := trimASCIIEgressSpace(spec)
	if trimmed == "" {
		return ""
	}
	parsed, err := parseNetEgressSpec(trimmed)
	if err != nil {
		return ""
	}
	return parsed.mode
}

// ResolveNetEgress resolves the effective stored --net-egress value from an explicit
// override, an inherited snapshot/container spec, source/target isolation profiles, and
// target network mode. Fails closed on malformed specs or --network none conflicts.
func ResolveNetEgress(explicit, inherited, sourceIsolation, targetIsolation, network string) (string, error) {
	exp, err := NormalizeNetEgress(explicit)
	if err != nil {
		return "", err
	}
	inh, err := NormalizeNetEgress(inherited)
	if err != nil {
		return "", err
	}
	if exp != "" {
		if network == NetworkNone && NetEgressMode(exp) != egressModeNone {
			return "", fmt.Errorf("--net-egress %q conflicts with --network none (requires none)", exp)
		}
		if IsUnixNetwork(network) {
			return "", fmt.Errorf("--net-egress %q conflicts with --network %s", exp, network)
		}
		return exp, nil
	}
	if IsUnixNetwork(network) {
		return "", nil
	}
	if network == NetworkNone {
		if NetEgressMode(inh) == egressModeNone {
			return inh, nil
		}
		return "", nil
	}
	if isHardenedIsolation(targetIsolation) && !isHardenedIsolation(sourceIsolation) && NetEgressMode(inh) == egressModeStandard {
		return "", nil
	}
	return inh, nil
}

func resolveRollbackNetEgress(oldInfo *Info, targetIsolation, explicitNetEgress string) string {
	if explicitNetEgress != "" {
		return explicitNetEgress
	}
	if oldInfo == nil {
		return ""
	}
	if IsUnixNetwork(oldInfo.Network) {
		return ""
	}
	if oldInfo.Network == NetworkNone {
		if NetEgressMode(oldInfo.NetEgress) == egressModeNone {
			return oldInfo.NetEgress
		}
		return ""
	}
	if isHardenedIsolation(targetIsolation) && !isHardenedIsolation(oldInfo.Isolation) && NetEgressMode(oldInfo.NetEgress) == egressModeStandard {
		return ""
	}
	return oldInfo.NetEgress
}

// ResolveVZNetEgress returns the --net-egress argument to pass to macOS kido-vmm.
// --network none always takes unconditional precedence (matching Rust --restrict).
func ResolveVZNetEgress(info *Info) string {
	if info == nil {
		return ""
	}
	if info.Network == NetworkNone {
		return egressModeNone
	}
	if s := trimASCIIEgressSpace(info.NetEgress); s != "" {
		return s
	}
	if isHardenedIsolation(info.Isolation) && strings.TrimSpace(os.Getenv("KIDO_NET_EGRESS")) == "" {
		return egressModePublicOnly
	}
	return ""
}

// ResolveVZGuestDNS selects the static kido_dns= address for macOS VZ boot-args so
// guest /etc/resolv.conf matches the active nat_proxy egress policy.
func ResolveVZGuestDNS(info *Info, defaultGW string) string {
	spec := ResolveVZNetEgress(info)
	if spec == "" {
		if envSpec := strings.TrimSpace(os.Getenv("KIDO_NET_EGRESS")); envSpec != "" {
			spec = envSpec
		} else if isHardenedIsolation(effectiveVZIsolation(info)) {
			spec = egressModePublicOnly
		} else {
			return defaultGW
		}
	}
	parsed, err := parseNetEgressSpec(spec)
	if err != nil {
		return ""
	}
	if len(parsed.dnsList) > 0 {
		return parsed.dnsList[0].String()
	}
	switch parsed.mode {
	case egressModeStandard:
		return defaultGW
	case egressModePublicOnly:
		return defaultPublicDNSV4
	case egressModeAllowlist, egressModeNone:
		return ""
	default:
		return ""
	}
}

// VZNeedsNetProxy reports whether macOS kido-vmm must attach its userspace NAT proxy.
func VZNeedsNetProxy(info *Info, shareCount, devCount int) bool {
	if shareCount == 0 && devCount == 0 {
		return true
	}
	if info != nil && (info.Network == NetworkNone || trimASCIIEgressSpace(info.NetEgress) != "" || isHardenedIsolation(info.Isolation)) {
		return true
	}
	if strings.TrimSpace(os.Getenv("KIDO_NET_EGRESS")) != "" {
		return true
	}
	return envHardenedIsolation()
}

func gpuCacheTenantID(labels map[string]string) string {
	if len(labels) == 0 {
		return ""
	}
	return labels[TenantLabel]
}

// sanitizeDaemonEnv strips per-caller policy and systemd activation/notification
// environment variables so a shared kido-d daemon or warm slot never inherits
// ambient KIDO_NET_EGRESS, KIDO_ISOLATION, NOTIFY_SOCKET, or LISTEN_* state.
func sanitizeDaemonEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if strings.HasPrefix(kv, "KIDO_NET_EGRESS=") ||
			strings.HasPrefix(kv, "KIDO_ISOLATION=") ||
			strings.HasPrefix(kv, "NOTIFY_SOCKET=") ||
			strings.HasPrefix(kv, "LISTEN_PID=") ||
			strings.HasPrefix(kv, "LISTEN_FDS=") ||
			strings.HasPrefix(kv, "LISTEN_FDNAMES=") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func parseNetEgressSpec(spec string) (parsedNetEgress, error) {
	var out parsedNetEgress
	for _, raw := range strings.Split(spec, ",") {
		tok := trimASCIIEgressSpace(raw)
		if tok == "" {
			return parsedNetEgress{}, fmt.Errorf("invalid empty token")
		}
		if k, v, hasEq := strings.Cut(tok, "="); hasEq {
			key := trimASCIIEgressSpace(k)
			val := trimASCIIEgressSpace(v)
			if val == "" {
				return parsedNetEgress{}, fmt.Errorf("missing value for %q", key)
			}
			switch key {
			case "allow":
				if out.allowV4Count+out.allowV6Count >= maxEgressAllowCIDRs {
					return parsedNetEgress{}, fmt.Errorf("exceeds maximum of %d allow CIDRs", maxEgressAllowCIDRs)
				}
				if len(val) > out.maxAllowTokenLen {
					out.maxAllowTokenLen = len(val)
				}
				p4, isV4, err := parseEgressAllowCIDR(val)
				if err != nil {
					return parsedNetEgress{}, err
				}
				if isV4 {
					out.allowV4 = append(out.allowV4, p4)
					out.allowV4Count++
				} else {
					out.allowV6Count++
				}
			case "internal":
				if out.internalCount >= maxEgressAllowCIDRs {
					return parsedNetEgress{}, fmt.Errorf("exceeds maximum of %d internal CIDRs", maxEgressAllowCIDRs)
				}
				if _, _, err := parseEgressAllowCIDR(val); err != nil {
					return parsedNetEgress{}, err
				}
				out.internalCount++
			case "dns":
				ip, err := netip.ParseAddr(val)
				if err != nil || !ip.Is4() || ip.Zone() != "" {
					return parsedNetEgress{}, fmt.Errorf("invalid dns IPv4 %q", val)
				}
				if isAlwaysForbiddenEgressV4(ip) {
					return parsedNetEgress{}, fmt.Errorf("forbidden dns resolver %q", val)
				}
				if !slices.Contains(out.dnsList, ip) {
					if len(out.dnsList) >= maxEgressDNS {
						return parsedNetEgress{}, fmt.Errorf("exceeds maximum of %d dns overrides", maxEgressDNS)
					}
					out.dnsList = append(out.dnsList, ip)
				}
			case "max-conns":
				n, err := parseStrictUnsigned(val, 64)
				if err != nil {
					return parsedNetEgress{}, fmt.Errorf("invalid max-conns %q", val)
				}
				out.maxConns = n
			case "max-conn-rate":
				if _, err := parseStrictUnsigned(val, 32); err != nil {
					return parsedNetEgress{}, fmt.Errorf("invalid max-conn-rate %q", val)
				}
			case "max-conn-burst":
				if _, err := parseStrictUnsigned(val, 32); err != nil {
					return parsedNetEgress{}, fmt.Errorf("invalid max-conn-burst %q", val)
				}
			default:
				return parsedNetEgress{}, fmt.Errorf("unknown option %q", key)
			}
			continue
		}

		var parsedMode string
		switch tok {
		case "standard", "default", "unrestricted":
			parsedMode = egressModeStandard
		case "public-only", "strict":
			parsedMode = egressModePublicOnly
		case "allowlist":
			parsedMode = egressModeAllowlist
		case "none", "deny-all":
			parsedMode = egressModeNone
		default:
			return parsedNetEgress{}, fmt.Errorf("unknown mode %q (expected standard, public-only, allowlist, or none)", tok)
		}
		if out.mode != "" {
			return parsedNetEgress{}, fmt.Errorf("duplicate mode %q", tok)
		}
		out.mode = parsedMode
	}

	if out.mode == "" {
		return parsedNetEgress{}, fmt.Errorf("must specify a mode (standard, public-only, allowlist, or none)")
	}
	if out.mode == egressModeNone && (out.allowV4Count > 0 || out.allowV6Count > 0 || len(out.dnsList) > 0) {
		return parsedNetEgress{}, fmt.Errorf("mode 'none' cannot be combined with allow= or dns= overrides")
	}
	if out.mode == egressModeAllowlist {
		for _, ip := range out.dnsList {
			if !egressV4Allowed(out.allowV4, ip) {
				return parsedNetEgress{}, fmt.Errorf("dns resolver %s must be matched by an explicit allow= CIDR in allowlist mode", ip)
			}
		}
	}
	if out.mode == egressModePublicOnly {
		for _, ip := range out.dnsList {
			if isPrivateOrReservedEgressV4(ip) && !egressV4Allowed(out.allowV4, ip) {
				return parsedNetEgress{}, fmt.Errorf("private dns resolver %s requires an explicit allow= CIDR in public-only mode", ip)
			}
		}
	}
	return out, nil
}

func parseEgressAllowCIDR(val string) (netip.Prefix, bool, error) {
	if ipStr, prefixStr, hasSlash := strings.Cut(val, "/"); hasSlash {
		ip, err := netip.ParseAddr(ipStr)
		if err != nil || ip.Zone() != "" {
			return netip.Prefix{}, false, fmt.Errorf("invalid allow CIDR %q", val)
		}
		bits64, err := parseStrictUnsigned(prefixStr, 8)
		if err != nil {
			return netip.Prefix{}, false, fmt.Errorf("invalid allow CIDR prefix %q", val)
		}
		bits := int(bits64)
		maxBits := 128
		if ip.Is4() {
			maxBits = 32
		}
		if bits > maxBits {
			return netip.Prefix{}, false, fmt.Errorf("invalid allow CIDR prefix /%d", bits)
		}
		if ip.Is4() {
			return netip.PrefixFrom(ip, bits).Masked(), true, nil
		}
		if ip.Is4In6() && bits >= 96 {
			return netip.PrefixFrom(ip.Unmap(), bits-96).Masked(), true, nil
		}
		return netip.Prefix{}, false, nil
	}
	ip, err := netip.ParseAddr(val)
	if err != nil || ip.Zone() != "" {
		return netip.Prefix{}, false, fmt.Errorf("invalid allow CIDR IP %q", val)
	}
	if ip.Is4() {
		return netip.PrefixFrom(ip, 32), true, nil
	}
	if ip.Is4In6() {
		return netip.PrefixFrom(ip.Unmap(), 32), true, nil
	}
	return netip.Prefix{}, false, nil
}

func parseStrictUnsigned(s string, bitSize int) (uint64, error) {
	if s == "" {
		return 0, fmt.Errorf("empty integer")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("non-digit character")
		}
	}
	return strconv.ParseUint(s, 10, bitSize)
}

func isAlwaysForbiddenEgressV4(ip netip.Addr) bool {
	o := ip.As4()
	return o[0] == 0 ||
		o[0] == 127 ||
		(o[0] == 169 && o[1] == 254) ||
		o[0] >= 224
}

func isPrivateOrReservedEgressV4(ip netip.Addr) bool {
	if isAlwaysForbiddenEgressV4(ip) {
		return true
	}
	o := ip.As4()
	return o[0] == 10 ||
		(o[0] == 100 && (o[1]&0xc0) == 64) ||
		(o[0] == 172 && (o[1]&0xf0) == 16) ||
		(o[0] == 192 && o[1] == 0 && o[2] == 0) ||
		(o[0] == 192 && o[1] == 0 && o[2] == 2) ||
		(o[0] == 192 && o[1] == 88 && o[2] == 99) ||
		(o[0] == 192 && o[1] == 168) ||
		(o[0] == 198 && (o[1]&0xfe) == 18) ||
		(o[0] == 198 && o[1] == 51 && o[2] == 100) ||
		(o[0] == 203 && o[1] == 0 && o[2] == 113)
}

func egressV4Allowed(prefixes []netip.Prefix, ip netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}
