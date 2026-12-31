package main

import (
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/kido-sh/kido/internal/runtime"
	"github.com/kido-sh/kido/internal/setup"
)

const (
	minMacOSMajor       = 15
	doctorSummary       = "Check that this Mac can run kido containers"
	localNetCheckName   = "Local network"
	localNetTimeout     = 150 * time.Millisecond
	localNetDiscardPort = 9
	localNetMDNSPort    = 5353
)

var localNetMDNSAddr = netip.AddrFrom4([4]byte{224, 0, 0, 251})

func doctorUsage() string {
	return "\n\nChecks the Mac, the VM backend, local network access, KIDO_HOME, disk space, the local images\n" +
		"and the registry credentials, and prints a fix for each problem. Exit status 1 when a check fails."
}

func doctorPlatformChecks(ctx context.Context, home, backend string, berr error) []checkResult {
	results := []checkResult{checkAppleSilicon(), checkMacOS(ctx, backend), checkHypervisor(), checkBackend(backend, berr)}
	switch backend {
	case "qemu":
		results = append(results, checkPriority(ctx))
		results = append(results, checkQEMU(ctx, home)...)
	case "vz":
		results = append(results, checkVMM())
	}
	results = append(results, checkLocalNetwork(ctx))
	return results
}

func diskMountLabel(_ string, st *unix.Statfs_t) string {
	return unix.ByteSliceToString(st.Mntonname[:])
}

func checkPriority(ctx context.Context) checkResult {
	const name = "Priority"
	out, err := runFixed(ctx, nil, "/bin/ps", "-o", "pri=", "-p", strconv.Itoa(os.Getpid()))
	if err != nil {
		return warn(name, "could not read the scheduling priority: "+err.Error(), "")
	}
	pri, err := strconv.Atoi(strings.TrimSpace(out))
	if err != nil {
		return warn(name, fmt.Sprintf("could not parse the scheduling priority %q", strings.TrimSpace(out)), "")
	}
	if pri <= 20 {
		return warn(name, fmt.Sprintf("priority %d: this shell runs under a utility or background QoS clamp, so QEMU guests wake late and their timers fire 20+ ms late", pri),
			"start kido from a normal terminal; a launchd job that starts your shell needs ProcessType=Interactive")
	}
	return pass(name, fmt.Sprintf("priority %d", pri))
}

func checkAppleSilicon() checkResult {
	const name = "Apple Silicon"
	if v, err := unix.SysctlUint32("hw.optional.arm64"); err != nil || v != 1 {
		return fail(name, "this Mac is not Apple Silicon (hw.optional.arm64 is not 1)",
			"kido runs arm64 guests with Hypervisor.framework and needs an Apple Silicon Mac")
	}
	chip, err := unix.Sysctl("machdep.cpu.brand_string")
	if err != nil || chip == "" {
		chip = "arm64"
	}
	if v, err := unix.SysctlUint32("sysctl.proc_translated"); err == nil && v == 1 {
		return fail(name, chip+", but kido itself runs under Rosetta", "install or build the darwin/arm64 kido")
	}
	return pass(name, chip)
}

func checkMacOS(ctx context.Context, backend string) checkResult {
	const name = "macOS"
	out, err := runFixed(ctx, []string{}, "/usr/bin/sw_vers")
	if err != nil {
		return fail(name, "sw_vers failed: "+err.Error(), "kido only runs on macOS")
	}
	var product, build string
	for _, line := range strings.Split(out, "\n") {
		k, v, _ := strings.Cut(line, ":")
		switch strings.TrimSpace(k) {
		case "ProductVersion":
			product = strings.TrimSpace(v)
		case "BuildVersion":
			build = strings.TrimSpace(v)
		}
	}
	detail := product + " (" + build + ")"
	major, err := strconv.Atoi(strings.SplitN(product, ".", 2)[0])
	if err != nil {
		return warn(name, "cannot parse the version: "+strings.TrimSpace(out), "")
	}
	if major < minMacOSMajor {
		fix := "update to macOS 15 or later"
		if backend == "qemu" {
			fix += "; QEMU's HVF backend uses the in-kernel GIC that macOS 15 added"
		}
		return warn(name, detail+": older than macOS 15, untested", fix)
	}
	return pass(name, detail)
}

func checkBackend(backend string, err error) checkResult {
	const name = "Backend"
	if err != nil {
		return fail(name, err.Error(), "unset KIDO_BACKEND, or set it to vz or qemu")
	}
	if backend == "qemu" {
		return pass(name, "qemu: QEMU with Hypervisor.framework")
	}
	return pass(name, "vz: Virtualization.framework (KIDO_BACKEND=qemu selects QEMU)")
}

func checkVMM() checkResult {
	const name = "kido-vmm"
	p := runtime.VMMPath()
	if p == "" {
		return fail(name, "not found next to kido or in ../libexec/kido", "reinstall kido, or set KIDO_VMM to a kido-vmm")
	}
	switch ok, err := setup.HasEntitlement(p, setup.VirtualizationEntitlement); {
	case err != nil:
		return fail(name, p+": "+err.Error(), "reinstall kido, or set KIDO_VMM to a kido-vmm")
	case !ok:
		return fail(name, p+" lacks "+setup.VirtualizationEntitlement+", so Virtualization.framework refuses to start VMs",
			"reinstall kido, or sign it with `make sign`")
	}
	return pass(name, p)
}

func checkHypervisor() checkResult {
	const name = "Hypervisor"
	if v, err := unix.SysctlUint32("kern.hv_support"); err != nil || v != 1 {
		return fail(name, "Hypervisor.framework is not available (kern.hv_support is not 1)",
			"run kido on the Mac itself; most virtual machines do not offer Hypervisor.framework")
	}
	return pass(name, "Hypervisor.framework is available")
}

func checkQEMU(ctx context.Context, home string) []checkResult {
	const name = "QEMU"
	setupFix := fmt.Sprintf("run `KIDO_BACKEND=qemu kido setup` (installs QEMU %s into %s), or set KIDO_QEMU to the absolute path of a qemu-system-aarch64 signed for HVF",
		setup.PinnedQEMU.Version, setup.QEMUDir(home))
	q, err := setup.FindQEMU(home)
	if errors.Is(err, setup.ErrNoQEMU) {
		if r := checkUnpackedQEMU(home); r != nil {
			return r
		}
		return []checkResult{fail(name, "not found: KIDO_QEMU is unset and "+q.Path+" does not exist", setupFix)}
	}
	if err != nil {
		return []checkResult{fail(name, err.Error(), setupFix)}
	}
	source := q.Source
	if v := setup.CurrentVersion(home); q.Source == setup.SourceSetup && v != "" {
		source += " " + v
	}
	if err := isExecutableFile(q.Path); err != nil {
		return []checkResult{fail(name, fmt.Sprintf("%s (%s): %v", q.Path, source, err), setupFix)}
	}
	var results []checkResult
	if out, err := runFixed(ctx, nil, q.Path, "--version"); err != nil {
		results = append(results, fail(name, fmt.Sprintf("%s (%s) does not run: %v", q.Path, source, err),
			"see QEMU libraries below; a missing dylib is the usual cause"))
	} else {
		results = append(results, pass(name, firstLine(out)+": "+q.Path+" ("+source+")"))
	}
	results = append(results, checkQEMULibraries(q))

	const entName = "QEMU entitlement"
	signFix := "sign " + q.Path + " with the " + setup.HypervisorEntitlement + " entitlement (README: Troubleshooting)"
	if q.Source == setup.SourceSetup {
		signFix = "KIDO_BACKEND=qemu kido setup --force"
	}
	switch ok, err := setup.HasEntitlement(q.Path, setup.HypervisorEntitlement); {
	case err != nil:
		results = append(results, fail(entName, err.Error(), signFix))
	case !ok:
		results = append(results, fail(entName, "the signature lacks "+setup.HypervisorEntitlement+"; HVF refuses to start", signFix))
	default:
		results = append(results, pass(entName, setup.HypervisorEntitlement))
	}

	const imgName = "qemu-img"
	imgFix := "put qemu-img from the same QEMU build next to " + filepath.Base(q.Path)
	if q.Source == setup.SourceSetup {
		imgFix = "KIDO_BACKEND=qemu kido setup --force"
	}
	if err := isExecutableFile(q.Img); err != nil {
		return append(results, fail(imgName, fmt.Sprintf("%s: %v", q.Img, err), imgFix))
	}
	if out, err := runFixed(ctx, nil, q.Img, "--version"); err != nil {
		results = append(results, fail(imgName, fmt.Sprintf("%s does not run: %v", q.Img, err), imgFix))
	} else {
		results = append(results, pass(imgName, firstLine(out)))
	}
	return results
}

func checkQEMULibraries(q setup.QEMU) checkResult {
	const name = "QEMU libraries"
	var missing, external []string
	for _, exe := range []string{q.Path, q.Img} {
		libs, err := setup.CheckLibraries(exe)
		if err != nil {
			if exe == q.Path {
				return warn(name, err.Error(), "")
			}
			continue
		}
		missing = append(missing, libs.Missing...)
		external = append(external, libs.External...)
	}
	slices.Sort(missing)
	slices.Sort(external)
	missing, external = slices.Compact(missing), slices.Compact(external)
	if len(missing) > 0 {
		fix := "point KIDO_QEMU at a QEMU that runs here, or wait for a self-contained QEMU release"
		if f := setup.HomebrewFormulas(missing); len(f) > 0 {
			fix = "brew install " + strings.Join(f, " ") + " (this QEMU build takes them from Homebrew), or point KIDO_QEMU at a self-contained QEMU"
		}
		return fail(name, fmt.Sprintf("%d missing: %s", len(missing), strings.Join(missing, ", ")), fix)
	}
	if len(external) > 0 {
		from := strings.Join(setup.HomebrewFormulas(external), ", ")
		if from == "" {
			from = strings.Join(external, ", ")
		} else {
			from = "Homebrew: " + from
		}
		return warn(name, fmt.Sprintf("not self-contained: %d libraries come from outside its directory (%s)", len(external), from),
			"nothing to do while they stay installed; QEMU stops starting if they are removed")
	}
	return pass(name, "self-contained: nothing outside its directory but system libraries")
}

type localNetInterface struct {
	Index int
	Name  string
	Flags net.Flags
	Addrs []netip.Prefix
}

type localNetRoute struct {
	Interface string
	Gateway   netip.Addr
}

type localNetTarget struct {
	IfaceIndex int
	IfaceName  string
	Local      netip.Prefix
	Peer       netip.Addr
	Multicast  bool
	rank       int
}

type localNetProber struct {
	interfaces   func() ([]localNetInterface, error)
	defaultRoute func(context.Context) localNetRoute
	probeUnicast func(ifIndex int, target netip.Addr, port int) error
	probeMDNS    func(ifIndex int, target netip.Addr, port int) error
	isSSH        func() bool
	isRoot       func() bool
}

type localNetProbeOutcome struct {
	blockedErr      error
	mdnsPassed      bool
	unicastPassed   bool
	mdnsUnroutedErr error
	unrouted        bool
	otherErr        error
}

func defaultLocalNetProber() localNetProber {
	return localNetProber{
		interfaces:   systemLocalNetInterfaces,
		defaultRoute: darwinDefaultRoute,
		probeUnicast: probeLocalNetUnicast,
		probeMDNS:    probeLocalNetMDNS,
		isSSH:        isSSHSession,
		isRoot:       isRootProcess,
	}
}

func checkLocalNetwork(ctx context.Context) checkResult {
	return evaluateLocalNetwork(ctx, defaultLocalNetProber())
}

func evaluateLocalNetwork(ctx context.Context, p localNetProber) checkResult {
	ifaces, err := p.interfaces()
	if err != nil {
		return warn(localNetCheckName, "could not inspect network interfaces: "+err.Error(), "")
	}
	if !hasEligibleLocalNetInterface(ifaces) {
		return pass(localNetCheckName, "no private or link-local IPv4 interface to probe")
	}
	var defRoute localNetRoute
	if p.defaultRoute != nil {
		defRoute = p.defaultRoute(ctx)
	}
	targets := selectLocalNetTargets(ifaces, defRoute)
	if len(targets) == 0 {
		return pass(localNetCheckName, "no private or link-local IPv4 interface to probe")
	}

	ssh := p.isSSH != nil && p.isSSH()
	root := p.isRoot != nil && p.isRoot()
	var (
		sawUnrouted        bool
		hasUnicastOnly     bool
		firstUnicastTarget localNetTarget
		firstMDNSUnrouted  error
		firstOtherTarget   localNetTarget
		firstOtherErr      error
	)
	for _, target := range targets {
		out := probeLocalNetCandidate(p, target)
		if out.blockedErr != nil {
			detail := formatLocalNetBlockedDetail(target, out.blockedErr, ssh, root)
			fix := formatLocalNetBlockedFix(ssh)
			return warn(localNetCheckName, detail, fix)
		}
		if out.mdnsPassed && out.otherErr == nil {
			return pass(localNetCheckName, formatLocalNetReachableDetail(target, ssh, root))
		}
		if out.otherErr != nil && firstOtherErr == nil {
			firstOtherTarget = target
			firstOtherErr = out.otherErr
		}
		if out.unicastPassed && out.otherErr == nil && !hasUnicastOnly {
			hasUnicastOnly = true
			firstUnicastTarget = target
			firstMDNSUnrouted = out.mdnsUnroutedErr
		}
		if out.unrouted {
			sawUnrouted = true
		}
	}
	if firstOtherErr != nil {
		return warn(localNetCheckName, fmt.Sprintf("probe on %s (%s) failed: %v", firstOtherTarget.IfaceName, firstOtherTarget.Local, firstOtherErr), "")
	}
	if hasUnicastOnly {
		detail := fmt.Sprintf("inconclusive on %s (%s): unicast connect succeeded, interface does not support multicast output probe",
			firstUnicastTarget.IfaceName, firstUnicastTarget.Local)
		if firstMDNSUnrouted != nil {
			detail = fmt.Sprintf("inconclusive on %s (%s): unicast connect succeeded, multicast output probe unrouted (%v)",
				firstUnicastTarget.IfaceName, firstUnicastTarget.Local, firstMDNSUnrouted)
		}
		fix := "if LAN, vmnet, or .local traffic fails, check System Settings > Privacy & Security > Local Network and any active VPN or pf firewall rules"
		return warn(localNetCheckName, detail, fix)
	}
	if sawUnrouted {
		return pass(localNetCheckName, "no routed private or link-local IPv4 interface to probe")
	}
	return pass(localNetCheckName, "no private or link-local IPv4 interface to probe")
}

func formatLocalNetScope(ssh, root bool) string {
	switch {
	case ssh && root:
		return "SSH session, root"
	case ssh:
		return "SSH session"
	case root:
		return "root"
	default:
		return ""
	}
}

func formatLocalNetReachableDetail(target localNetTarget, ssh, root bool) string {
	scope := formatLocalNetScope(ssh, root)
	if scope == "" {
		return fmt.Sprintf("reachable on %s (%s)", target.IfaceName, target.Local)
	}
	return fmt.Sprintf("reachable on %s (%s, %s; reflects this shell, not a separate LaunchAgent kido-d)",
		target.IfaceName, target.Local, scope)
}

func formatLocalNetBlockedDetail(target localNetTarget, err error, ssh, root bool) string {
	scope := formatLocalNetScope(ssh, root)
	if scope == "" {
		return fmt.Sprintf("blocked on %s (%s): %v (likely macOS Local Network privacy, firewall, or VPN rule)",
			target.IfaceName, target.Local, err)
	}
	return fmt.Sprintf("blocked on %s (%s): %v (likely macOS Local Network privacy, firewall, or VPN rule; %s)",
		target.IfaceName, target.Local, err, scope)
}

func formatLocalNetBlockedFix(ssh bool) string {
	subject := "your terminal app"
	if ssh {
		subject = "your SSH server or terminal app"
	}
	return "allow Local Network access for " + subject +
		" (and kido / kido-d) in System Settings > Privacy & Security > Local Network; " +
		"after upgrading or rebuilding binaries, toggle the switch off and back on to refresh the macOS TCC CDHash cache, " +
		"and check active VPN or pf firewall rules if access is already enabled"
}

func probeLocalNetCandidate(p localNetProber, target localNetTarget) localNetProbeOutcome {
	var out localNetProbeOutcome
	ran := 0
	unroutedCount := 0

	if target.Peer.IsValid() && p.probeUnicast != nil {
		ran++
		err := p.probeUnicast(target.IfaceIndex, target.Peer, localNetDiscardPort)
		switch {
		case err == nil:
			out.unicastPassed = true
		case isLocalNetBlockedErr(err):
			out.blockedErr = err
			return out
		case isLocalNetUnroutedErr(err):
			unroutedCount++
		default:
			out.otherErr = err
		}
	}
	if target.Multicast && p.probeMDNS != nil {
		ran++
		err := p.probeMDNS(target.IfaceIndex, localNetMDNSAddr, localNetMDNSPort)
		switch {
		case err == nil:
			out.mdnsPassed = true
		case isLocalNetBlockedErr(err):
			out.blockedErr = err
			return out
		case isLocalNetUnroutedErr(err):
			unroutedCount++
			out.mdnsUnroutedErr = err
		default:
			if out.otherErr == nil {
				out.otherErr = err
			}
		}
	}
	if ran == 0 || unroutedCount == ran {
		out.unrouted = true
	}
	return out
}

func isLocalNetBlockedErr(err error) bool {
	return errors.Is(err, unix.EHOSTUNREACH) ||
		errors.Is(err, unix.EPERM) ||
		errors.Is(err, unix.EACCES)
}

func isLocalNetUnroutedErr(err error) bool {
	return errors.Is(err, unix.ENETUNREACH) ||
		errors.Is(err, unix.ENETDOWN) ||
		errors.Is(err, unix.EADDRNOTAVAIL) ||
		errors.Is(err, unix.ENXIO)
}

func isLocalNetIPv4(addr netip.Addr) bool {
	return addr.Is4() && (addr.IsPrivate() || addr.IsLinkLocalUnicast())
}

func isEligibleLocalNetIface(iface localNetInterface) bool {
	return iface.Flags&net.FlagUp != 0 &&
		iface.Flags&net.FlagLoopback == 0 &&
		iface.Flags&net.FlagPointToPoint == 0 &&
		iface.Flags&net.FlagBroadcast != 0
}

func hasEligibleLocalNetInterface(ifaces []localNetInterface) bool {
	for _, iface := range ifaces {
		if !isEligibleLocalNetIface(iface) {
			continue
		}
		for _, p := range iface.Addrs {
			if p.IsValid() && isLocalNetIPv4(p.Addr()) {
				return true
			}
		}
	}
	return false
}

// selectLocalNetTargets picks UP, non-loopback, non-point-to-point, broadcast-capable interfaces
// carrying an RFC 1918 private or IPv4 link-local address, ranked with the default-route private
// interface first and link-local fallbacks last.
func selectLocalNetTargets(ifaces []localNetInterface, defRoute localNetRoute) []localNetTarget {
	var targets []localNetTarget
	for _, iface := range ifaces {
		if !isEligibleLocalNetIface(iface) {
			continue
		}
		var best localNetTarget
		hasBest := false
		for _, p := range iface.Addrs {
			addr := p.Addr()
			if !p.IsValid() || !isLocalNetIPv4(addr) {
				continue
			}
			isDefault := defRoute.Interface != "" && iface.Name == defRoute.Interface
			rank := 3
			switch {
			case addr.IsPrivate() && isDefault:
				rank = 0
			case addr.IsPrivate():
				rank = 1
			case isDefault:
				rank = 2
			}
			peer, ok := subnetPeerIP(p)
			if !ok && isDefault && isLocalNetIPv4(defRoute.Gateway) && defRoute.Gateway != addr {
				peer = defRoute.Gateway
			}
			cand := localNetTarget{
				IfaceIndex: iface.Index,
				IfaceName:  iface.Name,
				Local:      p,
				Peer:       peer,
				Multicast:  iface.Flags&net.FlagMulticast != 0,
				rank:       rank,
			}
			if !hasBest || cand.rank < best.rank || (cand.rank == best.rank && cand.Peer.IsValid() && !best.Peer.IsValid()) {
				best = cand
				hasBest = true
			}
		}
		if hasBest {
			targets = append(targets, best)
		}
	}
	slices.SortStableFunc(targets, func(a, b localNetTarget) int {
		if c := cmp.Compare(a.rank, b.rank); c != 0 {
			return c
		}
		if a.Multicast != b.Multicast {
			if a.Multicast {
				return -1
			}
			return 1
		}
		if c := cmp.Compare(a.IfaceIndex, b.IfaceIndex); c != 0 {
			return c
		}
		return cmp.Compare(a.IfaceName, b.IfaceName)
	})
	return targets
}

// subnetPeerIP picks a non-self host IPv4 address within prefix (excluding network and broadcast
// addresses for prefix lengths <= 30) so a connected UDP probe targets the local subnet without
// assuming any remote host exists.
func subnetPeerIP(prefix netip.Prefix) (netip.Addr, bool) {
	if !prefix.IsValid() || !prefix.Addr().Is4() {
		return netip.Addr{}, false
	}
	bits := prefix.Bits()
	if bits <= 0 || bits >= 32 {
		return netip.Addr{}, false
	}
	raw := prefix.Addr().As4()
	self := binary.BigEndian.Uint32(raw[:])
	if bits == 31 {
		return addrFromU32(self ^ 1), true
	}
	mask := ^uint32(0) << uint(32-bits)
	netAddr := self & mask
	bcast := netAddr | ^mask
	for _, cand := range []uint32{self ^ 1, self + 1, self - 1} {
		if cand > netAddr && cand < bcast && cand != self {
			return addrFromU32(cand), true
		}
	}
	return netip.Addr{}, false
}

func addrFromU32(v uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}

func systemLocalNetInterfaces() ([]localNetInterface, error) {
	raw, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]localNetInterface, 0, len(raw))
	for _, iface := range raw {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		var prefixes []netip.Prefix
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipn.IP.To4()
			if ip4 == nil {
				continue
			}
			ones, bits := ipn.Mask.Size()
			if bits != 32 || ones <= 0 || ones > 32 {
				continue
			}
			if addr, ok := netip.AddrFromSlice(ip4); ok {
				prefixes = append(prefixes, netip.PrefixFrom(addr, ones))
			}
		}
		out = append(out, localNetInterface{
			Index: iface.Index,
			Name:  iface.Name,
			Flags: iface.Flags,
			Addrs: prefixes,
		})
	}
	return out, nil
}

func darwinDefaultRoute(ctx context.Context) localNetRoute {
	rctx, cancel := context.WithTimeout(ctx, localNetTimeout)
	defer cancel()
	cmd := exec.CommandContext(rctx, "/sbin/route", "-n", "get", "default")
	cmd.Env = []string{}
	out, err := cmd.Output()
	if err != nil {
		return localNetRoute{}
	}
	return parseDarwinDefaultRoute(string(out))
}

func parseDarwinDefaultRoute(out string) localNetRoute {
	var r localNetRoute
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "interface":
			r.Interface = strings.TrimSpace(v)
		case "gateway":
			if ip, err := netip.ParseAddr(strings.TrimSpace(v)); err == nil && ip.Is4() {
				r.Gateway = ip
			}
		}
	}
	return r
}

func retryEINTR(fn func() error) error {
	for {
		err := fn()
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

// probeLocalNetUnicast evaluates kernel NECP policy for a local subnet peer via a non-blocking UDP
// connect without transmitting any packets or triggering ARP.
func probeLocalNetUnicast(ifIndex int, target netip.Addr, port int) error {
	if !target.Is4() {
		return unix.EINVAL
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	unix.CloseOnExec(fd)
	if err := unix.SetNonblock(fd, true); err != nil {
		return err
	}
	if ifIndex > 0 {
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_BOUND_IF, ifIndex); err != nil {
			return err
		}
	}
	return retryEINTR(func() error {
		return unix.Connect(fd, &unix.SockaddrInet4{Port: port, Addr: target.As4()})
	})
}

// probeLocalNetMDNS exercises both udp_connect and udp_output NECP Local Network enforcement with a
// non-blocking zero-byte datagram to link-local mDNS multicast (224.0.0.251:5353). Setting
// IP_MULTICAST_IFINDEX routes non-default interfaces (such as vmnet bridges), and setting
// IP_MULTICAST_TTL=0 with IP_MULTICAST_LOOP=0 discards the packet before NIC transmission so
// zero frames leave the host while still traversing NECP and avoiding ARP.
func probeLocalNetMDNS(ifIndex int, target netip.Addr, port int) error {
	if !target.Is4() {
		return unix.EINVAL
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	unix.CloseOnExec(fd)
	if err := unix.SetNonblock(fd, true); err != nil {
		return err
	}
	if ifIndex > 0 {
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_BOUND_IF, ifIndex); err != nil {
			return err
		}
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_MULTICAST_IFINDEX, ifIndex); err != nil {
			return err
		}
	}
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_MULTICAST_TTL, 0); err != nil {
		return err
	}
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_MULTICAST_LOOP, 0); err != nil {
		return err
	}
	if err := retryEINTR(func() error {
		return unix.Connect(fd, &unix.SockaddrInet4{Port: port, Addr: target.As4()})
	}); err != nil {
		return err
	}
	return retryEINTR(func() error {
		return unix.Send(fd, []byte{}, 0)
	})
}

func isSSHSession() bool {
	return os.Getenv("SSH_CONNECTION") != "" || os.Getenv("SSH_TTY") != "" || os.Getenv("SSH_CLIENT") != ""
}

func isRootProcess() bool {
	return os.Geteuid() == 0
}
