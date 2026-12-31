package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/kido-sh/kido/internal/setup"
)

func TestCheckUnpackedQEMU(t *testing.T) {
	home := t.TempDir()
	if r := checkUnpackedQEMU(home); r != nil {
		t.Fatalf("no qemu dir: got %+v", r)
	}
	bin := filepath.Join(setup.QEMUDir(home), setup.PinnedQEMU.Version, "bin")
	if err := os.MkdirAll(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "qemu-system-aarch64"), []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	r := checkUnpackedQEMU(home)
	if len(r) == 0 || r[0].status != checkFail || !strings.Contains(r[0].detail, "is unpacked in") ||
		strings.Contains(r[0].fix, "run `KIDO_BACKEND=qemu kido setup` (installs") {
		t.Fatalf("got %+v", r)
	}
}

func TestSelectLocalNetTargets(t *testing.T) {
	lanFlags := net.FlagUp | net.FlagBroadcast | net.FlagMulticast | net.FlagRunning

	tests := []struct {
		name      string
		ifaces    []localNetInterface
		defRoute  localNetRoute
		wantNames []string
		wantLocal string
		wantPeer  string
	}{
		{
			name: "filters loopback, down, point-to-point, and public-only interfaces",
			ifaces: []localNetInterface{
				{
					Index: 1,
					Name:  "lo0",
					Flags: net.FlagUp | net.FlagLoopback | net.FlagRunning,
					Addrs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")},
				},
				{
					Index: 2,
					Name:  "en0",
					Flags: net.FlagBroadcast | net.FlagMulticast, // down
					Addrs: []netip.Prefix{netip.MustParsePrefix("192.168.64.5/24")},
				},
				{
					Index: 3,
					Name:  "utun0",
					Flags: net.FlagUp | net.FlagPointToPoint | net.FlagMulticast | net.FlagRunning,
					Addrs: []netip.Prefix{netip.MustParsePrefix("10.0.2.2/24")},
				},
				{
					Index: 4,
					Name:  "en1",
					Flags: lanFlags,
					Addrs: []netip.Prefix{netip.MustParsePrefix("192.0.2.10/24")}, // RFC 5737 public
				},
				{
					Index: 5,
					Name:  "en2",
					Flags: lanFlags,
					Addrs: []netip.Prefix{netip.MustParsePrefix("198.51.100.20/24")}, // RFC 5737 public
				},
			},
			wantNames: nil,
		},
		{
			name: "prefers default-route RFC 1918 interface over link-local and secondary private",
			ifaces: []localNetInterface{
				{
					Index: 4,
					Name:  "en11",
					Flags: lanFlags,
					Addrs: []netip.Prefix{netip.MustParsePrefix("169.254.10.20/16")},
				},
				{
					Index: 6,
					Name:  "bridge100",
					Flags: lanFlags,
					Addrs: []netip.Prefix{netip.MustParsePrefix("192.168.64.1/24")},
				},
				{
					Index: 8,
					Name:  "en0",
					Flags: lanFlags,
					Addrs: []netip.Prefix{
						netip.MustParsePrefix("203.0.113.5/24"),
						netip.MustParsePrefix("10.0.2.3/24"),
					},
				},
			},
			defRoute: localNetRoute{
				Interface: "en0",
				Gateway:   netip.MustParseAddr("10.0.2.2"),
			},
			wantNames: []string{"en0", "bridge100", "en11"},
			wantLocal: "10.0.2.3/24",
			wantPeer:  "10.0.2.2",
		},
		{
			name: "falls back to private LAN when default route points at VPN tunnel",
			ifaces: []localNetInterface{
				{
					Index: 2,
					Name:  "utun3",
					Flags: net.FlagUp | net.FlagPointToPoint | net.FlagRunning,
					Addrs: []netip.Prefix{netip.MustParsePrefix("10.0.1.10/24")},
				},
				{
					Index: 5,
					Name:  "en0",
					Flags: lanFlags,
					Addrs: []netip.Prefix{netip.MustParsePrefix("192.168.64.1/24")},
				},
			},
			defRoute:  localNetRoute{Interface: "utun3"},
			wantNames: []string{"en0"},
			wantLocal: "192.168.64.1/24",
			wantPeer:  "192.168.64.2",
		},
		{
			name: "falls back to link-local when no RFC 1918 interface exists",
			ifaces: []localNetInterface{
				{
					Index: 9,
					Name:  "en4",
					Flags: lanFlags,
					Addrs: []netip.Prefix{netip.MustParsePrefix("169.254.42.10/16")},
				},
			},
			wantNames: []string{"en4"},
			wantLocal: "169.254.42.10/16",
			wantPeer:  "169.254.42.11",
		},
		{
			name: "uses default gateway as peer for /32 host prefix on default interface",
			ifaces: []localNetInterface{
				{
					Index: 7,
					Name:  "en0",
					Flags: lanFlags,
					Addrs: []netip.Prefix{netip.MustParsePrefix("192.168.64.10/32")},
				},
			},
			defRoute: localNetRoute{
				Interface: "en0",
				Gateway:   netip.MustParseAddr("192.168.64.1"),
			},
			wantNames: []string{"en0"},
			wantLocal: "192.168.64.10/32",
			wantPeer:  "192.168.64.1",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := selectLocalNetTargets(tc.ifaces, tc.defRoute)
			var gotNames []string
			for _, g := range got {
				gotNames = append(gotNames, g.IfaceName)
			}
			if strings.Join(gotNames, ",") != strings.Join(tc.wantNames, ",") {
				t.Fatalf("targets = %v, want %v", gotNames, tc.wantNames)
			}
			if len(got) == 0 {
				return
			}
			if got[0].Local.String() != tc.wantLocal {
				t.Errorf("first local = %s, want %s", got[0].Local, tc.wantLocal)
			}
			if got[0].Peer.String() != tc.wantPeer {
				t.Errorf("first peer = %s, want %s", got[0].Peer, tc.wantPeer)
			}
		})
	}
}

func TestSubnetPeerIP(t *testing.T) {
	tests := []struct {
		prefix string
		want   string
		ok     bool
	}{
		{"192.168.64.1/24", "192.168.64.2", true},
		{"192.168.64.254/24", "192.168.64.253", true},
		{"192.168.64.7/24", "192.168.64.6", true},
		{"192.168.64.1/30", "192.168.64.2", true},
		{"192.168.64.2/30", "192.168.64.1", true},
		{"172.16.0.0/31", "172.16.0.1", true},
		{"172.16.0.1/31", "172.16.0.0", true},
		{"192.168.64.5/32", "", false},
	}
	for _, tc := range tests {
		got, ok := subnetPeerIP(netip.MustParsePrefix(tc.prefix))
		if ok != tc.ok {
			t.Errorf("subnetPeerIP(%s) ok = %v, want %v", tc.prefix, ok, tc.ok)
			continue
		}
		if ok && got.String() != tc.want {
			t.Errorf("subnetPeerIP(%s) = %s, want %s", tc.prefix, got, tc.want)
		}
	}
}

func TestParseDarwinDefaultRoute(t *testing.T) {
	out := "   route to: default\n" +
		"destination: default\n" +
		"       mask: default\n" +
		"    gateway: 192.168.64.1\n" +
		"  interface: en0\n" +
		"      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>\n"
	got := parseDarwinDefaultRoute(out)
	if got.Interface != "en0" || got.Gateway != netip.MustParseAddr("192.168.64.1") {
		t.Fatalf("parseDarwinDefaultRoute = %+v", got)
	}

	linkOut := "    gateway: link#12\n  interface: utun0\n"
	gotLink := parseDarwinDefaultRoute(linkOut)
	if gotLink.Interface != "utun0" || gotLink.Gateway.IsValid() {
		t.Fatalf("link gateway parse = %+v", gotLink)
	}
}

func TestRetryEINTR(t *testing.T) {
	calls := 0
	err := retryEINTR(func() error {
		calls++
		if calls < 3 {
			return unix.EINTR
		}
		return nil
	})
	if err != nil || calls != 3 {
		t.Fatalf("retryEINTR nil case: err=%v calls=%d, want nil, 3", err, calls)
	}

	calls = 0
	err = retryEINTR(func() error {
		calls++
		if calls == 1 {
			return unix.EINTR
		}
		return unix.EHOSTUNREACH
	})
	if !errors.Is(err, unix.EHOSTUNREACH) || calls != 2 {
		t.Fatalf("retryEINTR error case: err=%v calls=%d, want EHOSTUNREACH, 2", err, calls)
	}
}

func TestEvaluateLocalNetwork(t *testing.T) {
	lanFlags := net.FlagUp | net.FlagBroadcast | net.FlagMulticast | net.FlagRunning
	noMulticastFlags := net.FlagUp | net.FlagBroadcast | net.FlagRunning
	singleLAN := []localNetInterface{
		{
			Index: 8,
			Name:  "en0",
			Flags: lanFlags,
			Addrs: []netip.Prefix{netip.MustParsePrefix("192.168.64.10/24")},
		},
	}

	tests := []struct {
		name           string
		prober         localNetProber
		wantStatus     checkStatus
		wantDetailSubs []string
		wantFixSubs    []string
	}{
		{
			name: "passes on active LAN interface",
			prober: localNetProber{
				interfaces:   func() ([]localNetInterface, error) { return singleLAN, nil },
				defaultRoute: func(context.Context) localNetRoute { return localNetRoute{Interface: "en0"} },
				probeUnicast: func(int, netip.Addr, int) error { return nil },
				probeMDNS:    func(int, netip.Addr, int) error { return nil },
				isSSH:        func() bool { return false },
				isRoot:       func() bool { return false },
			},
			wantStatus:     checkPass,
			wantDetailSubs: []string{"reachable on en0 (192.168.64.10/24)"},
		},
		{
			name: "passes and notes SSH shell scope",
			prober: localNetProber{
				interfaces:   func() ([]localNetInterface, error) { return singleLAN, nil },
				defaultRoute: func(context.Context) localNetRoute { return localNetRoute{Interface: "en0"} },
				probeUnicast: func(int, netip.Addr, int) error { return nil },
				probeMDNS:    func(int, netip.Addr, int) error { return nil },
				isSSH:        func() bool { return true },
				isRoot:       func() bool { return false },
			},
			wantStatus:     checkPass,
			wantDetailSubs: []string{"reachable on en0 (192.168.64.10/24, SSH session; reflects this shell, not a separate LaunchAgent kido-d)"},
		},
		{
			name: "passes and notes root shell scope",
			prober: localNetProber{
				interfaces:   func() ([]localNetInterface, error) { return singleLAN, nil },
				defaultRoute: func(context.Context) localNetRoute { return localNetRoute{Interface: "en0"} },
				probeUnicast: func(int, netip.Addr, int) error { return nil },
				probeMDNS:    func(int, netip.Addr, int) error { return nil },
				isSSH:        func() bool { return false },
				isRoot:       func() bool { return true },
			},
			wantStatus:     checkPass,
			wantDetailSubs: []string{"reachable on en0 (192.168.64.10/24, root; reflects this shell, not a separate LaunchAgent kido-d)"},
		},
		{
			name: "warns on unicast EHOSTUNREACH with qualified cause and fix",
			prober: localNetProber{
				interfaces:   func() ([]localNetInterface, error) { return singleLAN, nil },
				defaultRoute: func(context.Context) localNetRoute { return localNetRoute{Interface: "en0"} },
				probeUnicast: func(int, netip.Addr, int) error { return fmt.Errorf("connect: %w", unix.EHOSTUNREACH) },
				probeMDNS:    func(int, netip.Addr, int) error { return nil },
				isSSH:        func() bool { return false },
				isRoot:       func() bool { return false },
			},
			wantStatus:     checkWarn,
			wantDetailSubs: []string{"blocked on en0 (192.168.64.10/24)", "likely macOS Local Network privacy, firewall, or VPN rule"},
			wantFixSubs:    []string{"System Settings > Privacy & Security > Local Network", "terminal app", "kido / kido-d", "toggle the switch off and back on", "CDHash", "VPN or pf firewall"},
		},
		{
			name: "warns on multicast EPERM when unicast passes",
			prober: localNetProber{
				interfaces:   func() ([]localNetInterface, error) { return singleLAN, nil },
				defaultRoute: func(context.Context) localNetRoute { return localNetRoute{Interface: "en0"} },
				probeUnicast: func(int, netip.Addr, int) error { return nil },
				probeMDNS:    func(int, netip.Addr, int) error { return unix.EPERM },
				isSSH:        func() bool { return false },
				isRoot:       func() bool { return false },
			},
			wantStatus:     checkWarn,
			wantDetailSubs: []string{"blocked on en0 (192.168.64.10/24)", "operation not permitted", "likely macOS Local Network privacy, firewall, or VPN rule"},
			wantFixSubs:    []string{"System Settings > Privacy & Security > Local Network", "toggle the switch off and back on", "CDHash", "VPN or pf firewall"},
		},
		{
			name: "warns on EACCES in SSH session with SSH and firewall guidance",
			prober: localNetProber{
				interfaces:   func() ([]localNetInterface, error) { return singleLAN, nil },
				defaultRoute: func(context.Context) localNetRoute { return localNetRoute{Interface: "en0"} },
				probeUnicast: func(int, netip.Addr, int) error { return unix.EACCES },
				probeMDNS:    func(int, netip.Addr, int) error { return nil },
				isSSH:        func() bool { return true },
				isRoot:       func() bool { return false },
			},
			wantStatus:     checkWarn,
			wantDetailSubs: []string{"blocked on en0 (192.168.64.10/24)", "likely macOS Local Network privacy, firewall, or VPN rule; SSH session"},
			wantFixSubs:    []string{"SSH server", "System Settings > Privacy & Security > Local Network", "CDHash", "VPN or pf firewall"},
		},
		{
			name: "warns inconclusive when single candidate unicast passes but mDNS is ENETUNREACH",
			prober: localNetProber{
				interfaces:   func() ([]localNetInterface, error) { return singleLAN, nil },
				defaultRoute: func(context.Context) localNetRoute { return localNetRoute{Interface: "en0"} },
				probeUnicast: func(int, netip.Addr, int) error { return nil },
				probeMDNS:    func(int, netip.Addr, int) error { return unix.ENETUNREACH },
				isSSH:        func() bool { return false },
				isRoot:       func() bool { return false },
			},
			wantStatus:     checkWarn,
			wantDetailSubs: []string{"inconclusive on en0 (192.168.64.10/24)", "unicast connect succeeded", "multicast output probe unrouted"},
			wantFixSubs:    []string{"System Settings > Privacy & Security > Local Network", "VPN or pf firewall"},
		},
		{
			name: "warns inconclusive when single candidate does not support multicast",
			prober: localNetProber{
				interfaces: func() ([]localNetInterface, error) {
					return []localNetInterface{
						{
							Index: 8,
							Name:  "en0",
							Flags: noMulticastFlags,
							Addrs: []netip.Prefix{netip.MustParsePrefix("192.168.64.10/24")},
						},
					}, nil
				},
				defaultRoute: func(context.Context) localNetRoute { return localNetRoute{Interface: "en0"} },
				probeUnicast: func(int, netip.Addr, int) error { return nil },
				probeMDNS: func(int, netip.Addr, int) error {
					t.Fatal("probeMDNS should not run when FlagMulticast is unset")
					return nil
				},
			},
			wantStatus:     checkWarn,
			wantDetailSubs: []string{"inconclusive on en0 (192.168.64.10/24)", "does not support multicast output probe"},
			wantFixSubs:    []string{"System Settings > Privacy & Security > Local Network"},
		},
		{
			name: "continues past unicast-only candidate when mDNS is ENETUNREACH and passes on second candidate",
			prober: localNetProber{
				interfaces: func() ([]localNetInterface, error) {
					return []localNetInterface{
						{
							Index: 5,
							Name:  "en5",
							Flags: lanFlags,
							Addrs: []netip.Prefix{netip.MustParsePrefix("192.168.64.2/24")},
						},
						{
							Index: 8,
							Name:  "en0",
							Flags: lanFlags,
							Addrs: []netip.Prefix{netip.MustParsePrefix("172.16.0.9/24")},
						},
					}, nil
				},
				defaultRoute: func(context.Context) localNetRoute { return localNetRoute{Interface: "en5"} },
				probeUnicast: func(int, netip.Addr, int) error { return nil },
				probeMDNS: func(ifIndex int, _ netip.Addr, _ int) error {
					if ifIndex == 5 {
						return unix.ENETUNREACH
					}
					return nil
				},
			},
			wantStatus:     checkPass,
			wantDetailSubs: []string{"reachable on en0 (172.16.0.9/24)"},
		},
		{
			name: "continues past unicast-only candidate and warns if second candidate is blocked",
			prober: localNetProber{
				interfaces: func() ([]localNetInterface, error) {
					return []localNetInterface{
						{
							Index: 5,
							Name:  "en5",
							Flags: lanFlags,
							Addrs: []netip.Prefix{netip.MustParsePrefix("192.168.64.2/24")},
						},
						{
							Index: 8,
							Name:  "en0",
							Flags: lanFlags,
							Addrs: []netip.Prefix{netip.MustParsePrefix("172.16.0.9/24")},
						},
					}, nil
				},
				defaultRoute: func(context.Context) localNetRoute { return localNetRoute{Interface: "en5"} },
				probeUnicast: func(int, netip.Addr, int) error { return nil },
				probeMDNS: func(ifIndex int, _ netip.Addr, _ int) error {
					if ifIndex == 5 {
						return unix.ENETUNREACH
					}
					return unix.EHOSTUNREACH
				},
			},
			wantStatus:     checkWarn,
			wantDetailSubs: []string{"blocked on en0 (172.16.0.9/24)", "likely macOS Local Network privacy, firewall, or VPN rule"},
			wantFixSubs:    []string{"System Settings > Privacy & Security > Local Network", "CDHash"},
		},
		{
			name: "passes calmly when no private or link-local IPv4 interface exists",
			prober: localNetProber{
				interfaces: func() ([]localNetInterface, error) {
					return []localNetInterface{
						{
							Index: 1,
							Name:  "lo0",
							Flags: net.FlagUp | net.FlagLoopback | net.FlagRunning,
							Addrs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")},
						},
						{
							Index: 2,
							Name:  "en0",
							Flags: lanFlags,
							Addrs: []netip.Prefix{netip.MustParsePrefix("192.0.2.55/24")},
						},
					}, nil
				},
				defaultRoute: func(context.Context) localNetRoute {
					t.Fatal("defaultRoute should not run when no private or link-local IPv4 interface exists")
					return localNetRoute{}
				},
				probeUnicast: func(int, netip.Addr, int) error {
					t.Fatal("probeUnicast should not run when no private or link-local IPv4 interface exists")
					return nil
				},
				probeMDNS: func(int, netip.Addr, int) error {
					t.Fatal("probeMDNS should not run when no private or link-local IPv4 interface exists")
					return nil
				},
			},
			wantStatus:     checkPass,
			wantDetailSubs: []string{"no private or link-local IPv4 interface to probe"},
		},
		{
			name: "skips vanished interface (ENXIO) and passes on next candidate",
			prober: localNetProber{
				interfaces: func() ([]localNetInterface, error) {
					return []localNetInterface{
						{
							Index: 5,
							Name:  "en5",
							Flags: lanFlags,
							Addrs: []netip.Prefix{netip.MustParsePrefix("192.168.64.2/24")},
						},
						{
							Index: 8,
							Name:  "en0",
							Flags: lanFlags,
							Addrs: []netip.Prefix{netip.MustParsePrefix("172.16.0.9/24")},
						},
					}, nil
				},
				defaultRoute: func(context.Context) localNetRoute { return localNetRoute{} },
				probeUnicast: func(ifIndex int, _ netip.Addr, _ int) error {
					if ifIndex == 5 {
						return unix.ENXIO
					}
					return nil
				},
				probeMDNS: func(ifIndex int, _ netip.Addr, _ int) error {
					if ifIndex == 5 {
						return unix.ENXIO
					}
					return nil
				},
			},
			wantStatus:     checkPass,
			wantDetailSubs: []string{"reachable on en0 (172.16.0.9/24)"},
		},
		{
			name: "skips unrouted first candidate and passes on second candidate",
			prober: localNetProber{
				interfaces: func() ([]localNetInterface, error) {
					return []localNetInterface{
						{
							Index: 5,
							Name:  "en5",
							Flags: lanFlags,
							Addrs: []netip.Prefix{netip.MustParsePrefix("192.168.64.2/24")},
						},
						{
							Index: 8,
							Name:  "en0",
							Flags: lanFlags,
							Addrs: []netip.Prefix{netip.MustParsePrefix("172.16.0.9/24")},
						},
					}, nil
				},
				defaultRoute: func(context.Context) localNetRoute { return localNetRoute{} },
				probeUnicast: func(ifIndex int, _ netip.Addr, _ int) error {
					if ifIndex == 5 {
						return unix.ENETUNREACH
					}
					return nil
				},
				probeMDNS: func(ifIndex int, _ netip.Addr, _ int) error {
					if ifIndex == 5 {
						return unix.ENETUNREACH
					}
					return nil
				},
			},
			wantStatus:     checkPass,
			wantDetailSubs: []string{"reachable on en0 (172.16.0.9/24)"},
		},
		{
			name: "passes calmly when all candidates are unrouted",
			prober: localNetProber{
				interfaces:   func() ([]localNetInterface, error) { return singleLAN, nil },
				defaultRoute: func(context.Context) localNetRoute { return localNetRoute{} },
				probeUnicast: func(int, netip.Addr, int) error { return unix.ENETUNREACH },
				probeMDNS:    func(int, netip.Addr, int) error { return unix.ENETDOWN },
			},
			wantStatus:     checkPass,
			wantDetailSubs: []string{"no routed private or link-local IPv4 interface to probe"},
		},
		{
			name: "warns without TCC blame on interface enumeration failure",
			prober: localNetProber{
				interfaces: func() ([]localNetInterface, error) { return nil, errors.New("boom") },
			},
			wantStatus:     checkWarn,
			wantDetailSubs: []string{"could not inspect network interfaces: boom"},
		},
		{
			name: "warns without TCC blame on unexpected socket error",
			prober: localNetProber{
				interfaces:   func() ([]localNetInterface, error) { return singleLAN, nil },
				defaultRoute: func(context.Context) localNetRoute { return localNetRoute{} },
				probeUnicast: func(int, netip.Addr, int) error { return unix.EINVAL },
				probeMDNS:    func(int, netip.Addr, int) error { return nil },
			},
			wantStatus:     checkWarn,
			wantDetailSubs: []string{"probe on en0 (192.168.64.10/24) failed"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := evaluateLocalNetwork(context.Background(), tc.prober)
			if r.name != localNetCheckName {
				t.Errorf("name = %q, want %q", r.name, localNetCheckName)
			}
			if r.status != tc.wantStatus {
				t.Fatalf("status = %v (detail=%q fix=%q), want %v", r.status, r.detail, r.fix, tc.wantStatus)
			}
			for _, sub := range tc.wantDetailSubs {
				if !strings.Contains(r.detail, sub) {
					t.Errorf("detail %q missing %q", r.detail, sub)
				}
			}
			if len(tc.wantFixSubs) == 0 && r.fix != "" {
				t.Errorf("unexpected fix %q", r.fix)
			}
			for _, sub := range tc.wantFixSubs {
				if !strings.Contains(r.fix, sub) {
					t.Errorf("fix %q missing %q", r.fix, sub)
				}
			}
		})
	}
}

func TestEvaluateLocalNetworkProbeArguments(t *testing.T) {
	lanFlags := net.FlagUp | net.FlagBroadcast | net.FlagMulticast | net.FlagRunning
	var gotUniIf, gotUniPort int
	var gotUniAddr netip.Addr
	var gotMDNSIf, gotMDNSPort int
	var gotMDNSAddr netip.Addr

	r := evaluateLocalNetwork(context.Background(), localNetProber{
		interfaces: func() ([]localNetInterface, error) {
			return []localNetInterface{
				{
					Index: 12,
					Name:  "en0",
					Flags: lanFlags,
					Addrs: []netip.Prefix{netip.MustParsePrefix("192.168.64.1/24")},
				},
			}, nil
		},
		defaultRoute: func(context.Context) localNetRoute { return localNetRoute{Interface: "en0"} },
		probeUnicast: func(ifIndex int, target netip.Addr, port int) error {
			gotUniIf, gotUniAddr, gotUniPort = ifIndex, target, port
			return nil
		},
		probeMDNS: func(ifIndex int, target netip.Addr, port int) error {
			gotMDNSIf, gotMDNSAddr, gotMDNSPort = ifIndex, target, port
			return nil
		},
	})
	if r.status != checkPass {
		t.Fatalf("got %+v, want PASS", r)
	}
	if gotUniIf != 12 || gotUniAddr != netip.MustParseAddr("192.168.64.2") || gotUniPort != localNetDiscardPort {
		t.Errorf("unicast args = (%d, %v, %d), want (12, 192.168.64.2, %d)", gotUniIf, gotUniAddr, gotUniPort, localNetDiscardPort)
	}
	if gotMDNSIf != 12 || gotMDNSAddr != localNetMDNSAddr || gotMDNSPort != localNetMDNSPort {
		t.Errorf("mdns args = (%d, %v, %d), want (12, %v, %d)", gotMDNSIf, gotMDNSAddr, gotMDNSPort, localNetMDNSAddr, localNetMDNSPort)
	}
}

func TestDarwinDefaultRouteCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if got := darwinDefaultRoute(ctx); got != (localNetRoute{}) {
		t.Fatalf("darwinDefaultRoute(canceled) = %+v, want empty route", got)
	}

	lanFlags := net.FlagUp | net.FlagBroadcast | net.FlagMulticast | net.FlagRunning
	sawCanceled := false
	r := evaluateLocalNetwork(ctx, localNetProber{
		interfaces: func() ([]localNetInterface, error) {
			return []localNetInterface{
				{
					Index: 5,
					Name:  "en0",
					Flags: lanFlags,
					Addrs: []netip.Prefix{netip.MustParsePrefix("192.168.64.10/24")},
				},
			}, nil
		},
		defaultRoute: func(c context.Context) localNetRoute {
			sawCanceled = errors.Is(c.Err(), context.Canceled)
			return darwinDefaultRoute(c)
		},
		probeUnicast: func(int, netip.Addr, int) error { return nil },
		probeMDNS:    func(int, netip.Addr, int) error { return nil },
	})
	if !sawCanceled {
		t.Fatal("defaultRoute did not receive canceled context")
	}
	if r.status != checkPass || !strings.Contains(r.detail, "reachable on en0 (192.168.64.10/24)") {
		t.Fatalf("evaluateLocalNetwork(canceled) = %+v, want PASS on en0", r)
	}
}

func TestCheckLocalNetworkLive(t *testing.T) {
	r := checkLocalNetwork(context.Background())
	if r.name != localNetCheckName {
		t.Errorf("name = %q, want %q", r.name, localNetCheckName)
	}
	if r.status == checkFail {
		t.Fatalf("checkLocalNetwork must never fail: got %+v", r)
	}
	if r.detail == "" {
		t.Fatal("checkLocalNetwork returned empty detail")
	}
}
