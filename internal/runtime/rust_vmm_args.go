package runtime

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"github.com/kido-sh/kido/internal/proto"
)

const (
	kvmGuestIP   = "10.0.2.15"
	kvmGatewayIP = "10.0.2.2"
	kvmDNSIP     = "10.0.2.3"
	kvmMaxCPUs   = 4096 // Parser sanity bound; VMM hardware probe enforces host ceiling
	vmmHVFComm   = "kido-vmm-hvf"
)

// HVFVMMPath locates kido-vmm-hvf via $KIDO_VMM_HVF, next to the kido binary,
// or in ../libexec/kido; returns "" when not installed.
func HVFVMMPath() string {
	if p := os.Getenv("KIDO_VMM_HVF"); p != "" {
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0 {
			return p
		}
		return ""
	}
	exe, _ := os.Executable()
	for _, p := range hvfVMMCandidates(exe) {
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0 {
			return p
		}
	}
	return ""
}

func hvfVMMCandidates(exe string) []string {
	var out []string
	if exe != "" {
		if real, err := filepath.EvalSymlinks(exe); err == nil {
			exe = real
		}
		dir := filepath.Dir(exe)
		out = append(out, filepath.Join(dir, vmmHVFComm), filepath.Join(dir, "..", "libexec", "kido", vmmHVFComm))
	}
	return out
}

func appendCoreSchedShareArg(args []string, isolation string, sharePID int) []string {
	if isolation == IsolationTenant && sharePID > 0 {
		args = append(args, "--core-sched-share-pid", strconv.Itoa(sharePID))
	}
	return args
}

func kvmMAC(id string) string {
	b, err := hex.DecodeString(id)
	if err != nil || len(b) < 3 {
		return "02:dc:72:00:00:01"
	}
	return fmt.Sprintf("02:dc:72:%02x:%02x:%02x", b[0], b[1], b[2])
}

func rustVMMBootArgs(info *Info, imgDir, mac string, agentPort int, pinCPUs []int, mountArgs []string, cow bool, extraGPUArgs []string) []string {
	return rustVMMBootArgsWithDisk(info, imgDir, mac, agentPort, pinCPUs, mountArgs, cow, nil, extraGPUArgs)
}

func rustVMMBootArgsWithDisk(info *Info, imgDir, mac string, agentPort int, pinCPUs []int, mountArgs []string, cow bool, cow3DiskArgs []string, extraGPUArgs []string) []string {
	args := []string{
		"--kernel", filepath.Join(imgDir, "kernel"),
		"--initrd", filepath.Join(imgDir, "initrd.cpio"),
	}
	if len(cow3DiskArgs) > 0 {
		args = append(args, cow3DiskArgs...)
	} else if info.DiskMode == DiskModeEphemeral {
		base := info.DiskBase
		if base == "" {
			base = filepath.Join(imgDir, "disk.img")
		}
		args = append(args, "--disk-mode", DiskModeEphemeral, "--disk-base", base)
		for _, layer := range info.DiskLayers {
			args = append(args, "--disk-layer", layer)
		}
		if info.DiskRAMBudget != "" {
			args = append(args, "--disk-ram-budget", info.DiskRAMBudget)
		}
		if info.DiskQuota != "" {
			args = append(args, "--disk-quota", info.DiskQuota)
		}
		args = appendCow3OptionArgs(args, info)
	} else if cow {
		args = append(args, "--disk-mode", DiskModePersistent, "--disk-base", "base.img", "--disk", "disk.cow")
		for _, layer := range info.DiskLayers {
			args = append(args, "--disk-layer", layer)
		}
		args = appendCow3OptionArgs(args, info)
	} else {
		args = append(args, "--disk", "disk.img")
		args = appendCow3OptionArgs(args, info)
	}
	if info.Isolation != "" && info.Isolation != IsolationStandard {
		args = append(args, "--isolation", info.Isolation)
	}
	args = append(args,
		"--cmdline-file", "boot-args",
		"--cpus", strconv.Itoa(info.CPUs),
		"--memory", strconv.Itoa(info.MemoryMB),
		"--mac", mac,
		"--console-log", "console.log",
		"--state-file", "vmm.state",
		"--control-sock", "control.sock",
	)
	if len(pinCPUs) > 0 {
		args = append(args, "--pin-cpus", FormatCPUList(pinCPUs))
	}
	if info.Network == NetworkNone {
		args = append(args, "--restrict")
	}
	if path, ok := UnixNetworkPath(info.Network); ok {
		args = append(args, "--net-unix", path)
	}
	if info.NetEgress != "" {
		args = append(args, "--net-egress", info.NetEgress)
	}
	args = append(args, extraGPUArgs...)
	args = append(args, "--forward", fmt.Sprintf("tcp:127.0.0.1:%d:%s:%d", agentPort, kvmGuestIP, proto.DefaultPort))
	for _, p := range info.Ports {
		args = append(args, "--forward", fmt.Sprintf("%s:%s:%d:%s:%d", p.Protocol, p.HostIP, p.HostPort, kvmGuestIP, p.GuestPort))
	}
	return append(args, mountArgs...)
}

func rustVMMRestoreArgs(info *Info, snapDir, mac string, agentPort int, pinCPUs []int, extraDisks []SnapshotDisk, cow bool, extraGPUArgs []string, readyFD int) []string {
	return rustVMMRestoreArgsWithDisk(info, snapDir, mac, agentPort, pinCPUs, extraDisks, cow, nil, extraGPUArgs, readyFD)
}

func rustVMMRestoreArgsWithDisk(info *Info, snapDir, mac string, agentPort int, pinCPUs []int, extraDisks []SnapshotDisk, cow bool, cow3DiskArgs []string, extraGPUArgs []string, readyFD int) []string {
	args := []string{"--restore", snapDir}
	if len(cow3DiskArgs) > 0 {
		args = append(args, cow3DiskArgs...)
	} else if info.DiskMode == DiskModeEphemeral {
		args = append(args, "--disk-mode", DiskModeEphemeral, "--disk-base", info.DiskBase)
		for _, layer := range info.DiskLayers {
			args = append(args, "--disk-layer", layer)
		}
		if info.DiskRAMBudget != "" {
			args = append(args, "--disk-ram-budget", info.DiskRAMBudget)
		}
		if info.DiskQuota != "" {
			args = append(args, "--disk-quota", info.DiskQuota)
		}
		args = appendCow3OptionArgs(args, info)
	} else if cow {
		args = append(args, "--disk-mode", DiskModePersistent, "--disk-base", "base.img", "--disk", "disk.cow")
		for _, layer := range info.DiskLayers {
			args = append(args, "--disk-layer", layer)
		}
		args = appendCow3OptionArgs(args, info)
	} else {
		args = append(args, "--disk", "disk.img")
		args = appendCow3OptionArgs(args, info)
	}
	args = append(args,
		"--cpus", strconv.Itoa(info.CPUs),
		"--memory", strconv.Itoa(info.MemoryMB),
		"--console-log", "console.log",
		"--state-file", "vmm.state",
		"--control-sock", "control.sock",
	)
	if readyFD >= 3 {
		args = append(args, "--ready-fd", strconv.Itoa(readyFD))
	}
	if mac != "" {
		args = append(args, "--mac", mac)
	}
	if len(pinCPUs) > 0 {
		args = append(args, "--pin-cpus", FormatCPUList(pinCPUs))
	}
	if info.Network == NetworkNone {
		args = append(args, "--restrict")
	}
	if path, ok := UnixNetworkPath(info.Network); ok {
		args = append(args, "--net-unix", path)
	}
	if info.NetEgress != "" {
		args = append(args, "--net-egress", info.NetEgress)
	}
	if info.Hugepages {
		args = append(args, "--hugepages")
	}
	if info.Isolation != "" && info.Isolation != IsolationStandard {
		args = append(args, "--isolation", info.Isolation)
	}
	args = append(args, extraGPUArgs...)
	args = append(args, "--forward", fmt.Sprintf("tcp:127.0.0.1:%d:%s:%d", agentPort, kvmGuestIP, proto.DefaultPort))
	for _, p := range info.Ports {
		args = append(args, "--forward", fmt.Sprintf("%s:%s:%d:%s:%d", p.Protocol, p.HostIP, p.HostPort, kvmGuestIP, p.GuestPort))
	}
	return append(args, extraDiskVMMArgs(extraDisks)...)
}
