//go:build linux

package runtime

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/kido-sh/kido/internal/proto"
	"golang.org/x/sys/unix"
)

func fileAllocatedBytes(st os.FileInfo) int64 {
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && sys.Blocks > 0 {
		return sys.Blocks * 512
	}
	return st.Size()
}

func hardlinkOrClone(src, dst string) error {
	err := os.Link(src, dst)
	if err == nil {
		return nil
	}
	if errors.Is(err, unix.EXDEV) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EMLINK) {
		return cloneFile(src, dst)
	}
	return err
}

func forkDiskFromSnapshot(snap *Snapshot, snapDir, dstDir string) error {
	if snap.DiskFormat == "cow" {
		baseSrc := filepath.Join(snapDir, "base.img")
		cowSrc := filepath.Join(snapDir, "disk.cow")
		if err := requireRegularFile(baseSrc); err != nil {
			return err
		}
		if err := requireRegularFile(cowSrc); err != nil {
			return err
		}
		if err := hardlinkOrClone(baseSrc, filepath.Join(dstDir, "base.img")); err != nil {
			return err
		}
		return cloneFile(cowSrc, filepath.Join(dstDir, "disk.cow"))
	}
	src := filepath.Join(snapDir, "disk.img")
	if err := requireRegularFile(src); err != nil {
		return err
	}
	ok, err := tryReflink(src, filepath.Join(dstDir, "disk.img"))
	if err != nil {
		return err
	}
	if ok {
		return nil
	}
	// On ext4 without reflinks, hardlink the snapshot's immutable raw disk as base.img
	// and layer a zero-cost CoW overlay on top.
	basePath := filepath.Join(dstDir, "base.img")
	if err := os.Link(src, basePath); err == nil {
		st, serr := os.Lstat(basePath)
		if serr == nil && st.Mode().IsRegular() && st.Size() >= cowSectorSize {
			diskSize := (st.Size() / cowSectorSize) * cowSectorSize
			if cerr := createCowOverlay(filepath.Join(dstDir, "disk.cow"), diskSize); cerr == nil {
				return nil
			}
		}
		os.Remove(basePath)
	}
	return cloneFile(src, filepath.Join(dstDir, "disk.img"))
}

func kvmRestoreArgs(info *Info, restoreDir, mac string, agentPort int, pinCPUs []int, extraDisks []SnapshotDisk, cow bool) []string {
	args := []string{"--restore", restoreDir}
	if cow {
		args = append(args, "--disk-base", "base.img", "--disk", "disk.cow")
	} else {
		args = append(args, "--disk", "disk.img")
	}
	args = append(args,
		"--cpus", strconv.Itoa(info.CPUs),
		"--memory", strconv.Itoa(info.MemoryMB),
		"--console-log", "console.log",
		"--state-file", "vmm.state",
		"--control-sock", "control.sock",
	)
	if mac != "" {
		args = append(args, "--mac", mac)
	}
	if len(pinCPUs) > 0 {
		args = append(args, "--pin-cpus", FormatCPUList(pinCPUs))
	}
	if info.Network == NetworkNone {
		args = append(args, "--restrict")
	}
	args = append(args, "--forward", fmt.Sprintf("tcp:127.0.0.1:%d:%s:%d", agentPort, kvmGuestIP, proto.DefaultPort))
	for _, p := range info.Ports {
		args = append(args, "--forward", fmt.Sprintf("%s:%s:%d:%s:%d", p.Protocol, p.HostIP, p.HostPort, kvmGuestIP, p.GuestPort))
	}
	return append(args, extraDiskVMMArgs(extraDisks)...)
}

func (r *Runtime) kvmRestore(ctx context.Context, info *Info, snap *Snapshot, snapDir string) error {
	mode, err := KVMModeFromEnv()
	if err != nil {
		return err
	}
	if mode == KVMModeTCG {
		return errors.New("KIDO_ACCEL=tcg is not supported by the kvm backend; unset KIDO_ACCEL")
	}
	vmm := VMMPath()
	if vmm == "" {
		return errors.New("the kvm backend needs kido-vmm: install it next to kido or in ../libexec/kido, or set KIDO_VMM")
	}
	if _, err := probeDevKVM(); err != nil {
		return err
	}
	plan, err := SelectLinuxKVMAffinity()
	if err != nil {
		return err
	}
	if plan.MaxCPUs > kvmMaxCPUs {
		plan.MaxCPUs = kvmMaxCPUs
	}
	if _, err := resolvePlanCPUs(info.CPUs, plan); err != nil {
		return err
	}

	dir := r.dir(info.ID)
	srcRAM := filepath.Join(snapDir, "ram.bin")
	srcState := filepath.Join(snapDir, "state.bin")
	if err := requireRegularFile(srcRAM); err != nil {
		return fmt.Errorf("snapshot ram.bin: %w", err)
	}
	if err := requireRegularFile(srcState); err != nil {
		return fmt.Errorf("snapshot state.bin: %w", err)
	}
	if err := hardlinkOrClone(srcRAM, filepath.Join(dir, "ram.bin")); err != nil {
		return fmt.Errorf("link snapshot ram.bin: %w", err)
	}
	if err := hardlinkOrClone(srcState, filepath.Join(dir, "state.bin")); err != nil {
		return fmt.Errorf("link snapshot state.bin: %w", err)
	}

	agentPort, err := freePort("127.0.0.1", "tcp")
	if err != nil {
		return err
	}
	for _, f := range []string{"console.log", "vmm.log"} {
		if err := os.WriteFile(filepath.Join(dir, f), nil, 0o600); err != nil {
			return err
		}
	}
	vlog, err := os.OpenFile(filepath.Join(dir, "vmm.log"), os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer vlog.Close()

	cow := false
	if _, err := os.Lstat(filepath.Join(dir, "disk.cow")); err == nil {
		cow = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	args := kvmRestoreArgs(info, dir, snap.GuestMAC, agentPort, plan.PinCPUs, info.ExtraDisks, cow)
	cmd := exec.Command(vmm, args...)
	cmd.Dir = dir
	cmd.Stdout = vlog
	cmd.Stderr = vlog
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %s: %w", vmm, err)
	}
	exited := make(chan struct{})
	go func() {
		cmd.Wait()
		close(exited)
	}()

	info.PID = cmd.Process.Pid
	info.PIDStart = procStart(info.PID)
	info.AgentPort = agentPort
	info.GuestIP = kvmGuestIP
	info.GuestGW = kvmGatewayIP
	info.GuestMask = "255.255.255.0"
	info.GuestMAC = snap.GuestMAC
	info.StartedAt = time.Now().UTC()
	info.FinishedAt = time.Time{}
	info.ExitCode = nil
	info.Error = ""
	info.Stopping = false
	killChild := func() {
		cmd.Process.Kill()
		select {
		case <-exited:
		case <-time.After(5 * time.Second):
		}
		info.PID = 0
	}
	if err := os.WriteFile(filepath.Join(dir, "agent.port"), []byte(strconv.Itoa(agentPort)), 0o600); err != nil {
		killChild()
		return err
	}
	if err := r.save(info); err != nil {
		killChild()
		return err
	}

	err = r.waitAgentPinned(ctx, info.ID, agentPort, exited, forkReadyTimeout)
	if err == nil {
		os.Remove(filepath.Join(dir, "state.bin"))
		os.Remove(filepath.Join(dir, "ram.bin"))
		return nil
	}
	killChild()
	if ctx.Err() != nil {
		return fmt.Errorf("fork interrupted: %w", ctx.Err())
	}
	msg := err.Error()
	if t := tail(filepath.Join(dir, "console.log"), 20); t != "" {
		msg += "\nconsole.log (last lines):\n" + t
	}
	return vzFailure(vmm, dir, msg)
}
