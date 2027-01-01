//go:build darwin && arm64

package runtime

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/kido-sh/kido/internal/imageref"
	"github.com/kido-sh/kido/internal/mount"
	"github.com/kido-sh/kido/internal/proto"
	"golang.org/x/sys/unix"
)

func hvfSupported() error {
	v, err := unix.Sysctl("kern.osproductversion")
	if err != nil {
		return fmt.Errorf("check macOS version for hvf backend: %w", err)
	}
	return checkHVFMacOSVersion(v)
}

func (r *Runtime) hvfPrepareDisk(info *Info, backing string) (*Info, error) {
	cleanup := func() {
		if idRE.MatchString(info.ID) {
			os.RemoveAll(r.dir(info.ID))
			r.containerIndex().Delete(info.ID)
		}
	}
	handled, err := r.prepareCow3ContainerDisk(info, backing)
	if err != nil {
		cleanup()
		return nil, err
	}
	if handled {
		return info, nil
	}
	if info.DiskMode == DiskModeEphemeral {
		if err := requireRegularFile(backing); err != nil {
			cleanup()
			return nil, err
		}
		info.DiskBase = backing
		if err := r.save(info); err != nil {
			cleanup()
			return nil, err
		}
		return info, nil
	}
	if err := cloneFile(backing, r.file(info.ID, "disk.img")); err != nil {
		cleanup()
		return nil, err
	}
	return info, nil
}

func (r *Runtime) hvfBoot(ctx context.Context, info *Info) error {
	if err := hvfSupportedCheck(); err != nil {
		return err
	}
	if err := checkGuestPlatform(backendHVF, info.OS, info.Arch); err != nil {
		return fmt.Errorf("image %s: %w", info.Image, err)
	}
	ref, err := imageref.Parse(info.Image)
	if err != nil {
		return err
	}
	if !uuidRE.MatchString(info.RootUUID) {
		return fmt.Errorf("image %s: invalid root UUID %q", info.Image, info.RootUUID)
	}
	vmm := r.vmmPath
	if vmm == "" {
		vmm = HVFVMMPath()
	}
	if vmm == "" {
		return errors.New("the hvf backend needs kido-vmm-hvf: install it next to kido or in ../libexec/kido, set KIDO_VMM_HVF, or use KIDO_BACKEND=vz")
	}
	if info.CPUs < 1 || info.CPUs > kvmMaxCPUs {
		return fmt.Errorf("--cpus %d: hvf backend supports 1..%d", info.CPUs, kvmMaxCPUs)
	}
	authArgs, err := r.authBootArgs(info.ID)
	if err != nil {
		return err
	}
	agentPort, err := freePort("127.0.0.1", "tcp")
	if err != nil {
		return err
	}
	dir := r.dir(info.ID)
	for _, f := range []string{"agent.port", "vmm.state", "boot-args", "console.log.1", "control.sock", "ram.bin", "state.bin"} {
		os.Remove(filepath.Join(dir, f))
	}
	margs, _, err := mount.VZArgs(dir)
	if err != nil {
		return err
	}
	if info.Labels[BuildLabel] == "" {
		dev, err := devShares(os.Getenv("KIDO_DEV_VIRTIOFS"))
		if err != nil {
			return err
		}
		margs = append(margs, dev...)
	}
	extraDisks := parseExtraDiskArgs(dir, margs)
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

	bootArgs := guestBootArgs(info.OS, "ttyAMA0,115200", info.RootUUID, kvmGuestIP, kvmGatewayIP, kvmDNSIP, "", time.Now().Unix(), authArgs)
	if err := os.WriteFile(filepath.Join(dir, "boot-args"), []byte(bootArgs), 0o600); err != nil {
		return err
	}

	cow := false
	var cow3DiskArgs []string
	if info.DiskFormat == DiskFormatCow3 {
		var derr error
		cow3DiskArgs, derr = r.rustVMMCow3DiskArgs(info, dir)
		if derr != nil {
			os.Remove(filepath.Join(dir, "boot-args"))
			return derr
		}
	} else if _, err := os.Lstat(filepath.Join(dir, "disk.cow")); err == nil {
		cow = true
	} else if !errors.Is(err, os.ErrNotExist) {
		os.Remove(filepath.Join(dir, "boot-args"))
		return err
	}
	mac := kvmMAC(info.ID)
	args := rustVMMBootArgsWithDisk(info, ref.Dir(r.Home), mac, agentPort, nil, margs, cow, cow3DiskArgs, nil)
	args = appendCoreSchedShareArg(args, info.Isolation, r.findLiveTenantAnchorPID())
	readyR, readyW, err := os.Pipe()
	if err != nil {
		os.Remove(filepath.Join(dir, "boot-args"))
		return fmt.Errorf("ready pipe: %w", err)
	}
	closeReadyR := true
	defer func() {
		if closeReadyR {
			readyR.Close()
		}
	}()
	closeReadyW := true
	defer func() {
		if closeReadyW {
			readyW.Close()
		}
	}()
	args = append(args, "--ready-fd", "3")
	cmd := exec.Command(vmm, args...)
	cmd.Dir = dir
	cmd.Stdout = vlog
	cmd.Stderr = vlog
	cmd.ExtraFiles = []*os.File{readyW}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		os.Remove(filepath.Join(dir, "boot-args"))
		return fmt.Errorf("start %s: %w", vmm, err)
	}
	readyW.Close()
	closeReadyW = false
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
	info.GuestMAC = mac
	info.ExtraDisks = extraDisks
	info.StartedAt = time.Now().UTC()
	info.FinishedAt = time.Time{}
	info.ExitCode = nil
	info.Error = ""
	info.Stopping = false
	if err := os.WriteFile(filepath.Join(dir, "agent.port"), []byte(strconv.Itoa(agentPort)), 0o600); err != nil {
		os.Remove(filepath.Join(dir, "boot-args"))
		cmd.Process.Kill()
		return err
	}
	if err := r.save(info); err != nil {
		os.Remove(filepath.Join(dir, "boot-args"))
		cmd.Process.Kill()
		return err
	}

	closeReadyR = false
	err = r.waitAgentWithReady(ctx, info.ID, agentPort, readyR, exited)
	os.Remove(filepath.Join(dir, "boot-args"))
	if err == nil {
		if err = mount.Populate(ctx, dir, r.mountGuest(info.ID)); err == nil {
			return nil
		}
		cmd.Process.Kill()
		select {
		case <-exited:
		case <-time.After(5 * time.Second):
		}
		info.PID, info.FinishedAt, info.Error = 0, time.Now().UTC(), Sanitize(err.Error())
		r.save(info)
		return err
	}

	cmd.Process.Kill()
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
	}
	info.PID = 0
	info.FinishedAt = time.Now().UTC()
	info.Error = Sanitize(err.Error())
	r.save(info)
	if ctx.Err() != nil {
		return fmt.Errorf("boot interrupted: %w", ctx.Err())
	}
	msg := err.Error()
	if t := tail(filepath.Join(dir, "console.log"), 20); t != "" {
		msg += "\nconsole.log (last lines):\n" + t
	}
	return vzFailure(vmm, dir, msg)
}

func (r *Runtime) hvfRestore(ctx context.Context, info *Info, snap *Snapshot, snapDir string, opts ForkOptions) error {
	if err := hvfSupportedCheck(); err != nil {
		return err
	}
	if err := checkSnapshotPlatform(snap.Backend, snap.Arch); err != nil {
		return err
	}
	if err := checkSnapshotTarget(snap); err != nil {
		return err
	}
	vmm := r.vmmPath
	if vmm == "" {
		vmm = HVFVMMPath()
	}
	if vmm == "" {
		return errors.New("the hvf backend needs kido-vmm-hvf: install it next to kido or in ../libexec/kido, or set KIDO_VMM_HVF")
	}
	if info.CPUs < 1 || info.CPUs > kvmMaxCPUs {
		return fmt.Errorf("--cpus %d: hvf backend supports 1..%d", info.CPUs, kvmMaxCPUs)
	}

	dir := r.dir(info.ID)
	if err := requireRegularFile(filepath.Join(snapDir, "ram.bin")); err != nil {
		return fmt.Errorf("snapshot ram.bin: %w", err)
	}
	if err := requireRegularFile(filepath.Join(snapDir, "state.bin")); err != nil {
		return fmt.Errorf("snapshot state.bin: %w", err)
	}
	hasGPUCheckpoint, err := detectSnapshotGPUCheckpoint(snapDir)
	if err != nil {
		return err
	}
	if hasGPUCheckpoint {
		info.GPU = true
	}

	cow := false
	var cow3DiskArgs []string
	if info.DiskFormat == DiskFormatCow3 {
		var derr error
		cow3DiskArgs, derr = r.rustVMMCow3DiskArgs(info, dir)
		if derr != nil {
			return derr
		}
	} else if info.DiskMode != DiskModeEphemeral {
		if _, err := os.Lstat(filepath.Join(dir, "disk.cow")); err == nil {
			cow = true
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}

	forkMAC := kvmMAC(info.ID)
	tryDaemon := !opts.NoDaemon && !hasGPUCheckpoint

	for attempt := 0; attempt < vmmRestoreAttempts; attempt++ {
		if attempt > 0 {
			if err := sleepCtx(ctx, vmmRetryBaseDelay*time.Duration(attempt)); err != nil {
				return fmt.Errorf("fork interrupted: %w", err)
			}
		}

		agentPort, err := freePort("127.0.0.1", "tcp")
		if err != nil {
			return err
		}
		if err := resetRestoreAttemptDir(dir); err != nil {
			return err
		}

		forwards := make([]string, 0, 1+len(info.Ports))
		forwards = append(forwards, fmt.Sprintf("tcp:127.0.0.1:%d:%s:%d", agentPort, kvmGuestIP, proto.DefaultPort))
		for _, p := range info.Ports {
			forwards = append(forwards, fmt.Sprintf("%s:%s:%d:%s:%d", p.Protocol, p.HostIP, p.HostPort, kvmGuestIP, p.GuestPort))
		}

		var (
			pid      int
			pidStart int64
			readyCh  chan error
			exited   chan struct{}
			killFn   func()
		)

		// Mode B (Default): claim a pre-warmed one-shot empty HVF slot from kido-d.
		claimedViaDaemon := false
		triedDaemonThisAttempt := false
		if tryDaemon {
			triedDaemonThisAttempt = true
			var ramBudget, diskQuota int64
			var ramBudgetSet, diskQuotaSet bool
			if info.DiskFormat == DiskFormatCow3 {
				if info.DiskRAMBudget != "" {
					ramBudget, _ = ParseByteSize(info.DiskRAMBudget, DefaultDiskRAMBudgetBytes)
					ramBudgetSet = true
				}
				if info.DiskQuota != "" {
					diskQuota, _ = ParseByteSize(info.DiskQuota, DefaultDiskQuotaBytes)
					diskQuotaSet = true
				}
			} else {
				ramBudget, _ = ParseByteSize(info.DiskRAMBudget, DefaultDiskRAMBudgetBytes)
				diskQuota, _ = ParseByteSize(info.DiskQuota, DefaultDiskQuotaBytes)
				ramBudgetSet = info.DiskRAMBudget != ""
				diskQuotaSet = info.DiskQuota != ""
			}
			claimNetEgress := info.NetEgress
			if claimNetEgress == "" && info.Network != NetworkNone && !IsUnixNetwork(info.Network) && !isHardenedIsolation(r.enforcedMinIsolation()) {
				if envSpec := strings.TrimSpace(os.Getenv("KIDO_NET_EGRESS")); envSpec != "" {
					if _, eerr := NormalizeNetEgress(envSpec); eerr != nil {
						return eerr
					}
					claimNetEgress = envSpec
				}
			}
			claimIso := info.Isolation
			if !isHardenedIsolation(r.enforcedMinIsolation()) {
				if eIso := envIsolation(); eIso != "" {
					claimIso = maxIsolation(claimIso, eIso)
				}
			}
			claimCgroupLimits := opts.CgroupLimits
			if claimCgroupLimits == nil {
				defLimits := DefaultCgroupLimits(info.CPUs, info.MemoryMB)
				claimCgroupLimits = &defLimits
			}
			claimReq := SlotClaimRPC{
				Op:               "claim",
				TenantID:         r.tenantID,
				VMID:             info.ID,
				CgroupLimits:     claimCgroupLimits,
				SnapDir:          snapDir,
				WorkDir:          dir,
				CPUs:             info.CPUs,
				DiskMode:         info.DiskMode,
				DiskRAMBudget:    ramBudget,
				DiskRAMBudgetSet: ramBudgetSet,
				DiskQuota:        diskQuota,
				DiskQuotaSet:     diskQuotaSet,
				MAC:              forkMAC,
				Forwards:         forwards,
				Restrict:         info.Network == NetworkNone,
				NetUnix:          func() string { p, _ := UnixNetworkPath(info.Network); return p }(),
				NetEgress:        claimNetEgress,
				ConsoleLog:       "console.log",
				StateFile:        "vmm.state",
				ControlSock:      "control.sock",
				Hugepages:        info.Hugepages,
				Isolation:        claimIso,
				ExtraDisks:       info.ExtraDisks,
			}
			if info.DiskFormat == DiskFormatCow3 {
				if cerr := r.populateCow3SlotClaim(&claimReq, info, dir); cerr != nil {
					return cerr
				}
			} else if info.DiskMode == DiskModeEphemeral {
				claimReq.DiskBase = info.DiskBase
				claimReq.DiskLayers = info.DiskLayers
				_ = r.populateCow3SlotClaim(&claimReq, info, dir)
			} else if cow {
				claimReq.DiskBase = "base.img"
				claimReq.DiskPath = "disk.cow"
				claimReq.DiskLayers = info.DiskLayers
				_ = r.populateCow3SlotClaim(&claimReq, info, dir)
			} else {
				claimReq.DiskPath = "disk.img"
				_ = r.populateCow3SlotClaim(&claimReq, info, dir)
			}
			if resp, derr := r.claimSlotViaDaemon(ctx, claimReq); derr == nil {
				claimedViaDaemon = true
				pid = resp.PID
				pidStart = resp.PIDStart
				if pidStart == 0 {
					pidStart = procStart(pid)
				}
				readyCh = make(chan error, 1)
				readyCh <- nil
				exited = make(chan struct{})
				killFn = func() {
					if processAlive(pid, pidStart) {
						_ = syscall.Kill(pid, syscall.SIGKILL)
					}
					info.PID = 0
				}
			} else if ctx.Err() != nil {
				return fmt.Errorf("fork interrupted: %w", ctx.Err())
			} else if errors.Is(derr, context.Canceled) || errors.Is(derr, context.DeadlineExceeded) {
				return derr
			} else if errors.Is(derr, ErrStrictIsolationRequired) || errors.Is(derr, ErrTenantIsolationRequired) {
				return derr
			} else if isRetryableAgentBindErr(derr, agentPort) || isRetryablePreReadyErr(derr) {
				if attempt+1 < vmmRestoreAttempts {
					continue
				}
				freshPort, perr := freePort("127.0.0.1", "tcp")
				if perr != nil {
					return perr
				}
				agentPort = freshPort
			} else {
				tryDaemon = false
			}
		}

		// Mode A (--no-daemon or daemon fallback): direct kido-vmm-hvf --restore with --ready-fd (zero lsof!).
		if !claimedViaDaemon {
			if triedDaemonThisAttempt {
				if err := resetRestoreAttemptDir(dir); err != nil {
					return err
				}
			}
			vlog, err := os.OpenFile(filepath.Join(dir, "vmm.log"), os.O_WRONLY|os.O_APPEND, 0o600)
			if err != nil {
				return err
			}

			readyR, readyW, err := os.Pipe()
			if err != nil {
				vlog.Close()
				return fmt.Errorf("create readiness pipe: %w", err)
			}

			var gpuArgs []string
			if hasGPUCheckpoint {
				gpuArgs = appendHVFGPUArgs(nil, info)
			}
			args := rustVMMRestoreArgsWithDisk(info, snapDir, forkMAC, agentPort, nil, info.ExtraDisks, cow, cow3DiskArgs, gpuArgs, 3)
			args = appendCoreSchedShareArg(args, info.Isolation, r.findLiveTenantAnchorPID())
			cmd := exec.Command(vmm, args...)
			cmd.Dir = dir
			cmd.Stdout = vlog
			cmd.Stderr = vlog
			cmd.ExtraFiles = []*os.File{readyW}
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
			if err := cmd.Start(); err != nil {
				vlog.Close()
				readyR.Close()
				readyW.Close()
				return fmt.Errorf("start %s: %w", vmm, err)
			}
			vlog.Close()
			readyW.Close()

			exited = make(chan struct{})
			go func() {
				cmd.Wait()
				close(exited)
			}()
			readyCh = make(chan error, 1)
			go func() {
				readyCh <- waitReadyPipe(ctx, readyR, exited, forkReadyTimeout)
			}()

			pid = cmd.Process.Pid
			pidStart = procStart(pid)
			killFn = func() {
				cmd.Process.Kill()
				select {
				case <-exited:
				case <-time.After(5 * time.Second):
				}
				info.PID = 0
			}
		}

		info.PID = pid
		info.PIDStart = pidStart
		info.AgentPort = agentPort
		info.GuestIP = kvmGuestIP
		info.GuestGW = kvmGatewayIP
		info.GuestMask = "255.255.255.0"
		info.GuestMAC = forkMAC
		info.StartedAt = time.Now().UTC()
		info.FinishedAt = time.Time{}
		info.ExitCode = nil
		info.Error = ""
		info.Stopping = false

		if err := os.WriteFile(filepath.Join(dir, "agent.port"), []byte(strconv.Itoa(agentPort)), 0o600); err != nil {
			killFn()
			return err
		}
		if err := r.save(info); err != nil {
			killFn()
			return err
		}

		forkHostname := info.Name
		if opts.hostnameOverride != "" {
			forkHostname = opts.hostnameOverride
		}
		err = r.waitAgentForkUnique(ctx, info.ID, snapDir, agentPort, forkUniqueParams{
			Hostname: forkHostname,
			GuestIP:  info.GuestIP,
			GuestMAC: info.GuestMAC,
		}, readyCh, exited, forkReadyTimeout)
		if err == nil {
			return nil
		}
		killFn()
		if ctx.Err() != nil {
			return fmt.Errorf("fork interrupted: %w", ctx.Err())
		}
		var readyErr *vmmReadyErr
		if attempt+1 < vmmRestoreAttempts && errors.As(err, &readyErr) &&
			(isRetryableAgentBindErr(readyErr.err, agentPort) || isRetryablePreReadyErr(readyErr.err)) {
			continue
		}
		msg := err.Error()
		if t := tail(filepath.Join(dir, "console.log"), 20); t != "" {
			msg += "\nconsole.log (last lines):\n" + t
		}
		return vzFailure(vmm, dir, msg)
	}
	return errors.New("VMM restore exhausted retry attempts")
}

func detectSnapshotGPUCheckpoint(snapDir string) (bool, error) {
	kmstPath := filepath.Join(snapDir, "metal-state.kmst")
	if _, err := os.Lstat(kmstPath); err == nil {
		if err := requireRegularFile(kmstPath); err != nil {
			return false, fmt.Errorf("snapshot metal-state.kmst: %w", err)
		}
		if err := requireRegularFile(filepath.Join(snapDir, "metal-bar4.shm")); err != nil {
			return false, fmt.Errorf("snapshot metal-bar4.shm: %w", err)
		}
		return true, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("snapshot metal-state.kmst: %w", err)
	}
	return false, nil
}

func appendHVFGPUArgs(args []string, info *Info) []string {
	args = append(args, "--gpu")
	if info.GPUMemoryMB > 0 {
		args = append(args, "--gpu-memory", strconv.Itoa(info.GPUMemoryMB))
	}
	if info.GPUWorker != "" {
		w := info.GPUWorker
		if abs, err := filepath.Abs(w); err == nil {
			w = abs
		}
		args = append(args, "--gpu-worker", w)
	}
	if info.GPUTrace != "" {
		tracePath := info.GPUTrace
		if abs, err := filepath.Abs(tracePath); err == nil {
			tracePath = abs
		}
		args = append(args, "--gpu-trace", tracePath)
	}
	if info.GPUMode != "" {
		args = append(args, "--gpu-mode", info.GPUMode)
	}
	if info.GPUMinMetal != "" {
		args = append(args, "--gpu-min-metal", info.GPUMinMetal)
	}
	if info.GPUMaxMetal != "" {
		args = append(args, "--gpu-max-metal", info.GPUMaxMetal)
	}
	if info.GPUMinFamily != "" {
		args = append(args, "--gpu-min-family", info.GPUMinFamily)
	}
	if info.GPUMaxFamily != "" {
		args = append(args, "--gpu-max-family", info.GPUMaxFamily)
	}
	if info.GPUDrainTimeoutMs != nil {
		args = append(args, "--gpu-drain-timeout", strconv.FormatInt(*info.GPUDrainTimeoutMs, 10))
	}
	return args
}
