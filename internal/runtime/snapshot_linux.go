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
	"strings"
	"syscall"
	"time"

	"github.com/kido-sh/kido/internal/proto"
	"github.com/kido-sh/kido/internal/upgrade"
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

func forkDiskFromSnapshot(snap *Snapshot, snapDir, dstDir, isolation string) ([]string, error) {
	if snap.DiskFormat == "cow" {
		baseSrc := filepath.Join(snapDir, "base.img")
		cowSrc := filepath.Join(snapDir, "disk.cow")
		if err := requireRegularFile(baseSrc); err != nil {
			return nil, err
		}
		if err := requireRegularFile(cowSrc); err != nil {
			return nil, err
		}
		if err := hardlinkOrClone(baseSrc, filepath.Join(dstDir, "base.img")); err != nil {
			return nil, err
		}
		dstLayers, err := copySnapshotDiskLayers(snap.DiskLayers, snapDir, dstDir)
		if err != nil {
			return nil, err
		}
		// Prefer zero-copy reflink for the overlay; otherwise clone/copy.
		if err := cloneFile(cowSrc, filepath.Join(dstDir, "disk.cow")); err != nil {
			return nil, err
		}
		return dstLayers, nil
	}
	src := filepath.Join(snapDir, "disk.img")
	if err := requireRegularFile(src); err != nil {
		return nil, err
	}
	ok, err := tryReflink(src, filepath.Join(dstDir, "disk.img"))
	if err != nil {
		return nil, err
	}
	if ok {
		return nil, nil
	}
	// On ext4 without reflinks, hardlink the snapshot's immutable raw disk as base.img
	// and layer a KIDOCOW2 overlay referencing its SHA-256 on top.
	basePath := filepath.Join(dstDir, "base.img")
	if err := os.Link(src, basePath); err == nil {
		st, serr := os.Lstat(basePath)
		if serr == nil && st.Mode().IsRegular() && st.Size() >= cowSectorSize {
			diskSize := (st.Size() / cowSectorSize) * cowSectorSize
			if baseSHA, herr := sha256FileCached(basePath, !isHardenedIsolation(isolation)); herr == nil {
				if cerr := createCow2Overlay(filepath.Join(dstDir, "disk.cow"), diskSize, baseSHA); cerr == nil {
					return nil, nil
				}
			}
		}
		os.Remove(basePath)
	}
	return nil, cloneFile(src, filepath.Join(dstDir, "disk.img"))
}

func kvmRestoreArgs(info *Info, snapDir, mac string, agentPort int, pinCPUs []int, extraDisks []SnapshotDisk, cow bool, hasGPU bool, readyFD int) []string {
	var gpuArgs []string
	if hasGPU {
		gpuArgs = appendKVMGPUArgs(nil, info)
	}
	return rustVMMRestoreArgs(info, snapDir, mac, agentPort, pinCPUs, extraDisks, cow, gpuArgs, readyFD)
}

var probeDevKVMCheck = probeDevKVM

func (r *Runtime) kvmRestore(ctx context.Context, info *Info, snap *Snapshot, snapDir string, opts ForkOptions) error {
	if err := checkSnapshotPlatform(snap.Backend, snap.Arch); err != nil {
		return err
	}
	if err := checkSnapshotTarget(snap); err != nil {
		return err
	}
	mode, err := KVMModeFromEnv()
	if err != nil {
		return err
	}
	if mode == KVMModeTCG {
		return errors.New("KIDO_ACCEL=tcg is not supported by the kvm backend; unset KIDO_ACCEL")
	}
	vmm := r.vmmPath
	if vmm == "" {
		vmm = VMMPath()
	}
	if vmm == "" {
		return errors.New("the kvm backend needs kido-vmm: install it next to kido or in ../libexec/kido, or set KIDO_VMM")
	}
	if _, err := probeDevKVMCheck(); err != nil {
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
	// Verify snapshot files exist directly in immutable read-only snapDir (zero hot-path hardlink/unlink!).
	if err := requireRegularFile(filepath.Join(snapDir, "ram.bin")); err != nil {
		return fmt.Errorf("snapshot ram.bin: %w", err)
	}
	if err := requireRegularFile(filepath.Join(snapDir, "state.bin")); err != nil {
		return fmt.Errorf("snapshot state.bin: %w", err)
	}
	hasGPUCheckpoint := false
	if _, serr := os.Lstat(filepath.Join(snapDir, "metal-state.kmst")); serr == nil {
		if err := requireRegularFile(filepath.Join(snapDir, "metal-state.kmst")); err != nil {
			return fmt.Errorf("snapshot metal-state.kmst: %w", err)
		}
		if err := requireRegularFile(filepath.Join(snapDir, "metal-bar4.shm")); err != nil {
			return fmt.Errorf("snapshot metal-bar4.shm: %w", err)
		}
		hasGPUCheckpoint = true
		info.GPU = true
		if explicitMetalWorker(info) == "" && !hasMetalWorkerManifest() && VKWorkerPath() == "" && canAutoDownloadVKWorker() {
			if _, err := upgrade.EnsureVKWorker(ctx, upgrade.WorkerOptions{
				Version: Version,
				Log:     os.Stderr,
			}); err != nil {
				return fmt.Errorf("download kido-vk-worker %s: %w", Version, err)
			}
		}
	} else if !errors.Is(serr, os.ErrNotExist) {
		return fmt.Errorf("snapshot metal-state.kmst: %w", serr)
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

	snapsDir, err := r.ensureLandlockSnapshotsDir()
	if err != nil {
		return err
	}

	// Assign a fresh unique MAC address for this forked VM (recorded on Info & passed to VMM + OpForkInit).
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

		// Mode B (Default): claim a pre-warmed one-shot empty hardware slot from kido-d.
		// Live GPU checkpoints bypass the dormant slotpool and restore directly via Mode A.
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
				PinCPUs:          FormatCPUList(plan.PinCPUs),
				Hugepages:        info.Hugepages,
				Isolation:        claimIso,
				LandlockRW:       []string{snapsDir},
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
				// Slot already signaled "CLAIMED ok" after binding listeners and spawning vCPUs.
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

		// Mode A (--no-daemon or daemon fallback): direct cold-process kido-vmm --restore <ro_snapDir>.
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
				gpuArgs = appendKVMGPUArgs(nil, info)
			}
			args := rustVMMRestoreArgsWithDisk(info, snapDir, forkMAC, agentPort, plan.PinCPUs, info.ExtraDisks, cow, cow3DiskArgs, gpuArgs, 3)
			args = appendLandlockRWArgs(args, snapsDir)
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

		// Mandatory dual-layer Fork Uniqueness before marking Ready:
		// inject 64-byte CSPRNG entropy, fresh agent auth token, rotated host/agent keys, UTC time, and hostname.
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
