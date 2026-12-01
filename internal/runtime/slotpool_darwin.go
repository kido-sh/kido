//go:build darwin

package runtime

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func openDirNoFollowRO(path string) (int, unix.Stat_t, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, unix.Stat_t{}, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return -1, unix.Stat_t{}, err
	}
	return fd, st, nil
}

func openAtNoFollowRO(dirfd int, name string) (int, unix.Stat_t, error) {
	fd, err := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, unix.Stat_t{}, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return -1, unix.Stat_t{}, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fd)
		return -1, unix.Stat_t{}, fmt.Errorf("%s is not a regular file", name)
	}
	return fd, st, nil
}

func fstatAtNoFollow(dirfd int, name string) (unix.Stat_t, error) {
	var st unix.Stat_t
	err := unix.Fstatat(dirfd, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	return st, err
}

func statMtimeNano(st unix.Stat_t) int64 {
	return st.Mtim.Nano()
}

func checkPeerUID(conn *net.UnixConn) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var cred *unix.Xucred
	var serr error
	if err := raw.Control(func(fd uintptr) {
		cred, serr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil {
		return err
	}
	if serr != nil {
		return serr
	}
	if int(cred.Uid) != os.Geteuid() {
		return fmt.Errorf("peer uid %d does not match daemon euid %d", cred.Uid, os.Geteuid())
	}
	return nil
}

func socketpairUnix() (parentFD, childFD int, err error) {
	syscall.ForkLock.RLock()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err == nil {
		unix.CloseOnExec(fds[0])
		unix.CloseOnExec(fds[1])
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return -1, -1, err
	}
	return fds[0], fds[1], nil
}

func sendSlotClaimFDs(sockFD int, payload []byte, fds []int) error {
	oob := unix.UnixRights(fds...)
	off := 0
	for off < len(payload) {
		var cmsg []byte
		if off == 0 {
			cmsg = oob
		}
		n, err := unix.SendmsgN(sockFD, payload[off:], cmsg, nil, 0)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return errors.New("short sendmsg on slot control socket")
		}
		off += n
	}
	return nil
}

func readLineFromFD(ctx context.Context, fd int, timeout time.Duration) (string, error) {
	deadline := time.Now().Add(timeout)
	var line []byte
	var one [1]byte
	for len(line) < 4096 {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			return "", errors.New("timed out waiting for slot response")
		}
		ms := int(rem.Milliseconds())
		if ms < 1 {
			ms = 1
		}
		if ms > slotPollSliceMS {
			ms = slotPollSliceMS
		}
		pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := unix.Poll(pfd, ms)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return "", err
		}
		if n == 0 {
			continue
		}
		nr, rerr := unix.Read(fd, one[:])
		if rerr == unix.EINTR {
			continue
		}
		if rerr != nil {
			return "", rerr
		}
		if nr == 0 {
			if len(line) == 0 {
				return "", errors.New("slot closed control socket before replying")
			}
			return string(line), nil
		}
		line = append(line, one[0])
		if one[0] == '\n' {
			return string(line), nil
		}
	}
	return "", errors.New("slot response line exceeded 4096 bytes")
}

func spawnEmptyKVMSlot(ctx context.Context, cfg SlotPoolConfig, cpus int) (*WarmSlot, error) {
	if err := hvfSupportedCheck(); err != nil {
		return nil, err
	}
	vmm := cfg.VMMPath
	if vmm == "" {
		vmm = HVFVMMPath()
	}
	if vmm == "" {
		return nil, errors.New("kido-vmm-hvf binary not found")
	}
	parentFD, childFD, err := socketpairUnix()
	if err != nil {
		return nil, fmt.Errorf("socketpair: %w", err)
	}
	childFile := os.NewFile(uintptr(childFD), "slot-ctrl")

	args := []string{
		"--slot-wait", "3",
		"--cpus", strconv.Itoa(cpus),
		"--isolation", cfg.Isolation,
	}
	if cfg.MaxRAMMiB > 0 {
		args = append(args, "--max-ram-mib", strconv.Itoa(cfg.MaxRAMMiB))
	}
	cmd := exec.Command(vmm, args...)
	cmd.ExtraFiles = []*os.File{childFile}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if devNull, nerr := os.OpenFile(os.DevNull, os.O_RDWR, 0); nerr == nil {
		cmd.Stdin = devNull
		cmd.Stdout = devNull
		cmd.Stderr = devNull
		defer devNull.Close()
	}
	if err := cmd.Start(); err != nil {
		_ = childFile.Close()
		_ = unix.Close(parentFD)
		return nil, fmt.Errorf("start slot %s: %w", vmm, err)
	}
	_ = childFile.Close()

	// Reap the process if it exits while kido-d is alive so no zombies accumulate.
	go func() {
		_ = cmd.Wait()
	}()

	readyTimeout := 10 * time.Second
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem < readyTimeout {
			readyTimeout = rem
		}
	}
	line, err := readLineFromFD(ctx, parentFD, readyTimeout)
	if err != nil {
		_ = unix.Close(parentFD)
		_ = cmd.Process.Kill()
		return nil, fmt.Errorf("wait slot ready: %w", err)
	}
	gotCPUs, gic, ipaBits, pageSize, maxRAMMiB, err := parseSlotReadyLine(line)
	if err != nil {
		_ = unix.Close(parentFD)
		_ = cmd.Process.Kill()
		return nil, err
	}
	pid := cmd.Process.Pid
	return &WarmSlot{
		PID:       pid,
		PIDStart:  procStart(pid),
		CPUs:      gotCPUs,
		GIC:       gic,
		IPABits:   ipaBits,
		PageSize:  pageSize,
		MaxRAMMiB: maxRAMMiB,
		CtrlFD:    parentFD,
		CreatedAt: time.Now().UTC(),
	}, nil
}

func hostTotalRAMBytes() uint64 {
	v, err := unix.SysctlUint64("hw.memsize")
	if err != nil {
		return 0
	}
	return v
}

func probeNofileLimit() uint64 {
	var rl unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &rl); err != nil {
		return 0
	}
	return rl.Cur
}

// RaiseSlotDaemonNofile raises RLIMIT_NOFILE soft limit so kido-d can cache more
// snapshot directory FDs without hitting macOS's 256 default or EINVAL on RLIM_INFINITY.
func RaiseSlotDaemonNofile() {
	var rl unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &rl); err != nil {
		return
	}
	target := uint64(65536)
	if maxProc, err := unix.SysctlUint32("kern.maxfilesperproc"); err == nil && maxProc > 0 {
		target = min(target, uint64(maxProc))
	} else {
		target = 10240
	}
	if rl.Max != unix.RLIM_INFINITY && target > rl.Max {
		target = rl.Max
	}
	if target <= rl.Cur {
		return
	}
	for _, cand := range []uint64{target, 10240} {
		if cand <= rl.Cur {
			continue
		}
		next := rl
		next.Cur = cand
		if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &next); err == nil {
			return
		}
	}
}
