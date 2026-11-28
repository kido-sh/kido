//go:build darwin

package runtime

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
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
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		return -1, -1, err
	}
	unix.CloseOnExec(fds[0])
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

func readLineFromFD(fd int, timeout time.Duration) (string, error) {
	deadline := time.Now().Add(timeout)
	var line []byte
	var one [1]byte
	for len(line) < 4096 {
		rem := time.Until(deadline)
		if rem <= 0 {
			return "", errors.New("timed out waiting for slot response")
		}
		ms := int(rem.Milliseconds())
		if ms < 1 {
			ms = 1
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

func spawnEmptyKVMSlot(_ context.Context, _ SlotPoolConfig, _ int) (*WarmSlot, error) {
	return nil, errors.New("pre-warmed KVM slot pool requires ARM64 Linux")
}
