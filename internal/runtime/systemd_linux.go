//go:build linux

package runtime

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	sdListenFdsStart     = 3
	sdNotifyWriteTimeout = 250 * time.Millisecond
)

// systemdInheritedUnixListener adopts a single systemd socket-activated AF_UNIX
// SOCK_STREAM listener passed on FD 3 via LISTEN_PID/LISTEN_FDS per sd_listen_fds(3).
// It always clears LISTEN_* variables from the process environment so child VMM
// processes never inherit them.
func systemdInheritedUnixListener() (*net.UnixListener, bool, error) {
	rawPID := strings.TrimSpace(os.Getenv("LISTEN_PID"))
	rawFDs := strings.TrimSpace(os.Getenv("LISTEN_FDS"))
	_ = os.Unsetenv("LISTEN_PID")
	_ = os.Unsetenv("LISTEN_FDS")
	_ = os.Unsetenv("LISTEN_FDNAMES")

	if rawPID == "" || rawFDs == "" {
		return nil, false, nil
	}
	pid, err := strconv.Atoi(rawPID)
	if err != nil || pid != os.Getpid() {
		return nil, false, nil
	}
	nFDs, err := strconv.Atoi(rawFDs)
	if err != nil || nFDs < 0 {
		return nil, false, fmt.Errorf("invalid LISTEN_FDS %q", rawFDs)
	}
	if nFDs == 0 {
		return nil, false, nil
	}
	if nFDs != 1 {
		return nil, false, fmt.Errorf("kido-d requires exactly 1 systemd socket FD (got LISTEN_FDS=%d)", nFDs)
	}

	unix.CloseOnExec(sdListenFdsStart)

	sockType, err := unix.GetsockoptInt(sdListenFdsStart, unix.SOL_SOCKET, unix.SO_TYPE)
	if err != nil {
		return nil, false, fmt.Errorf("inspect systemd socket fd %d: %w", sdListenFdsStart, err)
	}
	if sockType != unix.SOCK_STREAM {
		return nil, false, fmt.Errorf("systemd socket fd %d has type %d (expected SOCK_STREAM)", sdListenFdsStart, sockType)
	}
	acceptConn, err := unix.GetsockoptInt(sdListenFdsStart, unix.SOL_SOCKET, unix.SO_ACCEPTCONN)
	if err != nil || acceptConn == 0 {
		return nil, false, fmt.Errorf("systemd socket fd %d is not a listening socket", sdListenFdsStart)
	}
	sa, err := unix.Getsockname(sdListenFdsStart)
	if err != nil {
		return nil, false, fmt.Errorf("getsockname on systemd socket fd %d: %w", sdListenFdsStart, err)
	}
	if _, ok := sa.(*unix.SockaddrUnix); !ok {
		return nil, false, fmt.Errorf("systemd socket fd %d is not an AF_UNIX socket", sdListenFdsStart)
	}

	f := os.NewFile(uintptr(sdListenFdsStart), "systemd-socket")
	ln, err := net.FileListener(f)
	_ = f.Close()
	if err != nil {
		return nil, false, fmt.Errorf("adopt systemd socket fd %d: %w", sdListenFdsStart, err)
	}
	uln, ok := ln.(*net.UnixListener)
	if !ok {
		_ = ln.Close()
		return nil, false, fmt.Errorf("systemd socket fd %d did not produce a UnixListener", sdListenFdsStart)
	}
	uln.SetUnlinkOnClose(false)
	return uln, true, nil
}

// takeSystemdNotifySocket reads and clears NOTIFY_SOCKET from the environment so
// child VMM processes cannot spoof readiness notifications.
func takeSystemdNotifySocket() string {
	sock := strings.TrimSpace(os.Getenv("NOTIFY_SOCKET"))
	_ = os.Unsetenv("NOTIFY_SOCKET")
	if len(sock) < 2 {
		return ""
	}
	if !strings.HasPrefix(sock, "/") && !strings.HasPrefix(sock, "@") {
		return ""
	}
	for i := 0; i < len(sock); i++ {
		if sock[i] < 0x20 || sock[i] == 0x7f {
			return ""
		}
	}
	return sock
}

// systemdNotify sends a best-effort bounded sd_notify(3) datagram to sock.
func systemdNotify(sock, state string) {
	if sock == "" || state == "" {
		return
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(sdNotifyWriteTimeout))
	_, _ = conn.Write([]byte(state))
}
