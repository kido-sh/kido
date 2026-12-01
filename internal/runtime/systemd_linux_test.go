//go:build linux

package runtime

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSystemdListenFdsValidationAndEnvScrub(t *testing.T) {
	// Wrong PID is ignored and clears LISTEN_* variables.
	t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()+100000))
	t.Setenv("LISTEN_FDS", "1")
	t.Setenv("LISTEN_FDNAMES", "kido-d.sock")
	ln, inherited, err := systemdInheritedUnixListener()
	if err != nil || inherited || ln != nil {
		t.Fatalf("wrong LISTEN_PID = (%v, %v, %v), want (nil, false, nil)", ln, inherited, err)
	}
	if os.Getenv("LISTEN_PID") != "" || os.Getenv("LISTEN_FDS") != "" || os.Getenv("LISTEN_FDNAMES") != "" {
		t.Fatal("LISTEN_* environment variables were not cleared")
	}

	// LISTEN_FDS != 1 fails closed.
	t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()))
	t.Setenv("LISTEN_FDS", "2")
	if _, _, err := systemdInheritedUnixListener(); err == nil {
		t.Fatal("expected LISTEN_FDS=2 to fail closed")
	}

	// LISTEN_FDS=0 disables activation cleanly.
	t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()))
	t.Setenv("LISTEN_FDS", "0")
	ln, inherited, err = systemdInheritedUnixListener()
	if err != nil || inherited || ln != nil {
		t.Fatalf("LISTEN_FDS=0 = (%v, %v, %v), want (nil, false, nil)", ln, inherited, err)
	}
}

func TestSystemdNotifyDatagramAndEnvScrub(t *testing.T) {
	dir := t.TempDir()
	notifyPath := filepath.Join(dir, "notify.sock")
	pc, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: notifyPath, Net: "unixgram"})
	if err != nil {
		t.Fatalf("listen unixgram: %v", err)
	}
	defer pc.Close()

	// Relative, 1-byte, and control-character NOTIFY_SOCKET values are rejected.
	for _, bad := range []string{"relative/notify.sock", "/", "@", "/run/notify\nbad", "/run/notify\tbad"} {
		t.Setenv("NOTIFY_SOCKET", bad)
		if got := takeSystemdNotifySocket(); got != "" {
			t.Fatalf("invalid NOTIFY_SOCKET %q returned %q, want empty", bad, got)
		}
	}

	t.Setenv("NOTIFY_SOCKET", notifyPath)
	sock := takeSystemdNotifySocket()
	if sock != notifyPath {
		t.Fatalf("takeSystemdNotifySocket = %q, want %q", sock, notifyPath)
	}
	if os.Getenv("NOTIFY_SOCKET") != "" {
		t.Fatal("NOTIFY_SOCKET was not cleared")
	}

	systemdNotify(sock, "READY=1")
	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 128)
	n, err := pc.Read(buf)
	if err != nil {
		t.Fatalf("read notify datagram: %v", err)
	}
	if got := string(buf[:n]); got != "READY=1" {
		t.Fatalf("notify payload = %q, want READY=1", got)
	}
}

func TestSystemdSocketActivationHelperProcess(t *testing.T) {
	mode := os.Getenv("KIDO_TEST_SYSTEMD_HELPER")
	if mode == "" {
		return
	}
	_ = os.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()))
	_ = os.Setenv("LISTEN_FDS", "1")
	if mode == "expect-reject" {
		if _, _, err := systemdInheritedUnixListener(); err == nil {
			t.Fatal("expected invalid FD 3 socket to be rejected")
		}
		return
	}
	home := os.Getenv("KIDO_TEST_SYSTEMD_HOME")
	// Deliberately omit SocketPath so Serve must update d.cfg.SocketPath from the inherited FD 3.
	d, err := NewSlotPoolDaemon(SlotPoolConfig{
		Home:     home,
		PoolSize: 1,
		Shapes:   []int{2},
		Spawner: func(ctx context.Context, _ SlotPoolConfig, _ int) (*WarmSlot, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
	})
	if err != nil {
		t.Fatalf("NewSlotPoolDaemon: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := d.Serve(ctx); err != nil {
		t.Fatalf("Serve: %v", err)
	}
}

func TestSystemdSocketActivationEndToEndPreservesSocket(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "kido-sd-")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	defer os.RemoveAll(dir)

	home := filepath.Join(dir, "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	sockPath := filepath.Join(dir, "systemd-activated.sock")
	notifyPath := filepath.Join(dir, "notify.sock")

	notifyConn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: notifyPath, Net: "unixgram"})
	if err != nil {
		t.Fatalf("listen notify: %v", err)
	}
	defer notifyConn.Close()

	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	ln.SetUnlinkOnClose(false)
	sockFile, err := ln.File()
	if err != nil {
		ln.Close()
		t.Fatalf("listener File(): %v", err)
	}
	_ = ln.Close()
	defer sockFile.Close()

	notifyEvents := make(chan string, 4)
	go func() {
		buf := make([]byte, 128)
		for {
			_ = notifyConn.SetReadDeadline(time.Now().Add(8 * time.Second))
			n, rerr := notifyConn.Read(buf)
			if rerr != nil {
				return
			}
			notifyEvents <- string(buf[:n])
		}
	}()

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cmd := exec.Command(exe, "-test.run=^TestSystemdSocketActivationHelperProcess$")
	cmd.ExtraFiles = []*os.File{sockFile} // becomes FD 3 (SD_LISTEN_FDS_START)
	cmd.Env = append(os.Environ(),
		"KIDO_TEST_SYSTEMD_HELPER=serve",
		"KIDO_TEST_SYSTEMD_HOME="+home,
		"NOTIFY_SOCKET="+notifyPath,
	)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper: %v", err)
	}

	// Wait for READY=1 over NOTIFY_SOCKET.
	select {
	case ev := <-notifyEvents:
		if ev != "READY=1" {
			_ = cmd.Process.Kill()
			t.Fatalf("first notify event = %q, want READY=1", ev)
		}
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatalf("timed out waiting for READY=1 (stderr=%s)", stderr.String())
	}

	// Verify status RPC succeeds over the systemd-inherited socket AND reports the inherited path.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	resp, err := SlotDaemonRPC(ctx, sockPath, SlotClaimRPC{Op: "status"})
	cancel()
	if err != nil || resp == nil || !resp.OK || resp.Status == nil {
		_ = cmd.Process.Kill()
		t.Fatalf("status RPC over inherited socket failed: resp=%+v err=%v", resp, err)
	}
	if resp.Status.Socket != sockPath {
		_ = cmd.Process.Kill()
		t.Fatalf("status.Socket = %q, want inherited path %q", resp.Status.Socket, sockPath)
	}

	// Send stop RPC and verify graceful exit + STOPPING=1 + socket file NOT unlinked.
	ctx, cancel = context.WithTimeout(context.Background(), 3*time.Second)
	_, err = SlotDaemonRPC(ctx, sockPath, SlotClaimRPC{Op: "stop"})
	cancel()
	if err != nil {
		_ = cmd.Process.Kill()
		t.Fatalf("stop RPC failed: %v", err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("helper exited with error: %v (stderr=%s)", err, stderr.String())
	}

	select {
	case ev := <-notifyEvents:
		if ev != "STOPPING=1" {
			t.Fatalf("second notify event = %q, want STOPPING=1", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for STOPPING=1")
	}

	// Socket file must still exist because systemd owns it.
	if _, err := os.Lstat(sockPath); err != nil {
		t.Fatalf("socket-activated path %s was unlinked on exit: %v", sockPath, err)
	}
}

func TestSystemdSocketActivationRejectsInvalidFdTypes(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	// 1. Regular file on FD 3 must fail closed.
	regFile, err := os.CreateTemp(t.TempDir(), "not-a-sock-")
	if err != nil {
		t.Fatalf("createtemp: %v", err)
	}
	defer regFile.Close()
	cmd := exec.Command(exe, "-test.run=^TestSystemdSocketActivationHelperProcess$")
	cmd.ExtraFiles = []*os.File{regFile}
	cmd.Env = append(os.Environ(), "KIDO_TEST_SYSTEMD_HELPER=expect-reject")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("regular file FD 3 reject check failed: %v\n%s", err, out)
	}

	// 2. TCP listening socket (wrong address family, not AF_UNIX) on FD 3 must fail closed.
	tcpLn, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	tcpFile, err := tcpLn.File()
	_ = tcpLn.Close()
	if err != nil {
		t.Fatalf("tcp File(): %v", err)
	}
	defer tcpFile.Close()
	cmd2 := exec.Command(exe, "-test.run=^TestSystemdSocketActivationHelperProcess$")
	cmd2.ExtraFiles = []*os.File{tcpFile}
	cmd2.Env = append(os.Environ(), "KIDO_TEST_SYSTEMD_HELPER=expect-reject")
	if out, err := cmd2.CombinedOutput(); err != nil {
		t.Fatalf("TCP FD 3 reject check failed: %v\n%s", err, out)
	}

	// 3. SOCK_DGRAM Unix socket (wrong type, not SOCK_STREAM) on FD 3 must fail closed.
	dgramPath := filepath.Join(t.TempDir(), "dgram.sock")
	dgramConn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: dgramPath, Net: "unixgram"})
	if err != nil {
		t.Fatalf("listen unixgram: %v", err)
	}
	dgramFile, err := dgramConn.File()
	_ = dgramConn.Close()
	if err != nil {
		t.Fatalf("dgram File(): %v", err)
	}
	defer dgramFile.Close()
	cmd3 := exec.Command(exe, "-test.run=^TestSystemdSocketActivationHelperProcess$")
	cmd3.ExtraFiles = []*os.File{dgramFile}
	cmd3.Env = append(os.Environ(), "KIDO_TEST_SYSTEMD_HELPER=expect-reject")
	if out, err := cmd3.CombinedOutput(); err != nil {
		t.Fatalf("SOCK_DGRAM FD 3 reject check failed: %v\n%s", err, out)
	}
}
