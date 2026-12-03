package runtime

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/kido-sh/kido/internal/engine"
	"github.com/kido-sh/kido/internal/proto"
)

// ExecError is a failure to run the process at all; Status is the exit status
// (125 kido error, 126 cannot run, 127 not found).
type ExecError struct {
	Status int
	Msg    string
}

func (e *ExecError) Error() string { return e.Msg }

func agentAddr(port int) string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(port)) }

const (
	connectAttempts          = 5
	cancelSignalWriteTimeout = 200 * time.Millisecond
	cancelCloseGrace         = 100 * time.Millisecond
)

// timeoutMsFromContext derives the guest-side exec timeout in milliseconds from
// ctx.Deadline(), rounding up so any positive remaining duration maps to at least 1 ms.
func timeoutMsFromContext(ctx context.Context) (uint64, error) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return 0, nil
	}
	rem := time.Until(deadline)
	if rem <= 0 {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		return 0, context.DeadlineExceeded
	}
	ms := uint64(rem / time.Millisecond)
	if rem%time.Millisecond != 0 {
		ms++
	}
	return ms, nil
}

func effectiveDeadline(ctx context.Context, timeout time.Duration) time.Time {
	d := time.Now().Add(timeout)
	if cd, ok := ctx.Deadline(); ok && cd.Before(d) {
		return cd
	}
	return d
}

func agentRefusalErr(op, msg string) error {
	if msg == proto.ErrUnauthorized.Error() {
		return fmt.Errorf("agent refused %s: %w", op, proto.ErrUnauthorized)
	}
	return fmt.Errorf("agent refused %s: %s", op, msg)
}

// request retries a connection reset before the challenge: QEMU's user-net port forward resets
// connections that arrive at the same moment, and the agent has then seen only the hello.
func request(ctx context.Context, port int, cred *agentCred, req proto.Request, timeout time.Duration) (net.Conn, *proto.Channel, *proto.Response, error) {
	return requestWithDeadline(ctx, port, cred, req, timeout, effectiveDeadline(ctx, timeout))
}

// requestWithDeadline separates the short TCP dial timeout from the connected in-flight RPC
// deadline so an overloaded guest is never sliced mid-RPC by a short per-attempt cutoff.
func requestWithDeadline(ctx context.Context, port int, cred *agentCred, req proto.Request, dialTimeout time.Duration, rpcDeadline time.Time) (net.Conn, *proto.Channel, *proto.Response, error) {
	for attempt := 1; ; attempt++ {
		rem := time.Until(rpcDeadline)
		if rem <= 0 {
			if ctx.Err() != nil {
				return nil, nil, nil, ctx.Err()
			}
			return nil, nil, nil, context.DeadlineExceeded
		}
		dt := dialTimeout
		if dt <= 0 || dt > rem {
			dt = rem
		}
		conn, ch, resp, err := requestOnce(ctx, port, cred, req, dt, rpcDeadline)
		if err == nil || attempt == connectAttempts || !errors.Is(err, proto.ErrNoChallenge) ||
			!(errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) || errors.Is(err, io.EOF)) {
			return conn, ch, resp, err
		}
		delay := time.Duration(attempt*(1+rand.IntN(4))) * time.Millisecond
		if left := time.Until(rpcDeadline); left <= 0 {
			return nil, nil, nil, err
		} else if delay > left {
			delay = left
		}
		t := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, nil, nil, ctx.Err()
		case <-t.C:
		}
	}
}

func requestOnce(ctx context.Context, port int, cred *agentCred, req proto.Request, dialTimeout time.Duration, rpcDeadline time.Time) (net.Conn, *proto.Channel, *proto.Response, error) {
	d := net.Dialer{Timeout: dialTimeout}
	conn, err := d.DialContext(ctx, "tcp", agentAddr(port))
	if err != nil {
		return nil, nil, nil, err
	}
	conn.SetDeadline(rpcDeadline)
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	fail := func(err error) (net.Conn, *proto.Channel, *proto.Response, error) {
		stop()
		conn.Close()
		if ctx.Err() != nil {
			return nil, nil, nil, ctx.Err()
		}
		return nil, nil, nil, err
	}
	ch, err := cred.handshake(conn, bufio.NewReader(conn), req)
	if err != nil {
		return fail(err)
	}
	var resp proto.Response
	if err := ch.ReadMessage(proto.FrameResponse, &resp); err != nil {
		return fail(err)
	}
	if !stop() {
		return fail(ctx.Err())
	}
	conn.SetDeadline(time.Time{})
	return conn, ch, &resp, nil
}

func ping(ctx context.Context, port int, cred *agentCred, timeout time.Duration) error {
	return pingWithDeadline(ctx, port, cred, timeout, effectiveDeadline(ctx, timeout))
}

func pingWithDeadline(ctx context.Context, port int, cred *agentCred, dialTimeout time.Duration, rpcDeadline time.Time) error {
	conn, _, resp, err := requestWithDeadline(ctx, port, cred, proto.Request{Op: proto.OpPing}, dialTimeout, rpcDeadline)
	if err != nil {
		return err
	}
	conn.Close()
	if !resp.OK {
		return agentRefusalErr("ping", resp.Error)
	}
	return nil
}

// forkInit sends the mandatory post-fork uniqueness control frame (64-byte CSPRNG entropy,
// fresh Ed25519 host public key, fresh 32-byte auth token, 16-byte ForkTxID, hostname/MAC/IP)
// over the sealed channel and returns the agent's freshly rotated Ed25519 identity public key.
func forkInit(ctx context.Context, port int, cred *agentCred, req proto.Request, dialTimeout time.Duration, rpcDeadline time.Time) ([]byte, error) {
	conn, _, resp, err := requestWithDeadline(ctx, port, cred, req, dialTimeout, rpcDeadline)
	if err != nil {
		return nil, err
	}
	conn.Close()
	if !resp.OK {
		return nil, agentRefusalErr("fork_init", resp.Error)
	}
	return resp.NewAgentKey, nil
}

func shutdown(port int, cred *agentCred) error {
	conn, _, resp, err := request(context.Background(), port, cred, proto.Request{Op: proto.OpShutdown}, 2*time.Second)
	if err != nil {
		return err
	}
	conn.Close()
	if !resp.OK {
		return agentRefusalErr("shutdown", resp.Error)
	}
	return nil
}

func (r *Runtime) Exec(ctx context.Context, ref string, p engine.ProcessSpec, stdio engine.Stdio) (int, error) {
	return r.ExecNotify(ctx, ref, p, stdio, nil)
}

// ExecNotify is Exec that calls started once the agent has started the process.
func (r *Runtime) ExecNotify(ctx context.Context, ref string, p engine.ProcessSpec, stdio engine.Stdio, started func(pid int)) (int, error) {
	info, err := r.Resolve(ref)
	if err != nil {
		return 125, err
	}
	if info.State != engine.StateRunning {
		return 125, fmt.Errorf("container %s is not running", info.Name)
	}
	cred, err := r.agentCred(info.ID)
	if err != nil {
		return 125, err
	}
	return execAt(ctx, info.AgentPort, cred, p, stdio, started)
}

func execAt(ctx context.Context, port int, cred *agentCred, p engine.ProcessSpec, stdio engine.Stdio, started func(pid int)) (int, error) {
	if len(p.Args) == 0 {
		return 125, errors.New("no command specified")
	}
	timeoutMs, err := timeoutMsFromContext(ctx)
	if err != nil {
		return 125, err
	}
	req := proto.Request{
		Op:        proto.OpExec,
		Args:      p.Args,
		Env:       p.Env,
		Dir:       p.Dir,
		User:      p.User,
		TTY:       p.TTY,
		TimeoutMs: timeoutMs,
	}
	if p.TTY && stdio.Resize != nil {
		select {
		case s := <-stdio.Resize:
			req.Rows, req.Cols = s.Rows, s.Cols
		default:
		}
	}
	conn, ch, resp, err := request(ctx, port, cred, req, 10*time.Second)
	if err != nil {
		return 125, fmt.Errorf("guest agent: %w", err)
	}
	defer conn.Close()
	if !resp.OK {
		return execFailure(resp.Error)
	}
	if started != nil {
		started(resp.PID)
	}

	done := make(chan struct{})
	defer close(done)

	var (
		canceled    atomic.Bool
		writeMu     sync.Mutex
		writeClosed bool
	)
	write := func(typ byte, payload []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		if writeClosed {
			return net.ErrClosed
		}
		return ch.WriteFrame(typ, payload)
	}
	cancelSession := func() {
		canceled.Store(true)
		// Bound any stalled write so cancelSession acquires writeMu and returns promptly.
		_ = conn.SetWriteDeadline(time.Now().Add(cancelSignalWriteTimeout))
		writeMu.Lock()
		var err error
		if !writeClosed {
			writeClosed = true
			err = ch.WriteFrame(proto.FrameSignal, []byte{byte(syscall.SIGKILL)})
			if err == nil {
				if tc, ok := conn.(interface{ CloseWrite() error }); ok {
					_ = tc.CloseWrite()
				}
			}
		}
		writeMu.Unlock()
		if err == nil {
			t := time.NewTimer(cancelCloseGrace)
			select {
			case <-done:
				t.Stop()
			case <-t.C:
			}
		}
		conn.Close()
	}

	go func() {
		if stdio.Stdin == nil {
			write(proto.FrameCloseStdin, nil)
			return
		}
		buf := make([]byte, 32<<10)
		for {
			n, err := stdio.Stdin.Read(buf)
			if n > 0 {
				if write(proto.FrameStdin, buf[:n]) != nil {
					return
				}
			}
			if err != nil {
				write(proto.FrameCloseStdin, nil)
				return
			}
		}
	}()
	go func() {
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				select {
				case <-done:
					return
				default:
				}
				cancelSession()
				return
			case s, ok := <-stdio.Resize:
				if !ok {
					stdio.Resize = nil
					continue
				}
				write(proto.FrameResize, proto.ResizePayload(s.Rows, s.Cols))
			case sig, ok := <-stdio.Signal:
				if !ok {
					stdio.Signal = nil
					continue
				}
				if sig > 0 && sig < 256 {
					write(proto.FrameSignal, []byte{byte(sig)})
				}
			}
		}
	}()

	stdout, stderr := stdio.Stdout, stdio.Stderr
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	for {
		typ, payload, err := ch.ReadFrame()
		if err != nil {
			if err := ctx.Err(); err != nil {
				return 125, err
			}
			return 125, fmt.Errorf("connection to the guest agent lost: %w", err)
		}
		switch typ {
		case proto.FrameStdout:
			if !canceled.Load() {
				stdout.Write(payload)
			}
		case proto.FrameStderr:
			if !canceled.Load() {
				stderr.Write(payload)
			}
		case proto.FrameExit:
			if err := ctx.Err(); err != nil {
				return 125, err
			}
			status, err := proto.ParseExit(payload)
			if err != nil {
				return 125, err
			}
			return int(status), nil
		}
	}
}

func execFailure(msg string) (int, error) {
	status := 125
	switch {
	case strings.Contains(msg, "executable file not found"):
		status = 127
	case strings.Contains(msg, "permission denied"), strings.Contains(msg, "exec format error"),
		strings.HasPrefix(msg, "working directory"):
		status = 126
	}
	return status, &ExecError{Status: status, Msg: Sanitize(msg)}
}
