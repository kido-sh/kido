package runtime

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/kido-sh/kido/internal/engine"
	"github.com/kido-sh/kido/internal/proto"
)

type recordedFrame struct {
	typ     byte
	payload []byte
}

func startMockExecAgent(t *testing.T, handler func(conn net.Conn, ch *proto.Channel, req *proto.Request)) (int, *agentCred) {
	t.Helper()
	hostPub, hostPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	agentPub, agentPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	boot := proto.BootSecret(hostPriv)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	t.Cleanup(func() {
		ln.Close()
		wg.Wait()
	})

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				br := bufio.NewReader(c)
				var hello proto.Hello
				if err := proto.ReadLine(br, &hello); err != nil {
					return
				}
				challenge, ch, err := proto.AgentChallenge(agentPriv, boot, hello, c, br)
				if err != nil {
					return
				}
				if err := proto.WriteLine(c, challenge); err != nil {
					return
				}
				req, err := ch.ReadRequest(hostPub)
				if err != nil {
					return
				}
				handler(c, ch, req)
			}(conn)
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	return port, &agentCred{key: hostPriv, agent: agentPub}
}

func TestTimeoutMsFromContext(t *testing.T) {
	if ms, err := timeoutMsFromContext(context.Background()); err != nil || ms != 0 {
		t.Fatalf("no deadline: got (%d, %v), want (0, nil)", ms, err)
	}

	expiredCtx, cancelExpired := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancelExpired()
	if ms, err := timeoutMsFromContext(expiredCtx); !errors.Is(err, context.DeadlineExceeded) || ms != 0 {
		t.Fatalf("expired deadline: got (%d, %v), want (0, DeadlineExceeded)", ms, err)
	}

	shortCtx, cancelShort := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancelShort()
	ms, err := timeoutMsFromContext(shortCtx)
	if err != nil || ms == 0 || ms > 50 {
		t.Fatalf("50ms deadline: got (%d, %v), want 1..50", ms, err)
	}
}

func TestExecCancelClosedStdinSendsSIGKILLBeforeClose(t *testing.T) {
	stdinClosed := make(chan struct{})
	doneServer := make(chan struct{})
	var (
		gotReq  proto.Request
		frames  []recordedFrame
		readErr error
	)

	port, cred := startMockExecAgent(t, func(conn net.Conn, ch *proto.Channel, req *proto.Request) {
		defer close(doneServer)
		gotReq = *req
		if err := ch.WriteMessage(proto.FrameResponse, proto.Response{OK: true, PID: 4242}); err != nil {
			return
		}
		for {
			typ, payload, err := ch.ReadFrame()
			if err != nil {
				readErr = err
				return
			}
			frames = append(frames, recordedFrame{typ: typ, payload: payload})
			if typ == proto.FrameCloseStdin {
				select {
				case <-stdinClosed:
				default:
					close(stdinClosed)
				}
			}
		}
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	type execResult struct {
		status int
		err    error
	}
	resCh := make(chan execResult, 1)
	go func() {
		status, err := execAt(ctx, port, cred, engine.ProcessSpec{Args: []string{"/bin/sleep", "60"}}, engine.Stdio{Stdin: nil}, nil)
		resCh <- execResult{status: status, err: err}
	}()

	select {
	case <-stdinClosed:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for FrameCloseStdin")
	}

	cancel()

	select {
	case res := <-resCh:
		if res.status != 125 || !errors.Is(res.err, context.Canceled) {
			t.Fatalf("execAt = (%d, %v), want (125, context.Canceled)", res.status, res.err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("execAt did not return promptly after cancel")
	}

	select {
	case <-doneServer:
	case <-time.After(3 * time.Second):
		t.Fatal("mock agent handler did not finish")
	}

	if gotReq.TimeoutMs != 0 {
		t.Fatalf("TimeoutMs = %d, want 0 when context has no deadline", gotReq.TimeoutMs)
	}
	if !errors.Is(readErr, io.EOF) {
		t.Fatalf("server read error = %v, want io.EOF after clean cancel close", readErr)
	}
	if len(frames) != 2 {
		t.Fatalf("frames = %+v, want [FrameCloseStdin, FrameSignal(SIGKILL)]", frames)
	}
	if frames[0].typ != proto.FrameCloseStdin {
		t.Fatalf("frames[0].typ = %d, want FrameCloseStdin (%d)", frames[0].typ, proto.FrameCloseStdin)
	}
	if frames[1].typ != proto.FrameSignal || len(frames[1].payload) != 1 || frames[1].payload[0] != byte(syscall.SIGKILL) {
		t.Fatalf("frames[1] = (%d, %v), want FrameSignal(SIGKILL=%d)", frames[1].typ, frames[1].payload, syscall.SIGKILL)
	}
}

func TestExecTimeoutPropagatesTimeoutMsAndSignalsSIGKILL(t *testing.T) {
	doneServer := make(chan struct{})
	var (
		gotReq    proto.Request
		gotSignal byte
		sawSignal bool
	)

	port, cred := startMockExecAgent(t, func(conn net.Conn, ch *proto.Channel, req *proto.Request) {
		defer close(doneServer)
		gotReq = *req
		if err := ch.WriteMessage(proto.FrameResponse, proto.Response{OK: true, PID: 4243}); err != nil {
			return
		}
		for {
			typ, payload, err := ch.ReadFrame()
			if err != nil {
				return
			}
			if typ == proto.FrameSignal && len(payload) == 1 {
				sawSignal = true
				gotSignal = payload[0]
				_ = ch.WriteFrame(proto.FrameExit, proto.ExitPayload(128+int32(payload[0])))
				return
			}
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Millisecond)
	defer cancel()

	status, err := execAt(ctx, port, cred, engine.ProcessSpec{Args: []string{"/bin/sleep", "60"}}, engine.Stdio{Stdin: nil}, nil)
	if status != 125 || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("execAt = (%d, %v), want (125, context.DeadlineExceeded)", status, err)
	}

	select {
	case <-doneServer:
	case <-time.After(3 * time.Second):
		t.Fatal("mock agent did not exit")
	}

	if gotReq.TimeoutMs == 0 || gotReq.TimeoutMs > 180 {
		t.Fatalf("TimeoutMs = %d, want 1..180", gotReq.TimeoutMs)
	}
	if !sawSignal || gotSignal != byte(syscall.SIGKILL) {
		t.Fatalf("sawSignal=%v gotSignal=%d, want true and SIGKILL (%d)", sawSignal, gotSignal, syscall.SIGKILL)
	}
}

type repeatingReader struct {
	chunk []byte
	stop  <-chan struct{}
}

func (r *repeatingReader) Read(p []byte) (int, error) {
	select {
	case <-r.stop:
		return 0, io.EOF
	default:
	}
	n := copy(p, r.chunk)
	time.Sleep(time.Millisecond)
	return n, nil
}

func TestExecCancelRacingWithActiveStdinAndSignals(t *testing.T) {
	doneServer := make(chan struct{})
	stdinSeen := make(chan struct{})
	var (
		mu       sync.Mutex
		sawKill  bool
		frameErr error
	)

	port, cred := startMockExecAgent(t, func(conn net.Conn, ch *proto.Channel, req *proto.Request) {
		defer close(doneServer)
		if err := ch.WriteMessage(proto.FrameResponse, proto.Response{OK: true, PID: 4244}); err != nil {
			return
		}
		stopOut := make(chan struct{})
		defer close(stopOut)
		go func() {
			for {
				select {
				case <-stopOut:
					return
				default:
					if err := ch.WriteFrame(proto.FrameStdout, []byte("out\n")); err != nil {
						return
					}
					time.Sleep(2 * time.Millisecond)
				}
			}
		}()

		for {
			typ, payload, err := ch.ReadFrame()
			if err != nil {
				mu.Lock()
				frameErr = err
				mu.Unlock()
				return
			}
			if typ == proto.FrameStdin {
				select {
				case <-stdinSeen:
				default:
					close(stdinSeen)
				}
			}
			if typ == proto.FrameSignal && len(payload) == 1 && payload[0] == byte(syscall.SIGKILL) {
				mu.Lock()
				sawKill = true
				mu.Unlock()
			}
		}
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopIn := make(chan struct{})
	defer close(stopIn)

	resizeCh := make(chan engine.Size, 4)
	sigCh := make(chan int, 4)
	var outBuf bytes.Buffer
	type execResult struct {
		status int
		err    error
	}
	resCh := make(chan execResult, 1)
	go func() {
		status, err := execAt(ctx, port, cred,
			engine.ProcessSpec{Args: []string{"/bin/cat"}, TTY: true},
			engine.Stdio{
				Stdin:  &repeatingReader{chunk: bytes.Repeat([]byte("a"), 1024), stop: stopIn},
				Stdout: &outBuf,
				Resize: resizeCh,
				Signal: sigCh,
			},
			nil,
		)
		resCh <- execResult{status: status, err: err}
	}()

	select {
	case <-stdinSeen:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for active stdin frames")
	}

	resizeCh <- engine.Size{Rows: 40, Cols: 120}
	sigCh <- int(syscall.SIGWINCH)
	cancel()

	select {
	case res := <-resCh:
		if res.status != 125 || !errors.Is(res.err, context.Canceled) {
			t.Fatalf("execAt = (%d, %v), want (125, context.Canceled)", res.status, res.err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("execAt did not return after cancel")
	}

	select {
	case <-doneServer:
	case <-time.After(3 * time.Second):
		t.Fatal("mock agent did not finish")
	}

	mu.Lock()
	defer mu.Unlock()
	if !sawKill {
		t.Fatal("mock agent never received FrameSignal(SIGKILL)")
	}
	if errors.Is(frameErr, proto.ErrFrameAuth) || errors.Is(frameErr, proto.ErrFrameSequence) {
		t.Fatalf("unexpected channel corruption during concurrent writes: %v", frameErr)
	}
}

func TestExecCancelWedgedAgentReturnsPromptly(t *testing.T) {
	started := make(chan struct{})
	unblockServer := make(chan struct{})

	port, cred := startMockExecAgent(t, func(conn net.Conn, ch *proto.Channel, req *proto.Request) {
		if err := ch.WriteMessage(proto.FrameResponse, proto.Response{OK: true, PID: 4245}); err != nil {
			return
		}
		// Never read another frame and never close until cleanup.
		<-unblockServer
	})
	defer close(unblockServer)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	type execResult struct {
		status int
		err    error
	}
	resCh := make(chan execResult, 1)
	go func() {
		status, err := execAt(ctx, port, cred, engine.ProcessSpec{Args: []string{"/bin/sleep", "60"}}, engine.Stdio{Stdin: nil}, func(int) {
			close(started)
		})
		resCh <- execResult{status: status, err: err}
	}()

	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for started callback")
	}

	cancelStart := time.Now()
	cancel()

	select {
	case res := <-resCh:
		if res.status != 125 || !errors.Is(res.err, context.Canceled) {
			t.Fatalf("execAt = (%d, %v), want (125, context.Canceled)", res.status, res.err)
		}
		if elapsed := time.Since(cancelStart); elapsed > time.Second {
			t.Fatalf("cancel took %v against wedged peer, want < 1s", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("execAt hung on cancel against wedged peer")
	}
}
