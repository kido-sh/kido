package runtime

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	stdruntime "runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kido-sh/kido/internal/proto"
)

func TestFreePortConcurrentUniqueness(t *testing.T) {
	const workers = 64
	ports := make([]int, workers)
	errs := make([]error, workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			ports[idx], errs[idx] = freePort("127.0.0.1", "tcp")
		}(i)
	}
	close(start)
	wg.Wait()

	seen := make(map[int]int, workers)
	for i, p := range ports {
		if errs[i] != nil {
			t.Fatalf("worker %d freePort: %v", i, errs[i])
		}
		if p <= 0 || p > 65535 {
			t.Fatalf("worker %d invalid port %d", i, p)
		}
		if prev, dup := seen[p]; dup {
			t.Fatalf("duplicate ephemeral port %d handed to workers %d and %d", p, prev, i)
		}
		seen[p] = i
	}
}

func TestReservePortLeaseSkipsActiveAndReusesExpired(t *testing.T) {
	now := time.Now()
	const testPort = 65431
	portLeaseMu.Lock()
	delete(portLeases, portLeaseKey{proto: "tcp", port: testPort})
	portLeaseMu.Unlock()
	defer func() {
		portLeaseMu.Lock()
		delete(portLeases, portLeaseKey{proto: "tcp", port: testPort})
		portLeaseMu.Unlock()
	}()

	if !reservePortLease("tcp", testPort, now) {
		t.Fatal("first lease unexpectedly rejected")
	}
	if reservePortLease("tcp", testPort, now.Add(time.Second)) {
		t.Fatal("active lease unexpectedly re-issued before TTL")
	}
	if !reservePortLease("tcp", testPort, now.Add(portLeaseTTL+time.Millisecond)) {
		t.Fatal("expired lease unexpectedly rejected")
	}
}

func TestWaitReadyPipeDrainsErrOnImmediateExitAndWrapsEOF(t *testing.T) {
	// Case 1: ERR line written right before child exits must not be lost to exited-channel select race.
	for i := range 25 {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		exited := make(chan struct{})
		_, _ = w.WriteString("ERR bind tcp forward 127.0.0.1:41234 -> 1023: Address already in use\n")
		w.Close()
		close(exited)

		got := waitReadyPipe(context.Background(), r, exited, 2*time.Second)
		if got == nil {
			t.Fatalf("iter %d: expected error, got nil", i)
		}
		var readyErr *vmmReadyErr
		if !errors.As(got, &readyErr) {
			t.Fatalf("iter %d: expected *vmmReadyErr, got %T (%v)", i, got, got)
		}
		if !isRetryableAgentBindErr(readyErr.err, 41234) {
			t.Fatalf("iter %d: expected retryable agent bind error, got %q", i, got.Error())
		}
	}

	// Case 2: Silent close before READY returns clear diagnostic wrapping io.EOF.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	w.Close()
	exited := make(chan struct{})
	close(exited)

	got := waitReadyPipe(context.Background(), r, exited, 2*time.Second)
	if !errors.Is(got, io.EOF) {
		t.Fatalf("expected wrapped io.EOF, got %v", got)
	}
	if !strings.Contains(got.Error(), "VMM closed readiness pipe before signaling READY") {
		t.Fatalf("unexpected EOF message: %q", got.Error())
	}
	var readyErr *vmmReadyErr
	if !errors.As(got, &readyErr) {
		t.Fatalf("expected *vmmReadyErr for pre-ready EOF, got %T", got)
	}
	if !isRetryablePreReadyErr(readyErr.err) {
		t.Fatalf("expected pre-ready EOF to be retryable, got %v", readyErr.err)
	}
}

func TestRetryClassificationPrecision(t *testing.T) {
	// Matching ephemeral agentPort bind conflict (glibc/macOS and static musl wording) -> retryable.
	for _, msg := range []string{
		"bind tcp forward 127.0.0.1:42001 -> 1023: Address already in use (os error 98)",
		"bind tcp forward 127.0.0.1:42001 -> 1023: Address in use (os error 98)",
		"bind tcp forward 127.0.0.1:42001 -> 1023: Address already in use (os error 48)",
	} {
		if !isRetryableAgentBindErr(errors.New(msg), 42001) {
			t.Fatalf("expected matching agentPort conflict %q to be retryable", msg)
		}
	}
	// User-specified published port conflict (including left/right boundary spoofs) -> NOT retryable.
	for _, msg := range []string{
		"bind tcp forward 0.0.0.0:8080 -> 80: Address already in use (os error 98)",
		"bind tcp forward 0.0.0.0:8080 -> 80: Address in use (os error 98)",
		"bind tcp forward 127.0.0.1:42001 -> 80: Address in use (os error 98)",
		"bind tcp forward 2127.0.0.1:4200 -> 80: Address in use (os error 98)",
		"bind tcp forward 198.127.0.0.1:4200 -> 80: Address in use (os error 98)",
		"bind tcp forward ::ffff:127.0.0.1:4200 -> 80: Address in use (os error 98)",
	} {
		if isRetryableAgentBindErr(errors.New(msg), 4200) {
			t.Fatalf("user port conflict %q must not be misclassified as agentPort 4200 conflict", msg)
		}
	}
	// Pre-ready EOF / closed control socket -> retryable.
	for _, msg := range []string{
		"read slot claim ack: slot closed control socket before replying",
		"read slot claim ack: connection reset by peer",
		"send claim to slot: broken pipe",
		"send claim to slot: connection reset by peer",
		"VMM closed readiness pipe before signaling READY: EOF",
	} {
		if !isRetryablePreReadyErr(errors.New(msg)) {
			t.Fatalf("expected %q to be retryable", msg)
		}
	}
	// Deterministic errors and context cancellation -> NOT retryable.
	for _, err := range []error{
		context.Canceled,
		context.DeadlineExceeded,
		errors.New("snapshot arch 3 is not Linux KVM ARM64 (1)"),
		errors.New("restored disk layout mismatch"),
		errors.New("the VM exited during restore"),
	} {
		if isRetryablePreReadyErr(err) {
			t.Fatalf("deterministic/cancel error %v must not be retryable", err)
		}
	}
}

func setupRestoreRetryFixture(t *testing.T, backend string) (*Runtime, *Info, string, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	home := filepath.Join(t.TempDir(), "home")
	rt, err := New(home)
	if err != nil {
		t.Fatal(err)
	}
	snapDir := filepath.Join(home, "snapshots", "snap1")
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "ram.bin"), []byte("ram"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "state.bin"), []byte("state"), 0o600); err != nil {
		t.Fatal(err)
	}
	hostPub, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	agentPub, agentPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "key"), hostPriv.Seed(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "agent.pub"), agentPub, 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := rt.allocate("retry-vm", func(info *Info) error {
		info.Backend = backend
		info.CPUs = 2
		info.MemoryMB = 512
		info.DiskMode = DiskModeEphemeral
		info.DiskBase = filepath.Join(snapDir, "ram.bin")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return rt, info, snapDir, hostPub, agentPriv
}

func serveMockForkInitOnce(t *testing.T, port int, hostPub ed25519.PublicKey, agentPriv ed25519.PrivateKey) (cleanup func()) {
	t.Helper()
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("listen mock agent 127.0.0.1:%d: %v", port, err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		var hello proto.Hello
		if proto.ReadLine(br, &hello) != nil {
			return
		}
		ch, cw, err := proto.AgentChallenge(agentPriv, nil, hello, conn, br)
		if err != nil {
			return
		}
		if proto.WriteLine(conn, ch) != nil {
			return
		}
		if _, err := cw.ReadRequest(hostPub); err != nil {
			return
		}
		newAgentPub, _, _ := ed25519.GenerateKey(rand.Reader)
		_ = cw.WriteMessage(proto.FrameResponse, proto.Response{
			OK:          true,
			Version:     proto.Version,
			NewAgentKey: newAgentPub,
		})
	}()
	return func() {
		ln.Close()
		<-done
	}
}

func parseForwardHostPort(t *testing.T, forwards []string) int {
	t.Helper()
	if len(forwards) == 0 {
		t.Fatal("empty forwards slice")
	}
	parts := strings.Split(forwards[0], ":")
	if len(parts) < 3 {
		t.Fatalf("unexpected forward %q", forwards[0])
	}
	p, err := strconv.Atoi(parts[2])
	if err != nil {
		t.Fatalf("parse port from %q: %v", forwards[0], err)
	}
	return p
}

func runRestoreRetrySuite(t *testing.T, backend string, restoreFn func(rt *Runtime, ctx context.Context, info *Info, snapDir string, opts ForkOptions) error) {
	t.Helper()

	t.Run("modeB_bind_conflict_retries_with_fresh_port", func(t *testing.T) {
		rt, info, snapDir, hostPub, agentPriv := setupRestoreRetryFixture(t, backend)
		origAlive := checkVMAlive
		checkVMAlive = func(int, int64) bool { return true }
		defer func() { checkVMAlive = origAlive }()

		// Point vmmPath at a non-existent path to prove Mode B retries WITHOUT falling back to Mode A.
		rt.vmmPath = filepath.Join(t.TempDir(), "should-not-exec")

		var attempts atomic.Int32
		var firstPort, secondPort int
		var stopAgent func()
		defer func() {
			if stopAgent != nil {
				stopAgent()
			}
		}()

		rt.slotClaimer = func(_ context.Context, req SlotClaimRPC) (*SlotClaimResponse, error) {
			n := attempts.Add(1)
			port := parseForwardHostPort(t, req.Forwards)
			if n == 1 {
				firstPort = port
				return nil, fmt.Errorf("bind tcp forward 127.0.0.1:%d -> 1023: Address already in use (os error 98)", port)
			}
			secondPort = port
			stopAgent = serveMockForkInitOnce(t, port, hostPub, agentPriv)
			return &SlotClaimResponse{OK: true, PID: os.Getpid(), PIDStart: procStart(os.Getpid())}, nil
		}

		if err := restoreFn(rt, context.Background(), info, snapDir, ForkOptions{}); err != nil {
			t.Fatalf("expected retry to recover from agentPort bind conflict, got: %v", err)
		}
		if attempts.Load() != 2 {
			t.Fatalf("attempts = %d, want 2", attempts.Load())
		}
		if firstPort == secondPort {
			t.Fatalf("retry reused colliding port %d", firstPort)
		}
		if info.AgentPort != secondPort {
			t.Fatalf("info.AgentPort = %d, want %d", info.AgentPort, secondPort)
		}
	})

	t.Run("modeB_slot_eof_retries_with_fresh_port", func(t *testing.T) {
		rt, info, snapDir, hostPub, agentPriv := setupRestoreRetryFixture(t, backend)
		origAlive := checkVMAlive
		checkVMAlive = func(int, int64) bool { return true }
		defer func() { checkVMAlive = origAlive }()
		rt.vmmPath = filepath.Join(t.TempDir(), "should-not-exec")

		var attempts atomic.Int32
		var stopAgent func()
		defer func() {
			if stopAgent != nil {
				stopAgent()
			}
		}()
		rt.slotClaimer = func(_ context.Context, req SlotClaimRPC) (*SlotClaimResponse, error) {
			n := attempts.Add(1)
			port := parseForwardHostPort(t, req.Forwards)
			if n == 1 {
				return nil, errors.New("read slot claim ack: slot closed control socket before replying")
			}
			stopAgent = serveMockForkInitOnce(t, port, hostPub, agentPriv)
			return &SlotClaimResponse{OK: true, PID: os.Getpid(), PIDStart: procStart(os.Getpid())}, nil
		}

		if err := restoreFn(rt, context.Background(), info, snapDir, ForkOptions{}); err != nil {
			t.Fatalf("expected retry to recover from transient slot EOF, got: %v", err)
		}
		if attempts.Load() != 2 {
			t.Fatalf("attempts = %d, want 2", attempts.Load())
		}
	})

	t.Run("modeA_pre_ready_eof_retries_and_deterministic_err_fails_fast", func(t *testing.T) {
		rt, info, snapDir, _, _ := setupRestoreRetryFixture(t, backend)
		counterFile := filepath.Join(t.TempDir(), "count")

		// Fake VMM script: closes fd 3 with bare EOF on every invocation -> retries vmmRestoreAttempts times and reports clear diagnostic.
		eofVMM := filepath.Join(t.TempDir(), "fake-vmm-eof.sh")
		script := fmt.Sprintf("#!/bin/sh\necho x >> %q\nexit 1\n", counterFile)
		if err := os.WriteFile(eofVMM, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		rt.vmmPath = eofVMM

		err := restoreFn(rt, context.Background(), info, snapDir, ForkOptions{NoDaemon: true})
		if err == nil || !strings.Contains(err.Error(), "VMM closed readiness pipe before signaling READY") {
			t.Fatalf("expected clear readiness EOF diagnostic, got: %v", err)
		}
		raw, rerr := os.ReadFile(counterFile)
		if rerr != nil {
			t.Fatal(rerr)
		}
		gotCount := len(strings.Split(strings.TrimSpace(string(raw)), "\n"))
		if gotCount != vmmRestoreAttempts {
			t.Fatalf("EOF retry count = %d, want %d", gotCount, vmmRestoreAttempts)
		}

		// Deterministic error (user port conflict / arch mismatch) MUST fail fast on attempt 1 with ZERO retries.
		detCounter := filepath.Join(t.TempDir(), "det-count")
		detVMM := filepath.Join(t.TempDir(), "fake-vmm-det.sh")
		detScript := fmt.Sprintf("#!/bin/sh\necho x >> %q\nprintf 'ERR bind tcp forward 0.0.0.0:8080 -> 80: Address already in use\\n' >&3\nexit 1\n", detCounter)
		if err := os.WriteFile(detVMM, []byte(detScript), 0o700); err != nil {
			t.Fatal(err)
		}
		rt.vmmPath = detVMM

		err = restoreFn(rt, context.Background(), info, snapDir, ForkOptions{NoDaemon: true})
		if err == nil || !strings.Contains(err.Error(), "0.0.0.0:8080") {
			t.Fatalf("expected deterministic port conflict error, got: %v", err)
		}
		raw, rerr = os.ReadFile(detCounter)
		if rerr != nil {
			t.Fatal(rerr)
		}
		detGot := len(strings.Split(strings.TrimSpace(string(raw)), "\n"))
		if detGot != 1 {
			t.Fatalf("deterministic error retried %d times, want 1 (fail fast)", detGot)
		}
	})

	t.Run("modeB_stringified_cancel_preserves_context_canceled", func(t *testing.T) {
		rt, info, snapDir, _, _ := setupRestoreRetryFixture(t, backend)
		rt.vmmPath = filepath.Join(t.TempDir(), "should-not-exec")
		ctx, cancel := context.WithCancel(context.Background())
		rt.slotClaimer = func(_ context.Context, _ SlotClaimRPC) (*SlotClaimResponse, error) {
			cancel()
			return nil, errors.New("read slot claim ack: context canceled")
		}
		err := restoreFn(rt, ctx, info, snapDir, ForkOptions{})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected wrapped context.Canceled, got: %v", err)
		}
	})
}

func TestWaitAgentForkUniqueSlowAndFailFast(t *testing.T) {
	origAlive := checkVMAlive
	checkVMAlive = func(int, int64) bool { return true }
	defer func() { checkVMAlive = origAlive }()

	t.Run("slow_fork_init_past_500ms_succeeds_without_rotating_out_of_sync", func(t *testing.T) {
		rt, info, snapDir, hostPub, agentPriv := setupRestoreRetryFixture(t, backendKVM)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		port := ln.Addr().(*net.TCPAddr).Port

		done := make(chan struct{})
		go func() {
			defer close(done)
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			defer conn.Close()
			br := bufio.NewReader(conn)
			var hello proto.Hello
			if proto.ReadLine(br, &hello) != nil {
				return
			}
			ch, cw, err := proto.AgentChallenge(agentPriv, nil, hello, conn, br)
			if err != nil {
				return
			}
			if proto.WriteLine(conn, ch) != nil {
				return
			}
			if _, err := cw.ReadRequest(hostPub); err != nil {
				return
			}
			// Simulate heavily oversubscribed guest completing OpForkInit in 650ms (past old 500ms cap).
			time.Sleep(650 * time.Millisecond)
			newAgentPub, _, _ := ed25519.GenerateKey(rand.Reader)
			_ = cw.WriteMessage(proto.FrameResponse, proto.Response{
				OK:          true,
				Version:     proto.Version,
				NewAgentKey: newAgentPub,
			})
		}()

		readyCh := make(chan error, 1)
		readyCh <- nil
		exited := make(chan struct{})
		err = rt.waitAgentForkUnique(context.Background(), info.ID, snapDir, port, forkUniqueParams{
			Hostname: "slow-vm",
			GuestIP:  "10.0.2.15",
			GuestMAC: "02:dc:72:00:00:01",
		}, readyCh, exited, 10*time.Second)
		<-done
		if err != nil {
			t.Fatalf("slow fork_init failed: %v", err)
		}
	})

	t.Run("wrong_agent_identity_fails_fast", func(t *testing.T) {
		rt, info, snapDir, _, _ := setupRestoreRetryFixture(t, backendKVM)
		_, wrongAgentPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		port := ln.Addr().(*net.TCPAddr).Port

		var accepts atomic.Int32
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				conn, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				accepts.Add(1)
				br := bufio.NewReader(conn)
				var hello proto.Hello
				if proto.ReadLine(br, &hello) == nil {
					if ch, _, err := proto.AgentChallenge(wrongAgentPriv, nil, hello, conn, br); err == nil {
						_ = proto.WriteLine(conn, ch)
					}
				}
				conn.Close()
			}
		}()

		readyCh := make(chan error, 1)
		readyCh <- nil
		exited := make(chan struct{})
		t0 := time.Now()
		err = rt.waitAgentForkUnique(context.Background(), info.ID, snapDir, port, forkUniqueParams{
			Hostname: "mismatch-vm",
			GuestIP:  "10.0.2.15",
			GuestMAC: "02:dc:72:00:00:02",
		}, readyCh, exited, 10*time.Second)
		elapsed := time.Since(t0)
		ln.Close()
		<-done
		if !errors.Is(err, proto.ErrAgentIdentity) {
			t.Fatalf("expected ErrAgentIdentity, got: %v", err)
		}
		if elapsed > 2*time.Second || accepts.Load() != 1 {
			t.Fatalf("expected immediate fail-fast on ErrAgentIdentity (elapsed=%v accepts=%d)", elapsed, accepts.Load())
		}
	})

	t.Run("exited_aborts_inflight_fork_init_immediately", func(t *testing.T) {
		rt, info, snapDir, _, _ := setupRestoreRetryFixture(t, backendKVM)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		port := ln.Addr().(*net.TCPAddr).Port

		accepted := make(chan struct{})
		done := make(chan struct{})
		go func() {
			defer close(done)
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			close(accepted)
			defer conn.Close()
			_, _ = io.Copy(io.Discard, conn)
		}()

		readyCh := make(chan error, 1)
		readyCh <- nil
		exited := make(chan struct{})
		go func() {
			<-accepted
			time.Sleep(50 * time.Millisecond)
			close(exited)
		}()

		t0 := time.Now()
		err = rt.waitAgentForkUnique(context.Background(), info.ID, snapDir, port, forkUniqueParams{
			Hostname: "exit-vm",
			GuestIP:  "10.0.2.15",
			GuestMAC: "02:dc:72:00:00:03",
		}, readyCh, exited, 10*time.Second)
		elapsed := time.Since(t0)
		ln.Close()
		<-done
		if err == nil || !strings.Contains(err.Error(), "VM exited during restore") {
			t.Fatalf("expected VM exited error, got: %v", err)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("expected fast abort on VM exit, took %v", elapsed)
		}
	})
}

func TestForkManyPreservesTriggeringErrorOverSiblingCancel(t *testing.T) {
	backend := defaultRestoreTestBackend()
	if backend == "" {
		t.Skip("no native Rust VMM restore backend on this platform")
	}
	stubRestoreHostChecks(t)
	home := filepath.Join(t.TempDir(), "home")
	rt, err := New(home)
	if err != nil {
		t.Fatal(err)
	}
	snapDir := filepath.Join(home, "snapshots", "snap-err")
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	snap := Snapshot{
		Name:       "snap-err",
		Backend:    backend,
		Arch:       stdruntime.GOARCH,
		OS:         "linux",
		CPUs:       1,
		MemoryMB:   256,
		DiskFormat: "raw",
	}
	if err := writeJSON(filepath.Join(snapDir, "snapshot.json"), &snap); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "disk.img"), make([]byte, 4096), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "ram.bin"), []byte("ram"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "state.bin"), []byte("state"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	agentPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "key"), hostPriv.Seed(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "agent.pub"), agentPub, 0o600); err != nil {
		t.Fatal(err)
	}

	// Slot claimer: fork 1..3 block waiting on ctx cancellation; fork 4 returns a real error.
	// ForkMany MUST report fork 4's real error, never fork 1/8's secondary context.Canceled!
	var callNum atomic.Int32
	rt.slotClaimer = func(ctx context.Context, _ SlotClaimRPC) (*SlotClaimResponse, error) {
		n := callNum.Add(1)
		if n < 4 {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return nil, errors.New("simulated-root-trigger-boom")
	}

	// Fake VMM that fails immediately with deterministic error if Mode A fallback runs for fork 4.
	detVMM := filepath.Join(t.TempDir(), "fake-boom.sh")
	if err := os.WriteFile(detVMM, []byte("#!/bin/sh\nprintf 'ERR simulated-root-trigger-boom\\n' >&3\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	rt.vmmPath = detVMM

	_, err = rt.ForkMany(context.Background(), "snap-err", 4, ForkManyOptions{
		ForkOptions: ForkOptions{DiskMode: DiskModeEphemeral},
	})
	if err == nil {
		t.Fatal("expected ForkMany error")
	}
	if strings.Contains(err.Error(), "context canceled") {
		t.Fatalf("ForkMany masked root error with sibling cancellation: %v", err)
	}
	if !strings.Contains(err.Error(), "simulated-root-trigger-boom") {
		t.Fatalf("ForkMany returned unexpected error: %v", err)
	}
}
