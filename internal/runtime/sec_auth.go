package runtime

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/kido-sh/kido/internal/proto"
)

// agentCred authenticates the CLI to a container's agent: the host key made at boot, and the
// agent identity recorded at the first ping after boot (nil while booting, when the first agent
// that proves a key is recorded).
type agentCred struct {
	key   ed25519.PrivateKey
	agent ed25519.PublicKey
}

func (c *agentCred) handshake(conn net.Conn, br *bufio.Reader, req proto.Request) (*proto.Channel, error) {
	agent, ch, err := proto.ClientHandshake(conn, br, c.key, c.agent, req)
	if err == nil && c.agent == nil {
		c.agent = agent
	}
	return ch, err
}

// authBootArgs makes a fresh host key for one boot of container id and returns the boot-args that
// hand its public half and the boot secret to the guest. Every backend calls it before every boot and
// must keep these boot-args out of every argv: the boot secret is what the host's first contact
// checks before it pins the agent identity.
func (r *Runtime) authBootArgs(id string) ([]string, error) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, err
	}
	for _, f := range []string{"agent.pub", "token"} {
		if err := os.Remove(r.file(id, f)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	}
	if err := writeFileAtomic(r.file(id, "key"), priv.Seed()); err != nil {
		return nil, err
	}
	return []string{"kido_key=" + proto.EncodeKey(pub), "kido_secret=" + proto.EncodeSecret(proto.BootSecret(priv)),
		"kido_port=" + strconv.Itoa(proto.DefaultPort)}, nil
}

func (r *Runtime) hostKey(id string) (ed25519.PrivateKey, error) {
	seed, err := os.ReadFile(r.file(id, "key"))
	if errors.Is(err, fs.ErrNotExist) {
		if _, terr := os.Stat(r.file(id, "token")); terr == nil {
			return nil, fmt.Errorf("container %s was started by an older kido: stop it and start it again", id)
		}
	}
	if err != nil {
		return nil, err
	}
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("container %s: malformed key file", id)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// agentCred returns the credential for talking to the agent of a running container.
func (r *Runtime) agentCred(id string) (*agentCred, error) {
	key, err := r.hostKey(id)
	if err != nil {
		return nil, err
	}
	pub, err := os.ReadFile(r.file(id, "agent.pub"))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("container %s: no agent identity was recorded at boot; restart the container", id)
	}
	return &agentCred{key: key, agent: pub}, nil
}

// waitAgent polls the agent of container id through 127.0.0.1:port until it authenticates, for
// up to readyTimeout, gives up early when exited is closed, and records the agent's identity.
// The port is free when the VM process is started, so another local user can bind it first: nothing
// is sent to it until the VM process itself listens there.
func (r *Runtime) waitAgent(ctx context.Context, id string, port int, exited <-chan struct{}) error {
	return r.waitAgentTimeoutWithReady(ctx, id, port, nil, exited, readyTimeout)
}

func (r *Runtime) waitAgentWithReady(ctx context.Context, id string, port int, readyR *os.File, exited <-chan struct{}) error {
	return r.waitAgentTimeoutWithReady(ctx, id, port, readyR, exited, readyTimeout)
}

func (r *Runtime) waitAgentTimeout(ctx context.Context, id string, port int, exited <-chan struct{}, timeout time.Duration) error {
	return r.waitAgentTimeoutWithReady(ctx, id, port, nil, exited, timeout)
}

func (r *Runtime) waitAgentTimeoutWithReady(ctx context.Context, id string, port int, readyR *os.File, exited <-chan struct{}, timeout time.Duration) error {
	defer func() {
		if readyR != nil {
			readyR.Close()
		}
	}()
	key, err := r.hostKey(id)
	if err != nil {
		return err
	}
	info, err := r.load(id)
	if err != nil {
		return err
	}
	if readyR != nil {
		pipeR := readyR
		readyR = nil
		if err := waitReadyPipe(ctx, pipeR, exited, timeout); err != nil {
			return err
		}
	} else {
		if err := waitListenerTimeout(ctx, info.PID, port, exited, timeout); err != nil {
			return err
		}
	}
	cred := &agentCred{key: key}
	if err := waitReadyTimeout(ctx, port, cred, exited, timeout); err != nil {
		return err
	}
	if !checkVMAlive(info.PID, info.PIDStart) {
		return errors.New("the VM process exited during boot")
	}
	return writeFileAtomic(r.file(id, "agent.pub"), cred.agent)
}

const (
	vmmRestoreAttempts = 3
	vmmRetryBaseDelay  = 10 * time.Millisecond
	readyDrainGrace    = 250 * time.Millisecond
	agentDialTimeout   = 200 * time.Millisecond
)

// vmmReadyErr marks a failure reported before the VMM signaled READY, so restore
// paths can safely retry transient port-bind/handshake races without risking
// duplicate guest execution.
type vmmReadyErr struct {
	err error
}

func (e *vmmReadyErr) Error() string { return e.err.Error() }
func (e *vmmReadyErr) Unwrap() error { return e.err }

func containsExactHostPort(msg, ip string, port int) bool {
	if ip == "" || port <= 0 {
		return false
	}
	needle := fmt.Sprintf("%s:%d", ip, port)
	off := 0
	for {
		idx := strings.Index(msg[off:], needle)
		if idx < 0 {
			return false
		}
		start := off + idx
		end := start + len(needle)
		leftOK := start == 0 || !((msg[start-1] >= '0' && msg[start-1] <= '9') || msg[start-1] == '.' || msg[start-1] == ':')
		rightOK := end == len(msg) || msg[end] < '0' || msg[end] > '9'
		if leftOK && rightOK {
			return true
		}
		off = start + 1
	}
}

func isRetryableAgentBindErr(err error, agentPort int) bool {
	if err == nil || agentPort <= 0 {
		return false
	}
	msg := err.Error()
	lower := strings.ToLower(msg)
	if !strings.Contains(lower, "address already in use") &&
		!strings.Contains(lower, "address in use") &&
		!strings.Contains(lower, "eaddrinuse") {
		return false
	}
	return containsExactHostPort(msg, "127.0.0.1", agentPort)
}

func isRetryablePreReadyErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if errors.Is(err, io.EOF) {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "slot closed control socket before replying") ||
		strings.Contains(lower, "read slot claim ack: eof") ||
		strings.Contains(lower, "read slot claim ack: connection reset by peer") ||
		strings.Contains(lower, "vmm closed readiness pipe before signaling ready") ||
		strings.Contains(lower, "send claim to slot: broken pipe") ||
		strings.Contains(lower, "send claim to slot: connection reset by peer")
}

func resetRestoreAttemptDir(dir string) error {
	for _, f := range []string{"vmm.state", "vmm.state.tmp", "control.sock", "console.log.1"} {
		if err := os.Remove(filepath.Join(dir, f)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	for _, f := range []string{"console.log", "vmm.log"} {
		if err := os.WriteFile(filepath.Join(dir, f), nil, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// waitReadyPipe blocks until kido-vmm writes "READY\n" (or "ERR ...\n") to its --ready-fd pipe,
// avoiding polling sleep backoff on the hot fork path.
func waitReadyPipe(ctx context.Context, r *os.File, exited <-chan struct{}, timeout time.Duration) error {
	ch := make(chan error, 1)
	go func() {
		line, err := bufio.NewReader(io.LimitReader(r, 4096)).ReadString('\n')
		r.Close()
		line = strings.TrimSpace(line)
		if line == "READY" || line == "CLAIMED ok" {
			ch <- nil
			return
		}
		if msg, ok := strings.CutPrefix(line, "ERR "); ok {
			ch <- errors.New(Sanitize(msg))
			return
		}
		if err != nil {
			if line == "" && errors.Is(err, io.EOF) {
				ch <- fmt.Errorf("VMM closed readiness pipe before signaling READY: %w", io.EOF)
				return
			}
			ch <- err
			return
		}
		ch <- fmt.Errorf("unexpected VMM readiness signal %q", Sanitize(line))
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-ch:
		if err == nil {
			return nil
		}
		return &vmmReadyErr{err: err}
	case <-exited:
		// Give the pipe reader a brief grace window to drain any buffered ERR line
		// written right before process exit so we do not lose diagnostics to a select race.
		drain := time.NewTimer(readyDrainGrace)
		defer drain.Stop()
		select {
		case err := <-ch:
			if err == nil {
				return nil
			}
			return &vmmReadyErr{err: err}
		case <-drain.C:
			r.Close()
			return &vmmReadyErr{err: errors.New("the VM exited before signaling readiness")}
		}
	case <-ctx.Done():
		r.Close()
		return ctx.Err()
	case <-timer.C:
		r.Close()
		return fmt.Errorf("VMM did not signal readiness within %s", timeout)
	}
}

func readSnapshotCreds(snapDir string) (*agentCred, error) {
	keyFile, err := openNoFollowReadOnly(filepath.Join(snapDir, "key"))
	if err != nil {
		return nil, fmt.Errorf("open snapshot key: %w", err)
	}
	defer keyFile.Close()
	seed, err := io.ReadAll(io.LimitReader(keyFile, ed25519.SeedSize+1))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("snapshot has malformed key file")
	}
	pubFile, err := openNoFollowReadOnly(filepath.Join(snapDir, "agent.pub"))
	if err != nil {
		return nil, fmt.Errorf("open snapshot agent.pub: %w", err)
	}
	defer pubFile.Close()
	pub, err := io.ReadAll(io.LimitReader(pubFile, ed25519.PublicKeySize+1))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("snapshot has malformed agent.pub file")
	}
	return &agentCred{key: ed25519.NewKeyFromSeed(seed), agent: ed25519.PublicKey(pub)}, nil
}

// forkUniqueParams describes the mandatory per-fork uniqueness material injected via OpForkInit.
type forkUniqueParams struct {
	Hostname string
	GuestIP  string
	GuestMAC string
}

// errForkInitUnsupported is returned when an older guest agent rejects OpForkInit as an unknown op.
var errForkInitUnsupported = errors.New("guest agent does not support fork_init")

// checkVMAlive can be overridden in unit tests that exercise waitAgentForkUnique without spawning kido-vmm.
var checkVMAlive = processAlive

// waitAgentForkUnique waits for VMM readiness (event-driven via readyCh when available), then
// executes the mandatory OpForkInit control frame over the sealed channel to inject 64 bytes of
// fresh host CSPRNG entropy into guest /dev/random, rotate host and agent Ed25519 keys, rotate
// the per-VM auth token, and set hostname/MAC/IP before persisting the new unique credentials.
func (r *Runtime) waitAgentForkUnique(
	ctx context.Context,
	id string,
	snapDir string,
	port int,
	params forkUniqueParams,
	readyCh <-chan error,
	exited <-chan struct{},
	timeout time.Duration,
) error {
	snapCred, err := readSnapshotCreds(snapDir)
	if err != nil {
		return err
	}
	defer clear(snapCred.key)
	info, err := r.load(id)
	if err != nil {
		return err
	}

	if readyCh != nil {
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		select {
		case err := <-readyCh:
			if err != nil {
				return err
			}
		case <-exited:
			drain := time.NewTimer(2 * readyDrainGrace)
			defer drain.Stop()
			select {
			case err := <-readyCh:
				if err != nil {
					return err
				}
			case <-drain.C:
			}
			return errors.New("the VM exited during restore")
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return fmt.Errorf("VMM did not become ready within %s", timeout)
		}
	} else {
		if err := waitListenerFast(ctx, info.PID, port, exited, timeout); err != nil {
			return err
		}
	}

	// Generate fresh per-VM uniqueness material before contacting the guest.
	entropy := make([]byte, proto.ForkEntropySize)
	if _, err := rand.Read(entropy); err != nil {
		return fmt.Errorf("generate fork entropy: %w", err)
	}
	defer clear(entropy)

	authToken := make([]byte, proto.ForkTokenSize)
	if _, err := rand.Read(authToken); err != nil {
		return fmt.Errorf("generate fork auth token: %w", err)
	}
	defer clear(authToken)

	forkTxID := make([]byte, proto.ForkTxIDSize)
	if _, err := rand.Read(forkTxID); err != nil {
		return fmt.Errorf("generate fork tx id: %w", err)
	}
	defer clear(forkTxID)

	newPub, newPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate fork host key: %w", err)
	}
	defer clear(newPriv)

	req := proto.Request{
		Op:         proto.OpForkInit,
		Entropy:    entropy,
		NewHostKey: newPub,
		AuthToken:  authToken,
		ForkTxID:   forkTxID,
		Hostname:   params.Hostname,
		GuestIP:    params.GuestIP,
		GuestMAC:   params.GuestMAC,
		UnixTime:   time.Now().Unix(),
	}

	attemptCtx, cancelAttempt := context.WithCancel(ctx)
	defer cancelAttempt()
	if exited != nil {
		go func() {
			select {
			case <-exited:
				cancelAttempt()
			case <-attemptCtx.Done():
			}
		}()
	}

	overallDeadline := effectiveDeadline(ctx, timeout)
	backoff := 200 * time.Microsecond
	var last error
	for time.Now().Before(overallDeadline) {
		select {
		case <-exited:
			return errors.New("the VM exited during restore")
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		if time.Until(overallDeadline) <= 0 {
			break
		}
		req.UnixTime = time.Now().Unix()
		newAgentKey, ferr := forkInit(attemptCtx, port, snapCred, req, agentDialTimeout, overallDeadline)
		if ferr == nil {
			if len(newAgentKey) != ed25519.PublicKeySize {
				return errors.New("fork_init returned malformed agent identity key")
			}
			if bytes.Equal(newAgentKey, snapCred.agent) {
				return errors.New("fork_init failed to rotate guest agent identity key")
			}
			if !checkVMAlive(info.PID, info.PIDStart) {
				return errors.New("the VM process exited during restore")
			}
			if err := writeFileAtomic(r.file(id, "key"), newPriv.Seed()); err != nil {
				return fmt.Errorf("persist rotated fork host key: %w", err)
			}
			if err := writeFileAtomic(r.file(id, "agent.pub"), newAgentKey); err != nil {
				return fmt.Errorf("persist rotated fork agent identity: %w", err)
			}
			return nil
		}
		select {
		case <-exited:
			return errors.New("the VM exited during restore")
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		if errors.Is(ferr, proto.ErrAgentIdentity) || errors.Is(ferr, proto.ErrOlderAgent) || errors.Is(ferr, proto.ErrUnauthorized) {
			return ferr
		}
		if strings.Contains(ferr.Error(), "unknown op") {
			return fmt.Errorf("%w: %v", errForkInitUnsupported, ferr)
		}
		last = ferr
		select {
		case <-exited:
			return errors.New("the VM exited during restore")
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		if backoff < 2*time.Millisecond {
			backoff *= 2
			if backoff > 2*time.Millisecond {
				backoff = 2 * time.Millisecond
			}
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if cd, ok := ctx.Deadline(); ok && !time.Now().Before(cd) {
		return context.DeadlineExceeded
	}
	if last != nil {
		return fmt.Errorf("restored guest agent did not complete fork_init within %s (last error: %w)", timeout, last)
	}
	return fmt.Errorf("restored guest agent did not complete fork_init within %s", timeout)
}

// waitAgentPinned polls the restored agent of a forked container using its already-pinned
// host key and agent public key, with low-latency event readiness when readyCh is provided.
func (r *Runtime) waitAgentPinned(ctx context.Context, id string, port int, exited <-chan struct{}, timeout time.Duration) error {
	return r.waitAgentPinnedWithReady(ctx, id, port, nil, exited, timeout)
}

func (r *Runtime) waitAgentPinnedWithReady(ctx context.Context, id string, port int, readyCh <-chan error, exited <-chan struct{}, timeout time.Duration) error {
	cred, err := r.agentCred(id)
	if err != nil {
		return err
	}
	info, err := r.load(id)
	if err != nil {
		return err
	}
	if readyCh != nil {
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		select {
		case err := <-readyCh:
			if err != nil {
				return err
			}
		case <-exited:
			drain := time.NewTimer(2 * readyDrainGrace)
			defer drain.Stop()
			select {
			case err := <-readyCh:
				if err != nil {
					return err
				}
			case <-drain.C:
			}
			return errors.New("the VM exited during restore")
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return fmt.Errorf("VMM did not become ready within %s", timeout)
		}
	} else {
		if err := waitListenerFast(ctx, info.PID, port, exited, timeout); err != nil {
			return err
		}
	}

	attemptCtx, cancelAttempt := context.WithCancel(ctx)
	defer cancelAttempt()
	if exited != nil {
		go func() {
			select {
			case <-exited:
				cancelAttempt()
			case <-attemptCtx.Done():
			}
		}()
	}

	overallDeadline := effectiveDeadline(ctx, timeout)
	backoff := 200 * time.Microsecond
	var last error
	for time.Now().Before(overallDeadline) {
		select {
		case <-exited:
			return errors.New("the VM exited during restore")
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		if time.Until(overallDeadline) <= 0 {
			break
		}
		if last = pingWithDeadline(attemptCtx, port, cred, agentDialTimeout, overallDeadline); last == nil {
			if !checkVMAlive(info.PID, info.PIDStart) {
				return errors.New("the VM process exited during restore")
			}
			return nil
		}
		select {
		case <-exited:
			return errors.New("the VM exited during restore")
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		if errors.Is(last, proto.ErrAgentIdentity) || errors.Is(last, proto.ErrOlderAgent) || errors.Is(last, proto.ErrUnauthorized) {
			return last
		}
		select {
		case <-exited:
			return errors.New("the VM exited during restore")
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		if backoff < 2*time.Millisecond {
			backoff *= 2
			if backoff > 2*time.Millisecond {
				backoff = 2 * time.Millisecond
			}
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if cd, ok := ctx.Deadline(); ok && !time.Now().Before(cd) {
		return context.DeadlineExceeded
	}
	if last != nil {
		return fmt.Errorf("restored guest agent did not answer within %s (last error: %w)", timeout, last)
	}
	return fmt.Errorf("restored guest agent did not answer within %s", timeout)
}

func waitListenerFast(ctx context.Context, pid, port int, exited <-chan struct{}, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	start := time.Now()
	for {
		ok, err := processListensLoopback(ctx, pid, port)
		if err == nil && ok {
			return nil
		}
		delay := 2 * time.Millisecond
		if time.Since(start) > 200*time.Millisecond {
			delay = 10 * time.Millisecond
		}
		select {
		case <-exited:
			return fmt.Errorf("the VM process exited before it listened on the agent port 127.0.0.1:%d; another process may have taken that port", port)
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
		if time.Now().After(deadline) {
			if err != nil {
				return fmt.Errorf("the VM process does not listen on the agent port 127.0.0.1:%d (%v)", port, err)
			}
			return fmt.Errorf("the VM process does not listen on the agent port 127.0.0.1:%d", port)
		}
	}
}

// waitListener waits until process pid listens on 127.0.0.1:port. Once it does, the kernel keeps
// every other process off that address and port.
func waitListener(ctx context.Context, pid, port int, exited <-chan struct{}) error {
	return waitListenerTimeout(ctx, pid, port, exited, readyTimeout)
}

func waitListenerTimeout(ctx context.Context, pid, port int, exited <-chan struct{}, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		ok, err := processListensLoopback(ctx, pid, port)
		if err == nil && ok {
			return nil
		}
		select {
		case <-exited:
			return fmt.Errorf("the VM process exited before it listened on the agent port 127.0.0.1:%d; another process may have taken that port", port)
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			if err != nil {
				return fmt.Errorf("the VM process does not listen on the agent port 127.0.0.1:%d (%v)", port, err)
			}
			return fmt.Errorf("the VM process does not listen on the agent port 127.0.0.1:%d", port)
		}
	}
}

// shutdownAgent asks the agent of container id to power the guest off.
func (r *Runtime) shutdownAgent(id string, port int) error {
	cred, err := r.agentCred(id)
	if err != nil {
		return err
	}
	return shutdown(port, cred)
}
