//go:build darwin

package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kido-sh/kido/internal/proto"
)

// startKeyAgent runs a second agent, in key mode, for the tests in this file.
func startKeyAgent(t *testing.T) (string, ed25519.PrivateKey) { return startAgent(t, true) }

// startAgent runs a second agent in key mode, given the boot secret of its host key or not.
func startAgent(t *testing.T, withSecret bool) (string, ed25519.PrivateKey) {
	t.Helper()
	localOnly(t)
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"--listen", "127.0.0.1:0", "--key", proto.EncodeKey(pub)}
	if withSecret {
		args = append(args, "--secret", proto.EncodeSecret(proto.BootSecret(priv)))
	}
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(), "KIDO_AGENT_TEST_MAIN=1")
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	sc := bufio.NewScanner(stderr)
	re := regexp.MustCompile(`listening on (\S+) .*key authentication`)
	for sc.Scan() {
		if m := re.FindStringSubmatch(sc.Text()); m != nil {
			go io.Copy(io.Discard, stderr)
			return m[1], priv
		}
	}
	t.Fatal("key agent did not start")
	return "", nil
}

func keyRequest(t *testing.T, addr string, key ed25519.PrivateKey, agent ed25519.PublicKey, req proto.Request) (ed25519.PublicKey, proto.Response, error) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(conn)
	got, ch, err := proto.ClientHandshake(conn, br, key, agent, req)
	if err != nil {
		return nil, proto.Response{}, err
	}
	var resp proto.Response
	err = ch.ReadMessage(proto.FrameResponse, &resp)
	return got, resp, err
}

func TestKeyAuth(t *testing.T) {
	addr, key := startKeyAgent(t)
	agent, resp, err := keyRequest(t, addr, key, nil, proto.Request{Op: proto.OpPing})
	if err != nil || !resp.OK {
		t.Fatalf("ping: %v %+v", err, resp)
	}
	if _, resp, err = keyRequest(t, addr, key, agent, proto.Request{Op: proto.OpPing}); err != nil || !resp.OK {
		t.Fatalf("ping with the recorded agent key: %v %+v", err, resp)
	}

	_, other, _ := ed25519.GenerateKey(nil)
	if _, resp, err = keyRequest(t, addr, other, agent, proto.Request{Op: proto.OpPing}); err != nil || resp.OK || resp.Error != "unauthorized" {
		t.Fatalf("wrong host key: %v %+v", err, resp)
	}
	impostor, _, _ := ed25519.GenerateKey(nil)
	if _, _, err = keyRequest(t, addr, key, impostor, proto.Request{Op: proto.OpPing}); !errors.Is(err, proto.ErrAgentIdentity) {
		t.Fatalf("unexpected agent key accepted: %v", err)
	}
}

// tamperWriter flips one bit of the write numbered n, at offset off, and records what it passes on.
type tamperWriter struct {
	w      io.Writer
	n, off int
	writes int
	sent   bytes.Buffer
}

func (t *tamperWriter) Write(p []byte) (int, error) {
	if t.writes == t.n {
		p = bytes.Clone(p)
		p[t.off] ^= 0x20
	}
	t.writes++
	t.sent.Write(p)
	return t.w.Write(p)
}

// handshakeThrough runs a ping handshake whose writes go through tw and returns the client's
// error reading the response.
func handshakeThrough(t *testing.T, addr string, key ed25519.PrivateKey, tw *tamperWriter) error {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	tw.w = conn
	_, ch, err := proto.ClientHandshake(tw, bufio.NewReader(conn), key, nil, proto.Request{Op: proto.OpPing})
	if err != nil {
		t.Fatal(err)
	}
	var resp proto.Response
	return ch.ReadMessage(proto.FrameResponse, &resp)
}

func TestKeyAuthRefusesReplayAndTampering(t *testing.T) {
	addr, key := startKeyAgent(t)
	clean := &tamperWriter{n: -1}
	if err := handshakeThrough(t, addr, key, clean); err != nil {
		t.Fatal(err)
	}
	for _, off := range []int{0, 1, 5, 40} {
		if err := handshakeThrough(t, addr, key, &tamperWriter{n: 1, off: off}); err == nil {
			t.Fatalf("a request with a bit flipped at %d was answered", off)
		}
	}

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	conn.Write(clean.sent.Bytes())
	br := bufio.NewReader(conn)
	var c proto.Challenge
	if err := proto.ReadLine(br, &c); err != nil || len(c.Eph) == 0 {
		t.Fatalf("replayed hello: no challenge: %v", err)
	}
	if rest, err := io.ReadAll(br); len(rest) != 0 || isTimeout(err) {
		t.Fatalf("replayed request: got %d bytes (%v), want the connection closed without an answer", len(rest), err)
	}
}

func TestKeyAuthRefusesOldClientHello(t *testing.T) {
	addr, _ := startKeyAgent(t)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	proto.WriteLine(conn, proto.Hello{Op: proto.OpHello, Nonce: proto.NewNonce()})
	var c proto.Challenge
	if err := proto.ReadLine(bufio.NewReader(conn), &c); err != nil || len(c.Nonce) != 0 || c.Error != proto.NeedsNewerCLI {
		t.Fatalf("%v %+v", err, c)
	}
}

func TestKeyAuthTellsOldClients(t *testing.T) {
	addr, _ := startKeyAgent(t)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	proto.WriteLine(conn, proto.Request{Op: proto.OpPing})
	var resp proto.Response
	if err := proto.ReadLine(bufio.NewReader(conn), &resp); err != nil || resp.OK || resp.Error != proto.NeedsNewerCLI {
		t.Fatalf("%v %+v", err, resp)
	}
}

func TestPreAuthLimits(t *testing.T) {
	addr, key := startKeyAgent(t)
	dial := func() net.Conn {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	closedSoon := func(c net.Conn, d time.Duration) bool {
		c.SetReadDeadline(time.Now().Add(d))
		_, err := c.Read(make([]byte, 1))
		return err != nil && !isTimeout(err)
	}

	var idle []net.Conn
	for range maxPreAuth {
		idle = append(idle, dial())
	}
	time.Sleep(100 * time.Millisecond)
	extra := dial()
	if !closedSoon(idle[0], time.Second) {
		t.Fatal("the oldest unauthenticated connection was not evicted for a new one")
	}
	if closedSoon(extra, 100*time.Millisecond) {
		t.Fatal("the new connection was refused")
	}
	var last net.Conn
	for range 3 * maxPreAuth {
		last = dial()
	}
	lastAt := time.Now()
	for i := range 5 {
		if _, resp, err := keyRequest(t, addr, key, nil, proto.Request{Op: proto.OpPing}); err != nil || !resp.OK {
			t.Fatalf("ping %d while %d idle connections are held: %v %+v", i, 4*maxPreAuth, err, resp)
		}
	}
	if !closedSoon(extra, time.Second) {
		t.Fatal("an old idle connection survived newer ones")
	}
	if !closedSoon(last, preAuthTimeout+2*time.Second) {
		t.Fatal("idle unauthenticated connection still open")
	}
	if d := time.Since(lastAt); d < preAuthTimeout-time.Second/2 || d > preAuthTimeout+time.Second {
		t.Fatalf("idle connection closed after %s, want about %s", d, preAuthTimeout)
	}

	long := dial()
	long.SetDeadline(time.Now().Add(preAuthTimeout - time.Second/2))
	go io.WriteString(long, strings.Repeat("x", proto.MaxLine+1024))
	if line, err := bufio.NewReader(long).ReadString('\n'); err == nil || isTimeout(err) {
		t.Fatalf("oversized hello: got %q, %v; want the connection closed before the deadline", line, err)
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func startAgentWithEnv(t *testing.T, extraEnv []string) (string, ed25519.PrivateKey) {
	t.Helper()
	localOnly(t)
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	args := []string{
		"--listen", "127.0.0.1:0",
		"--key", proto.EncodeKey(pub),
		"--secret", proto.EncodeSecret(proto.BootSecret(priv)),
	}
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(), append([]string{"KIDO_AGENT_TEST_MAIN=1"}, extraEnv...)...)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	sc := bufio.NewScanner(stderr)
	re := regexp.MustCompile(`listening on (\S+) .*key authentication`)
	for sc.Scan() {
		if m := re.FindStringSubmatch(sc.Text()); m != nil {
			go io.Copy(io.Discard, stderr)
			return m[1], priv
		}
	}
	t.Fatal("fork agent did not start")
	return "", nil
}

func TestForkInitTenConcurrentUniqueEntropyAndKeyRotation(t *testing.T) {
	dir := t.TempDir()
	const N = 10

	type outcome struct {
		entropyHex  string
		agentKeyHex string
		err         error
	}
	outcomes := make([]outcome, N)
	var wg sync.WaitGroup

	for i := range N {
		entPath := filepath.Join(dir, fmt.Sprintf("entropy-%d.bin", i))
		if err := os.WriteFile(entPath, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		addr, initKey := startAgentWithEnv(t, []string{"KIDO_AGENT_ENTROPY_PATH=" + entPath})

		wg.Add(1)
		go func(idx int, addr string, initKey ed25519.PrivateKey, entPath string) {
			defer wg.Done()

			initAgent, resp, err := keyRequest(t, addr, initKey, nil, proto.Request{Op: proto.OpPing})
			if err != nil || !resp.OK {
				outcomes[idx].err = fmt.Errorf("initial ping: %v %+v", err, resp)
				return
			}

			// Malformed fork_init (wrong entropy size) must fail and preserve credentials.
			_, badResp, err := keyRequest(t, addr, initKey, initAgent, proto.Request{
				Op:         proto.OpForkInit,
				Entropy:    []byte("too-short"),
				NewHostKey: make([]byte, ed25519.PublicKeySize),
				AuthToken:  make([]byte, proto.ForkTokenSize),
			})
			if err != nil || badResp.OK {
				outcomes[idx].err = fmt.Errorf("expected malformed fork_init rejection, got err=%v resp=%+v", err, badResp)
				return
			}

			ent := make([]byte, proto.ForkEntropySize)
			tok := make([]byte, proto.ForkTokenSize)
			_, _ = rand.Read(ent)
			_, _ = rand.Read(tok)
			newHostPub, newHostPriv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				outcomes[idx].err = err
				return
			}

			_, fresp, err := keyRequest(t, addr, initKey, initAgent, proto.Request{
				Op:         proto.OpForkInit,
				Entropy:    ent,
				NewHostKey: newHostPub,
				AuthToken:  tok,
			})
			if err != nil || !fresp.OK {
				outcomes[idx].err = fmt.Errorf("fork_init: %v %+v", err, fresp)
				return
			}
			if len(fresp.NewAgentKey) != ed25519.PublicKeySize {
				outcomes[idx].err = fmt.Errorf("bad NewAgentKey length %d", len(fresp.NewAgentKey))
				return
			}
			if bytes.Equal(fresp.NewAgentKey, initAgent) {
				outcomes[idx].err = errors.New("agent identity key was not rotated on fork_init")
				return
			}

			// Old snapshot host key must immediately be rejected as unauthorized.
			_, oldResp, err := keyRequest(t, addr, initKey, ed25519.PublicKey(fresp.NewAgentKey), proto.Request{Op: proto.OpPing})
			if err != nil || oldResp.OK || oldResp.Error != "unauthorized" {
				outcomes[idx].err = fmt.Errorf("old host key was not rejected: err=%v resp=%+v", err, oldResp)
				return
			}

			// New rotated host key + new agent identity must immediately authenticate Ping.
			_, okResp, err := keyRequest(t, addr, newHostPriv, ed25519.PublicKey(fresp.NewAgentKey), proto.Request{Op: proto.OpPing})
			if err != nil || !okResp.OK {
				outcomes[idx].err = fmt.Errorf("rotated ping failed: err=%v resp=%+v", err, okResp)
				return
			}

			gotEnt, err := os.ReadFile(entPath)
			if err != nil || !bytes.Equal(gotEnt, ent) {
				outcomes[idx].err = fmt.Errorf("entropy file mismatch: err=%v len=%d", err, len(gotEnt))
				return
			}

			outcomes[idx].entropyHex = hex.EncodeToString(gotEnt)
			outcomes[idx].agentKeyHex = hex.EncodeToString(fresp.NewAgentKey)
		}(i, addr, initKey, entPath)
	}
	wg.Wait()

	entSet := make(map[string]bool)
	keySet := make(map[string]bool)
	for i, o := range outcomes {
		if o.err != nil {
			t.Fatalf("fork %d: %v", i, o.err)
		}
		if entSet[o.entropyHex] {
			t.Fatalf("duplicate entropy across forks!")
		}
		entSet[o.entropyHex] = true
		if keySet[o.agentKeyHex] {
			t.Fatalf("duplicate rotated agent identity key across forks!")
		}
		keySet[o.agentKeyHex] = true
	}
}

// startDropFirstReplyProxy proxies TCP to targetAddr, forwarding Challenge on connection 1 and
// waiting for the agent's sealed FrameResponse bytes before dropping both sockets so the client
// observes mid-reply EOF strictly AFTER the agent mutated state.
func startDropFirstReplyProxy(t *testing.T, targetAddr string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		var connNum int
		for {
			clientConn, err := ln.Accept()
			if err != nil {
				return
			}
			connNum++
			dropReply := connNum == 1
			go func(c net.Conn, drop bool) {
				defer c.Close()
				up, err := net.Dial("tcp", targetAddr)
				if err != nil {
					return
				}
				defer up.Close()
				if !drop {
					go func() {
						_, _ = io.Copy(up, c)
						if tc, ok := up.(*net.TCPConn); ok {
							_ = tc.CloseWrite()
						}
					}()
					_, _ = io.Copy(c, up)
					return
				}
				go func() {
					_, _ = io.Copy(up, c)
				}()
				upReader := bufio.NewReader(up)
				challengeLine, err := upReader.ReadBytes('\n')
				if err != nil {
					return
				}
				if _, err := c.Write(challengeLine); err != nil {
					return
				}
				// Wait for at least 1 byte of the sealed FrameResponse so we know the agent
				// completed OpForkInit and rotated keys, then drop the connection before delivery.
				var one [1]byte
				_, _ = io.ReadFull(upReader, one[:])
			}(clientConn, dropReply)
		}
	}()
	return ln.Addr().String()
}

func TestForkInitIdempotencyAndSecurityInvariants(t *testing.T) {
	dir := t.TempDir()
	entPath := filepath.Join(dir, "entropy.bin")
	if err := os.WriteFile(entPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	addr, oldHostPriv := startAgentWithEnv(t, []string{"KIDO_AGENT_ENTROPY_PATH=" + entPath})

	oldAgentPub, resp, err := keyRequest(t, addr, oldHostPriv, nil, proto.Request{Op: proto.OpPing})
	if err != nil || !resp.OK {
		t.Fatalf("initial ping: %v %+v", err, resp)
	}

	ent1 := make([]byte, proto.ForkEntropySize)
	tok1 := make([]byte, proto.ForkTokenSize)
	txID := make([]byte, proto.ForkTxIDSize)
	_, _ = rand.Read(ent1)
	_, _ = rand.Read(tok1)
	_, _ = rand.Read(txID)
	newHostPub, newHostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// Test 1 (Drop-reply recovery): drop connection 1 AFTER guest executes OpForkInit & rotates keys.
	proxyAddr := startDropFirstReplyProxy(t, addr)
	forkReq := proto.Request{
		Op:         proto.OpForkInit,
		Entropy:    ent1,
		NewHostKey: newHostPub,
		AuthToken:  tok1,
		ForkTxID:   txID,
	}
	if _, _, err := keyRequest(t, proxyAddr, oldHostPriv, oldAgentPub, forkReq); err == nil {
		t.Fatal("expected dropped reply error on attempt 1")
	}

	// Verify attempt 1 actually ran on the agent (entropy written).
	gotEnt1, err := os.ReadFile(entPath)
	if err != nil || !bytes.Equal(gotEnt1, ent1) {
		t.Fatalf("attempt 1 did not write entropy before drop: err=%v len=%d", err, len(gotEnt1))
	}

	// Test 2 (Security rejection BEFORE confirmation):
	// (2a) prev_host_key + DIFFERENT ForkTxID -> strictly rejected.
	badTxID := bytes.Clone(txID)
	badTxID[0] ^= 0x01
	if _, r, err := keyRequest(t, addr, oldHostPriv, oldAgentPub, proto.Request{
		Op:         proto.OpForkInit,
		Entropy:    ent1,
		NewHostKey: newHostPub,
		AuthToken:  tok1,
		ForkTxID:   badTxID,
	}); err != nil || r.OK || r.Error != proto.ErrUnauthorized.Error() {
		t.Fatalf("different ForkTxID must be rejected as unauthorized: err=%v resp=%+v", err, r)
	}

	// (2b) prev_host_key + empty ForkTxID -> strictly rejected.
	if _, r, err := keyRequest(t, addr, oldHostPriv, oldAgentPub, proto.Request{
		Op:         proto.OpForkInit,
		Entropy:    ent1,
		NewHostKey: newHostPub,
		AuthToken:  tok1,
	}); err != nil || r.OK || r.Error != proto.ErrUnauthorized.Error() {
		t.Fatalf("empty ForkTxID must be rejected as unauthorized: err=%v resp=%+v", err, r)
	}

	// (2c) prev_host_key + SAME ForkTxID + DIFFERENT NewHostKey -> strictly rejected.
	otherHostPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, r, err := keyRequest(t, addr, oldHostPriv, oldAgentPub, proto.Request{
		Op:         proto.OpForkInit,
		Entropy:    ent1,
		NewHostKey: otherHostPub,
		AuthToken:  tok1,
		ForkTxID:   txID,
	}); err != nil || r.OK || r.Error != proto.ErrUnauthorized.Error() {
		t.Fatalf("different NewHostKey must be rejected as unauthorized: err=%v resp=%+v", err, r)
	}

	// (2d) prev_host_key + OpPing -> strictly rejected.
	if _, r, err := keyRequest(t, addr, oldHostPriv, oldAgentPub, proto.Request{
		Op:       proto.OpPing,
		ForkTxID: txID,
	}); err != nil || r.OK || r.Error != proto.ErrUnauthorized.Error() {
		t.Fatalf("OpPing with prev_host_key must be rejected as unauthorized: err=%v resp=%+v", err, r)
	}

	// (2e) prev_host_key + OpExec -> strictly rejected.
	if _, r, err := keyRequest(t, addr, oldHostPriv, oldAgentPub, proto.Request{
		Op:       proto.OpExec,
		Args:     []string{"/bin/echo", "pwned"},
		ForkTxID: txID,
	}); err != nil || r.OK || r.Error != proto.ErrUnauthorized.Error() {
		t.Fatalf("OpExec with prev_host_key must be rejected as unauthorized: err=%v resp=%+v", err, r)
	}

	// (2e2) prev_host_key + OpShutdown and unknown op -> strictly rejected (and agent stays up).
	if _, r, err := keyRequest(t, addr, oldHostPriv, oldAgentPub, proto.Request{
		Op:       proto.OpShutdown,
		ForkTxID: txID,
	}); err != nil || r.OK || r.Error != proto.ErrUnauthorized.Error() {
		t.Fatalf("OpShutdown with prev_host_key must be rejected as unauthorized: err=%v resp=%+v", err, r)
	}
	if _, r, err := keyRequest(t, addr, oldHostPriv, oldAgentPub, proto.Request{
		Op:       "bogus_op",
		ForkTxID: txID,
	}); err != nil || r.OK || r.Error != proto.ErrUnauthorized.Error() {
		t.Fatalf("unknown op with prev_host_key must be rejected as unauthorized: err=%v resp=%+v", err, r)
	}

	// (2e3) Challenge.Proof MUST be omitted on prev_identity handshakes, and non-32B Hello.AgentKey
	// must NOT select prev_identity.
	{
		x25519Base := make([]byte, 32)
		x25519Base[0] = 9
		c2, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c2.Close()
		c2.SetDeadline(time.Now().Add(5 * time.Second))
		if err := proto.WriteLine(c2, proto.Hello{
			Op:       proto.OpHello,
			Nonce:    proto.NewNonce(),
			Eph:      x25519Base,
			AgentKey: oldAgentPub,
		}); err != nil {
			t.Fatal(err)
		}
		var ch proto.Challenge
		if err := proto.ReadLine(bufio.NewReader(c2), &ch); err != nil {
			t.Fatalf("read prev_identity challenge: %v", err)
		}
		if !bytes.Equal(ch.Key, oldAgentPub) {
			t.Fatalf("expected prev_identity key %x, got %x", oldAgentPub, ch.Key)
		}
		if len(ch.Proof) != 0 {
			t.Fatalf("prev_identity challenge must not include boot proof, got %d bytes", len(ch.Proof))
		}

		c3, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c3.Close()
		c3.SetDeadline(time.Now().Add(5 * time.Second))
		if err := proto.WriteLine(c3, proto.Hello{
			Op:       proto.OpHello,
			Nonce:    proto.NewNonce(),
			Eph:      x25519Base,
			AgentKey: []byte("too-short-key"),
		}); err != nil {
			t.Fatal(err)
		}
		var ch3 proto.Challenge
		if err := proto.ReadLine(bufio.NewReader(c3), &ch3); err != nil {
			t.Fatalf("read malformed-agent_key challenge: %v", err)
		}
		if bytes.Equal(ch3.Key, oldAgentPub) {
			t.Fatal("malformed Hello.AgentKey must not select prev_identity")
		}
	}

	// (2f) Cross-domain mix: prev_agent_pub in Hello + new_host_priv signature -> strictly rejected.
	if _, r, err := keyRequest(t, addr, newHostPriv, oldAgentPub, forkReq); err != nil || r.OK || r.Error != proto.ErrUnauthorized.Error() {
		t.Fatalf("new_host_priv on prev_agent_pub handshake must be rejected: err=%v resp=%+v", err, r)
	}

	// Legitimate retry with SAME ForkTxID & NewHostKey MUST succeed and NOT re-apply side effects!
	entDifferent := bytes.Repeat([]byte{0x5A}, proto.ForkEntropySize)
	retryReq := forkReq
	retryReq.Entropy = entDifferent
	_, retryResp1, err := keyRequest(t, addr, oldHostPriv, oldAgentPub, retryReq)
	if err != nil || !retryResp1.OK {
		t.Fatalf("idempotent retry 1 failed: err=%v resp=%+v", err, retryResp1)
	}
	if len(retryResp1.NewAgentKey) != ed25519.PublicKeySize || bytes.Equal(retryResp1.NewAgentKey, oldAgentPub) {
		t.Fatalf("invalid rotated agent key: %x", retryResp1.NewAgentKey)
	}

	// Second retry must return the EXACT same new_agent_pub (zero re-rotation).
	_, retryResp2, err := keyRequest(t, addr, oldHostPriv, oldAgentPub, retryReq)
	if err != nil || !retryResp2.OK || !bytes.Equal(retryResp2.NewAgentKey, retryResp1.NewAgentKey) {
		t.Fatalf("idempotent retry 2 mismatch: err=%v resp=%+v want=%x", err, retryResp2, retryResp1.NewAgentKey)
	}

	// Entropy file must NOT have been overwritten by the idempotent retries.
	gotEntAfter, err := os.ReadFile(entPath)
	if err != nil || !bytes.Equal(gotEntAfter, ent1) {
		t.Fatalf("idempotent retry re-applied entropy side effect: err=%v", err)
	}

	// Cross-domain mix: new_agent_pub in Hello + old_host_priv signature -> strictly rejected.
	if _, r, err := keyRequest(t, addr, oldHostPriv, ed25519.PublicKey(retryResp1.NewAgentKey), forkReq); err != nil || r.OK || r.Error != proto.ErrUnauthorized.Error() {
		t.Fatalf("old_host_priv on new_agent_pub handshake must be rejected: err=%v resp=%+v", err, r)
	}

	// Test 3 (Post-confirmation wipe): first OpPing with new_host_priv + new_agent_pub confirms fork
	// and permanently wipes prev_host_key, prev_identity, and pending_fork_tx.
	newAgentPub := ed25519.PublicKey(retryResp1.NewAgentKey)
	if _, pingResp, err := keyRequest(t, addr, newHostPriv, newAgentPub, proto.Request{Op: proto.OpPing}); err != nil || !pingResp.OK {
		t.Fatalf("post-fork ping with new credentials failed: err=%v resp=%+v", err, pingResp)
	}

	// Retrying OpForkInit with old credentials + old ForkTxID AFTER confirmation MUST be rejected!
	if _, _, err := keyRequest(t, addr, oldHostPriv, oldAgentPub, forkReq); !errors.Is(err, proto.ErrAgentIdentity) {
		t.Fatalf("post-confirmation prev_agent_pub retry must fail with ErrAgentIdentity, got: %v", err)
	}
	if _, r, err := keyRequest(t, addr, oldHostPriv, newAgentPub, forkReq); err != nil || r.OK || r.Error != proto.ErrUnauthorized.Error() {
		t.Fatalf("post-confirmation prev_host_key retry must be rejected as unauthorized: err=%v resp=%+v", err, r)
	}
}
