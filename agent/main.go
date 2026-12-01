//go:build darwin

// Command kido-agent is the guest daemon of kido: it runs commands in the VM on behalf of the CLI.
package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"log"
	"math"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/kido-sh/kido/internal/proto"

	"golang.org/x/sys/unix"
)

const (
	minMaxConns    = 256
	fdReserve      = maxPreAuth + 64
	fdsPerSession  = 8
	nofileFallback = 65536
	darwinDefMaxFD = 10240
	rbHalt         = 0x08 // RB_HALT from <sys/reboot.h>
)

type pendingForkTx struct {
	txID         [proto.ForkTxIDSize]byte
	prevHostKey  ed25519.PublicKey
	prevIdentity ed25519.PrivateKey
	newHostKey   ed25519.PublicKey
	newAgentPub  ed25519.PublicKey
	generation   uint64
}

func (p *pendingForkTx) zeroize() {
	if p == nil {
		return
	}
	clear(p.txID[:])
	clear(p.prevHostKey)
	clear(p.prevIdentity)
	clear(p.newHostKey)
	clear(p.newAgentPub)
}

func (p *pendingForkTx) matches(req *proto.Request, authHostKey ed25519.PublicKey) bool {
	if p == nil ||
		len(req.ForkTxID) != proto.ForkTxIDSize ||
		len(req.NewHostKey) != ed25519.PublicKeySize ||
		len(authHostKey) != ed25519.PublicKeySize {
		return false
	}
	txOK := subtle.ConstantTimeCompare(req.ForkTxID, p.txID[:])
	newHostOK := subtle.ConstantTimeCompare(req.NewHostKey, p.newHostKey)
	prevHostOK := subtle.ConstantTimeCompare(authHostKey, p.prevHostKey)
	return (txOK & newHostOK & prevHostOK) == 1
}

func raiseNofileLimit() {
	var rl unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &rl); err != nil {
		return
	}
	maxPerProc := uint64(darwinDefMaxFD)
	if v, err := unix.SysctlUint32("kern.maxfilesperproc"); err == nil && v > 0 {
		maxPerProc = uint64(v)
	}
	target := rl.Max
	if target == unix.RLIM_INFINITY || target > maxPerProc {
		target = maxPerProc
	}
	if target > rl.Cur {
		rl.Cur = target
		_ = unix.Setrlimit(unix.RLIMIT_NOFILE, &rl)
	}
}

func computeMaxConns(nofile uint64, hasLimit bool, envVal string) int {
	override := 0
	if s := strings.TrimSpace(envVal); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			override = min(n, math.MaxInt32)
		}
	}
	if !hasLimit {
		if override > 0 {
			return override
		}
		return minMaxConns
	}
	eff := nofile
	if eff == unix.RLIM_INFINITY {
		eff = nofileFallback
	}
	var avail uint64
	if eff > fdReserve {
		avail = eff - fdReserve
	}
	scaled := avail / fdsPerSession
	if scaled < 1 {
		scaled = 1
	}
	if scaled > math.MaxInt32 {
		scaled = math.MaxInt32
	}
	safeMax := int(scaled)
	if override > 0 {
		return min(override, safeMax)
	}
	return safeMax
}

func probeMaxConns() int {
	var rl unix.Rlimit
	hasLimit := unix.Getrlimit(unix.RLIMIT_NOFILE, &rl) == nil
	return computeMaxConns(rl.Cur, hasLimit, os.Getenv("KIDO_AGENT_MAX_CONNS"))
}

type server struct {
	forkInitMu     sync.Mutex // serializes fork_init & pending-fork confirmation; always acquire before credMu
	credMu         sync.RWMutex
	hostKey        ed25519.PublicKey  // verifies requests
	identity       ed25519.PrivateKey // proves this agent to the host; memory only
	boot           []byte             // this boot's secret, proven at the host's first contact
	generation     uint64
	pendingFork    *pendingForkTx // unconfirmed fork_init cache until first non-fork_init RPC with new hostKey
	hasPendingFork atomic.Bool
	pending        pending
	conns          chan struct{}
	refusals       rateLog
	halt           sync.Once
	poweroff       func()

	mounts     mountTable
	notifyMu   sync.Mutex
	notifyConn net.Conn   // the one notify session
	notifySend sync.Mutex // one batch at a time, also while a new session replaces the old
	notifyLog  rateLog
}

func main() {
	listen := flag.String("listen", "", "listen address (default 0.0.0.0:<kido_port> from kern.bootargs)")
	key := flag.String("key", "", "host public key, base64url (default kido_key from kern.bootargs)")
	secret := flag.String("secret", "", "boot secret, base64url (default kido_secret from kern.bootargs)")
	flag.Parse()
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	log.SetPrefix("kido-agent: ")

	raiseNofileLimit()
	ba := bootArgs()
	if *key == "" {
		*key = ba.key
	}
	if *secret == "" {
		*secret = ba.secret
	}
	s := &server{
		conns:    make(chan struct{}, probeMaxConns()),
		poweroff: poweroff,
		mounts:   sysMounts{},
	}
	pub, err := proto.ParseKey(*key)
	if err != nil {
		log.Fatalf("kido_key: %v (the host passes it in the boot-args; --key for tests)", err)
	}
	s.hostKey = pub
	if *secret == "" {
		log.Printf("no kido_secret in the boot-args: kido will not accept this agent at its first contact")
	} else if s.boot, err = proto.ParseSecret(*secret); err != nil {
		log.Fatalf("kido_secret: %v", err)
	}
	if _, s.identity, err = ed25519.GenerateKey(nil); err != nil {
		log.Fatal(err)
	}
	if *listen == "" {
		if ba.port >= 1024 {
			log.Fatalf("kido_port=%d: the agent port must be below 1024, so that guest users cannot bind it next to the agent", ba.port)
		}
		*listen = net.JoinHostPort(listenHost(ba.ip), strconv.Itoa(ba.port))
	}

	ln, err := listenWhenUp(*listen)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("listening on %s (protocol %s, key authentication, sealed channel)", ln.Addr(), proto.Version)
	for {
		conn, err := ln.Accept()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			log.Printf("accept: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if old := s.pending.add(conn); old != nil {
			s.refusals.printf("closing %s: %d newer connections are authenticating", old.RemoteAddr(), maxPreAuth)
			old.Close()
		}
		go s.serve(conn)
	}
}

type bootConfig struct {
	key    string
	secret string
	ip     string
	port   int
}

// listenHost is the guest's own address from kido_ip. Bound there, the agent gets the host's
// connections even if a guest user holds the wildcard address on the agent port: only root may bind
// a specific address below 1024, and the specific socket wins over the wildcard one.
func listenHost(ip string) string {
	if ip == "" {
		return "0.0.0.0"
	}
	if a := net.ParseIP(ip); a == nil || a.To4() == nil {
		log.Fatalf("kido_ip=%q is not an IPv4 address", ip)
	}
	return ip
}

// listenWhenUp listens on addr, waiting for the boot to configure the address if it has not yet.
func listenWhenUp(addr string) (net.Listener, error) {
	deadline := time.Now().Add(time.Minute)
	for {
		ln, err := net.Listen("tcp", addr)
		if err == nil || !errors.Is(err, syscall.EADDRNOTAVAIL) || time.Now().After(deadline) {
			return ln, err
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// bootArgs reads kido_key, kido_secret, kido_ip and kido_port from kern.bootargs; the port
// defaults to proto.DefaultPort.
func bootArgs() bootConfig {
	c := bootConfig{port: proto.DefaultPort}
	args, err := unix.Sysctl("kern.bootargs")
	if err != nil {
		return c
	}
	for _, f := range strings.Fields(args) {
		k, v, ok := strings.Cut(f, "=")
		if !ok {
			continue
		}
		switch k {
		case "kido_key":
			c.key = v
		case "kido_secret":
			c.secret = v
		case "kido_ip":
			c.ip = v
		case "kido_port":
			if p, err := strconv.Atoi(v); err == nil && p > 0 && p < 65536 {
				c.port = p
			}
		}
	}
	return c
}

// serve authenticates conn within preAuthTimeout (unless newer connections evict it first), then
// runs its request as one of at most cap(s.conns) sessions.
func (s *server) serve(conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(preAuthTimeout))
	br := bufio.NewReaderSize(conn, 4<<10)
	req, ch, actx, err := s.authenticate(conn, br)
	s.pending.remove(conn)
	if err != nil {
		s.refusals.printf("%s: %v", conn.RemoteAddr(), err)
		return
	}
	if !actx.usedPrevKey && req.Op != proto.OpForkInit {
		s.confirmPendingFork(actx.snapGen)
	}
	if br.Buffered() == 0 {
		ch.SetReader(bufio.NewReaderSize(conn, 64<<10))
	}
	respond := func(r proto.Response) { ch.WriteMessage(proto.FrameResponse, r) }
	select {
	case s.conns <- struct{}{}:
		defer func() { <-s.conns }()
	default:
		clear(req.Entropy)
		clear(req.AuthToken)
		clear(req.ForkTxID)
		s.refusals.printf("refusing %s: %d sessions open", conn.RemoteAddr(), cap(s.conns))
		respond(proto.Response{Error: "too many sessions"})
		return
	}
	conn.SetDeadline(time.Time{})

	switch req.Op {
	case proto.OpPing:
		respond(proto.Response{OK: true, Version: proto.Version})
	case proto.OpForkInit:
		respond(s.forkInit(req, actx))
	case proto.OpExec:
		s.exec(conn, ch, req)
	case proto.OpNotify:
		s.notify(conn, ch, req, respond)
	case proto.OpShutdown:
		log.Printf("shutdown requested")
		respond(proto.Response{OK: true, Version: proto.Version})
		conn.Close()
		s.halt.Do(func() { go s.poweroff() })
	default:
		respond(proto.Response{Error: fmt.Sprintf("unknown op %q", req.Op)})
	}
}

func (s *server) confirmPendingFork(authGen uint64) {
	if !s.hasPendingFork.Load() {
		return
	}
	s.forkInitMu.Lock()
	defer s.forkInitMu.Unlock()
	s.credMu.Lock()
	defer s.credMu.Unlock()
	if s.pendingFork != nil && (authGen-s.pendingFork.generation) < (1<<63) {
		s.pendingFork.zeroize()
		s.pendingFork = nil
		s.hasPendingFork.Store(false)
	}
}

func injectGuestEntropy(entropy []byte) error {
	path := os.Getenv("KIDO_AGENT_ENTROPY_PATH")
	if path == "" {
		path = "/dev/random"
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		if os.Getenv("KIDO_AGENT_TEST_MAIN") == "1" && (errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM)) {
			return nil
		}
		return fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()
	for len(entropy) > 0 {
		n, err := f.Write(entropy)
		if err != nil {
			if os.Getenv("KIDO_AGENT_TEST_MAIN") == "1" && (errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM)) {
				return nil
			}
			return fmt.Errorf("write %s: %w", path, err)
		}
		entropy = entropy[n:]
	}
	return nil
}

func (s *server) forkInit(req *proto.Request, actx authContext) proto.Response {
	s.forkInitMu.Lock()
	defer s.forkInitMu.Unlock()
	defer func() {
		clear(req.Entropy)
		clear(req.AuthToken)
		clear(req.ForkTxID)
	}()

	s.credMu.RLock()
	if actx.usedPrevKey {
		if s.pendingFork != nil &&
			s.pendingFork.generation == actx.snapGen &&
			s.pendingFork.matches(req, actx.authHostKey) {
			cachedPub := append([]byte(nil), s.pendingFork.newAgentPub...)
			s.credMu.RUnlock()
			return proto.Response{
				OK:          true,
				Version:     proto.Version,
				NewAgentKey: cachedPub,
			}
		}
		s.credMu.RUnlock()
		return proto.Response{Error: proto.ErrUnauthorized.Error()}
	}
	if s.generation != actx.snapGen {
		if s.pendingFork != nil &&
			s.pendingFork.generation == s.generation &&
			s.generation == actx.snapGen+1 &&
			s.pendingFork.matches(req, actx.authHostKey) {
			cachedPub := append([]byte(nil), s.pendingFork.newAgentPub...)
			s.credMu.RUnlock()
			return proto.Response{
				OK:          true,
				Version:     proto.Version,
				NewAgentKey: cachedPub,
			}
		}
		s.credMu.RUnlock()
		return proto.Response{Error: "stale fork_init: credentials already rotated"}
	}
	s.credMu.RUnlock()

	if len(req.Entropy) != proto.ForkEntropySize {
		return proto.Response{Error: fmt.Sprintf("fork_init requires %d bytes of entropy", proto.ForkEntropySize)}
	}
	if len(req.NewHostKey) != ed25519.PublicKeySize {
		return proto.Response{Error: "fork_init requires 32-byte ed25519 new_host_key"}
	}
	if len(req.AuthToken) != proto.ForkTokenSize {
		return proto.Response{Error: fmt.Sprintf("fork_init requires %d-byte auth_token", proto.ForkTokenSize)}
	}
	if len(req.ForkTxID) != 0 && len(req.ForkTxID) != proto.ForkTxIDSize {
		return proto.Response{Error: fmt.Sprintf("fork_init fork_tx_id must be %d bytes", proto.ForkTxIDSize)}
	}
	if err := injectGuestEntropy(req.Entropy); err != nil {
		return proto.Response{Error: fmt.Sprintf("inject entropy: %v", err)}
	}
	newPub, newIdentity, err := ed25519.GenerateKey(nil)
	if err != nil {
		return proto.Response{Error: fmt.Sprintf("rotate agent key: %v", err)}
	}
	if req.Hostname != "" {
		if err := setDarwinHostname(req.Hostname); err != nil {
			if os.Getenv("KIDO_AGENT_TEST_MAIN") != "1" {
				log.Printf("fork_init sethostname(%q): %v", req.Hostname, err)
			}
		}
	}

	newHost := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(newHost, req.NewHostKey)
	newBoot := make([]byte, proto.ForkTokenSize)
	copy(newBoot, req.AuthToken)

	s.credMu.Lock()
	if s.generation != actx.snapGen {
		s.credMu.Unlock()
		clear(newIdentity)
		clear(newBoot)
		return proto.Response{Error: "stale fork_init: credentials already rotated"}
	}
	s.pendingFork.zeroize()
	clear(s.boot)
	nextGen := s.generation + 1
	if len(req.ForkTxID) == proto.ForkTxIDSize {
		pf := &pendingForkTx{
			prevHostKey:  s.hostKey,
			prevIdentity: s.identity,
			newHostKey:   append(ed25519.PublicKey(nil), newHost...),
			newAgentPub:  append(ed25519.PublicKey(nil), newPub...),
			generation:   nextGen,
		}
		copy(pf.txID[:], req.ForkTxID)
		s.pendingFork = pf
		s.hasPendingFork.Store(true)
	} else {
		clear(s.identity)
		s.pendingFork = nil
		s.hasPendingFork.Store(false)
	}
	s.hostKey = newHost
	s.identity = newIdentity
	s.boot = newBoot
	s.generation = nextGen
	s.credMu.Unlock()

	return proto.Response{
		OK:          true,
		Version:     proto.Version,
		NewAgentKey: newPub,
	}
}

func setDarwinHostname(name string) error {
	const (
		ctlKern      = 1
		kernHostname = 10
	)
	mib := [2]int32{ctlKern, kernHostname}
	b := []byte(name)
	if len(b) == 0 {
		return nil
	}
	_, _, errno := unix.Syscall6(
		unix.SYS_SYSCTL,
		uintptr(unsafe.Pointer(&mib[0])),
		uintptr(len(mib)),
		0,
		0,
		uintptr(unsafe.Pointer(&b[0])),
		uintptr(len(b)),
	)
	if errno != 0 {
		return errno
	}
	return nil
}

func poweroff() {
	run := func(argv ...string) {
		cmd := exec.Command(argv[0], argv[1:]...)
		cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
		if err := cmd.Start(); err != nil {
			log.Printf("%s: %v", argv[0], err)
			return
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case err := <-done:
			if err != nil {
				log.Printf("%s: %v", argv[0], err)
			}
		case <-time.After(10 * time.Second):
			log.Printf("%s: still running after 10 s", argv[0])
		}
	}
	time.Sleep(100 * time.Millisecond)
	run("/bin/sync")
	run("/bin/poweroff")
	time.Sleep(5 * time.Second)
	log.Printf("still running 5 s after poweroff; halting")
	unix.Sync()
	syscall.Syscall(syscall.SYS_REBOOT, rbHalt, 0, 0)
}
