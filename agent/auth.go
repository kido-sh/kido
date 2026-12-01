//go:build darwin

package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/subtle"
	"errors"
	"fmt"
	"log"
	"net"
	"sync"
	"time"

	"github.com/kido-sh/kido/internal/proto"
)

const (
	preAuthTimeout = 2 * time.Second
	maxPreAuth     = 256
)

// pending holds the connections that have not authenticated yet, oldest first. Past maxPreAuth one
// is closed to make room instead of refusing the new one: the oldest that has not sent its hello,
// else the oldest. kido sends its hello with the connection and finishes within milliseconds, so
// connections that sit idle cannot lock it out.
type pending struct {
	mu    sync.Mutex
	conns []pendingConn
}

type pendingConn struct {
	c     net.Conn
	hello bool
}

// add records c and returns the connection it evicts, if any.
func (p *pending) add(c net.Conn) net.Conn {
	p.mu.Lock()
	defer p.mu.Unlock()
	var old net.Conn
	if len(p.conns) >= maxPreAuth {
		i := 0
		for j, x := range p.conns {
			if !x.hello {
				i = j
				break
			}
		}
		old = p.conns[i].c
		p.conns = append(p.conns[:i], p.conns[i+1:]...)
	}
	p.conns = append(p.conns, pendingConn{c: c})
	return old
}

// helloSeen marks c as having sent a well-formed hello.
func (p *pending) helloSeen(c net.Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := range p.conns {
		if p.conns[i].c == c {
			p.conns[i].hello = true
			return
		}
	}
}

func (p *pending) remove(c net.Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i, x := range p.conns {
		if x.c == c {
			p.conns = append(p.conns[:i], p.conns[i+1:]...)
			return
		}
	}
}

type authContext struct {
	snapGen     uint64
	usedPrevKey bool
	authHostKey ed25519.PublicKey
}

// authenticate runs the handshake of proto/auth.go on a new connection and returns its request and
// the sealed channel for the rest of the connection. A request that does not open gets no answer.
func (s *server) authenticate(conn net.Conn, br *bufio.Reader) (*proto.Request, *proto.Channel, authContext, error) {
	var h proto.Hello
	if err := proto.ReadLine(br, &h); err != nil {
		return nil, nil, authContext{}, fmt.Errorf("bad hello: %w", err)
	}
	if h.Op != proto.OpHello || len(h.Nonce) != proto.NonceSize || len(h.Eph) == 0 {
		proto.WriteLine(conn, proto.Response{Error: proto.NeedsNewerCLI})
		return nil, nil, authContext{}, errors.New("client did not start with a hello carrying an ephemeral key")
	}
	s.pending.helloSeen(conn)

	s.credMu.RLock()
	snapGen := s.generation
	var (
		idKey         ed25519.PrivateKey
		bootCopy      []byte
		hostKey       ed25519.PublicKey
		usedPrevKey   bool
		expectTxID    [proto.ForkTxIDSize]byte
		expectNewHost ed25519.PublicKey
	)
	if s.pendingFork != nil && len(h.AgentKey) == ed25519.PublicKeySize {
		curPub := s.identity.Public().(ed25519.PublicKey)
		prevPub := s.pendingFork.prevIdentity.Public().(ed25519.PublicKey)
		if subtle.ConstantTimeCompare(h.AgentKey, curPub) != 1 &&
			subtle.ConstantTimeCompare(h.AgentKey, prevPub) == 1 {
			usedPrevKey = true
			idKey = append(ed25519.PrivateKey(nil), s.pendingFork.prevIdentity...)
			hostKey = append(ed25519.PublicKey(nil), s.pendingFork.prevHostKey...)
			expectTxID = s.pendingFork.txID
			expectNewHost = append(ed25519.PublicKey(nil), s.pendingFork.newHostKey...)
		}
	}
	if !usedPrevKey {
		idKey = append(ed25519.PrivateKey(nil), s.identity...)
		if s.boot != nil {
			bootCopy = append([]byte(nil), s.boot...)
		}
		hostKey = append(ed25519.PublicKey(nil), s.hostKey...)
	}
	s.credMu.RUnlock()
	defer clear(idKey)
	defer clear(bootCopy)
	defer clear(expectTxID[:])

	c, ch, err := proto.AgentChallenge(idKey, bootCopy, h, conn, br)
	if err != nil {
		return nil, nil, authContext{}, err
	}
	if err := proto.WriteLine(conn, c); err != nil {
		return nil, nil, authContext{}, err
	}
	req, err := ch.ReadRequest(hostKey)
	switch {
	case errors.Is(err, proto.ErrUnauthorized):
		ch.WriteMessage(proto.FrameResponse, proto.Response{Error: proto.ErrUnauthorized.Error()})
		return nil, nil, authContext{}, err
	case errors.Is(err, proto.ErrBadRequest):
		ch.WriteMessage(proto.FrameResponse, proto.Response{Error: proto.ErrBadRequest.Error()})
		return nil, nil, authContext{}, err
	case err != nil:
		return nil, nil, authContext{}, fmt.Errorf("bad request: %w", err)
	}
	if usedPrevKey {
		txOK := 0
		if len(req.ForkTxID) == proto.ForkTxIDSize {
			txOK = subtle.ConstantTimeCompare(req.ForkTxID, expectTxID[:])
		}
		hostOK := 0
		if len(req.NewHostKey) == ed25519.PublicKeySize {
			hostOK = subtle.ConstantTimeCompare(req.NewHostKey, expectNewHost)
		}
		if req.Op != proto.OpForkInit || (txOK&hostOK) != 1 {
			clear(req.Entropy)
			clear(req.AuthToken)
			clear(req.ForkTxID)
			ch.WriteMessage(proto.FrameResponse, proto.Response{Error: proto.ErrUnauthorized.Error()})
			return nil, nil, authContext{}, proto.ErrUnauthorized
		}
	}
	return req, ch, authContext{
		snapGen:     snapGen,
		usedPrevKey: usedPrevKey,
		authHostKey: hostKey,
	}, nil
}

// rateLog drops messages that come faster than one a second, so that a flood of bad connections
// cannot fill the guest's log.
type rateLog struct {
	mu      sync.Mutex
	next    time.Time
	dropped int
}

func (l *rateLog) printf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if now.Before(l.next) {
		l.dropped++
		return
	}
	l.next = now.Add(time.Second)
	msg := fmt.Sprintf(format, args...)
	if l.dropped > 0 {
		msg += fmt.Sprintf(" (and %d more like it)", l.dropped)
		l.dropped = 0
	}
	log.Print(msg)
}
