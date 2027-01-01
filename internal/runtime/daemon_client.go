// Copyright (c) 2026 The kido authors
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// ErrDaemonUnreachable indicates that kido-d is not listening or refused a connection on its socket.
var ErrDaemonUnreachable = errors.New("kido-d daemon unreachable")

const daemonClientIdleMax = 45 * time.Second

// DaemonClient maintains a persistent authenticated Unix socket connection to kido-d so
// orchestrators, servers, and benchmarks can issue FORK, PREWARM, CLAIM, and STATUS RPCs
// with zero CLI process spawn overhead and zero per-request socket setup.
type DaemonClient struct {
	sockPath string

	mu       sync.Mutex
	conn     *net.UnixConn
	br       *bufio.Reader
	lastUsed time.Time
	closed   bool
}

// NewDaemonClient constructs a lazy DaemonClient targeting sockPath.
func NewDaemonClient(sockPath string) *DaemonClient {
	return &DaemonClient{sockPath: sockPath}
}

// DialDaemon connects to kido-d for home, auto-spawning the daemon if needed.
func DialDaemon(ctx context.Context, home string) (*DaemonClient, error) {
	if home == "" {
		home = DefaultHome()
	}
	sock, err := EnsureSlotDaemon(ctx, home)
	if err != nil {
		return nil, err
	}
	return DialDaemonSocket(ctx, sock)
}

// DialDaemonSocket opens an immediate persistent connection to an existing kido-d socket.
func DialDaemonSocket(ctx context.Context, sockPath string) (*DaemonClient, error) {
	c := NewDaemonClient(sockPath)
	c.mu.Lock()
	err := c.dialLocked(ctx)
	c.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return c, nil
}

// SocketPath returns the daemon Unix socket path targeted by this client.
func (c *DaemonClient) SocketPath() string {
	return c.sockPath
}

// Close closes the underlying persistent Unix socket connection.
func (c *DaemonClient) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	return c.closeConnLocked()
}

func (c *DaemonClient) closeConnLocked() error {
	var err error
	if c.conn != nil {
		err = c.conn.Close()
		c.conn = nil
		c.br = nil
	}
	return err
}

func (c *DaemonClient) dialLocked(ctx context.Context) error {
	if c.closed {
		return net.ErrClosed
	}
	var d net.Dialer
	raw, err := d.DialContext(ctx, "unix", c.sockPath)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrDaemonUnreachable, err)
	}
	uc, ok := raw.(*net.UnixConn)
	if !ok {
		_ = raw.Close()
		return fmt.Errorf("%w: unexpected connection type", ErrDaemonUnreachable)
	}
	c.conn = uc
	c.br = bufio.NewReaderSize(uc, 8192)
	c.lastUsed = time.Now()
	return nil
}

func (c *DaemonClient) roundTrip(ctx context.Context, req SlotClaimRPC, timeout time.Duration, idempotent bool) (*SlotClaimResponse, error) {
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	payload = append(payload, '\n')

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed {
		return nil, net.ErrClosed
	}

	// Proactively refresh connections that have sat idle near the server's read timeout.
	if c.conn != nil && !c.lastUsed.IsZero() && time.Since(c.lastUsed) >= daemonClientIdleMax {
		_ = c.closeConnLocked()
	}

	for attempt := range 2 {
		reused := c.conn != nil
		if !reused {
			if err := c.dialLocked(ctx); err != nil {
				return nil, err
			}
		}

		deadline := time.Now().Add(timeout)
		if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
			deadline = dl
		}
		conn := c.conn
		_ = conn.SetDeadline(deadline)
		stopCancel := context.AfterFunc(ctx, func() {
			_ = conn.SetDeadline(time.Now())
		})

		_, writeErr := conn.Write(payload)
		if writeErr != nil {
			stopCancel()
			_ = c.closeConnLocked()
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if reused && attempt == 0 {
				continue
			}
			return nil, writeErr
		}

		line, err := readBoundedLine(c.br, maxSlotClaimRPC)
		stopCancel()
		if ctx.Err() != nil && err != nil {
			_ = c.closeConnLocked()
			return nil, ctx.Err()
		}
		if err != nil && !errors.Is(err, io.EOF) {
			_ = c.closeConnLocked()
			if reused && idempotent && attempt == 0 && ctx.Err() == nil {
				continue
			}
			return nil, err
		}
		if len(line) == 0 {
			_ = c.closeConnLocked()
			if reused && idempotent && attempt == 0 && ctx.Err() == nil {
				continue
			}
			return nil, errors.New("kido-d closed connection without response")
		}
		if errors.Is(err, io.EOF) {
			_ = c.closeConnLocked()
		} else {
			c.lastUsed = time.Now()
		}

		var resp SlotClaimResponse
		if jerr := json.Unmarshal(line, &resp); jerr != nil {
			_ = c.closeConnLocked()
			return nil, fmt.Errorf("invalid kido-d response: %w", jerr)
		}
		if !resp.OK {
			if resp.Error != "" {
				if strings.Contains(resp.Error, strictDaemonDowngradeMsg) {
					return &resp, fmt.Errorf("%w", ErrStrictIsolationRequired)
				}
				if strings.Contains(resp.Error, tenantDaemonDowngradeMsg) {
					return &resp, fmt.Errorf("%w", ErrTenantIsolationRequired)
				}
				return &resp, errors.New(resp.Error)
			}
			return &resp, errors.New("kido-d request failed")
		}
		return &resp, nil
	}
	return nil, errors.New("kido-d RPC failed after reconnect")
}

// Status returns live slot pool, snapshot cache, and fork counters from kido-d.
func (c *DaemonClient) Status(ctx context.Context) (*SlotDaemonStatus, error) {
	resp, err := c.roundTrip(ctx, SlotClaimRPC{Op: "status"}, 10*time.Second, true)
	if err != nil {
		return nil, err
	}
	if resp.Status == nil {
		return nil, errors.New("kido-d status response missing payload")
	}
	return resp.Status, nil
}

// Prewarm validates snapDir (when non-empty) into kido-d's snapshot cache and schedules
// warm empty slots for cpus (or the snapshot's vCPU shape when cpus == 0).
func (c *DaemonClient) Prewarm(ctx context.Context, snapDir string, cpus int) (*SlotDaemonStatus, error) {
	resp, err := c.roundTrip(ctx, SlotClaimRPC{
		Op:      "prewarm",
		SnapDir: snapDir,
		CPUs:    cpus,
	}, 15*time.Second, true)
	if err != nil {
		return nil, err
	}
	return resp.Status, nil
}

// PrewarmSnapshot validates a named snapshot under kido-d's home into the snapshot cache
// and ensures pre-warmed slots are scheduled for its vCPU shape.
func (c *DaemonClient) PrewarmSnapshot(ctx context.Context, snapName string) (*SlotDaemonStatus, error) {
	return c.PrewarmSnapshotForTenant(ctx, "", snapName)
}

// PrewarmSnapshotForTenant validates a named snapshot inside tenantID's snapshot namespace
// (or root snapshots/ when tenantID is empty) into kido-d's cache.
func (c *DaemonClient) PrewarmSnapshotForTenant(ctx context.Context, tenantID, snapName string) (*SlotDaemonStatus, error) {
	resp, err := c.roundTrip(ctx, SlotClaimRPC{
		Op:       "prewarm",
		TenantID: tenantID,
		Source:   snapName,
	}, 15*time.Second, true)
	if err != nil {
		return nil, err
	}
	return resp.Status, nil
}

// Fork executes a direct in-daemon microVM fork from a snapshot name or running container
// without spawning a kido CLI process.
func (c *DaemonClient) Fork(ctx context.Context, source string, opts ForkOptions) (*ForkRPCResult, error) {
	envNetEgress := opts.EnvNetEgress
	if envNetEgress == "" && strings.TrimSpace(opts.NetEgress) == "" && opts.Network != NetworkNone && !IsUnixNetwork(opts.Network) {
		envNetEgress = strings.TrimSpace(os.Getenv("KIDO_NET_EGRESS"))
	}
	isolation := opts.Isolation
	if strings.TrimSpace(isolation) == "" {
		if eIso := envIsolation(); eIso != "" {
			isolation = eIso
		}
	}
	resp, err := c.roundTrip(ctx, SlotClaimRPC{
		Op:       "fork",
		TenantID: opts.TenantID,
		Fork: &ForkRPCRequest{
			Source:         source,
			Name:           opts.Name,
			Ports:          opts.Ports,
			Network:        opts.Network,
			NetEgress:      opts.NetEgress,
			EnvNetEgress:   envNetEgress,
			AutoRemove:     opts.AutoRemove,
			NoDaemon:       opts.NoDaemon,
			DiskMode:       opts.DiskMode,
			DiskPreset:     opts.DiskPreset,
			DiskConf:       opts.DiskConf,
			DiskOpts:       opts.DiskOpts,
			DiskRAMBudget:  opts.DiskRAMBudget,
			DiskQuota:      opts.DiskQuota,
			Hugepages:      opts.Hugepages,
			Isolation:      isolation,
			TenantID:       opts.TenantID,
			Headless:       opts.Headless,
			Display:        opts.Display,
			DisplayCapture: opts.DisplayCapture,
		},
	}, forkReadyTimeout+15*time.Second, false)
	if err != nil {
		return nil, err
	}
	if resp.Fork == nil {
		return nil, errors.New("kido-d fork response missing container result")
	}
	return resp.Fork, nil
}

// Rollback executes an atomic in-daemon container rollback to snapshotName using warm slots.
func (c *DaemonClient) Rollback(ctx context.Context, containerRef, snapshotName string, opts RollbackOptions) (*RollbackRPCResult, error) {
	envNetEgress := opts.EnvNetEgress
	if envNetEgress == "" && strings.TrimSpace(opts.NetEgress) == "" {
		envNetEgress = strings.TrimSpace(os.Getenv("KIDO_NET_EGRESS"))
	}
	isolation := opts.Isolation
	if strings.TrimSpace(isolation) == "" {
		if eIso := envIsolation(); eIso != "" {
			isolation = eIso
		}
	}
	resp, err := c.roundTrip(ctx, SlotClaimRPC{
		Op:       "rollback",
		TenantID: opts.TenantID,
		Rollback: &RollbackRPCRequest{
			Container:      containerRef,
			Snapshot:       snapshotName,
			NoDaemon:       opts.NoDaemon,
			NetEgress:      opts.NetEgress,
			EnvNetEgress:   envNetEgress,
			DiskMode:       opts.DiskMode,
			DiskPreset:     opts.DiskPreset,
			DiskConf:       opts.DiskConf,
			DiskOpts:       opts.DiskOpts,
			DiskRAMBudget:  opts.DiskRAMBudget,
			DiskQuota:      opts.DiskQuota,
			Hugepages:      opts.Hugepages,
			Isolation:      isolation,
			TenantID:       opts.TenantID,
			Headless:       opts.Headless,
			Display:        opts.Display,
			DisplayCapture: opts.DisplayCapture,
		},
	}, forkReadyTimeout+15*time.Second, false)
	if err != nil {
		return nil, err
	}
	if resp.Rollback == nil {
		return nil, errors.New("kido-d rollback response missing result")
	}
	return resp.Rollback, nil
}

// Claim issues a low-level slot claim RPC directly over the persistent connection.
func (c *DaemonClient) Claim(ctx context.Context, req SlotClaimRPC) (*SlotClaimResponse, error) {
	req.Op = "claim"
	return c.roundTrip(ctx, req, 30*time.Second, false)
}

// Stop requests graceful shutdown of kido-d.
func (c *DaemonClient) Stop(ctx context.Context) error {
	_, err := c.roundTrip(ctx, SlotClaimRPC{Op: "stop"}, 10*time.Second, false)
	_ = c.Close()
	return err
}

// TryDirectDaemonFork attempts a single-hop direct FORK RPC when kido-d is already listening
// for home. It returns ErrDaemonUnreachable when the daemon socket is absent or cannot be dialed.
func TryDirectDaemonFork(ctx context.Context, home, source string, opts ForkOptions) (*ForkRPCResult, error) {
	if home == "" {
		home = DefaultHome()
	}
	sock := SlotDaemonSocketPath(home)
	if _, err := os.Lstat(sock); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDaemonUnreachable, err)
	}
	dialCtx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	client, err := DialDaemonSocket(dialCtx, sock)
	cancel()
	if err != nil {
		return nil, err
	}
	defer client.Close()
	return client.Fork(ctx, source, opts)
}

// TryDirectDaemonRollback attempts a single-hop direct ROLLBACK RPC when kido-d is already
// listening for home. It returns ErrDaemonUnreachable when the daemon socket is absent or unreachable.
func TryDirectDaemonRollback(ctx context.Context, home, containerRef, snapshotName string, opts RollbackOptions) (*RollbackRPCResult, error) {
	if home == "" {
		home = DefaultHome()
	}
	sock := SlotDaemonSocketPath(home)
	if _, err := os.Lstat(sock); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDaemonUnreachable, err)
	}
	dialCtx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	client, err := DialDaemonSocket(dialCtx, sock)
	cancel()
	if err != nil {
		return nil, err
	}
	defer client.Close()
	return client.Rollback(ctx, containerRef, snapshotName, opts)
}
