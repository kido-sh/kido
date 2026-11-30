// Copyright (c) 2026 The kido authors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/kido-sh/kido/internal/engine"
	"github.com/kido-sh/kido/internal/runtime"
)

// CreateReq specifies parameters for booting a detached sandbox.
type CreateReq struct {
	Image     string
	Name      string
	CPUs      int
	MemoryMB  int
	GPU       bool
	Network   string
	DiskMode  string
	Isolation string
}

// ExecReq specifies parameters for executing an argv command inside a sandbox.
type ExecReq struct {
	ID             string
	Args           []string
	Env            []string
	Workdir        string
	User           string
	Timeout        time.Duration
	MaxOutputBytes int
}

// ExecRes holds captured command output and timing.
type ExecRes struct {
	ExitCode   int    `json:"exit_code"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	DurationMS int64  `json:"duration_ms"`
	Truncated  bool   `json:"truncated"`
}

// SnapshotReq specifies parameters for creating a named live snapshot.
type SnapshotReq struct {
	ID   string
	Name string
	Stop bool
}

// ForkReq specifies parameters for forking an isolated sandbox.
type ForkReq struct {
	Source    string
	Name      string
	RM        bool
	DiskMode  string
	Isolation string
	Headless  bool
}

// RollbackReq specifies parameters for rewinding a sandbox to a named snapshot.
type RollbackReq struct {
	ID        string
	Snapshot  string
	NoDaemon  bool
	DiskMode  string
	Isolation string
}

// RollbackRes describes the result of rewinding a sandbox.
type RollbackRes struct {
	ID         string `json:"id"`
	PreviousID string `json:"previous_id"`
	Name       string `json:"name"`
	Snapshot   string `json:"snapshot"`
	State      string `json:"state"`
	DurationMS int64  `json:"duration_ms"`
}

// SandboxInfo summarizes a Kido sandbox container.
type SandboxInfo struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Image      string `json:"image,omitempty"`
	State      string `json:"state"`
	Backend    string `json:"backend,omitempty"`
	CPUs       int    `json:"cpus,omitempty"`
	MemoryMB   int    `json:"memory_mb,omitempty"`
	GPU        bool   `json:"gpu,omitempty"`
	DiskMode   string `json:"disk_mode,omitempty"`
	Isolation  string `json:"isolation,omitempty"`
	Created    string `json:"created,omitempty"`
	DurationMS int64  `json:"duration_ms,omitempty"`
}

// SnapshotInfo summarizes a saved Kido snapshot.
type SnapshotInfo struct {
	Name       string `json:"name"`
	SourceID   string `json:"source_id,omitempty"`
	SourceName string `json:"source_name,omitempty"`
	Image      string `json:"image,omitempty"`
	Backend    string `json:"backend,omitempty"`
	CPUs       int    `json:"cpus,omitempty"`
	MemoryMB   int    `json:"memory_mb,omitempty"`
	SizeBytes  int64  `json:"size_bytes,omitempty"`
	Created    string `json:"created,omitempty"`
	DurationMS int64  `json:"duration_ms,omitempty"`
}

// Backend is the runtime abstraction consumed by the MCP server.
type Backend interface {
	Create(ctx context.Context, req CreateReq) (*SandboxInfo, error)
	Exec(ctx context.Context, req ExecReq) (*ExecRes, error)
	Snapshot(ctx context.Context, req SnapshotReq) (*SnapshotInfo, error)
	Fork(ctx context.Context, req ForkReq) (*SandboxInfo, error)
	Rollback(ctx context.Context, req RollbackReq) (*RollbackRes, error)
	List(ctx context.Context, all bool) ([]SandboxInfo, []SnapshotInfo, error)
	Destroy(ctx context.Context, id string, force bool) (string, error)
	ResolveImage(ctx context.Context, source string) (string, error)
	Close() error
}

// limitedBuffer caps written bytes at limit, discarding excess writes while
// recording truncation so guest output streams never deadlock or exhaust RAM.
type limitedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func newLimitedBuffer(limit int) *limitedBuffer {
	if limit <= 0 {
		limit = DefMaxOutBytes
	}
	return &limitedBuffer{limit: limit}
}

func (w *limitedBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	rem := w.limit - w.buf.Len()
	if rem > 0 {
		if len(p) <= rem {
			w.buf.Write(p)
		} else {
			w.buf.Write(p[:rem])
			w.truncated = true
		}
	} else if len(p) > 0 {
		w.truncated = true
	}
	return len(p), nil
}

func (w *limitedBuffer) String() (string, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.truncated {
		return w.buf.String() + TruncMarker, true
	}
	return w.buf.String(), false
}

// RuntimeBackend adapts *runtime.Runtime and kido-d's TryDirectDaemonFork fast path.
type RuntimeBackend struct {
	rt   *runtime.Runtime
	home string
}

var _ Backend = (*RuntimeBackend)(nil)

// NewRuntimeBackend wraps rt as an MCP Backend.
func NewRuntimeBackend(rt *runtime.Runtime) *RuntimeBackend {
	home := ""
	if rt != nil {
		home = rt.Home
	}
	if home == "" {
		home = runtime.DefaultHome()
	}
	return &RuntimeBackend{rt: rt, home: home}
}

func (b *RuntimeBackend) Create(ctx context.Context, req CreateReq) (*SandboxInfo, error) {
	start := time.Now()
	opts := engine.CreateOptions{
		Image:     req.Image,
		Name:      req.Name,
		CPUs:      req.CPUs,
		MemoryMB:  req.MemoryMB,
		GPU:       req.GPU,
		Network:   req.Network,
		DiskMode:  req.DiskMode,
		Isolation: req.Isolation,
	}
	ctr, err := b.rt.Create(ctx, opts)
	if err != nil {
		if ctr != nil {
			_ = b.rt.Remove(context.Background(), ctr.ID, true)
		}
		return nil, err
	}
	if ctr == nil {
		return nil, errors.New("runtime created nil container")
	}
	_ = b.rt.Update(ctr.ID, func(i *runtime.Info) {
		i.Detached = true
	})
	info := &SandboxInfo{
		ID:         ctr.ID,
		Name:       ctr.Name,
		Image:      ctr.Image,
		State:      string(ctr.State),
		CPUs:       ctr.CPUs,
		MemoryMB:   ctr.MemoryMB,
		GPU:        ctr.GPU,
		Created:    ctr.Created.UTC().Format(time.RFC3339),
		DurationMS: time.Since(start).Milliseconds(),
	}
	if full, gerr := b.rt.Get(ctr.ID); gerr == nil {
		info.Backend = full.Backend
		info.DiskMode = full.DiskMode
		info.Isolation = full.Isolation
	}
	return info, nil
}

func (b *RuntimeBackend) Exec(ctx context.Context, req ExecReq) (*ExecRes, error) {
	start := time.Now()
	execCtx := ctx
	var cancel context.CancelFunc
	if req.Timeout > 0 {
		execCtx, cancel = context.WithTimeout(ctx, req.Timeout)
		defer cancel()
	}
	outCap := req.MaxOutputBytes
	if outCap <= 0 {
		outCap = DefMaxOutBytes
	}
	stdout := newLimitedBuffer(outCap)
	stderr := newLimitedBuffer(outCap)
	spec := engine.ProcessSpec{
		Args: req.Args,
		Env:  req.Env,
		Dir:  req.Workdir,
		User: req.User,
	}
	code, err := b.rt.Exec(execCtx, req.ID, spec, engine.Stdio{
		Stdout: stdout,
		Stderr: stderr,
	})
	durMS := time.Since(start).Milliseconds()
	if err != nil {
		var ee *runtime.ExecError
		if errors.As(err, &ee) {
			outStr, outTrunc := stdout.String()
			errStr, errTrunc := stderr.String()
			if errStr == "" {
				errStr = ee.Msg
			}
			return &ExecRes{
				ExitCode:   ee.Status,
				Stdout:     outStr,
				Stderr:     errStr,
				DurationMS: durMS,
				Truncated:  outTrunc || errTrunc,
			}, nil
		}
		if errors.Is(execCtx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("exec timed out after %d ms", req.Timeout.Milliseconds())
		}
		return nil, err
	}
	outStr, outTrunc := stdout.String()
	errStr, errTrunc := stderr.String()
	return &ExecRes{
		ExitCode:   code,
		Stdout:     outStr,
		Stderr:     errStr,
		DurationMS: durMS,
		Truncated:  outTrunc || errTrunc,
	}, nil
}

func (b *RuntimeBackend) Snapshot(ctx context.Context, req SnapshotReq) (*SnapshotInfo, error) {
	start := time.Now()
	snap, err := b.rt.CreateSnapshot(ctx, req.ID, req.Name, runtime.SnapshotOptions{
		Stop: req.Stop,
	})
	if err != nil {
		return nil, err
	}
	return snapshotToInfo(snap, time.Since(start).Milliseconds()), nil
}

func (b *RuntimeBackend) Fork(ctx context.Context, req ForkReq) (*SandboxInfo, error) {
	start := time.Now()
	opts := runtime.ForkOptions{
		Name:       req.Name,
		AutoRemove: req.RM,
		DiskMode:   req.DiskMode,
		Isolation:  req.Isolation,
		Headless:   req.Headless,
	}
	if res, derr := runtime.TryDirectDaemonFork(ctx, b.home, req.Source, opts); derr == nil {
		durMS := time.Duration(res.ForkDurationNs).Milliseconds()
		if durMS <= 0 {
			durMS = time.Since(start).Milliseconds()
		}
		return &SandboxInfo{
			ID:         res.ID,
			Name:       res.Name,
			State:      res.State,
			Backend:    res.Backend,
			DiskMode:   res.DiskMode,
			Isolation:  res.Isolation,
			DurationMS: durMS,
		}, nil
	} else if !errors.Is(derr, runtime.ErrDaemonUnreachable) {
		return nil, derr
	}

	ctr, err := b.rt.Fork(ctx, req.Source, opts)
	if err != nil {
		return nil, err
	}
	if ctr == nil {
		return nil, errors.New("runtime forked nil container")
	}
	info := &SandboxInfo{
		ID:         ctr.ID,
		Name:       ctr.Name,
		Image:      ctr.Image,
		State:      string(ctr.State),
		CPUs:       ctr.CPUs,
		MemoryMB:   ctr.MemoryMB,
		GPU:        ctr.GPU,
		Created:    ctr.Created.UTC().Format(time.RFC3339),
		DurationMS: time.Since(start).Milliseconds(),
	}
	if full, gerr := b.rt.Get(ctr.ID); gerr == nil {
		info.Backend = full.Backend
		info.DiskMode = full.DiskMode
		info.Isolation = full.Isolation
	}
	return info, nil
}

// Rollback atomically rewinds an existing sandbox to a named snapshot via kido-d's
// direct ROLLBACK RPC fast path, falling back to rt.Rollback under canonical locking.
func (b *RuntimeBackend) Rollback(ctx context.Context, req RollbackReq) (*RollbackRes, error) {
	start := time.Now()
	opts := runtime.RollbackOptions{
		NoDaemon:  req.NoDaemon,
		DiskMode:  req.DiskMode,
		Isolation: req.Isolation,
	}
	if !opts.NoDaemon {
		if res, derr := runtime.TryDirectDaemonRollback(ctx, b.home, req.ID, req.Snapshot, opts); derr == nil {
			if res == nil || res.ID == "" {
				return nil, errors.New("kido-d rollback returned empty container result")
			}
			durMS := time.Duration(res.DurationNs).Milliseconds()
			if durMS <= 0 {
				durMS = time.Since(start).Milliseconds()
			}
			return &RollbackRes{
				ID:         res.ID,
				PreviousID: res.PreviousID,
				Name:       res.Name,
				Snapshot:   res.Snapshot,
				State:      res.State,
				DurationMS: durMS,
			}, nil
		} else if !errors.Is(derr, runtime.ErrDaemonUnreachable) {
			return nil, derr
		}
	}

	out, err := b.rt.Rollback(ctx, req.ID, req.Snapshot, opts)
	if err != nil {
		return nil, err
	}
	if out == nil || out.Container == nil {
		return nil, errors.New("runtime rollback returned nil container")
	}
	durMS := out.Duration.Milliseconds()
	if durMS <= 0 {
		durMS = time.Since(start).Milliseconds()
	}
	return &RollbackRes{
		ID:         out.Container.ID,
		PreviousID: out.PreviousID,
		Name:       out.Container.Name,
		Snapshot:   out.Snapshot,
		State:      string(out.Container.State),
		DurationMS: durMS,
	}, nil
}

func (b *RuntimeBackend) List(ctx context.Context, all bool) ([]SandboxInfo, []SnapshotInfo, error) {
	infos, err := b.rt.ListInfo(all)
	if err != nil {
		return nil, nil, err
	}
	sandboxes := make([]SandboxInfo, 0, len(infos))
	for _, i := range infos {
		sandboxes = append(sandboxes, SandboxInfo{
			ID:        i.ID,
			Name:      i.Name,
			Image:     i.Image,
			State:     string(i.State),
			Backend:   i.Backend,
			CPUs:      i.CPUs,
			MemoryMB:  i.MemoryMB,
			GPU:       i.GPU,
			DiskMode:  i.DiskMode,
			Isolation: i.Isolation,
			Created:   i.Created.UTC().Format(time.RFC3339),
		})
	}
	snaps, err := b.rt.ListSnapshots()
	if err != nil {
		return nil, nil, err
	}
	snapInfos := make([]SnapshotInfo, 0, len(snaps))
	for _, s := range snaps {
		snapInfos = append(snapInfos, *snapshotToInfo(s, 0))
	}
	return sandboxes, snapInfos, nil
}

func (b *RuntimeBackend) Destroy(ctx context.Context, id string, force bool) (string, error) {
	canonicalID := id
	if info, err := b.rt.Get(id); err == nil {
		canonicalID = info.ID
	}
	if !force {
		stopCtx, cancel := context.WithTimeout(ctx, StopWaitSec*time.Second)
		_ = b.rt.Stop(stopCtx, canonicalID, StopWaitSec*time.Second)
		cancel()
	}
	if err := b.rt.Remove(ctx, canonicalID, force); err != nil {
		return "", err
	}
	return canonicalID, nil
}

// ResolveImage looks up the base image of a snapshot or container for allowlist enforcement.
func (b *RuntimeBackend) ResolveImage(ctx context.Context, source string) (string, error) {
	if snap, err := b.rt.GetSnapshot(source); err == nil {
		return snap.Image, nil
	}
	if info, err := b.rt.Get(source); err == nil {
		return info.Image, nil
	}
	return "", fmt.Errorf("no such snapshot or sandbox: %s", source)
}

func (b *RuntimeBackend) Close() error { return nil }

func snapshotToInfo(s *runtime.Snapshot, durMS int64) *SnapshotInfo {
	return &SnapshotInfo{
		Name:       s.Name,
		SourceID:   s.SourceID,
		SourceName: s.SourceName,
		Image:      s.Image,
		Backend:    s.Backend,
		CPUs:       s.CPUs,
		MemoryMB:   s.MemoryMB,
		SizeBytes:  s.SizeBytes,
		Created:    s.Created.UTC().Format(time.RFC3339),
		DurationMS: durMS,
	}
}
