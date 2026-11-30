// Copyright (c) 2026 The kido authors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kido-sh/kido/internal/runtime"
)

type fakeBackend struct {
	mu          sync.Mutex
	seq         atomic.Int64
	sandboxes   map[string]*SandboxInfo
	snapshots   map[string]*SnapshotInfo
	destroyed   []string
	failForkAt  int64 // when > 0, fail the Nth Fork call
	forkCalls   atomic.Int64
	panicOnExec bool
	lastExecReq ExecReq
}

func newFakeBackend() *fakeBackend {
	return &fakeBackend{
		sandboxes: make(map[string]*SandboxInfo),
		snapshots: make(map[string]*SnapshotInfo),
	}
}

func (f *fakeBackend) nextID() string {
	n := f.seq.Add(1)
	return fmt.Sprintf("sbx%09d", n)
}

func (f *fakeBackend) resolveLocked(ref string) (*SandboxInfo, error) {
	if s, ok := f.sandboxes[ref]; ok {
		return s, nil
	}
	for _, s := range f.sandboxes {
		if s.Name == ref {
			return s, nil
		}
	}
	return nil, fmt.Errorf("no such sandbox: %s", ref)
}

func (f *fakeBackend) Create(ctx context.Context, req CreateReq) (*SandboxInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := f.nextID()
	name := req.Name
	if name == "" {
		name = "vm-" + id
	}
	cpus := req.CPUs
	if cpus == 0 {
		cpus = 2
	}
	mem := req.MemoryMB
	if mem == 0 {
		mem = 1024
	}
	info := &SandboxInfo{
		ID:        id,
		Name:      name,
		Image:     req.Image,
		State:     "running",
		Backend:   "kvm",
		CPUs:      cpus,
		MemoryMB:  mem,
		GPU:       req.GPU,
		DiskMode:  req.DiskMode,
		Isolation: req.Isolation,
		Created:   time.Now().UTC().Format(time.RFC3339),
	}
	f.sandboxes[id] = info
	cp := *info
	return &cp, nil
}

func (f *fakeBackend) Exec(ctx context.Context, req ExecReq) (*ExecRes, error) {
	if f.panicOnExec {
		panic("boom from backend")
	}
	f.mu.Lock()
	f.lastExecReq = req
	_, err := f.resolveLocked(req.ID)
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	outBuf := newLimitedBuffer(req.MaxOutputBytes)
	errBuf := newLimitedBuffer(req.MaxOutputBytes)
	if len(req.Args) > 0 && req.Args[0] == "flood" {
		_, _ = outBuf.Write(bytes.Repeat([]byte("A"), req.MaxOutputBytes+512))
	} else {
		_, _ = outBuf.Write([]byte(strings.Join(req.Args, " ")))
	}
	outStr, outTrunc := outBuf.String()
	errStr, errTrunc := errBuf.String()
	code := 0
	if len(req.Args) > 0 && req.Args[0] == "false" {
		code = 1
	}
	return &ExecRes{
		ExitCode:   code,
		Stdout:     outStr,
		Stderr:     errStr,
		DurationMS: 2,
		Truncated:  outTrunc || errTrunc,
	}, nil
}

func (f *fakeBackend) Snapshot(ctx context.Context, req SnapshotReq) (*SnapshotInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	src, err := f.resolveLocked(req.ID)
	if err != nil {
		return nil, err
	}
	if _, exists := f.snapshots[req.Name]; exists {
		return nil, fmt.Errorf("snapshot %q already exists", req.Name)
	}
	snap := &SnapshotInfo{
		Name:       req.Name,
		SourceID:   src.ID,
		SourceName: src.Name,
		Image:      src.Image,
		Backend:    src.Backend,
		CPUs:       src.CPUs,
		MemoryMB:   src.MemoryMB,
		SizeBytes:  4096,
		Created:    time.Now().UTC().Format(time.RFC3339),
	}
	f.snapshots[req.Name] = snap
	if req.Stop {
		src.State = "stopped"
	}
	cp := *snap
	return &cp, nil
}

func (f *fakeBackend) Fork(ctx context.Context, req ForkReq) (*SandboxInfo, error) {
	call := f.forkCalls.Add(1)
	if f.failForkAt > 0 && call == f.failForkAt {
		return nil, errors.New("simulated fork failure")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	img := "linux-alpine:latest"
	if snap, ok := f.snapshots[req.Source]; ok {
		img = snap.Image
	} else if src, err := f.resolveLocked(req.Source); err == nil {
		img = src.Image
	} else {
		return nil, fmt.Errorf("no such snapshot or sandbox: %s", req.Source)
	}
	id := f.nextID()
	name := req.Name
	if name == "" {
		name = "fork-" + id
	}
	info := &SandboxInfo{
		ID:         id,
		Name:       name,
		Image:      img,
		State:      "running",
		Backend:    "kvm",
		DiskMode:   req.DiskMode,
		Isolation:  req.Isolation,
		DurationMS: 5,
	}
	f.sandboxes[id] = info
	cp := *info
	return &cp, nil
}

func (f *fakeBackend) Rollback(ctx context.Context, req RollbackReq) (*RollbackRes, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	old, err := f.resolveLocked(req.ID)
	if err != nil {
		return nil, err
	}
	snap, ok := f.snapshots[req.Snapshot]
	if !ok {
		return nil, fmt.Errorf("no such snapshot: %s", req.Snapshot)
	}
	newID := f.nextID()
	replacement := &SandboxInfo{
		ID:        newID,
		Name:      old.Name,
		Image:     snap.Image,
		State:     "running",
		Backend:   snap.Backend,
		DiskMode:  req.DiskMode,
		Isolation: req.Isolation,
	}
	delete(f.sandboxes, old.ID)
	f.sandboxes[newID] = replacement
	return &RollbackRes{
		ID:         newID,
		PreviousID: old.ID,
		Name:       replacement.Name,
		Snapshot:   req.Snapshot,
		State:      "running",
		DurationMS: 7,
	}, nil
}

func (f *fakeBackend) List(ctx context.Context, all bool) ([]SandboxInfo, []SnapshotInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var sbs []SandboxInfo
	for _, s := range f.sandboxes {
		if all || s.State == "running" {
			sbs = append(sbs, *s)
		}
	}
	var snaps []SnapshotInfo
	for _, sn := range f.snapshots {
		snaps = append(snaps, *sn)
	}
	return sbs, snaps, nil
}

func (f *fakeBackend) Destroy(ctx context.Context, id string, force bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	sb, err := f.resolveLocked(id)
	if err != nil {
		return err
	}
	delete(f.sandboxes, sb.ID)
	f.destroyed = append(f.destroyed, sb.ID)
	return nil
}

func (f *fakeBackend) Close() error { return nil }

func mustCall(t *testing.T, srv *Server, req map[string]any) *Response {
	t.Helper()
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	return srv.HandleLine(context.Background(), b)
}

func decodeToolPayload[T any](t *testing.T, resp *Response) T {
	t.Helper()
	if resp == nil {
		t.Fatal("expected response, got nil")
	}
	if resp.Error != nil {
		t.Fatalf("unexpected RPC error %d: %s", resp.Error.Code, resp.Error.Message)
	}
	raw, err := json.Marshal(resp.Result)
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}
	var tr ToolCallResult
	if err := json.Unmarshal(raw, &tr); err != nil {
		t.Fatalf("unmarshal ToolCallResult: %v", err)
	}
	if tr.IsError {
		t.Fatalf("unexpected tool error: %v", tr.Content)
	}
	if len(tr.Content) != 1 || tr.Content[0].Type != "text" {
		t.Fatalf("unexpected content blocks: %+v", tr.Content)
	}
	var out T
	if err := json.Unmarshal([]byte(tr.Content[0].Text), &out); err != nil {
		t.Fatalf("unmarshal tool payload %q: %v", tr.Content[0].Text, err)
	}
	return out
}

func TestHandshakeAndProtocolVersions(t *testing.T) {
	srv := NewServer(newFakeBackend(), Config{ServerVersion: "1.2.3"})

	// Latest 2025-03-26 handshake.
	r1 := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params":  map[string]any{"protocolVersion": ProtoLatest},
	})
	if r1.Error != nil {
		t.Fatalf("initialize latest failed: %v", r1.Error)
	}
	init1, ok := r1.Result.(InitResult)
	if !ok {
		t.Fatalf("unexpected init result type %T", r1.Result)
	}
	if init1.ProtocolVersion != ProtoLatest || init1.ServerInfo.Name != ServerName || init1.ServerInfo.Version != "1.2.3" {
		t.Fatalf("unexpected init result: %+v", init1)
	}

	// Backward-compatible 2024-11-05 handshake.
	r2 := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0",
		"id":      "compat-1",
		"method":  "initialize",
		"params":  map[string]any{"protocolVersion": ProtoCompat},
	})
	init2 := r2.Result.(InitResult)
	if init2.ProtocolVersion != ProtoCompat {
		t.Fatalf("got protocolVersion %q, want %q", init2.ProtocolVersion, ProtoCompat)
	}

	// Notification must produce nil (no response).
	rNotif := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0",
		"method":  "notifications/initialized",
	})
	if rNotif != nil {
		t.Fatalf("expected nil response for notification, got %+v", rNotif)
	}

	// Ping must succeed.
	rPing := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "ping",
	})
	if rPing.Error != nil {
		t.Fatalf("ping failed: %v", rPing.Error)
	}

	// tools/list must return all 8 tools.
	rTools := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/list",
	})
	tl := rTools.Result.(ToolsListResult)
	wantTools := []string{
		"sandbox_create",
		"sandbox_exec",
		"sandbox_snapshot",
		"sandbox_fork",
		"sandbox_fork_many",
		"sandbox_rollback",
		"sandbox_list",
		"sandbox_destroy",
	}
	gotNames := make([]string, 0, len(tl.Tools))
	for _, td := range tl.Tools {
		gotNames = append(gotNames, td.Name)
		if td.InputSchema["type"] != "object" || td.InputSchema["additionalProperties"] != false {
			t.Errorf("tool %s schema missing strict object definition: %+v", td.Name, td.InputSchema)
		}
	}
	if !slices.Equal(gotNames, wantTools) {
		t.Fatalf("tools/list = %v, want %v", gotNames, wantTools)
	}
}

func TestAllToolsLifecycle(t *testing.T) {
	fb := newFakeBackend()
	srv := NewServer(fb, Config{
		MaxSandboxes: 32,
		MaxExecMS:    10000,
		AllowImages:  []string{"linux-alpine:*", "darwin:latest"},
	})

	// 1. sandbox_create
	rCreate := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "sandbox_create",
			"arguments": map[string]any{
				"image":     "linux-alpine:latest",
				"name":      "base-vm",
				"cpus":      2,
				"memory_mb": 512,
				"network":   "none",
				"disk_mode": "ephemeral",
				"isolation": "strict",
			},
		},
	})
	created := decodeToolPayload[SandboxInfo](t, rCreate)
	if created.Name != "base-vm" || created.CPUs != 2 || created.MemoryMB != 512 {
		t.Fatalf("unexpected created sandbox: %+v", created)
	}

	// 2. sandbox_exec (normal + non-zero + truncated)
	rExec := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "sandbox_exec",
			"arguments": map[string]any{
				"id":         created.ID,
				"args":       []string{"echo", "hello"},
				"env":        []string{"FOO=bar"},
				"workdir":    "/tmp",
				"user":       "1000:1000",
				"timeout_ms": 5000,
			},
		},
	})
	execRes := decodeToolPayload[ExecRes](t, rExec)
	if execRes.ExitCode != 0 || execRes.Stdout != "echo hello" || execRes.Truncated {
		t.Fatalf("unexpected exec result: %+v", execRes)
	}

	rFlood := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "sandbox_exec",
			"arguments": map[string]any{
				"id":               created.ID,
				"args":             []string{"flood"},
				"max_output_bytes": 1024,
			},
		},
	})
	floodRes := decodeToolPayload[ExecRes](t, rFlood)
	if !floodRes.Truncated || !strings.HasSuffix(floodRes.Stdout, TruncMarker) {
		t.Fatalf("expected truncated output with marker, got truncated=%v len=%d", floodRes.Truncated, len(floodRes.Stdout))
	}

	// 3. sandbox_snapshot
	rSnap := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0",
		"id":      4,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "sandbox_snapshot",
			"arguments": map[string]any{
				"id":   created.ID,
				"name": "warm-state",
			},
		},
	})
	snap := decodeToolPayload[SnapshotInfo](t, rSnap)
	if snap.Name != "warm-state" || snap.SourceID != created.ID {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}

	// 4. sandbox_fork
	rFork := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0",
		"id":      5,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "sandbox_fork",
			"arguments": map[string]any{
				"source":    "warm-state",
				"name":      "child-one",
				"rm":        true,
				"disk_mode": "ephemeral",
				"isolation": "strict",
				"headless":  true,
			},
		},
	})
	forked := decodeToolPayload[SandboxInfo](t, rFork)
	if forked.Name != "child-one" {
		t.Fatalf("unexpected fork: %+v", forked)
	}

	// 5. sandbox_fork_many (concurrent)
	rMany := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0",
		"id":      6,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "sandbox_fork_many",
			"arguments": map[string]any{
				"source":      "warm-state",
				"count":       10,
				"name_prefix": "branch",
				"rm":          true,
				"disk_mode":   "ephemeral",
				"concurrency": 4,
			},
		},
	})
	many := decodeToolPayload[forkManyRes](t, rMany)
	if many.Count != 10 || len(many.IDs) != 10 {
		t.Fatalf("unexpected fork_many: %+v", many)
	}

	// 6. sandbox_rollback
	ownedBefore := srv.OwnedCount()
	rRoll := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0",
		"id":      7,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "sandbox_rollback",
			"arguments": map[string]any{
				"id":        created.ID,
				"snapshot":  "warm-state",
				"disk_mode": "ephemeral",
				"isolation": "strict",
			},
		},
	})
	roll := decodeToolPayload[RollbackRes](t, rRoll)
	if roll.PreviousID != created.ID || roll.ID == created.ID || roll.Name != "base-vm" {
		t.Fatalf("unexpected rollback: %+v", roll)
	}
	if srv.OwnedCount() != ownedBefore {
		t.Fatalf("rollback changed owned count from %d to %d", ownedBefore, srv.OwnedCount())
	}

	// 7. sandbox_list
	rList := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0",
		"id":      8,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "sandbox_list",
			"arguments": map[string]any{"all": true},
		},
	})
	listed := decodeToolPayload[listRes](t, rList)
	if len(listed.Sandboxes) != 12 || len(listed.Snapshots) != 1 {
		t.Fatalf("unexpected list: sandboxes=%d snapshots=%d", len(listed.Sandboxes), len(listed.Snapshots))
	}

	// 8. sandbox_destroy
	rDel := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0",
		"id":      9,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "sandbox_destroy",
			"arguments": map[string]any{"id": forked.ID, "force": true},
		},
	})
	del := decodeToolPayload[destroyRes](t, rDel)
	if !del.Destroyed || srv.OwnedCount() != 11 {
		t.Fatalf("unexpected destroy: %+v owned=%d", del, srv.OwnedCount())
	}
}

func TestForkManyAtomicRollbackAndPartialMode(t *testing.T) {
	fb := newFakeBackend()
	srv := NewServer(fb, Config{MaxSandboxes: 10})

	rCreate := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "sandbox_create", "arguments": map[string]any{"image": "linux-alpine:latest"}},
	})
	created := decodeToolPayload[SandboxInfo](t, rCreate)
	mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{"name": "sandbox_snapshot", "arguments": map[string]any{"id": created.ID, "name": "s1"}},
	})

	// Fail on 4th fork in atomic=true mode -> all 5 succeeded siblings must be cleaned up.
	fb.failForkAt = 4
	rAtomic := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{
			"name": "sandbox_fork_many",
			"arguments": map[string]any{
				"source":      "s1",
				"count":       6,
				"atomic":      true,
				"concurrency": 1,
			},
		},
	})
	if rAtomic.Error != nil {
		t.Fatalf("expected tool error result, got RPC error: %v", rAtomic.Error)
	}
	tr := rAtomic.Result.(*ToolCallResult)
	if !tr.IsError {
		t.Fatalf("expected IsError=true on atomic fork failure")
	}
	if srv.OwnedCount() != 1 {
		t.Fatalf("expected owned count back to 1 after atomic rollback, got %d", srv.OwnedCount())
	}
	fb.mu.Lock()
	remaining := len(fb.sandboxes)
	destroyedCount := len(fb.destroyed)
	fb.mu.Unlock()
	if remaining != 1 || destroyedCount != 5 {
		t.Fatalf("atomic rollback leaked children: remaining=%d destroyed=%d", remaining, destroyedCount)
	}

	// Non-atomic mode keeps succeeded forks and reports failures.
	fb.forkCalls.Store(0)
	fb.failForkAt = 2
	rPartial := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0", "id": 4, "method": "tools/call",
		"params": map[string]any{
			"name": "sandbox_fork_many",
			"arguments": map[string]any{
				"source":      "s1",
				"count":       4,
				"atomic":      false,
				"concurrency": 1,
			},
		},
	})
	partial := decodeToolPayload[forkManyRes](t, rPartial)
	if partial.Count != 3 || partial.Failed != 1 || len(partial.Errors) != 1 {
		t.Fatalf("unexpected partial fork_many result: %+v", partial)
	}
	if srv.OwnedCount() != 4 {
		t.Fatalf("expected 4 owned sandboxes after partial fork_many, got %d", srv.OwnedCount())
	}
}

func TestSecurityValidationQuotaAndErrors(t *testing.T) {
	fb := newFakeBackend()
	srv := NewServer(fb, Config{
		MaxSandboxes: 2,
		MaxExecMS:    5000,
		AllowImages:  []string{"linux-alpine:*"},
	})

	// Malformed JSON -> -32700
	if r := srv.HandleLine(context.Background(), []byte(`{bad json`)); r.Error == nil || r.Error.Code != ErrParse {
		t.Fatalf("expected ErrParse, got %+v", r)
	}
	// Non-object JSON -> -32600
	if r := srv.HandleLine(context.Background(), []byte(`[1,2,3]`)); r.Error == nil || r.Error.Code != ErrInvalidReq {
		t.Fatalf("expected ErrInvalidReq for array, got %+v", r)
	}
	// Wrong jsonrpc version -> -32600
	if r := mustCall(t, srv, map[string]any{"jsonrpc": "1.0", "id": 1, "method": "ping"}); r.Error == nil || r.Error.Code != ErrInvalidReq {
		t.Fatalf("expected ErrInvalidReq for jsonrpc 1.0, got %+v", r)
	}
	// Bad id type -> -32600
	if r := mustCall(t, srv, map[string]any{"jsonrpc": "2.0", "id": map[string]any{}, "method": "ping"}); r.Error == nil || r.Error.Code != ErrInvalidReq {
		t.Fatalf("expected ErrInvalidReq for object id, got %+v", r)
	}
	// Unknown method -> -32601
	if r := mustCall(t, srv, map[string]any{"jsonrpc": "2.0", "id": 2, "method": "unknown/method"}); r.Error == nil || r.Error.Code != ErrMethod {
		t.Fatalf("expected ErrMethod, got %+v", r)
	}
	// Unknown tool -> -32602
	if r := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{"name": "no_such_tool", "arguments": map[string]any{}},
	}); r.Error == nil || r.Error.Code != ErrInvalidParam {
		t.Fatalf("expected ErrInvalidParam for unknown tool, got %+v", r)
	}

	// Security & schema rejection cases -> all must return -32602.
	badCalls := []struct {
		name string
		tool string
		args map[string]any
	}{
		{"disallowed_image", "sandbox_create", map[string]any{"image": "ubuntu:22.04"}},
		{"image_shell_meta", "sandbox_create", map[string]any{"image": "linux-alpine:latest;id"}},
		{"name_traversal", "sandbox_create", map[string]any{"image": "linux-alpine:latest", "name": "../etc"}},
		{"name_metachar", "sandbox_create", map[string]any{"image": "linux-alpine:latest", "name": "a;rm"}},
		{"unknown_field", "sandbox_create", map[string]any{"image": "linux-alpine:latest", "bogus": true}},
		{"cpus_zero", "sandbox_create", map[string]any{"image": "linux-alpine:latest", "cpus": 0}},
		{"mem_low", "sandbox_create", map[string]any{"image": "linux-alpine:latest", "memory_mb": 64}},
		{"bad_disk_mode", "sandbox_create", map[string]any{"image": "linux-alpine:latest", "disk_mode": "ramdisk"}},
		{"bad_isolation", "sandbox_create", map[string]any{"image": "linux-alpine:latest", "isolation": "none"}},
		{"exec_empty_args", "sandbox_exec", map[string]any{"id": "sbx1", "args": []string{}}},
		{"exec_nul_arg", "sandbox_exec", map[string]any{"id": "sbx1", "args": []string{"echo\x00x"}}},
		{"exec_rel_workdir", "sandbox_exec", map[string]any{"id": "sbx1", "args": []string{"id"}, "workdir": "tmp"}},
		{"exec_bad_env", "sandbox_exec", map[string]any{"id": "sbx1", "args": []string{"id"}, "env": []string{"NO_EQUALS"}}},
		{"exec_timeout_cap", "sandbox_exec", map[string]any{"id": "sbx1", "args": []string{"id"}, "timeout_ms": 9999}},
		{"snap_traversal", "sandbox_snapshot", map[string]any{"id": "sbx1", "name": "foo/bar"}},
		{"fork_many_zero", "sandbox_fork_many", map[string]any{"source": "s1", "count": 0}},
		{"fork_many_quota", "sandbox_fork_many", map[string]any{"source": "s1", "count": 3}},
	}
	for _, tc := range badCalls {
		t.Run(tc.name, func(t *testing.T) {
			r := mustCall(t, srv, map[string]any{
				"jsonrpc": "2.0",
				"id":      tc.name,
				"method":  "tools/call",
				"params":  map[string]any{"name": tc.tool, "arguments": tc.args},
			})
			if r.Error == nil || r.Error.Code != ErrInvalidParam {
				t.Fatalf("%s: expected ErrInvalidParam (-32602), got %+v", tc.name, r)
			}
		})
	}

	// Quota enforcement: max 2 sandboxes.
	r1 := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0", "id": 10, "method": "tools/call",
		"params": map[string]any{"name": "sandbox_create", "arguments": map[string]any{"image": "linux-alpine:latest"}},
	})
	sb1 := decodeToolPayload[SandboxInfo](t, r1)
	r2 := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0", "id": 11, "method": "tools/call",
		"params": map[string]any{"name": "sandbox_create", "arguments": map[string]any{"image": "linux-alpine:latest"}},
	})
	_ = decodeToolPayload[SandboxInfo](t, r2)
	r3 := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0", "id": 12, "method": "tools/call",
		"params": map[string]any{"name": "sandbox_create", "arguments": map[string]any{"image": "linux-alpine:latest"}},
	})
	if r3.Error == nil || r3.Error.Code != ErrInvalidParam {
		t.Fatalf("expected quota rejection on 3rd sandbox, got %+v", r3)
	}

	// Panic recovery -> -32603 without crashing.
	fb.panicOnExec = true
	rPanic := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0", "id": 13, "method": "tools/call",
		"params": map[string]any{"name": "sandbox_exec", "arguments": map[string]any{"id": sb1.ID, "args": []string{"id"}}},
	})
	if rPanic.Error == nil || rPanic.Error.Code != ErrInternal {
		t.Fatalf("expected ErrInternal (-32603) on panic recovery, got %+v", rPanic)
	}

	// Nil backend -> -32603.
	nilSrv := NewServer(nil, Config{})
	rNil := mustCall(t, nilSrv, map[string]any{
		"jsonrpc": "2.0", "id": 14, "method": "tools/call",
		"params": map[string]any{"name": "sandbox_list", "arguments": map[string]any{}},
	})
	if rNil.Error == nil || rNil.Error.Code != ErrInternal {
		t.Fatalf("expected ErrInternal (-32603) for nil backend, got %+v", rNil)
	}
}

func TestServeOversizedFramesAndEOFCleanup(t *testing.T) {
	fb := newFakeBackend()
	srv := NewServer(fb, Config{
		MaxLineBytes:  256,
		CleanupOnExit: true,
	})

	oversized := `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"pad":"` + strings.Repeat("x", 400) + `"}}` + "\n"
	createLine := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sandbox_create","arguments":{"image":"linux-alpine:latest","name":"ephem"}}}` + "\n"
	pingLine := `{"jsonrpc":"2.0","id":3,"method":"ping"}` + "\n"
	notifLine := `{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n"

	in := strings.NewReader("\n" + oversized + notifLine + createLine + pingLine)
	var out bytes.Buffer
	if err := srv.Serve(context.Background(), in, &out); err != nil {
		t.Fatalf("Serve returned error: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 response lines (oversized error, create, ping), got %d: %q", len(lines), out.String())
	}

	var r0, r1, r2 Response
	if err := json.Unmarshal([]byte(lines[0]), &r0); err != nil {
		t.Fatalf("unmarshal line 0: %v", err)
	}
	if r0.Error == nil || r0.Error.Code != ErrInvalidReq {
		t.Fatalf("line 0 expected ErrInvalidReq, got %+v", r0)
	}
	if err := json.Unmarshal([]byte(lines[1]), &r1); err != nil {
		t.Fatalf("unmarshal line 1: %v", err)
	}
	if r1.Error != nil {
		t.Fatalf("line 1 create failed: %+v", r1.Error)
	}
	if err := json.Unmarshal([]byte(lines[2]), &r2); err != nil {
		t.Fatalf("unmarshal line 2: %v", err)
	}
	if r2.Error != nil {
		t.Fatalf("line 2 ping failed: %+v", r2.Error)
	}

	// EOF must have triggered CleanupOnExit, destroying the created sandbox.
	if srv.OwnedCount() != 0 {
		t.Fatalf("expected OwnedCount=0 after EOF cleanup, got %d", srv.OwnedCount())
	}
	fb.mu.Lock()
	left := len(fb.sandboxes)
	destroyed := len(fb.destroyed)
	fb.mu.Unlock()
	if left != 0 || destroyed != 1 {
		t.Fatalf("expected EOF cleanup to destroy sandbox: left=%d destroyed=%d", left, destroyed)
	}
}

func TestServeCleanupDisabledAndLimitedBuffer(t *testing.T) {
	fb := newFakeBackend()
	srv := NewServer(fb, Config{CleanupOnExit: false})
	in := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sandbox_create","arguments":{"image":"linux-alpine:latest"}}}` + "\n")
	var out bytes.Buffer
	if err := srv.Serve(context.Background(), in, &out); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	fb.mu.Lock()
	left := len(fb.sandboxes)
	fb.mu.Unlock()
	if left != 1 {
		t.Fatalf("expected sandbox kept when CleanupOnExit=false, got left=%d", left)
	}

	lb := newLimitedBuffer(8)
	_, _ = lb.Write([]byte("1234"))
	_, _ = lb.Write([]byte("5678"))
	s, tr := lb.String()
	if tr || s != "12345678" {
		t.Fatalf("exact cap should not truncate: got %q trunc=%v", s, tr)
	}
	_, _ = lb.Write([]byte("9"))
	s, tr = lb.String()
	if !tr || s != "12345678"+TruncMarker {
		t.Fatalf("overflow should truncate with marker: got %q trunc=%v", s, tr)
	}
}

func TestRuntimeBackendUsesDirectDaemonFork(t *testing.T) {
	home := t.TempDir()
	rt, err := runtime.New(home)
	if err != nil {
		t.Fatalf("runtime.New: %v", err)
	}

	var gotReq *runtime.ForkRPCRequest
	daemon, err := runtime.NewSlotPoolDaemon(runtime.SlotPoolConfig{
		Home:   home,
		Shapes: []int{2},
		Spawner: func(ctx context.Context, cfg runtime.SlotPoolConfig, cpus int) (*runtime.WarmSlot, error) {
			return nil, errors.New("no real vmm in unit test")
		},
		ForkHandler: func(ctx context.Context, req *runtime.ForkRPCRequest) (*runtime.ForkRPCResult, error) {
			cp := *req
			gotReq = &cp
			return &runtime.ForkRPCResult{
				ID:             "a1b2c3d4e5f6",
				Name:           "fast-fork",
				State:          "running",
				Backend:        "kvm",
				DiskMode:       req.DiskMode,
				Isolation:      req.Isolation,
				ForkDurationNs: int64(4 * time.Millisecond),
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewSlotPoolDaemon: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- daemon.Serve(ctx) }()

	// Wait until socket accepts connections.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := runtime.SlotDaemonRPC(ctx, daemon.SocketPath(), runtime.SlotClaimRPC{Op: "status"}); err == nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	backend := NewRuntimeBackend(rt)
	info, err := backend.Fork(ctx, ForkReq{
		Source:    "warm-snap",
		Name:      "fast-fork",
		RM:        true,
		DiskMode:  "ephemeral",
		Isolation: "strict",
		Headless:  true,
	})
	if err != nil {
		t.Fatalf("RuntimeBackend.Fork via kido-d: %v", err)
	}
	if info.ID != "a1b2c3d4e5f6" || info.Name != "fast-fork" || info.DiskMode != "ephemeral" || info.Isolation != "strict" {
		t.Fatalf("unexpected direct fork result: %+v", info)
	}
	if gotReq == nil || gotReq.Source != "warm-snap" || !gotReq.AutoRemove || !gotReq.Headless {
		t.Fatalf("unexpected ForkRPCRequest sent to kido-d: %+v", gotReq)
	}

	daemon.Stop()
	<-done
}
