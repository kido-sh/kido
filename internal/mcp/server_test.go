// Copyright (c) 2026 The kido authors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kido-sh/kido/internal/runtime"
)

type fakeBackend struct {
	mu             sync.Mutex
	seq            atomic.Int64
	sandboxes      map[string]*SandboxInfo
	snapshots      map[string]*SnapshotInfo
	destroyed      []string
	failForkAt     int64
	panicForkAt    int64
	panicDestroyAt int64
	panicCreate    bool
	forkCalls      atomic.Int64
	destroyCalls   atomic.Int64
	panicOnExec    bool
	lastExecReq    ExecReq
}

func newFakeBackend() *fakeBackend {
	return &fakeBackend{
		sandboxes: make(map[string]*SandboxInfo),
		snapshots: make(map[string]*SnapshotInfo),
	}
}

func (f *fakeBackend) nextID() string {
	n := f.seq.Add(1)
	return fmt.Sprintf("%04x%08d", (n*0x1337)&0xffff, n)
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
	var match *SandboxInfo
	for _, s := range f.sandboxes {
		if strings.HasPrefix(s.ID, ref) {
			if match != nil {
				return nil, fmt.Errorf("ambiguous sandbox ref: %s", ref)
			}
			match = s
		}
	}
	if match != nil {
		return match, nil
	}
	return nil, fmt.Errorf("no such sandbox: %s", ref)
}

func (f *fakeBackend) Create(ctx context.Context, req CreateReq) (*SandboxInfo, error) {
	if f.panicCreate {
		panic("create panic")
	}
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
	if f.panicForkAt > 0 && call == f.panicForkAt {
		panic("simulated fork goroutine panic")
	}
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

func (f *fakeBackend) Destroy(ctx context.Context, id string, force bool) (string, error) {
	call := f.destroyCalls.Add(1)
	if f.panicDestroyAt > 0 && call == f.panicDestroyAt {
		panic("simulated destroy panic")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	sb, err := f.resolveLocked(id)
	if err != nil {
		return "", err
	}
	delete(f.sandboxes, sb.ID)
	f.destroyed = append(f.destroyed, sb.ID)
	return sb.ID, nil
}

func (f *fakeBackend) ResolveImage(ctx context.Context, source string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if snap, ok := f.snapshots[source]; ok {
		return snap.Image, nil
	}
	if sb, err := f.resolveLocked(source); err == nil {
		return sb.Image, nil
	}
	return "", fmt.Errorf("no such snapshot or sandbox: %s", source)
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
	srv := NewServer(newFakeBackend(), Config{ServerVersion: "1.2.3", MaxOutputBytes: 8192})

	r1 := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params":  map[string]any{"protocolVersion": ProtoLatest},
	})
	if r1.Error != nil {
		t.Fatalf("initialize latest failed: %v", r1.Error)
	}
	init1 := r1.Result.(InitResult)
	if init1.ProtocolVersion != ProtoLatest || init1.ServerInfo.Name != ServerName || init1.ServerInfo.Version != "1.2.3" {
		t.Fatalf("unexpected init result: %+v", init1)
	}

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

	rNotif := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0",
		"method":  "notifications/initialized",
	})
	if rNotif != nil {
		t.Fatalf("expected nil response for notification, got %+v", rNotif)
	}

	rPing := mustCall(t, srv, map[string]any{"jsonrpc": "2.0", "id": 2, "method": "ping"})
	if rPing.Error != nil {
		t.Fatalf("ping failed: %v", rPing.Error)
	}

	rTools := mustCall(t, srv, map[string]any{"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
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
		if td.Name == "sandbox_exec" {
			props := td.InputSchema["properties"].(map[string]any)
			maxOutProp := props["max_output_bytes"].(map[string]any)
			if maxOutProp["maximum"] != 8192 {
				t.Errorf("sandbox_exec schema maximum = %v, want 8192", maxOutProp["maximum"])
			}
		}
	}
	if !slices.Equal(gotNames, wantTools) {
		t.Fatalf("tools/list = %v, want %v", gotNames, wantTools)
	}
}

func TestAllowImageStructuralMatchingAndSourceEnforcement(t *testing.T) {
	// Structural (repo, tag) matching blocks registry-port bypass.
	cases := []struct {
		image string
		allow []string
		want  bool
	}{
		{"linux-alpine:latest", []string{"linux-alpine:*"}, true},
		{"linux-alpine:3.21", []string{"linux-alpine:*"}, true},
		{"linux-alpine:5000/attacker/pwn:latest", []string{"linux-alpine:*"}, false},
		{"linux-alpine:5000/attacker/pwn:latest", []string{"linux-alpine*"}, false},
		{"linux-alpine:latest", []string{"linux-alpine"}, true},
		{"linux-alpine", []string{"linux-alpine"}, true},
		{"linux-alpine:3.21", []string{"linux-alpine"}, false},
		{"localhost:5000/app:latest", []string{"localhost:5000/app"}, true},
		{"localhost:5000/app", []string{"localhost:5000/app"}, true},
		{"localhost:5000/app:v2", []string{"localhost:5000/app:*"}, true},
		{"ghcr.io/kido/sub/darwin:26.5", []string{"ghcr.io/kido/*"}, true},
		{"ghcr.io/kido2/darwin:26.5", []string{"ghcr.io/kido/*"}, false},
		{"linux-alpine:latest", []string{"[unclosed"}, false},
		{"linux-alpine:latest", []string{""}, false},
	}
	for _, tc := range cases {
		if got := MatchAllowImages(tc.image, tc.allow); got != tc.want {
			t.Errorf("MatchAllowImages(%q, %v) = %v, want %v", tc.image, tc.allow, got, tc.want)
		}
	}

	// sandbox_fork, sandbox_fork_many, and sandbox_rollback enforce AllowImages on source image.
	fb := newFakeBackend()
	fb.snapshots["evil-snap"] = &SnapshotInfo{Name: "evil-snap", Image: "evil.example/pwn:latest"}
	fb.sandboxes["sbx000000099"] = &SandboxInfo{ID: "sbx000000099", Name: "ok-vm", Image: "linux-alpine:latest", State: "running"}
	srv := NewServer(fb, Config{AllowImages: []string{"linux-alpine:*"}})

	for _, call := range []struct {
		tool string
		args map[string]any
	}{
		{"sandbox_fork", map[string]any{"source": "evil-snap"}},
		{"sandbox_fork_many", map[string]any{"source": "evil-snap", "count": 2}},
		{"sandbox_rollback", map[string]any{"id": "sbx000000099", "snapshot": "evil-snap"}},
	} {
		r := mustCall(t, srv, map[string]any{
			"jsonrpc": "2.0", "id": call.tool, "method": "tools/call",
			"params": map[string]any{"name": call.tool, "arguments": call.args},
		})
		if r.Error == nil || r.Error.Code != ErrInvalidParam {
			t.Fatalf("%s on disallowed snapshot image: expected -32602, got %+v", call.tool, r)
		}
	}
}

func TestAllToolsLifecycle(t *testing.T) {
	fb := newFakeBackend()
	srv := NewServer(fb, Config{
		MaxSandboxes:   32,
		MaxExecMS:      10000,
		MaxOutputBytes: 4096,
		AllowImages:    []string{"linux-alpine:*", "darwin:latest"},
	})

	rCreate := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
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

	// Client cannot request max_output_bytes > operator cap (4096).
	rOverCap := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0", "id": 20, "method": "tools/call",
		"params": map[string]any{
			"name":      "sandbox_exec",
			"arguments": map[string]any{"id": created.ID, "args": []string{"id"}, "max_output_bytes": 8192},
		},
	})
	if rOverCap.Error == nil || rOverCap.Error.Code != ErrInvalidParam {
		t.Fatalf("expected -32602 when max_output_bytes exceeds server cap, got %+v", rOverCap)
	}

	rExec := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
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
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{
			"name":      "sandbox_exec",
			"arguments": map[string]any{"id": created.ID, "args": []string{"flood"}, "max_output_bytes": 1024},
		},
	})
	floodRes := decodeToolPayload[ExecRes](t, rFlood)
	if !floodRes.Truncated || !strings.HasSuffix(floodRes.Stdout, TruncMarker) {
		t.Fatalf("expected truncated output with marker, got truncated=%v", floodRes.Truncated)
	}

	rSnap := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0", "id": 4, "method": "tools/call",
		"params": map[string]any{"name": "sandbox_snapshot", "arguments": map[string]any{"id": created.ID, "name": "warm-state"}},
	})
	snap := decodeToolPayload[SnapshotInfo](t, rSnap)
	if snap.Name != "warm-state" || snap.SourceID != created.ID {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}

	rFork := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0", "id": 5, "method": "tools/call",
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

	rMany := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0", "id": 6, "method": "tools/call",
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

	ownedBefore := srv.OwnedCount()
	rRoll := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0", "id": 7, "method": "tools/call",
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

	rList := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0", "id": 8, "method": "tools/call",
		"params": map[string]any{"name": "sandbox_list", "arguments": map[string]any{"all": true}},
	})
	listed := decodeToolPayload[listRes](t, rList)
	if len(listed.Sandboxes) != 12 || len(listed.Snapshots) != 1 {
		t.Fatalf("unexpected list: sandboxes=%d snapshots=%d", len(listed.Sandboxes), len(listed.Snapshots))
	}

	// Destroy via unique ID prefix untracks canonical ID cleanly.
	rDel := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0", "id": 9, "method": "tools/call",
		"params": map[string]any{"name": "sandbox_destroy", "arguments": map[string]any{"id": forked.ID[:6], "force": true}},
	})
	del := decodeToolPayload[destroyRes](t, rDel)
	if !del.Destroyed || del.ID != forked.ID || srv.OwnedCount() != 11 {
		t.Fatalf("unexpected prefix destroy: %+v owned=%d", del, srv.OwnedCount())
	}
}

func TestDestroyAndRollbackDoNotFalseUntrackPrefixSibling(t *testing.T) {
	// VM1 ID="133700000001", VM2 name="1337"; destroying "1337" must
	// untrack only VM2 and leave VM1 owned and cleaned up on exit.
	fb := newFakeBackend()
	srv := NewServer(fb, Config{MaxSandboxes: 4, CleanupOnExit: true})

	r1 := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "sandbox_create", "arguments": map[string]any{"image": "linux-alpine:latest", "name": "vm-one"}},
	})
	vm1 := decodeToolPayload[SandboxInfo](t, r1)
	if vm1.ID != "133700000001" {
		t.Fatalf("expected vm1 ID 133700000001, got %q", vm1.ID)
	}

	r2 := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{"name": "sandbox_create", "arguments": map[string]any{"image": "linux-alpine:latest", "name": "1337"}},
	})
	vm2 := decodeToolPayload[SandboxInfo](t, r2)
	if srv.OwnedCount() != 2 {
		t.Fatalf("expected OwnedCount=2, got %d", srv.OwnedCount())
	}

	rDel := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{"name": "sandbox_destroy", "arguments": map[string]any{"id": "1337", "force": true}},
	})
	del := decodeToolPayload[destroyRes](t, rDel)
	if del.ID != vm2.ID {
		t.Fatalf("expected destroyed ID=%q, got %q", vm2.ID, del.ID)
	}
	if srv.OwnedCount() != 1 {
		t.Fatalf("expected OwnedCount=1 (vm1 still owned), got %d", srv.OwnedCount())
	}

	// External unowned sandbox named "1337" must NOT be treated as owned via
	// prefix match against vm1 ("133700000001") during rollback.
	fb.mu.Lock()
	fb.snapshots["s1"] = &SnapshotInfo{Name: "s1", Image: "linux-alpine:latest", Backend: "kvm"}
	fb.sandboxes["aaaa00000099"] = &SandboxInfo{ID: "aaaa00000099", Name: "1337", Image: "linux-alpine:latest", State: "running"}
	fb.mu.Unlock()

	srvTight := NewServer(fb, Config{MaxSandboxes: 1})
	srvTight.mu.Lock()
	srvTight.owned[vm1.ID] = vm1.Name
	srvTight.mu.Unlock()
	rTightRoll := mustCall(t, srvTight, map[string]any{
		"jsonrpc": "2.0", "id": 4, "method": "tools/call",
		"params": map[string]any{"name": "sandbox_rollback", "arguments": map[string]any{"id": "1337", "snapshot": "s1"}},
	})
	if rTightRoll.Error == nil || rTightRoll.Error.Code != ErrInvalidParam {
		t.Fatalf("expected quota rejection for unowned external rollback, got %+v", rTightRoll)
	}

	// With spare quota, rolling back external "1337" must keep vm1 owned too.
	rExtRoll := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0", "id": 5, "method": "tools/call",
		"params": map[string]any{"name": "sandbox_rollback", "arguments": map[string]any{"id": "1337", "snapshot": "s1"}},
	})
	extRoll := decodeToolPayload[RollbackRes](t, rExtRoll)
	if extRoll.PreviousID != "aaaa00000099" || srv.OwnedCount() != 2 {
		t.Fatalf("unexpected external rollback tracking: %+v owned=%d", extRoll, srv.OwnedCount())
	}

	// Cleanup must destroy vm1 (still tracked) and the rolled-back replacement.
	srv.Cleanup(context.Background())
	if srv.OwnedCount() != 0 {
		t.Fatalf("expected OwnedCount=0 after Cleanup, got %d", srv.OwnedCount())
	}
	fb.mu.Lock()
	_, vm1StillExists := fb.sandboxes[vm1.ID]
	fb.mu.Unlock()
	if vm1StillExists {
		t.Fatalf("vm1 %s was falsely untracked and survived Cleanup", vm1.ID)
	}
}

func TestForkManyGoroutinePanicRecoveryAndAtomicRollback(t *testing.T) {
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

	// Panic inside spawned fork goroutine and panic during rollback destroy must not crash.
	fb.panicForkAt = 3
	fb.panicDestroyAt = 1
	rPanicFork := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{
			"name":      "sandbox_fork_many",
			"arguments": map[string]any{"source": "s1", "count": 4, "atomic": true, "concurrency": 1},
		},
	})
	if rPanicFork.Error != nil {
		t.Fatalf("expected tool error result after recovered fork panic, got RPC error: %v", rPanicFork.Error)
	}
	tr := rPanicFork.Result.(*ToolCallResult)
	if !tr.IsError {
		t.Fatalf("expected IsError=true after fork panic")
	}
	if srv.OwnedCount() != 1 {
		t.Fatalf("expected owned count back to 1, got %d", srv.OwnedCount())
	}
	// Verify quota was not leaked by the recovered panic.
	srv.mu.Lock()
	resv := srv.reserved
	srv.mu.Unlock()
	if resv != 0 {
		t.Fatalf("expected reserved=0 after fork_many panic rollback, got %d", resv)
	}

	// Panic inside Create also releases reserved slot cleanly.
	fb.panicCreate = true
	rCreatePanic := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0", "id": 4, "method": "tools/call",
		"params": map[string]any{"name": "sandbox_create", "arguments": map[string]any{"image": "linux-alpine:latest"}},
	})
	if rCreatePanic.Error == nil || rCreatePanic.Error.Code != ErrInternal {
		t.Fatalf("expected -32603 on create panic, got %+v", rCreatePanic)
	}
	srv.mu.Lock()
	resv = srv.reserved
	srv.mu.Unlock()
	if resv != 0 {
		t.Fatalf("expected reserved=0 after create panic, got %d", resv)
	}

	// Panic inside Cleanup destroy goroutine must not crash.
	fb.destroyCalls.Store(0)
	fb.panicDestroyAt = 1
	srv.Cleanup(context.Background())
}

func TestJSONRPCProtocolEdgeCases(t *testing.T) {
	fb := newFakeBackend()
	srv := NewServer(fb, Config{MaxSandboxes: 2, MaxExecMS: 5000, AllowImages: []string{"linux-alpine:*"}})

	// Distinguish -32700 Parse Error vs -32600 Invalid Request.
	rawCases := []struct {
		name string
		line string
		code int
	}{
		{"malformed_json", `{bad json`, ErrParse},
		{"array_request", `[1,2,3]`, ErrInvalidReq},
		{"empty_object_no_id", `{}`, ErrInvalidReq},
		{"jsonrpc_wrong_type", `{"jsonrpc":2,"id":1,"method":"ping"}`, ErrInvalidReq},
		{"jsonrpc_wrong_ver", `{"jsonrpc":"1.0","id":1,"method":"ping"}`, ErrInvalidReq},
		{"method_wrong_type", `{"jsonrpc":"2.0","id":1,"method":123}`, ErrInvalidReq},
		{"null_id_rejected", `{"jsonrpc":"2.0","id":null,"method":"ping"}`, ErrInvalidReq},
		{"float_id_rejected", `{"jsonrpc":"2.0","id":1.5,"method":"ping"}`, ErrInvalidReq},
		{"object_id_rejected", `{"jsonrpc":"2.0","id":{},"method":"ping"}`, ErrInvalidReq},
		{"notif_with_id", `{"jsonrpc":"2.0","id":1,"method":"notifications/initialized"}`, ErrInvalidReq},
		{"unknown_method", `{"jsonrpc":"2.0","id":2,"method":"unknown/method"}`, ErrMethod},
	}
	for _, tc := range rawCases {
		t.Run(tc.name, func(t *testing.T) {
			r := srv.HandleLine(context.Background(), []byte(tc.line))
			if r == nil || r.Error == nil || r.Error.Code != tc.code {
				t.Fatalf("%s (%s): got %+v, want error code %d", tc.name, tc.line, r, tc.code)
			}
		})
	}

	// Reject leading hyphen and '..' in user, plus bad tool arguments.
	badArgs := []struct {
		name string
		tool string
		args map[string]any
	}{
		{"user_leading_hyphen", "sandbox_exec", map[string]any{"id": "sbx1", "args": []string{"id"}, "user": "-root"}},
		{"user_traversal", "sandbox_exec", map[string]any{"id": "sbx1", "args": []string{"id"}, "user": "a..b"}},
		{"disallowed_registry_bypass", "sandbox_create", map[string]any{"image": "linux-alpine:5000/evil/img:latest"}},
		{"cpus_zero", "sandbox_create", map[string]any{"image": "linux-alpine:latest", "cpus": 0}},
		{"unknown_field", "sandbox_create", map[string]any{"image": "linux-alpine:latest", "extra": 1}},
	}
	for _, tc := range badArgs {
		t.Run(tc.name, func(t *testing.T) {
			r := mustCall(t, srv, map[string]any{
				"jsonrpc": "2.0", "id": tc.name, "method": "tools/call",
				"params": map[string]any{"name": tc.tool, "arguments": tc.args},
			})
			if r == nil || r.Error == nil || r.Error.Code != ErrInvalidParam {
				t.Fatalf("%s: expected -32602, got %+v", tc.name, r)
			}
		})
	}
}

type failingReader struct {
	prefix []byte
	sent   bool
	err    error
}

func (f *failingReader) Read(p []byte) (int, error) {
	if !f.sent {
		f.sent = true
		n := copy(p, f.prefix)
		return n, nil
	}
	return 0, f.err
}

func TestServeCancelUnblocksAndCleansUpAndIOErrorPropagates(t *testing.T) {
	// Serve unblocks promptly on ctx cancellation even while stdin pipe is open.
	fb := newFakeBackend()
	srv := NewServer(fb, Config{CleanupOnExit: true})
	pr, pw := io.Pipe()
	defer pw.Close()
	defer pr.Close()

	ctx, cancel := context.WithCancel(context.Background())
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ctx, pr, &out)
	}()

	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sandbox_create","arguments":{"image":"linux-alpine:latest"}}}`+"\n")
	deadline := time.Now().Add(2 * time.Second)
	for srv.OwnedCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if srv.OwnedCount() != 1 {
		t.Fatalf("expected 1 owned sandbox before cancel")
	}

	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not unblock promptly after context cancellation")
	}

	fb.mu.Lock()
	remaining := len(fb.sandboxes)
	fb.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected Cleanup on ctx cancel to destroy sandbox, remaining=%d", remaining)
	}

	// Non-EOF I/O error while draining oversized frame propagates error instead of errFrameTooLarge.
	ioErr := errors.New("broken pipe io error")
	fr := &failingReader{prefix: bytes.Repeat([]byte("a"), 512), err: ioErr}
	_, err := readBoundedLine(bufio.NewReaderSize(fr, 64), 128)
	if !errors.Is(err, ioErr) {
		t.Fatalf("expected underlying I/O error %v, got %v", ioErr, err)
	}
}

func TestServeOversizedFramesAndEOFCleanup(t *testing.T) {
	fb := newFakeBackend()
	srv := NewServer(fb, Config{MaxLineBytes: 256, CleanupOnExit: true})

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
		t.Fatalf("expected 3 response lines, got %d: %q", len(lines), out.String())
	}

	var r0 Response
	if err := json.Unmarshal([]byte(lines[0]), &r0); err != nil || r0.Error == nil || r0.Error.Code != ErrInvalidReq {
		t.Fatalf("line 0 expected ErrInvalidReq, got %+v (err=%v)", r0, err)
	}
	if srv.OwnedCount() != 0 {
		t.Fatalf("expected OwnedCount=0 after EOF cleanup, got %d", srv.OwnedCount())
	}
}

func privateTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod temp dir 0700: %v", err)
	}
	return dir
}

func TestRuntimeBackendUsesDirectDaemonFork(t *testing.T) {
	home := privateTempDir(t)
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
	if info.ID != "a1b2c3d4e5f6" || info.Name != "fast-fork" {
		t.Fatalf("unexpected direct fork result: %+v", info)
	}
	if gotReq == nil || gotReq.Source != "warm-snap" || !gotReq.AutoRemove || !gotReq.Headless {
		t.Fatalf("unexpected ForkRPCRequest sent to kido-d: %+v", gotReq)
	}

	// Verify RuntimeBackend.Rollback routes via kido-d direct ROLLBACK RPC when daemon is live
	// and falls back cleanly to rt.Rollback when NoDaemon is set or daemon is stopped.
	_, rbErr := backend.Rollback(ctx, RollbackReq{
		ID:       "missing-ctr",
		Snapshot: "warm-snap",
	})
	if rbErr == nil || !strings.Contains(rbErr.Error(), "missing-ctr") {
		t.Fatalf("expected daemon rollback validation error for missing-ctr, got %v", rbErr)
	}

	daemon.Stop()
	<-done

	_, fbErr := backend.Rollback(ctx, RollbackReq{
		ID:       "missing-ctr",
		Snapshot: "warm-snap",
	})
	if fbErr == nil || !strings.Contains(fbErr.Error(), "missing-ctr") {
		t.Fatalf("expected fallback rt.Rollback validation error for missing-ctr, got %v", fbErr)
	}
}

func TestRuntimeBackendUsesDirectDaemonRollbackResult(t *testing.T) {
	home := privateTempDir(t)
	rt, err := runtime.New(home)
	if err != nil {
		t.Fatalf("runtime.New: %v", err)
	}

	sockPath := runtime.SlotDaemonSocketPath(home)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	var gotReq runtime.SlotClaimRPC
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		line, rerr := bufio.NewReader(conn).ReadBytes('\n')
		if rerr != nil {
			return
		}
		_ = json.Unmarshal(line, &gotReq)
		resp := runtime.SlotClaimResponse{
			OK:  true,
			PID: 4242,
			Rollback: &runtime.RollbackRPCResult{
				ID:         "f00d12345678",
				PreviousID: "dead12345678",
				Name:       "agent-box",
				Snapshot:   "warm-snap",
				State:      "running",
				Backend:    "kvm",
				PID:        4242,
				DurationNs: int64(29 * time.Millisecond),
			},
		}
		b, _ := json.Marshal(resp)
		_, _ = conn.Write(append(b, '\n'))
	}()

	backend := NewRuntimeBackend(rt)
	res, err := backend.Rollback(context.Background(), RollbackReq{
		ID:        "dead12345678",
		Snapshot:  "warm-snap",
		DiskMode:  "ephemeral",
		Isolation: "strict",
	})
	if err != nil {
		t.Fatalf("RuntimeBackend.Rollback via kido-d: %v", err)
	}
	<-done

	if gotReq.Op != "rollback" || gotReq.Rollback == nil {
		t.Fatalf("unexpected RPC request: %+v", gotReq)
	}
	if gotReq.Rollback.Container != "dead12345678" || gotReq.Rollback.Snapshot != "warm-snap" ||
		gotReq.Rollback.DiskMode != "ephemeral" || gotReq.Rollback.Isolation != "strict" {
		t.Fatalf("unexpected RollbackRPCRequest: %+v", gotReq.Rollback)
	}
	if res.ID != "f00d12345678" || res.PreviousID != "dead12345678" || res.Name != "agent-box" ||
		res.Snapshot != "warm-snap" || res.State != "running" || res.DurationMS != 29 {
		t.Fatalf("unexpected RollbackRes: %+v", res)
	}
}

func TestRuntimeBackendRollbackFailClosedAndNoDaemon(t *testing.T) {
	home := privateTempDir(t)
	rt, err := runtime.New(home)
	if err != nil {
		t.Fatalf("runtime.New: %v", err)
	}

	sockPath := runtime.SlotDaemonSocketPath(home)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	var accepted atomic.Int32
	responses := make(chan runtime.SlotClaimResponse, 2)
	responses <- runtime.SlotClaimResponse{OK: false, Error: "simulated-daemon-error"}
	responses <- runtime.SlotClaimResponse{OK: true, Rollback: &runtime.RollbackRPCResult{ID: ""}}

	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 2 {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			accepted.Add(1)
			_, _ = bufio.NewReader(conn).ReadBytes('\n')
			resp := <-responses
			b, _ := json.Marshal(resp)
			_, _ = conn.Write(append(b, '\n'))
			conn.Close()
		}
	}()

	backend := NewRuntimeBackend(rt)

	// Daemon error must fail closed without falling back to rt.Rollback.
	_, err = backend.Rollback(context.Background(), RollbackReq{
		ID:       "missing-ctr",
		Snapshot: "warm-snap",
	})
	if err == nil || !strings.Contains(err.Error(), "simulated-daemon-error") {
		t.Fatalf("expected simulated-daemon-error, got %v", err)
	}

	// Empty rollback ID from daemon must fail closed cleanly.
	_, err = backend.Rollback(context.Background(), RollbackReq{
		ID:       "missing-ctr",
		Snapshot: "warm-snap",
	})
	if err == nil || !strings.Contains(err.Error(), "empty container result") {
		t.Fatalf("expected empty container result error, got %v", err)
	}
	<-done

	// NoDaemon: true must bypass the live daemon socket completely and hit rt.Rollback.
	before := accepted.Load()
	_, err = backend.Rollback(context.Background(), RollbackReq{
		ID:       "missing-ctr",
		Snapshot: "warm-snap",
		NoDaemon: true,
	})
	if err == nil || !strings.Contains(err.Error(), "missing-ctr") {
		t.Fatalf("expected rt.Rollback error for missing-ctr with NoDaemon, got %v", err)
	}
	if accepted.Load() != before {
		t.Fatalf("NoDaemon rollback dialed daemon socket (accepted=%d -> %d)", before, accepted.Load())
	}
}

func TestOSSDefaultsUnrestrictedAndQuotasEnforced(t *testing.T) {
	// 1. Dynamic worker scaling from CPU count (no hardcoded 16 ceiling).
	if got := defaultForkWorkers(4); got != 8 {
		t.Fatalf("defaultForkWorkers(4) = %d, want 8", got)
	}
	if got := defaultForkWorkers(64); got != 64 {
		t.Fatalf("defaultForkWorkers(64) = %d, want 64", got)
	}
	if got := maxForkWorkers(4); got != 64 {
		t.Fatalf("maxForkWorkers(4) = %d, want 64", got)
	}
	if got := maxForkWorkers(64); got != 256 {
		t.Fatalf("maxForkWorkers(64) = %d, want 256", got)
	}
	if got := maxForkWorkers(128); got != 512 {
		t.Fatalf("maxForkWorkers(128) = %d, want 512", got)
	}
	if got := maxForkWorkers(math.MaxInt); got != math.MaxInt {
		t.Fatalf("maxForkWorkers(MaxInt) = %d, want MaxInt", got)
	}

	// 2. OSS defaults (zero Config): unrestricted sandboxes, fork count (>64), CPUs (>32), RAM (>64 GiB), workers (>16).
	fb := newFakeBackend()
	srv := NewServer(fb, Config{})

	rTools := mustCall(t, srv, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
	tl := rTools.Result.(ToolsListResult)
	for _, td := range tl.Tools {
		props := td.InputSchema["properties"].(map[string]any)
		switch td.Name {
		case "sandbox_create":
			if _, has := props["cpus"].(map[string]any)["maximum"]; has {
				t.Fatalf("unrestricted sandbox_create schema unexpectedly set cpus.maximum")
			}
			if _, has := props["memory_mb"].(map[string]any)["maximum"]; has {
				t.Fatalf("unrestricted sandbox_create schema unexpectedly set memory_mb.maximum")
			}
		case "sandbox_fork_many":
			if got := props["count"].(map[string]any)["maximum"]; got != MaxSafeForkCount {
				t.Fatalf("unrestricted sandbox_fork_many count.maximum = %v, want %d", got, MaxSafeForkCount)
			}
			if got := props["concurrency"].(map[string]any)["maximum"]; got != MaxForkWorkers() {
				t.Fatalf("concurrency.maximum = %v, want %d", got, MaxForkWorkers())
			}
		}
	}

	rBig := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{
			"name": "sandbox_create",
			"arguments": map[string]any{
				"image":     "linux-alpine:latest",
				"name":      "big-vm",
				"cpus":      64,
				"memory_mb": 131072,
			},
		},
	})
	big := decodeToolPayload[SandboxInfo](t, rBig)
	if big.CPUs != 64 || big.MemoryMB != 131072 {
		t.Fatalf("unexpected big sandbox: %+v", big)
	}

	// Lower bounds and overflow checks still reject invalid inputs cleanly.
	for _, badArgs := range []map[string]any{
		{"image": "linux-alpine:latest", "cpus": 0},
		{"image": "linux-alpine:latest", "cpus": -4},
		{"image": "linux-alpine:latest", "memory_mb": 128},
		{"image": "linux-alpine:latest", "memory_mb": math.MaxInt},
	} {
		r := mustCall(t, srv, map[string]any{
			"jsonrpc": "2.0", "id": "bad-create", "method": "tools/call",
			"params": map[string]any{"name": "sandbox_create", "arguments": badArgs},
		})
		if r.Error == nil || r.Error.Code != ErrInvalidParam {
			t.Fatalf("sandbox_create(%v): expected -32602, got %+v", badArgs, r)
		}
	}

	mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{"name": "sandbox_snapshot", "arguments": map[string]any{"id": big.ID, "name": "s-big"}},
	})
	rMany := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0", "id": 4, "method": "tools/call",
		"params": map[string]any{
			"name":      "sandbox_fork_many",
			"arguments": map[string]any{"source": "s-big", "count": 80, "concurrency": 32},
		},
	})
	many := decodeToolPayload[forkManyRes](t, rMany)
	if many.Count != 80 || len(many.IDs) != 80 {
		t.Fatalf("unrestricted fork_many(80): got %+v", many)
	}

	// 3. Explicit control-plane quotas are enforced strictly while allowing values above old caps.
	fbQ := newFakeBackend()
	fbQ.snapshots["s-q"] = &SnapshotInfo{Name: "s-q", Image: "linux-alpine:latest"}
	srvQ := NewServer(fbQ, Config{
		MaxSandboxes:   100,
		MaxForkCount:   70,
		MaxForkWorkers: 24,
		MaxCPUs:        48,
		MaxMemoryMB:    98304,
	})

	rToolsQ := mustCall(t, srvQ, map[string]any{"jsonrpc": "2.0", "id": 10, "method": "tools/list"})
	tlQ := rToolsQ.Result.(ToolsListResult)
	for _, td := range tlQ.Tools {
		props := td.InputSchema["properties"].(map[string]any)
		switch td.Name {
		case "sandbox_create":
			if props["cpus"].(map[string]any)["maximum"] != 48 {
				t.Fatalf("cpus.maximum = %v, want 48", props["cpus"].(map[string]any)["maximum"])
			}
			if props["memory_mb"].(map[string]any)["maximum"] != 98304 {
				t.Fatalf("memory_mb.maximum = %v, want 98304", props["memory_mb"].(map[string]any)["maximum"])
			}
		case "sandbox_fork_many":
			if props["count"].(map[string]any)["maximum"] != 70 {
				t.Fatalf("count.maximum = %v, want 70", props["count"].(map[string]any)["maximum"])
			}
			if props["concurrency"].(map[string]any)["maximum"] != 24 {
				t.Fatalf("concurrency.maximum = %v, want 24", props["concurrency"].(map[string]any)["maximum"])
			}
		}
	}

	// Within configured quotas (> old 32/64G/64/16 caps) succeeds.
	rOkCreate := mustCall(t, srvQ, map[string]any{
		"jsonrpc": "2.0", "id": 11, "method": "tools/call",
		"params": map[string]any{
			"name":      "sandbox_create",
			"arguments": map[string]any{"image": "linux-alpine:latest", "cpus": 48, "memory_mb": 98304},
		},
	})
	_ = decodeToolPayload[SandboxInfo](t, rOkCreate)

	// Exceeding configured quotas fails with -32602.
	for _, tc := range []struct {
		tool string
		args map[string]any
	}{
		{"sandbox_create", map[string]any{"image": "linux-alpine:latest", "cpus": 49}},
		{"sandbox_create", map[string]any{"image": "linux-alpine:latest", "memory_mb": 98305}},
		{"sandbox_fork_many", map[string]any{"source": "s-q", "count": 71}},
		{"sandbox_fork_many", map[string]any{"source": "s-q", "count": 2, "concurrency": 25}},
	} {
		r := mustCall(t, srvQ, map[string]any{
			"jsonrpc": "2.0", "id": "over-quota", "method": "tools/call",
			"params": map[string]any{"name": tc.tool, "arguments": tc.args},
		})
		if r.Error == nil || r.Error.Code != ErrInvalidParam {
			t.Fatalf("over-quota %s(%v): expected -32602, got %+v", tc.tool, tc.args, r)
		}
	}

	// Fork 70 succeeds (1 + 70 = 71 <= 100); next 30 exceeds MaxSandboxes=100 (71 + 30 = 101 > 100).
	r70 := mustCall(t, srvQ, map[string]any{
		"jsonrpc": "2.0", "id": 12, "method": "tools/call",
		"params": map[string]any{"name": "sandbox_fork_many", "arguments": map[string]any{"source": "s-q", "count": 70, "concurrency": 24}},
	})
	res70 := decodeToolPayload[forkManyRes](t, r70)
	if res70.Count != 70 {
		t.Fatalf("quota fork_many(70): got %+v", res70)
	}
	r30 := mustCall(t, srvQ, map[string]any{
		"jsonrpc": "2.0", "id": 13, "method": "tools/call",
		"params": map[string]any{"name": "sandbox_fork_many", "arguments": map[string]any{"source": "s-q", "count": 30}},
	})
	if r30.Error == nil || r30.Error.Code != ErrInvalidParam || !strings.Contains(r30.Error.Message, "session sandbox quota exceeded") {
		t.Fatalf("expected session sandbox quota exceeded, got %+v", r30)
	}

	// 4. Anti-OOM batch ceiling rejects count > MaxSafeForkCount with -32602 without OOM,
	// and atomic failure aborts remaining dispatch immediately.
	rOOM := mustCall(t, srv, map[string]any{
		"jsonrpc": "2.0", "id": 20, "method": "tools/call",
		"params": map[string]any{"name": "sandbox_fork_many", "arguments": map[string]any{"source": "s-big", "count": MaxSafeForkCount + 1}},
	})
	if rOOM.Error == nil || rOOM.Error.Code != ErrInvalidParam {
		t.Fatalf("expected -32602 for count > MaxSafeForkCount, got %+v", rOOM)
	}

	fbAbort := newFakeBackend()
	fbAbort.snapshots["s-ab"] = &SnapshotInfo{Name: "s-ab", Image: "linux-alpine:latest"}
	fbAbort.failForkAt = 3
	srvAbort := NewServer(fbAbort, Config{})
	rAbort := mustCall(t, srvAbort, map[string]any{
		"jsonrpc": "2.0", "id": 21, "method": "tools/call",
		"params": map[string]any{
			"name":      "sandbox_fork_many",
			"arguments": map[string]any{"source": "s-ab", "count": 500, "concurrency": 1, "atomic": true},
		},
	})
	if rAbort.Error != nil {
		t.Fatalf("expected tool error result on atomic abort, got RPC error: %+v", rAbort.Error)
	}
	if tr := rAbort.Result.(*ToolCallResult); !tr.IsError || !strings.Contains(tr.Content[0].Text, "simulated fork failure") {
		t.Fatalf("unexpected atomic abort result: %+v", tr)
	}
	if calls := fbAbort.forkCalls.Load(); calls != 3 {
		t.Fatalf("atomic failure dispatched %d forks, want immediate abort at 3", calls)
	}
	if srvAbort.OwnedCount() != 0 {
		t.Fatalf("atomic abort leaked owned sandboxes: %d", srvAbort.OwnedCount())
	}

	// 5. normalizeConfig clamps out-of-range MaxMemoryMB and MaxForkCount so schema is always satisfiable.
	srvNorm := NewServer(newFakeBackend(), Config{MaxMemoryMB: 64, MaxForkCount: MaxSafeForkCount + 99})
	if srvNorm.cfg.MaxMemoryMB != MinSandboxMemMB {
		t.Fatalf("MaxMemoryMB = %d, want clamped %d", srvNorm.cfg.MaxMemoryMB, MinSandboxMemMB)
	}
	if srvNorm.cfg.MaxForkCount != MaxSafeForkCount {
		t.Fatalf("MaxForkCount = %d, want clamped %d", srvNorm.cfg.MaxForkCount, MaxSafeForkCount)
	}
	srvNormHi := NewServer(newFakeBackend(), Config{MaxMemoryMB: math.MaxInt})
	if int64(srvNormHi.cfg.MaxMemoryMB) > MaxSafeMemMB {
		t.Fatalf("MaxMemoryMB = %d exceeds MaxSafeMemMB %d", srvNormHi.cfg.MaxMemoryMB, MaxSafeMemMB)
	}
}
