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
	"slices"
	"strings"
	"sync"
	"time"
)

// Config controls security limits and session lifecycle for the MCP server.
// Zero values for MaxSandboxes, MaxForkCount, MaxCPUs, and MaxMemoryMB mean unlimited (OSS default).
type Config struct {
	ServerVersion  string
	MaxSandboxes   int
	MaxExecMS      int
	MaxForkCount   int
	MaxForkWorkers int
	MaxCPUs        int
	MaxMemoryMB    int
	MaxOutputBytes int
	MaxLineBytes   int
	AllowImages    []string
	CleanupOnExit  bool
}

func normalizeConfig(cfg Config) Config {
	if cfg.ServerVersion == "" {
		cfg.ServerVersion = DefServerVer
	}
	if cfg.MaxSandboxes < 0 {
		cfg.MaxSandboxes = 0
	}
	if cfg.MaxExecMS <= 0 {
		cfg.MaxExecMS = DefMaxExecMS
	}
	if cfg.MaxForkCount < 0 {
		cfg.MaxForkCount = 0
	}
	if cfg.MaxForkCount > MaxSafeForkCount {
		cfg.MaxForkCount = MaxSafeForkCount
	}
	if cfg.MaxSandboxes > 0 && cfg.MaxForkCount > 0 && cfg.MaxForkCount > cfg.MaxSandboxes {
		cfg.MaxForkCount = cfg.MaxSandboxes
	}
	if cfg.MaxForkWorkers < 0 {
		cfg.MaxForkWorkers = 0
	}
	if cfg.MaxCPUs < 0 {
		cfg.MaxCPUs = 0
	}
	if cfg.MaxMemoryMB < 0 {
		cfg.MaxMemoryMB = 0
	}
	if cfg.MaxMemoryMB > 0 && cfg.MaxMemoryMB < MinSandboxMemMB {
		cfg.MaxMemoryMB = MinSandboxMemMB
	}
	maxIntMemMB := min(int64(math.MaxInt), MaxSafeMemMB)
	if int64(cfg.MaxMemoryMB) > maxIntMemMB {
		cfg.MaxMemoryMB = int(maxIntMemMB)
	}
	if cfg.MaxOutputBytes <= 0 {
		cfg.MaxOutputBytes = DefMaxOutBytes
	}
	if cfg.MaxOutputBytes > MaxOutBytesCap {
		cfg.MaxOutputBytes = MaxOutBytesCap
	}
	if cfg.MaxLineBytes <= 0 {
		cfg.MaxLineBytes = MaxLineBytes
	}
	cfg.AllowImages = slices.Clone(cfg.AllowImages)
	return cfg
}

// Server serves MCP JSON-RPC 2.0 requests over newline-delimited stdio streams.
type Server struct {
	backend      Backend
	cfg          Config
	allowPats    []AllowPattern
	allowInvalid bool

	mu          sync.Mutex
	initialized bool
	closed      bool
	owned       map[string]string // canonical sandbox ID -> name
	reserved    int

	writeMu sync.Mutex
}

// NewServer constructs an MCP server backed by backend with policy cfg.
func NewServer(backend Backend, cfg Config) *Server {
	norm := normalizeConfig(cfg)
	var pats []AllowPattern
	allowInvalid := false
	if len(norm.AllowImages) > 0 {
		var err error
		pats, err = ParseAllowPatterns(norm.AllowImages)
		if err != nil {
			allowInvalid = true
		}
	}
	return &Server{
		backend:      backend,
		cfg:          norm,
		allowPats:    pats,
		allowInvalid: allowInvalid,
		owned:        make(map[string]string),
	}
}

type readResult struct {
	line []byte
	err  error
}

// Serve reads newline-delimited JSON-RPC 2.0 requests from in and writes responses to out.
// Responds promptly to ctx cancellation and destroys session-owned sandboxes when CleanupOnExit is true.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	defer func() {
		if s.cfg.CleanupOnExit {
			cleanCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			s.Cleanup(cleanCtx)
		}
	}()

	lines := make(chan readResult, 1)
	stopRead := make(chan struct{})
	defer close(stopRead)

	go func() {
		defer close(lines)
		br := bufio.NewReaderSize(in, 64<<10)
		for {
			line, err := readBoundedLine(br, s.cfg.MaxLineBytes)
			select {
			case lines <- readResult{line: line, err: err}:
			case <-stopRead:
				return
			}
			if err != nil && !errors.Is(err, errFrameTooLarge) {
				return
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case item, ok := <-lines:
			if !ok {
				return nil
			}
			if errors.Is(item.err, errFrameTooLarge) {
				if werr := s.writeResponse(out, newErrorResp(nullID, ErrInvalidReq, item.err.Error())); werr != nil {
					return werr
				}
				continue
			}
			if item.err != nil && !errors.Is(item.err, io.EOF) {
				return item.err
			}
			trimmed := bytes.TrimSpace(item.line)
			if len(trimmed) > 0 {
				resp := s.HandleLine(ctx, trimmed)
				if resp != nil {
					if werr := s.writeResponse(out, resp); werr != nil {
						return werr
					}
				}
			}
			if errors.Is(item.err, io.EOF) {
				return nil
			}
		}
	}
}

func (s *Server) writeResponse(out io.Writer, resp *Response) error {
	b, err := json.Marshal(resp)
	if err != nil {
		fallback, _ := json.Marshal(newErrorResp(resp.ID, ErrInternal, "failed to encode response"))
		b = fallback
	}
	b = append(b, '\n')
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err = out.Write(b)
	return err
}

// Cleanup marks the session closed and destroys all sandboxes owned by this session.
func (s *Server) Cleanup(ctx context.Context) {
	s.mu.Lock()
	s.closed = true
	ids := make([]string, 0, len(s.owned))
	for id := range s.owned {
		ids = append(ids, id)
	}
	clear(s.owned)
	s.mu.Unlock()

	if s.backend == nil || len(ids) == 0 {
		return
	}
	var wg sync.WaitGroup
	sem := make(chan struct{}, DefaultForkWorkers())
	for _, id := range ids {
		wg.Add(1)
		sem <- struct{}{}
		go func(target string) {
			defer wg.Done()
			defer func() { <-sem }()
			defer func() { _ = recover() }()
			_, _ = s.backend.Destroy(ctx, target, true)
		}(id)
	}
	wg.Wait()
}

// OwnedCount returns the number of active sandboxes currently owned by this session.
func (s *Server) OwnedCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.owned)
}

// HandleLine parses and dispatches one JSON-RPC 2.0 message, recovering from panics.
// Returns nil for valid notifications.
func (s *Server) HandleLine(ctx context.Context, line []byte) (resp *Response) {
	var reqID json.RawMessage
	defer func() {
		if r := recover(); r != nil {
			resp = newErrorResp(reqID, ErrInternal, fmt.Sprintf("internal server panic: %v", r))
		}
	}()

	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		return nil
	}
	if !json.Valid(trimmed) {
		return newErrorResp(nullID, ErrParse, "malformed JSON")
	}
	if trimmed[0] != '{' {
		return newErrorResp(nullID, ErrInvalidReq, "JSON-RPC request must be an object")
	}

	var fields map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &fields); err != nil {
		return newErrorResp(nullID, ErrInvalidReq, "invalid request object")
	}

	rawID, hasID := fields["id"]
	if hasID {
		if !validRequestID(rawID) {
			return newErrorResp(nullID, ErrInvalidReq, "id must be a string or integer")
		}
		reqID = bytes.TrimSpace(rawID)
	}

	rawVer, hasVer := fields["jsonrpc"]
	var ver string
	if !hasVer || json.Unmarshal(rawVer, &ver) != nil || ver != "2.0" {
		return newErrorResp(reqID, ErrInvalidReq, "jsonrpc must be '2.0'")
	}

	rawMethod, hasMethod := fields["method"]
	var method string
	if !hasMethod || json.Unmarshal(rawMethod, &method) != nil || method == "" {
		return newErrorResp(reqID, ErrInvalidReq, "method must be a non-empty string")
	}

	isNotifMethod := strings.HasPrefix(method, "notifications/")
	if isNotifMethod && hasID {
		return newErrorResp(reqID, ErrInvalidReq, "notification must not include an id")
	}
	isNotification := !hasID

	rawParams := fields["params"]
	switch method {
	case "initialize":
		if isNotification {
			return nil
		}
		return s.handleInitialize(reqID, rawParams)
	case "notifications/initialized", "notifications/cancelled":
		s.mu.Lock()
		if method == "notifications/initialized" {
			s.initialized = true
		}
		s.mu.Unlock()
		return nil
	case "ping":
		if isNotification {
			return nil
		}
		return newResultResp(reqID, map[string]any{})
	case "tools/list":
		if isNotification {
			return nil
		}
		return newResultResp(reqID, ToolsListResult{Tools: s.toolDefs()})
	case "tools/call":
		if isNotification {
			return nil
		}
		return s.handleToolsCall(ctx, reqID, rawParams)
	default:
		if isNotification {
			return nil
		}
		return newErrorResp(reqID, ErrMethod, fmt.Sprintf("method %q not found", method))
	}
}

type initParams struct {
	ProtocolVersion string `json:"protocolVersion"`
}

func (s *Server) handleInitialize(id json.RawMessage, raw json.RawMessage) *Response {
	var p initParams
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &p); err != nil {
			return newErrorResp(id, ErrInvalidParam, "invalid initialize params: "+err.Error())
		}
	}
	ver := ProtoLatest
	if p.ProtocolVersion == ProtoCompat {
		ver = ProtoCompat
	}
	return newResultResp(id, InitResult{
		ProtocolVersion: ver,
		Capabilities: ServerCaps{
			Tools: &ToolsCap{ListChanged: false},
		},
		ServerInfo: ServerInfo{
			Name:    ServerName,
			Version: s.cfg.ServerVersion,
		},
	})
}

type toolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

func decodeStrictObject(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, nullID) {
		trimmed = []byte("{}")
	}
	if trimmed[0] != '{' {
		return errors.New("arguments must be a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("unexpected trailing tokens in arguments")
	}
	return nil
}

func toolJSONResult(v any) (*ToolCallResult, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return &ToolCallResult{
		Content: []TextContent{{Type: "text", Text: string(b)}},
	}, nil
}

func toolErrResult(err error) *ToolCallResult {
	return &ToolCallResult{
		Content: []TextContent{{Type: "text", Text: err.Error()}},
		IsError: true,
	}
}

func (s *Server) handleToolsCall(ctx context.Context, id json.RawMessage, raw json.RawMessage) *Response {
	if s.backend == nil {
		return newErrorResp(id, ErrInternal, "sandbox backend not configured")
	}
	var p toolCallParams
	if err := decodeStrictObject(raw, &p); err != nil {
		return newErrorResp(id, ErrInvalidParam, "invalid tools/call params: "+err.Error())
	}
	if p.Name == "" {
		return newErrorResp(id, ErrInvalidParam, "tool name is required")
	}

	var (
		res    any
		rpcErr *RPCError
		runErr error
	)
	switch p.Name {
	case "sandbox_create":
		res, rpcErr, runErr = s.callCreate(ctx, p.Arguments)
	case "sandbox_exec":
		res, rpcErr, runErr = s.callExec(ctx, p.Arguments)
	case "sandbox_snapshot":
		res, rpcErr, runErr = s.callSnapshot(ctx, p.Arguments)
	case "sandbox_fork":
		res, rpcErr, runErr = s.callFork(ctx, p.Arguments)
	case "sandbox_fork_many":
		res, rpcErr, runErr = s.callForkMany(ctx, p.Arguments)
	case "sandbox_rollback":
		res, rpcErr, runErr = s.callRollback(ctx, p.Arguments)
	case "sandbox_list":
		res, rpcErr, runErr = s.callList(ctx, p.Arguments)
	case "sandbox_destroy":
		res, rpcErr, runErr = s.callDestroy(ctx, p.Arguments)
	default:
		return newErrorResp(id, ErrInvalidParam, fmt.Sprintf("unknown tool %q", p.Name))
	}
	if rpcErr != nil {
		return newErrorResp(id, rpcErr.Code, rpcErr.Message)
	}
	if runErr != nil {
		return newResultResp(id, toolErrResult(runErr))
	}
	tr, err := toolJSONResult(res)
	if err != nil {
		return newErrorResp(id, ErrInternal, "encode tool result: "+err.Error())
	}
	return newResultResp(id, tr)
}

func (s *Server) imageAllowed(image string) error {
	if len(s.cfg.AllowImages) == 0 {
		return nil
	}
	if s.allowInvalid {
		return errors.New("server allow-image configuration is invalid")
	}
	if !MatchAllowImages(image, s.cfg.AllowImages) {
		return fmt.Errorf("image %q is not permitted by allowlist", image)
	}
	return nil
}

func (s *Server) checkSourceImageAllowed(ctx context.Context, source string) (*RPCError, error) {
	if len(s.cfg.AllowImages) == 0 {
		return nil, nil
	}
	if s.allowInvalid {
		return &RPCError{Code: ErrInvalidParam, Message: "server allow-image configuration is invalid"}, nil
	}
	img, err := s.backend.ResolveImage(ctx, source)
	if err != nil {
		return nil, err
	}
	if err := s.imageAllowed(img); err != nil {
		return &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
	}
	return nil, nil
}

func (s *Server) maxForkWorkers() int {
	if s.cfg.MaxForkWorkers > 0 {
		return s.cfg.MaxForkWorkers
	}
	return MaxForkWorkers()
}

func (s *Server) reserveSlots(n int) error {
	if n < 0 {
		return errors.New("invalid slot reservation count")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("mcp session is closing")
	}
	used := len(s.owned) + s.reserved
	if n > math.MaxInt-used {
		return errors.New("session sandbox reservation overflow")
	}
	if s.cfg.MaxSandboxes > 0 && used+n > s.cfg.MaxSandboxes {
		return fmt.Errorf("session sandbox quota exceeded: active=%d reserved=%d requested=%d max=%d",
			len(s.owned), s.reserved, n, s.cfg.MaxSandboxes)
	}
	s.reserved += n
	return nil
}

func (s *Server) releaseSlots(n int) {
	if n <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reserved -= n
	if s.reserved < 0 {
		s.reserved = 0
	}
}

// commitOwned promotes one reserved slot into s.owned. Returns false if the
// session is already closed, in which case the caller must destroy id at once.
func (s *Server) commitOwned(id, name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reserved > 0 {
		s.reserved--
	}
	if s.closed {
		return false
	}
	s.owned[id] = name
	return true
}

func (s *Server) untrackExact(id string) bool {
	if id == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.owned[id]; ok {
		delete(s.owned, id)
		return true
	}
	return false
}

func (s *Server) untrackOwned(ref string) {
	if ref == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.owned[ref]; ok {
		delete(s.owned, ref)
		return
	}
	for id, name := range s.owned {
		if name == ref {
			delete(s.owned, id)
			return
		}
	}
	// Unique ID prefix fallback when canonical ID was not provided by backend.
	var match string
	for id := range s.owned {
		if strings.HasPrefix(id, ref) {
			if match != "" {
				return
			}
			match = id
		}
	}
	if match != "" {
		delete(s.owned, match)
	}
}

func (s *Server) isOwnedRef(ref string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.owned[ref]; ok {
		return true
	}
	for _, name := range s.owned {
		if name == ref {
			return true
		}
	}
	return false
}

func (s *Server) destroyOrphan(id string) {
	if s.backend == nil || id == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, _ = s.backend.Destroy(ctx, id, true)
}

type createArgs struct {
	Image     string `json:"image"`
	Name      string `json:"name"`
	CPUs      *int   `json:"cpus"`
	MemoryMB  *int   `json:"memory_mb"`
	GPU       bool   `json:"gpu"`
	Network   string `json:"network"`
	DiskMode  string `json:"disk_mode"`
	Isolation string `json:"isolation"`
}

func (s *Server) callCreate(ctx context.Context, raw json.RawMessage) (any, *RPCError, error) {
	var a createArgs
	if err := decodeStrictObject(raw, &a); err != nil {
		return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
	}
	if err := ValidateImage(a.Image); err != nil {
		return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
	}
	if err := s.imageAllowed(a.Image); err != nil {
		return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
	}
	if err := ValidateOptRef("name", a.Name); err != nil {
		return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
	}
	var cpus int
	if a.CPUs != nil {
		if *a.CPUs < 1 {
			return nil, &RPCError{Code: ErrInvalidParam, Message: "cpus must be at least 1"}, nil
		}
		if s.cfg.MaxCPUs > 0 && *a.CPUs > s.cfg.MaxCPUs {
			return nil, &RPCError{Code: ErrInvalidParam, Message: fmt.Sprintf("cpus must be between 1 and %d", s.cfg.MaxCPUs)}, nil
		}
		cpus = *a.CPUs
	}
	var memMB int
	if a.MemoryMB != nil {
		if *a.MemoryMB < MinSandboxMemMB {
			return nil, &RPCError{Code: ErrInvalidParam, Message: fmt.Sprintf("memory_mb must be at least %d", MinSandboxMemMB)}, nil
		}
		if int64(*a.MemoryMB) > MaxSafeMemMB {
			return nil, &RPCError{Code: ErrInvalidParam, Message: "memory_mb exceeds byte-size range"}, nil
		}
		if s.cfg.MaxMemoryMB > 0 && *a.MemoryMB > s.cfg.MaxMemoryMB {
			return nil, &RPCError{Code: ErrInvalidParam, Message: fmt.Sprintf("memory_mb must be between %d and %d", MinSandboxMemMB, s.cfg.MaxMemoryMB)}, nil
		}
		memMB = *a.MemoryMB
	}
	if err := ValidateNetwork(a.Network); err != nil {
		return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
	}
	if err := ValidateDiskMode(a.DiskMode); err != nil {
		return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
	}
	if err := ValidateIsolation(a.Isolation); err != nil {
		return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
	}
	if err := s.reserveSlots(1); err != nil {
		return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
	}
	pending := 1
	defer func() {
		if pending > 0 {
			s.releaseSlots(pending)
		}
	}()

	info, err := s.backend.Create(ctx, CreateReq{
		Image:     a.Image,
		Name:      a.Name,
		CPUs:      cpus,
		MemoryMB:  memMB,
		GPU:       a.GPU,
		Network:   a.Network,
		DiskMode:  a.DiskMode,
		Isolation: a.Isolation,
	})
	if err != nil {
		return nil, nil, err
	}
	pending = 0
	if !s.commitOwned(info.ID, info.Name) {
		s.destroyOrphan(info.ID)
		return nil, nil, errors.New("mcp session closed during sandbox creation")
	}
	return info, nil, nil
}

type execArgs struct {
	ID             string   `json:"id"`
	Args           []string `json:"args"`
	Env            []string `json:"env"`
	Workdir        string   `json:"workdir"`
	User           string   `json:"user"`
	TimeoutMS      *int     `json:"timeout_ms"`
	MaxOutputBytes *int     `json:"max_output_bytes"`
}

func (s *Server) callExec(ctx context.Context, raw json.RawMessage) (any, *RPCError, error) {
	var a execArgs
	if err := decodeStrictObject(raw, &a); err != nil {
		return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
	}
	if err := ValidateRef("id", a.ID); err != nil {
		return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
	}
	if err := ValidateArgs(a.Args); err != nil {
		return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
	}
	if err := ValidateEnv(a.Env); err != nil {
		return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
	}
	if err := ValidateWorkdir(a.Workdir); err != nil {
		return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
	}
	if err := ValidateUser(a.User); err != nil {
		return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
	}
	timeoutMS := s.cfg.MaxExecMS
	if a.TimeoutMS != nil {
		if *a.TimeoutMS <= 0 {
			return nil, &RPCError{Code: ErrInvalidParam, Message: "timeout_ms must be positive"}, nil
		}
		if *a.TimeoutMS > s.cfg.MaxExecMS {
			return nil, &RPCError{Code: ErrInvalidParam, Message: fmt.Sprintf("timeout_ms %d exceeds max_exec_ms %d", *a.TimeoutMS, s.cfg.MaxExecMS)}, nil
		}
		timeoutMS = *a.TimeoutMS
	}
	maxOut := s.cfg.MaxOutputBytes
	if a.MaxOutputBytes != nil {
		if *a.MaxOutputBytes < 1024 || *a.MaxOutputBytes > s.cfg.MaxOutputBytes {
			return nil, &RPCError{Code: ErrInvalidParam, Message: fmt.Sprintf("max_output_bytes must be between 1024 and %d", s.cfg.MaxOutputBytes)}, nil
		}
		maxOut = *a.MaxOutputBytes
	}
	res, err := s.backend.Exec(ctx, ExecReq{
		ID:             a.ID,
		Args:           a.Args,
		Env:            a.Env,
		Workdir:        a.Workdir,
		User:           a.User,
		Timeout:        time.Duration(timeoutMS) * time.Millisecond,
		MaxOutputBytes: maxOut,
	})
	if err != nil {
		return nil, nil, err
	}
	return res, nil, nil
}

type snapshotArgs struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Stop bool   `json:"stop"`
}

func (s *Server) callSnapshot(ctx context.Context, raw json.RawMessage) (any, *RPCError, error) {
	var a snapshotArgs
	if err := decodeStrictObject(raw, &a); err != nil {
		return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
	}
	if err := ValidateRef("id", a.ID); err != nil {
		return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
	}
	if err := ValidateRef("name", a.Name); err != nil {
		return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
	}
	info, err := s.backend.Snapshot(ctx, SnapshotReq{
		ID:   a.ID,
		Name: a.Name,
		Stop: a.Stop,
	})
	if err != nil {
		return nil, nil, err
	}
	return info, nil, nil
}

type forkArgs struct {
	Source    string `json:"source"`
	Name      string `json:"name"`
	RM        bool   `json:"rm"`
	DiskMode  string `json:"disk_mode"`
	Isolation string `json:"isolation"`
	Headless  bool   `json:"headless"`
}

func (s *Server) callFork(ctx context.Context, raw json.RawMessage) (any, *RPCError, error) {
	var a forkArgs
	if err := decodeStrictObject(raw, &a); err != nil {
		return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
	}
	if err := ValidateRef("source", a.Source); err != nil {
		return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
	}
	if err := ValidateOptRef("name", a.Name); err != nil {
		return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
	}
	if err := ValidateDiskMode(a.DiskMode); err != nil {
		return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
	}
	if err := ValidateIsolation(a.Isolation); err != nil {
		return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
	}
	if rpcErr, runErr := s.checkSourceImageAllowed(ctx, a.Source); rpcErr != nil || runErr != nil {
		return nil, rpcErr, runErr
	}
	if err := s.reserveSlots(1); err != nil {
		return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
	}
	pending := 1
	defer func() {
		if pending > 0 {
			s.releaseSlots(pending)
		}
	}()

	info, err := s.backend.Fork(ctx, ForkReq{
		Source:    a.Source,
		Name:      a.Name,
		RM:        a.RM,
		DiskMode:  a.DiskMode,
		Isolation: a.Isolation,
		Headless:  a.Headless,
	})
	if err != nil {
		return nil, nil, err
	}
	pending = 0
	if !s.commitOwned(info.ID, info.Name) {
		s.destroyOrphan(info.ID)
		return nil, nil, errors.New("mcp session closed during fork")
	}
	return info, nil, nil
}

type forkManyArgs struct {
	Source      string `json:"source"`
	Count       int    `json:"count"`
	NamePrefix  string `json:"name_prefix"`
	RM          bool   `json:"rm"`
	DiskMode    string `json:"disk_mode"`
	Isolation   string `json:"isolation"`
	Headless    bool   `json:"headless"`
	Atomic      *bool  `json:"atomic"`
	Concurrency *int   `json:"concurrency"`
}

type forkManyRes struct {
	IDs        []string `json:"ids"`
	Count      int      `json:"count"`
	Failed     int      `json:"failed,omitempty"`
	Errors     []string `json:"errors,omitempty"`
	DurationMS int64    `json:"duration_ms"`
}

func (s *Server) callForkMany(ctx context.Context, raw json.RawMessage) (any, *RPCError, error) {
	var a forkManyArgs
	if err := decodeStrictObject(raw, &a); err != nil {
		return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
	}
	if err := ValidateRef("source", a.Source); err != nil {
		return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
	}
	if a.Count < 1 {
		return nil, &RPCError{Code: ErrInvalidParam, Message: "count must be at least 1"}, nil
	}
	if a.Count > MaxSafeForkCount {
		return nil, &RPCError{Code: ErrInvalidParam, Message: fmt.Sprintf("count %d exceeds maximum batch size %d", a.Count, MaxSafeForkCount)}, nil
	}
	if s.cfg.MaxForkCount > 0 && a.Count > s.cfg.MaxForkCount {
		return nil, &RPCError{Code: ErrInvalidParam, Message: fmt.Sprintf("count must be between 1 and %d", s.cfg.MaxForkCount)}, nil
	}
	if err := ValidateOptRef("name_prefix", a.NamePrefix); err != nil {
		return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
	}
	if a.NamePrefix != "" {
		sample := fmt.Sprintf("%s-%d", a.NamePrefix, a.Count)
		if err := ValidateRef("name_prefix", sample); err != nil {
			return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
		}
	}
	if err := ValidateDiskMode(a.DiskMode); err != nil {
		return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
	}
	if err := ValidateIsolation(a.Isolation); err != nil {
		return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
	}
	atomic := true
	if a.Atomic != nil {
		atomic = *a.Atomic
	}
	maxW := s.maxForkWorkers()
	workers := min(DefaultForkWorkers(), maxW)
	if a.Concurrency != nil {
		if *a.Concurrency < 1 || *a.Concurrency > maxW {
			return nil, &RPCError{Code: ErrInvalidParam, Message: fmt.Sprintf("concurrency must be between 1 and %d", maxW)}, nil
		}
		workers = *a.Concurrency
	}
	if workers > a.Count {
		workers = a.Count
	}
	if rpcErr, runErr := s.checkSourceImageAllowed(ctx, a.Source); rpcErr != nil || runErr != nil {
		return nil, rpcErr, runErr
	}
	if err := s.reserveSlots(a.Count); err != nil {
		return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
	}
	pending := a.Count
	defer func() {
		if pending > 0 {
			s.releaseSlots(pending)
		}
	}()

	start := time.Now()
	forkCtx, cancelFork := context.WithCancel(ctx)
	defer cancelFork()

	type item struct {
		idx  int
		info *SandboxInfo
		err  error
	}
	var (
		resMu     sync.Mutex
		collected []item
		firstErr  error
	)
	record := func(idx int, info *SandboxInfo, err error) {
		resMu.Lock()
		collected = append(collected, item{idx: idx, info: info, err: err})
		if err != nil && firstErr == nil {
			firstErr = err
		}
		resMu.Unlock()
		if err != nil && atomic {
			cancelFork()
		}
	}

	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	dispatched := 0
dispatch:
	for i := 0; i < a.Count; i++ {
		if forkCtx.Err() != nil {
			break
		}
		select {
		case <-forkCtx.Done():
			break dispatch
		case sem <- struct{}{}:
		}
		if forkCtx.Err() != nil {
			<-sem
			break
		}
		dispatched++
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			defer func() { <-sem }()
			defer func() {
				if r := recover(); r != nil {
					record(idx, nil, fmt.Errorf("fork worker panic: %v", r))
				}
			}()
			childName := ""
			if a.NamePrefix != "" {
				childName = fmt.Sprintf("%s-%d", a.NamePrefix, idx+1)
			}
			info, err := s.backend.Fork(forkCtx, ForkReq{
				Source:    a.Source,
				Name:      childName,
				RM:        a.RM,
				DiskMode:  a.DiskMode,
				Isolation: a.Isolation,
				Headless:  a.Headless,
			})
			record(idx, info, err)
		}(i)
	}
	wg.Wait()

	slices.SortFunc(collected, func(x, y item) int { return x.idx - y.idx })
	var (
		succeeded []*SandboxInfo
		errs      []string
	)
	for _, r := range collected {
		if r.err != nil {
			errs = append(errs, r.err.Error())
		} else if r.info != nil {
			succeeded = append(succeeded, r.info)
		}
	}
	if dispatched < a.Count && len(errs) == 0 {
		if cerr := ctx.Err(); cerr != nil {
			errs = append(errs, cerr.Error())
		} else {
			errs = append(errs, context.Canceled.Error())
		}
	}

	destroyChildren := func(children []*SandboxInfo) {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		var cwg sync.WaitGroup
		csem := make(chan struct{}, workers)
		for _, child := range children {
			cwg.Add(1)
			csem <- struct{}{}
			go func(cid string) {
				defer cwg.Done()
				defer func() { <-csem }()
				defer func() { _ = recover() }()
				_, _ = s.backend.Destroy(cleanCtx, cid, true)
			}(child.ID)
		}
		cwg.Wait()
	}

	if len(errs) > 0 && atomic {
		destroyChildren(succeeded)
		trigger := errs[0]
		if firstErr != nil {
			trigger = firstErr.Error()
		}
		failedCount := a.Count - len(succeeded)
		return nil, nil, fmt.Errorf("fork_many failed (%d/%d failed, rolled back %d children): %s",
			failedCount, a.Count, len(succeeded), trigger)
	}

	ids := make([]string, 0, len(succeeded))
	var orphans []*SandboxInfo
	for _, child := range succeeded {
		pending--
		if s.commitOwned(child.ID, child.Name) {
			ids = append(ids, child.ID)
		} else {
			orphans = append(orphans, child)
		}
	}
	if len(orphans) > 0 {
		destroyChildren(orphans)
		return nil, nil, errors.New("mcp session closed during fork_many")
	}

	return forkManyRes{
		IDs:        ids,
		Count:      len(ids),
		Failed:     len(errs),
		Errors:     errs,
		DurationMS: time.Since(start).Milliseconds(),
	}, nil, nil
}

type rollbackArgs struct {
	ID        string `json:"id"`
	Snapshot  string `json:"snapshot"`
	DiskMode  string `json:"disk_mode"`
	Isolation string `json:"isolation"`
}

func (s *Server) callRollback(ctx context.Context, raw json.RawMessage) (any, *RPCError, error) {
	var a rollbackArgs
	if err := decodeStrictObject(raw, &a); err != nil {
		return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
	}
	if err := ValidateRef("id", a.ID); err != nil {
		return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
	}
	if err := ValidateRef("snapshot", a.Snapshot); err != nil {
		return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
	}
	if err := ValidateDiskMode(a.DiskMode); err != nil {
		return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
	}
	if err := ValidateIsolation(a.Isolation); err != nil {
		return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
	}
	if rpcErr, runErr := s.checkSourceImageAllowed(ctx, a.Snapshot); rpcErr != nil || runErr != nil {
		return nil, rpcErr, runErr
	}

	alreadyOwned := s.isOwnedRef(a.ID)
	pending := 0
	if !alreadyOwned {
		if err := s.reserveSlots(1); err != nil {
			return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
		}
		pending = 1
	}
	defer func() {
		if pending > 0 {
			s.releaseSlots(pending)
		}
	}()

	res, err := s.backend.Rollback(ctx, RollbackReq{
		ID:        a.ID,
		Snapshot:  a.Snapshot,
		DiskMode:  a.DiskMode,
		Isolation: a.Isolation,
	})
	if err != nil {
		return nil, nil, err
	}

	s.mu.Lock()
	if res.PreviousID != "" {
		delete(s.owned, res.PreviousID)
	} else {
		if _, ok := s.owned[a.ID]; ok {
			delete(s.owned, a.ID)
		} else {
			for cid, name := range s.owned {
				if name == a.ID {
					delete(s.owned, cid)
					break
				}
			}
		}
	}
	if pending > 0 {
		s.reserved -= pending
		if s.reserved < 0 {
			s.reserved = 0
		}
		pending = 0
	}
	closed := s.closed
	if !closed {
		s.owned[res.ID] = res.Name
	}
	s.mu.Unlock()

	if closed {
		s.destroyOrphan(res.ID)
		return nil, nil, errors.New("mcp session closed during rollback")
	}
	return res, nil, nil
}

type listArgs struct {
	All *bool `json:"all"`
}

type listRes struct {
	Sandboxes []SandboxInfo  `json:"sandboxes"`
	Snapshots []SnapshotInfo `json:"snapshots"`
}

func (s *Server) callList(ctx context.Context, raw json.RawMessage) (any, *RPCError, error) {
	var a listArgs
	if err := decodeStrictObject(raw, &a); err != nil {
		return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
	}
	all := true
	if a.All != nil {
		all = *a.All
	}
	sandboxes, snapshots, err := s.backend.List(ctx, all)
	if err != nil {
		return nil, nil, err
	}
	if sandboxes == nil {
		sandboxes = []SandboxInfo{}
	}
	if snapshots == nil {
		snapshots = []SnapshotInfo{}
	}
	return listRes{Sandboxes: sandboxes, Snapshots: snapshots}, nil, nil
}

type destroyArgs struct {
	ID    string `json:"id"`
	Force *bool  `json:"force"`
}

type destroyRes struct {
	ID        string `json:"id"`
	Destroyed bool   `json:"destroyed"`
}

func (s *Server) callDestroy(ctx context.Context, raw json.RawMessage) (any, *RPCError, error) {
	var a destroyArgs
	if err := decodeStrictObject(raw, &a); err != nil {
		return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
	}
	if err := ValidateRef("id", a.ID); err != nil {
		return nil, &RPCError{Code: ErrInvalidParam, Message: err.Error()}, nil
	}
	force := true
	if a.Force != nil {
		force = *a.Force
	}
	destroyedID, err := s.backend.Destroy(ctx, a.ID, force)
	if err != nil {
		return nil, nil, err
	}
	if destroyedID != "" {
		if !s.untrackExact(destroyedID) && destroyedID == a.ID {
			s.untrackOwned(a.ID)
		}
	} else {
		s.untrackOwned(a.ID)
		destroyedID = a.ID
	}
	return destroyRes{ID: destroyedID, Destroyed: true}, nil, nil
}

func (s *Server) toolDefs() []Tool {
	cpusProp := map[string]any{"type": "integer", "minimum": 1, "description": "Virtual CPU count."}
	if s.cfg.MaxCPUs > 0 {
		cpusProp["maximum"] = s.cfg.MaxCPUs
	}
	memProp := map[string]any{"type": "integer", "minimum": MinSandboxMemMB, "description": "Guest RAM in MiB."}
	if s.cfg.MaxMemoryMB > 0 {
		memProp["maximum"] = s.cfg.MaxMemoryMB
	}
	countProp := map[string]any{"type": "integer", "minimum": 1, "maximum": MaxSafeForkCount, "description": "Number of isolated forks to launch."}
	if s.cfg.MaxForkCount > 0 {
		countProp["maximum"] = s.cfg.MaxForkCount
	} else if s.cfg.MaxSandboxes > 0 && s.cfg.MaxSandboxes < MaxSafeForkCount {
		countProp["maximum"] = s.cfg.MaxSandboxes
	}
	return []Tool{
		{
			Name:        "sandbox_create",
			Description: "Boot a detached hardware-isolated Kido microVM sandbox from a local image.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"image"},
				"properties": map[string]any{
					"image":     map[string]any{"type": "string", "description": "Local image reference (e.g. linux-alpine:latest or darwin:latest)."},
					"name":      map[string]any{"type": "string", "description": "Optional unique sandbox name."},
					"cpus":      cpusProp,
					"memory_mb": memProp,
					"gpu":       map[string]any{"type": "boolean", "description": "Enable VirtioMetal GPU passthrough."},
					"network":   map[string]any{"type": "string", "description": "Network mode: default, none, or a named vz network."},
					"disk_mode": map[string]any{"type": "string", "enum": []string{"auto", "ephemeral", "persistent"}, "description": "Root disk CoW mode."},
					"isolation": map[string]any{"type": "string", "enum": []string{"standard", "strict"}, "description": "Host isolation profile."},
				},
			},
		},
		{
			Name:        "sandbox_exec",
			Description: "Execute an argv command directly inside a running sandbox (no shell interpolation) with bounded output capture.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"id", "args"},
				"properties": map[string]any{
					"id":               map[string]any{"type": "string", "description": "Sandbox ID or name."},
					"args":             map[string]any{"type": "array", "minItems": 1, "items": map[string]any{"type": "string"}, "description": "Command argv array."},
					"env":              map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Environment entries in KEY=VALUE form."},
					"workdir":          map[string]any{"type": "string", "description": "Absolute working directory inside the guest."},
					"user":             map[string]any{"type": "string", "description": "Guest user name or uid[:gid]."},
					"timeout_ms":       map[string]any{"type": "integer", "minimum": 1, "maximum": s.cfg.MaxExecMS, "description": "Wall-clock execution timeout in milliseconds."},
					"max_output_bytes": map[string]any{"type": "integer", "minimum": 1024, "maximum": s.cfg.MaxOutputBytes, "description": "Max captured bytes per stream (stdout/stderr)."},
				},
			},
		},
		{
			Name:        "sandbox_snapshot",
			Description: "Create a named live copy-on-write memory and disk snapshot from a running sandbox.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"id", "name"},
				"properties": map[string]any{
					"id":   map[string]any{"type": "string", "description": "Running sandbox ID or name."},
					"name": map[string]any{"type": "string", "description": "Unique snapshot name."},
					"stop": map[string]any{"type": "boolean", "description": "Stop the source sandbox after saving the snapshot."},
				},
			},
		},
		{
			Name:        "sandbox_fork",
			Description: "Fork a single isolated microVM sandbox from a snapshot or running sandbox using kido-d fast path when available.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"source"},
				"properties": map[string]any{
					"source":    map[string]any{"type": "string", "description": "Snapshot name or running sandbox ID/name."},
					"name":      map[string]any{"type": "string", "description": "Optional unique name for the forked sandbox."},
					"rm":        map[string]any{"type": "boolean", "description": "Mark forked sandbox ephemeral/auto-remove."},
					"disk_mode": map[string]any{"type": "string", "enum": []string{"auto", "ephemeral", "persistent"}},
					"isolation": map[string]any{"type": "string", "enum": []string{"standard", "strict"}},
					"headless":  map[string]any{"type": "boolean", "description": "Rebind GPU display surfaces to headless offscreen mode."},
				},
			},
		},
		{
			Name:        "sandbox_fork_many",
			Description: "Concurrently fork multiple isolated microVM sandboxes from a snapshot or running sandbox with optional atomic rollback on failure.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"source", "count"},
				"properties": map[string]any{
					"source":      map[string]any{"type": "string", "description": "Snapshot name or running sandbox ID/name."},
					"count":       countProp,
					"name_prefix": map[string]any{"type": "string", "description": "Optional prefix naming children <prefix>-1..<prefix>-N."},
					"rm":          map[string]any{"type": "boolean", "description": "Mark forked sandboxes ephemeral/auto-remove."},
					"disk_mode":   map[string]any{"type": "string", "enum": []string{"auto", "ephemeral", "persistent"}},
					"isolation":   map[string]any{"type": "string", "enum": []string{"standard", "strict"}},
					"headless":    map[string]any{"type": "boolean"},
					"atomic":      map[string]any{"type": "boolean", "default": true, "description": "Destroy already-forked children if any fork in the batch fails."},
					"concurrency": map[string]any{"type": "integer", "minimum": 1, "maximum": s.maxForkWorkers(), "description": "Max concurrent fork workers."},
				},
			},
		},
		{
			Name:        "sandbox_rollback",
			Description: "Rewind a sandbox to a named snapshot by forking a clean replacement first before removing the old sandbox.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"id", "snapshot"},
				"properties": map[string]any{
					"id":        map[string]any{"type": "string", "description": "Sandbox ID or name to rewind."},
					"snapshot":  map[string]any{"type": "string", "description": "Target snapshot name."},
					"disk_mode": map[string]any{"type": "string", "enum": []string{"auto", "ephemeral", "persistent"}},
					"isolation": map[string]any{"type": "string", "enum": []string{"standard", "strict"}},
				},
			},
		},
		{
			Name:        "sandbox_list",
			Description: "List running/stopped Kido sandboxes and saved snapshots.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"all": map[string]any{"type": "boolean", "default": true, "description": "Include stopped and created sandboxes."},
				},
			},
		},
		{
			Name:        "sandbox_destroy",
			Description: "Stop and remove a Kido sandbox.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"id"},
				"properties": map[string]any{
					"id":    map[string]any{"type": "string", "description": "Sandbox ID or name."},
					"force": map[string]any{"type": "boolean", "default": true, "description": "Force-kill a running sandbox immediately."},
				},
			},
		},
	}
}
