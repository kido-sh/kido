// Copyright (c) 2026 The kido authors
// SPDX-License-Identifier: Apache-2.0

// Package mcp implements a zero-dependency MCP JSON-RPC 2.0 server over stdio
// for creating, executing inside, snapshotting, forking, rolling back, and
// destroying Kido microVM sandboxes.
package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	goruntime "runtime"
	"strconv"
)

const (
	ProtoLatest = "2025-03-26"
	ProtoCompat = "2024-11-05"

	ServerName   = "kido-mcp"
	DefServerVer = "0.8.0"

	MaxLineBytes     = 4 << 20
	DefMaxOutBytes   = 1 << 20
	MaxOutBytesCap   = 4 << 20
	DefMaxSandboxes  = 0 // 0 = unlimited (OSS default)
	DefMaxForkCount  = 0 // 0 = unlimited (OSS default)
	MaxSafeForkCount = 65536
	DefMaxExecMS     = 60000
	MinSandboxMemMB  = 256
	MaxSafeMemMB     = math.MaxInt64 >> 20
	StopWaitSec      = 5

	ErrParse        = -32700
	ErrInvalidReq   = -32600
	ErrMethod       = -32601
	ErrInvalidParam = -32602
	ErrInternal     = -32603

	TruncMarker = "\n[truncated]"
)

// DefaultForkWorkers returns the default concurrent fork worker count scaled from host CPUs.
func DefaultForkWorkers() int {
	return defaultForkWorkers(goruntime.NumCPU())
}

func defaultForkWorkers(ncpu int) int {
	if ncpu < 1 {
		return 8
	}
	return max(8, ncpu)
}

// MaxForkWorkers returns the dynamic per-call concurrency upper bound scaled from host CPUs.
func MaxForkWorkers() int {
	return maxForkWorkers(goruntime.NumCPU())
}

func maxForkWorkers(ncpu int) int {
	if ncpu < 1 {
		return 64
	}
	if ncpu > math.MaxInt/4 {
		return math.MaxInt
	}
	return max(64, ncpu*4)
}

var errFrameTooLarge = errors.New("request exceeds maximum frame size")

// Response is an outbound JSON-RPC 2.0 message.
type Response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// RPCError is a structured JSON-RPC 2.0 error object.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

func (e *RPCError) Error() string {
	return fmt.Sprintf("mcp rpc error %d: %s", e.Code, e.Message)
}

// ServerInfo describes this MCP server during initialization.
type ServerInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// ToolsCap advertises MCP tools capability.
type ToolsCap struct {
	ListChanged bool `json:"listChanged"`
}

// ServerCaps advertises supported MCP capabilities.
type ServerCaps struct {
	Tools *ToolsCap `json:"tools,omitempty"`
}

// InitResult is returned from the MCP initialize method.
type InitResult struct {
	ProtocolVersion string     `json:"protocolVersion"`
	Capabilities    ServerCaps `json:"capabilities"`
	ServerInfo      ServerInfo `json:"serverInfo"`
}

// Tool describes a single MCP tool and its JSON Schema input specification.
type Tool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// ToolsListResult is returned from tools/list.
type ToolsListResult struct {
	Tools []Tool `json:"tools"`
}

// TextContent is an MCP text content block.
type TextContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// ToolCallResult is returned from tools/call.
type ToolCallResult struct {
	Content []TextContent `json:"content"`
	IsError bool          `json:"isError,omitempty"`
}

var nullID = json.RawMessage("null")

func newErrorResp(id json.RawMessage, code int, msg string) *Response {
	if len(bytes.TrimSpace(id)) == 0 {
		id = nullID
	}
	return &Response{
		JSONRPC: "2.0",
		ID:      id,
		Error: &RPCError{
			Code:    code,
			Message: msg,
		},
	}
}

func newResultResp(id json.RawMessage, result any) *Response {
	if len(bytes.TrimSpace(id)) == 0 {
		id = nullID
	}
	return &Response{
		JSONRPC: "2.0",
		ID:      id,
		Result:  result,
	}
}

// validRequestID reports whether raw is a valid MCP JSON-RPC 2.0 request id:
// strictly a JSON string or integer number (never null, fractional, bool, array, or object).
func validRequestID(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return false
	}
	switch trimmed[0] {
	case '"':
		var s string
		return json.Unmarshal(trimmed, &s) == nil
	case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		if bytes.ContainsAny(trimmed, ".eE") {
			return false
		}
		_, err := strconv.ParseInt(string(trimmed), 10, 64)
		return err == nil
	default:
		return false
	}
}

// readBoundedLine reads one newline-delimited frame up to maxBytes.
// When a line exceeds maxBytes, the remainder of that line is drained so
// subsequent frames remain properly aligned, returning errFrameTooLarge unless
// a non-EOF I/O error interrupts draining.
func readBoundedLine(br *bufio.Reader, maxBytes int) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = MaxLineBytes
	}
	var line []byte
	oversized := false
	for {
		frag, err := br.ReadSlice('\n')
		if !oversized {
			if len(line)+len(frag) > maxBytes {
				oversized = true
				line = nil
			} else {
				line = append(line, frag...)
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if oversized {
			if err != nil && !errors.Is(err, io.EOF) {
				return nil, err
			}
			return nil, errFrameTooLarge
		}
		return line, err
	}
}
