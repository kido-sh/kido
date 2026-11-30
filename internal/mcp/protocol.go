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
)

const (
	ProtoLatest = "2025-03-26"
	ProtoCompat = "2024-11-05"

	ServerName   = "kido-mcp"
	DefServerVer = "0.8.0"

	MaxLineBytes    = 4 << 20
	DefMaxOutBytes  = 1 << 20
	MaxOutBytesCap  = 4 << 20
	DefMaxSandboxes = 64
	DefMaxExecMS    = 60000
	MaxForkCount    = 64
	DefForkWorkers  = 8
	MaxForkWorkers  = 16
	StopWaitSec     = 5

	ErrParse        = -32700
	ErrInvalidReq   = -32600
	ErrMethod       = -32601
	ErrInvalidParam = -32602
	ErrInternal     = -32603

	TruncMarker = "\n[truncated]"
)

var errFrameTooLarge = errors.New("request exceeds maximum frame size")

// Request is an inbound JSON-RPC 2.0 message.
type Request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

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
	if len(id) == 0 {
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
	if len(id) == 0 {
		id = nullID
	}
	return &Response{
		JSONRPC: "2.0",
		ID:      id,
		Result:  result,
	}
}

// validID reports whether raw is a valid JSON-RPC 2.0 id (string, number, or null).
func validID(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return true
	}
	switch trimmed[0] {
	case '"':
		var s string
		return json.Unmarshal(trimmed, &s) == nil
	case 'n':
		return bytes.Equal(trimmed, nullID)
	case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		var n json.Number
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		if err := dec.Decode(&n); err != nil {
			return false
		}
		return dec.Decode(&struct{}{}) == io.EOF
	default:
		return false
	}
}

// readBoundedLine reads one newline-delimited frame up to maxBytes.
// When a line exceeds maxBytes, the remainder of that line is drained so
// subsequent frames remain properly aligned, and errFrameTooLarge is returned.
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
			return nil, errFrameTooLarge
		}
		return line, err
	}
}
