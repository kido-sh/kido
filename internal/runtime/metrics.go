package runtime

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

const (
	defaultMetricsControlTimeout = 2 * time.Second
	maxMetricsReplyBytes         = 64 << 10
)

// VMMNetMetrics mirrors the lock-free NetMetrics snapshot returned by kido-vmm's METRICS RPC.
type VMMNetMetrics struct {
	TxBytesPublic   uint64 `json:"tx_bytes_public"`
	RxBytesPublic   uint64 `json:"rx_bytes_public"`
	TxBytesInternal uint64 `json:"tx_bytes_internal"`
	RxBytesInternal uint64 `json:"rx_bytes_internal"`
	InboundTxBytes  uint64 `json:"inbound_tx_bytes"`
	InboundRxBytes  uint64 `json:"inbound_rx_bytes"`
	TxPackets       uint64 `json:"tx_packets"`
	RxPackets       uint64 `json:"rx_packets"`
	BlockedConns    uint64 `json:"blocked_conns"`
	DNSRefused      uint64 `json:"dns_refused"`
	ActiveTCP       uint64 `json:"active_tcp"`
	ActiveUDP       uint64 `json:"active_udp"`
}

// VMMBlkMetrics mirrors the lock-free VirtioBlk/KIDOCOW3 telemetry returned by METRICS.
type VMMBlkMetrics struct {
	ReadBytes          uint64 `json:"read_bytes"`
	WriteBytes         uint64 `json:"write_bytes"`
	Cow3AllocatedBytes uint64 `json:"cow3_allocated_bytes"`
	Cow3RAMBytes       uint64 `json:"cow3_ram_bytes"`
	Cow3DirtyBlocks    uint64 `json:"cow3_dirty_blocks"`
	Cow3DiskQuota      uint64 `json:"cow3_disk_quota"`
}

// VMMMetrics is the point-in-time telemetry snapshot returned by kido-vmm over control.sock.
type VMMMetrics struct {
	OK            bool          `json:"ok"`
	UptimeNs      uint64        `json:"uptime_ns"`
	PausedNs      uint64        `json:"paused_ns"`
	Paused        bool          `json:"paused"`
	VCPUs         uint32        `json:"vcpus"`
	MemAllocBytes uint64        `json:"mem_alloc_bytes"`
	Net           VMMNetMetrics `json:"net"`
	Blk           VMMBlkMetrics `json:"blk"`
}

// QueryVMMMetrics queries a running kido-vmm control.sock using the lock-free METRICS RPC.
func QueryVMMMetrics(controlSock string) (*VMMMetrics, error) {
	return QueryVMMMetricsWithTimeout(controlSock, defaultMetricsControlTimeout)
}

// QueryVMMMetricsWithTimeout queries controlSock with a caller-specified deadline.
func QueryVMMMetricsWithTimeout(controlSock string, timeout time.Duration) (*VMMMetrics, error) {
	if strings.TrimSpace(controlSock) == "" {
		return nil, errors.New("control socket path must not be empty")
	}
	if hasASCIIControl(controlSock) {
		return nil, errors.New("control socket path contains invalid control character")
	}
	if len(controlSock) >= 104 {
		return nil, fmt.Errorf("control socket path %s is too long for a unix socket", controlSock)
	}
	if timeout <= 0 {
		timeout = defaultMetricsControlTimeout
	}
	conn, err := net.DialTimeout("unix", controlSock, timeout)
	if err != nil {
		return nil, fmt.Errorf("dial vmm control socket: %w", err)
	}
	defer conn.Close()

	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}
	if _, err := io.WriteString(conn, "METRICS\n"); err != nil {
		return nil, fmt.Errorf("vmm control write METRICS: %w", err)
	}
	line, err := bufio.NewReader(io.LimitReader(conn, maxMetricsReplyBytes)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("vmm control read METRICS: %w", err)
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return nil, errors.New("vmm control METRICS: empty response")
	}
	if msg, ok := strings.CutPrefix(line, "ERR "); ok {
		return nil, errors.New(Sanitize(msg))
	}
	if body, ok := strings.CutPrefix(line, "OK "); ok {
		line = strings.TrimSpace(body)
	}
	var m VMMMetrics
	if err := json.Unmarshal([]byte(line), &m); err != nil {
		return nil, fmt.Errorf("decode vmm METRICS json: %w", err)
	}
	if !m.OK {
		return nil, errors.New("vmm control METRICS returned ok=false")
	}
	return &m, nil
}

// QueryContainerMetrics queries live lock-free VMM metrics from container id's control.sock.
func (r *Runtime) QueryContainerMetrics(id string) (*VMMMetrics, error) {
	return QueryVMMMetrics(r.file(id, "control.sock"))
}
