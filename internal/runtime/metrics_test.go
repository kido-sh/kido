package runtime

import (
	"bufio"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func startFakeMetricsServer(t *testing.T, reply string) (sockPath string, gotCmd <-chan string) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "kido-met-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sockPath = filepath.Join(dir, "control.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix %s: %v", sockPath, err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	cmdCh := make(chan string, 4)
	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				line, _ := bufio.NewReader(c).ReadString('\n')
				cmdCh <- strings.TrimSpace(line)
				if reply != "" {
					_, _ = io.WriteString(c, reply)
				}
			}(conn)
		}
	}()
	return sockPath, cmdCh
}

func TestQueryVMMMetricsDecodesOKFramedPayload(t *testing.T) {
	payload := `OK {"ok":true,"uptime_ns":987654321,"paused_ns":12345678,"paused":false,"vcpus":4,"mem_alloc_bytes":1073741824,"net":{"tx_bytes_public":111,"rx_bytes_public":222,"tx_bytes_internal":333,"rx_bytes_internal":444,"inbound_tx_bytes":555,"inbound_rx_bytes":666,"tx_packets":7,"rx_packets":8,"blocked_conns":9,"dns_refused":10,"active_tcp":11,"active_udp":12},"blk":{"read_bytes":4096,"write_bytes":8192,"cow3_allocated_bytes":65536,"cow3_ram_bytes":16384,"cow3_dirty_blocks":4,"cow3_disk_quota":1048576}}` + "\n"
	sock, cmdCh := startFakeMetricsServer(t, payload)

	m, err := QueryVMMMetrics(sock)
	if err != nil {
		t.Fatalf("QueryVMMMetrics: %v", err)
	}
	select {
	case cmd := <-cmdCh:
		if cmd != "METRICS" {
			t.Fatalf("sent command = %q, want \"METRICS\"", cmd)
		}
	case <-time.After(time.Second):
		t.Fatal("server did not receive METRICS command")
	}

	if !m.OK || m.UptimeNs != 987654321 || m.PausedNs != 12345678 || m.Paused {
		t.Fatalf("unexpected top-level metrics: %+v", m)
	}
	if m.VCPUs != 4 || m.MemAllocBytes != 1073741824 {
		t.Fatalf("unexpected vcpu/mem fields: %+v", m)
	}
	if m.Net.TxBytesPublic != 111 || m.Net.RxBytesPublic != 222 ||
		m.Net.TxBytesInternal != 333 || m.Net.RxBytesInternal != 444 ||
		m.Net.InboundTxBytes != 555 || m.Net.InboundRxBytes != 666 ||
		m.Net.TxPackets != 7 || m.Net.RxPackets != 8 ||
		m.Net.BlockedConns != 9 || m.Net.DNSRefused != 10 ||
		m.Net.ActiveTCP != 11 || m.Net.ActiveUDP != 12 {
		t.Fatalf("unexpected net metrics: %+v", m.Net)
	}
	if m.Blk.ReadBytes != 4096 || m.Blk.WriteBytes != 8192 ||
		m.Blk.Cow3AllocatedBytes != 65536 || m.Blk.Cow3RAMBytes != 16384 ||
		m.Blk.Cow3DirtyBlocks != 4 || m.Blk.Cow3DiskQuota != 1048576 {
		t.Fatalf("unexpected blk metrics: %+v", m.Blk)
	}
}

func TestQueryVMMMetricsRawJSONAndErrorPaths(t *testing.T) {
	// Raw JSON without OK prefix is also accepted.
	rawSock, _ := startFakeMetricsServer(t, `{"ok":true,"uptime_ns":42,"paused_ns":10,"paused":true,"vcpus":2,"mem_alloc_bytes":268435456,"net":{},"blk":{}}`+"\n")
	m, err := QueryVMMMetrics(rawSock)
	if err != nil {
		t.Fatalf("QueryVMMMetrics(raw json): %v", err)
	}
	if !m.OK || !m.Paused || m.UptimeNs != 42 || m.PausedNs != 10 || m.VCPUs != 2 {
		t.Fatalf("unexpected raw json metrics: %+v", m)
	}

	// ERR reply returns sanitized error message.
	errSock, _ := startFakeMetricsServer(t, "ERR metrics unavailable\n")
	if _, err := QueryVMMMetrics(errSock); err == nil || !strings.Contains(err.Error(), "metrics unavailable") {
		t.Fatalf("QueryVMMMetrics(ERR) = %v, want error containing 'metrics unavailable'", err)
	}

	// ok=false JSON is rejected.
	falseSock, _ := startFakeMetricsServer(t, `OK {"ok":false}`+"\n")
	if _, err := QueryVMMMetrics(falseSock); err == nil {
		t.Fatal("expected ok=false response to fail")
	}

	// Malformed JSON and empty response are rejected.
	badJSONSock, _ := startFakeMetricsServer(t, "OK {broken\n")
	if _, err := QueryVMMMetrics(badJSONSock); err == nil {
		t.Fatal("expected malformed json response to fail")
	}
	emptySock, _ := startFakeMetricsServer(t, "")
	if _, err := QueryVMMMetrics(emptySock); err == nil {
		t.Fatal("expected empty response to fail")
	}

	// Path validation checks.
	if _, err := QueryVMMMetrics(""); err == nil {
		t.Fatal("expected empty socket path to fail")
	}
	if _, err := QueryVMMMetrics("/tmp/bad\n.sock"); err == nil {
		t.Fatal("expected control character in socket path to fail")
	}
	if _, err := QueryVMMMetrics("/" + strings.Repeat("a", 120)); err == nil {
		t.Fatal("expected overly long unix socket path to fail")
	}
}
