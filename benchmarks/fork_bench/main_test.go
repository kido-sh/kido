// Copyright (c) 2026 The kido authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestComputeStatsPercentiles(t *testing.T) {
	samples := make([]time.Duration, 100)
	for i := range 100 {
		samples[i] = time.Duration(i+1) * time.Millisecond
	}
	st := computeStats(samples)
	if st.Count != 100 {
		t.Fatalf("Count = %d, want 100", st.Count)
	}
	if st.MinMs != 1 || st.P50Ms != 50 || st.P95Ms != 95 || st.P99Ms != 99 || st.MaxMs != 100 {
		t.Fatalf("unexpected percentiles: %+v", st)
	}
	if st.MeanMs != 50.5 {
		t.Fatalf("MeanMs = %.3f, want 50.5", st.MeanMs)
	}
}

func TestParseModesValidation(t *testing.T) {
	modes, err := parseModes("no-daemon, daemon-cli, daemon-direct, no-daemon")
	if err != nil {
		t.Fatalf("parseModes valid: %v", err)
	}
	if len(modes) != 3 || modes[0] != "no-daemon" || modes[1] != "daemon-cli" || modes[2] != "daemon-direct" {
		t.Fatalf("unexpected modes: %v", modes)
	}
	if _, err := parseModes("invalid-mode"); err == nil {
		t.Fatal("expected error for unknown mode")
	}
	if _, err := parseModes(" , "); err == nil {
		t.Fatal("expected error for empty mode list")
	}
}

func TestAuditEvaluatorsPassAndFail(t *testing.T) {
	snapHost := make([]byte, 32)
	snapAgent := make([]byte, 32)
	snapHost[0] = 0xaa
	snapAgent[0] = 0xbb

	results := make([]forkAuditData, 10)
	for i := range 10 {
		results[i] = forkAuditData{
			id:          fmt.Sprintf("00000000000%d", i),
			randHex:     strings.Repeat(fmt.Sprintf("%02x", i+1), 32),
			hostKeyHex:  strings.Repeat(fmt.Sprintf("%02x", i+0x10), 32),
			agentHex:    strings.Repeat(fmt.Sprintf("%02x", i+0x20), 32),
			oldRejected: true,
			newAccepted: true,
			mac:         fmt.Sprintf("02:dc:72:00:00:%02x", i+1),
			clockOK:     true,
			monoOK:      true,
		}
	}

	if c := evalCheck1Entropy(results); !c.Passed {
		t.Fatalf("check 1 expected pass: %+v", c)
	}
	if c := evalCheck2Credentials(results, snapHost, snapAgent); !c.Passed {
		t.Fatalf("check 2 expected pass: %+v", c)
	}
	if c := evalCheck3MACAndClock(results, "kvm"); !c.Passed {
		t.Fatalf("check 3 expected pass: %+v", c)
	}

	// Inject entropy collision.
	dup := append([]forkAuditData(nil), results...)
	dup[9].randHex = dup[0].randHex
	if c := evalCheck1Entropy(dup); c.Passed {
		t.Fatal("check 1 must fail on duplicate /dev/random output")
	}

	// Inject old token accepted.
	oldOK := append([]forkAuditData(nil), results...)
	oldOK[3].oldRejected = false
	if c := evalCheck2Credentials(oldOK, snapHost, snapAgent); c.Passed {
		t.Fatal("check 2 must fail when old snapshot credentials are accepted")
	}

	// Inject duplicate MAC.
	dupMAC := append([]forkAuditData(nil), results...)
	dupMAC[4].mac = dupMAC[1].mac
	if c := evalCheck3MACAndClock(dupMAC, "kvm"); c.Passed {
		t.Fatal("check 3 must fail on duplicate MAC address")
	}
}
