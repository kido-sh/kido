// Copyright (c) 2026 The kido authors
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"context"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/kido-sh/kido/internal/engine"
)

func resetPortLeasesForTest(t *testing.T, capLimit int) {
	t.Helper()
	portLeaseMu.Lock()
	origCap := portLeaseCap
	clear(portLeases)
	portLeaseNextPrune = time.Time{}
	portLeaseCap = capLimit
	portLeaseMu.Unlock()
	t.Cleanup(func() {
		portLeaseMu.Lock()
		clear(portLeases)
		portLeaseNextPrune = time.Time{}
		portLeaseCap = origCap
		portLeaseMu.Unlock()
	})
}

func TestPortLeaseExceeds4096KeepsAllActiveLeases(t *testing.T) {
	resetPortLeasesForTest(t, portLeaseMax)
	base := time.Now()
	const count = 5000

	for i := range count {
		port := 10000 + i
		if !reservePortLease("tcp", port, base.Add(time.Duration(i)*time.Microsecond)) {
			t.Fatalf("lease %d (port %d) unexpectedly rejected", i, port)
		}
	}

	// Verify brand-new AND earlier active leases are still protected (no clear() drop at 4096).
	checkNow := base.Add(time.Second)
	for _, port := range []int{10000, 10000 + 4095, 10000 + 4096, 10000 + count - 1} {
		if reservePortLease("tcp", port, checkNow) {
			t.Fatalf("active port %d was dropped after exceeding 4096 leases", port)
		}
	}

	// After TTL, leases expire and can be re-reserved cleanly.
	afterTTL := base.Add(portLeaseTTL + time.Second)
	if !reservePortLease("tcp", 10000, afterTTL) {
		t.Fatal("expired port 10000 was not reusable after TTL")
	}
}

func TestPortLeasePrunesExpiredBeforeEvictingOldest(t *testing.T) {
	const testCap = 128
	resetPortLeasesForTest(t, testCap)
	t0 := time.Now()

	// Insert 64 leases at t0 (will expire by t0 + 6s) and 64 leases at t0 + 3s (active at t0 + 6s).
	for i := range 64 {
		if !reservePortLease("tcp", 20000+i, t0) {
			t.Fatalf("initial old lease %d rejected", i)
		}
	}
	for i := range 64 {
		if !reservePortLease("tcp", 21000+i, t0.Add(3*time.Second)) {
			t.Fatalf("initial newer lease %d rejected", i)
		}
	}

	// At t0 + 6s, inserting a 129th lease must prune the 64 expired ones and preserve ALL 64 active ones.
	tPrune := t0.Add(6 * time.Second)
	if !reservePortLease("tcp", 22000, tPrune) {
		t.Fatal("129th lease rejected")
	}
	for i := range 64 {
		if reservePortLease("tcp", 21000+i, tPrune) {
			t.Fatalf("active lease 21000+%d was wrongly evicted while expired entries existed", i)
		}
	}
	portLeaseMu.Lock()
	gotLen := len(portLeases)
	portLeaseMu.Unlock()
	if gotLen != 65 {
		t.Fatalf("len(portLeases) = %d after pruning expired, want 65", gotLen)
	}

	// Now fill to testCap with strictly increasing timestamps and overflow by 1.
	// Only the oldest unexpired leases may be evicted; recent leases must remain intact.
	resetPortLeasesForTest(t, testCap)
	for i := range testCap {
		ts := t0.Add(time.Duration(i) * time.Millisecond)
		if !reservePortLease("tcp", 30000+i, ts) {
			t.Fatalf("fill lease %d rejected", i)
		}
	}
	overflowAt := t0.Add(time.Duration(testCap) * time.Millisecond)
	if !reservePortLease("tcp", 30000+testCap, overflowAt) {
		t.Fatal("overflow lease rejected")
	}

	// Oldest entry (30000) was evicted; brand-new and recent entries remain locked.
	portLeaseMu.Lock()
	_, oldestStillPresent := portLeases[portLeaseKey{proto: "tcp", port: 30000}]
	_, newestStillPresent := portLeases[portLeaseKey{proto: "tcp", port: 30000 + testCap}]
	_, recentStillPresent := portLeases[portLeaseKey{proto: "tcp", port: 30000 + testCap - 1}]
	afterLen := len(portLeases)
	portLeaseMu.Unlock()
	if oldestStillPresent {
		t.Fatal("oldest lease 30000 was not evicted on cap overflow")
	}
	if !newestStillPresent || !recentStillPresent {
		t.Fatalf("recent leases dropped on overflow: newest=%v recent=%v", newestStillPresent, recentStillPresent)
	}
	if afterLen >= testCap {
		t.Fatalf("expected cap eviction to shrink map below %d (plus new entry), got %d", testCap, afterLen)
	}

	// forcePortLease also obeys oldest-only eviction without clearing recent leases.
	forcePortLease("udp", 40000, overflowAt.Add(time.Millisecond))
	portLeaseMu.Lock()
	_, forcedPresent := portLeases[portLeaseKey{proto: "udp", port: 40000}]
	_, recentAfterForce := portLeases[portLeaseKey{proto: "tcp", port: 30000 + testCap}]
	portLeaseMu.Unlock()
	if !forcedPresent || !recentAfterForce {
		t.Fatalf("forcePortLease dropped leases: forced=%v recent=%v", forcedPresent, recentAfterForce)
	}
}

func TestPrepareMemoryUncappedAndOverflowSafe(t *testing.T) {
	home := t.TempDir()
	seedTestImage(t, home)
	ctx := context.Background()

	// Use KVM/HVF/QEMU with nonexistent disk creation or QEMUErr so prepare validates MemoryMB
	// cleanly without requiring external QEMU binaries.
	r := &Runtime{Home: home, Backend: backendQEMU, QEMUErr: context.Canceled}

	for _, badMem := range []int{-1, 1, 255} {
		if _, err := r.prepare(ctx, engine.CreateOptions{Image: "darwin", MemoryMB: badMem}); err == nil || !strings.Contains(err.Error(), "at least 256 MB") {
			t.Fatalf("MemoryMB=%d: got %v, want min-bound error", badMem, err)
		}
	}
	if _, err := r.prepare(ctx, engine.CreateOptions{Image: "darwin", MemoryMB: math.MaxInt}); err == nil || !strings.Contains(err.Error(), "exceeds byte-size range") {
		t.Fatalf("MemoryMB=MaxInt: got %v, want overflow error", err)
	}

	// > 64 GiB (e.g. 128 GiB, 512 GiB) must pass memory validation (stops only at QEMUErr).
	for _, bigMem := range []int{65537, 131072, 524288} {
		_, err := r.prepare(ctx, engine.CreateOptions{Image: "darwin", MemoryMB: bigMem})
		if err != context.Canceled {
			t.Fatalf("MemoryMB=%d: unexpectedly rejected before backend step: %v", bigMem, err)
		}
	}
}
