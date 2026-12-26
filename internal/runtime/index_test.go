package runtime

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestContainerIndexAllocateScaleAndConcurrency(t *testing.T) {
	home := privateTempDir(t)
	rt, err := New(home)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	const (
		unnamedCount = 500
		namedCount   = 100
		workers      = 16
	)

	start := time.Now()
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		ids   = make(map[string]struct{}, unnamedCount+namedCount)
		names = make(map[string]struct{}, unnamedCount+namedCount)
		errs  []error
	)

	// Fan out 500 unnamed + 100 uniquely named concurrent allocations.
	jobs := make(chan string, unnamedCount+namedCount)
	for range unnamedCount {
		jobs <- ""
	}
	for i := range namedCount {
		jobs <- fmt.Sprintf("burst-ctr-%03d", i)
	}
	close(jobs)

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for reqName := range jobs {
				info, aerr := rt.allocate(reqName, func(i *Info) error {
					i.Image = "alpine:latest"
					i.OS = GuestOSLinux
					i.Arch = GuestArchARM64
					i.Backend = backendKVM
					return nil
				})
				mu.Lock()
				if aerr != nil {
					errs = append(errs, aerr)
				} else {
					if _, dup := ids[info.ID]; dup {
						errs = append(errs, fmt.Errorf("duplicate container ID %s", info.ID))
					}
					if _, dup := names[info.Name]; dup {
						errs = append(errs, fmt.Errorf("duplicate container name %s", info.Name))
					}
					ids[info.ID] = struct{}{}
					names[info.Name] = struct{}{}
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)

	if len(errs) > 0 {
		t.Fatalf("allocate burst encountered %d errors, first: %v", len(errs), errs[0])
	}
	if len(ids) != unnamedCount+namedCount {
		t.Fatalf("unique IDs = %d, want %d", len(ids), unnamedCount+namedCount)
	}
	if rt.containerIndex().Len() != unnamedCount+namedCount {
		t.Fatalf("index Len = %d, want %d", rt.containerIndex().Len(), unnamedCount+namedCount)
	}
	// Global containers/.lock must no longer be created by allocate().
	if _, err := os.Stat(filepath.Join(rt.containersDir(), ".lock")); !os.IsNotExist(err) {
		t.Fatalf("unexpected containers/.lock file present (err=%v)", err)
	}
	// Spot-check O(1) resolution of named containers via the index.
	got, err := rt.Resolve("burst-ctr-099")
	if err != nil || got.Name != "burst-ctr-099" {
		t.Fatalf("Resolve(burst-ctr-099) = (%v, %v)", got, err)
	}
	t.Logf("allocated %d containers concurrently across %d workers in %s", len(ids), workers, elapsed)
}

func TestContainerIndexDuplicateNameRaceAndPendingGuard(t *testing.T) {
	home := privateTempDir(t)
	rt, err := New(home)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	const racers = 32
	var (
		wg        sync.WaitGroup
		succeeded atomic.Int32
		gate      = make(chan struct{})
	)
	for range racers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-gate
			_, aerr := rt.allocate("unique-race-name", func(i *Info) error {
				// Simulate slight delay between Reserve() and container.json write so
				// racing goroutines test the in-flight pending reservation guard.
				time.Sleep(2 * time.Millisecond)
				i.Image = "alpine:latest"
				return nil
			})
			if aerr == nil {
				succeeded.Add(1)
			}
		}()
	}
	close(gate)
	wg.Wait()

	if got := succeeded.Load(); got != 1 {
		t.Fatalf("duplicate-name race succeeded %d times, want exactly 1", got)
	}
	if rt.containerIndex().Len() != 1 {
		t.Fatalf("index Len = %d, want 1", rt.containerIndex().Len())
	}
}

func TestContainerIndexStaleReconciliationAndLifecycle(t *testing.T) {
	ctx := context.Background()
	home := privateTempDir(t)
	rt, err := New(home)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	info, err := rt.allocate("reusable-vm", func(i *Info) error {
		i.Image = "alpine:latest"
		i.OS = GuestOSLinux
		i.Arch = GuestArchARM64
		return nil
	})
	if err != nil {
		t.Fatalf("initial allocate: %v", err)
	}

	// Duplicate allocation while live on disk must fail.
	if _, err := rt.allocate("reusable-vm", func(i *Info) error { return nil }); err == nil {
		t.Fatal("expected duplicate name error while container exists")
	}

	// Simulate an external process deleting the container directory on disk without updating rt's index.
	if err := os.RemoveAll(rt.dir(info.ID)); err != nil {
		t.Fatal(err)
	}

	// Allocating the same name again must reconcile the single stale entry in O(1) and succeed.
	info2, err := rt.allocate("reusable-vm", func(i *Info) error {
		i.Image = "alpine:latest"
		i.OS = GuestOSLinux
		i.Arch = GuestArchARM64
		return nil
	})
	if err != nil {
		t.Fatalf("re-allocate after external delete failed: %v", err)
	}
	if info2.ID == info.ID {
		t.Fatal("expected fresh container ID after external delete")
	}

	// Rename keeps the in-memory index in sync.
	if err := rt.Rename("reusable-vm", "renamed-vm"); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	if _, taken, err := rt.containerIndex().CheckNameAvailable("reusable-vm"); err != nil || taken {
		t.Fatalf("old name should be available after Rename (taken=%v err=%v)", taken, err)
	}
	got, err := rt.Resolve("renamed-vm")
	if err != nil || got.ID != info2.ID {
		t.Fatalf("Resolve(renamed-vm) = (%v, %v), want %s", got, err, info2.ID)
	}

	// Remove deletes the container from the index.
	if err := rt.Remove(ctx, "renamed-vm", true); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if rt.containerIndex().Len() != 0 {
		t.Fatalf("index Len after Remove = %d, want 0", rt.containerIndex().Len())
	}

	// Refresh prunes externally deleted entries while preserving in-flight pending reservations.
	idx := rt.containerIndex()
	pendingID, pendingName, err := idx.Reserve("in-flight-vm")
	if err != nil {
		t.Fatalf("Reserve: %v", err)
	}
	if err := idx.Refresh(); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if gotID, ok, err := idx.LookupName(pendingName); err != nil || !ok || gotID != pendingID {
		t.Fatalf("Refresh evicted pending reservation: id=%q ok=%v err=%v", gotID, ok, err)
	}

	// ReassignID preserves the name reservation while replacing the container ID.
	newID, err := idx.ReassignID(pendingID)
	if err != nil || newID == pendingID {
		t.Fatalf("ReassignID = (%q, %v), want distinct ID", newID, err)
	}
	if gotID, ok, err := idx.LookupName(pendingName); err != nil || !ok || gotID != newID {
		t.Fatalf("LookupName after ReassignID = (%q, %v, %v), want %s", gotID, ok, err, newID)
	}
	idx.Delete(newID)
}

func TestContainerIndexNonQuadraticUnnamedScaling(t *testing.T) {
	// Verify that allocating containers with auto-generated names in a populated runtime
	// performs zero full-directory scans per allocate() call.
	home := privateTempDir(t)
	rt, err := New(home)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	allocateBatch := func(n int) time.Duration {
		start := time.Now()
		for range n {
			if _, err := rt.allocate("", func(i *Info) error {
				i.Image = "alpine:latest"
				return nil
			}); err != nil {
				t.Fatalf("allocate: %v", err)
			}
		}
		return time.Since(start)
	}

	first100 := allocateBatch(100)
	// Populate 400 more containers, then time the final 100.
	_ = allocateBatch(400)
	last100 := allocateBatch(100)

	if rt.containerIndex().Len() != 600 {
		t.Fatalf("index Len = %d, want 600", rt.containerIndex().Len())
	}
	// Under O(N^2), last100 (at N=500..600) would be ~10x slower than first100 (at N=0..100).
	// Allow generous 5x jitter margin for macOS APFS/CI scheduling noise.
	if last100 > first100*5+50*time.Millisecond {
		t.Fatalf("possible quadratic degradation: first100=%s last100=%s", first100, last100)
	}
	t.Logf("scaling check: first100=%s last100=%s (total 600 containers)", first100, last100)
}
