package runtime

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash/crc32"
	"net"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kido-sh/kido/internal/proto"
	"golang.org/x/sys/unix"
)

func makeSnapshotStateBytesWithArch(archID uint32, ramSize uint64, numCPUs uint32) []byte {
	payload := make([]byte, 64)
	binary.LittleEndian.PutUint32(payload[0:4], archID)
	if archID == snapshotArchX86_64 {
		payload[4] = snapshotIrqChipAPIC
		binary.LittleEndian.PutUint32(payload[5:9], 4096)
		binary.LittleEndian.PutUint32(payload[9:13], 46)
		binary.LittleEndian.PutUint64(payload[13:21], 0xe000_0000)
		binary.LittleEndian.PutUint64(payload[21:29], 0x0100_0000)
		binary.LittleEndian.PutUint64(payload[29:37], snapshotX86RAMBase)
	} else {
		payload[4] = 3 // GICv3
		binary.LittleEndian.PutUint32(payload[5:9], 4096)
		binary.LittleEndian.PutUint32(payload[9:13], 40)
		binary.LittleEndian.PutUint64(payload[13:21], 0x40_1000_0000)
		binary.LittleEndian.PutUint64(payload[21:29], 0x1000_0000)
		binary.LittleEndian.PutUint64(payload[29:37], snapshotRAMBase)
	}
	binary.LittleEndian.PutUint64(payload[37:45], ramSize)
	binary.LittleEndian.PutUint64(payload[45:53], 4)
	binary.LittleEndian.PutUint32(payload[53:57], numCPUs)

	crc := crc32.Checksum(payload, castagnoliTable)
	out := make([]byte, snapshotStateHeaderSize+len(payload))
	copy(out[0:8], snapshotStateMagic)
	binary.LittleEndian.PutUint32(out[8:12], snapshotStateVersion)
	binary.LittleEndian.PutUint32(out[12:16], uint32(len(payload)))
	binary.LittleEndian.PutUint32(out[16:20], crc)
	copy(out[snapshotStateHeaderSize:], payload)
	return out
}

func hostTestSlotIrqChip() string {
	if goruntime.GOARCH == GuestArchAMD64 {
		return "apic"
	}
	return "v3"
}

func makeValidSnapshotStateBytes(ramSize uint64, numCPUs uint32) []byte {
	archID, err := expectedHostSnapshotArch(goruntime.GOOS, goruntime.GOARCH)
	if err != nil {
		archID = snapshotArchAArch64
	}
	return makeSnapshotStateBytesWithArch(archID, ramSize, numCPUs)
}

func makeHotSetBytes(extents [][2]uint64) []byte {
	payload := make([]byte, len(extents)*16)
	for i, e := range extents {
		binary.LittleEndian.PutUint64(payload[i*16:i*16+8], e[0])
		binary.LittleEndian.PutUint64(payload[i*16+8:i*16+16], e[1])
	}
	crc := crc32.Checksum(payload, castagnoliTable)
	out := make([]byte, hotsetHeaderSize+len(payload))
	copy(out[0:8], hotsetMagic)
	binary.LittleEndian.PutUint32(out[8:12], hotsetVersion)
	binary.LittleEndian.PutUint32(out[12:16], uint32(len(extents)))
	binary.LittleEndian.PutUint32(out[16:20], crc)
	copy(out[hotsetHeaderSize:], payload)
	return out
}

func createTestSnapDir(t *testing.T, ramSize uint64, cpus uint32, hotExtents [][2]uint64) string {
	t.Helper()
	dir := t.TempDir()
	stateBytes := makeValidSnapshotStateBytes(ramSize, cpus)
	if err := os.WriteFile(filepath.Join(dir, "state.bin"), stateBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	ramFile, err := os.OpenFile(filepath.Join(dir, "ram.bin"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := ramFile.Truncate(int64(ramSize)); err != nil {
		ramFile.Close()
		t.Fatal(err)
	}
	if _, err := ramFile.WriteAt([]byte("SNAP_RAM_HDR"), 0); err != nil {
		ramFile.Close()
		t.Fatal(err)
	}
	ramFile.Close()

	if len(hotExtents) > 0 {
		if err := os.WriteFile(filepath.Join(dir, "hotset.bin"), makeHotSetBytes(hotExtents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestSnapshotPoolCacheValidationAndAdversarial(t *testing.T) {
	const ramSize = 64 << 20
	snapDir := createTestSnapDir(t, ramSize, 2, [][2]uint64{{0x1000, 0x4000}, {0x10000, 0x2000}})

	armState := makeSnapshotStateBytesWithArch(snapshotArchAArch64, ramSize, 2)
	if _, err := validateSnapshotStateHeaderAndMetaForHost(armState, "linux", GuestArchARM64); err != nil {
		t.Fatalf("validate arm64 state on linux/arm64: %v", err)
	}
	if _, err := validateSnapshotStateHeaderAndMetaForHost(armState, "linux", GuestArchAMD64); err == nil {
		t.Fatal("expected arm64 state (arch=1) to fail on linux/amd64 host")
	}
	if _, err := validateSnapshotStateHeaderAndMetaForHost(armState, "darwin", GuestArchARM64); err == nil {
		t.Fatal("expected arm64 KVM state (arch=1) to fail on darwin/arm64 host")
	}

	hvfState := makeSnapshotStateBytesWithArch(snapshotArchHVFAArch64, ramSize, 2)
	if _, err := validateSnapshotStateHeaderAndMetaForHost(hvfState, "darwin", GuestArchARM64); err != nil {
		t.Fatalf("validate HVF state on darwin/arm64: %v", err)
	}
	if _, err := validateSnapshotStateHeaderAndMetaForHost(hvfState, "linux", GuestArchAMD64); err == nil {
		t.Fatal("expected HVF state (arch=2) to fail on linux/amd64 host")
	}
	if _, err := validateSnapshotStateHeaderAndMetaForHost(hvfState, "linux", GuestArchARM64); err == nil {
		t.Fatal("expected HVF state (arch=2) to fail on linux/arm64 host")
	}
	if _, err := validateSnapshotStateHeaderAndMetaForHost(hvfState, "darwin", GuestArchAMD64); err == nil {
		t.Fatal("expected HVF state (arch=2) to fail on darwin/amd64 host")
	}

	x86Payload := make([]byte, 64)
	binary.LittleEndian.PutUint32(x86Payload[0:4], snapshotArchX86_64)
	x86Payload[4] = snapshotIrqChipAPIC
	binary.LittleEndian.PutUint32(x86Payload[5:9], 4096)
	binary.LittleEndian.PutUint32(x86Payload[9:13], 46)
	binary.LittleEndian.PutUint64(x86Payload[13:21], 0xe000_0000)
	binary.LittleEndian.PutUint64(x86Payload[21:29], 0x0100_0000)
	binary.LittleEndian.PutUint64(x86Payload[29:37], snapshotX86RAMBase)
	binary.LittleEndian.PutUint64(x86Payload[37:45], ramSize)
	binary.LittleEndian.PutUint64(x86Payload[45:53], 4)
	binary.LittleEndian.PutUint32(x86Payload[53:57], 2)
	buildStateVer := func(p []byte, ver uint32) []byte {
		out := make([]byte, snapshotStateHeaderSize+len(p))
		copy(out[0:8], snapshotStateMagic)
		binary.LittleEndian.PutUint32(out[8:12], ver)
		binary.LittleEndian.PutUint32(out[12:16], uint32(len(p)))
		binary.LittleEndian.PutUint32(out[16:20], crc32.Checksum(p, castagnoliTable))
		copy(out[snapshotStateHeaderSize:], p)
		return out
	}
	buildState := func(p []byte) []byte {
		return buildStateVer(p, snapshotStateVersion)
	}
	x86State := buildState(x86Payload)
	meta, err := validateSnapshotStateHeaderAndMetaForHost(x86State, "linux", GuestArchAMD64)
	if err != nil {
		t.Fatalf("validate x86_64 state on linux/amd64: %v", err)
	}
	if meta.gicVersion != "apic" || meta.ipaBits != 46 || meta.numCPUs != 2 {
		t.Fatalf("unexpected x86_64 meta: %+v", meta)
	}
	// x86_64 PCI MSI-X snapshots emit KIDOSNP1 v2 and must validate on linux/amd64 while
	// non-x86_64 arches and unsupported versions (>2) must fail closed.
	x86StateV2 := buildStateVer(x86Payload, snapshotStateVersionX86MSIX)
	metaV2, err := validateSnapshotStateHeaderAndMetaForHost(x86StateV2, "linux", GuestArchAMD64)
	if err != nil {
		t.Fatalf("validate x86_64 v2 MSI-X state on linux/amd64: %v", err)
	}
	if metaV2.gicVersion != "apic" || metaV2.ipaBits != 46 || metaV2.numCPUs != 2 {
		t.Fatalf("unexpected x86_64 v2 meta: %+v", metaV2)
	}
	if _, err := validateSnapshotStateHeaderAndMetaForHost(buildStateVer(x86Payload, 3), "linux", GuestArchAMD64); err == nil {
		t.Fatal("expected unsupported snapshot version 3 to fail closed")
	}
	armPayloadV2 := make([]byte, len(armState)-snapshotStateHeaderSize)
	copy(armPayloadV2, armState[snapshotStateHeaderSize:])
	if _, err := validateSnapshotStateHeaderAndMetaForHost(buildStateVer(armPayloadV2, snapshotStateVersionX86MSIX), "linux", GuestArchARM64); err == nil {
		t.Fatal("expected arm64 snapshot with version 2 to fail closed")
	}
	hvfPayloadV2 := make([]byte, len(hvfState)-snapshotStateHeaderSize)
	copy(hvfPayloadV2, hvfState[snapshotStateHeaderSize:])
	if _, err := validateSnapshotStateHeaderAndMetaForHost(buildStateVer(hvfPayloadV2, snapshotStateVersionX86MSIX), "darwin", GuestArchARM64); err == nil {
		t.Fatal("expected HVF arm64 snapshot with version 2 to fail closed")
	}
	if _, err := validateSnapshotStateHeaderAndMetaForHost(x86State, "linux", GuestArchARM64); err == nil {
		t.Fatal("expected x86_64 state (arch=3) to fail on linux/arm64 host")
	}
	if _, err := validateSnapshotStateHeaderAndMetaForHost(x86State, "darwin", GuestArchARM64); err == nil {
		t.Fatal("expected x86_64 state (arch=3) to fail on darwin/arm64 host")
	}
	if _, err := validateSnapshotStateHeaderAndMetaForHost(x86State, "linux", "riscv64"); err == nil {
		t.Fatal("expected unsupported host arch to fail closed")
	}
	badBase := append([]byte(nil), x86Payload...)
	binary.LittleEndian.PutUint64(badBase[29:37], snapshotRAMBase)
	if _, err := validateSnapshotStateHeaderAndMetaForHost(buildState(badBase), "linux", GuestArchAMD64); err == nil {
		t.Fatal("expected x86_64 state with non-zero ram_base to fail")
	}

	if err := checkSnapshotPlatformForHost(backendKVM, GuestArchAMD64, "linux", GuestArchAMD64); err != nil {
		t.Fatalf("checkSnapshotPlatformForHost(kvm, amd64 on linux/amd64): %v", err)
	}
	if err := checkSnapshotPlatformForHost(backendKVM, GuestArchAMD64, "linux", GuestArchARM64); err == nil {
		t.Fatal("expected cross-arch amd64 snapshot on linux/arm64 to fail")
	}
	if err := checkSnapshotPlatformForHost(backendKVM, GuestArchARM64, "linux", GuestArchAMD64); err == nil {
		t.Fatal("expected cross-arch arm64 snapshot on linux/amd64 to fail")
	}
	if err := checkSnapshotPlatformForHost(backendVZ, GuestArchAMD64, "darwin", GuestArchARM64); err == nil {
		t.Fatal("expected amd64 snapshot on vz darwin/arm64 to fail")
	}
	if err := checkSnapshotPlatformForHost(backendHVF, GuestArchAMD64, "darwin", GuestArchARM64); err == nil {
		t.Fatal("expected amd64 snapshot on hvf darwin/arm64 to fail")
	}
	if err := checkSnapshotPlatformForHost(backendHVF, GuestArchARM64, "linux", GuestArchARM64); err == nil {
		t.Fatal("expected hvf snapshot on linux/arm64 to fail")
	}
	if err := checkGuestPlatformForHost(backendHVF, GuestOSLinux, GuestArchARM64, GuestArchARM64); err != nil {
		t.Fatalf("checkGuestPlatformForHost(hvf, linux/arm64): %v", err)
	}
	if err := checkGuestPlatformForHost(backendHVF, GuestOSLinux, GuestArchAMD64, GuestArchARM64); err == nil {
		t.Fatal("expected linux/amd64 guest on hvf to fail")
	}
	if err := checkGuestPlatformForHost(backendHVF, GuestOSDarwin, GuestArchARM64, GuestArchARM64); err == nil {
		t.Fatal("expected darwin/arm64 guest on hvf to fail")
	}

	cache := NewSnapshotPoolCache(4)
	defer cache.Close()

	// Miss then Hit.
	c1, hit1, err := cache.GetOrLoad(snapDir)
	if err != nil || hit1 {
		t.Fatalf("first GetOrLoad = (hit=%v, err=%v), want miss + nil", hit1, err)
	}
	if c1.NumCPUs != 2 || c1.RAMSize != ramSize || !c1.HasHotset {
		t.Fatalf("unexpected cached meta: %+v", c1)
	}
	c2, hit2, err := cache.GetOrLoad(snapDir)
	if err != nil || !hit2 || c1 != c2 {
		t.Fatalf("second GetOrLoad = (hit=%v, err=%v), want hit", hit2, err)
	}
	cnt, hits, misses := cache.Stats()
	if cnt != 1 || hits != 1 || misses != 1 {
		t.Fatalf("stats = (%d,%d,%d), want (1,1,1)", cnt, hits, misses)
	}

	// OpenClaimFDs yields independent fds starting at offset 0.
	r1, s1, h1, err := c1.OpenClaimFDs()
	if err != nil {
		t.Fatal(err)
	}
	r2, s2, h2, err := c1.OpenClaimFDs()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		for _, fd := range []int{r1, s1, h1, r2, s2, h2} {
			_ = unix.Close(fd)
		}
	}()
	b1, err := readFDAllBounded(s1, 4096)
	if err != nil || len(b1) == 0 {
		t.Fatalf("read s1: len=%d err=%v", len(b1), err)
	}
	b2, err := readFDAllBounded(s2, 4096)
	if err != nil || !bytes.Equal(b1, b2) {
		t.Fatalf("read s2 mismatch (shared offset bug?): len=%d err=%v", len(b2), err)
	}

	// Symlinked snapshot directory must be rejected.
	symDir := filepath.Join(t.TempDir(), "sym-snap")
	if err := os.Symlink(snapDir, symDir); err != nil {
		t.Fatal(err)
	}
	if _, _, err := cache.GetOrLoad(symDir); err == nil {
		t.Fatal("expected symlinked snapshot directory to be rejected")
	}

	// Symlinked state.bin inside snapshot dir must be rejected.
	badSym := t.TempDir()
	_ = os.Symlink(filepath.Join(snapDir, "state.bin"), filepath.Join(badSym, "state.bin"))
	_ = os.WriteFile(filepath.Join(badSym, "ram.bin"), make([]byte, 16), 0o600)
	if _, _, err := cache.GetOrLoad(badSym); err == nil {
		t.Fatal("expected symlinked state.bin to be rejected")
	}

	// Corrupt state.bin CRC rejected.
	corruptDir := createTestSnapDir(t, ramSize, 2, nil)
	raw, _ := os.ReadFile(filepath.Join(corruptDir, "state.bin"))
	raw[len(raw)-1] ^= 0xff
	_ = os.WriteFile(filepath.Join(corruptDir, "state.bin"), raw, 0o600)
	if _, _, err := cache.GetOrLoad(corruptDir); err == nil {
		t.Fatal("expected corrupt state.bin CRC to be rejected")
	}

	// Out-of-range hotset.bin rejected.
	oobHotDir := createTestSnapDir(t, ramSize, 2, [][2]uint64{{ramSize - 0x1000, 0x2000}})
	if _, _, err := cache.GetOrLoad(oobHotDir); err == nil {
		t.Fatal("expected out-of-range hotset.bin to be rejected")
	}

	// Overlapping hotset.bin rejected.
	ovlHotDir := createTestSnapDir(t, ramSize, 2, [][2]uint64{{0x2000, 0x4000}, {0x4000, 0x2000}})
	if _, _, err := cache.GetOrLoad(ovlHotDir); err == nil {
		t.Fatal("expected overlapping hotset.bin to be rejected")
	}

	// Cross-OS snapshot arch_id rejected by cache loader.
	otherArch := uint32(snapshotArchHVFAArch64)
	if goruntime.GOOS == "darwin" {
		otherArch = snapshotArchAArch64
	}
	wrongArchDir := createTestSnapDir(t, ramSize, 2, nil)
	if err := os.WriteFile(filepath.Join(wrongArchDir, "state.bin"), makeSnapshotStateBytesWithArch(otherArch, ramSize, 2), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := cache.GetOrLoad(wrongArchDir); err == nil {
		t.Fatalf("expected cross-OS snapshot arch %d to be rejected on %s", otherArch, goruntime.GOOS)
	}
}

func recvClaimWithFDsForTest(sockFD int) (string, []int, error) {
	buf := make([]byte, 8192)
	oob := make([]byte, unix.CmsgSpace(4*4))
	var payload []byte
	var fds []int
	for {
		n, oobn, _, _, err := unix.Recvmsg(sockFD, buf, oob, 0)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return "", fds, err
		}
		if oobn > 0 {
			msgs, perr := unix.ParseSocketControlMessage(oob[:oobn])
			if perr != nil {
				return "", fds, perr
			}
			for _, m := range msgs {
				rfds, rerr := unix.ParseUnixRights(&m)
				if rerr == nil {
					fds = append(fds, rfds...)
				}
			}
		}
		if n == 0 {
			return string(payload), fds, nil
		}
		payload = append(payload, buf[:n]...)
		if strings.HasSuffix(string(payload), "\nEND\n") {
			return string(payload), fds, nil
		}
	}
}

func TestSlotPoolDaemonPrewarmOneShotRefillAndIdleExit(t *testing.T) {
	const ramSize = 64 << 20
	snapDir := createTestSnapDir(t, ramSize, 2, [][2]uint64{{0x1000, 0x2000}})
	workDir := t.TempDir()
	sockDir, err := os.MkdirTemp("", "kido-d-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "kido-d.sock")

	var nextPID atomic.Int32
	nextPID.Store(40000)
	var eofClosed atomic.Int32
	var claimedCount atomic.Int32
	var claimMu sync.Mutex
	var claimPayloads []string

	mockSpawner := func(_ context.Context, cfg SlotPoolConfig, cpus int) (*WarmSlot, error) {
		pFD, cFD, err := socketpairUnix()
		if err != nil {
			return nil, err
		}
		pid := int(nextPID.Add(1))
		go func(fd int) {
			defer unix.Close(fd)
			payload, fds, rerr := recvClaimWithFDsForTest(fd)
			defer func() {
				for _, f := range fds {
					_ = unix.Close(f)
				}
			}()
			if rerr != nil || payload == "" {
				eofClosed.Add(1)
				return
			}
			if len(fds) != 3 {
				_, _ = unix.Write(fd, []byte("ERR expected 3 fds\n"))
				return
			}
			// Verify every received SCM_RIGHTS fd is readable starting from offset 0!
			var hdr [12]byte
			if n, err := unix.Read(fds[0], hdr[:]); err != nil || n != 12 || string(hdr[:]) != "SNAP_RAM_HDR" {
				_, _ = unix.Write(fd, []byte("ERR bad ram_fd content\n"))
				return
			}
			stBytes, err := readFDAllBounded(fds[1], 4096)
			if err != nil || len(stBytes) < snapshotStateHeaderSize || string(stBytes[0:8]) != snapshotStateMagic {
				_, _ = unix.Write(fd, []byte("ERR bad state_fd content\n"))
				return
			}
			hotBytes, err := readFDAllBounded(fds[2], 4096)
			if err != nil || len(hotBytes) < hotsetHeaderSize || string(hotBytes[0:8]) != hotsetMagic {
				_, _ = unix.Write(fd, []byte("ERR bad hotset_fd content\n"))
				return
			}
			claimMu.Lock()
			claimPayloads = append(claimPayloads, payload)
			claimMu.Unlock()
			claimedCount.Add(1)
			_, _ = unix.Write(fd, []byte("CLAIMED ok\n"))
		}(cFD)

		return &WarmSlot{
			PID:       pid,
			PIDStart:  int64(pid) * 10,
			CPUs:      cpus,
			GIC:       hostTestSlotIrqChip(),
			IPABits:   40,
			PageSize:  4096,
			MaxRAMMiB: cfg.MaxRAMMiB,
			CtrlFD:    pFD,
			CreatedAt: time.Now().UTC(),
		}, nil
	}

	d, err := NewSlotPoolDaemon(SlotPoolConfig{
		SocketPath:  sockPath,
		PoolSize:    2,
		Shapes:      []int{2},
		MaxRAMMiB:   1024,
		IdleTimeout: 0,
		Isolation:   IsolationStrict,
		Spawner:     mockSpawner,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- d.Serve(ctx) }()

	// Wait for daemon socket & pre-warmed pool of 2 slots.
	deadline := time.Now().Add(3 * time.Second)
	for {
		resp, err := SlotDaemonRPC(ctx, sockPath, SlotClaimRPC{Op: "status"})
		if err == nil && resp.Status != nil && resp.Status.WarmSlots[2] == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("daemon did not pre-warm 2 slots in time: err=%v resp=%+v", err, resp)
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Claim 5 forks: every single claim must receive a UNIQUE slot PID (one-shot, NEVER recycled!).
	seenPIDs := make(map[int]bool)
	for i := range 5 {
		resp, err := SlotDaemonRPC(ctx, sockPath, SlotClaimRPC{
			Op:            "claim",
			SnapDir:       snapDir,
			WorkDir:       workDir,
			CPUs:          2,
			DiskMode:      DiskModeEphemeral,
			DiskBase:      "/tmp/base.img",
			DiskRAMBudget: 64 << 20,
			DiskQuota:     512 << 20,
			MAC:           "02:dc:72:00:00:0" + strconv.Itoa(i+1),
			Forwards:      []string{"tcp:127.0.0.1:41000:10.0.2.15:1023"},
			Isolation:     IsolationStrict,
		})
		if err != nil || !resp.OK {
			t.Fatalf("claim %d failed: err=%v resp=%+v", i, err, resp)
		}
		if seenPIDs[resp.PID] {
			t.Fatalf("slot PID %d was illegally recycled!", resp.PID)
		}
		seenPIDs[resp.PID] = true
	}
	if len(seenPIDs) != 5 || claimedCount.Load() != 5 {
		t.Fatalf("unique claims = %d (mock=%d), want 5", len(seenPIDs), claimedCount.Load())
	}

	// Verify async refill replenishes pool back to 2 and snapshot cache recorded 1 miss + 4 hits!
	deadline = time.Now().Add(3 * time.Second)
	for {
		resp, err := SlotDaemonRPC(ctx, sockPath, SlotClaimRPC{Op: "status"})
		if err == nil && resp.Status != nil && resp.Status.WarmSlots[2] == 2 {
			if resp.Status.CacheMisses != 1 || resp.Status.CacheHits != 4 {
				t.Fatalf("cache stats = (misses=%d hits=%d), want (1, 4)", resp.Status.CacheMisses, resp.Status.CacheHits)
			}
			if resp.Status.ClaimsServed != 5 {
				t.Fatalf("claimsServed = %d, want 5", resp.Status.ClaimsServed)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("pool did not asynchronously refill back to 2")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Verify stop RPC cleanly exits daemon, closes unclaimed slots via EOF, and removes socket.
	if _, err := SlotDaemonRPC(ctx, sockPath, SlotClaimRPC{Op: "stop"}); err != nil {
		t.Fatalf("stop RPC: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve returned error on stop: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("daemon did not exit after stop RPC")
	}
	if _, err := os.Lstat(sockPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("daemon socket %s was not cleaned up", sockPath)
	}
	deadline = time.Now().Add(2 * time.Second)
	for eofClosed.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if eofClosed.Load() < 2 {
		t.Fatalf("unclaimed warm slots closed via EOF = %d, want >= 2", eofClosed.Load())
	}

	// Verify idle auto-exit timeout cleanly terminates daemon without needing stop RPC.
	dIdle, err := NewSlotPoolDaemon(SlotPoolConfig{
		SocketPath:  sockPath,
		PoolSize:    1,
		Shapes:      []int{2},
		IdleTimeout: 60 * time.Millisecond,
		Spawner:     mockSpawner,
	})
	if err != nil {
		t.Fatal(err)
	}
	idleDone := make(chan error, 1)
	go func() { idleDone <- dIdle.Serve(context.Background()) }()
	select {
	case err := <-idleDone:
		if err != nil {
			t.Fatalf("idle daemon exited with error: %v", err)
		}
	case <-time.After(2 * time.Second):
		dIdle.Stop()
		t.Fatal("daemon did not auto-exit after IdleTimeout")
	}
}

func TestWaitReadyPipeInstantAndErrors(t *testing.T) {
	ctx := context.Background()
	exited := make(chan struct{})

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_, _ = w.WriteString("READY\n")
		w.Close()
	}()
	start := time.Now()
	if err := waitReadyPipe(ctx, r, exited, time.Second); err != nil {
		t.Fatalf("waitReadyPipe(READY): %v", err)
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("waitReadyPipe took %s (expected instant wakeup)", elapsed)
	}

	r2, w2, _ := os.Pipe()
	go func() {
		_, _ = w2.WriteString("ERR failed to map ram\n")
		w2.Close()
	}()
	if err := waitReadyPipe(ctx, r2, exited, time.Second); err == nil || !strings.Contains(err.Error(), "failed to map ram") {
		t.Fatalf("waitReadyPipe(ERR) = %v, want error message", err)
	}

	r3, w3, _ := os.Pipe()
	defer w3.Close()
	closedExit := make(chan struct{})
	close(closedExit)
	if err := waitReadyPipe(ctx, r3, closedExit, time.Second); err == nil {
		t.Fatal("expected error when VM exited before READY")
	}
}

func TestWaitAgentForkUniqueTenConcurrentForks(t *testing.T) {
	origAlive := checkVMAlive
	checkVMAlive = func(pid int, _ int64) bool { return pid == os.Getpid() }
	t.Cleanup(func() { checkVMAlive = origAlive })

	home := privateTempDir(t)
	rt, err := New(home)
	if err != nil {
		t.Fatal(err)
	}

	// Shared base snapshot credentials (copied by all 10 forks before OpForkInit rotates them).
	snapHostPub, snapHostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	snapAgentPub, snapAgentPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	snapDir := filepath.Join(home, "snapshots", "base")
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "key"), snapHostPriv.Seed(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "agent.pub"), snapAgentPub, 0o600); err != nil {
		t.Fatal(err)
	}

	type forkResult struct {
		entropy  string
		token    string
		newHost  string
		newAgent string
		hostname string
		guestMAC string
		err      error
	}

	const N = 10
	results := make([]forkResult, N)
	var wg sync.WaitGroup

	for i := range N {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			id := "00000000000" + strconv.Itoa(idx)
			cDir := rt.dir(id)
			if err := os.MkdirAll(cDir, 0o700); err != nil {
				results[idx].err = err
				return
			}
			info := &Info{
				ID:       id,
				Name:     "fork-" + strconv.Itoa(idx),
				PID:      os.Getpid(),
				PIDStart: procStart(os.Getpid()),
			}
			if err := rt.save(info); err != nil {
				results[idx].err = err
				return
			}

			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				results[idx].err = err
				return
			}
			defer ln.Close()
			port := ln.Addr().(*net.TCPAddr).Port

			// Run mock guest agent verifying OpForkInit and rotating credentials.
			var curMu sync.Mutex
			curHost := snapHostPub
			curIdent := snapAgentPriv
			curBoot := proto.BootSecret(snapHostPriv)
			agentDone := make(chan struct{})
			go func() {
				defer close(agentDone)
				for range 3 {
					conn, aerr := ln.Accept()
					if aerr != nil {
						return
					}
					curMu.Lock()
					hk, idKey, bt := curHost, curIdent, curBoot
					curMu.Unlock()
					br := bufio.NewReader(conn)
					var h proto.Hello
					if err := proto.ReadLine(br, &h); err != nil {
						conn.Close()
						continue
					}
					c, ch, herr := proto.AgentChallenge(idKey, bt, h, conn, br)
					if herr != nil {
						conn.Close()
						continue
					}
					if err := proto.WriteLine(conn, c); err != nil {
						conn.Close()
						continue
					}
					req, rerr := ch.ReadRequest(hk)
					if rerr != nil {
						if errors.Is(rerr, proto.ErrUnauthorized) {
							_ = ch.WriteMessage(proto.FrameResponse, proto.Response{Error: proto.ErrUnauthorized.Error()})
						}
						conn.Close()
						continue
					}
					if req.Op == proto.OpForkInit {
						newAPub, newAPriv, _ := ed25519.GenerateKey(rand.Reader)
						results[idx].entropy = hex.EncodeToString(req.Entropy)
						results[idx].token = hex.EncodeToString(req.AuthToken)
						results[idx].newHost = hex.EncodeToString(req.NewHostKey)
						results[idx].newAgent = hex.EncodeToString(newAPub)
						results[idx].hostname = req.Hostname
						results[idx].guestMAC = req.GuestMAC
						curMu.Lock()
						curHost = ed25519.PublicKey(append([]byte(nil), req.NewHostKey...))
						curIdent = newAPriv
						curBoot = append([]byte(nil), req.AuthToken...)
						curMu.Unlock()
						_ = ch.WriteMessage(proto.FrameResponse, proto.Response{
							OK:          true,
							Version:     proto.Version,
							NewAgentKey: newAPub,
						})
					} else if req.Op == proto.OpPing {
						_ = ch.WriteMessage(proto.FrameResponse, proto.Response{OK: true, Version: proto.Version})
					}
					conn.Close()
				}
			}()

			readyCh := make(chan error, 1)
			readyCh <- nil
			exited := make(chan struct{})
			mac := "02:dc:72:00:00:0" + strconv.Itoa(idx)
			if err := rt.waitAgentForkUnique(context.Background(), id, snapDir, port, forkUniqueParams{
				Hostname: info.Name,
				GuestIP:  "10.0.2.15",
				GuestMAC: mac,
			}, readyCh, exited, 5*time.Second); err != nil {
				results[idx].err = err
				return
			}

			// Verify persisted credentials authenticate Ping and old snapshot creds are rejected!
			newCred, err := rt.agentCred(id)
			if err != nil {
				results[idx].err = err
				return
			}
			if err := ping(context.Background(), port, newCred, 2*time.Second); err != nil {
				results[idx].err = err
				return
			}
			oldCred := &agentCred{key: snapHostPriv, agent: snapAgentPub}
			if err := ping(context.Background(), port, oldCred, 2*time.Second); err == nil {
				results[idx].err = errors.New("old snapshot credentials were not rejected after fork_init")
				return
			}
			<-agentDone
		}(i)
	}
	wg.Wait()

	entSet := make(map[string]bool)
	tokSet := make(map[string]bool)
	hostSet := make(map[string]bool)
	agentSet := make(map[string]bool)
	for i, res := range results {
		if res.err != nil {
			t.Fatalf("fork %d failed: %v", i, res.err)
		}
		if len(res.entropy) != proto.ForkEntropySize*2 {
			t.Fatalf("fork %d entropy hex len = %d", i, len(res.entropy))
		}
		if !entSet[res.entropy] {
			entSet[res.entropy] = true
		} else {
			t.Fatalf("duplicate 64-byte CSPRNG entropy across forks!")
		}
		if !tokSet[res.token] {
			tokSet[res.token] = true
		} else {
			t.Fatalf("duplicate auth token across forks!")
		}
		if !hostSet[res.newHost] {
			hostSet[res.newHost] = true
		} else {
			t.Fatalf("duplicate rotated host key across forks!")
		}
		if !agentSet[res.newAgent] {
			agentSet[res.newAgent] = true
		} else {
			t.Fatalf("duplicate rotated agent key across forks!")
		}
	}
}

func TestDaemonClientPersistentForkPrewarmAndReconnect(t *testing.T) {
	const ramSize = 64 << 20
	// Create a 4-vCPU snapshot while daemon initially pre-warms only shape 2, to verify
	// PREWARM dynamically warms shape 4 and caches the validated snapshot metadata.
	snapDir := createTestSnapDir(t, ramSize, 4, [][2]uint64{{0x1000, 0x2000}})
	home, err := os.MkdirTemp("", "kido-d-fork-rpc-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(home) })
	sockPath := SlotDaemonSocketPath(home)

	var nextPID atomic.Int32
	nextPID.Store(50000)
	mockSpawner := func(_ context.Context, cfg SlotPoolConfig, cpus int) (*WarmSlot, error) {
		pFD, cFD, err := socketpairUnix()
		if err != nil {
			return nil, err
		}
		go func(fd int) {
			defer unix.Close(fd)
			buf := make([]byte, 64)
			_, _ = unix.Read(fd, buf)
		}(cFD)
		pid := int(nextPID.Add(1))
		return &WarmSlot{
			PID:       pid,
			PIDStart:  int64(pid) * 10,
			CPUs:      cpus,
			GIC:       hostTestSlotIrqChip(),
			IPABits:   40,
			PageSize:  4096,
			MaxRAMMiB: cfg.MaxRAMMiB,
			CtrlFD:    pFD,
			CreatedAt: time.Now().UTC(),
		}, nil
	}

	var forkSeq atomic.Int32
	forkHandler := func(_ context.Context, req *ForkRPCRequest) (*ForkRPCResult, error) {
		if req.Source == "missing-snap" {
			return nil, errors.New("no such snapshot or container: missing-snap")
		}
		seq := forkSeq.Add(1)
		id := "abcdef0000" + strconv.Itoa(10+int(seq))
		return &ForkRPCResult{
			ID:        id,
			Name:      req.Name,
			State:     "running",
			Backend:   backendKVM,
			PID:       60000 + int(seq),
			AgentPort: 42000 + int(seq),
			GuestIP:   "10.0.2.15",
			GuestMAC:  "02:dc:72:00:01:" + strconv.Itoa(10+int(seq)),
			DiskMode:  req.DiskMode,
			Isolation: req.Isolation,
		}, nil
	}

	d, err := NewSlotPoolDaemon(SlotPoolConfig{
		Home:        home,
		SocketPath:  sockPath,
		PoolSize:    2,
		Shapes:      []int{2},
		MaxRAMMiB:   1024,
		Isolation:   IsolationStandard,
		Spawner:     mockSpawner,
		ForkHandler: forkHandler,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- d.Serve(ctx) }()

	// Wait for daemon socket to listen.
	deadline := time.Now().Add(3 * time.Second)
	var client *DaemonClient
	for {
		client, err = DialDaemonSocket(ctx, sockPath)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("dial daemon socket: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	defer client.Close()

	// 1. Prewarm the 4-vCPU snapshot over the persistent socket and verify cache + warm slots.
	if _, err := client.Prewarm(ctx, snapDir, 0); err != nil {
		t.Fatalf("Prewarm failed: %v", err)
	}
	deadline = time.Now().Add(3 * time.Second)
	for {
		st, err := client.Status(ctx)
		if err == nil && st.CachedSnapshots == 1 && st.WarmSlots[4] == 2 && st.WarmSlots[2] == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("PREWARM did not populate cache and warm shape 4 slots: err=%v st=%+v", err, st)
		}
		time.Sleep(10 * time.Millisecond)
	}

	// 2. Run 12 sequential direct FORK RPCs over the single persistent Unix socket connection.
	seenIDs := make(map[string]bool)
	for i := range 12 {
		res, err := client.Fork(ctx, "base-snap", ForkOptions{
			Name:          "rpc-fork-" + strconv.Itoa(i),
			AutoRemove:    true,
			DiskMode:      DiskModeEphemeral,
			DiskRAMBudget: "128M",
			DiskQuota:     "512M",
			Hugepages:     true,
			Isolation:     IsolationStrict,
		})
		if err != nil {
			t.Fatalf("direct Fork %d failed: %v", i, err)
		}
		if res.ID == "" || seenIDs[res.ID] {
			t.Fatalf("fork %d returned empty or duplicate ID %q", i, res.ID)
		}
		seenIDs[res.ID] = true
		if res.Name != "rpc-fork-"+strconv.Itoa(i) || res.DiskMode != DiskModeEphemeral || res.Isolation != IsolationStrict {
			t.Fatalf("fork %d options mismatch: %+v", i, res)
		}
		if res.AgentPort == 0 || res.PID == 0 {
			t.Fatalf("fork %d missing runtime metadata: %+v", i, res)
		}
	}

	// 3. Application error keeps the persistent connection alive for subsequent RPCs.
	if _, err := client.Fork(ctx, "missing-snap", ForkOptions{}); err == nil || !strings.Contains(err.Error(), "missing-snap") {
		t.Fatalf("expected missing-snap error, got %v", err)
	}
	st, err := client.Status(ctx)
	if err != nil {
		t.Fatalf("Status after application error failed: %v", err)
	}
	if st.ForksServed != 12 {
		t.Fatalf("ForksServed = %d, want 12", st.ForksServed)
	}

	// 4. Verify uppercase op names work via SlotDaemonRPC.
	upperResp, err := SlotDaemonRPC(ctx, sockPath, SlotClaimRPC{
		Op: "FORK",
		Fork: &ForkRPCRequest{
			Source:   "base-snap",
			Name:     "upper-fork",
			DiskMode: DiskModePersistent,
		},
	})
	if err != nil || !upperResp.OK || upperResp.Fork == nil || upperResp.Fork.Name != "upper-fork" {
		t.Fatalf("uppercase FORK RPC failed: err=%v resp=%+v", err, upperResp)
	}

	// 5. Simulate a broken persistent connection and verify transparent reconnect.
	client.mu.Lock()
	if client.conn != nil {
		_ = client.conn.Close()
	}
	client.mu.Unlock()
	if st2, err := client.Status(ctx); err != nil || st2.ForksServed != 13 {
		t.Fatalf("Status after socket drop did not reconnect cleanly: err=%v st=%+v", err, st2)
	}

	// 6. Verify TryDirectDaemonFork behavior for absent socket, live success, and app error.
	emptyHome := t.TempDir()
	if _, err := TryDirectDaemonFork(ctx, emptyHome, "base-snap", ForkOptions{}); !errors.Is(err, ErrDaemonUnreachable) {
		t.Fatalf("TryDirectDaemonFork(empty home) = %v, want ErrDaemonUnreachable", err)
	}
	directRes, err := TryDirectDaemonFork(ctx, home, "base-snap", ForkOptions{Name: "direct-cli-fork"})
	if err != nil || directRes == nil || directRes.Name != "direct-cli-fork" {
		t.Fatalf("TryDirectDaemonFork(live) = (%+v, %v), want direct-cli-fork", directRes, err)
	}
	if _, err := TryDirectDaemonFork(ctx, home, "missing-snap", ForkOptions{}); err == nil || errors.Is(err, ErrDaemonUnreachable) {
		t.Fatalf("TryDirectDaemonFork(app error) = %v, want non-unreachable error", err)
	}

	// 7. Stop daemon via uppercase SHUTDOWN RPC on a second connection while client stays open;
	// daemon must close idle persistent connections and exit cleanly without hanging.
	if _, err := SlotDaemonRPC(ctx, sockPath, SlotClaimRPC{Op: "SHUTDOWN"}); err != nil {
		t.Fatalf("SHUTDOWN RPC failed: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve returned error after SHUTDOWN: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("daemon hung on shutdown with open persistent client connection")
	}
}

func TestSlotPoolHandleClaimRejectsGICMismatch(t *testing.T) {
	const ramSize = 64 << 20
	snapDir := createTestSnapDir(t, ramSize, 2, nil)
	workDir := t.TempDir()

	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[1])

	discarded := false
	d, err := NewSlotPoolDaemon(SlotPoolConfig{
		Home:       t.TempDir(),
		SocketPath: filepath.Join(t.TempDir(), "d.sock"),
		PoolSize:   1,
		Shapes:     []int{2},
		Spawner: func(ctx context.Context, cfg SlotPoolConfig, cpus int) (*WarmSlot, error) {
			return &WarmSlot{
				PID:       12345,
				CPUs:      cpus,
				GIC:       "mismatch-irqchip",
				MaxRAMMiB: 1024,
				CtrlFD:    fds[0],
				CloseFn:   func() { discarded = true },
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.cache.Close()

	resp := d.handleClaim(context.Background(), SlotClaimRPC{
		Op:      "claim",
		SnapDir: snapDir,
		WorkDir: workDir,
		CPUs:    2,
	})
	if resp.OK || !strings.Contains(resp.Error, "irqchip") {
		t.Fatalf("handleClaim with mismatched slot irqchip = %+v, want irqchip mismatch error", resp)
	}
	if !discarded {
		t.Fatal("expected mismatched slot to be closed and discarded")
	}
}

func TestSlotPoolStrictDaemonRefusesDowngradeAndSetsParentRAM(t *testing.T) {
	const ramSize = 64 << 20
	snapDir := createTestSnapDir(t, ramSize, 2, nil)
	ephemBase := t.TempDir()
	ephemDir := filepath.Join(ephemBase, ".ephem-test123")
	if err := os.Rename(createTestSnapDir(t, ramSize, 2, nil), ephemDir); err != nil {
		t.Fatal(err)
	}
	workDir := t.TempDir()

	var payloads []string
	var payloadsMu sync.Mutex
	mockSpawner := func(ctx context.Context, cfg SlotPoolConfig, cpus int) (*WarmSlot, error) {
		pFD, cFD, err := socketpairUnix()
		if err != nil {
			return nil, err
		}
		go func() {
			defer unix.Close(cFD)
			buf := make([]byte, 8192)
			oob := make([]byte, 256)
			n, oobn, _, _, rerr := unix.Recvmsg(cFD, buf, oob, 0)
			if rerr != nil || n == 0 {
				return
			}
			scms, _ := unix.ParseSocketControlMessage(oob[:oobn])
			for _, m := range scms {
				fds, _ := unix.ParseUnixRights(&m)
				for _, fd := range fds {
					_ = unix.Close(fd)
				}
			}
			payloadsMu.Lock()
			payloads = append(payloads, string(buf[:n]))
			payloadsMu.Unlock()
			_, _ = unix.Write(cFD, []byte("CLAIMED ok\n"))
		}()
		gic := "v3"
		if goruntime.GOARCH == GuestArchAMD64 {
			gic = "apic"
		}
		payloadsMu.Lock()
		nPayloads := len(payloads)
		payloadsMu.Unlock()
		return &WarmSlot{
			PID:       99900 + nPayloads,
			CPUs:      cpus,
			GIC:       gic,
			MaxRAMMiB: 1024,
			CtrlFD:    pFD,
		}, nil
	}

	d, err := NewSlotPoolDaemon(SlotPoolConfig{
		Home:       t.TempDir(),
		SocketPath: filepath.Join(t.TempDir(), "strict-d.sock"),
		PoolSize:   1,
		Shapes:     []int{2},
		Isolation:  IsolationStrict,
		Spawner:    mockSpawner,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.cache.Close()

	// Explicit downgrade to standard must fail closed and return ErrStrictIsolationRequired.
	resp := d.handleClaim(context.Background(), SlotClaimRPC{
		Op:        "claim",
		SnapDir:   snapDir,
		WorkDir:   workDir,
		CPUs:      2,
		Isolation: IsolationStandard,
	})
	if resp.OK || !strings.Contains(resp.Error, strictDaemonDowngradeMsg) {
		t.Fatalf("expected strict downgrade rejection, got %+v", resp)
	}

	forkResp := d.handleFork(context.Background(), SlotClaimRPC{
		Op:   "fork",
		Fork: &ForkRPCRequest{Source: "s1", Isolation: IsolationStandard},
	})
	if forkResp.OK || !strings.Contains(forkResp.Error, strictDaemonDowngradeMsg) {
		t.Fatalf("expected strict fork downgrade rejection, got %+v", forkResp)
	}

	// Empty isolation inherits daemon strict policy and suppresses parent_ram to break sharing.
	resp = d.handleClaim(context.Background(), SlotClaimRPC{
		Op:      "claim",
		SnapDir: snapDir,
		WorkDir: workDir,
		CPUs:    2,
	})
	if !resp.OK {
		t.Fatalf("strict claim with inherited isolation failed: %+v", resp)
	}

	// Standard daemon passes parent_ram for named standard claims, omits for strict or ephemeral.
	dStd, err := NewSlotPoolDaemon(SlotPoolConfig{
		Home:       t.TempDir(),
		SocketPath: filepath.Join(t.TempDir(), "std-d.sock"),
		PoolSize:   1,
		Shapes:     []int{2},
		Isolation:  IsolationStandard,
		Spawner:    mockSpawner,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dStd.cache.Close()

	resp = dStd.handleClaim(context.Background(), SlotClaimRPC{
		Op:      "claim",
		SnapDir: snapDir,
		WorkDir: workDir,
		CPUs:    2,
	})
	if !resp.OK {
		t.Fatalf("standard named claim failed: %+v", resp)
	}
	resp = dStd.handleClaim(context.Background(), SlotClaimRPC{
		Op:      "claim",
		SnapDir: ephemDir,
		WorkDir: workDir,
		CPUs:    2,
	})
	if !resp.OK {
		t.Fatalf("standard ephemeral claim failed: %+v", resp)
	}

	// Verify live SlotDaemonRPC wraps strict downgrade rejection as ErrStrictIsolationRequired.
	srvDir, err := os.MkdirTemp("/tmp", "kido-sp-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(srvDir)
	srvSock := filepath.Join(srvDir, "s.sock")
	dLive, err := NewSlotPoolDaemon(SlotPoolConfig{
		Home:       t.TempDir(),
		SocketPath: srvSock,
		PoolSize:   0,
		Shapes:     []int{2},
		Isolation:  IsolationStrict,
		Spawner:    mockSpawner,
	})
	if err != nil {
		t.Fatal(err)
	}
	runCtx, runCancel := context.WithCancel(context.Background())
	doneCh := make(chan error, 1)
	go func() { doneCh <- dLive.Serve(runCtx) }()
	for range 100 {
		if _, serr := os.Stat(srvSock); serr == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	_, rpcErr := SlotDaemonRPC(context.Background(), srvSock, SlotClaimRPC{
		Op:        "claim",
		SnapDir:   snapDir,
		WorkDir:   workDir,
		CPUs:      2,
		Isolation: IsolationStandard,
	})
	runCancel()
	<-doneCh
	if !errors.Is(rpcErr, ErrStrictIsolationRequired) {
		t.Fatalf("SlotDaemonRPC downgrade err = %v, want ErrStrictIsolationRequired", rpcErr)
	}

	payloadsMu.Lock()
	defer payloadsMu.Unlock()
	if len(payloads) != 3 {
		t.Fatalf("captured payloads = %d, want 3", len(payloads))
	}
	if !strings.Contains(payloads[0], "isolation=strict\n") {
		t.Fatalf("payload 0 missing inherited isolation=strict:\n%s", payloads[0])
	}
	if strings.Contains(payloads[0], "parent_ram=") {
		t.Fatalf("strict claim must suppress parent_ram:\n%s", payloads[0])
	}
	wantParent := "parent_ram=" + filepath.Join(snapDir, "ram.bin") + "\n"
	if !strings.Contains(payloads[1], wantParent) {
		t.Fatalf("standard named claim missing %q:\n%s", wantParent, payloads[1])
	}
	if strings.Contains(payloads[2], "parent_ram=") {
		t.Fatalf("ephemeral claim must not pass parent_ram:\n%s", payloads[2])
	}
}

func makeSnapshotStateBytesWithArchIPA(archID uint32, ipaBits uint32, ramSize uint64, numCPUs uint32) []byte {
	raw := makeSnapshotStateBytesWithArch(archID, ramSize, numCPUs)
	payload := raw[snapshotStateHeaderSize:]
	binary.LittleEndian.PutUint32(payload[9:13], ipaBits)
	crc := crc32.Checksum(payload, castagnoliTable)
	binary.LittleEndian.PutUint32(raw[16:20], crc)
	return raw
}

func TestUncappedSnapshotMetaAndSlotPoolScaling(t *testing.T) {
	// Snapshot metadata accepts >32 CPUs and >64 GiB RAM per arch + IPA/phys width.
	rawHVF128 := makeSnapshotStateBytesWithArchIPA(snapshotArchHVFAArch64, 40, 128<<30, 64)
	meta, err := validateSnapshotStateHeaderAndMetaForHost(rawHVF128, "darwin", GuestArchARM64)
	if err != nil {
		t.Fatalf("40-bit HVF 128GiB/64vCPU rejected: %v", err)
	}
	if meta.numCPUs != 64 || meta.ramSize != 128<<30 {
		t.Fatalf("meta = %+v, want 64 CPUs and 128GiB", meta)
	}

	// 40-bit ARM64 rejects 256 GiB (>255.25 GiB), while 42-bit ARM64 accepts 1 TiB and 256 vCPUs.
	raw40Bad := makeSnapshotStateBytesWithArchIPA(snapshotArchAArch64, 40, 256<<30, 64)
	if _, err := validateSnapshotStateHeaderAndMetaForHost(raw40Bad, "linux", GuestArchARM64); err == nil {
		t.Fatal("expected 40-bit ARM64 snapshot with 256GiB RAM to fail")
	}
	raw42Big := makeSnapshotStateBytesWithArchIPA(snapshotArchAArch64, 42, 1<<40, 256)
	meta42, err := validateSnapshotStateHeaderAndMetaForHost(raw42Big, "linux", GuestArchARM64)
	if err != nil {
		t.Fatalf("42-bit ARM64 1TiB/256vCPU rejected: %v", err)
	}
	if meta42.numCPUs != 256 || meta42.ramSize != 1<<40 {
		t.Fatalf("meta42 = %+v, want 256 CPUs and 1TiB", meta42)
	}

	// x86_64 46-bit accepts 512 GiB RAM and 254 vCPUs; 39-bit rejects 512 GiB (>511 GiB PCI hole).
	rawX86Big := makeSnapshotStateBytesWithArchIPA(snapshotArchX86_64, 46, 512<<30, 254)
	metaX86, err := validateSnapshotStateHeaderAndMetaForHost(rawX86Big, "linux", GuestArchAMD64)
	if err != nil {
		t.Fatalf("46-bit x86_64 512GiB/254vCPU rejected: %v", err)
	}
	if metaX86.numCPUs != 254 || metaX86.ramSize != 512<<30 {
		t.Fatalf("metaX86 = %+v, want 254 CPUs and 512GiB", metaX86)
	}
	rawX8639Bad := makeSnapshotStateBytesWithArchIPA(snapshotArchX86_64, 39, 512<<30, 64)
	if _, err := validateSnapshotStateHeaderAndMetaForHost(rawX8639Bad, "linux", GuestArchAMD64); err == nil {
		t.Fatal("expected 39-bit x86_64 snapshot with 512GiB RAM to fail")
	}

	// Anti-OOM CPU bound remains enforced at snapshotMaxCPUs (4096).
	rawForgedCPUs := makeSnapshotStateBytesWithArchIPA(snapshotArchAArch64, 40, 1<<30, snapshotMaxCPUs+1)
	if _, err := validateSnapshotStateHeaderAndMetaForHost(rawForgedCPUs, "linux", GuestArchARM64); err == nil {
		t.Fatal("expected forged numCPUs > snapshotMaxCPUs to fail")
	}

	// ParseSlotShapes accepts shapes > 32 and enforces snapshotMaxCPUs ceiling.
	shapes, err := ParseSlotShapes("2,64,128,256")
	if err != nil || len(shapes) != 4 || shapes[3] != 256 {
		t.Fatalf("ParseSlotShapes(2,64,128,256) = (%v, %v)", shapes, err)
	}
	if _, err := ParseSlotShapes(strconv.Itoa(snapshotMaxCPUs + 1)); err == nil {
		t.Fatal("expected ParseSlotShapes above snapshotMaxCPUs to fail")
	}

	// Dynamic RLIMIT_NOFILE scaling for SnapshotPoolCache.
	cases := []struct {
		nofile uint64
		want   int
	}{
		{0, minCachedSnapshots},
		{64, 16},
		{256, 32},
		{1024, 224},
		{10240, 2528},
		{65536, 16352},
		{1048576, maxSafeCachedSnaps},
	}
	for _, tc := range cases {
		if got := maxCachedSnapshotsForNofile(tc.nofile); got != tc.want {
			t.Errorf("maxCachedSnapshotsForNofile(%d) = %d, want %d", tc.nofile, got, tc.want)
		}
	}
	autoCache := NewSnapshotPoolCache(0)
	if autoCache.Cap() < 8 || autoCache.Cap() > maxSafeCachedSnaps {
		t.Fatalf("NewSnapshotPoolCache(0).Cap() = %d out of range", autoCache.Cap())
	}
	customCache := NewSnapshotPoolCache(500)
	if customCache.Cap() != 500 {
		t.Fatalf("NewSnapshotPoolCache(500).Cap() = %d, want 500", customCache.Cap())
	}
	cappedCache := NewSnapshotPoolCache(maxSafeCachedSnaps + 999)
	if cappedCache.Cap() != maxSafeCachedSnaps {
		t.Fatalf("NewSnapshotPoolCache(over).Cap() = %d, want %d", cappedCache.Cap(), maxSafeCachedSnaps)
	}

	// Raised zero-RSS MAP_NORESERVE VA hole defaults scale with host RAM and stay arch-safe.
	if DefaultSlotMaxRAMMiB != 65536 {
		t.Fatalf("DefaultSlotMaxRAMMiB = %d, want 65536", DefaultSlotMaxRAMMiB)
	}
	if got := defaultSlotMaxRAMMiBFor(16<<30, GuestArchARM64); got != 65536 {
		t.Errorf("16GiB ARM64 auto max RAM = %d, want 65536", got)
	}
	if got := defaultSlotMaxRAMMiBFor(48<<30, GuestArchARM64); got != 65536 {
		t.Errorf("48GiB ARM64 auto max RAM = %d, want 65536", got)
	}
	if got := defaultSlotMaxRAMMiBFor(128<<30, GuestArchARM64); got != 131072 {
		t.Errorf("128GiB ARM64 auto max RAM = %d, want 131072", got)
	}
	if got := defaultSlotMaxRAMMiBFor(512<<30, GuestArchARM64); got != arm64AutoMaxRAMMiB {
		t.Errorf("512GiB ARM64 auto max RAM = %d, want %d", got, arm64AutoMaxRAMMiB)
	}
	if got := defaultSlotMaxRAMMiBFor(512<<30, GuestArchAMD64); got != x86AutoMaxRAMMiB {
		t.Errorf("512GiB AMD64 auto max RAM = %d, want %d", got, x86AutoMaxRAMMiB)
	}
	if got := ProbeDefaultSlotMaxRAMMiB(); got < DefaultSlotMaxRAMMiB {
		t.Errorf("ProbeDefaultSlotMaxRAMMiB() = %d, want >= %d", got, DefaultSlotMaxRAMMiB)
	}
}

func TestSlotPoolAutoMaxRAMObservationDemandGrowthAndO1LRU(t *testing.T) {
	// Auto (MaxRAMMiB=0) omits --max-ram-mib so kido-vmm probes exact host IPA/phys_bits.
	autoArgs := slotWaitVMMArgs(2, SlotPoolConfig{Isolation: IsolationStandard, MaxRAMMiB: 0})
	if slices.Contains(autoArgs, "--max-ram-mib") {
		t.Fatalf("slotWaitVMMArgs(MaxRAMMiB=0) should omit --max-ram-mib: %v", autoArgs)
	}
	fixedArgs := slotWaitVMMArgs(2, SlotPoolConfig{Isolation: IsolationStandard, MaxRAMMiB: 4096})
	idx := slices.Index(fixedArgs, "--max-ram-mib")
	if idx < 0 || idx+1 >= len(fixedArgs) || fixedArgs[idx+1] != "4096" {
		t.Fatalf("slotWaitVMMArgs(MaxRAMMiB=4096) missing --max-ram-mib 4096: %v", fixedArgs)
	}

	// Reject negative --max-ram-mib and --max-cached-snapshots cleanly.
	if _, err := NewSlotPoolDaemon(SlotPoolConfig{Home: t.TempDir(), MaxRAMMiB: -1}); err == nil {
		t.Fatal("expected NewSlotPoolDaemon to reject negative MaxRAMMiB")
	}
	if _, err := NewSlotPoolDaemon(SlotPoolConfig{Home: t.TempDir(), MaxCachedSnapshots: -1}); err == nil {
		t.Fatal("expected NewSlotPoolDaemon to reject negative MaxCachedSnapshots")
	}

	// Verify auto mode records observedAutoMaxRAM from SLOT_READY and grows on demand when a larger snapshot arrives.
	snapSmall := createTestSnapDir(t, 128<<20, 2, nil)
	snapLarge := createTestSnapDir(t, 512<<20, 2, nil)
	workDir := t.TempDir()

	var spawnMu sync.Mutex
	var seenSpawnMaxRAM []int
	mockAutoSpawner := func(ctx context.Context, cfg SlotPoolConfig, cpus int) (*WarmSlot, error) {
		spawnMu.Lock()
		seenSpawnMaxRAM = append(seenSpawnMaxRAM, cfg.MaxRAMMiB)
		spawnMu.Unlock()

		pFD, cFD, err := socketpairUnix()
		if err != nil {
			return nil, err
		}
		go func() {
			defer unix.Close(cFD)
			buf := make([]byte, 4096)
			oob := make([]byte, unix.CmsgSpace(4*3))
			_, oobn, _, _, rerr := unix.Recvmsg(cFD, buf, oob, 0)
			if rerr != nil {
				return
			}
			msgs, _ := unix.ParseSocketControlMessage(oob[:oobn])
			for _, m := range msgs {
				fds, _ := unix.ParseUnixRights(&m)
				for _, fd := range fds {
					_ = unix.Close(fd)
				}
			}
			_, _ = unix.Write(cFD, []byte("CLAIMED ok\n"))
		}()

		reported := cfg.MaxRAMMiB
		if reported == 0 {
			reported = 256 // simulate host kido-vmm probing 256 MiB auto ceiling
		}
		gic := "v3"
		if goruntime.GOARCH == GuestArchAMD64 {
			gic = "apic"
		}
		return &WarmSlot{
			PID:       88001,
			CPUs:      cpus,
			GIC:       gic,
			MaxRAMMiB: reported,
			CtrlFD:    pFD,
		}, nil
	}

	d, err := NewSlotPoolDaemon(SlotPoolConfig{
		Home:       t.TempDir(),
		SocketPath: filepath.Join(t.TempDir(), "auto-d.sock"),
		PoolSize:   1,
		Shapes:     []int{2},
		MaxRAMMiB:  0,
		Isolation:  IsolationStandard,
		Spawner:    mockAutoSpawner,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.cache.Close()

	if d.cfg.MaxRAMMiB != 0 {
		t.Fatalf("d.cfg.MaxRAMMiB = %d, want 0 (auto)", d.cfg.MaxRAMMiB)
	}
	if st := d.status(); st.MaxRAMMiB != ProbeDefaultSlotMaxRAMMiB() {
		t.Fatalf("initial status().MaxRAMMiB = %d, want fallback %d", st.MaxRAMMiB, ProbeDefaultSlotMaxRAMMiB())
	}

	// Claim 128 MiB snapshot with no pre-warmed slot: spawns with MaxRAMMiB=0, observes reported 256 MiB.
	resp1 := d.handleClaim(context.Background(), SlotClaimRPC{
		Op:      "claim",
		SnapDir: snapSmall,
		WorkDir: workDir,
		CPUs:    2,
	})
	if !resp1.OK {
		t.Fatalf("small auto claim failed: %+v", resp1)
	}
	if st := d.status(); st.MaxRAMMiB != 256 {
		t.Fatalf("post-observation status().MaxRAMMiB = %d, want 256", st.MaxRAMMiB)
	}

	// Claim 512 MiB snapshot (> observed 256 MiB): must grow spawnCfg.MaxRAMMiB to 512 on demand.
	resp2 := d.handleClaim(context.Background(), SlotClaimRPC{
		Op:      "claim",
		SnapDir: snapLarge,
		WorkDir: workDir,
		CPUs:    2,
	})
	if !resp2.OK {
		t.Fatalf("large on-demand claim failed: %+v", resp2)
	}
	spawnMu.Lock()
	gotSpawns := slices.Clone(seenSpawnMaxRAM)
	spawnMu.Unlock()
	if !slices.Equal(gotSpawns, []int{0, 512}) {
		t.Fatalf("spawned MaxRAMMiB sequence = %v, want [0 512]", gotSpawns)
	}

	// Verify O(1) container/list LRU eviction touches and evicts the least-recently-used entry.
	lruCache := NewSnapshotPoolCache(2)
	defer lruCache.Close()
	snapA := createTestSnapDir(t, 64<<20, 2, nil)
	snapB := createTestSnapDir(t, 64<<20, 2, nil)
	snapC := createTestSnapDir(t, 64<<20, 2, nil)
	if _, hit, err := lruCache.GetOrLoad(snapA); err != nil || hit {
		t.Fatalf("GetOrLoad(A) = (hit=%v, err=%v), want miss", hit, err)
	}
	if _, hit, err := lruCache.GetOrLoad(snapB); err != nil || hit {
		t.Fatalf("GetOrLoad(B) = (hit=%v, err=%v), want miss", hit, err)
	}
	// Touch A so B becomes least recently used.
	if _, hit, err := lruCache.GetOrLoad(snapA); err != nil || !hit {
		t.Fatalf("GetOrLoad(A touch) = (hit=%v, err=%v), want hit", hit, err)
	}
	// Insert C: must evict B, keeping A and C.
	if _, hit, err := lruCache.GetOrLoad(snapC); err != nil || hit {
		t.Fatalf("GetOrLoad(C) = (hit=%v, err=%v), want miss", hit, err)
	}
	if _, hit, err := lruCache.GetOrLoad(snapA); err != nil || !hit {
		t.Fatalf("GetOrLoad(A after C) = (hit=%v, err=%v), want hit (B should be evicted)", hit, err)
	}
	if _, hit, err := lruCache.GetOrLoad(snapB); err != nil || hit {
		t.Fatalf("GetOrLoad(B after eviction) = (hit=%v, err=%v), want miss", hit, err)
	}
	if cnt, hits, misses := lruCache.Stats(); cnt != 2 || hits != 2 || misses != 4 {
		t.Fatalf("lruCache.Stats() = (cnt=%d, hits=%d, misses=%d), want (2, 2, 4)", cnt, hits, misses)
	}
}

func TestSlotClaimLandlockRWFormattingAndContainment(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	rt, err := New(home)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	snapsDir := rt.snapshotsDir()

	payload, err := formatSlotClaimPayload(SlotClaimRPC{
		WorkDir:    filepath.Join(home, "containers", "c1"),
		LandlockRW: []string{snapsDir},
	}, false, "")
	if err != nil {
		t.Fatalf("formatSlotClaimPayload: %v", err)
	}
	if !strings.Contains(payload, "landlock_rw="+snapsDir+"\n") {
		t.Fatalf("payload missing landlock_rw=%s:\n%s", snapsDir, payload)
	}

	if _, err := formatSlotClaimPayload(SlotClaimRPC{
		WorkDir:    filepath.Join(home, "containers", "c1"),
		LandlockRW: []string{"relative/snapshots"},
	}, false, ""); err == nil {
		t.Fatal("expected relative landlock_rw to fail formatting")
	}

	tooMany := make([]string, 33)
	for i := range tooMany {
		tooMany[i] = snapsDir
	}
	if _, err := formatSlotClaimPayload(SlotClaimRPC{
		WorkDir:    filepath.Join(home, "containers", "c1"),
		LandlockRW: tooMany,
	}, false, ""); err == nil {
		t.Fatal("expected >32 landlock_rw entries to fail formatting")
	}

	snapDir := filepath.Join(snapsDir, "s1")
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	workDir := filepath.Join(home, "containers", "c1")
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		t.Fatal(err)
	}
	outsideDir := filepath.Join(t.TempDir(), "outside")
	if err := os.MkdirAll(outsideDir, 0o700); err != nil {
		t.Fatal(err)
	}
	d, err := NewSlotPoolDaemon(SlotPoolConfig{Home: home, Shapes: []int{2}})
	if err != nil {
		t.Fatalf("NewSlotPoolDaemon: %v", err)
	}
	defer d.cache.Close()

	// handleClaim must reject LandlockRW outside <home>/snapshots (including home root itself).
	for _, bad := range []string{home, outsideDir, "/etc", "rel/snap"} {
		resp := d.handleClaim(context.Background(), SlotClaimRPC{
			Op:         "claim",
			SnapDir:    snapDir,
			WorkDir:    workDir,
			CPUs:       2,
			LandlockRW: []string{bad},
		})
		if resp.OK {
			t.Fatalf("handleClaim unexpectedly accepted LandlockRW=%q", bad)
		}
		if !strings.Contains(resp.Error, "landlockRw") {
			t.Fatalf("handleClaim(LandlockRW=%q) err = %q, want landlockRw rejection", bad, resp.Error)
		}
	}
}
