package runtime

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/kido-sh/kido/internal/engine"
	"github.com/kido-sh/kido/internal/proto"
	"golang.org/x/sys/unix"
)

func makeFakeARM64Kernel(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "Image")
	buf := make([]byte, 4096)
	binary.LittleEndian.PutUint32(buf[arm64MagicOffset:arm64MagicOffset+4], arm64Magic)
	if err := os.WriteFile(p, buf, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func makeFakeExt4Disk(t *testing.T, dir string, uuidBytes [16]byte) string {
	t.Helper()
	p := filepath.Join(dir, "disk.img")
	buf := make([]byte, 4096)
	binary.LittleEndian.PutUint16(buf[ext4SuperOffset+ext4MagicOffset:], ext4Magic)
	copy(buf[ext4SuperOffset+ext4UUIDOffset:], uuidBytes[:])
	if err := os.WriteFile(p, buf, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDetectExt4UUIDAndValidateARM64Kernel(t *testing.T) {
	dir := t.TempDir()
	uuidBytes := [16]byte{
		0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x47, 0x88,
		0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01,
	}
	disk := makeFakeExt4Disk(t, dir, uuidBytes)
	got, err := DetectExt4UUID(disk)
	if err != nil {
		t.Fatalf("DetectExt4UUID: %v", err)
	}
	want := "11223344-5566-4788-99aa-bbccddeeff01"
	if got != want {
		t.Fatalf("DetectExt4UUID = %q, want %q", got, want)
	}

	// All-zero UUID must be rejected.
	zeroDisk := makeFakeExt4Disk(t, t.TempDir(), [16]byte{})
	if _, err := DetectExt4UUID(zeroDisk); err == nil {
		t.Fatal("expected error for all-zero ext4 UUID")
	}

	// Bad magic must be rejected.
	badDisk := filepath.Join(dir, "bad.img")
	if err := os.WriteFile(badDisk, make([]byte, 4096), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := DetectExt4UUID(badDisk); err == nil {
		t.Fatal("expected error for non-ext4 disk")
	}

	// GPT-partitioned disk with ext4 at LBA 2048.
	gptDisk := filepath.Join(dir, "gpt.img")
	gptBuf := make([]byte, (2048+16)*512)
	copy(gptBuf[512:520], "EFI PART")
	binary.LittleEndian.PutUint64(gptBuf[512+72:512+80], 2)   // partLBA
	binary.LittleEndian.PutUint32(gptBuf[512+80:512+84], 4)   // numParts
	binary.LittleEndian.PutUint32(gptBuf[512+84:512+88], 128) // entrySize
	entryOff := 2 * 512
	binary.LittleEndian.PutUint64(gptBuf[entryOff+32:entryOff+40], 2048)
	binary.LittleEndian.PutUint64(gptBuf[entryOff+40:entryOff+48], 2063)
	partBase := 2048 * 512
	binary.LittleEndian.PutUint16(gptBuf[partBase+ext4SuperOffset+ext4MagicOffset:], ext4Magic)
	copy(gptBuf[partBase+ext4SuperOffset+ext4UUIDOffset:], uuidBytes[:])
	if err := os.WriteFile(gptDisk, gptBuf, 0o600); err != nil {
		t.Fatal(err)
	}
	gotGPT, err := DetectExt4UUID(gptDisk)
	if err != nil || gotGPT != want {
		t.Fatalf("DetectExt4UUID(gpt) = (%q, %v), want (%q, nil)", gotGPT, err, want)
	}

	// Kernel validation.
	k := makeFakeARM64Kernel(t, dir)
	if err := ValidateARM64Kernel(k); err != nil {
		t.Fatalf("ValidateARM64Kernel(valid): %v", err)
	}
	badK := filepath.Join(dir, "bad-kernel")
	if err := os.WriteFile(badK, make([]byte, 128), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateARM64Kernel(badK); err == nil {
		t.Fatal("expected error for invalid ARM64 kernel magic")
	}
}

func TestGuestBootArgs(t *testing.T) {
	auth := []string{"kido_key=K", "kido_secret=S", "kido_port=1023"}
	linuxVZ := guestBootArgs(GuestOSLinux, "hvc0", "11223344-5566-4788-99aa-bbccddeeff01", "192.168.64.20", "192.168.64.1", "192.168.64.1", "255.255.255.0", 1760000000, auth)
	for _, want := range []string{
		"console=hvc0",
		"root=UUID=11223344-5566-4788-99aa-bbccddeeff01",
		"rw rootwait quiet panic=-1",
		"init=/sbin/kido-init",
		"kido_time=1760000000",
		"kido_ip=192.168.64.20",
		"kido_gw=192.168.64.1",
		"kido_dns=192.168.64.1",
		"kido_mask=255.255.255.0",
		"kido_key=K",
	} {
		if !strings.Contains(linuxVZ, want) {
			t.Errorf("linux VZ bootArgs missing %q: %s", want, linuxVZ)
		}
	}
	if strings.Contains(linuxVZ, "ext4-uuid=") {
		t.Errorf("linux bootArgs should not include Darwin ext4-uuid: %s", linuxVZ)
	}

	linuxKVM := guestBootArgs(GuestOSLinux, "ttyAMA0,115200", "11223344-5566-4788-99aa-bbccddeeff01", "10.0.2.15", "10.0.2.2", "10.0.2.3", "", 1760000000, auth)
	if !strings.Contains(linuxKVM, "console=ttyAMA0,115200") || !strings.Contains(linuxKVM, "init=/sbin/kido-init") {
		t.Errorf("unexpected linux KVM bootArgs: %s", linuxKVM)
	}

	darwinArgs := guestBootArgs("", "hvc0", "11223344-5566-4788-99aa-bbccddeeff01", "10.0.2.15", "10.0.2.2", "10.0.2.3", "", 1760000000, auth)
	if !strings.Contains(darwinArgs, "serial=3") || !strings.Contains(darwinArgs, "ext4-uuid=11223344-5566-4788-99aa-bbccddeeff01") {
		t.Errorf("unexpected darwin bootArgs: %s", darwinArgs)
	}
}

func TestImportLinuxAndSaveLoadRoundtrip(t *testing.T) {
	home1 := privateTempDir(t)
	rt1, err := New(home1)
	if err != nil {
		t.Fatal(err)
	}
	srcDir := t.TempDir()
	uuidBytes := [16]byte{0xa1, 0xb2, 0xc3, 0xd4, 0x11, 0x22, 0x43, 0x44, 0x85, 0x66, 0x77, 0x88, 0x99, 0x00, 0xaa, 0xbb}
	disk := makeFakeExt4Disk(t, srcDir, uuidBytes)
	kernel := makeFakeARM64Kernel(t, srcDir)
	uuid, err := DetectExt4UUID(disk)
	if err != nil {
		t.Fatal(err)
	}

	// Import without explicit initrd: should auto-generate a valid 512B TRAILER!!! cpio.
	img, err := rt1.ImportImageWithOS(context.Background(), "linux-test:v1", disk, kernel, "", uuid, GuestOSLinux)
	if err != nil {
		t.Fatalf("ImportImageWithOS: %v", err)
	}
	if img.OS != GuestOSLinux {
		t.Fatalf("img.OS = %q, want %q", img.OS, GuestOSLinux)
	}
	imgDir, err := rt1.ImageDir("linux-test:v1")
	if err != nil {
		t.Fatal(err)
	}
	initrdBytes, err := os.ReadFile(filepath.Join(imgDir, "initrd.cpio"))
	if err != nil {
		t.Fatalf("read auto-created initrd.cpio: %v", err)
	}
	if len(initrdBytes) != cpioBlockSize || !bytes.Contains(initrdBytes, []byte("TRAILER!!!")) {
		t.Fatalf("unexpected empty initrd.cpio: len=%d", len(initrdBytes))
	}

	// Save and load into a fresh home: OS="linux" must round-trip cleanly.
	var archive bytes.Buffer
	if err := rt1.SaveImages(context.Background(), &archive, []string{"linux-test:v1"}); err != nil {
		t.Fatalf("SaveImages: %v", err)
	}
	home2 := privateTempDir(t)
	rt2, err := New(home2)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := rt2.LoadImages(context.Background(), bytes.NewReader(archive.Bytes()))
	if err != nil {
		t.Fatalf("LoadImages: %v", err)
	}
	if len(loaded) != 1 || loaded[0] != "linux-test:v1" {
		t.Fatalf("loaded = %v, want [linux-test:v1]", loaded)
	}
	gotImg, err := rt2.Image(context.Background(), "linux-test:v1")
	if err != nil {
		t.Fatal(err)
	}
	if gotImg.OS != GuestOSLinux || gotImg.RootUUID != uuid {
		t.Fatalf("round-trip image = %+v, want OS=%q RootUUID=%q", gotImg, GuestOSLinux, uuid)
	}
}

func TestForkManyAndRollbackValidation(t *testing.T) {
	rt, err := New(privateTempDir(t))
	if err != nil {
		t.Fatal(err)
	}

	if _, err := rt.ForkMany(context.Background(), "snap1", 0, ForkManyOptions{}); err == nil {
		t.Fatal("expected error for count=0")
	}
	if _, err := rt.ForkMany(context.Background(), "snap1", MaxSafeForkCount+1, ForkManyOptions{}); err == nil {
		t.Fatal("expected error for count > MaxSafeForkCount")
	}
	if _, err := rt.ForkMany(context.Background(), "snap1", 11, ForkManyOptions{MaxForkCount: 10}); err == nil {
		t.Fatal("expected error for count > explicit MaxForkCount quota")
	}
	if _, err := rt.ForkMany(context.Background(), "snap1", 2, ForkManyOptions{MaxForkCount: -1}); err == nil {
		t.Fatal("expected error for negative MaxForkCount quota")
	}
	if _, err := rt.ForkMany(context.Background(), "snap1", 2, ForkManyOptions{Workers: -1}); err == nil {
		t.Fatal("expected error for negative Workers")
	}
	if _, err := rt.ForkMany(context.Background(), "snap1", 2, ForkManyOptions{
		ForkOptions: ForkOptions{Name: "fixed"},
	}); err == nil {
		t.Fatal("expected error for --name with count > 1")
	}
	if _, err := rt.ForkMany(context.Background(), "snap1", 2, ForkManyOptions{
		NamePrefix: "bad/prefix",
	}); err == nil {
		t.Fatal("expected error for invalid --name-prefix")
	}

	// Rollback must validate container and snapshot existence cleanly.
	if _, err := rt.Rollback(context.Background(), "no-such-ctr", "no-such-snap", RollbackOptions{}); err == nil {
		t.Fatal("expected error for missing container in Rollback")
	}

	// Create a dummy container and verify Rollback leaves it untouched when snapshot is missing.
	info, err := rt.allocate("rb-target", func(i *Info) error {
		i.Image = "linux-test:v1"
		i.OS = GuestOSLinux
		i.RootUUID = "11223344-5566-4788-99aa-bbccddeeff01"
		i.CPUs = 2
		i.MemoryMB = 512
		i.Backend = backendVZ
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rt.Rollback(context.Background(), info.Name, "missing-snap", RollbackOptions{}); err == nil {
		t.Fatal("expected error when snapshot does not exist")
	}
	stillThere, err := rt.Get(info.Name)
	if err != nil || stillThere.ID != info.ID {
		t.Fatalf("existing container must remain untouched on rollback failure: got (%+v, %v)", stillThere, err)
	}
}

func TestWaitAgentForkUniqueInjectsUnixTimeAndDetectsUnsupported(t *testing.T) {
	rt, err := New(privateTempDir(t))
	if err != nil {
		t.Fatal(err)
	}
	hostPub, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	agentPub, agentPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	snapDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(snapDir, "key"), hostPriv.Seed(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "agent.pub"), agentPub, 0o600); err != nil {
		t.Fatal(err)
	}

	info, err := rt.allocate("time-fork", func(i *Info) error {
		i.Image = "linux-test:v1"
		i.OS = GuestOSLinux
		i.RootUUID = "11223344-5566-4788-99aa-bbccddeeff01"
		i.CPUs = 2
		i.MemoryMB = 512
		i.PID = os.Getpid()
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	var seenUnixTime atomic.Int64
	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		var hello proto.Hello
		if err := proto.ReadLine(br, &hello); err != nil {
			return
		}
		ch, cw, err := proto.AgentChallenge(agentPriv, nil, hello, conn, br)
		if err != nil {
			return
		}
		if err := proto.WriteLine(conn, ch); err != nil {
			return
		}
		req, err := cw.ReadRequest(hostPub)
		if err != nil {
			return
		}
		seenUnixTime.Store(req.UnixTime)
		newAgentPub, _, _ := ed25519.GenerateKey(rand.Reader)
		_ = cw.WriteMessage(proto.FrameResponse, proto.Response{
			OK:          true,
			Version:     proto.Version,
			NewAgentKey: newAgentPub,
		})
	}()

	origAlive := checkVMAlive
	checkVMAlive = func(int, int64) bool { return true }
	defer func() { checkVMAlive = origAlive }()

	readyCh := make(chan error, 1)
	readyCh <- nil
	exited := make(chan struct{})
	before := time.Now().Unix()
	if err := rt.waitAgentForkUnique(context.Background(), info.ID, snapDir, port, forkUniqueParams{
		Hostname: "time-fork",
		GuestIP:  "10.0.2.15",
		GuestMAC: "02:dc:72:00:00:01",
	}, readyCh, exited, 5*time.Second); err != nil {
		t.Fatalf("waitAgentForkUnique: %v", err)
	}
	after := time.Now().Unix()
	gotTime := seenUnixTime.Load()
	if gotTime < before || gotTime > after+1 {
		t.Fatalf("fork_init UnixTime = %d, want in [%d, %d]", gotTime, before, after+1)
	}

	// Verify unsupported legacy agent fails fast with errForkInitUnsupported.
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	go func() {
		conn, aerr := ln2.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		var hello proto.Hello
		if proto.ReadLine(br, &hello) != nil {
			return
		}
		ch, cw, err := proto.AgentChallenge(agentPriv, nil, hello, conn, br)
		if err != nil {
			return
		}
		_ = proto.WriteLine(conn, ch)
		_, _ = cw.ReadRequest(hostPub)
		_ = cw.WriteMessage(proto.FrameResponse, proto.Response{
			OK:    false,
			Error: `unknown op "fork_init"`,
		})
	}()
	readyCh2 := make(chan error, 1)
	readyCh2 <- nil
	err = rt.waitAgentForkUnique(context.Background(), info.ID, snapDir, ln2.Addr().(*net.TCPAddr).Port, forkUniqueParams{
		Hostname: "legacy",
	}, readyCh2, exited, 5*time.Second)
	if !errors.Is(err, errForkInitUnsupported) {
		t.Fatalf("expected errForkInitUnsupported, got %v", err)
	}
}

func TestDaemonClientRollbackRPC(t *testing.T) {
	home := t.TempDir()
	sock := filepath.Join(home, "kido-d.sock")
	d, err := NewSlotPoolDaemon(SlotPoolConfig{
		Home:       home,
		SocketPath: sock,
		PoolSize:   1,
		Shapes:     []int{2},
		Spawner: func(ctx context.Context, cfg SlotPoolConfig, cpus int) (*WarmSlot, error) {
			return nil, errors.New("disabled in test")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- d.Serve(ctx) }()

	deadline := time.Now().Add(3 * time.Second)
	var client *DaemonClient
	for time.Now().Before(deadline) {
		if c, derr := DialDaemonSocket(ctx, sock); derr == nil {
			client = c
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if client == nil {
		t.Fatal("timed out connecting to test SlotPoolDaemon")
	}
	defer client.Close()

	// Rollback RPC against missing container should return a clean structured error (not unknown op).
	_, rerr := client.Rollback(ctx, "missing-ctr", "missing-snap", RollbackOptions{})
	if rerr == nil || strings.Contains(rerr.Error(), "unknown op") {
		t.Fatalf("unexpected rollback RPC error: %v", rerr)
	}

	// Verify RollbackRPCResult JSON round-trip.
	sample := RollbackRPCResult{ID: "abcdef123456", PreviousID: "123456abcdef", Name: "box", Snapshot: "s1", State: "running", DurationNs: 15_000_000}
	raw, err := json.Marshal(sample)
	if err != nil {
		t.Fatal(err)
	}
	var dec RollbackRPCResult
	if err := json.Unmarshal(raw, &dec); err != nil || dec != sample {
		t.Fatalf("round-trip mismatch: %+v vs %+v (err=%v)", dec, sample, err)
	}

	_ = client.Stop(ctx)
	<-done
}

func TestSnapshotPoolCacheConcurrentOpenClaimFDs(t *testing.T) {
	const ramSize = 64 << 20
	snapDirs := make([]string, 6)
	for i := range snapDirs {
		snapDirs[i] = createTestSnapDir(t, ramSize, 2, nil)
	}
	// Create an ephemeral snapshot directory (.ephem-*) that must never stay cached.
	ephemParent := t.TempDir()
	ephemDir := filepath.Join(ephemParent, ".ephem-test-999")
	if err := os.Mkdir(ephemDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ephemDir, "state.bin"), makeValidSnapshotStateBytes(ramSize, 2), 0o600); err != nil {
		t.Fatal(err)
	}
	ramFile, err := os.OpenFile(filepath.Join(ephemDir, "ram.bin"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := ramFile.Truncate(ramSize); err != nil {
		ramFile.Close()
		t.Fatal(err)
	}
	ramFile.Close()

	// Tiny max=2 forces continuous concurrent LRU eviction while 16 goroutines open claim FDs.
	cache := NewSnapshotPoolCache(2)
	defer cache.Close()

	allDirs := append(append([]string{}, snapDirs...), ephemDir)
	const workers = 16
	const iters = 30
	errCh := make(chan error, workers)
	var wg sync.WaitGroup
	for g := range workers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range iters {
				dir := allDirs[(id+i)%len(allDirs)]
				meta, ramFD, stateFD, hotFD, err := cache.OpenClaimFDs(dir)
				if err != nil {
					errCh <- fmt.Errorf("worker %d iter %d (%s): %w", id, i, dir, err)
					return
				}
				if meta.NumCPUs != 2 || meta.RAMSize != ramSize {
					_ = unix.Close(ramFD)
					_ = unix.Close(stateFD)
					if hotFD >= 0 {
						_ = unix.Close(hotFD)
					}
					errCh <- fmt.Errorf("bad meta: %+v", meta)
					return
				}
				_ = unix.Close(ramFD)
				_ = unix.Close(stateFD)
				if hotFD >= 0 {
					_ = unix.Close(hotFD)
				}
			}
		}(g)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	count, _, _ := cache.Stats()
	if count > 2 {
		t.Fatalf("cache exceeded bound: got %d, want <= 2", count)
	}
	cache.mu.Lock()
	_, ephemCached := cache.entries[ephemDir]
	cache.mu.Unlock()
	if ephemCached {
		t.Fatal(".ephem-* snapshot directory must not be retained in SnapshotPoolCache")
	}
}

func TestRollbackAtomicCutoverCancellationAndRace(t *testing.T) {
	rt, err := New(privateTempDir(t))
	if err != nil {
		t.Fatal(err)
	}
	allocPair := func(oldName, newName string) (*Info, *engine.Container) {
		oldInfo, err := rt.allocate(oldName, func(i *Info) error {
			i.Image = "linux-test:v1"
			i.OS = GuestOSLinux
			i.RootUUID = "11223344-5566-4788-99aa-bbccddeeff01"
			i.CPUs = 2
			i.MemoryMB = 512
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		newInfo, err := rt.allocate(newName, func(i *Info) error {
			i.Image = "linux-test:v1"
			i.OS = GuestOSLinux
			i.RootUUID = "11223344-5566-4788-99aa-bbccddeeff01"
			i.CPUs = 2
			i.MemoryMB = 512
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return oldInfo, newInfo.container()
	}

	// (a) Canceled context cleans up newCtr and leaves oldInfo untouched.
	oldA, newA := allocPair("box-cancel", "tmp-cancel")
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := rt.commitRollbackCutover(cancelCtx, oldA, newA); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if _, err := rt.load(oldA.ID); err != nil {
		t.Fatalf("old container should stay intact on cancel: %v", err)
	}
	if _, err := rt.load(newA.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("new container should be removed on cancel, got %v", err)
	}

	// (b) Concurrently deleted target must NOT be resurrected and newCtr must be cleaned up.
	oldB, newB := allocPair("box-deleted", "tmp-deleted")
	if err := rt.Remove(context.Background(), oldB.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.commitRollbackCutover(context.Background(), oldB, newB); err == nil {
		t.Fatal("expected error when target container was deleted concurrently")
	}
	if _, err := os.Stat(rt.dir(oldB.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("deleted container dir must not be recreated: err=%v", err)
	}
	if _, err := rt.load(newB.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("new container should be cleaned up when target vanished: err=%v", err)
	}

	// (c) Concurrently renamed target fails cleanly without touching renamed target.
	oldC, newC := allocPair("box-renamed", "tmp-renamed")
	if err := rt.Rename(oldC.ID, "box-other-name"); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.commitRollbackCutover(context.Background(), oldC, newC); err == nil {
		t.Fatal("expected error when target container was renamed concurrently")
	}
	if cur, err := rt.load(oldC.ID); err != nil || cur.Name != "box-other-name" {
		t.Fatalf("renamed container altered: cur=%+v err=%v", cur, err)
	}
	if _, err := rt.load(newC.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("new container should be cleaned up when target renamed: err=%v", err)
	}

	// (d) Happy path atomically replaces oldD with newD bound to oldD's logical name.
	oldD, newD := allocPair("box-ok", "tmp-ok")
	got, err := rt.commitRollbackCutover(context.Background(), oldD, newD)
	if err != nil {
		t.Fatalf("commitRollbackCutover happy path: %v", err)
	}
	if got.ID != newD.ID || got.Name != "box-ok" {
		t.Fatalf("unexpected cutover result: %+v", got)
	}
	if _, err := rt.load(oldD.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("oldD should be removed after cutover: %v", err)
	}
	if _, err := os.Stat(filepath.Join(rt.containersDir(), ".rm-"+oldD.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("tombstone should be cleaned up: %v", err)
	}
}

func TestRollbackBackendOSAndFixedPortValidation(t *testing.T) {
	rt, err := New(privateTempDir(t))
	if err != nil {
		t.Fatal(err)
	}
	curBackend := backendVZ
	otherBackend := backendKVM
	curArch := GuestArchARM64
	if err := checkSnapshotPlatform(backendKVM, goruntime.GOARCH); err == nil {
		curBackend = backendKVM
		otherBackend = backendVZ
		curArch = goruntime.GOARCH
	}

	writeSnap := func(name, backend, guestOS string) {
		dir := rt.snapshotDir(name)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := writeJSON(filepath.Join(dir, "snapshot.json"), &Snapshot{
			Name:     name,
			Image:    "linux-test:v1",
			OS:       guestOS,
			Arch:     curArch,
			RootUUID: "11223344-5566-4788-99aa-bbccddeeff01",
			Backend:  backend,
			CPUs:     2,
			MemoryMB: 512,
		}); err != nil {
			t.Fatal(err)
		}
	}

	writeSnap("snap-linux", curBackend, GuestOSLinux)
	writeSnap("snap-darwin", curBackend, GuestOSDarwin)
	writeSnap("snap-bad-os", curBackend, "plan9")

	// Invalid snapshot OS rejected on load.
	if _, err := rt.GetSnapshot("snap-bad-os"); err == nil {
		t.Fatal("expected GetSnapshot to reject unsupported OS")
	}

	// Backend mismatch rejected.
	cBackend, err := rt.allocate("c-backend", func(i *Info) error {
		i.OS = GuestOSLinux
		i.Arch = curArch
		i.Backend = otherBackend
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rt.Rollback(context.Background(), cBackend.Name, "snap-linux", RollbackOptions{}); err == nil || !strings.Contains(err.Error(), "backend") {
		t.Fatalf("expected backend mismatch error, got %v", err)
	}

	// OS mismatch rejected.
	cOS, err := rt.allocate("c-os", func(i *Info) error {
		i.OS = GuestOSLinux
		i.Arch = curArch
		i.Backend = curBackend
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rt.Rollback(context.Background(), cOS.Name, "snap-darwin", RollbackOptions{}); err == nil || !strings.Contains(err.Error(), "OS") {
		t.Fatalf("expected OS mismatch error, got %v", err)
	}

	// Fixed host port rejected cleanly.
	cPort, err := rt.allocate("c-port", func(i *Info) error {
		i.OS = GuestOSLinux
		i.Arch = curArch
		i.Backend = curBackend
		i.Ports = []engine.PortMapping{{HostIP: "127.0.0.1", HostPort: 18080, GuestPort: 80, Protocol: "tcp"}}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rt.Rollback(context.Background(), cPort.Name, "snap-linux", RollbackOptions{}); err == nil || !strings.Contains(err.Error(), "fixed host port") {
		t.Fatalf("expected fixed host port error, got %v", err)
	}
}

func TestDetectExt4UUIDGPTOverflowAndFIFONonBlock(t *testing.T) {
	dir := t.TempDir()
	// Craft a GPT disk with firstLBA = 1<<55 (would overflow int64(firstLBA)*512).
	disk := filepath.Join(dir, "gpt-overflow.img")
	buf := make([]byte, 8192)
	copy(buf[gptHeaderOffset:gptHeaderOffset+8], "EFI PART")
	binary.LittleEndian.PutUint64(buf[gptHeaderOffset+72:gptHeaderOffset+80], 2)   // partLBA = 2 (offset 1024)
	binary.LittleEndian.PutUint32(buf[gptHeaderOffset+80:gptHeaderOffset+84], 1)   // numParts = 1
	binary.LittleEndian.PutUint32(buf[gptHeaderOffset+84:gptHeaderOffset+88], 128) // entrySize = 128
	const hugeLBA uint64 = 1 << 55
	binary.LittleEndian.PutUint64(buf[1024+32:1024+40], hugeLBA)
	binary.LittleEndian.PutUint64(buf[1024+40:1024+48], hugeLBA+100)
	if err := os.WriteFile(disk, buf, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := DetectExt4UUID(disk); err == nil {
		t.Fatal("expected error for GPT with overflowing firstLBA")
	}

	f, err := os.Open(disk)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, ok, err := readExt4UUIDAt(f, -512); err != nil || ok {
		t.Fatalf("expected negative partOffset ignored, got ok=%v err=%v", ok, err)
	}
	if _, ok, err := readExt4UUIDAt(f, math.MaxInt64); err != nil || ok {
		t.Fatalf("expected MaxInt64 partOffset ignored, got ok=%v err=%v", ok, err)
	}

	// ValidateARM64Kernel & DetectExt4UUID must never block on a FIFO.
	fifo := filepath.Join(dir, "test.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateARM64Kernel(fifo); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("expected non-regular error for FIFO kernel, got %v", err)
	}
	if err := func() error { _, e := DetectExt4UUID(fifo); return e }(); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("expected non-regular error for FIFO disk, got %v", err)
	}
}

func TestImportLinuxAutoDetectUUIDAndRejectInvalidImageOS(t *testing.T) {
	home := privateTempDir(t)
	rt, err := New(home)
	if err != nil {
		t.Fatal(err)
	}
	src := t.TempDir()
	kernel := makeFakeARM64Kernel(t, src)
	wantBytes := [16]byte{0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x43, 0x44, 0x85, 0x66, 0x77, 0x88, 0x99, 0x00, 0x12, 0x34}
	disk := makeFakeExt4Disk(t, src, wantBytes)

	// Empty rootUUID auto-detects from staged disk.img inside private tmp dir.
	img, err := rt.ImportImageWithOS(context.Background(), "linux-auto:v1", disk, kernel, "", "", GuestOSLinux)
	if err != nil {
		t.Fatalf("ImportImageWithOS auto-detect: %v", err)
	}
	if img.RootUUID != "aabbccdd-1122-4344-8566-778899001234" {
		t.Fatalf("RootUUID = %q, want auto-detected UUID", img.RootUUID)
	}

	// Corrupted image.json OS fails closed on load.
	imgDir, err := rt.ImageDir("linux-auto:v1")
	if err != nil {
		t.Fatal(err)
	}
	if err := writeJSON(filepath.Join(imgDir, "image.json"), &imageJSON{
		Name: "linux-auto", Tag: "v1", OS: "invalid-os", RootUUID: img.RootUUID,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.Image(context.Background(), "linux-auto:v1"); err == nil {
		t.Fatal("expected rt.Image to reject invalid OS in image.json")
	}
}

func makeFakeX86BzImage(t *testing.T, dir string) string {
	t.Helper()
	buf := make([]byte, 4096)
	buf[x86SetupSectsOff] = 4
	binary.LittleEndian.PutUint16(buf[x86BootFlagOff:x86BootFlagOff+2], x86BootFlag)
	copy(buf[x86HdrMagicOff:x86HdrMagicOff+4], "HdrS")
	binary.LittleEndian.PutUint16(buf[x86ProtocolOff:x86ProtocolOff+2], 0x020f)
	binary.LittleEndian.PutUint16(buf[x86XloadFlagsOff:x86XloadFlagsOff+2], x86XlfKernel64)
	p := filepath.Join(dir, "vmlinuz")
	if err := os.WriteFile(p, buf, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDetectLinuxKernelArchAndAMD64ImportSaveLoad(t *testing.T) {
	src := t.TempDir()
	armK := makeFakeARM64Kernel(t, src)
	x86K := makeFakeX86BzImage(t, src)
	badK := filepath.Join(src, "bad-kernel")
	if err := os.WriteFile(badK, make([]byte, 1024), 0o600); err != nil {
		t.Fatal(err)
	}

	if arch, err := DetectLinuxKernelArch(armK); err != nil || arch != GuestArchARM64 {
		t.Fatalf("DetectLinuxKernelArch(arm64) = (%q, %v), want (%q, nil)", arch, err, GuestArchARM64)
	}
	if arch, err := DetectLinuxKernelArch(x86K); err != nil || arch != GuestArchAMD64 {
		t.Fatalf("DetectLinuxKernelArch(amd64) = (%q, %v), want (%q, nil)", arch, err, GuestArchAMD64)
	}
	if err := ValidateLinuxKernel(badK); err == nil {
		t.Fatal("expected ValidateLinuxKernel(bad) to fail")
	}

	// Per Linux Documentation/arch/arm64/booting.rst, image_size is at 0x10..0x18
	// and flags (bit 0 = big-endian) is at 0x18..0x20. Use literal offsets here so
	// a constant typo cannot mask a header-offset regression.
	armBE := filepath.Join(src, "Image-be")
	beBuf := make([]byte, 128)
	binary.LittleEndian.PutUint64(beBuf[0x10:0x18], 0x200000) // even image_size
	binary.LittleEndian.PutUint64(beBuf[0x18:0x20], 1)        // flags bit 0 = BE
	binary.LittleEndian.PutUint32(beBuf[0x38:0x3c], arm64Magic)
	if err := os.WriteFile(armBE, beBuf, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := DetectLinuxKernelArch(armBE); err == nil {
		t.Fatal("expected DetectLinuxKernelArch to reject big-endian ARM64 Image")
	}
	if err := ValidateARM64Kernel(armBE); err == nil {
		t.Fatal("expected ValidateARM64Kernel to reject big-endian ARM64 Image")
	}

	armOddSizeLE := filepath.Join(src, "Image-le-odd-size")
	leBuf := make([]byte, 128)
	binary.LittleEndian.PutUint64(leBuf[0x10:0x18], 1) // odd image_size at 0x10
	binary.LittleEndian.PutUint64(leBuf[0x18:0x20], 0) // flags bit 0 = LE at 0x18
	binary.LittleEndian.PutUint32(leBuf[0x38:0x3c], arm64Magic)
	if err := os.WriteFile(armOddSizeLE, leBuf, 0o600); err != nil {
		t.Fatal(err)
	}
	if arch, err := DetectLinuxKernelArch(armOddSizeLE); err != nil || arch != GuestArchARM64 {
		t.Fatalf("DetectLinuxKernelArch(arm64 LE odd image_size) = (%q, %v), want (%q, nil)", arch, err, GuestArchARM64)
	}
	if err := ValidateARM64Kernel(armOddSizeLE); err != nil {
		t.Fatalf("ValidateARM64Kernel(arm64 LE odd image_size) unexpected error: %v", err)
	}

	x86Old := filepath.Join(src, "vmlinuz-old")
	oldBuf := make([]byte, 4096)
	oldBuf[x86SetupSectsOff] = 4
	binary.LittleEndian.PutUint16(oldBuf[x86BootFlagOff:x86BootFlagOff+2], x86BootFlag)
	copy(oldBuf[x86HdrMagicOff:x86HdrMagicOff+4], "HdrS")
	binary.LittleEndian.PutUint16(oldBuf[x86ProtocolOff:x86ProtocolOff+2], 0x0204)
	if err := os.WriteFile(x86Old, oldBuf, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := DetectLinuxKernelArch(x86Old); err == nil {
		t.Fatal("expected DetectLinuxKernelArch to reject protocol < 0x0206 bzImage")
	}

	x86Trunc := filepath.Join(src, "vmlinuz-trunc")
	truncBuf := make([]byte, 5*512+x86Startup64Off)
	truncBuf[x86SetupSectsOff] = 4
	binary.LittleEndian.PutUint16(truncBuf[x86BootFlagOff:x86BootFlagOff+2], x86BootFlag)
	copy(truncBuf[x86HdrMagicOff:x86HdrMagicOff+4], "HdrS")
	binary.LittleEndian.PutUint16(truncBuf[x86ProtocolOff:x86ProtocolOff+2], 0x020f)
	binary.LittleEndian.PutUint16(truncBuf[x86XloadFlagsOff:x86XloadFlagsOff+2], x86XlfKernel64)
	if err := os.WriteFile(x86Trunc, truncBuf, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := DetectLinuxKernelArch(x86Trunc); err == nil {
		t.Fatal("expected DetectLinuxKernelArch to reject truncated bzImage payload")
	}

	x8632 := filepath.Join(src, "vmlinuz-32")
	x32Buf := make([]byte, 4096)
	x32Buf[x86SetupSectsOff] = 4
	binary.LittleEndian.PutUint16(x32Buf[x86BootFlagOff:x86BootFlagOff+2], x86BootFlag)
	copy(x32Buf[x86HdrMagicOff:x86HdrMagicOff+4], "HdrS")
	binary.LittleEndian.PutUint16(x32Buf[x86ProtocolOff:x86ProtocolOff+2], 0x020f)
	if err := os.WriteFile(x8632, x32Buf, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := DetectLinuxKernelArch(x8632); err == nil {
		t.Fatal("expected DetectLinuxKernelArch to reject 32-bit xloadflags=0 bzImage")
	}

	if err := checkGuestPlatformForHost(backendVZ, GuestOSLinux, GuestArchAMD64, GuestArchARM64); err == nil {
		t.Fatal("expected vz backend to reject amd64 guest")
	}
	if err := checkGuestPlatformForHost(backendQEMU, GuestOSLinux, GuestArchAMD64, GuestArchARM64); err == nil {
		t.Fatal("expected qemu backend to reject amd64 guest")
	}
	if err := checkGuestPlatformForHost(backendKVM, GuestOSDarwin, GuestArchAMD64, GuestArchAMD64); err == nil {
		t.Fatal("expected kvm on amd64 to reject darwin guest")
	}
	if err := checkGuestPlatformForHost(backendKVM, GuestOSLinux, GuestArchAMD64, GuestArchARM64); err == nil {
		t.Fatal("expected kvm on arm64 to reject amd64 guest")
	}
	if err := checkGuestPlatformForHost(backendKVM, GuestOSLinux, GuestArchAMD64, GuestArchAMD64); err != nil {
		t.Fatalf("expected kvm on amd64 to accept linux/amd64: %v", err)
	}

	if _, err := ociParseConfig([]byte(`{"rootUUID":"aabbccdd-1122-4344-8566-778899001234","arch":"amd64"}`)); err == nil {
		t.Fatal("expected ociParseConfig to reject darwin/amd64")
	}
	if raw, err := ociConfig(&imageJSON{
		RootUUID: "aabbccdd-1122-4344-8566-778899001234",
		OS:       GuestOSLinux,
		Arch:     "x86_64",
	}); err != nil || !bytes.Contains(raw, []byte(`"arch":"amd64"`)) {
		t.Fatalf("ociConfig(x86_64) = (%s, %v), want normalized amd64", raw, err)
	}

	rt1, err := New(privateTempDir(t))
	if err != nil {
		t.Fatal(err)
	}
	disk := makeFakeExt4Disk(t, src, [16]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x47, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x02})
	img, err := rt1.ImportImageWithOS(context.Background(), "linux-x86:v1", disk, x86K, "", "", GuestOSLinux)
	if err != nil {
		t.Fatalf("ImportImageWithOS(amd64): %v", err)
	}
	if img.OS != GuestOSLinux || img.Arch != GuestArchAMD64 {
		t.Fatalf("imported image = %+v, want OS=%q Arch=%q", img, GuestOSLinux, GuestArchAMD64)
	}

	rt1.Backend = backendVZ
	if _, err := rt1.prepare(context.Background(), engine.CreateOptions{Image: "linux-x86:v1", Name: "x86-on-vz"}); err == nil {
		t.Fatal("expected prepare() to reject amd64 image on vz backend before allocating container")
	}
	if entries, _ := os.ReadDir(rt1.containersDir()); len(entries) != 0 {
		t.Fatalf("expected zero containers allocated on failed prepare(), found %d", len(entries))
	}

	var tarBuf bytes.Buffer
	if err := rt1.SaveImages(context.Background(), &tarBuf, []string{"linux-x86:v1"}); err != nil {
		t.Fatalf("SaveImages(amd64): %v", err)
	}
	rt2, err := New(privateTempDir(t))
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := rt2.LoadImages(context.Background(), &tarBuf)
	if err != nil {
		t.Fatalf("LoadImages(amd64): %v", err)
	}
	if len(loaded) != 1 {
		t.Fatalf("loaded = %v, want 1 image", loaded)
	}
	gotImg, err := rt2.Image(context.Background(), loaded[0])
	if err != nil {
		t.Fatalf("rt2.Image(%q): %v", loaded[0], err)
	}
	if gotImg.OS != GuestOSLinux || gotImg.Arch != GuestArchAMD64 {
		t.Fatalf("loaded amd64 image = %+v, want OS=linux Arch=amd64", gotImg)
	}
}

func TestForkManyUncappedCountAndDynamicWorkers(t *testing.T) {
	if MaxSafeForkCount != 65536 {
		t.Fatalf("MaxSafeForkCount = %d, want 65536", MaxSafeForkCount)
	}
	if got := defaultForkWorkers(1); got != 8 {
		t.Errorf("defaultForkWorkers(1) = %d, want 8", got)
	}
	if got := defaultForkWorkers(4); got != 8 {
		t.Errorf("defaultForkWorkers(4) = %d, want 8", got)
	}
	if got := defaultForkWorkers(32); got != 32 {
		t.Errorf("defaultForkWorkers(32) = %d, want 32", got)
	}
	if got := maxForkWorkersForCPUs(0); got != 64 {
		t.Errorf("maxForkWorkersForCPUs(0) = %d, want 64", got)
	}
	if got := maxForkWorkersForCPUs(4); got != 64 {
		t.Errorf("maxForkWorkersForCPUs(4) = %d, want 64", got)
	}
	if got := maxForkWorkersForCPUs(32); got != 128 {
		t.Errorf("maxForkWorkersForCPUs(32) = %d, want 128", got)
	}
	if got := maxForkWorkersForCPUs(128); got != 512 {
		t.Errorf("maxForkWorkersForCPUs(128) = %d, want 512", got)
	}
	if got := maxForkWorkersForCPUs(math.MaxInt); got != math.MaxInt {
		t.Errorf("maxForkWorkersForCPUs(MaxInt) = %d, want MaxInt", got)
	}

	rt, err := New(privateTempDir(t))
	if err != nil {
		t.Fatal(err)
	}
	// count=300 must bypass the old 256 cap and reach snapshot lookup (missing snapshot error).
	_, err = rt.ForkMany(context.Background(), "missing-snap-300", 300, ForkManyOptions{})
	if err == nil || strings.Contains(err.Error(), "must be between") {
		t.Fatalf("ForkMany(count=300) err = %v, want missing-snapshot error rather than count-cap rejection", err)
	}
	// Explicit control-plane quota enforces tighter bound while count == quota passes validation.
	_, err = rt.ForkMany(context.Background(), "missing-snap-q", 11, ForkManyOptions{MaxForkCount: 10})
	if err == nil || !strings.Contains(err.Error(), "must be between 1 and 10") {
		t.Fatalf("ForkMany(count=11, MaxForkCount=10) err = %v, want quota error", err)
	}
	_, err = rt.ForkMany(context.Background(), "missing-snap-q", 10, ForkManyOptions{MaxForkCount: 10})
	if err == nil || strings.Contains(err.Error(), "must be between") {
		t.Fatalf("ForkMany(count=10, MaxForkCount=10) err = %v, want missing-snapshot error", err)
	}
}
