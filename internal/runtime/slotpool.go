package runtime

import (
	"bufio"
	"container/list"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"hash/fnv"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/kido-sh/kido/internal/engine"
	"golang.org/x/sys/unix"
)

const (
	DefaultSlotPoolSize    = 2
	DefaultSlotIdleTimeout = 10 * time.Minute
	DefaultSlotMaxRAMMiB   = 65536

	snapshotStateMagic          = "KIDOSNP1"
	snapshotStateVersion        = 1
	snapshotStateVersionX86MSIX = 2
	snapshotStateHeaderSize     = 20
	snapshotMaxStatePayload     = 16 << 20
	snapshotArchAArch64         = 1
	snapshotArchHVFAArch64      = 2
	snapshotArchX86_64          = 3
	snapshotIrqChipAPIC         = 4
	snapshotRAMBase             = 0x4000_0000
	snapshotX86RAMBase          = 0
	snapshotMinRAMBytes         = 64 << 20
	snapshotMaxRAMBytes         = 256 << 40
	snapshotMaxCPUs             = 4096

	arm64EcamHighBase  = 0x40_1000_0000
	arm64EcamHighSize  = 0x1000_0000
	arm64MMIO64Full    = 0x80_0000_0000
	arm6440BitMaxRAM   = arm64EcamHighBase - snapshotRAMBase
	arm64AutoMaxRAMMiB = int(arm6440BitMaxRAM >> 20)
	x86PCIHoleStart    = 0xc000_0000
	x86PCIHoleSize     = 0x4000_0000
	x86HighRAMBase     = x86PCIHoleStart + x86PCIHoleSize
	x86AutoMaxRAMMiB   = int(((1 << 39) - x86PCIHoleSize) >> 20)

	hotsetMagic            = "KIDOHOT1"
	hotsetVersion          = 1
	hotsetHeaderSize       = 20
	hotsetMaxExtents       = 4096
	hotsetMaxPrefaultBytes = 64 << 20

	minCachedSnapshots = 32
	maxSafeCachedSnaps = 16384
	cacheFDReserve     = 128
	maxSlotClaimRPC    = 64 << 10
	slotPollSliceMS    = 50
)

func defaultSlotMaxRAMMiBFor(hostBytes uint64, goarch string) int {
	archCap := arm64AutoMaxRAMMiB
	if goarch == GuestArchAMD64 {
		archCap = x86AutoMaxRAMMiB
	}
	want := DefaultSlotMaxRAMMiB
	if hostMiB := hostBytes >> 20; hostMiB > uint64(want) {
		if hostMiB > uint64(archCap) {
			want = archCap
		} else {
			want = int(hostMiB)
		}
	}
	if want > archCap {
		want = archCap
	}
	return want
}

// ProbeDefaultSlotMaxRAMMiB derives a zero-RSS MAP_NORESERVE VA hole ceiling
// from host physical RAM, clamped to the arch-safe baseline IPA/phys width.
func ProbeDefaultSlotMaxRAMMiB() int {
	return defaultSlotMaxRAMMiBFor(hostTotalRAMBytes(), goruntime.GOARCH)
}

func maxCachedSnapshotsForNofile(nofile uint64) int {
	if nofile == 0 {
		return minCachedSnapshots
	}
	if nofile <= cacheFDReserve {
		return max(8, int(nofile/4))
	}
	avail := (nofile - cacheFDReserve) / 4
	if avail > maxSafeCachedSnaps {
		return maxSafeCachedSnaps
	}
	if avail < minCachedSnapshots {
		return minCachedSnapshots
	}
	return int(avail)
}

// DefaultMaxCachedSnapshots returns the default snapshot cache capacity scaled from RLIMIT_NOFILE.
func DefaultMaxCachedSnapshots() int {
	return maxCachedSnapshotsForNofile(probeNofileLimit())
}

func snapshotMaxRAMForMeta(archID uint32, ipaBits uint32) uint64 {
	if ipaBits < 32 {
		return 0
	}
	switch archID {
	case snapshotArchAArch64, snapshotArchHVFAArch64:
		if ipaBits < 40 {
			return (uint64(1) << ipaBits) - snapshotRAMBase
		}
		if ipaBits < 42 {
			return arm6440BitMaxRAM
		}
		eff := min(ipaBits, uint32(48))
		limit := uint64(1) << eff
		reserved := uint64(arm64MMIO64Full) + uint64(arm64EcamHighSize) + uint64(snapshotRAMBase)
		if limit <= reserved {
			return 0
		}
		return min(limit-reserved, snapshotMaxRAMBytes)
	case snapshotArchX86_64:
		bits := min(ipaBits, uint32(52))
		maxGPA := uint64(1) << bits
		if maxGPA <= x86PCIHoleStart {
			return maxGPA
		}
		if maxGPA <= x86HighRAMBase {
			return x86PCIHoleStart
		}
		return min(maxGPA-x86PCIHoleSize, snapshotMaxRAMBytes)
	default:
		return 0
	}
}

func expectedHostSnapshotArch(goos, goarch string) (uint32, error) {
	switch goos {
	case "linux":
		switch goarch {
		case GuestArchARM64:
			return snapshotArchAArch64, nil
		case GuestArchAMD64:
			return snapshotArchX86_64, nil
		}
	case "darwin":
		if goarch == GuestArchARM64 {
			return snapshotArchHVFAArch64, nil
		}
	}
	return 0, fmt.Errorf("snapshot slot pool is not supported on %s/%s", goos, goarch)
}

// DefaultSlotPoolShapes returns the default vCPU shapes pre-warmed by kido-d.
func DefaultSlotPoolShapes() []int {
	return []int{2, 4}
}

// ForkRPCRequest carries the parameters for a direct kido-d FORK RPC.
type ForkRPCRequest struct {
	Source         string               `json:"source"`
	Name           string               `json:"name,omitempty"`
	Ports          []engine.PortMapping `json:"ports,omitempty"`
	Network        string               `json:"network,omitempty"`
	NetEgress      string               `json:"netEgress,omitempty"`
	EnvNetEgress   string               `json:"envNetEgress,omitempty"`
	AutoRemove     bool                 `json:"autoRemove,omitempty"`
	NoDaemon       bool                 `json:"noDaemon,omitempty"`
	DiskMode       string               `json:"diskMode,omitempty"`
	DiskPreset     string               `json:"diskPreset,omitempty"`
	DiskConf       string               `json:"diskConf,omitempty"`
	DiskOpts       []string             `json:"diskOpts,omitempty"`
	DiskRAMBudget  string               `json:"diskRamBudget,omitempty"`
	DiskQuota      string               `json:"diskQuota,omitempty"`
	Hugepages      bool                 `json:"hugepages,omitempty"`
	Isolation      string               `json:"isolation,omitempty"`
	TenantID       string               `json:"tenantId,omitempty"`
	CgroupLimits   *CgroupLimits        `json:"cgroupLimits,omitempty"`
	Headless       bool                 `json:"headless,omitempty"`
	Display        bool                 `json:"display,omitempty"`
	DisplayCapture string               `json:"displayCapture,omitempty"`
}

// ForkRPCResult describes the running forked container returned by a direct kido-d FORK RPC.
type ForkRPCResult struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	State          string `json:"state"`
	Image          string `json:"image,omitempty"`
	OS             string `json:"os,omitempty"`
	Backend        string `json:"backend,omitempty"`
	PID            int    `json:"pid,omitempty"`
	AgentPort      int    `json:"agentPort,omitempty"`
	GuestIP        string `json:"guestIP,omitempty"`
	GuestMAC       string `json:"guestMAC,omitempty"`
	DiskMode       string `json:"diskMode,omitempty"`
	Isolation      string `json:"isolation,omitempty"`
	ForkDurationNs int64  `json:"forkDurationNs,omitempty"`
}

// RollbackRPCRequest carries the parameters for a direct kido-d ROLLBACK RPC.
type RollbackRPCRequest struct {
	Container      string   `json:"container"`
	Snapshot       string   `json:"snapshot"`
	NoDaemon       bool     `json:"noDaemon,omitempty"`
	NetEgress      string   `json:"netEgress,omitempty"`
	EnvNetEgress   string   `json:"envNetEgress,omitempty"`
	DiskMode       string   `json:"diskMode,omitempty"`
	DiskPreset     string   `json:"diskPreset,omitempty"`
	DiskConf       string   `json:"diskConf,omitempty"`
	DiskOpts       []string `json:"diskOpts,omitempty"`
	DiskRAMBudget  string   `json:"diskRamBudget,omitempty"`
	DiskQuota      string   `json:"diskQuota,omitempty"`
	Hugepages      bool     `json:"hugepages,omitempty"`
	Isolation      string   `json:"isolation,omitempty"`
	TenantID       string   `json:"tenantId,omitempty"`
	Headless       bool     `json:"headless,omitempty"`
	Display        bool     `json:"display,omitempty"`
	DisplayCapture string   `json:"displayCapture,omitempty"`
}

// RollbackRPCResult describes the restored container returned by a direct kido-d ROLLBACK RPC.
type RollbackRPCResult struct {
	ID         string `json:"id"`
	PreviousID string `json:"previousId,omitempty"`
	Name       string `json:"name"`
	Snapshot   string `json:"snapshot"`
	State      string `json:"state"`
	Backend    string `json:"backend,omitempty"`
	PID        int    `json:"pid,omitempty"`
	AgentPort  int    `json:"agentPort,omitempty"`
	DurationNs int64  `json:"durationNs,omitempty"`
}

// SlotClaimRPC is the local JSON RPC request sent by kido CLI or DaemonClient to kido-d.
type SlotClaimRPC struct {
	Op                string              `json:"op"`
	TenantID          string              `json:"tenantId,omitempty"`
	VMID              string              `json:"vmId,omitempty"`
	CgroupLimits      *CgroupLimits       `json:"cgroupLimits,omitempty"`
	Source            string              `json:"source,omitempty"`
	SnapDir           string              `json:"snapDir,omitempty"`
	WorkDir           string              `json:"workDir,omitempty"`
	CPUs              int                 `json:"cpus,omitempty"`
	DiskMode          string              `json:"diskMode,omitempty"`
	DiskPath          string              `json:"diskPath,omitempty"`
	DiskBase          string              `json:"diskBase,omitempty"`
	DiskLayers        []string            `json:"diskLayers,omitempty"`
	CowStore          string              `json:"cowStore,omitempty"`
	DiskPreset        string              `json:"diskPreset,omitempty"`
	DiskConf          string              `json:"diskConf,omitempty"`
	DiskOpts          []string            `json:"diskOpts,omitempty"`
	DiskCow3Arena     string              `json:"diskCow3Arena,omitempty"`
	DiskCow3Snap      uint64              `json:"diskCow3Snap,omitempty"`
	DiskCow3TipFile   string              `json:"diskCow3TipFile,omitempty"`
	DiskKeyFile       string              `json:"diskKeyFile,omitempty"`
	DiskRAMBudget     int64               `json:"diskRamBudget,omitempty"`
	DiskRAMBudgetSet  bool                `json:"diskRamBudgetSet,omitempty"`
	DiskQuota         int64               `json:"diskQuota,omitempty"`
	DiskQuotaSet      bool                `json:"diskQuotaSet,omitempty"`
	MAC               string              `json:"mac,omitempty"`
	Forwards          []string            `json:"forwards,omitempty"`
	Restrict          bool                `json:"restrict,omitempty"`
	NetUnix           string              `json:"netUnix,omitempty"`
	NetEgress         string              `json:"netEgress,omitempty"`
	ConsoleLog        string              `json:"consoleLog,omitempty"`
	StateFile         string              `json:"stateFile,omitempty"`
	ControlSock       string              `json:"controlSock,omitempty"`
	PinCPUs           string              `json:"pinCPUs,omitempty"`
	Hugepages         bool                `json:"hugepages,omitempty"`
	Isolation         string              `json:"isolation,omitempty"`
	CoreSchedSharePID int                 `json:"coreSchedSharePid,omitempty"`
	LandlockRW        []string            `json:"landlockRw,omitempty"`
	ExtraDisks        []SnapshotDisk      `json:"extraDisks,omitempty"`
	Fork              *ForkRPCRequest     `json:"fork,omitempty"`
	Rollback          *RollbackRPCRequest `json:"rollback,omitempty"`
}

// SlotClaimResponse is the reply from kido-d to kido CLI or DaemonClient.
type SlotClaimResponse struct {
	OK       bool               `json:"ok"`
	Error    string             `json:"error,omitempty"`
	PID      int                `json:"pid,omitempty"`
	PIDStart int64              `json:"pidStart,omitempty"`
	Status   *SlotDaemonStatus  `json:"status,omitempty"`
	Fork     *ForkRPCResult     `json:"fork,omitempty"`
	Rollback *RollbackRPCResult `json:"rollback,omitempty"`
}

// SlotDaemonStatus summarizes live kido-d slot pool and snapshot cache state.
type SlotDaemonStatus struct {
	PID                int         `json:"pid"`
	Socket             string      `json:"socket"`
	PoolSize           int         `json:"poolSize"`
	MaxRAMMiB          int         `json:"maxRamMiB"`
	MaxCachedSnapshots int         `json:"maxCachedSnapshots,omitempty"`
	Isolation          string      `json:"isolation"`
	WarmSlots          map[int]int `json:"warmSlots"`
	CachedSnapshots    int         `json:"cachedSnapshots"`
	CacheHits          uint64      `json:"cacheHits"`
	CacheMisses        uint64      `json:"cacheMisses"`
	ClaimsServed       uint64      `json:"claimsServed"`
	ForksServed        uint64      `json:"forksServed"`
	StartedAt          time.Time   `json:"startedAt"`
}

// WarmSlot represents a single pre-warmed, empty, one-shot KVM VM process waiting on CtrlFD.
// Slots are NEVER recycled after a VM exits.
type WarmSlot struct {
	PID       int
	PIDStart  int64
	CPUs      int
	GIC       string
	IPABits   int
	PageSize  int
	MaxRAMMiB int
	CtrlFD    int
	CreatedAt time.Time
	CloseFn   func()

	mu     sync.Mutex
	closed bool
}

// Detach closes the daemon's control socket after a successful claim handoff.
// The claimed VM continues running independently until exit and is never returned to the pool.
func (s *WarmSlot) Detach() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	if s.CtrlFD >= 0 {
		_ = unix.Close(s.CtrlFD)
		s.CtrlFD = -1
	}
}

// CloseAndDiscard closes CtrlFD (causing an unclaimed slot to exit cleanly on EOF) and runs CloseFn.
func (s *WarmSlot) CloseAndDiscard() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	fd := s.CtrlFD
	s.CtrlFD = -1
	fn := s.CloseFn
	s.mu.Unlock()

	if fd >= 0 {
		_ = unix.Close(fd)
	}
	if fn != nil {
		fn()
	}
}

// SlotSpawner creates one pre-warmed empty slot for the requested vCPU shape.
type SlotSpawner func(ctx context.Context, cfg SlotPoolConfig, cpus int) (*WarmSlot, error)

// ForkRPCHandler overrides direct FORK RPC execution for testing.
type ForkRPCHandler func(ctx context.Context, req *ForkRPCRequest) (*ForkRPCResult, error)

// SlotPoolConfig configures SlotPoolDaemon.
type SlotPoolConfig struct {
	Home               string
	SocketPath         string
	VMMPath            string
	PoolSize           int
	Shapes             []int
	MaxRAMMiB          int
	MaxCachedSnapshots int
	IdleTimeout        time.Duration
	Isolation          string
	CgroupManager      *CgroupManager
	Spawner            SlotSpawner
	ForkHandler        ForkRPCHandler
}

// CachedSnapshot holds immutable validated metadata and a pinned read-only directory fd for a snapshot.
type CachedSnapshot struct {
	SnapDir      string
	DirFD        int
	DirDev       uint64
	DirIno       uint64
	StateIno     uint64
	StateSize    int64
	StateMtime   int64
	RAMIno       uint64
	RAMSize      uint64
	ArchID       uint32
	NumCPUs      int
	GICVersion   string
	IPABits      uint32
	PageSize     uint32
	HasHotset    bool
	HotsetIno    uint64
	HotsetSize   int64
	TargetPinned *engine.TargetDescriptor
	TenantLabel  string

	fdMu   sync.RWMutex
	closed bool
}

func (c *CachedSnapshot) sameIdentity(dirSt, stateSt unix.Stat_t) bool {
	return c.DirDev == uint64(dirSt.Dev) &&
		c.DirIno == uint64(dirSt.Ino) &&
		c.StateIno == uint64(stateSt.Ino) &&
		c.StateSize == stateSt.Size &&
		c.StateMtime == statMtimeNano(stateSt)
}

func (c *CachedSnapshot) openClaimFDsRLocked() (ramFD, stateFD, hotsetFD int, err error) {
	if c.closed || c.DirFD < 0 {
		return -1, -1, -1, errors.New("cached snapshot directory fd closed")
	}
	hotsetFD = -1
	ramFD, ramSt, err := openAtNoFollowRO(c.DirFD, "ram.bin")
	if err != nil {
		return -1, -1, -1, fmt.Errorf("open snapshot ram.bin: %w", err)
	}
	if uint64(ramSt.Ino) != c.RAMIno || uint64(ramSt.Size) != c.RAMSize {
		_ = unix.Close(ramFD)
		return -1, -1, -1, errors.New("snapshot ram.bin changed on disk; refusing stale cache entry")
	}
	stateFD, stateSt, err := openAtNoFollowRO(c.DirFD, "state.bin")
	if err != nil {
		_ = unix.Close(ramFD)
		return -1, -1, -1, fmt.Errorf("open snapshot state.bin: %w", err)
	}
	if uint64(stateSt.Ino) != c.StateIno || stateSt.Size != c.StateSize {
		_ = unix.Close(ramFD)
		_ = unix.Close(stateFD)
		return -1, -1, -1, errors.New("snapshot state.bin changed on disk; refusing stale cache entry")
	}
	if c.HasHotset {
		var hSt unix.Stat_t
		hotsetFD, hSt, err = openAtNoFollowRO(c.DirFD, "hotset.bin")
		if err != nil {
			_ = unix.Close(ramFD)
			_ = unix.Close(stateFD)
			return -1, -1, -1, fmt.Errorf("open snapshot hotset.bin: %w", err)
		}
		if uint64(hSt.Ino) != c.HotsetIno || hSt.Size != c.HotsetSize {
			_ = unix.Close(ramFD)
			_ = unix.Close(stateFD)
			_ = unix.Close(hotsetFD)
			return -1, -1, -1, errors.New("snapshot hotset.bin changed on disk; refusing stale cache entry")
		}
	}
	return ramFD, stateFD, hotsetFD, nil
}

// OpenClaimFDs opens fresh per-claim read-only O_NOFOLLOW fds anchored to the pinned snapshot DirFD
// so every concurrent fork receives independent file offsets starting at 0 without re-traversing paths.
func (c *CachedSnapshot) OpenClaimFDs() (ramFD, stateFD, hotsetFD int, err error) {
	c.fdMu.RLock()
	defer c.fdMu.RUnlock()
	return c.openClaimFDsRLocked()
}

func (c *CachedSnapshot) closeFD() {
	c.fdMu.Lock()
	defer c.fdMu.Unlock()
	if !c.closed && c.DirFD >= 0 {
		_ = unix.Close(c.DirFD)
		c.DirFD = -1
	}
	c.closed = true
}

func isEphemeralSnapDir(clean string) bool {
	return strings.HasPrefix(filepath.Base(clean), ".ephem-")
}

type snapCacheEntry struct {
	key  string
	snap *CachedSnapshot
	elem *list.Element
}

// SnapshotPoolCache validates snapshot metadata once per unique snapshot directory and caches
// immutable descriptors with bounded O(1) LRU eviction.
type SnapshotPoolCache struct {
	mu      sync.Mutex
	max     int
	entries map[string]*snapCacheEntry
	lru     *list.List
	hits    uint64
	misses  uint64
}

// NewSnapshotPoolCache constructs a bounded immutable snapshot cache.
// When maxEntries <= 0, capacity scales dynamically from RLIMIT_NOFILE.
func NewSnapshotPoolCache(maxEntries int) *SnapshotPoolCache {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxCachedSnapshots()
	}
	if maxEntries > maxSafeCachedSnaps {
		maxEntries = maxSafeCachedSnaps
	}
	return &SnapshotPoolCache{
		max:     maxEntries,
		entries: make(map[string]*snapCacheEntry, min(maxEntries, 64)),
		lru:     list.New(),
	}
}

// Cap returns the configured maximum cached snapshot entries.
func (c *SnapshotPoolCache) Cap() int {
	return c.max
}

// Close releases all pinned snapshot directory fds after waiting for in-flight OpenClaimFDs callers.
func (c *SnapshotPoolCache) Close() {
	c.mu.Lock()
	toClose := make([]*CachedSnapshot, 0, len(c.entries))
	for _, e := range c.entries {
		toClose = append(toClose, e.snap)
	}
	c.entries = make(map[string]*snapCacheEntry)
	c.lru.Init()
	c.mu.Unlock()
	for _, e := range toClose {
		e.closeFD()
	}
}

// Stats returns (count, hits, misses).
func (c *SnapshotPoolCache) Stats() (int, uint64, uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries), c.hits, c.misses
}

func (c *SnapshotPoolCache) insertOrReuseLocked(clean string, loaded *CachedSnapshot) (chosen *CachedSnapshot, toClose []*CachedSnapshot, reused bool) {
	if existing, ok := c.entries[clean]; ok {
		s := existing.snap
		if s.DirDev == loaded.DirDev &&
			s.DirIno == loaded.DirIno &&
			s.StateIno == loaded.StateIno &&
			s.StateSize == loaded.StateSize &&
			s.StateMtime == loaded.StateMtime {
			c.hits++
			c.lru.MoveToBack(existing.elem)
			return s, []*CachedSnapshot{loaded}, true
		}
		toClose = append(toClose, s)
		c.lru.Remove(existing.elem)
		delete(c.entries, clean)
	}
	c.misses++
	for len(c.entries) >= c.max && c.lru.Len() > 0 {
		front := c.lru.Front()
		victim := front.Value.(*snapCacheEntry)
		c.lru.Remove(front)
		delete(c.entries, victim.key)
		toClose = append(toClose, victim.snap)
	}
	entry := &snapCacheEntry{key: clean, snap: loaded}
	entry.elem = c.lru.PushBack(entry)
	c.entries[clean] = entry
	return loaded, toClose, false
}

// OpenClaimFDs atomically validates or retrieves snapDir and opens fresh per-claim fds while holding
// a read lock on the entry's DirFD so concurrent evictions or closes never race with openat.
// Ephemeral snapshot dirs (.ephem-*) are validated and closed immediately without polluting the LRU.
func (c *SnapshotPoolCache) OpenClaimFDs(snapDir string) (meta *CachedSnapshot, ramFD, stateFD, hotsetFD int, err error) {
	clean := filepath.Clean(snapDir)
	if !filepath.IsAbs(clean) {
		return nil, -1, -1, -1, fmt.Errorf("snapshot dir %q must be absolute", snapDir)
	}

	dirFD, dirSt, err := openDirNoFollowRO(clean)
	if err != nil {
		return nil, -1, -1, -1, fmt.Errorf("open read-only snapshot dir %s: %w", clean, err)
	}
	stateSt, err := fstatAtNoFollow(dirFD, "state.bin")
	if err != nil {
		_ = unix.Close(dirFD)
		return nil, -1, -1, -1, fmt.Errorf("stat snapshot state.bin: %w", err)
	}
	if stateSt.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(dirFD)
		return nil, -1, -1, -1, errors.New("snapshot state.bin is not a regular file")
	}

	if isEphemeralSnapDir(clean) {
		loaded, lerr := loadAndValidateSnapshotDir(clean, dirFD, dirSt)
		if lerr != nil {
			_ = unix.Close(dirFD)
			return nil, -1, -1, -1, lerr
		}
		defer loaded.closeFD()
		c.mu.Lock()
		c.misses++
		c.mu.Unlock()
		ramFD, stateFD, hotsetFD, err = loaded.OpenClaimFDs()
		if err != nil {
			return nil, -1, -1, -1, err
		}
		return loaded, ramFD, stateFD, hotsetFD, nil
	}

	c.mu.Lock()
	if existing, ok := c.entries[clean]; ok && existing.snap.sameIdentity(dirSt, stateSt) {
		_ = unix.Close(dirFD)
		c.hits++
		c.lru.MoveToBack(existing.elem)
		s := existing.snap
		// Acquire entry RLock before releasing cache mutex (strict lock order: c.mu -> entry.fdMu).
		s.fdMu.RLock()
		c.mu.Unlock()
		ramFD, stateFD, hotsetFD, err = s.openClaimFDsRLocked()
		s.fdMu.RUnlock()
		if err != nil {
			return nil, -1, -1, -1, err
		}
		return s, ramFD, stateFD, hotsetFD, nil
	}
	c.mu.Unlock()

	loaded, err := loadAndValidateSnapshotDir(clean, dirFD, dirSt)
	if err != nil {
		_ = unix.Close(dirFD)
		return nil, -1, -1, -1, err
	}

	c.mu.Lock()
	chosen, toClose, _ := c.insertOrReuseLocked(clean, loaded)
	chosen.fdMu.RLock()
	c.mu.Unlock()

	for _, old := range toClose {
		old.closeFD()
	}
	ramFD, stateFD, hotsetFD, err = chosen.openClaimFDsRLocked()
	chosen.fdMu.RUnlock()
	if err != nil {
		return nil, -1, -1, -1, err
	}
	return chosen, ramFD, stateFD, hotsetFD, nil
}

// GetOrLoad returns a validated immutable snapshot entry, validating from disk only on cache miss.
func (c *SnapshotPoolCache) GetOrLoad(snapDir string) (*CachedSnapshot, bool, error) {
	clean := filepath.Clean(snapDir)
	if !filepath.IsAbs(clean) {
		return nil, false, fmt.Errorf("snapshot dir %q must be absolute", snapDir)
	}

	dirFD, dirSt, err := openDirNoFollowRO(clean)
	if err != nil {
		return nil, false, fmt.Errorf("open read-only snapshot dir %s: %w", clean, err)
	}
	stateSt, err := fstatAtNoFollow(dirFD, "state.bin")
	if err != nil {
		_ = unix.Close(dirFD)
		return nil, false, fmt.Errorf("stat snapshot state.bin: %w", err)
	}
	if stateSt.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(dirFD)
		return nil, false, errors.New("snapshot state.bin is not a regular file")
	}

	if isEphemeralSnapDir(clean) {
		loaded, lerr := loadAndValidateSnapshotDir(clean, dirFD, dirSt)
		if lerr != nil {
			_ = unix.Close(dirFD)
			return nil, false, lerr
		}
		c.mu.Lock()
		c.misses++
		c.mu.Unlock()
		loaded.closeFD()
		return loaded, false, nil
	}

	c.mu.Lock()
	if existing, ok := c.entries[clean]; ok && existing.snap.sameIdentity(dirSt, stateSt) {
		_ = unix.Close(dirFD)
		c.hits++
		c.lru.MoveToBack(existing.elem)
		s := existing.snap
		c.mu.Unlock()
		return s, true, nil
	}
	c.mu.Unlock()

	loaded, err := loadAndValidateSnapshotDir(clean, dirFD, dirSt)
	if err != nil {
		_ = unix.Close(dirFD)
		return nil, false, err
	}

	c.mu.Lock()
	chosen, toClose, reused := c.insertOrReuseLocked(clean, loaded)
	c.mu.Unlock()
	for _, old := range toClose {
		old.closeFD()
	}
	return chosen, reused, nil
}

func loadAndValidateSnapshotDir(clean string, dirFD int, dirSt unix.Stat_t) (*CachedSnapshot, error) {
	stateFD, stateSt, err := openAtNoFollowRO(dirFD, "state.bin")
	if err != nil {
		return nil, fmt.Errorf("open snapshot state.bin: %w", err)
	}
	stateRaw, readErr := readFDAllBounded(stateFD, snapshotStateHeaderSize+snapshotMaxStatePayload)
	_ = unix.Close(stateFD)
	if readErr != nil {
		return nil, fmt.Errorf("read snapshot state.bin: %w", readErr)
	}
	meta, err := validateSnapshotStateHeaderAndMeta(stateRaw)
	if err != nil {
		return nil, fmt.Errorf("validate snapshot state.bin: %w", err)
	}
	wantArch, err := expectedHostSnapshotArch(goruntime.GOOS, goruntime.GOARCH)
	if err != nil {
		return nil, err
	}
	if meta.archID != wantArch {
		return nil, fmt.Errorf("snapshot arch %d does not match host %s/%s (expected %d)", meta.archID, goruntime.GOOS, goruntime.GOARCH, wantArch)
	}

	ramFD, ramSt, err := openAtNoFollowRO(dirFD, "ram.bin")
	if err != nil {
		return nil, fmt.Errorf("open snapshot ram.bin: %w", err)
	}
	_ = unix.Close(ramFD)
	if uint64(ramSt.Size) != meta.ramSize {
		return nil, fmt.Errorf("snapshot ram.bin size %d does not match state.bin ram_size %d", ramSt.Size, meta.ramSize)
	}

	entry := &CachedSnapshot{
		SnapDir:    clean,
		DirFD:      dirFD,
		DirDev:     uint64(dirSt.Dev),
		DirIno:     uint64(dirSt.Ino),
		StateIno:   uint64(stateSt.Ino),
		StateSize:  stateSt.Size,
		StateMtime: statMtimeNano(stateSt),
		RAMIno:     uint64(ramSt.Ino),
		RAMSize:    meta.ramSize,
		ArchID:     meta.archID,
		NumCPUs:    meta.numCPUs,
		GICVersion: meta.gicVersion,
		IPABits:    meta.ipaBits,
		PageSize:   meta.pageSize,
	}

	hotFD, hotSt, err := openAtNoFollowRO(dirFD, "hotset.bin")
	if err == nil {
		hotRaw, hErr := readFDAllBounded(hotFD, hotsetHeaderSize+hotsetMaxExtents*16)
		_ = unix.Close(hotFD)
		if hErr != nil {
			return nil, fmt.Errorf("read snapshot hotset.bin: %w", hErr)
		}
		if err := validateHotSetBytes(hotRaw, meta.ramSize); err != nil {
			return nil, fmt.Errorf("validate snapshot hotset.bin: %w", err)
		}
		entry.HasHotset = true
		entry.HotsetIno = uint64(hotSt.Ino)
		entry.HotsetSize = hotSt.Size
	} else if !errors.Is(err, syscall.ENOENT) && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("open snapshot hotset.bin: %w", err)
	}

	snapJSONFD, _, err := openAtNoFollowRO(dirFD, "snapshot.json")
	if err == nil {
		snapRaw, sErr := readFDAllBounded(snapJSONFD, 1<<20)
		_ = unix.Close(snapJSONFD)
		if sErr != nil {
			return nil, fmt.Errorf("read snapshot snapshot.json: %w", sErr)
		}
		var snapMeta Snapshot
		if jErr := decodeSnapshotJSON(snapRaw, &snapMeta); jErr != nil {
			return nil, fmt.Errorf("decode snapshot snapshot.json: %w", jErr)
		}
		if snapMeta.Labels != nil {
			entry.TenantLabel = strings.TrimSpace(snapMeta.Labels[TenantLabel])
		}
		if snapMeta.TargetPinned != nil {
			if tErr := checkSnapshotTarget(&snapMeta); tErr != nil {
				return nil, tErr
			}
			entry.TargetPinned = snapMeta.TargetPinned.Clone()
		}
	} else if !errors.Is(err, syscall.ENOENT) && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("open snapshot snapshot.json: %w", err)
	}

	return entry, nil
}

type parsedSnapMeta struct {
	archID     uint32
	gicVersion string
	pageSize   uint32
	ipaBits    uint32
	ramSize    uint64
	numCPUs    int
}

// validateSnapshotStateHeaderAndMeta validates KIDOSNP1 header, CRC32C, and SnapshotMeta bounds
// for the current host OS and architecture.
func validateSnapshotStateHeaderAndMeta(raw []byte) (parsedSnapMeta, error) {
	return validateSnapshotStateHeaderAndMetaForHost(raw, goruntime.GOOS, goruntime.GOARCH)
}

func validateSnapshotStateHeaderAndMetaForHost(raw []byte, hostOS, hostArch string) (parsedSnapMeta, error) {
	if len(raw) < snapshotStateHeaderSize {
		return parsedSnapMeta{}, fmt.Errorf("state.bin too small (%d bytes)", len(raw))
	}
	if string(raw[0:8]) != snapshotStateMagic {
		return parsedSnapMeta{}, errors.New("invalid snapshot magic (expected KIDOSNP1)")
	}
	ver := binary.LittleEndian.Uint32(raw[8:12])
	if ver != snapshotStateVersion && ver != snapshotStateVersionX86MSIX {
		return parsedSnapMeta{}, fmt.Errorf("unsupported snapshot version %d", ver)
	}
	payloadLen := binary.LittleEndian.Uint32(raw[12:16])
	if payloadLen > snapshotMaxStatePayload {
		return parsedSnapMeta{}, fmt.Errorf("snapshot payload %d exceeds limit %d", payloadLen, snapshotMaxStatePayload)
	}
	wantCRC := binary.LittleEndian.Uint32(raw[16:20])
	if uint64(len(raw)) != uint64(snapshotStateHeaderSize)+uint64(payloadLen) {
		return parsedSnapMeta{}, fmt.Errorf("snapshot size mismatch: got %d, header declares %d", len(raw), snapshotStateHeaderSize+int(payloadLen))
	}
	payload := raw[snapshotStateHeaderSize:]
	gotCRC := crc32.Checksum(payload, castagnoliTable)
	if gotCRC != wantCRC {
		return parsedSnapMeta{}, fmt.Errorf("snapshot checksum mismatch: expected %#08x, got %#08x", wantCRC, gotCRC)
	}

	// SnapshotMeta prefix layout (57 bytes before MAC + disk sizes):
	// arch_id(4) + gic(1) + host_page_size(4) + ipa_bits(4) + ecam_base(8) + ecam_size(8)
	// + ram_base(8) + ram_size(8) + ram_nonzero_pages(8) + num_cpus(4)
	const metaPrefixBytes = 4 + 1 + 4 + 4 + 8 + 8 + 8 + 8 + 8 + 4
	if len(payload) < metaPrefixBytes {
		return parsedSnapMeta{}, errors.New("snapshot payload truncated in metadata")
	}
	wantArch, err := expectedHostSnapshotArch(hostOS, hostArch)
	if err != nil {
		return parsedSnapMeta{}, err
	}
	archID := binary.LittleEndian.Uint32(payload[0:4])
	if ver == snapshotStateVersionX86MSIX && archID != snapshotArchX86_64 {
		return parsedSnapMeta{}, fmt.Errorf("unsupported snapshot version %d for arch %d", ver, archID)
	}
	if archID != wantArch {
		return parsedSnapMeta{}, fmt.Errorf("unsupported snapshot arch %d for %s/%s host (expected %d)", archID, hostOS, hostArch, wantArch)
	}
	var gic string
	var wantRAMBase uint64
	switch archID {
	case snapshotArchAArch64:
		wantRAMBase = snapshotRAMBase
		switch payload[4] {
		case 2:
			gic = "v2"
		case 3:
			gic = "v3"
		default:
			return parsedSnapMeta{}, fmt.Errorf("invalid snapshot gic version %d", payload[4])
		}
	case snapshotArchHVFAArch64:
		wantRAMBase = snapshotRAMBase
		if payload[4] != 3 {
			return parsedSnapMeta{}, fmt.Errorf("invalid HVF snapshot gic version %d", payload[4])
		}
		gic = "v3"
	case snapshotArchX86_64:
		wantRAMBase = snapshotX86RAMBase
		if payload[4] != snapshotIrqChipAPIC {
			return parsedSnapMeta{}, fmt.Errorf("invalid x86_64 snapshot irqchip version %d", payload[4])
		}
		gic = "apic"
	}
	pageSize := binary.LittleEndian.Uint32(payload[5:9])
	if pageSize == 0 || pageSize&(pageSize-1) != 0 || pageSize > 65536 {
		return parsedSnapMeta{}, fmt.Errorf("invalid snapshot host_page_size %d", pageSize)
	}
	ipaBits := binary.LittleEndian.Uint32(payload[9:13])
	if ipaBits < 32 || ipaBits > 52 {
		return parsedSnapMeta{}, fmt.Errorf("invalid snapshot ipa_bits %d", ipaBits)
	}
	ecamBase := binary.LittleEndian.Uint64(payload[13:21])
	ecamSize := binary.LittleEndian.Uint64(payload[21:29])
	if ecamSize == 0 || ecamBase+ecamSize < ecamBase {
		return parsedSnapMeta{}, errors.New("invalid snapshot ECAM range")
	}
	ramBase := binary.LittleEndian.Uint64(payload[29:37])
	ramSize := binary.LittleEndian.Uint64(payload[37:45])
	numCPUs := binary.LittleEndian.Uint32(payload[53:57])
	if ramBase != wantRAMBase {
		return parsedSnapMeta{}, fmt.Errorf("unsupported snapshot ram_base %#x", ramBase)
	}
	maxRAM := snapshotMaxRAMForMeta(archID, ipaBits)
	if ramSize < snapshotMinRAMBytes || ramSize > maxRAM || ramSize&0xfff != 0 {
		return parsedSnapMeta{}, fmt.Errorf("invalid snapshot ram_size %#x (max %#x for arch %d ipa_bits %d)", ramSize, maxRAM, archID, ipaBits)
	}
	if numCPUs == 0 || numCPUs > snapshotMaxCPUs {
		return parsedSnapMeta{}, fmt.Errorf("invalid snapshot num_cpus %d", numCPUs)
	}
	return parsedSnapMeta{
		archID:     archID,
		gicVersion: gic,
		pageSize:   pageSize,
		ipaBits:    ipaBits,
		ramSize:    ramSize,
		numCPUs:    int(numCPUs),
	}, nil
}

// validateHotSetBytes validates a KIDOHOT1 hotset file against snapshot ramSize.
func validateHotSetBytes(raw []byte, ramSize uint64) error {
	if len(raw) < hotsetHeaderSize {
		return fmt.Errorf("hotset too small (%d bytes)", len(raw))
	}
	if string(raw[0:8]) != hotsetMagic {
		return errors.New("invalid hotset magic (expected KIDOHOT1)")
	}
	ver := binary.LittleEndian.Uint32(raw[8:12])
	if ver != hotsetVersion {
		return fmt.Errorf("unsupported hotset version %d", ver)
	}
	count := binary.LittleEndian.Uint32(raw[12:16])
	if count > hotsetMaxExtents {
		return fmt.Errorf("hotset extent count %d exceeds maximum %d", count, hotsetMaxExtents)
	}
	wantCRC := binary.LittleEndian.Uint32(raw[16:20])
	wantLen := uint64(hotsetHeaderSize) + uint64(count)*16
	if uint64(len(raw)) != wantLen {
		return fmt.Errorf("hotset size mismatch: got %d, expected %d", len(raw), wantLen)
	}
	payload := raw[hotsetHeaderSize:]
	if got := crc32.Checksum(payload, castagnoliTable); got != wantCRC {
		return fmt.Errorf("hotset checksum mismatch: expected %#08x, got %#08x", wantCRC, got)
	}
	var prevEnd uint64
	var totalBytes uint64
	for i := range int(count) {
		off := binary.LittleEndian.Uint64(payload[i*16 : i*16+8])
		ln := binary.LittleEndian.Uint64(payload[i*16+8 : i*16+16])
		if ln == 0 || off&0xfff != 0 || ln&0xfff != 0 {
			return fmt.Errorf("hotset extent %d must be non-empty and 4 KiB aligned", i)
		}
		if off+ln < off || off+ln > ramSize {
			return fmt.Errorf("hotset extent %d out of snapshot RAM range", i)
		}
		if i > 0 && off < prevEnd {
			return fmt.Errorf("hotset extent %d overlaps or is unsorted", i)
		}
		totalBytes += ln
		if totalBytes > hotsetMaxPrefaultBytes {
			return fmt.Errorf("hotset total prefault size %d exceeds limit %d", totalBytes, hotsetMaxPrefaultBytes)
		}
		prevEnd = off + ln
	}
	return nil
}

func readFDAllBounded(fd int, maxBytes int64) ([]byte, error) {
	var out []byte
	buf := make([]byte, 32*1024)
	for {
		n, err := unix.Read(fd, buf)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return nil, err
		}
		if n == 0 {
			return out, nil
		}
		if int64(len(out))+int64(n) > maxBytes {
			return nil, fmt.Errorf("file exceeds maximum allowed size %d", maxBytes)
		}
		out = append(out, buf[:n]...)
	}
}

func checkClaimFieldSafe(k, v string) error {
	if strings.ContainsAny(v, "\r\n\x00") {
		return fmt.Errorf("slot claim field %s contains invalid control character", k)
	}
	return nil
}

// formatSlotClaimPayload formats the framed text Claim message expected by kido-vmm --slot-wait.
func formatSlotClaimPayload(req SlotClaimRPC, hasHotset bool, parentRAM string) (string, error) {
	var b strings.Builder
	b.WriteString("CLAIM\n")
	writeKV := func(k, v string) error {
		if v == "" {
			return nil
		}
		if err := checkClaimFieldSafe(k, v); err != nil {
			return err
		}
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(v)
		b.WriteByte('\n')
		return nil
	}
	if err := writeKV("work_dir", req.WorkDir); err != nil {
		return "", err
	}
	mode := req.DiskMode
	if mode == "" {
		mode = DiskModePersistent
	}
	if err := writeKV("disk_mode", mode); err != nil {
		return "", err
	}
	if err := writeKV("disk", req.DiskPath); err != nil {
		return "", err
	}
	if err := writeKV("disk_base", req.DiskBase); err != nil {
		return "", err
	}
	if req.DiskCow3Arena != "" && (len(req.DiskLayers) > 0 || req.CowStore != "") {
		return "", errors.New("slot claim diskCow3Arena cannot be combined with diskLayers or cowStore")
	}
	if len(req.DiskLayers) > cowMaxChainDepth {
		return "", fmt.Errorf("disk layer count %d exceeds maximum %d", len(req.DiskLayers), cowMaxChainDepth)
	}
	for _, layer := range req.DiskLayers {
		if err := writeKV("disk_layer", layer); err != nil {
			return "", err
		}
	}
	if err := writeKV("cow_store", req.CowStore); err != nil {
		return "", err
	}
	if err := writeKV("disk_preset", req.DiskPreset); err != nil {
		return "", err
	}
	if err := writeKV("disk_conf", req.DiskConf); err != nil {
		return "", err
	}
	if len(req.DiskOpts) > cow3MaxDiskOpts {
		return "", fmt.Errorf("disk opt count %d exceeds maximum %d", len(req.DiskOpts), cow3MaxDiskOpts)
	}
	for _, opt := range req.DiskOpts {
		if err := writeKV("disk_opt", opt); err != nil {
			return "", err
		}
	}
	if req.DiskCow3Arena != "" {
		if err := writeKV("disk_cow3_arena", req.DiskCow3Arena); err != nil {
			return "", err
		}
		b.WriteString("disk_cow3_snap=")
		b.WriteString(strconv.FormatUint(req.DiskCow3Snap, 10))
		b.WriteByte('\n')
		if err := writeKV("disk_cow3_tip_file", req.DiskCow3TipFile); err != nil {
			return "", err
		}
	}
	if err := writeKV("disk_key_file", req.DiskKeyFile); err != nil {
		return "", err
	}
	if req.DiskRAMBudget > 0 || req.DiskRAMBudgetSet {
		b.WriteString("disk_ram_budget=")
		b.WriteString(strconv.FormatInt(req.DiskRAMBudget, 10))
		b.WriteByte('\n')
	}
	if req.DiskQuota > 0 || req.DiskQuotaSet {
		b.WriteString("disk_quota=")
		b.WriteString(strconv.FormatInt(req.DiskQuota, 10))
		b.WriteByte('\n')
	}
	for _, d := range req.ExtraDisks {
		k := "extra_disk"
		if d.ReadOnly {
			k = "extra_disk_ro"
		}
		if err := writeKV(k, d.File); err != nil {
			return "", err
		}
	}
	if err := writeKV("mac", req.MAC); err != nil {
		return "", err
	}
	for _, fwd := range req.Forwards {
		if err := writeKV("forward", fwd); err != nil {
			return "", err
		}
	}
	if req.Restrict && req.NetUnix != "" {
		return "", errors.New("slot claim cannot combine restrict and netUnix")
	}
	if req.NetEgress != "" && req.NetUnix != "" {
		return "", errors.New("slot claim cannot combine netEgress and netUnix")
	}
	if req.Restrict {
		b.WriteString("restrict=1\n")
	}
	if req.NetUnix != "" {
		if err := checkUnixNetworkPath(req.NetUnix); err != nil {
			return "", fmt.Errorf("slot claim netUnix: %w", err)
		}
		if err := writeKV("net_unix", req.NetUnix); err != nil {
			return "", err
		}
	}
	if err := writeKV("net_egress", req.NetEgress); err != nil {
		return "", err
	}
	if err := writeKV("console_log", req.ConsoleLog); err != nil {
		return "", err
	}
	if err := writeKV("state_file", req.StateFile); err != nil {
		return "", err
	}
	if err := writeKV("control_sock", req.ControlSock); err != nil {
		return "", err
	}
	if err := writeKV("pin_cpus", req.PinCPUs); err != nil {
		return "", err
	}
	if req.Hugepages {
		b.WriteString("hugepages=1\n")
	}
	iso := req.Isolation
	if iso == "" {
		iso = IsolationStandard
	}
	if err := writeKV("isolation", iso); err != nil {
		return "", err
	}
	if req.CoreSchedSharePID < 0 {
		return "", fmt.Errorf("invalid core_sched_share_pid %d", req.CoreSchedSharePID)
	}
	if req.CoreSchedSharePID > 0 {
		if iso == IsolationStrict {
			return "", errors.New("slot claim core_sched_share_pid is forbidden under --isolation=strict")
		}
		if iso != IsolationTenant {
			return "", errors.New("slot claim core_sched_share_pid requires --isolation=tenant")
		}
		b.WriteString("core_sched_share_pid=")
		b.WriteString(strconv.Itoa(req.CoreSchedSharePID))
		b.WriteByte('\n')
	}
	if len(req.LandlockRW) > 32 {
		return "", fmt.Errorf("landlock_rw count %d exceeds maximum 32", len(req.LandlockRW))
	}
	for _, dir := range req.LandlockRW {
		if !filepath.IsAbs(dir) {
			return "", fmt.Errorf("slot claim landlock_rw %q must be an absolute path", dir)
		}
		if err := writeKV("landlock_rw", dir); err != nil {
			return "", err
		}
	}
	if hasHotset {
		b.WriteString("has_hotset=1\n")
	} else {
		b.WriteString("has_hotset=0\n")
	}
	if err := writeKV("parent_ram", parentRAM); err != nil {
		return "", err
	}
	b.WriteString("END\n")
	return b.String(), nil
}

// parseSlotReadyLine parses "SLOT_READY cpus=N gic=v3 ipa_bits=40 page_size=4096 max_ram_mib=4096".
func parseSlotReadyLine(line string) (cpus int, gic string, ipaBits, pageSize, maxRAMMiB int, err error) {
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "SLOT_READY ") {
		return 0, "", 0, 0, 0, fmt.Errorf("unexpected slot ready line %q", Sanitize(line))
	}
	for _, field := range strings.Fields(line[len("SLOT_READY "):]) {
		k, v, ok := strings.Cut(field, "=")
		if !ok {
			continue
		}
		switch k {
		case "cpus":
			cpus, _ = strconv.Atoi(v)
		case "gic":
			gic = v
		case "ipa_bits":
			ipaBits, _ = strconv.Atoi(v)
		case "page_size":
			pageSize, _ = strconv.Atoi(v)
		case "max_ram_mib":
			maxRAMMiB, _ = strconv.Atoi(v)
		}
	}
	if cpus <= 0 {
		return 0, "", 0, 0, 0, fmt.Errorf("slot ready line missing valid cpus: %q", Sanitize(line))
	}
	return cpus, gic, ipaBits, pageSize, maxRAMMiB, nil
}

func slotWaitVMMArgs(cpus int, cfg SlotPoolConfig) []string {
	args := []string{
		"--slot-wait", "3",
		"--cpus", strconv.Itoa(cpus),
		"--isolation", cfg.Isolation,
	}
	if cfg.MaxRAMMiB > 0 {
		args = append(args, "--max-ram-mib", strconv.Itoa(cfg.MaxRAMMiB))
	}
	return args
}

type tenantCoreSchedAnchor struct {
	pid      int
	pidStart int64
}

// SlotPoolDaemon manages one-shot pre-warmed empty KVM slots and an immutable snapshot descriptor cache.
type SlotPoolDaemon struct {
	cfg         SlotPoolConfig
	spawner     SlotSpawner
	cache       *SnapshotPoolCache
	cgroup      *CgroupManager
	startedAt   time.Time
	isProcAlive func(pid int, start int64) bool

	mu                 sync.Mutex
	pools              map[int][]*WarmSlot
	inFill             map[int]int
	conns              map[*net.UnixConn]struct{}
	tenantAnchors      map[string]tenantCoreSchedAnchor
	closing            bool
	ln                 *net.UnixListener
	inheritedSocket    bool
	notifySocket       string
	observedAutoMaxRAM int

	rtMu      sync.Mutex
	rt        *Runtime
	tenantRts map[string]*Runtime

	lastActivity atomic.Int64
	claimsServed atomic.Uint64
	forksServed  atomic.Uint64

	stopOnce sync.Once
	stopCh   chan struct{}
	wg       sync.WaitGroup
}

// NewSlotPoolDaemon creates a configured SlotPoolDaemon. Call Serve(ctx) to run it.
func NewSlotPoolDaemon(cfg SlotPoolConfig) (*SlotPoolDaemon, error) {
	if cfg.PoolSize <= 0 {
		cfg.PoolSize = DefaultSlotPoolSize
	}
	if cfg.MaxRAMMiB < 0 {
		return nil, fmt.Errorf("invalid max-ram-mib %d (must be >= 0)", cfg.MaxRAMMiB)
	}
	if cfg.MaxCachedSnapshots < 0 {
		return nil, fmt.Errorf("invalid max-cached-snapshots %d (must be >= 0)", cfg.MaxCachedSnapshots)
	}
	if len(cfg.Shapes) == 0 {
		cfg.Shapes = DefaultSlotPoolShapes()
	} else {
		cfg.Shapes = slices.Clone(cfg.Shapes)
	}
	for _, cpus := range cfg.Shapes {
		if cpus < 1 || cpus > snapshotMaxCPUs {
			return nil, fmt.Errorf("invalid slot shape cpus=%d (want 1..%d)", cpus, snapshotMaxCPUs)
		}
	}
	iso, err := NormalizeIsolation(cfg.Isolation)
	if err != nil {
		return nil, err
	}
	cfg.Isolation = iso
	if cfg.SocketPath == "" {
		home := cfg.Home
		if home == "" {
			home = DefaultHome()
		}
		cfg.Home = home
		cfg.SocketPath = SlotDaemonSocketPath(home)
	}
	spawner := cfg.Spawner
	if spawner == nil {
		spawner = spawnEmptyKVMSlot
	}
	cgroupMgr := cfg.CgroupManager
	if cgroupMgr == nil {
		cgroupMgr = DetectDefaultCgroupManager()
	}
	d := &SlotPoolDaemon{
		cfg:           cfg,
		spawner:       spawner,
		cache:         NewSnapshotPoolCache(cfg.MaxCachedSnapshots),
		cgroup:        cgroupMgr,
		startedAt:     time.Now().UTC(),
		isProcAlive:   processAlive,
		pools:         make(map[int][]*WarmSlot),
		inFill:        make(map[int]int),
		conns:         make(map[*net.UnixConn]struct{}),
		tenantAnchors: make(map[string]tenantCoreSchedAnchor),
		tenantRts:     make(map[string]*Runtime),
		stopCh:        make(chan struct{}),
	}
	d.touchActivity()
	return d, nil
}

func (d *SlotPoolDaemon) touchActivity() {
	d.lastActivity.Store(time.Now().UnixNano())
}

// SocketPath returns the bound Unix socket path.
func (d *SlotPoolDaemon) SocketPath() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.cfg.SocketPath
}

// Serve binds the Unix socket (or adopts a systemd socket-activated FD), pre-warms empty slots,
// and serves RPCs until ctx is cancelled, a stop RPC arrives, or IdleTimeout elapses with no activity.
func (d *SlotPoolDaemon) Serve(ctx context.Context) error {
	sockPath := d.cfg.SocketPath
	notifySock := takeSystemdNotifySocket()

	ln, inherited, err := systemdInheritedUnixListener()
	if err != nil {
		return fmt.Errorf("systemd socket activation: %w", err)
	}
	if !inherited {
		if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
			return fmt.Errorf("create daemon dir: %w", err)
		}
		// If another daemon is already listening on sockPath, refuse to steal it.
		if _, err := os.Lstat(sockPath); err == nil {
			probeCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
			resp, derr := SlotDaemonRPC(probeCtx, sockPath, SlotClaimRPC{Op: "status"})
			cancel()
			if derr == nil && resp != nil && resp.OK {
				return fmt.Errorf("kido-d is already running on %s (pid %d)", sockPath, resp.Status.PID)
			}
			_ = os.Remove(sockPath)
		}

		addr, err := net.ResolveUnixAddr("unix", sockPath)
		if err != nil {
			return err
		}
		ln, err = net.ListenUnix("unix", addr)
		if err != nil {
			return fmt.Errorf("listen %s: %w", sockPath, err)
		}
		if err := os.Chmod(sockPath, 0o600); err != nil {
			ln.Close()
			os.Remove(sockPath)
			return err
		}
	}
	d.mu.Lock()
	if inherited {
		if addrStr := ln.Addr().String(); addrStr != "" {
			d.cfg.SocketPath = addrStr
		}
	}
	d.ln = ln
	d.inheritedSocket = inherited
	d.notifySocket = notifySock
	d.mu.Unlock()
	systemdNotify(notifySock, "READY=1")

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	// Pre-warm initial empty slots in parallel.
	for _, cpus := range d.cfg.Shapes {
		d.scheduleRefill(runCtx, cpus)
	}

	// Watch for external cancellation or idle timeout.
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		var tick *time.Ticker
		var tickC <-chan time.Time
		if d.cfg.IdleTimeout > 0 {
			interval := d.cfg.IdleTimeout / 4
			if interval < 20*time.Millisecond {
				interval = 20 * time.Millisecond
			}
			if interval > 10*time.Second {
				interval = 10 * time.Second
			}
			tick = time.NewTicker(interval)
			defer tick.Stop()
			tickC = tick.C
		}
		for {
			select {
			case <-runCtx.Done():
				d.Stop()
				return
			case <-d.stopCh:
				cancelRun()
				return
			case <-tickC:
				last := time.Unix(0, d.lastActivity.Load())
				if time.Since(last) >= d.cfg.IdleTimeout {
					d.Stop()
					cancelRun()
					return
				}
			}
		}
	}()

	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			select {
			case <-d.stopCh:
				d.cleanup()
				return nil
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				d.cleanup()
				return nil
			}
			continue
		}
		d.touchActivity()
		d.wg.Add(1)
		go func(c *net.UnixConn) {
			defer d.wg.Done()
			d.handleConn(runCtx, c)
		}(conn)
	}
}

// Stop initiates graceful shutdown of the daemon and all unclaimed warm slots.
func (d *SlotPoolDaemon) Stop() {
	d.stopOnce.Do(func() {
		d.mu.Lock()
		d.closing = true
		ln := d.ln
		notifySock := d.notifySocket
		active := make([]*net.UnixConn, 0, len(d.conns))
		for c := range d.conns {
			active = append(active, c)
		}
		d.mu.Unlock()
		systemdNotify(notifySock, "STOPPING=1")
		close(d.stopCh)
		if ln != nil {
			_ = ln.Close()
		}
		for _, c := range active {
			_ = c.Close()
		}
	})
}

func (d *SlotPoolDaemon) cleanup() {
	d.Stop()
	d.wg.Wait()

	d.mu.Lock()
	var leftover []*WarmSlot
	for cpus, slots := range d.pools {
		leftover = append(leftover, slots...)
		delete(d.pools, cpus)
	}
	d.mu.Unlock()

	for _, slot := range leftover {
		slot.CloseAndDiscard()
	}
	d.cache.Close()
	d.mu.Lock()
	inherited := d.inheritedSocket
	sockPath := d.cfg.SocketPath
	d.mu.Unlock()
	if !inherited {
		_ = os.Remove(sockPath)
	}
}

func (d *SlotPoolDaemon) ensureShape(cpus int) bool {
	if cpus < 1 || cpus > snapshotMaxCPUs {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !slices.Contains(d.cfg.Shapes, cpus) {
		d.cfg.Shapes = append(d.cfg.Shapes, cpus)
	}
	return true
}

func (d *SlotPoolDaemon) recordObservedMaxRAMLocked(maxRAMMiB int) {
	if d.cfg.MaxRAMMiB == 0 && maxRAMMiB > 0 {
		d.observedAutoMaxRAM = maxRAMMiB
	}
}

func (d *SlotPoolDaemon) scheduleRefill(ctx context.Context, cpus int) {
	d.mu.Lock()
	if d.closing || !slices.Contains(d.cfg.Shapes, cpus) {
		d.mu.Unlock()
		return
	}
	need := d.cfg.PoolSize - (len(d.pools[cpus]) + d.inFill[cpus])
	if need <= 0 {
		d.mu.Unlock()
		return
	}
	d.inFill[cpus] += need
	d.mu.Unlock()

	for range need {
		d.wg.Add(1)
		go func(shape int) {
			defer d.wg.Done()
			slot, err := d.spawner(ctx, d.cfg, shape)
			d.mu.Lock()
			d.inFill[shape]--
			if err == nil && slot != nil {
				d.recordObservedMaxRAMLocked(slot.MaxRAMMiB)
			}
			if err != nil || slot == nil || d.closing || len(d.pools[shape]) >= d.cfg.PoolSize {
				d.mu.Unlock()
				if slot != nil {
					slot.CloseAndDiscard()
				}
				return
			}
			d.pools[shape] = append(d.pools[shape], slot)
			d.mu.Unlock()
		}(cpus)
	}
}

func (d *SlotPoolDaemon) popWarmSlot(cpus int, minRAMBytes uint64) *WarmSlot {
	minMiB := int((minRAMBytes + (1<<20 - 1)) >> 20)
	d.mu.Lock()
	defer d.mu.Unlock()
	list := d.pools[cpus]
	for i, s := range list {
		if s.MaxRAMMiB == 0 || s.MaxRAMMiB >= minMiB {
			d.pools[cpus] = append(list[:i], list[i+1:]...)
			return s
		}
	}
	return nil
}

func readBoundedLine(br *bufio.Reader, maxBytes int) ([]byte, error) {
	var line []byte
	for {
		frag, err := br.ReadSlice('\n')
		if len(line)+len(frag) > maxBytes {
			return nil, fmt.Errorf("request exceeds maximum size of %d bytes", maxBytes)
		}
		line = append(line, frag...)
		if err == bufio.ErrBufferFull {
			continue
		}
		return line, err
	}
}

func (d *SlotPoolDaemon) handleConn(ctx context.Context, conn *net.UnixConn) {
	d.mu.Lock()
	if d.closing {
		d.mu.Unlock()
		conn.Close()
		return
	}
	d.conns[conn] = struct{}{}
	d.mu.Unlock()

	defer func() {
		d.mu.Lock()
		delete(d.conns, conn)
		d.mu.Unlock()
		conn.Close()
	}()

	if err := checkPeerUID(conn); err != nil {
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		writeSlotRPCResp(conn, SlotClaimResponse{OK: false, Error: "unauthorized peer: " + err.Error()})
		return
	}

	br := bufio.NewReaderSize(conn, 8192)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		line, err := readBoundedLine(br, maxSlotClaimRPC)
		trimmed := strings.TrimSpace(string(line))
		if err != nil {
			if errors.Is(err, io.EOF) && trimmed == "" {
				return
			}
			if trimmed == "" {
				return
			}
		}
		if trimmed == "" {
			if err != nil {
				return
			}
			continue
		}

		var req SlotClaimRPC
		if jerr := json.Unmarshal([]byte(trimmed), &req); jerr != nil {
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			writeSlotRPCResp(conn, SlotClaimResponse{OK: false, Error: "decode request: " + jerr.Error()})
			return
		}
		d.touchActivity()

		op := strings.ToLower(strings.TrimSpace(req.Op))
		switch op {
		case "status":
			_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			writeSlotRPCResp(conn, SlotClaimResponse{OK: true, Status: d.status()})
		case "stop", "shutdown":
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			writeSlotRPCResp(conn, SlotClaimResponse{OK: true})
			d.Stop()
			return
		case "prewarm":
			resp := d.handlePrewarm(ctx, req)
			_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			writeSlotRPCResp(conn, resp)
		case "claim":
			resp := d.handleClaim(ctx, req)
			_ = conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
			writeSlotRPCResp(conn, resp)
		case "fork":
			resp := d.handleFork(ctx, req)
			_ = conn.SetWriteDeadline(time.Now().Add(forkReadyTimeout + 15*time.Second))
			writeSlotRPCResp(conn, resp)
		case "rollback":
			resp := d.handleRollback(ctx, req)
			_ = conn.SetWriteDeadline(time.Now().Add(forkReadyTimeout + 15*time.Second))
			writeSlotRPCResp(conn, resp)
		default:
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			writeSlotRPCResp(conn, SlotClaimResponse{OK: false, Error: fmt.Sprintf("unknown op %q", req.Op)})
		}

		if err != nil {
			return
		}
	}
}

func (d *SlotPoolDaemon) daemonHome() string {
	if d.cfg.Home != "" {
		return d.cfg.Home
	}
	return DefaultHome()
}

func (d *SlotPoolDaemon) daemonRuntimeLocked() (*Runtime, error) {
	if d.rt != nil {
		return d.rt, nil
	}
	rt, err := New(d.daemonHome())
	if err != nil {
		return nil, err
	}
	rt.vmmPath = d.cfg.VMMPath
	rt.minIsolation = d.cfg.Isolation
	rt.enforceStrictIsolation = (d.cfg.Isolation == IsolationStrict)
	rt.cgroup = d.cgroup
	rt.slotClaimer = func(ctx context.Context, req SlotClaimRPC) (*SlotClaimResponse, error) {
		resp := d.handleClaim(ctx, req)
		if !resp.OK {
			if resp.Error != "" {
				if strings.Contains(resp.Error, strictDaemonDowngradeMsg) {
					return &resp, fmt.Errorf("%w", ErrStrictIsolationRequired)
				}
				if strings.Contains(resp.Error, tenantDaemonDowngradeMsg) {
					return &resp, fmt.Errorf("%w", ErrTenantIsolationRequired)
				}
				return &resp, errors.New(resp.Error)
			}
			return &resp, errors.New("in-process slot claim failed")
		}
		return &resp, nil
	}
	d.rt = rt
	return rt, nil
}

func (d *SlotPoolDaemon) daemonRuntime() (*Runtime, error) {
	d.rtMu.Lock()
	defer d.rtMu.Unlock()
	return d.daemonRuntimeLocked()
}

func (d *SlotPoolDaemon) daemonRuntimeForTenant(tenantID string) (*Runtime, error) {
	if tenantID == "" {
		return d.daemonRuntime()
	}
	if err := ValidateTenantID(tenantID); err != nil {
		return nil, err
	}
	d.rtMu.Lock()
	defer d.rtMu.Unlock()
	if rt, ok := d.tenantRts[tenantID]; ok {
		return rt, nil
	}
	base, err := d.daemonRuntimeLocked()
	if err != nil {
		return nil, err
	}
	scoped, err := base.ForTenant(tenantID)
	if err != nil {
		return nil, err
	}
	d.tenantRts[tenantID] = scoped
	return scoped, nil
}

func (d *SlotPoolDaemon) procAlive(pid int, start int64) bool {
	if pid <= 0 {
		return false
	}
	if d.isProcAlive != nil {
		return d.isProcAlive(pid, start)
	}
	return processAlive(pid, start)
}

func (d *SlotPoolDaemon) liveTenantAnchorPID(tenantID string) int {
	if tenantID == "" {
		return 0
	}
	d.mu.Lock()
	anchor, ok := d.tenantAnchors[tenantID]
	d.mu.Unlock()
	if !ok || anchor.pid <= 0 {
		return 0
	}
	if d.procAlive(anchor.pid, anchor.pidStart) {
		return anchor.pid
	}
	d.mu.Lock()
	if cur, exists := d.tenantAnchors[tenantID]; exists && cur == anchor {
		delete(d.tenantAnchors, tenantID)
	}
	d.mu.Unlock()
	return 0
}

func (d *SlotPoolDaemon) recordTenantAnchorPID(tenantID string, pid int, pidStart int64) {
	if tenantID == "" || pid <= 0 {
		return
	}
	d.mu.Lock()
	existing, ok := d.tenantAnchors[tenantID]
	d.mu.Unlock()
	if ok && existing.pid > 0 && d.procAlive(existing.pid, existing.pidStart) {
		return
	}
	d.mu.Lock()
	cur, stillExists := d.tenantAnchors[tenantID]
	if !stillExists || cur == existing {
		d.tenantAnchors[tenantID] = tenantCoreSchedAnchor{pid: pid, pidStart: pidStart}
	}
	d.mu.Unlock()
}

func resolveRPCTenantID(outer, inner string) (string, error) {
	o := strings.TrimSpace(outer)
	i := strings.TrimSpace(inner)
	if o != "" && i != "" && o != i {
		return "", fmt.Errorf("mismatched tenantId (%q vs %q)", o, i)
	}
	tid := o
	if tid == "" {
		tid = i
	}
	if tid != "" {
		if err := ValidateTenantID(tid); err != nil {
			return "", err
		}
	}
	return tid, nil
}

func validateTenantClaimPaths(home, tenantID string, req SlotClaimRPC) error {
	tState, err := tenantStateDir(home, tenantID)
	if err != nil {
		return err
	}
	snapsRoot := filepath.Join(tState, "snapshots")
	ctrsRoot := filepath.Join(tState, "containers")
	arenasRoot := filepath.Join(tState, "arenas")
	keysRoot := filepath.Join(tState, keysDirName)
	absHome, err := filepath.Abs(home)
	if err != nil {
		return err
	}
	imagesRoot := filepath.Join(absHome, "images")

	if _, err := VerifyContainedDir(snapsRoot, req.SnapDir); err != nil {
		return fmt.Errorf("tenant %q snapDir containment: %w", tenantID, err)
	}
	if _, err := VerifyContainedDir(ctrsRoot, req.WorkDir); err != nil {
		return fmt.Errorf("tenant %q workDir containment: %w", tenantID, err)
	}
	if req.DiskCow3Arena != "" {
		if _, err := VerifyContainedDir(arenasRoot, req.DiskCow3Arena); err != nil {
			return fmt.Errorf("tenant %q diskCow3Arena containment: %w", tenantID, err)
		}
	}
	if req.DiskKeyFile != "" {
		if _, err := VerifyContainedFile(arenasRoot, req.DiskKeyFile); err != nil {
			if _, kerr := VerifyContainedFile(keysRoot, req.DiskKeyFile); kerr != nil {
				return fmt.Errorf("tenant %q diskKeyFile containment: %w", tenantID, err)
			}
		}
	}
	if req.DiskCow3TipFile != "" && filepath.IsAbs(req.DiskCow3TipFile) {
		if _, err := VerifyContainedPathOrParent(ctrsRoot, req.DiskCow3TipFile); err != nil {
			return fmt.Errorf("tenant %q diskCow3TipFile containment: %w", tenantID, err)
		}
	}
	if req.DiskConf != "" {
		if _, err := VerifyContainedFile(tState, req.DiskConf); err != nil {
			return fmt.Errorf("tenant %q diskConf containment: %w", tenantID, err)
		}
	}
	if req.NetUnix != "" {
		if _, err := VerifyContainedSocket(filepath.Join(tState, "networks"), req.NetUnix); err != nil {
			return fmt.Errorf("tenant %q netUnix containment: %w", tenantID, err)
		}
	}
	if req.DiskBase != "" && filepath.IsAbs(req.DiskBase) {
		allowed := false
		for _, root := range []string{arenasRoot, snapsRoot, ctrsRoot, imagesRoot} {
			if _, err := VerifyContainedFile(root, req.DiskBase); err == nil {
				allowed = true
				break
			}
		}
		if !allowed {
			return fmt.Errorf("tenant %q diskBase %q escapes tenant storage and shared images", tenantID, req.DiskBase)
		}
	}
	if req.DiskPath != "" && filepath.IsAbs(req.DiskPath) {
		if _, err := VerifyContainedPathOrParent(ctrsRoot, req.DiskPath); err != nil {
			return fmt.Errorf("tenant %q diskPath containment: %w", tenantID, err)
		}
	}
	if req.CowStore != "" && filepath.IsAbs(req.CowStore) {
		if _, err := VerifyContainedPathOrParent(ctrsRoot, req.CowStore); err != nil {
			return fmt.Errorf("tenant %q cowStore containment: %w", tenantID, err)
		}
	}
	if req.ConsoleLog != "" && filepath.IsAbs(req.ConsoleLog) {
		if _, err := VerifyContainedPathOrParent(ctrsRoot, req.ConsoleLog); err != nil {
			return fmt.Errorf("tenant %q consoleLog containment: %w", tenantID, err)
		}
	}
	if req.StateFile != "" && filepath.IsAbs(req.StateFile) {
		if _, err := VerifyContainedPathOrParent(ctrsRoot, req.StateFile); err != nil {
			return fmt.Errorf("tenant %q stateFile containment: %w", tenantID, err)
		}
	}
	if req.ControlSock != "" && filepath.IsAbs(req.ControlSock) {
		if _, err := VerifyContainedPathOrParent(ctrsRoot, req.ControlSock); err != nil {
			return fmt.Errorf("tenant %q controlSock containment: %w", tenantID, err)
		}
	}
	for _, layer := range req.DiskLayers {
		if layer != "" && filepath.IsAbs(layer) {
			if _, err := VerifyContainedFile(tState, layer); err != nil {
				return fmt.Errorf("tenant %q diskLayer containment: %w", tenantID, err)
			}
		}
	}
	for _, ed := range req.ExtraDisks {
		if ed.File == "" || !filepath.IsAbs(ed.File) {
			continue
		}
		allowed := false
		for _, root := range []string{tState, imagesRoot} {
			if _, err := VerifyContainedFile(root, ed.File); err == nil {
				allowed = true
				break
			}
		}
		if !allowed {
			return fmt.Errorf("tenant %q extraDisk %q escapes tenant storage and shared images", tenantID, ed.File)
		}
	}
	for _, dir := range req.LandlockRW {
		if dir == "" || !filepath.IsAbs(dir) {
			return fmt.Errorf("tenant %q landlockRw %q must be an absolute path", tenantID, dir)
		}
		if _, err := VerifyContainedDir(snapsRoot, dir); err != nil {
			return fmt.Errorf("tenant %q landlockRw containment: %w", tenantID, err)
		}
		if err := checkPrivateDir(dir, false); err != nil {
			return fmt.Errorf("tenant %q landlockRw permissions: %w", tenantID, err)
		}
	}
	return nil
}

func (d *SlotPoolDaemon) handlePrewarm(ctx context.Context, req SlotClaimRPC) SlotClaimResponse {
	tenantID, err := resolveRPCTenantID(req.TenantID, "")
	if err != nil {
		return SlotClaimResponse{OK: false, Error: err.Error()}
	}
	home := d.daemonHome()
	snapsRoot := filepath.Join(home, "snapshots")
	if tenantID != "" {
		tState, terr := tenantStateDir(home, tenantID)
		if terr != nil {
			return SlotClaimResponse{OK: false, Error: terr.Error()}
		}
		snapsRoot = filepath.Join(tState, "snapshots")
	}

	snapDir := req.SnapDir
	if snapDir == "" && req.Source != "" {
		if !ValidName(req.Source) {
			return SlotClaimResponse{OK: false, Error: fmt.Sprintf("invalid snapshot name %q", req.Source)}
		}
		snapDir = filepath.Join(snapsRoot, req.Source)
	}
	if tenantID != "" && snapDir != "" {
		if _, cerr := VerifyContainedDir(snapsRoot, snapDir); cerr != nil {
			return SlotClaimResponse{OK: false, Error: fmt.Sprintf("tenant %q prewarm snapshot containment: %v", tenantID, cerr)}
		}
	}

	targetCPUs := req.CPUs
	if snapDir != "" {
		cached, _, err := d.cache.GetOrLoad(snapDir)
		if err != nil {
			return SlotClaimResponse{OK: false, Error: err.Error()}
		}
		if cached.TargetPinned != nil {
			if tErr := checkSnapshotTarget(&Snapshot{TargetPinned: cached.TargetPinned}); tErr != nil {
				return SlotClaimResponse{OK: false, Error: tErr.Error()}
			}
		}
		if tenantID != "" && cached.TenantLabel != "" && cached.TenantLabel != tenantID {
			return SlotClaimResponse{
				OK:    false,
				Error: fmt.Sprintf("tenant %q prewarm snapshot label %q mismatch", tenantID, cached.TenantLabel),
			}
		}
		if targetCPUs == 0 {
			targetCPUs = cached.NumCPUs
		}
	}
	if targetCPUs > 0 {
		if !d.ensureShape(targetCPUs) {
			return SlotClaimResponse{OK: false, Error: fmt.Sprintf("invalid cpus %d (want 1..%d)", targetCPUs, snapshotMaxCPUs)}
		}
		d.scheduleRefill(ctx, targetCPUs)
	} else {
		d.mu.Lock()
		shapes := slices.Clone(d.cfg.Shapes)
		d.mu.Unlock()
		for _, s := range shapes {
			d.scheduleRefill(ctx, s)
		}
	}
	return SlotClaimResponse{OK: true, Status: d.status()}
}

const (
	strictDaemonDowngradeMsg = "kido-d enforces --isolation=strict; cannot downgrade to standard"
	tenantDaemonDowngradeMsg = "kido-d enforces --isolation=tenant; cannot downgrade to standard"
)

// ErrStrictIsolationRequired is returned when a caller requests lower isolation or
// standard egress against a kido-d daemon enforcing --isolation=strict. Clients must
// fail closed rather than falling back to Mode A standard.
var ErrStrictIsolationRequired = errors.New(strictDaemonDowngradeMsg)

// ErrTenantIsolationRequired is returned when a caller requests standard isolation or
// standard egress against a kido-d daemon enforcing --isolation=tenant. Clients must
// fail closed rather than falling back to Mode A standard.
var ErrTenantIsolationRequired = errors.New(tenantDaemonDowngradeMsg)

func (d *SlotPoolDaemon) downgradeErr() error {
	if d.cfg.Isolation == IsolationStrict {
		return ErrStrictIsolationRequired
	}
	return ErrTenantIsolationRequired
}

func (d *SlotPoolDaemon) enforceDaemonIsolation(requested string) (string, error) {
	if strings.TrimSpace(requested) == "" {
		return d.cfg.Isolation, nil
	}
	norm, err := NormalizeIsolation(requested)
	if err != nil {
		return "", err
	}
	if isolationRank(norm) < isolationRank(d.cfg.Isolation) {
		return "", d.downgradeErr()
	}
	return norm, nil
}

func (d *SlotPoolDaemon) enforceDaemonNetEgress(requested string, restrict bool) (string, error) {
	norm, err := NormalizeNetEgress(requested)
	if err != nil {
		return "", err
	}
	if norm == "" {
		return "", nil
	}
	mode := NetEgressMode(norm)
	if restrict && mode != egressModeNone {
		return "", fmt.Errorf("--net-egress %q conflicts with --network none (requires none)", norm)
	}
	if isHardenedIsolation(d.cfg.Isolation) && mode == egressModeStandard {
		return "", d.downgradeErr()
	}
	return norm, nil
}

func (d *SlotPoolDaemon) handleFork(ctx context.Context, req SlotClaimRPC) SlotClaimResponse {
	if req.Fork == nil {
		return SlotClaimResponse{OK: false, Error: "fork RPC requires fork parameters"}
	}
	fReq := req.Fork
	tenantID, terr := resolveRPCTenantID(req.TenantID, fReq.TenantID)
	if terr != nil {
		return SlotClaimResponse{OK: false, Error: terr.Error()}
	}
	if strings.TrimSpace(fReq.Source) == "" {
		return SlotClaimResponse{OK: false, Error: "fork source must not be empty"}
	}
	if strings.TrimSpace(fReq.DiskConf) != "" && !filepath.IsAbs(fReq.DiskConf) {
		return SlotClaimResponse{OK: false, Error: "diskConf must be an absolute path"}
	}
	if tenantID != "" && strings.TrimSpace(fReq.DiskConf) != "" {
		tState, serr := tenantStateDir(d.daemonHome(), tenantID)
		if serr != nil {
			return SlotClaimResponse{OK: false, Error: serr.Error()}
		}
		if _, cerr := VerifyContainedFile(tState, fReq.DiskConf); cerr != nil {
			return SlotClaimResponse{OK: false, Error: fmt.Sprintf("tenant %q diskConf containment: %v", tenantID, cerr)}
		}
	}
	effIso := strings.TrimSpace(fReq.Isolation)
	if isHardenedIsolation(d.cfg.Isolation) {
		var ierr error
		effIso, ierr = d.enforceDaemonIsolation(fReq.Isolation)
		if ierr != nil {
			return SlotClaimResponse{OK: false, Error: ierr.Error()}
		}
		if fReq.DiskConf != "" || len(fReq.DiskOpts) > 0 {
			if _, _, _, _, _, cerr := ResolveCow3DiskSettings(d.cfg.Isolation, effIso, fReq.DiskMode, fReq.DiskPreset, fReq.DiskConf, fReq.DiskOpts, fReq.AutoRemove); cerr != nil {
				if strings.Contains(cerr.Error(), "downgrade") {
					return SlotClaimResponse{OK: false, Error: d.downgradeErr().Error()}
				}
				return SlotClaimResponse{OK: false, Error: cerr.Error()}
			}
		}
	} else if effIso != "" {
		var ierr error
		effIso, ierr = NormalizeIsolation(effIso)
		if ierr != nil {
			return SlotClaimResponse{OK: false, Error: ierr.Error()}
		}
	}
	if path, ok := UnixNetworkPath(fReq.Network); ok {
		if err := checkUnixNetworkPath(path); err != nil {
			return SlotClaimResponse{OK: false, Error: fmt.Sprintf("--network %s: %v", fReq.Network, err)}
		}
		if tenantID != "" {
			tState, serr := tenantStateDir(d.daemonHome(), tenantID)
			if serr != nil {
				return SlotClaimResponse{OK: false, Error: serr.Error()}
			}
			if _, cerr := VerifyContainedSocket(filepath.Join(tState, "networks"), path); cerr != nil {
				return SlotClaimResponse{OK: false, Error: fmt.Sprintf("tenant %q netUnix containment: %v", tenantID, cerr)}
			}
		}
		if strings.TrimSpace(fReq.NetEgress) != "" {
			return SlotClaimResponse{OK: false, Error: fmt.Sprintf("--net-egress %q conflicts with --network %s", fReq.NetEgress, fReq.Network)}
		}
	}
	normEgress, egErr := d.enforceDaemonNetEgress(fReq.NetEgress, fReq.Network == NetworkNone)
	if egErr != nil {
		return SlotClaimResponse{OK: false, Error: egErr.Error()}
	}
	normEnvEgress := ""
	if normEgress == "" && fReq.Network != NetworkNone && !IsUnixNetwork(fReq.Network) && strings.TrimSpace(fReq.EnvNetEgress) != "" {
		normEnvEgress, egErr = d.enforceDaemonNetEgress(fReq.EnvNetEgress, false)
		if egErr != nil {
			return SlotClaimResponse{OK: false, Error: egErr.Error()}
		}
	}
	fReqCopy := *fReq
	fReqCopy.TenantID = tenantID
	fReqCopy.Isolation = effIso
	fReqCopy.NetEgress = normEgress
	fReqCopy.EnvNetEgress = normEnvEgress
	fReq = &fReqCopy

	start := time.Now()
	if d.cfg.ForkHandler != nil {
		res, err := d.cfg.ForkHandler(ctx, fReq)
		if err != nil {
			return SlotClaimResponse{OK: false, Error: err.Error()}
		}
		if res == nil {
			return SlotClaimResponse{OK: false, Error: "fork handler returned nil result"}
		}
		if res.ForkDurationNs == 0 {
			res.ForkDurationNs = time.Since(start).Nanoseconds()
		}
		d.forksServed.Add(1)
		d.touchActivity()
		return SlotClaimResponse{OK: true, PID: res.PID, Fork: res}
	}

	rt, err := d.daemonRuntimeForTenant(tenantID)
	if err != nil {
		return SlotClaimResponse{OK: false, Error: "init daemon runtime: " + err.Error()}
	}
	forkOpts := ForkOptions{
		Name:           fReq.Name,
		Ports:          fReq.Ports,
		Network:        fReq.Network,
		NetEgress:      fReq.NetEgress,
		EnvNetEgress:   fReq.EnvNetEgress,
		AutoRemove:     fReq.AutoRemove,
		NoDaemon:       fReq.NoDaemon,
		DiskMode:       fReq.DiskMode,
		DiskPreset:     fReq.DiskPreset,
		DiskConf:       fReq.DiskConf,
		DiskOpts:       slices.Clone(fReq.DiskOpts),
		DiskRAMBudget:  fReq.DiskRAMBudget,
		DiskQuota:      fReq.DiskQuota,
		Hugepages:      fReq.Hugepages,
		Isolation:      fReq.Isolation,
		TenantID:       tenantID,
		CgroupLimits:   fReq.CgroupLimits,
		Headless:       fReq.Headless,
		Display:        fReq.Display,
		DisplayCapture: fReq.DisplayCapture,
	}
	ctr, err := rt.Fork(ctx, fReq.Source, forkOpts)
	if err != nil {
		return SlotClaimResponse{OK: false, Error: err.Error()}
	}
	elapsed := time.Since(start)
	res := &ForkRPCResult{
		ID:             ctr.ID,
		Name:           ctr.Name,
		State:          string(ctr.State),
		Image:          ctr.Image,
		OS:             ctr.OS,
		ForkDurationNs: elapsed.Nanoseconds(),
	}
	if info, ierr := rt.load(ctr.ID); ierr == nil {
		res.Backend = info.Backend
		res.PID = info.PID
		res.AgentPort = info.AgentPort
		res.GuestIP = info.GuestIP
		res.GuestMAC = info.GuestMAC
		res.DiskMode = info.DiskMode
		res.Isolation = info.Isolation
	}
	d.forksServed.Add(1)
	d.touchActivity()
	return SlotClaimResponse{
		OK:   true,
		PID:  res.PID,
		Fork: res,
	}
}

func (d *SlotPoolDaemon) handleRollback(ctx context.Context, req SlotClaimRPC) SlotClaimResponse {
	if req.Rollback == nil {
		return SlotClaimResponse{OK: false, Error: "rollback RPC requires rollback parameters"}
	}
	rb := req.Rollback
	tenantID, terr := resolveRPCTenantID(req.TenantID, rb.TenantID)
	if terr != nil {
		return SlotClaimResponse{OK: false, Error: terr.Error()}
	}
	if strings.TrimSpace(rb.Container) == "" || strings.TrimSpace(rb.Snapshot) == "" {
		return SlotClaimResponse{OK: false, Error: "rollback requires container and snapshot"}
	}
	if strings.TrimSpace(rb.DiskConf) != "" && !filepath.IsAbs(rb.DiskConf) {
		return SlotClaimResponse{OK: false, Error: "diskConf must be an absolute path"}
	}
	if tenantID != "" && strings.TrimSpace(rb.DiskConf) != "" {
		tState, serr := tenantStateDir(d.daemonHome(), tenantID)
		if serr != nil {
			return SlotClaimResponse{OK: false, Error: serr.Error()}
		}
		if _, cerr := VerifyContainedFile(tState, rb.DiskConf); cerr != nil {
			return SlotClaimResponse{OK: false, Error: fmt.Sprintf("tenant %q diskConf containment: %v", tenantID, cerr)}
		}
	}
	effIso := rb.Isolation
	if isHardenedIsolation(d.cfg.Isolation) {
		var ierr error
		effIso, ierr = d.enforceDaemonIsolation(rb.Isolation)
		if ierr != nil {
			return SlotClaimResponse{OK: false, Error: ierr.Error()}
		}
		if rb.DiskConf != "" || len(rb.DiskOpts) > 0 {
			if _, _, _, _, _, cerr := ResolveCow3DiskSettings(d.cfg.Isolation, effIso, rb.DiskMode, rb.DiskPreset, rb.DiskConf, rb.DiskOpts, false); cerr != nil {
				if strings.Contains(cerr.Error(), "downgrade") {
					return SlotClaimResponse{OK: false, Error: d.downgradeErr().Error()}
				}
				return SlotClaimResponse{OK: false, Error: cerr.Error()}
			}
		}
	}
	normEgress, egErr := d.enforceDaemonNetEgress(rb.NetEgress, false)
	if egErr != nil {
		return SlotClaimResponse{OK: false, Error: egErr.Error()}
	}
	normEnvEgress := ""
	if normEgress == "" && strings.TrimSpace(rb.EnvNetEgress) != "" {
		normEnvEgress, egErr = d.enforceDaemonNetEgress(rb.EnvNetEgress, false)
		if egErr != nil {
			return SlotClaimResponse{OK: false, Error: egErr.Error()}
		}
	}
	rt, err := d.daemonRuntimeForTenant(tenantID)
	if err != nil {
		return SlotClaimResponse{OK: false, Error: "init daemon runtime: " + err.Error()}
	}
	out, err := rt.Rollback(ctx, rb.Container, rb.Snapshot, RollbackOptions{
		NoDaemon:       rb.NoDaemon,
		NetEgress:      normEgress,
		EnvNetEgress:   normEnvEgress,
		DiskMode:       rb.DiskMode,
		DiskPreset:     rb.DiskPreset,
		DiskConf:       rb.DiskConf,
		DiskOpts:       slices.Clone(rb.DiskOpts),
		DiskRAMBudget:  rb.DiskRAMBudget,
		DiskQuota:      rb.DiskQuota,
		Hugepages:      rb.Hugepages,
		Isolation:      effIso,
		TenantID:       tenantID,
		Headless:       rb.Headless,
		Display:        rb.Display,
		DisplayCapture: rb.DisplayCapture,
	})
	if err != nil {
		return SlotClaimResponse{OK: false, Error: err.Error()}
	}
	res := &RollbackRPCResult{
		ID:         out.Container.ID,
		PreviousID: out.PreviousID,
		Name:       out.Container.Name,
		Snapshot:   out.Snapshot,
		State:      string(out.Container.State),
		DurationNs: out.Duration.Nanoseconds(),
	}
	if info, ierr := rt.load(out.Container.ID); ierr == nil {
		res.Backend = info.Backend
		res.PID = info.PID
		res.AgentPort = info.AgentPort
	}
	d.forksServed.Add(1)
	d.touchActivity()
	return SlotClaimResponse{
		OK:       true,
		PID:      res.PID,
		Rollback: res,
	}
}

func (d *SlotPoolDaemon) status() *SlotDaemonStatus {
	d.mu.Lock()
	warm := make(map[int]int, len(d.pools))
	for _, shape := range d.cfg.Shapes {
		warm[shape] = len(d.pools[shape])
	}
	for k, v := range d.pools {
		warm[k] = len(v)
	}
	maxRAMMiB := d.cfg.MaxRAMMiB
	if maxRAMMiB == 0 {
		if d.observedAutoMaxRAM > 0 {
			maxRAMMiB = d.observedAutoMaxRAM
		} else {
			maxRAMMiB = ProbeDefaultSlotMaxRAMMiB()
		}
	}
	sockPath := d.cfg.SocketPath
	d.mu.Unlock()
	cached, hits, misses := d.cache.Stats()
	return &SlotDaemonStatus{
		PID:                os.Getpid(),
		Socket:             sockPath,
		PoolSize:           d.cfg.PoolSize,
		MaxRAMMiB:          maxRAMMiB,
		MaxCachedSnapshots: d.cache.Cap(),
		Isolation:          d.cfg.Isolation,
		WarmSlots:          warm,
		CachedSnapshots:    cached,
		CacheHits:          hits,
		CacheMisses:        misses,
		ClaimsServed:       d.claimsServed.Load(),
		ForksServed:        d.forksServed.Load(),
		StartedAt:          d.startedAt,
	}
}

func (d *SlotPoolDaemon) handleClaim(ctx context.Context, req SlotClaimRPC) SlotClaimResponse {
	tenantID, terr := resolveRPCTenantID(req.TenantID, "")
	if terr != nil {
		return SlotClaimResponse{OK: false, Error: terr.Error()}
	}
	req.TenantID = tenantID
	if req.SnapDir == "" || !filepath.IsAbs(req.SnapDir) {
		return SlotClaimResponse{OK: false, Error: "snapDir must be an absolute path"}
	}
	if req.WorkDir == "" || !filepath.IsAbs(req.WorkDir) {
		return SlotClaimResponse{OK: false, Error: "workDir must be an absolute path"}
	}
	if strings.TrimSpace(req.DiskConf) != "" && !filepath.IsAbs(req.DiskConf) {
		return SlotClaimResponse{OK: false, Error: "diskConf must be an absolute path"}
	}
	if tenantID != "" {
		if cerr := validateTenantClaimPaths(d.daemonHome(), tenantID, req); cerr != nil {
			return SlotClaimResponse{OK: false, Error: cerr.Error()}
		}
	} else if len(req.LandlockRW) > 0 {
		absHome, err := filepath.Abs(d.daemonHome())
		if err != nil {
			return SlotClaimResponse{OK: false, Error: err.Error()}
		}
		snapsRoot := filepath.Join(absHome, "snapshots")
		for _, dir := range req.LandlockRW {
			if dir == "" || !filepath.IsAbs(dir) {
				return SlotClaimResponse{OK: false, Error: fmt.Sprintf("landlockRw %q must be an absolute path", dir)}
			}
			if _, cerr := VerifyContainedDir(snapsRoot, dir); cerr != nil {
				return SlotClaimResponse{OK: false, Error: fmt.Sprintf("landlockRw containment: %v", cerr)}
			}
			if perr := checkPrivateDir(dir, false); perr != nil {
				return SlotClaimResponse{OK: false, Error: fmt.Sprintf("landlockRw permissions: %v", perr)}
			}
		}
	}
	cached, ramFD, stateFD, hotsetFD, err := d.cache.OpenClaimFDs(req.SnapDir)
	if err != nil {
		return SlotClaimResponse{OK: false, Error: err.Error()}
	}
	defer func() {
		_ = unix.Close(ramFD)
		_ = unix.Close(stateFD)
		if hotsetFD >= 0 {
			_ = unix.Close(hotsetFD)
		}
	}()
	if cached.TargetPinned != nil {
		if tErr := checkSnapshotTarget(&Snapshot{TargetPinned: cached.TargetPinned}); tErr != nil {
			return SlotClaimResponse{OK: false, Error: tErr.Error()}
		}
	}
	if tenantID != "" && cached.TenantLabel != "" && cached.TenantLabel != tenantID {
		return SlotClaimResponse{
			OK:    false,
			Error: fmt.Sprintf("tenant %q claim snapshot label %q mismatch", tenantID, cached.TenantLabel),
		}
	}
	wantArch, aerr := expectedHostSnapshotArch(goruntime.GOOS, goruntime.GOARCH)
	if aerr != nil {
		return SlotClaimResponse{OK: false, Error: aerr.Error()}
	}
	if cached.ArchID != wantArch {
		return SlotClaimResponse{
			OK:    false,
			Error: fmt.Sprintf("snapshot arch %d does not match host %s/%s (expected %d)", cached.ArchID, goruntime.GOOS, goruntime.GOARCH, wantArch),
		}
	}
	cpus := req.CPUs
	if cpus == 0 {
		cpus = cached.NumCPUs
	}
	if cpus != cached.NumCPUs {
		return SlotClaimResponse{
			OK:    false,
			Error: fmt.Sprintf("requested cpus=%d does not match snapshot cpus=%d", cpus, cached.NumCPUs),
		}
	}

	effIso, err := d.enforceDaemonIsolation(req.Isolation)
	if err != nil {
		return SlotClaimResponse{OK: false, Error: err.Error()}
	}
	if req.NetUnix != "" {
		if err := checkUnixNetworkPath(req.NetUnix); err != nil {
			return SlotClaimResponse{OK: false, Error: fmt.Sprintf("invalid netUnix: %v", err)}
		}
		if req.Restrict {
			return SlotClaimResponse{OK: false, Error: "slot claim cannot combine restrict and netUnix"}
		}
		if strings.TrimSpace(req.NetEgress) != "" {
			return SlotClaimResponse{OK: false, Error: "slot claim cannot combine netEgress and netUnix"}
		}
	}
	normEgress, egErr := d.enforceDaemonNetEgress(req.NetEgress, req.Restrict)
	if egErr != nil {
		return SlotClaimResponse{OK: false, Error: egErr.Error()}
	}
	req.NetEgress = normEgress
	if req.DiskPreset != "" || req.DiskConf != "" || len(req.DiskOpts) > 0 {
		_, _, absConf, cleanOpts, checkedIso, cerr := ResolveCow3DiskSettings(effIso, effIso, req.DiskMode, req.DiskPreset, req.DiskConf, req.DiskOpts, false)
		if cerr != nil {
			if isHardenedIsolation(d.cfg.Isolation) && strings.Contains(cerr.Error(), "downgrade") {
				return SlotClaimResponse{OK: false, Error: d.downgradeErr().Error()}
			}
			return SlotClaimResponse{OK: false, Error: cerr.Error()}
		}
		req.DiskConf = absConf
		req.DiskOpts = cleanOpts
		effIso = checkedIso
	}
	req.Isolation = effIso
	if req.CoreSchedSharePID < 0 {
		return SlotClaimResponse{OK: false, Error: fmt.Sprintf("invalid coreSchedSharePid %d", req.CoreSchedSharePID)}
	}
	if effIso == IsolationStrict && req.CoreSchedSharePID > 0 {
		return SlotClaimResponse{OK: false, Error: "coreSchedSharePid is forbidden under --isolation=strict"}
	}
	if effIso == IsolationStandard && req.CoreSchedSharePID > 0 {
		return SlotClaimResponse{OK: false, Error: "coreSchedSharePid requires --isolation=tenant"}
	}
	if effIso == IsolationTenant && req.CoreSchedSharePID == 0 && tenantID != "" {
		req.CoreSchedSharePID = d.liveTenantAnchorPID(tenantID)
	}

	parentRAM := ""
	if effIso != IsolationStrict && !isEphemeralSnapDir(cached.SnapDir) {
		parentRAM = filepath.Join(cached.SnapDir, "ram.bin")
	}
	payload, err := formatSlotClaimPayload(req, hotsetFD >= 0, parentRAM)
	if err != nil {
		return SlotClaimResponse{OK: false, Error: err.Error()}
	}

	slot := d.popWarmSlot(cpus, cached.RAMSize)
	if slot != nil {
		// Replenish immediately in background so the next fork gets a warm slot.
		d.scheduleRefill(ctx, cpus)
	} else {
		spawnCfg := d.cfg
		minMiB := int((cached.RAMSize + (1<<20 - 1)) >> 20)
		d.mu.Lock()
		obsMaxRAM := d.observedAutoMaxRAM
		d.mu.Unlock()
		if (spawnCfg.MaxRAMMiB > 0 && minMiB > spawnCfg.MaxRAMMiB) || (obsMaxRAM > 0 && minMiB > obsMaxRAM) {
			spawnCfg.MaxRAMMiB = minMiB
		}
		slot, err = d.spawner(ctx, spawnCfg, cpus)
		if err != nil {
			return SlotClaimResponse{OK: false, Error: "spawn slot: " + err.Error()}
		}
		if spawnCfg.MaxRAMMiB == 0 && slot.MaxRAMMiB > 0 {
			d.mu.Lock()
			d.recordObservedMaxRAMLocked(slot.MaxRAMMiB)
			d.mu.Unlock()
			if slot.MaxRAMMiB < minMiB {
				slot.CloseAndDiscard()
				spawnCfg.MaxRAMMiB = minMiB
				slot, err = d.spawner(ctx, spawnCfg, cpus)
				if err != nil {
					return SlotClaimResponse{OK: false, Error: "spawn slot: " + err.Error()}
				}
			}
		}
	}

	if slot.GIC != "" && slot.GIC != cached.GICVersion {
		slot.CloseAndDiscard()
		return SlotClaimResponse{
			OK:    false,
			Error: fmt.Sprintf("slot irqchip %q does not match snapshot irqchip %q", slot.GIC, cached.GICVersion),
		}
	}

	var cgroupTenant, cgroupVM string
	if d.cgroup != nil && d.cgroup.Enabled() && slot.PID > 0 {
		cgroupTenant = tenantID
		if cgroupTenant == "" {
			cgroupTenant = cgroupDefaultTenant
		}
		cgroupVM = strings.TrimSpace(req.VMID)
		if cgroupVM == "" {
			cgroupVM = filepath.Base(filepath.Clean(req.WorkDir))
		}
		limits := DefaultCgroupLimits(cpus, int(cached.RAMSize>>20))
		if req.CgroupLimits != nil {
			limits = *req.CgroupLimits
		}
		if cerr := d.cgroup.CreateAndAttach(cgroupTenant, cgroupVM, slot.PID, limits); cerr != nil {
			slot.CloseAndDiscard()
			_ = d.cgroup.Remove(cgroupTenant, cgroupVM)
			return SlotClaimResponse{OK: false, Error: "attach cgroup: " + cerr.Error()}
		}
	}

	fds := []int{ramFD, stateFD}
	if hotsetFD >= 0 {
		fds = append(fds, hotsetFD)
	}
	if err := sendSlotClaimFDs(slot.CtrlFD, []byte(payload), fds); err != nil {
		slot.CloseAndDiscard()
		if cgroupVM != "" {
			_ = d.cgroup.Remove(cgroupTenant, cgroupVM)
		}
		return SlotClaimResponse{OK: false, Error: "send claim to slot: " + err.Error()}
	}

	reply, err := readLineFromFD(ctx, slot.CtrlFD, 15*time.Second)
	if err != nil {
		slot.CloseAndDiscard()
		if cgroupVM != "" {
			_ = d.cgroup.Remove(cgroupTenant, cgroupVM)
		}
		return SlotClaimResponse{OK: false, Error: "read slot claim ack: " + err.Error()}
	}
	reply = strings.TrimSpace(reply)
	if reply != "CLAIMED ok" {
		slot.CloseAndDiscard()
		if cgroupVM != "" {
			_ = d.cgroup.Remove(cgroupTenant, cgroupVM)
		}
		msg := strings.TrimPrefix(reply, "ERR ")
		if msg == "" {
			msg = "slot claim failed"
		}
		return SlotClaimResponse{OK: false, Error: Sanitize(msg)}
	}

	pid := slot.PID
	pidStart := slot.PIDStart
	// One-shot slot lifecycle: detach control fd and NEVER recycle this process.
	slot.Detach()
	if effIso == IsolationTenant && tenantID != "" {
		d.recordTenantAnchorPID(tenantID, pid, pidStart)
	}
	d.claimsServed.Add(1)
	d.touchActivity()

	return SlotClaimResponse{
		OK:       true,
		PID:      pid,
		PIDStart: pidStart,
	}
}

func writeSlotRPCResp(conn net.Conn, resp SlotClaimResponse) {
	b, err := json.Marshal(resp)
	if err != nil {
		return
	}
	b = append(b, '\n')
	_, _ = conn.Write(b)
}

func hasASCIIControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// SlotDaemonSocketPath returns the Unix socket path for kido-d. When KIDO_DAEMON_SOCKET is
// set to a clean absolute path (e.g. /run/kido/kido-d.sock under systemd), it takes precedence;
// otherwise it uses <home>/kido-d.sock, falling back to a short hashed path in os.TempDir()
// if home is too long for sun_path.
func SlotDaemonSocketPath(home string) string {
	if raw := strings.TrimSpace(os.Getenv("KIDO_DAEMON_SOCKET")); raw != "" {
		if filepath.IsAbs(raw) && !hasASCIIControl(raw) {
			clean := filepath.Clean(raw)
			if clean != "/" && len(clean) < 100 {
				return clean
			}
		}
	}
	p := filepath.Join(home, "kido-d.sock")
	if len(p) < 100 {
		return p
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte(filepath.Clean(home)))
	return filepath.Join(os.TempDir(), fmt.Sprintf("kido-d-%x.sock", h.Sum64()))
}

// SlotDaemonRPC sends a single request to kido-d over sockPath and returns the decoded response.
func SlotDaemonRPC(ctx context.Context, sockPath string, req SlotClaimRPC) (*SlotClaimResponse, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", sockPath)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	deadline := time.Now().Add(20 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	b, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	b = append(b, '\n')
	if _, err := conn.Write(b); err != nil {
		return nil, err
	}
	line, err := bufio.NewReader(io.LimitReader(conn, maxSlotClaimRPC)).ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(line) == 0 {
		return nil, errors.New("kido-d closed connection without response")
	}
	var resp SlotClaimResponse
	if err := json.Unmarshal(line, &resp); err != nil {
		return nil, fmt.Errorf("invalid kido-d response: %w", err)
	}
	if !resp.OK {
		if resp.Error != "" {
			if strings.Contains(resp.Error, strictDaemonDowngradeMsg) {
				return &resp, fmt.Errorf("%w", ErrStrictIsolationRequired)
			}
			if strings.Contains(resp.Error, tenantDaemonDowngradeMsg) {
				return &resp, fmt.Errorf("%w", ErrTenantIsolationRequired)
			}
			return &resp, errors.New(resp.Error)
		}
		return &resp, errors.New("kido-d request failed")
	}
	return &resp, nil
}

// FindSlotDaemonBinary locates a standalone kido-d binary next to kido, in ../libexec/kido, or PATH.
func FindSlotDaemonBinary() string {
	if p := os.Getenv("KIDO_DAEMON"); p != "" {
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0 {
			return p
		}
		return ""
	}
	if exe, err := os.Executable(); err == nil && exe != "" {
		if real, rerr := filepath.EvalSymlinks(exe); rerr == nil {
			exe = real
		}
		dir := filepath.Dir(exe)
		for _, cand := range []string{
			filepath.Join(dir, "kido-d"),
			filepath.Join(dir, "..", "libexec", "kido", "kido-d"),
		} {
			if st, serr := os.Stat(cand); serr == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0 {
				return cand
			}
		}
	}
	if p, err := exec.LookPath("kido-d"); err == nil {
		return p
	}
	return ""
}

// EnsureSlotDaemon checks whether kido-d is reachable for home and lazily auto-spawns one with an
// idle auto-exit timeout when absent.
func EnsureSlotDaemon(ctx context.Context, home string) (string, error) {
	sock := SlotDaemonSocketPath(home)
	probeCtx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	_, err := SlotDaemonRPC(probeCtx, sock, SlotClaimRPC{Op: "status"})
	cancel()
	if err == nil {
		return sock, nil
	}

	var cmd *exec.Cmd
	if bin := FindSlotDaemonBinary(); bin != "" {
		cmd = exec.Command(bin,
			"--home", home,
			"--socket", sock,
			"--idle-timeout", DefaultSlotIdleTimeout.String(),
		)
	} else if exe, eerr := os.Executable(); eerr == nil && exe != "" {
		cmd = exec.Command(exe, "__daemon",
			"--home", home,
			"--socket", sock,
			"--idle-timeout", DefaultSlotIdleTimeout.String(),
		)
	} else {
		return "", errors.New("cannot locate kido-d or kido binary for slot daemon")
	}

	cmd.Env = append(sanitizeDaemonEnv(os.Environ()), "KIDO_HOME="+home)
	if devNull, nerr := os.OpenFile(os.DevNull, os.O_RDWR, 0); nerr == nil {
		cmd.Stdin = devNull
		cmd.Stdout = devNull
		cmd.Stderr = devNull
		defer devNull.Close()
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("auto-spawn kido-d: %w", err)
	}
	_ = cmd.Process.Release()

	waitDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(waitDeadline) {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		pCtx, pCancel := context.WithTimeout(ctx, 100*time.Millisecond)
		_, perr := SlotDaemonRPC(pCtx, sock, SlotClaimRPC{Op: "status"})
		pCancel()
		if perr == nil {
			return sock, nil
		}
		time.Sleep(5 * time.Millisecond)
	}
	return "", fmt.Errorf("kido-d did not become ready on %s", sock)
}

func (r *Runtime) claimSlotViaDaemon(ctx context.Context, req SlotClaimRPC) (*SlotClaimResponse, error) {
	if r.slotClaimer != nil {
		return r.slotClaimer(ctx, req)
	}
	sock, err := EnsureSlotDaemon(ctx, r.Home)
	if err != nil {
		return nil, err
	}
	return SlotDaemonRPC(ctx, sock, req)
}

// ParseSlotShapes parses a comma-separated list of vCPU counts (for example "2,4").
func ParseSlotShapes(raw string) ([]int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return DefaultSlotPoolShapes(), nil
	}
	var out []int
	seen := make(map[int]bool)
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < 1 || n > snapshotMaxCPUs {
			return nil, fmt.Errorf("invalid slot shape %q (want 1..%d)", part, snapshotMaxCPUs)
		}
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("at least one vCPU shape is required")
	}
	return out, nil
}
