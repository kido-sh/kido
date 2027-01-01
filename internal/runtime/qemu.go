package runtime

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/kido-sh/kido/internal/engine"
	"github.com/kido-sh/kido/internal/imageref"
	"github.com/kido-sh/kido/internal/mount"
	"github.com/kido-sh/kido/internal/proto"
)

const (
	readyTimeout   = 30 * time.Second
	defaultStop    = 10 * time.Second
	defaultCPUs    = 2
	defaultMemory  = 1024
	minMemoryMB    = 256
	minGPUMemoryMB = 64
	maxMemoryMB    = math.MaxInt64 >> 20
)

type qemuLaunch struct {
	machineArgs  []string
	readyTimeout time.Duration
	start        func(*exec.Cmd) error
}

func (r *Runtime) Create(ctx context.Context, opts engine.CreateOptions) (*engine.Container, error) {
	info, err := r.prepare(ctx, opts)
	if err != nil {
		return nil, err
	}
	if err := r.Start(ctx, info.ID); err != nil {
		return info.container(), fmt.Errorf("container %s: %w", info.Name, err)
	}
	info, err = r.load(info.ID)
	if err != nil {
		return nil, err
	}
	return info.container(), nil
}

// prepare validates opts and makes the container directory, its disk and container.json, without
// booting it.
func (r *Runtime) prepare(ctx context.Context, opts engine.CreateOptions) (*Info, error) {
	ref, err := imageref.Parse(opts.Image)
	if err != nil {
		return nil, err
	}
	img, err := r.loadImage(ref)
	if err != nil {
		return nil, err
	}
	if err := checkGuestPlatform(r.Backend, img.OS, img.Arch); err != nil {
		return nil, fmt.Errorf("image %s: %w", opts.Image, err)
	}
	if img.Target != nil {
		if err := engine.MatchHostTarget(ProbeHostTarget(), img.Target); err != nil {
			return nil, fmt.Errorf("image %s: %w", opts.Image, err)
		}
	}
	if opts.Name != "" && !ValidName(opts.Name) {
		return nil, fmt.Errorf("invalid container name %q: must match %s", opts.Name, nameRE)
	}
	backend := r.resolveContainerBackend(img.OS, opts)
	cpus, err := resolveQEMUCPUs(opts.CPUs, backend)
	if err != nil {
		return nil, err
	}
	opts.CPUs = cpus
	if opts.MemoryMB == 0 {
		opts.MemoryMB = defaultMemory
	}
	if opts.MemoryMB < minMemoryMB {
		return nil, fmt.Errorf("--memory %d: must be at least %d MB", opts.MemoryMB, minMemoryMB)
	}
	if int64(opts.MemoryMB) > maxMemoryMB {
		return nil, fmt.Errorf("--memory %d: exceeds byte-size range", opts.MemoryMB)
	}
	if opts.GPUMemoryMB != 0 && !opts.GPU {
		return nil, errors.New("--gpu-memory requires --gpu")
	}
	if opts.GPUWorker != "" && !opts.GPU {
		return nil, errors.New("--gpu-worker requires --gpu")
	}
	if opts.GPUTrace != "" && !opts.GPU {
		return nil, errors.New("--gpu-trace requires --gpu")
	}
	if opts.GPUMode != "" && !opts.GPU {
		return nil, errors.New("--gpu-mode requires --gpu")
	}
	if opts.GPUMinMetal != "" && !opts.GPU {
		return nil, errors.New("--gpu-min-metal requires --gpu")
	}
	if opts.GPUMaxMetal != "" && !opts.GPU {
		return nil, errors.New("--gpu-max-metal requires --gpu")
	}
	if opts.GPUMinFamily != "" && !opts.GPU {
		return nil, errors.New("--gpu-min-family requires --gpu")
	}
	if opts.GPUMaxFamily != "" && !opts.GPU {
		return nil, errors.New("--gpu-max-family requires --gpu")
	}
	if opts.GPUDrainTimeoutMs != nil && !opts.GPU {
		return nil, errors.New("--gpu-drain-timeout requires --gpu")
	}
	if opts.NPUMemoryMB != 0 && !opts.NPU {
		return nil, errors.New("--npu-memory requires --npu")
	}
	if opts.NPUWorker != "" && !opts.NPU {
		return nil, errors.New("--npu-worker requires --npu")
	}
	if opts.NPU {
		if backend != backendKVM {
			return nil, errors.New("--npu requires the kvm backend on Linux")
		}
		if opts.NPUMemoryMB != 0 && (opts.NPUMemoryMB < 64 || opts.NPUMemoryMB > 4096) {
			return nil, fmt.Errorf("--npu-memory %d: must be between 64 and 4096 MB", opts.NPUMemoryMB)
		}
	}
	if len(opts.USB) > 0 {
		usbSpecs, err := ParseUSBPassthroughSpecs(opts.USB)
		if err != nil {
			return nil, err
		}
		if err := usbSupported(backend); err != nil {
			return nil, err
		}
		opts.USB = usbSpecs
	}
	if opts.Display && !opts.GPU {
		return nil, errors.New("--display requires --gpu")
	}
	if opts.DisplaySize != "" && !opts.Display {
		return nil, errors.New("--display-size requires --display")
	}
	if opts.DisplayTitle != "" && !opts.Display {
		return nil, errors.New("--display-title requires --display")
	}
	if opts.DisplayCapture != "" && !opts.Display {
		return nil, errors.New("--display-capture requires --display")
	}
	if opts.GPU {
		prof, err := ParseGPUProfile(opts.GPUMode, opts.GPUMinMetal, opts.GPUMaxMetal, opts.GPUMinFamily, opts.GPUMaxFamily)
		if err != nil {
			return nil, err
		}
		if opts.Display {
			if backend != backendVZ {
				return nil, errors.New("--display is currently supported only on macOS with the vz backend")
			}
			if prof.Mode == GPUModeCompute {
				return nil, errors.New("--display requires graphics capability (cannot be combined with --gpu-mode compute)")
			}
			if prof.Mode == "" || prof.Mode == GPUModeAuto {
				prof.Mode = GPUModeGraphics
			}
			normSize, err := ParseDisplaySize(opts.DisplaySize)
			if err != nil {
				return nil, err
			}
			opts.DisplaySize = normSize
			if opts.DisplayCapture != "" {
				absCap, err := filepath.Abs(opts.DisplayCapture)
				if err != nil {
					return nil, fmt.Errorf("--display-capture %q: %w", opts.DisplayCapture, err)
				}
				if st, err := os.Stat(absCap); err == nil && st.IsDir() {
					return nil, fmt.Errorf("--display-capture %q is a directory", opts.DisplayCapture)
				}
				parent := filepath.Dir(absCap)
				pst, err := os.Stat(parent)
				if err != nil || !pst.IsDir() {
					return nil, fmt.Errorf("--display-capture parent directory %q does not exist", parent)
				}
				opts.DisplayCapture = absCap
			}
		}
		opts.GPUMode = prof.Mode
		opts.GPUMinMetal = FormatMetalAPI(prof.MinMetal)
		opts.GPUMaxMetal = FormatMetalAPI(prof.MaxMetal)
		opts.GPUMinFamily = prof.MinFamily
		opts.GPUMaxFamily = prof.MaxFamily
		if backend != backendVZ && backend != backendKVM {
			return nil, errors.New("--gpu requires the vz backend on macOS 27+ or the kvm backend on Linux")
		}
		if opts.GPUWorker != "" && backend != backendKVM {
			return nil, errors.New("--gpu-worker is only supported on Linux with the kvm backend")
		}
		if err := gpuSupported(backend, opts.GPUWorker); err != nil {
			return nil, err
		}
		if opts.GPUMemoryMB != 0 {
			if opts.GPUMemoryMB < minGPUMemoryMB {
				return nil, fmt.Errorf("--gpu-memory %d: must be at least %d MB", opts.GPUMemoryMB, minGPUMemoryMB)
			}
			if int64(opts.GPUMemoryMB) > maxMemoryMB {
				return nil, fmt.Errorf("--gpu-memory %d: exceeds byte-size range", opts.GPUMemoryMB)
			}
		}
		if opts.GPUDrainTimeoutMs != nil && *opts.GPUDrainTimeoutMs < 0 {
			return nil, fmt.Errorf("--gpu-drain-timeout %d: must be >= 0", *opts.GPUDrainTimeoutMs)
		}
		if opts.GPUTrace != "" {
			absTrace, err := filepath.Abs(opts.GPUTrace)
			if err != nil {
				return nil, fmt.Errorf("--gpu-trace %q: %w", opts.GPUTrace, err)
			}
			if st, err := os.Stat(absTrace); err == nil && st.IsDir() {
				return nil, fmt.Errorf("--gpu-trace %q is a directory", opts.GPUTrace)
			}
			parent := filepath.Dir(absTrace)
			pst, err := os.Stat(parent)
			if err != nil || !pst.IsDir() {
				return nil, fmt.Errorf("--gpu-trace parent directory %q does not exist", parent)
			}
			opts.GPUTrace = absTrace
		}
	}
	if opts.Network == "default" || opts.Network == "bridge" {
		opts.Network = ""
	}
	if err := checkUnixNetwork(opts.Network, backend); err != nil {
		return nil, err
	}
	if path, ok := UnixNetworkPath(opts.Network); ok && r.tenantID != "" {
		if _, cerr := VerifyContainedSocket(filepath.Join(r.StateRoot(), "networks"), path); cerr != nil {
			return nil, fmt.Errorf("--network %s: tenant %q socket containment: %w", opts.Network, r.tenantID, cerr)
		}
	}
	if opts.Network != "" && opts.Network != NetworkNone && !IsUnixNetwork(opts.Network) {
		if backend != backendVZ {
			if backend == backendKVM {
				return nil, fmt.Errorf("--network %s: networks need the vz backend (KIDO_BACKEND=vz); the kvm backend has the default network, none, and unix:PATH", opts.Network)
			}
			if backend == backendHVF {
				return nil, fmt.Errorf("--network %s: networks need the vz backend (KIDO_BACKEND=vz); the hvf backend has the default network, none, and unix:PATH", opts.Network)
			}
			return nil, fmt.Errorf("--network %s: networks need the vz backend (KIDO_BACKEND=vz); QEMU only has the default network and none", opts.Network)
		}
		n, err := r.GetNetwork(opts.Network)
		if err != nil {
			return nil, err
		}
		opts.Network = n.Name
	}
	if opts.Network != "" && backend == backendVZ {
		if err := vmnetSupported(); err != nil {
			return nil, fmt.Errorf("--network %s: %w", opts.Network, err)
		}
	}
	ports, err := resolvePorts(opts.Ports)
	if err != nil {
		return nil, err
	}
	if err := mount.Check(opts.Mounts); err != nil {
		return nil, err
	}
	if (opts.DiskPreset != "" || opts.DiskConf != "" || len(opts.DiskOpts) > 0) && !isRustVMMBackend(backend) {
		return nil, errors.New("--disk-preset/--disk-conf/--disk-opt require the hvf (macOS) or kvm (Linux) backend")
	}
	diskMode, effPreset, absDiskConf, cleanDiskOpts, isolation, err := ResolveCow3DiskSettings(
		"",
		opts.Isolation,
		opts.DiskMode,
		opts.DiskPreset,
		opts.DiskConf,
		opts.DiskOpts,
		opts.AutoRemove,
	)
	if err != nil {
		return nil, err
	}
	if opts.NPU && isHardenedIsolation(isolation) {
		return nil, fmt.Errorf("--isolation=%s does not permit VirtioNPU (--npu/--npu-worker)", isolation)
	}
	if len(opts.USB) > 0 && isHardenedIsolation(isolation) {
		return nil, fmt.Errorf("--isolation=%s does not permit host USB passthrough (--usb)", isolation)
	}
	netEgress, err := ResolveNetEgress(opts.NetEgress, "", "", isolation, opts.Network)
	if err != nil {
		return nil, err
	}
	if backend == backendQEMU {
		if err := CheckQEMUEgressSupported(isolation, opts.Network, netEgress); err != nil {
			return nil, err
		}
	} else if err := ValidateNetEgressForBackend(netEgress, backend); err != nil {
		return nil, err
	}
	if _, err := ParseByteSize(opts.DiskRAMBudget, DefaultDiskRAMBudgetBytes); err != nil {
		return nil, fmt.Errorf("--disk-ram-budget: %w", err)
	}
	if _, err := ParseByteSize(opts.DiskQuota, DefaultDiskQuotaBytes); err != nil {
		return nil, fmt.Errorf("--disk-quota: %w", err)
	}

	info, err := r.allocate(opts.Name, func(info *Info) error {
		info.Image = ref.String()
		info.OS = img.OS
		info.Arch = img.Arch
		info.RootUUID = img.RootUUID
		info.Ports = ports
		info.Network = opts.Network
		info.NetEgress = netEgress
		info.CPUs = opts.CPUs
		info.MemoryMB = opts.MemoryMB
		info.GPU = opts.GPU
		info.GPUMemoryMB = opts.GPUMemoryMB
		info.GPUWorker = opts.GPUWorker
		info.GPUTrace = opts.GPUTrace
		info.GPUMode = opts.GPUMode
		info.GPUMinMetal = opts.GPUMinMetal
		info.GPUMaxMetal = opts.GPUMaxMetal
		info.GPUMinFamily = opts.GPUMinFamily
		info.GPUMaxFamily = opts.GPUMaxFamily
		info.GPUDrainTimeoutMs = cloneInt64Ptr(opts.GPUDrainTimeoutMs)
		info.NPU = opts.NPU
		info.NPUMemoryMB = opts.NPUMemoryMB
		info.NPUWorker = opts.NPUWorker
		info.USB = opts.USB
		info.Display = opts.Display
		info.DisplaySize = opts.DisplaySize
		info.DisplayTitle = opts.DisplayTitle
		info.DisplayCapture = opts.DisplayCapture
		info.Labels = opts.Labels
		info.Backend = backend
		info.AutoRemove = opts.AutoRemove
		info.DiskMode = diskMode
		info.DiskPreset = effPreset
		info.DiskConf = absDiskConf
		info.DiskOpts = cleanDiskOpts
		info.DiskRAMBudget = opts.DiskRAMBudget
		info.DiskQuota = opts.DiskQuota
		info.Hugepages = opts.Hugepages
		info.Isolation = isolation
		if info.Backend != backendVZ || info.Network == "" {
			return nil
		}
		all, err := r.all()
		if err != nil {
			return err
		}
		return r.vmnetPlace(info, all)
	})
	if err != nil {
		return nil, err
	}
	dir := r.dir(info.ID)
	live := (info.Backend == backendVZ || isRustVMMBackend(info.Backend)) && img.Config.Labels[mount.LiveLabel] == "1" && !opts.CopyMounts
	if err := mount.Save(dir, opts.Mounts, live); err != nil {
		if idRE.MatchString(info.ID) {
			os.RemoveAll(dir)
			r.containerIndex().Delete(info.ID)
		}
		return nil, err
	}
	backing := filepath.Join(ref.Dir(r.Home), "disk.img")
	if info.Backend == backendKVM {
		return r.kvmPrepareDisk(info, backing)
	}
	if info.Backend == backendHVF {
		return r.hvfPrepareDisk(info, backing)
	}
	if info.Backend == backendVZ {
		return r.vzPrepareDisk(info, backing)
	}
	if r.QEMUErr != nil {
		return nil, r.QEMUErr
	}
	out, err := exec.CommandContext(ctx, r.QEMUImg, "create", "-q", "-f", "qcow2", "-b", backing, "-F", "raw",
		filepath.Join(dir, "disk.qcow2")).CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("qemu-img create: %v: %s", err, bytes.TrimSpace(out))
	}
	if err := os.Chmod(filepath.Join(dir, "disk.qcow2"), 0o600); err != nil {
		return nil, err
	}
	if err := r.save(info); err != nil {
		return nil, err
	}
	return info, nil
}

// allocate picks a unique ID and name and creates the container directory holding its container.json.
// Uses the thread-safe in-memory ContainerIndex plus atomic os.Mkdir (O_EXCL semantics) to avoid
// O(N) full-directory scans and global containers/.lock serialization.
func (r *Runtime) allocate(name string, fill func(*Info) error) (*Info, error) {
	idx := r.containerIndex()
	id, chosenName, err := idx.Reserve(name)
	if err != nil {
		return nil, err
	}
	const maxMkdirTries = 32
	created := false
	for range maxMkdirTries {
		if err := os.Mkdir(r.dir(id), 0o700); err == nil {
			created = true
			break
		} else if errors.Is(err, os.ErrExist) {
			nextID, rerr := idx.ReassignID(id)
			if rerr != nil {
				idx.Delete(id)
				return nil, rerr
			}
			id = nextID
			continue
		} else {
			idx.Delete(id)
			return nil, err
		}
	}
	if !created {
		idx.Delete(id)
		return nil, errors.New("failed to allocate unique container ID")
	}

	cleanup := func() {
		os.RemoveAll(r.dir(id))
		idx.Delete(id)
	}
	info := &Info{ID: id, Name: chosenName, Created: time.Now().UTC(), State: engine.StateCreated}
	if err := fill(info); err != nil {
		cleanup()
		return nil, err
	}
	if r.tenantID != "" {
		if existing := info.Labels[TenantLabel]; existing != "" && existing != r.tenantID {
			cleanup()
			return nil, fmt.Errorf("container tenant label %q does not match runtime tenant %q", existing, r.tenantID)
		}
		cloned := maps.Clone(info.Labels)
		if cloned == nil {
			cloned = make(map[string]string, 1)
		}
		cloned[TenantLabel] = r.tenantID
		info.Labels = cloned
	}
	if err := r.save(info); err != nil {
		cleanup()
		return nil, err
	}
	return info, nil
}

func resolvePorts(in []engine.PortMapping) ([]engine.PortMapping, error) {
	out := make([]engine.PortMapping, 0, len(in))
	for _, p := range in {
		if p.HostIP == "" {
			p.HostIP = "127.0.0.1"
		}
		if ip := net.ParseIP(p.HostIP); ip == nil || ip.To4() == nil {
			return nil, fmt.Errorf("port %d: host IP %q is not an IPv4 address", p.GuestPort, p.HostIP)
		}
		if p.Protocol == "" {
			p.Protocol = "tcp"
		}
		if p.Protocol != "tcp" && p.Protocol != "udp" {
			return nil, fmt.Errorf("port %d: protocol %q is not tcp or udp", p.GuestPort, p.Protocol)
		}
		if p.GuestPort < 1 || p.GuestPort > 65535 || p.HostPort < 0 || p.HostPort > 65535 {
			return nil, fmt.Errorf("port mapping %d:%d out of range", p.HostPort, p.GuestPort)
		}
		if p.GuestPort == proto.DefaultPort && p.Protocol == "tcp" {
			return nil, fmt.Errorf("guest port %d/tcp is reserved for kido-agent", proto.DefaultPort)
		}
		if p.HostPort == 0 {
			port, err := freePort(p.HostIP, p.Protocol)
			if err != nil {
				return nil, err
			}
			p.HostPort = port
		}
		out = append(out, p)
	}
	return out, nil
}

const (
	portLeaseTTL      = 5 * time.Second
	portAllocTries    = 16
	portLeaseMax      = 65536
	portLeasePruneMin = 64
)

type portLeaseKey struct {
	proto string
	port  int
}

var (
	portLeaseMu        sync.Mutex
	portLeases         = make(map[portLeaseKey]time.Time)
	portLeaseNextPrune time.Time
	portLeaseCap       = portLeaseMax
)

func pruneExpiredPortLeasesLocked(now time.Time) {
	var nextExp time.Time
	for k, exp := range portLeases {
		if !now.Before(exp) {
			delete(portLeases, k)
		} else if nextExp.IsZero() || exp.Before(nextExp) {
			nextExp = exp
		}
	}
	portLeaseNextPrune = nextExp
}

func evictOldestPortLeasesLocked(evictCount int) {
	if evictCount <= 0 || len(portLeases) == 0 {
		return
	}
	type leaseEntry struct {
		key portLeaseKey
		exp time.Time
	}
	all := make([]leaseEntry, 0, len(portLeases))
	for k, exp := range portLeases {
		all = append(all, leaseEntry{key: k, exp: exp})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].exp.Equal(all[j].exp) {
			if all[i].key.proto != all[j].key.proto {
				return all[i].key.proto < all[j].key.proto
			}
			return all[i].key.port < all[j].key.port
		}
		return all[i].exp.Before(all[j].exp)
	})
	if evictCount > len(all) {
		evictCount = len(all)
	}
	for _, e := range all[:evictCount] {
		delete(portLeases, e.key)
	}
	if evictCount < len(all) {
		portLeaseNextPrune = all[evictCount].exp
	} else {
		portLeaseNextPrune = time.Time{}
	}
}

func setPortLeaseLocked(key portLeaseKey, now time.Time) {
	if len(portLeases) >= portLeasePruneMin && (portLeaseNextPrune.IsZero() || !now.Before(portLeaseNextPrune)) {
		pruneExpiredPortLeasesLocked(now)
	}
	capLimit := portLeaseCap
	if capLimit < 1 {
		capLimit = portLeaseMax
	}
	if _, exists := portLeases[key]; !exists && len(portLeases) >= capLimit {
		pruneExpiredPortLeasesLocked(now)
		if len(portLeases) >= capLimit {
			evictCount := max(1, capLimit/16)
			if excess := len(portLeases) - capLimit + 1; excess > evictCount {
				evictCount = excess
			}
			evictOldestPortLeasesLocked(evictCount)
		}
	}
	exp := now.Add(portLeaseTTL)
	portLeases[key] = exp
	if portLeaseNextPrune.IsZero() || exp.Before(portLeaseNextPrune) {
		portLeaseNextPrune = exp
	}
}

func reservePortLease(proto string, port int, now time.Time) bool {
	portLeaseMu.Lock()
	defer portLeaseMu.Unlock()
	key := portLeaseKey{proto: proto, port: port}
	if exp, ok := portLeases[key]; ok && now.Before(exp) {
		return false
	}
	setPortLeaseLocked(key, now)
	return true
}

func forcePortLease(proto string, port int, now time.Time) {
	portLeaseMu.Lock()
	setPortLeaseLocked(portLeaseKey{proto: proto, port: port}, now)
	portLeaseMu.Unlock()
}

func freePort(ip, protocol string) (int, error) {
	addr := net.JoinHostPort(ip, "0")
	proto := "tcp"
	if protocol == "udp" {
		proto = "udp"
	}
	held := make([]io.Closer, 0, portAllocTries)
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()
	lastPort := 0
	for range portAllocTries {
		var port int
		if proto == "udp" {
			c, err := net.ListenPacket("udp", addr)
			if err != nil {
				return 0, err
			}
			held = append(held, c)
			port = c.LocalAddr().(*net.UDPAddr).Port
		} else {
			l, err := net.Listen("tcp", addr)
			if err != nil {
				return 0, err
			}
			held = append(held, l)
			port = l.Addr().(*net.TCPAddr).Port
		}
		lastPort = port
		if reservePortLease(proto, port, time.Now()) {
			return port, nil
		}
	}
	forcePortLease(proto, lastPort, time.Now())
	return lastPort, nil
}

func (r *Runtime) Start(ctx context.Context, ref string) error {
	info, err := r.Resolve(ref)
	if err != nil {
		return err
	}
	unlock, err := r.lockContainer(info.ID)
	if err != nil {
		return err
	}
	defer unlock()
	if info, err = r.load(info.ID); err != nil {
		return err
	}
	if info.State == engine.StateRunning {
		return nil
	}
	return r.boot(ctx, info)
}

// boot starts QEMU in its own session so the VM outlives the CLI, then waits for the agent.
func (r *Runtime) boot(ctx context.Context, info *Info) error {
	if info.Backend == backendVZ {
		return r.vzBoot(ctx, info)
	}
	if info.Backend == backendHVF {
		return r.hvfBoot(ctx, info)
	}
	if info.Backend == backendKVM {
		return r.kvmBoot(ctx, info)
	}
	if err := checkGuestPlatform(backendQEMU, info.OS, info.Arch); err != nil {
		return fmt.Errorf("image %s: %w", info.Image, err)
	}
	if err := CheckQEMUEgressSupported(info.Isolation, info.Network, info.NetEgress); err != nil {
		return err
	}
	ref, err := imageref.Parse(info.Image)
	if err != nil {
		return err
	}
	imgDir := ref.Dir(r.Home)
	if !uuidRE.MatchString(info.RootUUID) {
		return fmt.Errorf("image %s: invalid root UUID %q", info.Image, info.RootUUID)
	}
	if r.QEMUErr != nil {
		return r.QEMUErr
	}
	launch, err := prepareQEMUBoot(info.CPUs)
	if err != nil {
		return err
	}
	authArgs, err := r.authBootArgs(info.ID)
	if err != nil {
		return err
	}
	agentPort, err := freePort("127.0.0.1", "tcp")
	if err != nil {
		return err
	}
	dir := r.dir(info.ID)
	for _, f := range []string{"qemu.pid", "monitor.sock", "agent.port", "console.log.1", "qemu.cfg"} {
		os.Remove(filepath.Join(dir, f))
	}
	for _, f := range []string{"console.log", "qemu.log"} {
		if err := os.WriteFile(filepath.Join(dir, f), nil, 0o600); err != nil {
			return err
		}
	}
	qlog, err := os.OpenFile(filepath.Join(dir, "qemu.log"), os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer qlog.Close()
	console, err := startConsolePump(dir)
	if err != nil {
		return err
	}
	defer console.Close()

	netdev := fmt.Sprintf("user,id=net0,hostfwd=tcp:127.0.0.1:%d-:%d", agentPort, proto.DefaultPort)
	if info.Network == "none" {
		netdev += ",restrict=on"
	}
	for _, p := range info.Ports {
		netdev += fmt.Sprintf(",hostfwd=%s:%s:%d-:%d", p.Protocol, p.HostIP, p.HostPort, p.GuestPort)
	}
	bootArgs := guestBootArgs(info.OS, "ttyAMA0,115200", info.RootUUID, "10.0.2.15", "10.0.2.2", "10.0.2.3", "", time.Now().Unix(), authArgs)
	// The boot-args hold the boot secret: QEMU reads them from a 0600 file, never from its argv.
	if len(bootArgs) > 1023 || strings.ContainsAny(bootArgs, "\"\n") {
		return fmt.Errorf("boot-args cannot go into a QEMU config file: %d bytes", len(bootArgs))
	}
	if err := writeFileAtomic(filepath.Join(dir, "qemu.cfg"), []byte("[machine]\n  append = \""+bootArgs+"\"\n")); err != nil {
		return err
	}
	margs, err := mount.QEMUArgs(dir)
	if err != nil {
		return err
	}
	args := qemuBootArgs(launch, info, imgDir, netdev, margs)
	cmd := exec.Command(r.QEMU, args...)
	cmd.Dir = dir
	cmd.Stdout = console
	cmd.Stderr = qlog
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := launch.start(cmd); err != nil {
		return fmt.Errorf("start %s: %w", r.QEMU, err)
	}
	exited := make(chan struct{})
	go func() {
		cmd.Wait()
		close(exited)
	}()

	info.PID = cmd.Process.Pid
	info.PIDStart = procStart(info.PID)
	info.AgentPort = agentPort
	info.StartedAt = time.Now().UTC()
	info.FinishedAt = time.Time{}
	info.ExitCode = nil
	info.Error = ""
	info.Stopping = false
	if err := os.WriteFile(filepath.Join(dir, "agent.port"), []byte(strconv.Itoa(agentPort)), 0o600); err != nil {
		cmd.Process.Kill()
		return err
	}
	if err := r.save(info); err != nil {
		cmd.Process.Kill()
		return err
	}

	err = r.waitAgentTimeout(ctx, info.ID, agentPort, exited, launch.readyTimeout)
	os.Remove(filepath.Join(dir, "qemu.cfg"))
	if err == nil {
		if err = mount.Populate(ctx, dir, r.mountGuest(info.ID)); err == nil {
			return nil
		}
		cmd.Process.Kill()
		select {
		case <-exited:
		case <-time.After(5 * time.Second):
		}
		info.PID, info.FinishedAt, info.Error = 0, time.Now().UTC(), err.Error()
		r.save(info)
		return err
	}
	cmd.Process.Kill()
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
	}
	info.PID = 0
	info.FinishedAt = time.Now().UTC()
	info.Error = Sanitize(err.Error())
	r.save(info)
	if ctx.Err() != nil {
		return fmt.Errorf("boot interrupted: %w", ctx.Err())
	}
	msg := err.Error()
	if t := tail(filepath.Join(dir, "qemu.log"), 10); t != "" {
		msg += "\nqemu.log:\n" + t
	}
	if t := tail(filepath.Join(dir, "console.log"), 20); t != "" {
		msg += "\nconsole.log (last lines):\n" + t
	}
	return errors.New(Sanitize(msg))
}

func qemuBootArgs(launch *qemuLaunch, info *Info, imgDir, netdev string, mountArgs []string) []string {
	args := make([]string, 0, len(launch.machineArgs)+24+len(mountArgs))
	args = append(args, launch.machineArgs...)
	args = append(args,
		"-smp", strconv.Itoa(info.CPUs), "-m", strconv.Itoa(info.MemoryMB),
		"-kernel", filepath.Join(imgDir, "kernel"), "-initrd", filepath.Join(imgDir, "initrd.cpio"),
		"-readconfig", "qemu.cfg",
		"-drive", "if=none,id=root,file=disk.qcow2,format=qcow2", "-device", "virtio-blk-pci,drive=root",
		"-netdev", netdev, "-device", "virtio-net-pci,netdev=net0,romfile=",
		"-display", "none", "-serial", "stdio",
		"-monitor", "unix:monitor.sock,server=on,wait=off",
		"-pidfile", "qemu.pid", "-no-reboot",
	)
	return append(args, mountArgs...)
}

// waitReady pings until an agent proves its identity, which it records in cred.
func waitReady(ctx context.Context, port int, cred *agentCred, exited <-chan struct{}) error {
	return waitReadyTimeout(ctx, port, cred, exited, readyTimeout)
}

func waitReadyTimeout(ctx context.Context, port int, cred *agentCred, exited <-chan struct{}, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var last error
	for time.Now().Before(deadline) {
		select {
		case <-exited:
			return errors.New("the VM exited during boot")
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		try := &agentCred{key: cred.key}
		if last = ping(ctx, port, try, 500*time.Millisecond); last == nil {
			cred.agent = try.agent
			return nil
		}
		select {
		case <-exited:
			return errors.New("the VM exited during boot")
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
	if errors.Is(last, io.EOF) || errors.Is(last, syscall.ECONNRESET) {
		return fmt.Errorf("guest agent did not answer within %s: the guest closes every connection to its agent port, so the image has an older kido-agent or none; rebake or re-import the image", timeout)
	}
	return fmt.Errorf("guest agent did not answer within %s (last error: %v)", timeout, last)
}

func tail(path string, lines int) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	if len(b) > 64<<10 {
		b = b[len(b)-64<<10:]
	}
	s := strings.TrimRight(strings.ReplaceAll(string(b), "\r", ""), "\n")
	parts := strings.Split(s, "\n")
	if len(parts) > lines {
		parts = parts[len(parts)-lines:]
	}
	return strings.TrimSpace(strings.Join(parts, "\n"))
}

func (r *Runtime) Stop(ctx context.Context, ref string, timeout time.Duration) error {
	info, err := r.Resolve(ref)
	if err != nil {
		return err
	}
	unlock, err := r.lockContainer(info.ID)
	if err != nil {
		return err
	}
	defer unlock()
	if info, err = r.load(info.ID); err != nil {
		return err
	}
	if timeout <= 0 {
		timeout = defaultStop
	}
	if info.State == engine.StateRunning {
		info.Stopping = true
		if err := r.save(info); err != nil {
			return err
		}
		r.stopMain(ctx, info, timeout)
		mount.Collect(ctx, r.dir(info.ID), r.mountGuest(info.ID), os.Stderr)
		r.shutdownAgent(info.ID, info.AgentPort)
		deadline := time.Now().Add(timeout)
		for processAlive(info.PID, info.PIDStart) && time.Now().Before(deadline) {
			select {
			case <-ctx.Done():
				deadline = time.Now()
			case <-time.After(50 * time.Millisecond):
			}
		}
		if err := killQEMU(info); err != nil {
			return err
		}
		mount.Apply(r.dir(info.ID), os.Stderr)
	}
	if info.PID != 0 || info.FinishedAt.IsZero() && !info.StartedAt.IsZero() {
		info.PID = 0
		info.FinishedAt = time.Now().UTC()
	}
	info.Stopping = false
	for _, f := range []string{"qemu.pid", "monitor.sock", "control.sock", "agent.port"} {
		os.Remove(r.file(info.ID, f))
	}
	return r.save(info)
}

// Kill stops the VM at once, without a guest shutdown.
func (r *Runtime) Kill(ctx context.Context, ref string) error {
	info, err := r.Resolve(ref)
	if err != nil {
		return err
	}
	unlock, err := r.lockContainer(info.ID)
	if err != nil {
		return err
	}
	defer unlock()
	if info, err = r.load(info.ID); err != nil {
		return err
	}
	info.Stopping = true
	if err := r.save(info); err != nil {
		return err
	}
	if err := killQEMU(info); err != nil {
		return err
	}
	if info.PID != 0 {
		info.PID = 0
		info.FinishedAt = time.Now().UTC()
	}
	info.Stopping = false
	return r.save(info)
}

func killQEMU(info *Info) error {
	if !processAlive(info.PID, info.PIDStart) {
		return nil
	}
	if info.Backend == backendVZ || isRustVMMBackend(info.Backend) {
		if err := syscall.Kill(info.PID, syscall.SIGTERM); err != nil && !errors.Is(err, syscall.ESRCH) {
			return fmt.Errorf("terminate vmm %d: %w", info.PID, err)
		}
		for range 200 {
			if !processAlive(info.PID, info.PIDStart) {
				return nil
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	if err := syscall.Kill(info.PID, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
		return fmt.Errorf("kill qemu %d: %w", info.PID, err)
	}
	for range 100 {
		if !processAlive(info.PID, info.PIDStart) {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("qemu %d did not exit after SIGKILL", info.PID)
}

// monitor runs HMP commands on the VM's monitor socket.
func (r *Runtime) monitor(id string, cmds ...string) error {
	path := r.file(id, "monitor.sock")
	if len(path) >= 104 {
		return fmt.Errorf("monitor socket path %s is too long for a unix socket; use a shorter KIDO_HOME", path)
	}
	conn, err := net.DialTimeout("unix", path, 2*time.Second)
	if err != nil {
		return fmt.Errorf("qemu monitor: %w", err)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)
	if err := readPrompt(conn, br); err != nil {
		return err
	}
	for _, c := range cmds {
		if _, err := io.WriteString(conn, c+"\n"); err != nil {
			return fmt.Errorf("qemu monitor %s: %w", c, err)
		}
		if err := readPrompt(conn, br); err != nil {
			return fmt.Errorf("qemu monitor %s: %w", c, err)
		}
	}
	return nil
}

func readPrompt(conn net.Conn, br *bufio.Reader) error {
	conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	var buf []byte
	for {
		b, err := br.ReadByte()
		if err != nil {
			return fmt.Errorf("qemu monitor: %w", err)
		}
		buf = append(buf, b)
		if bytes.HasSuffix(buf, []byte("(qemu) ")) {
			return nil
		}
	}
}

// mountGuest runs internal/mount's guest commands in container id.
func (r *Runtime) mountGuest(id string) mount.Guest {
	return func(ctx context.Context, args []string) ([]byte, error) {
		out := &tailBuffer{max: 64 << 10}
		err := r.guestRun(ctx, id, args, nil, out)
		return out.buf, err
	}
}
