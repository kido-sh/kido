//go:build linux

package runtime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/kido-sh/kido/internal/imageref"
	"github.com/kido-sh/kido/internal/mount"
	"github.com/kido-sh/kido/internal/proto"
	"github.com/kido-sh/kido/internal/upgrade"
	"golang.org/x/sys/unix"
)

const (
	kvmGuestIP           = "10.0.2.15"
	kvmGatewayIP         = "10.0.2.2"
	kvmDNSIP             = "10.0.2.3"
	kvmMaxCPUs           = 32
	vkWorkerComm         = "kido-vk-worker"
	workerManifestSubdir = "metal-workers.d"
	workerDirEtc         = "/etc/kido/" + workerManifestSubdir
	workerDirLocal       = "/usr/local/share/kido/" + workerManifestSubdir
	workerDirUsr         = "/usr/share/kido/" + workerManifestSubdir
)

func isExecutableRegularFile(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0
}

var shaCacheSeq atomic.Uint64

func sha256CacheDir() string {
	if kh := os.Getenv("KIDO_HOME"); kh != "" {
		return filepath.Join(kh, "cache", "sha256")
	}
	if xdg := os.Getenv("XDG_CACHE_HOME"); xdg != "" {
		return filepath.Join(xdg, "kido", "sha256")
	}
	if home := os.Getenv("HOME"); home != "" {
		return filepath.Join(home, ".cache", "kido", "sha256")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("kido-sha256-%d", os.Getuid()))
}

func sha256HashZeroes(h hash.Hash, n int64) {
	var zeros [1024 * 1024]byte
	for n > 0 {
		chunk := min(int64(len(zeros)), n)
		_, _ = h.Write(zeros[:chunk])
		n -= chunk
	}
}

func sha256FileSparse(f *os.File, size int64) ([32]byte, error) {
	var zero [32]byte
	h := sha256.New()
	buf := make([]byte, 1024*1024)
	pos := int64(0)
	for pos < size {
		dataOff, err := unix.Seek(int(f.Fd()), pos, unix.SEEK_DATA)
		if err != nil {
			if errors.Is(err, unix.ENXIO) {
				sha256HashZeroes(h, size-pos)
				break
			}
			// Filesystem lacks SEEK_DATA/SEEK_HOLE: fall back to sequential read.
			if _, serr := f.Seek(pos, io.SeekStart); serr != nil {
				return zero, serr
			}
			if _, cerr := io.CopyBuffer(h, io.LimitReader(f, size-pos), buf); cerr != nil {
				return zero, cerr
			}
			break
		}
		if dataOff > pos {
			sha256HashZeroes(h, min(dataOff, size)-pos)
			pos = min(dataOff, size)
			if pos >= size {
				break
			}
		}
		holeOff, herr := unix.Seek(int(f.Fd()), pos, unix.SEEK_HOLE)
		if herr != nil || holeOff <= pos {
			holeOff = size
		}
		end := min(holeOff, size)
		for pos < end {
			want := min(int64(len(buf)), end-pos)
			n, rerr := f.ReadAt(buf[:want], pos)
			if n > 0 {
				_, _ = h.Write(buf[:n])
				pos += int64(n)
			}
			if rerr != nil {
				if errors.Is(rerr, io.EOF) {
					break
				}
				return zero, rerr
			}
		}
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

// sha256FileCached shares the (dev, ino, size, mtime_sec, mtime_nsec) sidecar
// cache in $KIDO_HOME/cache/sha256 with kido-vmm so persistent CoW boots and
// forks do not repeatedly hash multi-GiB sparse base disks.
func sha256FileCached(path string) ([32]byte, error) {
	var zero [32]byte
	f, err := openNoFollowReadOnly(path)
	if err != nil {
		return zero, err
	}
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return zero, err
	}
	if (st.Mode & unix.S_IFMT) != unix.S_IFREG {
		return zero, fmt.Errorf("%s is not a regular file", path)
	}
	dev := uint64(st.Dev)
	ino := uint64(st.Ino)
	size := st.Size
	mtimeSec := int64(st.Mtim.Sec)
	mtimeNsec := int64(st.Mtim.Nsec)

	cacheDir := sha256CacheDir()
	cachePath := filepath.Join(cacheDir, fmt.Sprintf("v1-%016x-%016x.sha256", dev, ino))
	if raw, rerr := readNoFollowSmall(cachePath); rerr == nil {
		fields := strings.Fields(strings.TrimSpace(string(raw)))
		if len(fields) == 5 && fields[0] == "v1" &&
			fields[1] == strconv.FormatInt(size, 10) &&
			fields[2] == strconv.FormatInt(mtimeSec, 10) &&
			fields[3] == strconv.FormatInt(mtimeNsec, 10) &&
			len(fields[4]) == 64 {
			if dec, derr := hex.DecodeString(fields[4]); derr == nil && len(dec) == 32 {
				var out [32]byte
				copy(out[:], dec)
				return out, nil
			}
		}
	}

	out, err := sha256FileSparse(f, size)
	if err != nil {
		return zero, err
	}
	if os.MkdirAll(cacheDir, 0o700) == nil {
		seq := shaCacheSeq.Add(1)
		tmp := filepath.Join(cacheDir, fmt.Sprintf(".tmp-%016x-%016x-%d-%d", dev, ino, os.Getpid(), seq))
		if fd, oerr := unix.Open(tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600); oerr == nil {
			tf := os.NewFile(uintptr(fd), tmp)
			line := fmt.Sprintf("v1 %d %d %d %s\n", size, mtimeSec, mtimeNsec, hex.EncodeToString(out[:]))
			_, werr := tf.WriteString(line)
			cerr := tf.Close()
			if werr == nil && cerr == nil {
				if os.Rename(tmp, cachePath) != nil {
					_ = os.Remove(tmp)
				}
			} else {
				_ = os.Remove(tmp)
			}
		}
	}
	return out, nil
}

func readNoFollowSmall(path string) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 512))
}

func metalWorkerManifestDirs() []string {
	var dirs []string
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" && filepath.IsAbs(xdg) {
		dirs = append(dirs, filepath.Join(xdg, "kido", workerManifestSubdir))
	} else if home := os.Getenv("HOME"); home != "" && filepath.IsAbs(home) {
		dirs = append(dirs, filepath.Join(home, ".config", "kido", workerManifestSubdir))
	}
	return append(dirs,
		workerDirEtc,
		workerDirLocal,
		workerDirUsr,
	)
}

func hasMetalWorkerManifest() bool {
	for _, dir := range metalWorkerManifestDirs() {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".json") {
				return true
			}
		}
	}
	return false
}

func explicitMetalWorker(info *Info) string {
	if info.GPUWorker != "" {
		return info.GPUWorker
	}
	if p := os.Getenv("KIDO_METAL_WORKER"); p != "" {
		return p
	}
	if p := os.Getenv("KIDO_VK_WORKER"); p != "" {
		return p
	}
	return ""
}

func prefixVKWorkerPath() string {
	var dirs []string
	if vmm := VMMPath(); vmm != "" {
		if real, err := filepath.EvalSymlinks(vmm); err == nil {
			vmm = real
		}
		dirs = append(dirs, filepath.Dir(vmm))
	}
	if exe, err := os.Executable(); err == nil && exe != "" {
		if real, err := filepath.EvalSymlinks(exe); err == nil {
			exe = real
		}
		d := filepath.Dir(exe)
		dirs = append(dirs, d, filepath.Join(d, "..", "libexec", "kido"))
	}
	for _, d := range dirs {
		p := filepath.Join(d, vkWorkerComm)
		if isExecutableRegularFile(p) {
			return p
		}
	}
	return ""
}

func VKWorkerPath() string {
	if p := os.Getenv("KIDO_METAL_WORKER"); p != "" {
		if isExecutableRegularFile(p) {
			return p
		}
		return ""
	}
	if p := os.Getenv("KIDO_VK_WORKER"); p != "" {
		if isExecutableRegularFile(p) {
			return p
		}
		return ""
	}
	if p := prefixVKWorkerPath(); p != "" {
		return p
	}
	if p := upgrade.CachedVKWorkerPath(Version); p != "" {
		return p
	}
	if p, err := exec.LookPath(vkWorkerComm); err == nil {
		return p
	}
	return ""
}

func linuxKVMAvailable() bool {
	if VMMPath() == "" {
		return false
	}
	mode, err := KVMModeFromEnv()
	if err != nil || mode == KVMModeTCG {
		return false
	}
	_, err = probeDevKVM()
	return err == nil
}

func kvmMAC(id string) string {
	b, err := hex.DecodeString(id)
	if err != nil || len(b) < 3 {
		return "02:dc:72:00:00:01"
	}
	return fmt.Sprintf("02:dc:72:%02x:%02x:%02x", b[0], b[1], b[2])
}

func (r *Runtime) kvmPrepareDisk(info *Info, backing string) (*Info, error) {
	cleanup := func() {
		if idRE.MatchString(info.ID) {
			os.RemoveAll(r.dir(info.ID))
		}
	}
	diskMode, err := ResolveDiskMode(info.DiskMode, info.AutoRemove)
	if err != nil {
		cleanup()
		return nil, err
	}
	info.DiskMode = diskMode
	if diskMode == DiskModeEphemeral {
		if err := requireRegularFile(backing); err != nil {
			cleanup()
			return nil, err
		}
		info.DiskBase = backing
		if err := r.save(info); err != nil {
			cleanup()
			return nil, err
		}
		return info, nil
	}

	ok, err := tryReflink(backing, r.file(info.ID, "disk.img"))
	if err != nil {
		cleanup()
		return nil, err
	}
	if ok {
		return info, nil
	}
	st, err := os.Lstat(backing)
	if err != nil {
		cleanup()
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return r.vzPrepareDisk(info, backing)
	}
	basePath := r.file(info.ID, "base.img")
	err = os.Link(backing, basePath)
	if err == nil {
		bst, serr := os.Lstat(basePath)
		if serr != nil {
			cleanup()
			return nil, serr
		}
		if !bst.Mode().IsRegular() || bst.Size() < cowSectorSize {
			os.Remove(basePath)
			return r.vzPrepareDisk(info, backing)
		}
		diskSize := (bst.Size() / cowSectorSize) * cowSectorSize
		baseSHA, herr := sha256FileCached(basePath)
		if herr != nil {
			cleanup()
			return nil, herr
		}
		if err := createCow2Overlay(r.file(info.ID, "disk.cow"), diskSize, baseSHA); err != nil {
			cleanup()
			return nil, err
		}
		return info, nil
	}
	if errors.Is(err, unix.EXDEV) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EMLINK) {
		return r.vzPrepareDisk(info, backing)
	}
	cleanup()
	return nil, err
}

func kvmBootArgs(info *Info, imgDir, mac string, agentPort int, pinCPUs []int, mountArgs []string, cow bool) []string {
	args := []string{
		"--kernel", filepath.Join(imgDir, "kernel"),
		"--initrd", filepath.Join(imgDir, "initrd.cpio"),
	}
	if info.DiskMode == DiskModeEphemeral {
		base := info.DiskBase
		if base == "" {
			base = filepath.Join(imgDir, "disk.img")
		}
		args = append(args, "--disk-mode", DiskModeEphemeral, "--disk-base", base)
		for _, layer := range info.DiskLayers {
			args = append(args, "--disk-layer", layer)
		}
		if info.DiskRAMBudget != "" {
			args = append(args, "--disk-ram-budget", info.DiskRAMBudget)
		}
		if info.DiskQuota != "" {
			args = append(args, "--disk-quota", info.DiskQuota)
		}
	} else if cow {
		args = append(args, "--disk-mode", DiskModePersistent, "--disk-base", "base.img", "--disk", "disk.cow")
		for _, layer := range info.DiskLayers {
			args = append(args, "--disk-layer", layer)
		}
	} else {
		args = append(args, "--disk", "disk.img")
	}
	if info.Isolation != "" && info.Isolation != IsolationStandard {
		args = append(args, "--isolation", info.Isolation)
	}
	args = append(args,
		"--cmdline-file", "boot-args",
		"--cpus", strconv.Itoa(info.CPUs),
		"--memory", strconv.Itoa(info.MemoryMB),
		"--mac", mac,
		"--console-log", "console.log",
		"--state-file", "vmm.state",
		"--control-sock", "control.sock",
	)
	if len(pinCPUs) > 0 {
		args = append(args, "--pin-cpus", FormatCPUList(pinCPUs))
	}
	if info.Network == NetworkNone {
		args = append(args, "--restrict")
	}
	if info.GPU {
		args = appendKVMGPUArgs(args, info)
	}
	args = append(args, "--forward", fmt.Sprintf("tcp:127.0.0.1:%d:%s:%d", agentPort, kvmGuestIP, proto.DefaultPort))
	for _, p := range info.Ports {
		args = append(args, "--forward", fmt.Sprintf("%s:%s:%d:%s:%d", p.Protocol, p.HostIP, p.HostPort, kvmGuestIP, p.GuestPort))
	}
	return append(args, mountArgs...)
}

func appendKVMGPUArgs(args []string, info *Info) []string {
	args = append(args, "--gpu")
	if info.GPUMemoryMB > 0 {
		args = append(args, "--gpu-memory", strconv.Itoa(info.GPUMemoryMB))
	}
	if w := explicitMetalWorker(info); w != "" {
		if abs, err := filepath.Abs(w); err == nil {
			w = abs
		}
		args = append(args, "--gpu-worker", w)
	} else if !hasMetalWorkerManifest() {
		if p := upgrade.CachedVKWorkerPath(Version); p != "" && prefixVKWorkerPath() == "" {
			args = append(args, "--gpu-worker", p)
		}
	}
	if info.GPUTrace != "" {
		tracePath := info.GPUTrace
		if abs, err := filepath.Abs(tracePath); err == nil {
			tracePath = abs
		}
		args = append(args, "--gpu-trace", tracePath)
	}
	if info.GPUMode != "" {
		args = append(args, "--gpu-mode", info.GPUMode)
	}
	if info.GPUMinMetal != "" {
		args = append(args, "--gpu-min-metal", info.GPUMinMetal)
	}
	if info.GPUMaxMetal != "" {
		args = append(args, "--gpu-max-metal", info.GPUMaxMetal)
	}
	if info.GPUMinFamily != "" {
		args = append(args, "--gpu-min-family", info.GPUMinFamily)
	}
	if info.GPUMaxFamily != "" {
		args = append(args, "--gpu-max-family", info.GPUMaxFamily)
	}
	return args
}

func (r *Runtime) kvmBoot(ctx context.Context, info *Info) error {
	ref, err := imageref.Parse(info.Image)
	if err != nil {
		return err
	}
	if !uuidRE.MatchString(info.RootUUID) {
		return fmt.Errorf("image %s: invalid root UUID %q", info.Image, info.RootUUID)
	}
	mode, err := KVMModeFromEnv()
	if err != nil {
		return err
	}
	if mode == KVMModeTCG {
		return errors.New("KIDO_ACCEL=tcg is not supported by the kvm backend; unset KIDO_ACCEL or use KIDO_BACKEND=qemu")
	}
	vmm := VMMPath()
	if vmm == "" {
		return errors.New("the kvm backend needs kido-vmm: install it next to kido or in ../libexec/kido, set KIDO_VMM, or use KIDO_BACKEND=qemu")
	}
	if _, err := probeDevKVM(); err != nil {
		return err
	}
	if info.GPU && explicitMetalWorker(info) == "" && !hasMetalWorkerManifest() && VKWorkerPath() == "" && canAutoDownloadVKWorker() {
		if _, err := upgrade.EnsureVKWorker(ctx, upgrade.WorkerOptions{
			Version: Version,
			Log:     os.Stderr,
		}); err != nil {
			return fmt.Errorf("download kido-vk-worker %s: %w", Version, err)
		}
	}
	plan, err := SelectLinuxKVMAffinity()
	if err != nil {
		return err
	}
	if plan.MaxCPUs > kvmMaxCPUs {
		plan.MaxCPUs = kvmMaxCPUs
	}
	if _, err := resolvePlanCPUs(info.CPUs, plan); err != nil {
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
	for _, f := range []string{"agent.port", "vmm.state", "boot-args", "console.log.1", "control.sock", "ram.bin", "state.bin"} {
		os.Remove(filepath.Join(dir, f))
	}
	margs, shares, err := mount.VZArgs(dir)
	if err != nil {
		return err
	}
	if info.Labels[BuildLabel] == "" {
		dev, err := devShares(os.Getenv("KIDO_DEV_VIRTIOFS"))
		if err != nil {
			return err
		}
		margs = append(margs, dev...)
	}
	extraDisks := parseExtraDiskArgs(dir, margs)
	for _, f := range []string{"console.log", "vmm.log"} {
		if err := os.WriteFile(filepath.Join(dir, f), nil, 0o600); err != nil {
			return err
		}
	}
	vlog, err := os.OpenFile(filepath.Join(dir, "vmm.log"), os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer vlog.Close()
	nb, err := openNotify(shares, vlog)
	if err != nil {
		return err
	}
	defer nb.close()

	bootArgs := strings.Join(slices.Concat([]string{
		"serial=3", "kido_rtc_wait=5", "kido_rtc_delay=0", "kido_quiet_wait=0",
		"ext4-uuid=" + info.RootUUID,
		"kido_ip=" + kvmGuestIP, "kido_gw=" + kvmGatewayIP, "kido_dns=" + kvmDNSIP,
		"kido_time=" + strconv.FormatInt(time.Now().Unix(), 10),
	}, authArgs), " ")
	if err := os.WriteFile(filepath.Join(dir, "boot-args"), []byte(bootArgs), 0o600); err != nil {
		return err
	}

	cow := false
	if _, err := os.Lstat(filepath.Join(dir, "disk.cow")); err == nil {
		cow = true
	} else if !errors.Is(err, os.ErrNotExist) {
		os.Remove(filepath.Join(dir, "boot-args"))
		return err
	}
	mac := kvmMAC(info.ID)
	args := kvmBootArgs(info, ref.Dir(r.Home), mac, agentPort, plan.PinCPUs, margs, cow)
	var extra []*os.File
	if nb != nil {
		args = append(args, nb.vmmArgs(3+len(extra))...)
		extra = append(extra, nb.w)
	}
	cmd := exec.Command(vmm, args...)
	cmd.Dir = dir
	cmd.Stdout = vlog
	cmd.Stderr = vlog
	cmd.ExtraFiles = extra
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		os.Remove(filepath.Join(dir, "boot-args"))
		return fmt.Errorf("start %s: %w", vmm, err)
	}
	if nb != nil {
		nb.w.Close()
		nb.w = nil
	}
	exited := make(chan struct{})
	go func() {
		cmd.Wait()
		close(exited)
	}()

	info.PID = cmd.Process.Pid
	info.PIDStart = procStart(info.PID)
	info.AgentPort = agentPort
	info.GuestIP = kvmGuestIP
	info.GuestGW = kvmGatewayIP
	info.GuestMask = "255.255.255.0"
	info.GuestMAC = mac
	info.ExtraDisks = extraDisks
	info.StartedAt = time.Now().UTC()
	info.FinishedAt = time.Time{}
	info.ExitCode = nil
	info.Error = ""
	info.Stopping = false
	if err := os.WriteFile(filepath.Join(dir, "agent.port"), []byte(strconv.Itoa(agentPort)), 0o600); err != nil {
		os.Remove(filepath.Join(dir, "boot-args"))
		cmd.Process.Kill()
		return err
	}
	if err := r.save(info); err != nil {
		os.Remove(filepath.Join(dir, "boot-args"))
		cmd.Process.Kill()
		return err
	}

	err = r.waitAgent(ctx, info.ID, agentPort, exited)
	os.Remove(filepath.Join(dir, "boot-args"))
	if err == nil {
		if err = mount.Populate(ctx, dir, r.mountGuest(info.ID)); err == nil {
			if nb != nil {
				r.startRelay(info.ID, dir, nb, vlog)
			}
			return nil
		}
		cmd.Process.Kill()
		select {
		case <-exited:
		case <-time.After(5 * time.Second):
		}
		info.PID, info.FinishedAt, info.Error = 0, time.Now().UTC(), Sanitize(err.Error())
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
	if t := tail(filepath.Join(dir, "console.log"), 20); t != "" {
		msg += "\nconsole.log (last lines):\n" + t
	}
	return vzFailure(vmm, dir, msg)
}
