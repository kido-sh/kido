package runtime

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/kido-sh/kido/internal/engine"
)

const (
	// MinGPULeaseFloor is the anti-DoS minimum lease duration before a hot-attached GPU can be detached.
	MinGPULeaseFloor = 5 * time.Millisecond
	// DefaultGPUAttachTimeout is the default worker handshake timeout for kido gpu attach.
	DefaultGPUAttachTimeout = 10 * time.Second
	// DefaultGPUDetachTimeout is the default graceful drain timeout before force-detach escalation.
	DefaultGPUDetachTimeout = 30 * time.Second
	gpuControlMaxReplyBytes = 1 << 20
)

// GPUDeviceInfo describes a single attached logical GPU slot returned by GPU_LS.
type GPUDeviceInfo struct {
	SlotID           uint32 `json:"slot_id"`
	Generation       uint32 `json:"generation"`
	State            string `json:"state"`
	Flags            uint32 `json:"flags"`
	Spec             string `json:"spec"`
	Name             string `json:"name"`
	Mode             string `json:"mode,omitempty"`
	MetalAPI         string `json:"metal_api,omitempty"`
	Family           string `json:"family,omitempty"`
	Features         uint64 `json:"features,omitempty"`
	GPUFamilyMask    uint64 `json:"gpu_family_mask,omitempty"`
	RegistryID       uint64 `json:"registry_id"`
	BAR4Offset       uint64 `json:"bar4_offset"`
	BAR4Size         uint64 `json:"bar4_size"`
	PrivateVRAMBytes uint64 `json:"private_vram_bytes"`
	LeaseMinNS       uint64 `json:"lease_min_ns"`
	ActiveClients    int    `json:"active_clients"`
	InflightRPCs     int    `json:"inflight_rpcs"`
	DMACoherent      bool   `json:"dma_coherent"`
}

// GPUAttachOptions configures Runtime.GPUAttach.
type GPUAttachOptions struct {
	SlotID    *uint32
	MemoryMB  uint64
	LeaseMin  time.Duration
	Timeout   time.Duration
	Mode      string
	MinMetal  string
	MaxMetal  string
	MinFamily string
	MaxFamily string
}

// GPUAttachResult is returned by VMM GPU_ATTACH on success.
type GPUAttachResult struct {
	SlotID           uint32 `json:"slot_id"`
	Generation       uint32 `json:"generation"`
	State            string `json:"state"`
	Spec             string `json:"spec"`
	Name             string `json:"name"`
	Mode             string `json:"mode,omitempty"`
	MetalAPI         string `json:"metal_api,omitempty"`
	Family           string `json:"family,omitempty"`
	Features         uint64 `json:"features,omitempty"`
	GPUFamilyMask    uint64 `json:"gpu_family_mask,omitempty"`
	BAR4Offset       uint64 `json:"bar4_offset"`
	BAR4Size         uint64 `json:"bar4_size"`
	PrivateVRAMBytes uint64 `json:"private_vram_bytes"`
	TopologyEpoch    uint64 `json:"topology_epoch"`
}

// GPUDetachOptions configures Runtime.GPUDetach.
type GPUDetachOptions struct {
	Timeout time.Duration
	Force   bool
}

// GPUDetachResult is returned by VMM GPU_DETACH on success.
type GPUDetachResult struct {
	SlotID          uint32 `json:"slot_id"`
	Generation      uint32 `json:"generation"`
	Forced          bool   `json:"forced"`
	FailedInflight  int    `json:"failed_inflight"`
	ZeroizedBytes   uint64 `json:"zeroized_bytes"`
	GPUBlitExecuted bool   `json:"gpu_blit_executed"`
	TopologyEpoch   uint64 `json:"topology_epoch"`
	ActiveDevices   uint32 `json:"active_devices"`
}

func vmmControlWithCap(ctx context.Context, dir, cmd string, timeout time.Duration, maxBytes int64) (string, error) {
	if strings.ContainsAny(cmd, "\r\n\x00") {
		return "", errors.New("control command must not contain control characters")
	}
	path := filepath.Join(dir, "control.sock")
	if len(path) >= 104 {
		return "", fmt.Errorf("control socket path %s is too long for a unix socket; use a shorter KIDO_HOME", path)
	}
	if timeout <= 0 {
		timeout = snapshotControlTimeout
	}
	if maxBytes <= 0 {
		maxBytes = 4096
	}
	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "unix", path)
	if err != nil {
		return "", fmt.Errorf("vmm control socket: %w", err)
	}
	defer conn.Close()

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.SetDeadline(time.Now())
		case <-done:
		}
	}()
	defer close(done)

	deadline := time.Now().Add(timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return "", err
	}
	if _, err := io.WriteString(conn, cmd+"\n"); err != nil {
		return "", fmt.Errorf("vmm control write: %w", err)
	}
	line, err := bufio.NewReader(io.LimitReader(conn, maxBytes)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("vmm control read: %w", err)
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return "", errors.New("vmm control: empty response")
	}
	if line == "OK" {
		return "", nil
	}
	if body, ok := strings.CutPrefix(line, "OK "); ok {
		return body, nil
	}
	if msg, ok := strings.CutPrefix(line, "ERR "); ok {
		return "", errors.New(Sanitize(msg))
	}
	return "", fmt.Errorf("vmm control: unexpected reply %q", Sanitize(line))
}

func (r *Runtime) resolveRunningGPUContainer(ref string) (*Info, error) {
	info, err := r.Resolve(ref)
	if err != nil {
		return nil, err
	}
	if info.State != engine.StateRunning {
		return nil, fmt.Errorf("container %s is not running (state: %s)", info.Name, info.State)
	}
	if _, err := os.Lstat(r.file(info.ID, "control.sock")); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("container %s has no VMM control socket; GPU hotplug requires the vz or kvm backend", info.Name)
		}
		return nil, err
	}
	return info, nil
}

// GPUList returns all currently attached logical GPU slots on a running container.
func (r *Runtime) GPUList(ctx context.Context, containerRef string) ([]GPUDeviceInfo, error) {
	info, err := r.resolveRunningGPUContainer(containerRef)
	if err != nil {
		return nil, err
	}
	return r.gpuListDir(ctx, r.dir(info.ID))
}

func (r *Runtime) gpuListDir(ctx context.Context, dir string) ([]GPUDeviceInfo, error) {
	body, err := vmmControlWithCap(ctx, dir, "GPU_LS", snapshotControlTimeout, gpuControlMaxReplyBytes)
	if err != nil {
		return nil, err
	}
	if body == "" {
		return nil, nil
	}
	var devs []GPUDeviceInfo
	if err := json.Unmarshal([]byte(body), &devs); err != nil {
		return nil, fmt.Errorf("parse GPU_LS reply: %w", err)
	}
	return devs, nil
}

// GPUAttach hot-attaches a GPU worker specified by spec into a running container.
func (r *Runtime) GPUAttach(ctx context.Context, containerRef, spec string, opts GPUAttachOptions) (*GPUAttachResult, error) {
	info, err := r.resolveRunningGPUContainer(containerRef)
	if err != nil {
		return nil, err
	}
	spec = strings.TrimSpace(spec)
	if spec == "" {
		spec = "auto"
	}
	if strings.ContainsAny(spec, "\r\n\x00") {
		return nil, errors.New("GPU spec must not contain control characters")
	}
	leaseMin := opts.LeaseMin
	if leaseMin == 0 {
		leaseMin = MinGPULeaseFloor
	} else if leaseMin < MinGPULeaseFloor {
		return nil, fmt.Errorf("--lease-min %s is below the minimum anti-DoS floor of %s", leaseMin, MinGPULeaseFloor)
	}
	prof, err := ParseGPUProfile(opts.Mode, opts.MinMetal, opts.MaxMetal, opts.MinFamily, opts.MaxFamily)
	if err != nil {
		return nil, err
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultGPUAttachTimeout
	}

	payload := map[string]any{
		"spec":         spec,
		"lease_min_ms": uint64(leaseMin / time.Millisecond),
		"timeout_ms":   uint64(timeout / time.Millisecond),
	}
	if opts.SlotID != nil {
		payload["slot_id"] = *opts.SlotID
	}
	if opts.MemoryMB > 0 {
		payload["memory_mb"] = opts.MemoryMB
	}
	if prof.Mode != "" && prof.Mode != GPUModeAuto {
		payload["mode"] = prof.Mode
	}
	if prof.MinMetal != 0 {
		payload["min_metal"] = prof.MinMetal
	}
	if prof.MaxMetal != 0 {
		payload["max_metal"] = prof.MaxMetal
	}
	if prof.MinFamily != "" {
		payload["min_family"] = prof.MinFamily
	}
	if prof.MaxFamily != "" {
		payload["max_family"] = prof.MaxFamily
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	body, err := vmmControlWithCap(ctx, r.dir(info.ID), "GPU_ATTACH "+string(raw), timeout+10*time.Second, gpuControlMaxReplyBytes)
	if err != nil {
		return nil, err
	}
	var res GPUAttachResult
	if err := json.Unmarshal([]byte(body), &res); err != nil {
		return nil, fmt.Errorf("parse GPU_ATTACH reply: %w", err)
	}
	return &res, nil
}

// GPUDetach detaches a logical GPU device from a running container, waiting up to opts.Timeout
// for graceful guest release before unconditionally force-detaching and zeroizing VRAM.
func (r *Runtime) GPUDetach(ctx context.Context, containerRef, dev string, opts GPUDetachOptions) (*GPUDetachResult, error) {
	info, err := r.resolveRunningGPUContainer(containerRef)
	if err != nil {
		return nil, err
	}
	dev = strings.TrimSpace(dev)
	if dev == "" {
		return nil, errors.New("GPU device target is required")
	}
	if strings.ContainsAny(dev, "\r\n\x00") {
		return nil, errors.New("GPU device target must not contain control characters")
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultGPUDetachTimeout
	}
	payload := map[string]any{
		"dev":        dev,
		"timeout_ms": uint64(timeout / time.Millisecond),
		"force":      opts.Force,
	}
	if n, perr := strconv.ParseUint(dev, 10, 32); perr == nil {
		payload["slot_id"] = uint32(n)
	} else if rest, ok := strings.CutPrefix(dev, "gpu"); ok {
		if n, perr := strconv.ParseUint(rest, 10, 32); perr == nil {
			payload["slot_id"] = uint32(n)
		}
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	body, err := vmmControlWithCap(ctx, r.dir(info.ID), "GPU_DETACH "+string(raw), timeout+15*time.Second, gpuControlMaxReplyBytes)
	if err != nil {
		return nil, err
	}
	var res GPUDetachResult
	if err := json.Unmarshal([]byte(body), &res); err != nil {
		return nil, fmt.Errorf("parse GPU_DETACH reply: %w", err)
	}
	return &res, nil
}
