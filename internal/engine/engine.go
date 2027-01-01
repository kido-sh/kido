// Package engine is the contract between the CLI commands (run, exec, build, ...) and the code that
// manages containers. internal/runtime implements it; internal/build only consumes it.
package engine

import (
	"context"
	"io"
	"time"
)

type PortMapping struct {
	HostIP    string // default 127.0.0.1; never 0.0.0.0 unless the user asks for it explicitly
	HostPort  int
	GuestPort int
	Protocol  string // "tcp" or "udp"
}

// Mount puts a host path at Target in the container, shared live or copied (see internal/mount).
type Mount struct {
	Source   string `json:"source"` // absolute host path
	Target   string `json:"target"` // absolute guest path
	ReadOnly bool   `json:"readOnly,omitempty"`
}

type CreateOptions struct {
	Name              string // optional; generated when empty
	Image             string // local image name, e.g. "darwin" or "darwin:latest"
	Ports             []PortMapping
	CPUs              int // default 2
	MemoryMB          int // default 1024
	GPU               bool
	GPUMemoryMB       int
	GPUWorker         string
	GPUTrace          string
	GPUMode           string
	GPUMinMetal       string
	GPUMaxMetal       string
	GPUMinFamily      string
	GPUMaxFamily      string
	GPUDrainTimeoutMs *int64 // nil: default 30000 ms; 0: unlimited
	NPU               bool
	NPUMemoryMB       int
	NPUWorker         string
	// USB holds host USB passthrough selectors (VID:PID[:SERIAL] or BUS:ADDR).
	USB               []string
	Display           bool
	DisplaySize       string
	DisplayTitle      string
	DisplayCapture    string
	Labels            map[string]string
	Mounts            []Mount
	CopyMounts        bool     // copy directories in and back even where they could be mounted live
	Network           string   // "": user-mode NAT; "none": the guest reaches neither the host nor the outside
	NetEgress         string   // optional egress firewall policy ("standard", "public-only", "allowlist", "none", ...)
	AutoRemove        bool     // true when --rm is passed; routes --disk-mode=auto to ephemeral
	DiskMode          string   // auto, ephemeral, or persistent
	DiskPreset        string   // balanced, large-blob, or ephemeral
	DiskConf          string   // optional path to kido-disk.conf
	DiskOpts          []string // repeatable KEY=VAL overrides for KIDOCOW3
	DiskRAMBudget     string   // soft RAM ceiling for ephemeral MemCowDisk (default 128M)
	DiskQuota         string   // hard write quota for ephemeral MemCowDisk (default 0 = unlimited)
	Hugepages         bool     // opt-in MADV_HUGEPAGE (cold boot defaults enabled; fork defaults disabled)
	Isolation         string   // standard, tenant, or strict
}

type ProcessSpec struct {
	Args []string
	Env  []string // KEY=VALUE, added to the guest's default environment
	Dir  string   // working directory, default /
	User string   // empty: root
	TTY  bool
}

type Size struct{ Rows, Cols uint16 }

type Stdio struct {
	Stdin  io.Reader // nil: no stdin (the process sees EOF at once)
	Stdout io.Writer
	Stderr io.Writer   // ignored when TTY
	Resize <-chan Size // optional, TTY only
	Signal <-chan int  // optional: signal numbers to forward
}

type State string

const (
	StateCreated State = "created"
	StateRunning State = "running"
	StateStopped State = "stopped"
)

type Container struct {
	ID                string
	Name              string
	Image             string
	OS                string `json:"os,omitempty"`
	Arch              string `json:"arch,omitempty"`
	State             State
	Created           time.Time
	Ports             []PortMapping
	NetEgress         string `json:"netEgress,omitempty"`
	CPUs              int
	MemoryMB          int
	GPU               bool
	GPUMemoryMB       int
	GPUWorker         string
	GPUTrace          string
	GPUMode           string
	GPUMinMetal       string
	GPUMaxMetal       string
	GPUMinFamily      string
	GPUMaxFamily      string
	GPUDrainTimeoutMs *int64   `json:"gpuDrainTimeoutMs,omitempty"`
	NPU               bool     `json:"npu,omitempty"`
	NPUMemoryMB       int      `json:"npuMemoryMB,omitempty"`
	NPUWorker         string   `json:"npuWorker,omitempty"`
	USB               []string `json:"usb,omitempty"`
	Display           bool
	DisplaySize       string
	DisplayTitle      string
	DisplayCapture    string
	Labels            map[string]string
}

type ImageConfig struct {
	Entrypoint   []string          `json:"entrypoint,omitempty"`
	Cmd          []string          `json:"cmd,omitempty"`
	Env          []string          `json:"env,omitempty"`
	WorkingDir   string            `json:"workingDir,omitempty"`
	User         string            `json:"user,omitempty"`
	ExposedPorts []string          `json:"exposedPorts,omitempty"`
	Labels       map[string]string `json:"labels,omitempty"`
}

type Image struct {
	Name     string // repository, e.g. "darwin" or "ghcr.io/x/darwin"
	Tag      string // "latest" when not given
	OS       string `json:"os,omitempty"`   // "" or "darwin", or "linux"
	Arch     string `json:"arch,omitempty"` // "" or "arm64", or "amd64"
	Created  time.Time
	Size     int64 // bytes the disk image takes on disk
	RootUUID string
	Parent   string
	Config   ImageConfig
	Target   *TargetDescriptor `json:"target,omitempty"`
}

type Engine interface {
	// Create makes the container's disk and starts its VM, returning once the guest agent answers.
	Create(ctx context.Context, opts CreateOptions) (*Container, error)
	Exec(ctx context.Context, ref string, p ProcessSpec, stdio Stdio) (exitStatus int, err error)
	// CopyIn unpacks a tar stream into dstDir in the container.
	CopyIn(ctx context.Context, ref string, tarStream io.Reader, dstDir string) error
	// CopyOut writes a tar stream of srcPath in the container.
	CopyOut(ctx context.Context, ref string, srcPath string, w io.Writer) error
	Stop(ctx context.Context, ref string, timeout time.Duration) error
	Start(ctx context.Context, ref string) error
	Remove(ctx context.Context, ref string, force bool) error
	// Commit snapshots the container's disk into a new local image (pausing a running VM while it
	// copies) and records cfg as the image's default configuration.
	Commit(ctx context.Context, ref string, image string, cfg ImageConfig) (*Image, error)
	List(ctx context.Context, all bool) ([]*Container, error)
	Inspect(ctx context.Context, ref string) (*Container, error)
	Images(ctx context.Context) ([]*Image, error)
	ImportImage(ctx context.Context, name string, disk, kernel, initrd string, rootUUID string) (*Image, error)
	RemoveImage(ctx context.Context, name string) error
}
