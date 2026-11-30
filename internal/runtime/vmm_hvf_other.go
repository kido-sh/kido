//go:build !(darwin && arm64)

package runtime

import (
	"context"
	"fmt"
	goruntime "runtime"
)

func hvfSupported() error {
	if goruntime.GOOS == "darwin" {
		return fmt.Errorf("the hvf backend requires macOS 15 or later on Apple Silicon (this is %s/%s); use KIDO_BACKEND=vz", goruntime.GOOS, goruntime.GOARCH)
	}
	return fmt.Errorf("the hvf backend requires macOS 15 or later on Apple Silicon (this is %s/%s)", goruntime.GOOS, goruntime.GOARCH)
}

func (r *Runtime) hvfPrepareDisk(info *Info, backing string) (*Info, error) {
	return r.vzPrepareDisk(info, backing)
}

func (r *Runtime) hvfBoot(_ context.Context, _ *Info) error {
	return hvfSupported()
}

func (r *Runtime) hvfRestore(_ context.Context, _ *Info, _ *Snapshot, _ string, _ ForkOptions) error {
	return hvfSupported()
}
