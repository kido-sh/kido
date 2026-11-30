//go:build !(darwin && arm64)

package runtime

import (
	"context"
	"errors"
)

func (r *Runtime) hvfPrepareDisk(info *Info, backing string) (*Info, error) {
	return r.vzPrepareDisk(info, backing)
}

func (r *Runtime) hvfBoot(_ context.Context, _ *Info) error {
	return errors.New("the hvf backend requires macOS on Apple Silicon")
}

func (r *Runtime) hvfRestore(_ context.Context, _ *Info, _ *Snapshot, _ string, _ ForkOptions) error {
	return errors.New("hvf snapshots can only be restored on macOS on Apple Silicon")
}
