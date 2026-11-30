//go:build !linux

package runtime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

func fileAllocatedBytes(st os.FileInfo) int64 {
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && sys.Blocks > 0 {
		return sys.Blocks * 512
	}
	return st.Size()
}

func hardlinkOrClone(src, dst string) error {
	if err := os.Link(src, dst); err == nil {
		return nil
	}
	return cloneFile(src, dst)
}

func forkDiskFromSnapshot(snap *Snapshot, snapDir, dstDir, _ string) error {
	if snap.DiskFormat == "cow" {
		baseSrc := filepath.Join(snapDir, "base.img")
		cowSrc := filepath.Join(snapDir, "disk.cow")
		if err := requireRegularFile(baseSrc); err != nil {
			return err
		}
		if err := requireRegularFile(cowSrc); err != nil {
			return err
		}
		if err := hardlinkOrClone(baseSrc, filepath.Join(dstDir, "base.img")); err != nil {
			return err
		}
		return cloneFile(cowSrc, filepath.Join(dstDir, "disk.cow"))
	}
	rawSrc := filepath.Join(snapDir, "disk.img")
	if err := requireRegularFile(rawSrc); err != nil {
		return err
	}
	return cloneFile(rawSrc, filepath.Join(dstDir, "disk.img"))
}

func (r *Runtime) kvmRestore(_ context.Context, _ *Info, _ *Snapshot, _ string, _ ForkOptions) error {
	return errors.New("kvm snapshots can only be restored on ARM64 Linux")
}
