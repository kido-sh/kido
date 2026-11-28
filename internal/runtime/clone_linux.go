package runtime

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// reflinkSupportCache caches FICLONE probe results per filesystem device ID (st_dev)
// so ext4 and other non-reflink filesystems pay zero wasted ioctl/create/unlink syscalls.
var reflinkSupportCache sync.Map // map[uint64]bool

func deviceIDOfPath(path string) (uint64, bool) {
	st, err := os.Stat(path)
	if err != nil {
		return 0, false
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return uint64(sys.Dev), true
}

func tryReflink(src, dst string) (bool, error) {
	srcDev, hasSrcDev := deviceIDOfPath(src)
	dstDev, hasDstDev := deviceIDOfPath(filepath.Dir(dst))
	if hasSrcDev && hasDstDev {
		if srcDev != dstDev {
			return false, nil
		}
		if supported, cached := reflinkSupportCache.Load(dstDev); cached && !supported.(bool) {
			return false, nil
		}
	}

	fd, err := unix.Open(src, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false, &os.PathError{Op: "open", Path: src, Err: err}
	}
	in := os.NewFile(uintptr(fd), src)
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return false, err
	}
	if err := unix.IoctlFileClone(int(out.Fd()), int(in.Fd())); err != nil {
		out.Close()
		os.Remove(dst)
		if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.ENOTTY) {
			if hasSrcDev && hasDstDev && srcDev == dstDev {
				reflinkSupportCache.Store(dstDev, false)
			}
			return false, nil
		}
		if errors.Is(err, unix.EXDEV) || errors.Is(err, unix.EPERM) {
			return false, nil
		}
		return false, err
	}
	if hasSrcDev && hasDstDev && srcDev == dstDev {
		reflinkSupportCache.Store(dstDev, true)
	}
	if err := out.Close(); err != nil {
		os.Remove(dst)
		return false, err
	}
	return true, nil
}

func cloneFile(src, dst string) error {
	fd, err := unix.Open(src, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return &os.PathError{Op: "open", Path: src, Err: err}
	}
	in := os.NewFile(uintptr(fd), src)
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := unix.IoctlFileClone(int(out.Fd()), int(in.Fd())); err != nil {
		if err := copySparse(out, in); err != nil {
			out.Close()
			os.Remove(dst)
			return err
		}
	}
	if err := out.Close(); err != nil {
		os.Remove(dst)
		return err
	}
	return nil
}
