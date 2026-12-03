//go:build linux

package runtime

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

func openPathBeneathNoSymlinks(cleanRoot, rel string) (int, uint32, error) {
	rootFD, err := unix.Open(cleanRoot, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, 0, err
	}
	if rel == "." || rel == "" {
		var st unix.Stat_t
		if err := unix.Fstat(rootFD, &st); err != nil {
			_ = unix.Close(rootFD)
			return -1, 0, err
		}
		return rootFD, uint32(st.Mode), nil
	}

	how := &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	}
	fd, err := unix.Openat2(rootFD, rel, how)
	if err == nil {
		_ = unix.Close(rootFD)
		var st unix.Stat_t
		if serr := unix.Fstat(fd, &st); serr != nil {
			_ = unix.Close(fd)
			return -1, 0, serr
		}
		return fd, uint32(st.Mode), nil
	}
	if !errors.Is(err, unix.ENOSYS) {
		_ = unix.Close(rootFD)
		return -1, 0, err
	}

	// Fallback for pre-5.6 kernels without openat2(2): walk component-by-component with O_NOFOLLOW.
	return walkBeneathNoSymlinks(rootFD, rel)
}

func walkBeneathNoSymlinks(rootFD int, rel string) (int, uint32, error) {
	parts := strings.Split(rel, string(filepath.Separator))
	curFD := rootFD
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			_ = unix.Close(curFD)
			return -1, 0, fmt.Errorf("invalid path component %q", part)
		}
		flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
		if i < len(parts)-1 {
			flags |= unix.O_DIRECTORY
		}
		nextFD, err := unix.Openat(curFD, part, flags, 0)
		_ = unix.Close(curFD)
		if err != nil {
			return -1, 0, err
		}
		curFD = nextFD
	}
	var st unix.Stat_t
	if err := unix.Fstat(curFD, &st); err != nil {
		_ = unix.Close(curFD)
		return -1, 0, err
	}
	return curFD, uint32(st.Mode), nil
}
