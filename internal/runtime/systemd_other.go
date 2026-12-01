//go:build !linux

package runtime

import "net"

func systemdInheritedUnixListener() (*net.UnixListener, bool, error) {
	return nil, false, nil
}

func takeSystemdNotifySocket() string {
	return ""
}

func systemdNotify(_, _ string) {}
