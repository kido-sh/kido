//go:build !linux && !darwin

package runtime

import (
	"context"
	"errors"
	"net"
	"time"

	"golang.org/x/sys/unix"
)

func openDirNoFollowRO(_ string) (int, unix.Stat_t, error) {
	return -1, unix.Stat_t{}, errors.New("slot pool unsupported on this platform")
}

func openAtNoFollowRO(_ int, _ string) (int, unix.Stat_t, error) {
	return -1, unix.Stat_t{}, errors.New("slot pool unsupported on this platform")
}

func fstatAtNoFollow(_ int, _ string) (unix.Stat_t, error) {
	return unix.Stat_t{}, errors.New("slot pool unsupported on this platform")
}

func statMtimeNano(_ unix.Stat_t) int64 { return 0 }

func checkPeerUID(_ *net.UnixConn) error {
	return errors.New("peer credential check unsupported on this platform")
}

func socketpairUnix() (int, int, error) {
	return -1, -1, errors.New("slot pool unsupported on this platform")
}

func sendSlotClaimFDs(_ int, _ []byte, _ []int) error {
	return errors.New("slot pool unsupported on this platform")
}

func readLineFromFD(_ context.Context, _ int, _ time.Duration) (string, error) {
	return "", errors.New("slot pool unsupported on this platform")
}

func spawnEmptyKVMSlot(_ context.Context, _ SlotPoolConfig, _ int) (*WarmSlot, error) {
	return nil, errors.New("pre-warmed KVM slot pool requires ARM64 Linux")
}

func hostTotalRAMBytes() uint64 { return 0 }

func probeNofileLimit() uint64 { return 0 }

// RaiseSlotDaemonNofile is a no-op on unsupported platforms.
func RaiseSlotDaemonNofile() {}
