//go:build linux

package runtime

import (
	"slices"
	"testing"
)

func TestKVMBootArgsIncludesUSBFlags(t *testing.T) {
	info := &Info{
		ID:        "usb001",
		CPUs:      2,
		MemoryMB:  512,
		USB:       []string{"0403:6001:FT001", "0403:6001:FT002", "1:5"},
		DiskMode:  DiskModeEphemeral,
		Isolation: IsolationStandard,
	}
	args := kvmBootArgs(info, "/tmp/img", "02:dc:72:00:00:01", 40001, nil, nil, false)
	var got []string
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "--usb-passthrough" {
			got = append(got, args[i+1])
		}
	}
	if !slices.Equal(got, info.USB) {
		t.Fatalf("kvmBootArgs --usb-passthrough = %v, want %v (full args: %v)", got, info.USB, args)
	}
}
