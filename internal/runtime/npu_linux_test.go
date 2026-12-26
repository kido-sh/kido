//go:build linux

package runtime

import (
	"slices"
	"testing"
)

func TestKVMBootArgsIncludesNPUFlags(t *testing.T) {
	info := &Info{
		ID:          "npu001",
		CPUs:        2,
		MemoryMB:    512,
		NPU:         true,
		NPUMemoryMB: 128,
		NPUWorker:   "/opt/kido/kido-npu-worker",
		DiskMode:    DiskModeEphemeral,
		Isolation:   IsolationStandard,
	}
	args := kvmBootArgs(info, "/tmp/img", "02:dc:72:00:00:01", 40001, nil, nil, false)
	for _, want := range []string{"--npu", "--npu-memory", "128", "--npu-worker", "/opt/kido/kido-npu-worker"} {
		if !slices.Contains(args, want) {
			t.Fatalf("kvmBootArgs missing %q in %v", want, args)
		}
	}
}
