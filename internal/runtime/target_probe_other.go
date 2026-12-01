//go:build !darwin && !linux

package runtime

import (
	"os"
	goruntime "runtime"

	"github.com/kido-sh/kido/internal/engine"
)

func probeHostTargetRaw() *engine.TargetDescriptor {
	arch := engine.NormalizeTargetArch(goruntime.GOARCH)
	pageSize := int64(os.Getpagesize())
	return &engine.TargetDescriptor{
		Schema: engine.TargetSchemaV1,
		Provides: map[string]any{
			"os.name":        goruntime.GOOS,
			"cpu.arch":       arch,
			"cpu.endian":     hostEndianness(),
			"cpu.verified":   false,
			"abi.ptr_bits":   64,
			"mem.page_sizes": []int64{pageSize},
		},
		SnapshotPinned: map[string]any{
			"cpu.arch":      arch,
			"cpu.endian":    hostEndianness(),
			"mem.page_size": pageSize,
		},
	}
}
