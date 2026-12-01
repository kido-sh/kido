package main

import (
	"context"
	"fmt"
	"os"

	"github.com/kido-sh/kido/internal/runtime"
)

func init() {
	register("import-oci", "Import a standard OCI/Docker image (tarball, layout dir, or registry ref) as a Linux microVM image", ctrImportOCI)
}

func ctrImportOCI(ctx context.Context, args []string) int {
	fs := ctrFlags("import-oci", "[OPTIONS] SOURCE [TARGET_IMAGE[:TAG]]")
	platform := fs.String("platform", "", "OCI platform to select (default: linux/<host-arch>)")
	kernel := fs.String("kernel", "", "path to Linux kernel image (auto-discovered or downloaded if omitted)")
	initrd := fs.String("initrd", "", "optional path to Linux initramfs cpio (auto-discovered if omitted)")
	agent := fs.String("agent", "", "path to static musl kido-agent binary (auto-discovered if omitted)")
	noKernelDownload := fs.Bool("no-kernel-download", false, "do not automatically download a Linux kernel if none is found locally")
	sizeStr := fs.String("size", "", "ext4 rootfs disk size, e.g. 2G or 512M (default: auto)")
	scanISA := fs.Bool("scan-isa", false, "opt-in bounded ELF/Mach-O scan to verify CPU ISA/ABI (default: zero binary scanning)")
	isa := fs.String("isa", "", "explicit required CPU ISA override (e.g. armv8.2-a, x86-64-v3)")
	force := fs.Bool("force", false, "replace an existing local image if no container uses it")
	fs.BoolVar(force, "f", false, "same as --force")
	var reqFeatures ctrList
	fs.Var(&reqFeatures, "require-feature", "require a CPU feature or key=value capability (repeatable)")
	if err := fs.Parse(ctrInterspersed(fs, args)); err != nil {
		return 125
	}
	if fs.NArg() < 1 || fs.NArg() > 2 {
		fs.Usage()
		return 125
	}
	diskBytes, err := runtime.ParseByteSize(*sizeStr, 0)
	if err != nil {
		return ctrFail(err)
	}
	targetRef := ""
	if fs.NArg() == 2 {
		targetRef = fs.Arg(1)
	}
	rt, err := ctrOpen()
	if err != nil {
		return ctrFail(err)
	}
	res, err := rt.ImportOCI(ctx, runtime.OCIImportOptions{
		Source:           fs.Arg(0),
		TargetRef:        targetRef,
		Platform:         *platform,
		KernelPath:       *kernel,
		InitrdPath:       *initrd,
		AgentPath:        *agent,
		DiskSizeBytes:    diskBytes,
		ScanISA:          *scanISA,
		ExplicitISA:      *isa,
		RequireFeatures:  reqFeatures,
		NoKernelDownload: *noKernelDownload,
		Force:            *force,
		Progress:         os.Stderr,
	})
	if err != nil {
		return ctrFail(err)
	}
	ref := res.Image.Name + ":" + res.Image.Tag
	fmt.Printf("Imported Linux microVM image %s (target: %s, runs via HVF/KVM)\n", ref, res.Target.TargetString())
	return 0
}
