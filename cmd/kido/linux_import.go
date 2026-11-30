package main

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/kido-sh/kido/internal/runtime"
)

func init() {
	register("import-linux", "Import an ARM64 Linux kernel and ext4 root disk as a kido image", ctrImportLinux)
}

func ctrImportLinux(ctx context.Context, args []string) int {
	fs := ctrFlags("import-linux", "--kernel PATH --disk PATH [--initrd PATH] [--root-uuid UUID] NAME[:TAG]")
	kernel := fs.String("kernel", "", "path to uncompressed ARM64 Linux Image file (required)")
	disk := fs.String("disk", "", "path to raw ext4 root filesystem disk image (required)")
	initrd := fs.String("initrd", "", "optional path to initramfs cpio archive")
	rootUUID := fs.String("root-uuid", "", "root ext4 UUID (auto-detected from disk superblock if omitted)")
	if err := fs.Parse(ctrInterspersed(fs, args)); err != nil {
		return 125
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return 125
	}
	if strings.TrimSpace(*kernel) == "" {
		return ctrFail(errors.New("--kernel is required"))
	}
	if strings.TrimSpace(*disk) == "" {
		return ctrFail(errors.New("--disk is required"))
	}
	uuid := strings.TrimSpace(*rootUUID)
	if uuid == "" {
		detected, err := runtime.DetectExt4UUID(*disk)
		if err != nil {
			return ctrFail(fmt.Errorf("auto-detect root UUID: %w", err))
		}
		uuid = detected
	}
	rt, err := ctrOpen()
	if err != nil {
		return ctrFail(err)
	}
	img, err := rt.ImportImageWithOS(ctx, fs.Arg(0), *disk, *kernel, *initrd, uuid, runtime.GuestOSLinux)
	if err != nil {
		return ctrFail(err)
	}
	fmt.Printf("%s:%s\n", img.Name, img.Tag)
	return 0
}
