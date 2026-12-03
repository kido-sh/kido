package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/kido-sh/kido/internal/runtime"
)

func init() {
	registerGroup("snapshot", "Manage VM memory snapshots",
		&ctrSub{Name: "create", summary: "Create a memory snapshot from a running container", run: ctrSnapshotCreate},
		&ctrSub{Name: "inspect", summary: "Display detailed information on one or more snapshots", run: ctrSnapshotInspect},
		&ctrSub{Name: "ls", Aliases: []string{"list"}, summary: "List snapshots", run: ctrSnapshotLs},
		&ctrSub{Name: "rm", Aliases: []string{"remove"}, summary: "Remove one or more snapshots", run: ctrSnapshotRm},
	)
}

func ctrSnapshotCreate(ctx context.Context, args []string) int {
	fs := ctrFlags("snapshot create", "[OPTIONS] CONTAINER NAME")
	stop := fs.Bool("stop", false, "stop the source container after saving the snapshot")
	diskPreset := fs.String("disk-preset", "", "KIDOCOW3 disk preset: balanced, large-blob, or ephemeral")
	fs.StringVar(diskPreset, "disk-profile", "", "alias for --disk-preset")
	diskConf := fs.String("disk-conf", "", "path to a kido-disk.conf configuration file for KIDOCOW3")
	var diskOpts ctrList
	fs.Var(&diskOpts, "disk-opt", "repeatable KEY=VAL override for KIDOCOW3 disk settings")
	if err := fs.Parse(ctrInterspersed(fs, args)); err != nil {
		return 125
	}
	if fs.NArg() != 2 {
		fs.Usage()
		return 125
	}
	diskConfPath := *diskConf
	if diskConfPath != "" {
		var err error
		diskConfPath, err = filepath.Abs(diskConfPath)
		if err != nil {
			return ctrFail(err)
		}
	}
	rt, err := ctrOpen()
	if err != nil {
		return ctrFail(err)
	}
	snapCtx, cancel := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGHUP)
	defer cancel()
	snap, err := rt.CreateSnapshot(snapCtx, fs.Arg(0), fs.Arg(1), runtime.SnapshotOptions{
		Stop:       *stop,
		DiskPreset: *diskPreset,
		DiskConf:   diskConfPath,
		DiskOpts:   []string(diskOpts),
	})
	if err != nil {
		return ctrFail(err)
	}
	fmt.Println(snap.Name)
	return 0
}

type ctrSnapshotRow struct {
	Name         string
	Source       string
	Image        string
	Backend      string
	CPUs         int
	Memory       string
	Size         string
	CreatedSince string `header:"CREATED"`
	CreatedAt    string `header:"CREATED AT"`
}

func ctrSnapshotLs(ctx context.Context, args []string) int {
	fs := ctrFlags("snapshot ls", "[OPTIONS]")
	quiet := fs.Bool("q", false, "only display snapshot names")
	fs.BoolVar(quiet, "quiet", false, "only display snapshot names")
	format := fs.String("format", "", "format output with a Go template, 'table TEMPLATE' or 'json'")
	if err := fs.Parse(ctrExpand(ctrInterspersed(fs, args), "q", "format")); err != nil {
		return 125
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return 125
	}
	rt, err := ctrOpen()
	if err != nil {
		return ctrFail(err)
	}
	snaps, err := rt.ListSnapshots()
	if err != nil {
		return ctrFail(err)
	}
	if *quiet && *format == "" {
		for _, s := range snaps {
			fmt.Println(s.Name)
		}
		return 0
	}
	if *format == "" {
		*format = "table {{.Name}}\t{{.Source}}\t{{.Image}}\t{{.Backend}}\t{{.Size}}\t{{.CreatedSince}}"
	}
	f, err := ctrNewFormatter(os.Stdout, *format, ctrHeader(ctrSnapshotRow{}))
	if err != nil {
		return ctrFail(err)
	}
	defer f.Flush()
	for _, s := range snaps {
		row := ctrSnapshotRow{
			Name:         s.Name,
			Source:       s.SourceName,
			Image:        s.Image,
			Backend:      s.Backend,
			CPUs:         s.CPUs,
			Memory:       fmt.Sprintf("%dMB", s.MemoryMB),
			Size:         ctrSize(s.SizeBytes),
			CreatedSince: ctrAgo(s.Created) + " ago",
			CreatedAt:    s.Created.Local().Format("2006-01-02 15:04:05 -0700 MST"),
		}
		if err := f.Row(row); err != nil {
			return ctrFail(err)
		}
	}
	return 0
}

func ctrSnapshotInspect(ctx context.Context, args []string) int {
	fs := ctrFlags("snapshot inspect", "[OPTIONS] SNAPSHOT [SNAPSHOT...]")
	format := fs.String("f", "", "format the output using a Go template, or 'json'")
	fs.StringVar(format, "format", "", "format the output using a Go template, or 'json'")
	if err := fs.Parse(ctrInterspersed(fs, args)); err != nil {
		return 125
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return 125
	}
	rt, err := ctrOpen()
	if err != nil {
		return ctrFail(err)
	}
	out := []*runtime.Snapshot{}
	code := 0
	for _, name := range fs.Args() {
		s, err := rt.GetSnapshot(name)
		if err != nil {
			code = ctrFail(err)
			continue
		}
		if s.TargetPinned != nil {
			s.TargetPinned = s.TargetPinned.FilterForArch()
		}
		out = append(out, s)
	}
	if *format != "" {
		f, err := ctrNewFormatter(os.Stdout, *format, nil)
		if err != nil {
			return ctrFail(err)
		}
		for _, s := range out {
			if err := f.Row(s); err != nil {
				return ctrFail(err)
			}
		}
		return code
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "    ")
	enc.Encode(out)
	return code
}

func ctrSnapshotRm(ctx context.Context, args []string) int {
	fs := ctrFlags("snapshot rm", "SNAPSHOT [SNAPSHOT...]")
	if err := fs.Parse(ctrInterspersed(fs, args)); err != nil {
		return 125
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return 125
	}
	rt, err := ctrOpen()
	if err != nil {
		return ctrFail(err)
	}
	code := 0
	for _, name := range fs.Args() {
		if err := rt.RemoveSnapshot(name); err != nil {
			code = ctrFail(err)
			continue
		}
		fmt.Println(name)
	}
	return code
}
