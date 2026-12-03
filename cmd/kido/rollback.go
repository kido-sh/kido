package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/kido-sh/kido/internal/runtime"
)

func init() {
	register("rollback", "Atomically roll back a container to a saved snapshot", ctrRollback)
}

type ctrRollbackJSON struct {
	ID         string  `json:"id"`
	PreviousID string  `json:"previous_id"`
	Name       string  `json:"name"`
	Snapshot   string  `json:"snapshot"`
	State      string  `json:"state"`
	DurationMs float64 `json:"duration_ms"`
}

func ctrRollback(ctx context.Context, args []string) int {
	fs := ctrFlags("rollback", "[OPTIONS] CONTAINER SNAPSHOT")
	noDaemon := fs.Bool("no-daemon", false, "bypass the kido-d slot pool and launch kido-vmm directly")
	netEgress := fs.String("net-egress", "", "outbound egress firewall policy: standard, public-only, allowlist, or none (default: inherit)")
	diskMode := fs.String("disk-mode", runtime.DiskModeAuto, "root disk CoW mode: auto, ephemeral, or persistent")
	diskPreset := fs.String("disk-preset", "", "KIDOCOW3 disk preset: balanced, large-blob, or ephemeral (default: inherit)")
	fs.StringVar(diskPreset, "disk-profile", "", "alias for --disk-preset")
	diskConf := fs.String("disk-conf", "", "path to a kido-disk.conf configuration file for KIDOCOW3")
	var diskOpts ctrList
	fs.Var(&diskOpts, "disk-opt", "repeatable KEY=VAL override for KIDOCOW3 disk settings")
	diskRAMBudget := fs.String("disk-ram-budget", "", "soft RAM ceiling for ephemeral disk overlay (default: inherit)")
	diskQuota := fs.String("disk-quota", "", "hard write quota for ephemeral disk overlay (default: inherit)")
	hugepages := fs.Bool("hugepages", false, "opt in to MADV_HUGEPAGE transparent hugepages")
	isolation := fs.String("isolation", "", "host isolation profile: standard, tenant, or strict (default: inherit)")
	headless := fs.Bool("headless", false, "rebind rolled-back GPU display surfaces to headless offscreen mode")
	display := fs.Bool("display", false, "open a host display window on a display-enabled GPU snapshot")
	displayCapture := fs.String("display-capture", "", "write PNG snapshots of rolled-back display output to PATH")
	jsonOut := fs.Bool("json", false, "output rollback result as JSON")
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
	containerRef, snapName := fs.Arg(0), fs.Arg(1)
	opts := runtime.RollbackOptions{
		NoDaemon:       *noDaemon,
		NetEgress:      *netEgress,
		DiskMode:       *diskMode,
		DiskPreset:     *diskPreset,
		DiskConf:       diskConfPath,
		DiskOpts:       []string(diskOpts),
		DiskRAMBudget:  *diskRAMBudget,
		DiskQuota:      *diskQuota,
		Hugepages:      *hugepages,
		Isolation:      *isolation,
		Headless:       *headless,
		Display:        *display,
		DisplayCapture: *displayCapture,
	}

	rbCtx, cancel := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGHUP)
	defer cancel()

	if !opts.NoDaemon {
		res, derr := runtime.TryDirectDaemonRollback(rbCtx, runtime.DefaultHome(), containerRef, snapName, opts)
		if derr == nil {
			if *jsonOut {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				_ = enc.Encode(ctrRollbackJSON{
					ID:         res.ID,
					PreviousID: res.PreviousID,
					Name:       res.Name,
					Snapshot:   res.Snapshot,
					State:      res.State,
					DurationMs: float64(res.DurationNs) / 1e6,
				})
			} else {
				fmt.Println(res.ID)
			}
			return 0
		}
		if !errors.Is(derr, runtime.ErrDaemonUnreachable) {
			return ctrFail(derr)
		}
	}

	rt, err := ctrOpen()
	if err != nil {
		return ctrFail(err)
	}
	defer ctrGuard()()
	out, err := rt.Rollback(rbCtx, containerRef, snapName, opts)
	if err != nil {
		return ctrFail(err)
	}
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(ctrRollbackJSON{
			ID:         out.Container.ID,
			PreviousID: out.PreviousID,
			Name:       out.Container.Name,
			Snapshot:   out.Snapshot,
			State:      string(out.Container.State),
			DurationMs: float64(out.Duration.Nanoseconds()) / 1e6,
		})
	} else {
		fmt.Println(out.Container.ID)
	}
	return 0
}
