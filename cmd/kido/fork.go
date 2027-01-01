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
	register("fork", "Fork one or more running containers from a snapshot or running container", ctrFork)
}

type ctrForkJSON struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	State string `json:"state"`
	Image string `json:"image,omitempty"`
	OS    string `json:"os,omitempty"`
}

func ctrFork(ctx context.Context, args []string) int {
	fs := ctrFlags("fork", "[OPTIONS] SNAPSHOT|CONTAINER")
	name := fs.String("name", "", "name for the new forked container")
	namePrefix := fs.String("name-prefix", "", "name prefix when using --count N (creates PREFIX-1..PREFIX-N)")
	count := fs.Int("count", 1, fmt.Sprintf("number of isolated containers to fork concurrently (1..%d)", runtime.MaxSafeForkCount))
	jsonOut := fs.Bool("json", false, "output forked container metadata as a JSON array")
	var ports ctrList
	fs.Var(&ports, "p", "publish a port: [IP:]HOST:GUEST[/tcp|udp] (host IP defaults to 127.0.0.1)")
	fs.Var(&ports, "publish", "publish a port: [IP:]HOST:GUEST[/tcp|udp]")
	network := fs.String("network", "", "network for the forked container (default, none, unix:PATH on kvm/hvf, or a user network on vz)")
	netEgress := fs.String("net-egress", "", "outbound egress firewall policy: standard, public-only, allowlist, or none (default: inherit)")
	autoRemove := fs.Bool("rm", false, "remove the container when it exits (routes --disk-mode=auto to ephemeral)")
	noDaemon := fs.Bool("no-daemon", false, "bypass the kido-d slot pool and launch kido-vmm directly")
	diskMode := fs.String("disk-mode", runtime.DiskModeAuto, "root disk CoW mode: auto, ephemeral, or persistent")
	diskPreset := fs.String("disk-preset", "", "KIDOCOW3 disk preset: balanced, large-blob, or ephemeral")
	fs.StringVar(diskPreset, "disk-profile", "", "alias for --disk-preset")
	diskConf := fs.String("disk-conf", "", "path to a kido-disk.conf configuration file for KIDOCOW3")
	var diskOpts ctrList
	fs.Var(&diskOpts, "disk-opt", "repeatable KEY=VAL override for KIDOCOW3 disk settings")
	diskRAMBudget := fs.String("disk-ram-budget", "", "soft RAM ceiling for ephemeral disk overlay (default 128M)")
	diskQuota := fs.String("disk-quota", "", "hard write quota for ephemeral disk overlay (default 0 = unlimited)")
	hugepages := fs.Bool("hugepages", false, "opt in to MADV_HUGEPAGE transparent hugepages for forked VM memory")
	isolation := fs.String("isolation", "", "host isolation profile: standard, tenant, or strict (default: inherit)")
	headless := fs.Bool("headless", false, "rebind forked GPU display surfaces to headless Black-Hole offscreen mode")
	horizon := fs.Bool("horizon", false, "alias for --headless (Black-Hole offscreen GPU surface rebind)")
	display := fs.Bool("display", false, "open a host display window when forking a display-enabled GPU container")
	displayCapture := fs.String("display-capture", "", "write PNG snapshots of forked display output to PATH")
	if err := fs.Parse(ctrInterspersed(fs, args)); err != nil {
		return 125
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return 125
	}
	if *count < 1 || *count > runtime.MaxSafeForkCount {
		return ctrFail(fmt.Errorf("--count %d: must be between 1 and %d", *count, runtime.MaxSafeForkCount))
	}
	if *name != "" && *namePrefix != "" {
		return ctrFail(errors.New("--name cannot be combined with --name-prefix"))
	}
	if *count > 1 && *name != "" {
		return ctrFail(errors.New("--name cannot be combined with --count > 1; use --name-prefix instead"))
	}
	if *count > 1 && *displayCapture != "" {
		return ctrFail(errors.New("--display-capture cannot be combined with --count > 1"))
	}
	diskConfPath := *diskConf
	if diskConfPath != "" {
		var err error
		diskConfPath, err = filepath.Abs(diskConfPath)
		if err != nil {
			return ctrFail(err)
		}
	}
	opts := runtime.ForkOptions{
		Name:           *name,
		Network:        *network,
		NetEgress:      *netEgress,
		AutoRemove:     *autoRemove,
		NoDaemon:       *noDaemon,
		DiskMode:       *diskMode,
		DiskPreset:     *diskPreset,
		DiskConf:       diskConfPath,
		DiskOpts:       []string(diskOpts),
		DiskRAMBudget:  *diskRAMBudget,
		DiskQuota:      *diskQuota,
		Hugepages:      *hugepages,
		Isolation:      *isolation,
		Headless:       *headless || *horizon,
		Display:        *display,
		DisplayCapture: *displayCapture,
	}
	for _, s := range ports {
		p, err := ctrPort(s)
		if err != nil {
			return ctrFail(err)
		}
		opts.Ports = append(opts.Ports, p)
	}
	forkCtx, cancel := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGHUP)
	defer cancel()

	if *count == 1 {
		if opts.Name == "" && *namePrefix != "" {
			opts.Name = *namePrefix + "-1"
		}
		if !opts.NoDaemon {
			res, derr := runtime.TryDirectDaemonFork(forkCtx, runtime.DefaultHome(), fs.Arg(0), opts)
			if derr == nil {
				if *jsonOut {
					enc := json.NewEncoder(os.Stdout)
					enc.SetIndent("", "  ")
					_ = enc.Encode([]ctrForkJSON{{ID: res.ID, Name: res.Name, State: res.State, Image: res.Image, OS: res.OS}})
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
		c, err := rt.Fork(forkCtx, fs.Arg(0), opts)
		if err != nil {
			return ctrFail(err)
		}
		if *jsonOut {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode([]ctrForkJSON{{ID: c.ID, Name: c.Name, State: string(c.State), Image: c.Image, OS: c.OS}})
		} else {
			fmt.Println(c.ID)
		}
		return 0
	}

	rt, err := ctrOpen()
	if err != nil {
		return ctrFail(err)
	}
	defer ctrGuard()()
	ctrs, err := rt.ForkMany(forkCtx, fs.Arg(0), *count, runtime.ForkManyOptions{
		ForkOptions: opts,
		NamePrefix:  *namePrefix,
	})
	if err != nil {
		return ctrFail(err)
	}
	if *jsonOut {
		rows := make([]ctrForkJSON, 0, len(ctrs))
		for _, c := range ctrs {
			rows = append(rows, ctrForkJSON{
				ID:    c.ID,
				Name:  c.Name,
				State: string(c.State),
				Image: c.Image,
				OS:    c.OS,
			})
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rows)
		return 0
	}
	for _, c := range ctrs {
		fmt.Println(c.ID)
	}
	return 0
}
