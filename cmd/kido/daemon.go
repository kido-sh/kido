package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"sort"
	"syscall"
	"time"

	"github.com/kido-sh/kido/internal/runtime"
)

const ctrDaemonCmd = "__daemon"

func init() {
	registerGroup("daemon", "Manage the kido-d pre-warmed KVM slot pool daemon",
		&ctrSub{Name: "start", summary: "Run the kido-d slot pool daemon", run: ctrDaemonStart},
		&ctrSub{Name: "status", summary: "Show kido-d slot pool status", run: ctrDaemonStatus},
		&ctrSub{Name: "stop", summary: "Stop the running kido-d slot pool daemon", run: ctrDaemonStop},
	)
	if len(os.Args) > 1 && os.Args[1] == ctrDaemonCmd {
		register(ctrDaemonCmd, "", ctrDaemonStart)
	}
}

func ctrDaemonStart(ctx context.Context, args []string) int {
	fs := ctrFlags("daemon start", "[OPTIONS]")
	home := fs.String("home", "", "kido data directory (default $KIDO_HOME or ~/.kido)")
	sock := fs.String("socket", "", "unix socket path (default <home>/kido-d.sock)")
	poolSize := fs.Int("pool-size", runtime.DefaultSlotPoolSize, "pre-warmed empty slots kept per vCPU shape")
	shapesRaw := fs.String("shapes", "2,4", "comma-separated vCPU shapes to pre-warm")
	maxRAM := fs.Int("max-ram-mib", 0, "reserved VA hole ceiling per empty slot in MiB (0 = auto)")
	maxCached := fs.Int("max-cached-snapshots", 0, "maximum cached snapshot directory FDs (0 = auto-scaled from RLIMIT_NOFILE)")
	idleRaw := fs.String("idle-timeout", "0", "auto-exit after idle duration (0 disables auto-exit)")
	isolation := fs.String("isolation", runtime.IsolationStandard, "host isolation profile: standard, tenant, or strict")
	vmm := fs.String("vmm", "", "path to kido-vmm binary (default auto-detected)")
	if err := fs.Parse(ctrInterspersed(fs, args)); err != nil {
		return 125
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return 125
	}
	shapes, err := runtime.ParseSlotShapes(*shapesRaw)
	if err != nil {
		return ctrFail(err)
	}
	var idle time.Duration
	if *idleRaw != "" && *idleRaw != "0" {
		idle, err = time.ParseDuration(*idleRaw)
		if err != nil || idle < 0 {
			return ctrFail(fmt.Errorf("invalid --idle-timeout %q", *idleRaw))
		}
	}
	if *maxRAM < 0 {
		return ctrFail(fmt.Errorf("invalid --max-ram-mib %d (must be >= 0)", *maxRAM))
	}
	if *maxCached < 0 {
		return ctrFail(fmt.Errorf("invalid --max-cached-snapshots %d (must be >= 0)", *maxCached))
	}
	runtime.RaiseSlotDaemonNofile()
	h := *home
	if h == "" {
		h = runtime.DefaultHome()
	}
	d, err := runtime.NewSlotPoolDaemon(runtime.SlotPoolConfig{
		Home:               h,
		SocketPath:         *sock,
		VMMPath:            *vmm,
		PoolSize:           *poolSize,
		Shapes:             shapes,
		MaxRAMMiB:          *maxRAM,
		MaxCachedSnapshots: *maxCached,
		IdleTimeout:        idle,
		Isolation:          *isolation,
	})
	if err != nil {
		return ctrFail(err)
	}
	runCtx, cancel := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := d.Serve(runCtx); err != nil {
		return ctrFail(err)
	}
	return 0
}

func ctrDaemonStatus(ctx context.Context, args []string) int {
	fs := ctrFlags("daemon status", "[OPTIONS]")
	asJSON := fs.Bool("json", false, "output status as JSON")
	if err := fs.Parse(ctrInterspersed(fs, args)); err != nil {
		return 125
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return 125
	}
	sock := runtime.SlotDaemonSocketPath(runtime.DefaultHome())
	resp, err := runtime.SlotDaemonRPC(ctx, sock, runtime.SlotClaimRPC{Op: "status"})
	if err != nil {
		return ctrFail(fmt.Errorf("kido-d not reachable at %s: %w", sock, err))
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(resp.Status)
		return 0
	}
	st := resp.Status
	fmt.Printf("PID:              %d\n", st.PID)
	fmt.Printf("Socket:           %s\n", st.Socket)
	fmt.Printf("Pool Size:        %d per shape\n", st.PoolSize)
	fmt.Printf("Max RAM Hole:     %d MiB\n", st.MaxRAMMiB)
	fmt.Printf("Isolation:        %s\n", st.Isolation)
	fmt.Printf("Claims Served:    %d\n", st.ClaimsServed)
	fmt.Printf("Forks Served:     %d\n", st.ForksServed)
	if st.MaxCachedSnapshots > 0 {
		fmt.Printf("Snapshot Cache:   %d/%d entries (hits=%d, misses=%d)\n", st.CachedSnapshots, st.MaxCachedSnapshots, st.CacheHits, st.CacheMisses)
	} else {
		fmt.Printf("Snapshot Cache:   %d entries (hits=%d, misses=%d)\n", st.CachedSnapshots, st.CacheHits, st.CacheMisses)
	}
	var keys []int
	for k := range st.WarmSlots {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	for _, k := range keys {
		fmt.Printf("Warm Slots (%dv):  %d\n", k, st.WarmSlots[k])
	}
	return 0
}

func ctrDaemonStop(ctx context.Context, args []string) int {
	fs := ctrFlags("daemon stop", "")
	if err := fs.Parse(ctrInterspersed(fs, args)); err != nil {
		return 125
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return 125
	}
	sock := runtime.SlotDaemonSocketPath(runtime.DefaultHome())
	if _, err := runtime.SlotDaemonRPC(ctx, sock, runtime.SlotClaimRPC{Op: "stop"}); err != nil {
		return ctrFail(fmt.Errorf("stop kido-d at %s: %w", sock, err))
	}
	fmt.Println("stopped")
	return 0
}
