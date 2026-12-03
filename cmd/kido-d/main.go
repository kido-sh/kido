// Command kido-d is the pre-warmed one-shot empty KVM slot pool daemon for kido.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/kido-sh/kido/internal/runtime"
)

var version = "0.0.0-dev"

func main() {
	home := flag.String("home", "", "kido data directory (default $KIDO_HOME or ~/.kido)")
	sock := flag.String("socket", "", "unix socket path (default <home>/kido-d.sock)")
	poolSize := flag.Int("pool-size", runtime.DefaultSlotPoolSize, "pre-warmed empty slots kept per vCPU shape")
	shapesRaw := flag.String("shapes", "2,4", "comma-separated vCPU shapes to pre-warm")
	maxRAM := flag.Int("max-ram-mib", 0, "reserved VA hole ceiling per empty slot in MiB (0 = auto)")
	maxCached := flag.Int("max-cached-snapshots", 0, "maximum cached snapshot directory FDs (0 = auto-scaled from RLIMIT_NOFILE)")
	idleRaw := flag.String("idle-timeout", "0", "auto-exit after idle duration (0 disables auto-exit)")
	isolation := flag.String("isolation", runtime.IsolationStandard, "host isolation profile: standard, tenant, or strict")
	vmm := flag.String("vmm", "", "path to kido-vmm binary (default auto-detected)")
	showVer := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVer {
		fmt.Printf("kido-d version %s\n", version)
		return
	}
	shapes, err := runtime.ParseSlotShapes(*shapesRaw)
	if err != nil {
		fmt.Fprintln(os.Stderr, "kido-d:", err)
		os.Exit(2)
	}
	var idle time.Duration
	if *idleRaw != "" && *idleRaw != "0" {
		idle, err = time.ParseDuration(*idleRaw)
		if err != nil || idle < 0 {
			fmt.Fprintf(os.Stderr, "kido-d: invalid --idle-timeout %q\n", *idleRaw)
			os.Exit(2)
		}
	}
	if *maxRAM < 0 {
		fmt.Fprintf(os.Stderr, "kido-d: invalid --max-ram-mib %d (must be >= 0)\n", *maxRAM)
		os.Exit(2)
	}
	if *maxCached < 0 {
		fmt.Fprintf(os.Stderr, "kido-d: invalid --max-cached-snapshots %d (must be >= 0)\n", *maxCached)
		os.Exit(2)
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
		fmt.Fprintln(os.Stderr, "kido-d:", err)
		os.Exit(1)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := d.Serve(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "kido-d:", err)
		os.Exit(1)
	}
}
