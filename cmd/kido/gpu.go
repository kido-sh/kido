package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/kido-sh/kido/internal/runtime"
)

func init() {
	registerGroup("gpu", "Manage VM GPU devices",
		&ctrSub{Name: "attach", summary: "Hot-attach a GPU device to a running container", run: ctrGPUAttach},
		&ctrSub{Name: "detach", summary: "Hot-detach a GPU device from a running container", run: ctrGPUDetach},
		&ctrSub{Name: "ls", Aliases: []string{"list"}, summary: "List GPU devices attached to a container", run: ctrGPULs},
	)
}

func parseGPUMemoryMB(raw string) (uint64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, nil
	}
	lower := strings.ToLower(s)
	mult := uint64(1)
	switch {
	case strings.HasSuffix(lower, "tib"):
		s = strings.TrimSpace(s[:len(s)-3])
		mult = 1024 * 1024
	case strings.HasSuffix(lower, "tb") || strings.HasSuffix(lower, "t"):
		if strings.HasSuffix(lower, "tb") {
			s = strings.TrimSpace(s[:len(s)-2])
		} else {
			s = strings.TrimSpace(s[:len(s)-1])
		}
		mult = 1024 * 1024
	case strings.HasSuffix(lower, "gib"):
		s = strings.TrimSpace(s[:len(s)-3])
		mult = 1024
	case strings.HasSuffix(lower, "gb") || strings.HasSuffix(lower, "g"):
		if strings.HasSuffix(lower, "gb") {
			s = strings.TrimSpace(s[:len(s)-2])
		} else {
			s = strings.TrimSpace(s[:len(s)-1])
		}
		mult = 1024
	case strings.HasSuffix(lower, "mib"):
		s = strings.TrimSpace(s[:len(s)-3])
	case strings.HasSuffix(lower, "mb") || strings.HasSuffix(lower, "m"):
		if strings.HasSuffix(lower, "mb") {
			s = strings.TrimSpace(s[:len(s)-2])
		} else {
			s = strings.TrimSpace(s[:len(s)-1])
		}
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("invalid --memory %q (expected MiB or size like 512m, 2g)", raw)
	}
	return n * mult, nil
}

func formatBytesIEC(b uint64) string {
	const (
		kib = 1024
		mib = 1024 * kib
		gib = 1024 * mib
		tib = 1024 * gib
		pib = 1024 * tib
	)
	switch {
	case b >= pib:
		return fmt.Sprintf("%.1fPiB", float64(b)/float64(pib))
	case b >= tib:
		return fmt.Sprintf("%.1fTiB", float64(b)/float64(tib))
	case b >= gib:
		return fmt.Sprintf("%.1fGiB", float64(b)/float64(gib))
	case b >= mib:
		return fmt.Sprintf("%dMiB", b/mib)
	case b >= kib:
		return fmt.Sprintf("%dKiB", b/kib)
	default:
		return fmt.Sprintf("%dB", b)
	}
}

func ctrGPUAttach(ctx context.Context, args []string) int {
	fs := ctrFlags("gpu attach", "[OPTIONS] CONTAINER [SPEC]")
	timeout := fs.Duration("timeout", runtime.DefaultGPUAttachTimeout, "worker attach handshake timeout")
	leaseMin := fs.Duration("lease-min", runtime.MinGPULeaseFloor, "minimum lease duration before detach (min 5ms)")
	memFlag := fs.String("memory", "", "BAR4 shared memory slice size (e.g. 512m, 2g)")
	slotFlag := fs.Int("slot", -1, "explicit logical GPU slot ID (default: auto)")
	modeFlag := fs.String("mode", runtime.GPUModeAuto, "GPU capability mode: auto, compute, or graphics")
	minMetalFlag := fs.String("min-metal", "", "minimum Metal API level: 2, 3, or 4 (also metal2..metal4)")
	maxMetalFlag := fs.String("max-metal", "", "maximum Metal API level cap: 2, 3, or 4 (also metal2..metal4)")
	minFamilyFlag := fs.String("min-family", "", "minimum GPU family (e.g. apple7, apple9, mac2, common3)")
	maxFamilyFlag := fs.String("max-family", "", "maximum GPU family cap (e.g. apple7, apple8, apple9, apple10)")
	format := fs.String("format", "", "format output with a Go template or 'json'")
	if err := fs.Parse(ctrInterspersed(fs, args)); err != nil {
		return 125
	}
	if fs.NArg() < 1 || fs.NArg() > 2 {
		fs.Usage()
		return 125
	}
	memMB, err := parseGPUMemoryMB(*memFlag)
	if err != nil {
		return ctrFail(err)
	}
	if _, err := runtime.ParseGPUProfile(*modeFlag, *minMetalFlag, *maxMetalFlag, *minFamilyFlag, *maxFamilyFlag); err != nil {
		return ctrFail(err)
	}
	spec := "auto"
	if fs.NArg() == 2 {
		spec = fs.Arg(1)
	}
	opts := runtime.GPUAttachOptions{
		MemoryMB:  memMB,
		LeaseMin:  *leaseMin,
		Timeout:   *timeout,
		Mode:      *modeFlag,
		MinMetal:  *minMetalFlag,
		MaxMetal:  *maxMetalFlag,
		MinFamily: *minFamilyFlag,
		MaxFamily: *maxFamilyFlag,
	}
	if *slotFlag >= 0 {
		s := uint32(*slotFlag)
		opts.SlotID = &s
	}
	rt, err := ctrOpen()
	if err != nil {
		return ctrFail(err)
	}
	opCtx, cancel := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGHUP)
	defer cancel()
	res, err := rt.GPUAttach(opCtx, fs.Arg(0), spec, opts)
	if err != nil {
		return ctrFail(err)
	}
	if *format == "json" {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "    ")
		_ = enc.Encode(res)
		return 0
	}
	if *format != "" {
		f, err := ctrNewFormatter(os.Stdout, *format, nil)
		if err != nil {
			return ctrFail(err)
		}
		if err := f.Row(res); err != nil {
			return ctrFail(err)
		}
		return 0
	}
	if res.Mode != "" || res.MetalAPI != "" || res.Family != "" {
		fmt.Printf("gpu%d\t%s\tgen=%d\tmode=%s\tapi=%s\tfamily=%s\tbar4=%s\tvram=%s\n",
			res.SlotID, res.Name, res.Generation, res.Mode, res.MetalAPI, res.Family,
			formatBytesIEC(res.BAR4Size), formatBytesIEC(res.PrivateVRAMBytes))
		return 0
	}
	fmt.Printf("gpu%d\t%s\tgen=%d\tbar4=%s\tvram=%s\n",
		res.SlotID, res.Name, res.Generation, formatBytesIEC(res.BAR4Size), formatBytesIEC(res.PrivateVRAMBytes))
	return 0
}

func ctrGPUDetach(ctx context.Context, args []string) int {
	fs := ctrFlags("gpu detach", "[OPTIONS] CONTAINER DEVICE")
	timeout := fs.Duration("timeout", runtime.DefaultGPUDetachTimeout, "graceful drain timeout before force detach")
	force := fs.Bool("force", false, "force immediate detach without waiting for graceful guest release")
	fs.BoolVar(force, "f", false, "force immediate detach without waiting for graceful guest release")
	format := fs.String("format", "", "format output with a Go template or 'json'")
	if err := fs.Parse(ctrExpand(ctrInterspersed(fs, args), "f", "timeout", "format")); err != nil {
		return 125
	}
	if fs.NArg() != 2 {
		fs.Usage()
		return 125
	}
	rt, err := ctrOpen()
	if err != nil {
		return ctrFail(err)
	}
	opCtx, cancel := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGHUP)
	defer cancel()
	res, err := rt.GPUDetach(opCtx, fs.Arg(0), fs.Arg(1), runtime.GPUDetachOptions{
		Timeout: *timeout,
		Force:   *force,
	})
	if err != nil {
		return ctrFail(err)
	}
	if *format == "json" {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "    ")
		_ = enc.Encode(res)
		return 0
	}
	if *format != "" {
		f, err := ctrNewFormatter(os.Stdout, *format, nil)
		if err != nil {
			return ctrFail(err)
		}
		if err := f.Row(res); err != nil {
			return ctrFail(err)
		}
		return 0
	}
	mode := "graceful"
	if res.Forced {
		mode = "forced"
	}
	fmt.Printf("gpu%d\tdetached\tmode=%s\tzeroized=%s\tactive=%d\n",
		res.SlotID, mode, formatBytesIEC(res.ZeroizedBytes), res.ActiveDevices)
	return 0
}

type ctrGPURow struct {
	Slot     string
	Gen      string
	State    string
	Mode     string
	API      string
	Family   string
	Device   string
	Spec     string
	BAR4     string `header:"BAR4 SLICE"`
	VRAM     string
	Clients  string
	LeaseMin string `header:"MIN LEASE"`
}

func ctrGPULs(ctx context.Context, args []string) int {
	fs := ctrFlags("gpu ls", "[OPTIONS] CONTAINER")
	quiet := fs.Bool("q", false, "only display GPU slot IDs")
	fs.BoolVar(quiet, "quiet", false, "only display GPU slot IDs")
	format := fs.String("format", "", "format output with a Go template, 'table TEMPLATE' or 'json'")
	if err := fs.Parse(ctrExpand(ctrInterspersed(fs, args), "q", "format")); err != nil {
		return 125
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return 125
	}
	rt, err := ctrOpen()
	if err != nil {
		return ctrFail(err)
	}
	opCtx, cancel := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGHUP)
	defer cancel()
	devs, err := rt.GPUList(opCtx, fs.Arg(0))
	if err != nil {
		return ctrFail(err)
	}
	if *quiet && *format == "" {
		for _, d := range devs {
			fmt.Printf("gpu%d\n", d.SlotID)
		}
		return 0
	}
	if *format == "json" {
		if devs == nil {
			devs = []runtime.GPUDeviceInfo{}
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "    ")
		_ = enc.Encode(devs)
		return 0
	}
	if *format == "" {
		*format = "table {{.Slot}}\t{{.Gen}}\t{{.State}}\t{{.Mode}}\t{{.API}}\t{{.Family}}\t{{.Device}}\t{{.Spec}}\t{{.BAR4}}\t{{.VRAM}}\t{{.Clients}}"
	}
	f, err := ctrNewFormatter(os.Stdout, *format, ctrHeader(ctrGPURow{}))
	if err != nil {
		return ctrFail(err)
	}
	defer f.Flush()
	for _, d := range devs {
		mode := d.Mode
		if mode == "" {
			if d.Features != 0 {
				mode = runtime.FormatEffectiveMode(d.Features)
			} else {
				mode = "-"
			}
		}
		api := d.MetalAPI
		if api == "" {
			if d.GPUFamilyMask != 0 {
				api = runtime.FormatEffectiveMetalAPI(d.GPUFamilyMask)
			} else {
				api = "-"
			}
		}
		fam := d.Family
		if fam == "" {
			if d.GPUFamilyMask != 0 {
				fam = runtime.FormatEffectiveFamily(d.GPUFamilyMask)
			} else {
				fam = "-"
			}
		}
		row := ctrGPURow{
			Slot:     fmt.Sprintf("gpu%d", d.SlotID),
			Gen:      strconv.FormatUint(uint64(d.Generation), 10),
			State:    d.State,
			Mode:     mode,
			API:      api,
			Family:   fam,
			Device:   d.Name,
			Spec:     d.Spec,
			BAR4:     formatBytesIEC(d.BAR4Size),
			VRAM:     formatBytesIEC(d.PrivateVRAMBytes),
			Clients:  strconv.Itoa(d.ActiveClients),
			LeaseMin: (time.Duration(d.LeaseMinNS) * time.Nanosecond).String(),
		}
		if err := f.Row(row); err != nil {
			return ctrFail(err)
		}
	}
	return 0
}
