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
	"text/tabwriter"

	"github.com/kido-sh/kido/internal/runtime"
)

func init() {
	registerGroup("disk", "Manage KIDOCOW3 CoW disk arenas",
		&ctrSub{Name: "inspect", summary: "Inspect one or more KIDOCOW3 disk arenas", run: ctrDiskInspect},
		&ctrSub{Name: "gc", summary: "Garbage-collect unreachable segments in KIDOCOW3 disk arenas", run: ctrDiskGC},
		&ctrSub{Name: "compact", summary: "Compact fragmented segments in KIDOCOW3 disk arenas", run: ctrDiskCompact},
	)
}

func resolveDiskTargets(rt *runtime.Runtime, args []string, all bool) ([]runtime.Cow3Target, error) {
	if all && len(args) > 0 {
		return nil, errors.New("--all cannot be combined with explicit targets")
	}
	if all || len(args) == 0 {
		return rt.ListCow3Targets()
	}
	seen := make(map[string]bool, len(args))
	out := make([]runtime.Cow3Target, 0, len(args))
	for _, ref := range args {
		t, err := rt.ResolveCow3Target(ref)
		if err != nil {
			return nil, err
		}
		if seen[t.ArenaDir] {
			continue
		}
		seen[t.ArenaDir] = true
		out = append(out, t)
	}
	return out, nil
}

func ctrDiskInspect(ctx context.Context, args []string) int {
	fs := ctrFlags("disk inspect", "[OPTIONS] [CONTAINER|SNAPSHOT|ARENA...]")
	jsonOut := fs.Bool("json", false, "output arena inspection metadata as JSON")
	all := fs.Bool("all", false, "inspect all KIDOCOW3 arenas under KIDO_HOME")
	verify := fs.Bool("verify", false, "verify base.img SHA-256 against the arena header")
	if err := fs.Parse(ctrInterspersed(fs, args)); err != nil {
		return 125
	}
	rt, err := ctrOpen()
	if err != nil {
		return ctrFail(err)
	}
	targets, err := resolveDiskTargets(rt, fs.Args(), *all)
	if err != nil {
		return ctrFail(err)
	}
	opCtx, cancel := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGHUP)
	defer cancel()

	results := make([]*runtime.Cow3InspectResult, 0, len(targets))
	code := 0
	for _, t := range targets {
		res, ierr := rt.Cow3InspectTarget(opCtx, t, *verify)
		if ierr != nil {
			code = ctrFail(ierr)
			continue
		}
		results = append(results, res)
	}
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(results)
		return code
	}
	if len(results) == 0 {
		return code
	}
	if len(results) == 1 && !*all && fs.NArg() == 1 {
		r := results[0]
		fmt.Printf("Arena:        %s (%s)\n", r.ArenaID, r.ArenaDir)
		fmt.Printf("UUID:         %s\n", r.ArenaUUID)
		fmt.Printf("Format:       %s v%d\n", r.Format, r.Version)
		fmt.Printf("Profile:      %s\n", r.Profile)
		fmt.Printf("Isolation:    %s (encrypted=%v, dedup_offline=%v)\n", r.Isolation, r.Encrypted, r.DedupOffline)
		fmt.Printf("Geometry:     disk=%s block=%dB subcluster_bits=%d seg_max=%s\n",
			ctrSize(int64(r.DiskBytes)), r.BlockBytes, r.SubclusterBits, ctrSize(int64(r.SegmentMaxBytes)))
		fmt.Printf("State:        epoch=%d latest_snap=%d snapshots=%d active_leases=%d\n",
			r.Epoch, r.LatestSnapID, r.SnapshotCount, r.ActiveLeases)
		fmt.Printf("Storage:      segments=%d (%s logical, %s allocated, %d quarantined) manifest=%s\n",
			r.SegmentCount, ctrSize(int64(r.SegmentBytes)), ctrSize(int64(r.AllocatedBytes)),
			r.QuarantinedSegments, ctrSize(int64(r.ManifestBytes)))
		return code
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ARENA\tPROFILE\tISOLATION\tENCRYPTED\tSNAPS\tSEGS\tSEG SIZE\tMANIFEST\tLEASES\tDISK SIZE")
	for _, r := range results {
		encStr := "no"
		if r.Encrypted {
			encStr = "aes-xts"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%d\t%s\t%s\t%d\t%s\n",
			r.ArenaID, r.Profile, r.Isolation, encStr,
			r.SnapshotCount, r.SegmentCount,
			ctrSize(int64(r.SegmentBytes)), ctrSize(int64(r.ManifestBytes)),
			r.ActiveLeases, ctrSize(int64(r.DiskBytes)))
	}
	_ = tw.Flush()
	return code
}

func ctrDiskGC(ctx context.Context, args []string) int {
	fs := ctrFlags("disk gc", "[OPTIONS] [CONTAINER|SNAPSHOT|ARENA...]")
	jsonOut := fs.Bool("json", false, "output GC results as JSON")
	all := fs.Bool("all", false, "garbage-collect all KIDOCOW3 arenas under KIDO_HOME")
	graceEpochs := fs.Int64("grace-epochs", -1, "override GC quarantine grace period in epochs (>= 0)")
	diskConf := fs.String("disk-conf", "", "path to a kido-disk.conf configuration file")
	var diskOpts ctrList
	fs.Var(&diskOpts, "disk-opt", "repeatable KEY=VAL override for KIDOCOW3 GC settings")
	if err := fs.Parse(ctrInterspersed(fs, args)); err != nil {
		return 125
	}
	var gracePtr *uint64
	if *graceEpochs >= 0 {
		v := uint64(*graceEpochs)
		gracePtr = &v
	} else if *graceEpochs != -1 {
		return ctrFail(fmt.Errorf("invalid --grace-epochs %d (must be >= 0)", *graceEpochs))
	}
	confPath := *diskConf
	if confPath != "" {
		var err error
		confPath, err = filepath.Abs(confPath)
		if err != nil {
			return ctrFail(err)
		}
	}
	rt, err := ctrOpen()
	if err != nil {
		return ctrFail(err)
	}
	targets, err := resolveDiskTargets(rt, fs.Args(), *all)
	if err != nil {
		return ctrFail(err)
	}
	opCtx, cancel := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGHUP)
	defer cancel()

	results := make([]*runtime.Cow3GCResult, 0, len(targets))
	code := 0
	for _, t := range targets {
		res, gerr := rt.Cow3GCTarget(opCtx, t, gracePtr, confPath, []string(diskOpts))
		if gerr != nil {
			code = ctrFail(gerr)
			continue
		}
		results = append(results, res)
	}
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(results)
		return code
	}
	if len(results) == 0 {
		return code
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ARENA\tLIVE SNAPS\tQUARANTINED\tUNLINKED\tRECLAIMED\tSEG BEFORE\tSEG AFTER")
	for _, r := range results {
		fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%s\t%s\t%s\n",
			r.ArenaID, r.LiveSnaps, r.DeadSegmentsQuarantined, r.SegmentsUnlinked,
			ctrSize(int64(r.BytesReclaimed)),
			ctrSize(int64(r.SegmentBytesBefore)), ctrSize(int64(r.SegmentBytesAfter)))
	}
	_ = tw.Flush()
	return code
}

func ctrDiskCompact(ctx context.Context, args []string) int {
	fs := ctrFlags("disk compact", "[OPTIONS] [CONTAINER|SNAPSHOT|ARENA...]")
	jsonOut := fs.Bool("json", false, "output compaction results as JSON")
	all := fs.Bool("all", false, "compact all KIDOCOW3 arenas under KIDO_HOME")
	liveRatio := fs.Int("live-ratio", -1, "compact segments with live byte ratio below PCT (1..95)")
	graceEpochs := fs.Int64("grace-epochs", -1, "override GC quarantine grace period in epochs (>= 0)")
	dedup := fs.Bool("dedup", false, "enable offline content deduplication during compaction (standard isolation only)")
	diskConf := fs.String("disk-conf", "", "path to a kido-disk.conf configuration file")
	var diskOpts ctrList
	fs.Var(&diskOpts, "disk-opt", "repeatable KEY=VAL override for KIDOCOW3 compaction settings")
	if err := fs.Parse(ctrInterspersed(fs, args)); err != nil {
		return 125
	}
	var ratioPtr *uint8
	if *liveRatio != -1 {
		if *liveRatio < 1 || *liveRatio > 95 {
			return ctrFail(fmt.Errorf("invalid --live-ratio %d (must be between 1 and 95)", *liveRatio))
		}
		v := uint8(*liveRatio)
		ratioPtr = &v
	}
	var gracePtr *uint64
	if *graceEpochs >= 0 {
		v := uint64(*graceEpochs)
		gracePtr = &v
	} else if *graceEpochs != -1 {
		return ctrFail(fmt.Errorf("invalid --grace-epochs %d (must be >= 0)", *graceEpochs))
	}
	confPath := *diskConf
	if confPath != "" {
		var err error
		confPath, err = filepath.Abs(confPath)
		if err != nil {
			return ctrFail(err)
		}
	}
	rt, err := ctrOpen()
	if err != nil {
		return ctrFail(err)
	}
	targets, err := resolveDiskTargets(rt, fs.Args(), *all)
	if err != nil {
		return ctrFail(err)
	}
	opCtx, cancel := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGHUP)
	defer cancel()

	results := make([]*runtime.Cow3CompactResult, 0, len(targets))
	code := 0
	for _, t := range targets {
		res, cerr := rt.Cow3CompactTarget(opCtx, t, ratioPtr, gracePtr, *dedup, confPath, []string(diskOpts))
		if cerr != nil {
			code = ctrFail(cerr)
			continue
		}
		results = append(results, res)
	}
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(results)
		return code
	}
	if len(results) == 0 {
		return code
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ARENA\tLIVE SNAPS\tCOMPACTED\tQUARANTINED\tUNLINKED\tRECLAIMED\tSEG BEFORE\tSEG AFTER\tMANIFEST")
	for _, r := range results {
		fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%d\t%s\t%s\t%s\t%s->%s\n",
			r.ArenaID, r.LiveSnaps, r.SegmentsCompacted, r.DeadSegmentsQuarantined,
			r.SegmentsUnlinked, ctrSize(int64(r.BytesReclaimed)),
			ctrSize(int64(r.SegmentBytesBefore)), ctrSize(int64(r.SegmentBytesAfter)),
			ctrSize(int64(r.ManifestBytesBefore)), ctrSize(int64(r.ManifestBytesAfter)))
	}
	_ = tw.Flush()
	return code
}
