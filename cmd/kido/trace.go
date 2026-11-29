package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
)

const (
	defaultGPUTraceFile = "kido-gpu-trace.json"
	defaultTraceTop     = 20
	perfettoUIURL       = "https://ui.perfetto.dev"
)

func init() {
	register("trace", "Trace GPU execution or summarize a GPU trace", ctrTrace)
}

func ctrTrace(ctx context.Context, args []string) int {
	if len(args) > 0 && args[0] == "summary" {
		return ctrTraceSummary(ctx, args[1:])
	}
	return ctrTraceRun(ctx, args)
}

type traceRunConfig struct {
	gpu        bool
	output     string
	summary    bool
	top        int
	jsonOutput bool

	interactive  bool
	tty          bool
	autoRemove   bool
	name         string
	entrypoint   ctrOptString
	env          ctrList
	envFiles     ctrList
	ports        ctrList
	workdir      string
	user         string
	cpus         int
	network      string
	memory       string
	gpuMemory    string
	gpuWorker    string
	gpuMode      string
	gpuMinMetal  string
	gpuMaxMetal  string
	gpuMinFamily string
	gpuMaxFamily string
	pull         string
	mounts       *ctrMounts
}

func buildTraceRunArgs(cfg *traceRunConfig, tracePath string, posArgs []string) []string {
	var out []string
	if cfg.interactive {
		out = append(out, "-i")
	}
	if cfg.tty {
		out = append(out, "-t")
	}
	if cfg.autoRemove {
		out = append(out, "--rm")
	}
	if cfg.name != "" {
		out = append(out, "--name", cfg.name)
	}
	if cfg.entrypoint.set {
		out = append(out, "--entrypoint", cfg.entrypoint.value)
	}
	for _, e := range cfg.env {
		out = append(out, "-e", e)
	}
	for _, ef := range cfg.envFiles {
		out = append(out, "--env-file", ef)
	}
	for _, p := range cfg.ports {
		out = append(out, "-p", p)
	}
	if cfg.workdir != "" {
		out = append(out, "-w", cfg.workdir)
	}
	if cfg.user != "" {
		out = append(out, "-u", cfg.user)
	}
	if cfg.cpus != 0 {
		out = append(out, "--cpus", strconv.Itoa(cfg.cpus))
	}
	if cfg.network != "" {
		out = append(out, "--network", cfg.network)
	}
	if cfg.memory != "" {
		out = append(out, "--memory", cfg.memory)
	}
	out = append(out, "--gpu", "--gpu-trace", tracePath)
	if cfg.gpuMemory != "" {
		out = append(out, "--gpu-memory", cfg.gpuMemory)
	}
	if cfg.gpuWorker != "" {
		out = append(out, "--gpu-worker", cfg.gpuWorker)
	}
	if cfg.gpuMode != "" {
		out = append(out, "--gpu-mode", cfg.gpuMode)
	}
	if cfg.gpuMinMetal != "" {
		out = append(out, "--gpu-min-metal", cfg.gpuMinMetal)
	}
	if cfg.gpuMaxMetal != "" {
		out = append(out, "--gpu-max-metal", cfg.gpuMaxMetal)
	}
	if cfg.gpuMinFamily != "" {
		out = append(out, "--gpu-min-family", cfg.gpuMinFamily)
	}
	if cfg.gpuMaxFamily != "" {
		out = append(out, "--gpu-max-family", cfg.gpuMaxFamily)
	}
	if cfg.pull != "" && cfg.pull != "missing" {
		out = append(out, "--pull", cfg.pull)
	}
	if cfg.mounts != nil {
		for _, v := range cfg.mounts.vols {
			out = append(out, "-v", v)
		}
		for _, m := range cfg.mounts.mounts {
			out = append(out, "--mount", m)
		}
		if cfg.mounts.copyDirs {
			out = append(out, "--copy-mounts")
		}
	}
	return append(out, posArgs...)
}

func ctrTraceRun(ctx context.Context, args []string) int {
	fs := ctrFlags("trace", "--gpu [OPTIONS] IMAGE [COMMAND] [ARG...]\n\n"+
		"Subcommands:\n"+
		"  kido trace --gpu [-o FILE] [--summary] [--top N] IMAGE [COMMAND] [ARG...]\n"+
		"  kido trace summary [--top N] [--json] TRACE_FILE")

	cfg := &traceRunConfig{}
	fs.BoolVar(&cfg.gpu, "gpu", false, "trace Metal GPU execution into a Perfetto/Chrome Trace JSON file")
	fs.StringVar(&cfg.output, "o", defaultGPUTraceFile, "write GPU trace JSON to FILE")
	fs.StringVar(&cfg.output, "output", defaultGPUTraceFile, "write GPU trace JSON to FILE")
	fs.BoolVar(&cfg.summary, "summary", true, "print a GPU kernel timing summary after exit")
	fs.IntVar(&cfg.top, "top", defaultTraceTop, "maximum number of kernels to show in the summary (0 for all)")
	fs.BoolVar(&cfg.jsonOutput, "json", false, "print the post-run summary in JSON format")

	fs.BoolVar(&cfg.interactive, "i", false, "keep stdin open")
	fs.BoolVar(&cfg.interactive, "interactive", false, "keep stdin open")
	fs.BoolVar(&cfg.tty, "t", false, "allocate a pseudo-terminal")
	fs.BoolVar(&cfg.tty, "tty", false, "allocate a pseudo-terminal")
	fs.BoolVar(&cfg.autoRemove, "rm", false, "remove the container when it exits")
	fs.StringVar(&cfg.name, "name", "", "container name")
	fs.Var(&cfg.entrypoint, "entrypoint", "overwrite the image's ENTRYPOINT (and drop its CMD)")
	fs.Var(&cfg.env, "e", "set an environment variable (KEY=VALUE)")
	fs.Var(&cfg.env, "env", "set an environment variable (KEY=VALUE)")
	fs.Var(&cfg.envFiles, "env-file", "read in a file of environment variables")
	fs.Var(&cfg.ports, "p", "publish a port: [IP:]HOST:GUEST[/tcp|udp]")
	fs.Var(&cfg.ports, "publish", "publish a port: [IP:]HOST:GUEST[/tcp|udp]")
	fs.StringVar(&cfg.workdir, "w", "", "working directory inside the container")
	fs.StringVar(&cfg.workdir, "workdir", "", "working directory inside the container")
	fs.StringVar(&cfg.user, "u", "", "user name or uid[:gid]")
	fs.StringVar(&cfg.user, "user", "", "user name or uid[:gid]")
	fs.IntVar(&cfg.cpus, "cpus", 0, "virtual CPUs (default 2)")
	fs.StringVar(&cfg.network, "network", "", "container network name or none")
	fs.StringVar(&cfg.memory, "memory", "", "memory in MB, or with an m/g suffix (default 1024)")
	fs.StringVar(&cfg.memory, "m", "", "memory (same as --memory)")
	fs.StringVar(&cfg.gpuMemory, "gpu-memory", "", "GPU shared memory limit in MB, or with an m/g suffix")
	fs.StringVar(&cfg.gpuWorker, "gpu-worker", "", "path to a Metal GPU worker binary (Linux kvm backend)")
	fs.StringVar(&cfg.gpuMode, "gpu-mode", "", "GPU capability mode: auto, compute, or graphics")
	fs.StringVar(&cfg.gpuMinMetal, "gpu-min-metal", "", "minimum Metal API level: 2, 3, or 4")
	fs.StringVar(&cfg.gpuMaxMetal, "gpu-max-metal", "", "maximum Metal API level cap: 2, 3, or 4")
	fs.StringVar(&cfg.gpuMinFamily, "gpu-min-family", "", "minimum GPU family: apple1..apple10, common1..common3, mac2")
	fs.StringVar(&cfg.gpuMaxFamily, "gpu-max-family", "", "maximum GPU family cap: apple1..apple10, common1..common3, mac2")
	fs.StringVar(&cfg.pull, "pull", "missing", `pull the image before running ("missing" or "never")`)
	cfg.mounts = ctrMountFlags(fs)

	valued := []string{
		"o", "output", "top", "name", "entrypoint", "e", "env", "env-file",
		"p", "publish", "w", "workdir", "u", "user", "cpus", "network",
		"memory", "m", "gpu-memory", "gpu-worker", "gpu-mode", "gpu-min-metal", "gpu-max-metal",
		"gpu-min-family", "gpu-max-family", "pull", "v", "volume", "mount",
	}
	if err := fs.Parse(ctrExpand(args, "it", valued...)); err != nil {
		return 125
	}
	if fs.NArg() < 1 {
		fs.Usage()
		return 125
	}
	if !cfg.gpu {
		return ctrFail(errors.New("specify --gpu to trace GPU execution, or use 'kido trace summary <trace.json>'"))
	}
	if cfg.top < 0 {
		return ctrFail(fmt.Errorf("invalid --top %d (must be >= 0)", cfg.top))
	}
	if cfg.output == "" {
		return ctrFail(errors.New("-o/--output path cannot be empty"))
	}
	outPath, err := filepath.Abs(cfg.output)
	if err != nil {
		return ctrFail(err)
	}

	beforeInfo, hadBeforeErr := os.Stat(outPath)
	hadBefore := hadBeforeErr == nil

	runArgs := buildTraceRunArgs(cfg, outPath, fs.Args())
	code := ctrRun(ctx, runArgs)

	afterInfo, err := os.Stat(outPath)
	if err != nil || afterInfo.Size() == 0 {
		return code
	}
	if hadBefore && code == 125 && afterInfo.ModTime().Equal(beforeInfo.ModTime()) && afterInfo.Size() == beforeInfo.Size() {
		return code
	}

	if cfg.summary {
		summary, serr := analyzeTraceFile(outPath)
		if serr != nil {
			fmt.Fprintf(os.Stderr, "kido: trace summary: %v\n", serr)
		} else {
			fmt.Fprintln(os.Stderr)
			if cfg.jsonOutput {
				writeTraceSummaryJSON(os.Stderr, summary, cfg.top)
			} else {
				writeTraceSummaryText(os.Stderr, summary, cfg.top)
			}
		}
	}
	if !cfg.jsonOutput {
		fmt.Fprintf(os.Stderr, "\nTrace written to %s\nOpen in Perfetto: %s\n", outPath, perfettoUIURL)
	}
	return code
}

func ctrTraceSummary(ctx context.Context, args []string) int {
	fs := ctrFlags("trace summary", "[OPTIONS] TRACE_FILE\n\n"+
		"Summarize GPU command buffers, shader compiles, and top kernels from a kido GPU trace JSON file.")
	top := fs.Int("top", defaultTraceTop, "maximum number of kernels to display (0 for all)")
	jsonOut := fs.Bool("json", false, "output summary as JSON")
	if err := fs.Parse(ctrInterspersed(fs, args)); err != nil {
		return 125
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return 125
	}
	if *top < 0 {
		return ctrFail(fmt.Errorf("invalid --top %d (must be >= 0)", *top))
	}

	target := fs.Arg(0)
	var (
		data []byte
		err  error
	)
	if target == "-" {
		data, err = io.ReadAll(os.Stdin)
	} else {
		data, err = os.ReadFile(target)
	}
	if err != nil {
		return ctrFail(err)
	}
	summary, err := analyzeTraceData(target, data)
	if err != nil {
		return ctrFail(err)
	}
	if *jsonOut {
		if err := writeTraceSummaryJSON(os.Stdout, summary, *top); err != nil {
			return ctrFail(err)
		}
		return 0
	}
	writeTraceSummaryText(os.Stdout, summary, *top)
	return 0
}

type traceDocument struct {
	DisplayTimeUnit string         `json:"displayTimeUnit"`
	OtherData       map[string]any `json:"otherData"`
	TraceEvents     []traceEvent   `json:"traceEvents"`
}

type traceEvent struct {
	Ph   string          `json:"ph"`
	Cat  string          `json:"cat"`
	Name string          `json:"name"`
	PID  int             `json:"pid"`
	TID  uint64          `json:"tid"`
	TS   float64         `json:"ts"`
	Dur  float64         `json:"dur"`
	Args json.RawMessage `json:"args"`
}

type traceEventArgs struct {
	Name            string `json:"name"`
	DispatchCount   int    `json:"dispatch_count"`
	BlitCount       int    `json:"blit_count"`
	RenderPassCount int    `json:"render_pass_count"`
	DrawCount       int    `json:"draw_count"`
	Status          string `json:"status"`
	TimingSource    string `json:"timing_source"`
}

type traceKernelStats struct {
	Name    string  `json:"name"`
	Count   int     `json:"count"`
	TotalUs float64 `json:"total_us"`
	AvgUs   float64 `json:"avg_us"`
	MinUs   float64 `json:"min_us"`
	MaxUs   float64 `json:"max_us"`
	GPUPct  float64 `json:"gpu_pct"`
}

type traceSummary struct {
	File              string             `json:"file"`
	Device            string             `json:"device"`
	Truncated         bool               `json:"truncated,omitempty"`
	CommandBuffers    int                `json:"command_buffers"`
	HardwareTimed     int                `json:"hardware_timed"`
	HostFallback      int                `json:"host_fallback"`
	Errors            int                `json:"errors"`
	Dispatches        int                `json:"dispatches"`
	Blits             int                `json:"blits"`
	RenderPasses      int                `json:"render_passes,omitempty"`
	Draws             int                `json:"draws,omitempty"`
	GPUActiveUs       float64            `json:"gpu_active_us"`
	HostWallUs        float64            `json:"host_wall_us"`
	GPUUtilizationPct float64            `json:"gpu_utilization_pct"`
	CompileCount      int                `json:"compile_count"`
	CompileTotalUs    float64            `json:"compile_total_us"`
	Kernels           []traceKernelStats `json:"kernels"`
}

func parseTraceData(data []byte) (*traceDocument, bool, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, false, errors.New("trace file is empty")
	}

	// Complete JSON array format: [ { ... }, ... ]
	if trimmed[0] == '[' {
		var events []traceEvent
		if err := json.Unmarshal(trimmed, &events); err == nil {
			return &traceDocument{TraceEvents: events}, false, nil
		}
		events, err := recoverTraceEventArray(trimmed)
		if err != nil {
			return nil, false, err
		}
		return &traceDocument{TraceEvents: events}, true, nil
	}

	if trimmed[0] != '{' {
		return nil, false, errors.New("invalid trace JSON: expected object or array")
	}

	// Fast path: complete Perfetto / Chrome Trace JSON object.
	var rawObj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawObj); err == nil {
		rawEvents, hasEvents := rawObj["traceEvents"]
		if !hasEvents {
			return nil, false, errors.New("invalid trace JSON: missing traceEvents array")
		}
		var doc traceDocument
		if rawOther, ok := rawObj["otherData"]; ok {
			_ = json.Unmarshal(rawOther, &doc.OtherData)
		}
		if rawUnit, ok := rawObj["displayTimeUnit"]; ok {
			_ = json.Unmarshal(rawUnit, &doc.DisplayTimeUnit)
		}
		if err := json.Unmarshal(rawEvents, &doc.TraceEvents); err != nil {
			return nil, false, fmt.Errorf("invalid traceEvents array: %w", err)
		}
		return &doc, false, nil
	}

	// Recovery path: truncated JSON stream (e.g. VM killed mid-run).
	keyIdx := bytes.Index(trimmed, []byte(`"traceEvents"`))
	if keyIdx < 0 {
		return nil, false, errors.New("invalid or truncated trace JSON: missing traceEvents array")
	}
	doc := &traceDocument{}
	if odIdx := bytes.Index(trimmed[:keyIdx], []byte(`"otherData"`)); odIdx >= 0 {
		afterOD := trimmed[odIdx+len(`"otherData"`) : keyIdx]
		if colon := bytes.IndexByte(afterOD, ':'); colon >= 0 {
			dec := json.NewDecoder(bytes.NewReader(afterOD[colon+1:]))
			var od map[string]any
			if err := dec.Decode(&od); err == nil {
				doc.OtherData = od
			}
		}
	}
	afterKey := trimmed[keyIdx+len(`"traceEvents"`):]
	arrIdx := bytes.IndexByte(afterKey, '[')
	if arrIdx < 0 {
		return nil, false, errors.New("truncated trace JSON: missing traceEvents opening bracket")
	}
	events, err := recoverTraceEventArray(afterKey[arrIdx:])
	if err != nil {
		return nil, false, err
	}
	doc.TraceEvents = events
	return doc, true, nil
}

func recoverTraceEventArray(arrBytes []byte) ([]traceEvent, error) {
	dec := json.NewDecoder(bytes.NewReader(arrBytes))
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("invalid traceEvents array: %w", err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '[' {
		return nil, errors.New("invalid traceEvents array: expected '['")
	}
	var events []traceEvent
	for dec.More() {
		var ev traceEvent
		if err := dec.Decode(&ev); err != nil {
			break
		}
		events = append(events, ev)
	}
	return events, nil
}

func analyzeTraceFile(path string) (*traceSummary, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return analyzeTraceData(path, data)
}

func analyzeTraceData(source string, data []byte) (*traceSummary, error) {
	doc, truncated, err := parseTraceData(data)
	if err != nil {
		return nil, err
	}

	sum := &traceSummary{
		File:      source,
		Truncated: truncated,
	}
	if dev, ok := doc.OtherData["device"].(string); ok && dev != "" {
		sum.Device = dev
	}

	type kAgg struct {
		count int
		total float64
		min   float64
		max   float64
	}
	kernels := map[string]*kAgg{}

	minStart := math.Inf(1)
	maxEnd := math.Inf(-1)

	for _, ev := range doc.TraceEvents {
		var a traceEventArgs
		if len(ev.Args) > 0 {
			_ = json.Unmarshal(ev.Args, &a)
		}

		if ev.Ph == "M" && ev.PID == 1 && ev.Name == "process_name" && sum.Device == "" {
			const prefix = "GPU Execution ("
			if strings.HasPrefix(a.Name, prefix) && strings.HasSuffix(a.Name, ")") {
				sum.Device = a.Name[len(prefix) : len(a.Name)-1]
			} else if a.Name != "" {
				sum.Device = a.Name
			}
			continue
		}

		if ev.Ph != "X" {
			continue
		}
		dur := ev.Dur
		if dur < 0 || math.IsNaN(dur) || math.IsInf(dur, 0) {
			dur = 0
		}
		ts := ev.TS
		if !math.IsNaN(ts) && !math.IsInf(ts, 0) {
			if ts < minStart {
				minStart = ts
			}
			if ts+dur > maxEnd {
				maxEnd = ts + dur
			}
		}

		switch ev.Cat {
		case "gpu.compute", "gpu.render":
			sum.CommandBuffers++
			sum.GPUActiveUs += dur
			sum.Dispatches += a.DispatchCount
			sum.Blits += a.BlitCount
			sum.RenderPasses += a.RenderPassCount
			sum.Draws += a.DrawCount
			switch a.TimingSource {
			case "hardware":
				sum.HardwareTimed++
			case "host_fallback":
				sum.HostFallback++
			}
			if a.Status == "error" {
				sum.Errors++
			}
			name := ev.Name
			if name == "" {
				name = "unknown"
			}
			k := kernels[name]
			if k == nil {
				k = &kAgg{min: dur, max: dur}
				kernels[name] = k
			}
			k.count++
			k.total += dur
			if dur < k.min {
				k.min = dur
			}
			if dur > k.max {
				k.max = dur
			}
		case "gpu.compile":
			sum.CompileCount++
			sum.CompileTotalUs += dur
		}
	}

	if sum.Device == "" {
		sum.Device = "unknown"
	}
	if !math.IsInf(minStart, 1) && !math.IsInf(maxEnd, -1) && maxEnd >= minStart {
		sum.HostWallUs = maxEnd - minStart
	}
	if sum.HostWallUs > 0 {
		sum.GPUUtilizationPct = 100.0 * sum.GPUActiveUs / sum.HostWallUs
		if sum.GPUUtilizationPct > 100.0 {
			sum.GPUUtilizationPct = 100.0
		}
	}

	sum.Kernels = make([]traceKernelStats, 0, len(kernels))
	for name, k := range kernels {
		pct := 0.0
		if sum.GPUActiveUs > 0 {
			pct = 100.0 * k.total / sum.GPUActiveUs
		}
		sum.Kernels = append(sum.Kernels, traceKernelStats{
			Name:    name,
			Count:   k.count,
			TotalUs: k.total,
			AvgUs:   k.total / float64(k.count),
			MinUs:   k.min,
			MaxUs:   k.max,
			GPUPct:  pct,
		})
	}
	sort.Slice(sum.Kernels, func(i, j int) bool {
		if sum.Kernels[i].TotalUs != sum.Kernels[j].TotalUs {
			return sum.Kernels[i].TotalUs > sum.Kernels[j].TotalUs
		}
		if sum.Kernels[i].Count != sum.Kernels[j].Count {
			return sum.Kernels[i].Count > sum.Kernels[j].Count
		}
		return sum.Kernels[i].Name < sum.Kernels[j].Name
	})

	return sum, nil
}

func limitKernels(kernels []traceKernelStats, top int) []traceKernelStats {
	if top > 0 && len(kernels) > top {
		return kernels[:top]
	}
	return kernels
}

func writeTraceSummaryJSON(w io.Writer, s *traceSummary, top int) error {
	out := *s
	out.Kernels = limitKernels(s.Kernels, top)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(&out)
}

func writeTraceSummaryText(w io.Writer, s *traceSummary, top int) {
	fmt.Fprintf(w, "GPU Trace Summary: %s\n", s.File)
	if s.Truncated {
		fmt.Fprintln(w, "  Note:             trace file was truncated, showing recovered events")
	}
	fmt.Fprintf(w, "  Device:           %s\n", s.Device)
	cbDetail := fmt.Sprintf("%d hardware-timed, %d host-fallback", s.HardwareTimed, s.HostFallback)
	if s.Dispatches > 0 || s.Blits > 0 {
		cbDetail += fmt.Sprintf(", %d dispatches, %d blits", s.Dispatches, s.Blits)
	}
	if s.RenderPasses > 0 || s.Draws > 0 {
		cbDetail += fmt.Sprintf(", %d render passes, %d draws", s.RenderPasses, s.Draws)
	}
	if s.Errors > 0 {
		cbDetail += fmt.Sprintf(", %d errors", s.Errors)
	}
	fmt.Fprintf(w, "  Command buffers:  %d (%s)\n", s.CommandBuffers, cbDetail)
	fmt.Fprintf(w, "  GPU active time:  %.3f ms\n", s.GPUActiveUs/1000.0)
	if s.HostWallUs > 0 {
		fmt.Fprintf(w, "  Host wall span:   %.3f ms (%.1f%% GPU utilization)\n", s.HostWallUs/1000.0, s.GPUUtilizationPct)
	} else {
		fmt.Fprintln(w, "  Host wall span:   0.000 ms")
	}
	fmt.Fprintf(w, "  Shader compiles:  %d (%.3f ms)\n", s.CompileCount, s.CompileTotalUs/1000.0)

	shown := limitKernels(s.Kernels, top)
	if len(shown) == 0 {
		fmt.Fprintln(w, "\nNo GPU compute command buffers recorded.")
		return
	}

	fmt.Fprintln(w, "\nTop Kernels (by GPU time):")
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "  KERNEL\tCOUNT\tTOTAL (ms)\tAVG (us)\tMIN (us)\tMAX (us)\tGPU %")
	for _, k := range shown {
		fmt.Fprintf(tw, "  %s\t%d\t%.3f\t%.2f\t%.2f\t%.2f\t%.1f%%\n",
			k.Name, k.Count, k.TotalUs/1000.0, k.AvgUs, k.MinUs, k.MaxUs, k.GPUPct)
	}
	tw.Flush()
	if top > 0 && len(s.Kernels) > top {
		fmt.Fprintf(w, "  ... (%d more kernels omitted; pass --top 0 to show all)\n", len(s.Kernels)-top)
	}
}
