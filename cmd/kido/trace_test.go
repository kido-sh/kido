package main

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const sampleGPUTraceJSON = `{"displayTimeUnit":"ms","otherData":{"tracer":"kido-gpu-trace","version":1,"device":"Kido Virtual GPU"},"traceEvents":[
{"ph":"M","pid":1,"tid":0,"name":"process_name","args":{"name":"GPU Execution (Kido Virtual GPU)"}},
{"ph":"M","pid":1,"tid":0,"name":"process_sort_index","args":{"sort_index":1}},
{"ph":"M","pid":2,"tid":0,"name":"process_name","args":{"name":"Host Metal Bridge"}},
{"ph":"M","pid":2,"tid":0,"name":"process_sort_index","args":{"sort_index":2}},
{"ph":"M","pid":2,"tid":0,"name":"thread_name","args":{"name":"Shader Compiler"}},
{"ph":"X","cat":"gpu.compile","pid":2,"tid":0,"name":"compile_library_source","ts":0.000,"dur":2500.000,"args":{"op":"CREATE_LIBRARY_SOURCE","client_id":1,"handle":1,"bytes":1024,"status":"ok"}},
{"ph":"X","cat":"gpu.compile","pid":2,"tid":0,"name":"compile_pipeline:kernel_soft_max_f32_4","ts":2600.000,"dur":1500.000,"args":{"op":"CREATE_COMPUTE_PIPELINE","client_id":1,"handle":2,"function_id":1,"kernel":"kernel_soft_max_f32_4","status":"ok"}},
{"ph":"M","pid":1,"tid":3,"name":"thread_name","args":{"name":"Queue 3"}},
{"ph":"M","pid":2,"tid":3,"name":"thread_name","args":{"name":"Queue 3"}},
{"ph":"X","cat":"gpu.host","pid":2,"tid":3,"name":"kernel_soft_max_f32_4","ts":5000.000,"dur":400.000,"args":{"cb_seq":1,"queue_id":3,"client_id":1,"dispatch_count":1,"blit_count":0,"status":"ok","timing_source":"hardware","gpu_dur_us":250.000,"host_dur_us":400.000}},
{"ph":"s","cat":"gpu.flow","name":"submit","id":1,"pid":2,"tid":3,"ts":5000.000},
{"ph":"X","cat":"gpu.compute","pid":1,"tid":3,"name":"kernel_soft_max_f32_4","ts":5100.000,"dur":250.000,"args":{"cb_seq":1,"queue_id":3,"client_id":1,"dispatch_count":1,"blit_count":0,"dispatches":[{"kernel":"kernel_soft_max_f32_4","mode":"threadgroups","grid":[64,1,1],"threadgroup":[32,1,1],"tg_mem_bytes":1024}],"status":"ok","timing_source":"hardware","gpu_dur_us":250.000,"host_dur_us":400.000}},
{"ph":"f","bp":"e","cat":"gpu.flow","name":"submit","id":1,"pid":1,"tid":3,"ts":5100.000},
{"ph":"X","cat":"gpu.compute","pid":1,"tid":3,"name":"kernel_soft_max_f32_4","ts":6000.000,"dur":350.000,"args":{"cb_seq":2,"queue_id":3,"client_id":1,"dispatch_count":1,"blit_count":0,"dispatches":[{"kernel":"kernel_soft_max_f32_4","mode":"threadgroups","grid":[64,1,1],"threadgroup":[32,1,1],"tg_mem_bytes":1024}],"status":"ok","timing_source":"hardware","gpu_dur_us":350.000,"host_dur_us":500.000}},
{"ph":"X","cat":"gpu.compute","pid":1,"tid":3,"name":"kernel_matmul_q4 (+2 dispatches)","ts":7000.000,"dur":1200.000,"args":{"cb_seq":3,"queue_id":3,"client_id":1,"dispatch_count":3,"blit_count":0,"status":"ok","timing_source":"hardware","gpu_dur_us":1200.000,"host_dur_us":1500.000}},
{"ph":"X","cat":"gpu.compute","pid":1,"tid":3,"name":"blit","ts":9000.000,"dur":200.000,"args":{"cb_seq":4,"queue_id":3,"client_id":1,"dispatch_count":0,"blit_count":2,"status":"error","timing_source":"host_fallback","gpu_dur_us":200.000,"host_dur_us":200.000}}
]}
`

func approxEqual(a, b, tol float64) bool {
	return math.Abs(a-b) <= tol
}

func TestAnalyzeTraceDataComplete(t *testing.T) {
	sum, err := analyzeTraceData("sample.json", []byte(sampleGPUTraceJSON))
	if err != nil {
		t.Fatalf("analyzeTraceData failed: %v", err)
	}
	if sum.Truncated {
		t.Fatal("expected complete trace to have Truncated=false")
	}
	if sum.Device != "Kido Virtual GPU" {
		t.Fatalf("device = %q, want Kido Virtual GPU", sum.Device)
	}
	if sum.CommandBuffers != 4 || sum.HardwareTimed != 3 || sum.HostFallback != 1 || sum.Errors != 1 {
		t.Fatalf("unexpected counts: %+v", sum)
	}
	if sum.Dispatches != 5 || sum.Blits != 2 {
		t.Fatalf("dispatches=%d blits=%d, want 5 and 2", sum.Dispatches, sum.Blits)
	}
	if !approxEqual(sum.GPUActiveUs, 2000.0, 0.01) {
		t.Fatalf("GPUActiveUs = %.3f, want 2000.0", sum.GPUActiveUs)
	}
	if !approxEqual(sum.HostWallUs, 9200.0, 0.01) {
		t.Fatalf("HostWallUs = %.3f, want 9200.0", sum.HostWallUs)
	}
	if sum.CompileCount != 2 || !approxEqual(sum.CompileTotalUs, 4000.0, 0.01) {
		t.Fatalf("compile count=%d total=%.3f, want 2 and 4000.0", sum.CompileCount, sum.CompileTotalUs)
	}
	if len(sum.Kernels) != 3 {
		t.Fatalf("len(Kernels) = %d, want 3", len(sum.Kernels))
	}
	// Ranked descending by total GPU time: kernel_matmul_q4 (1200us), kernel_soft_max_f32_4 (600us), blit (200us).
	if sum.Kernels[0].Name != "kernel_matmul_q4 (+2 dispatches)" || !approxEqual(sum.Kernels[0].GPUPct, 60.0, 0.01) {
		t.Fatalf("kernel[0] = %+v", sum.Kernels[0])
	}
	k1 := sum.Kernels[1]
	if k1.Name != "kernel_soft_max_f32_4" || k1.Count != 2 || !approxEqual(k1.AvgUs, 300.0, 0.01) ||
		!approxEqual(k1.MinUs, 250.0, 0.01) || !approxEqual(k1.MaxUs, 350.0, 0.01) || !approxEqual(k1.GPUPct, 30.0, 0.01) {
		t.Fatalf("kernel[1] = %+v", k1)
	}
	if sum.Kernels[2].Name != "blit" || !approxEqual(sum.Kernels[2].GPUPct, 10.0, 0.01) {
		t.Fatalf("kernel[2] = %+v", sum.Kernels[2])
	}

	var textBuf bytes.Buffer
	writeTraceSummaryText(&textBuf, sum, 2)
	text := textBuf.String()
	for _, want := range []string{
		"GPU Trace Summary: sample.json",
		"Kido Virtual GPU",
		"4 (3 hardware-timed, 1 host-fallback, 5 dispatches, 2 blits, 1 errors)",
		"2.000 ms",
		"kernel_matmul_q4 (+2 dispatches)",
		"kernel_soft_max_f32_4",
		"1 more kernels omitted",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("summary text missing %q:\n%s", want, text)
		}
	}

	var jsonBuf bytes.Buffer
	if err := writeTraceSummaryJSON(&jsonBuf, sum, 1); err != nil {
		t.Fatalf("writeTraceSummaryJSON: %v", err)
	}
	var decoded traceSummary
	if err := json.Unmarshal(jsonBuf.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid summary JSON: %v", err)
	}
	if len(decoded.Kernels) != 1 || decoded.Kernels[0].Name != "kernel_matmul_q4 (+2 dispatches)" {
		t.Fatalf("JSON top=1 mismatch: %+v", decoded.Kernels)
	}
}

func TestAnalyzeTraceDataTruncatedRecovery(t *testing.T) {
	// Cut the sample trace right in the middle of the last event to simulate SIGKILL.
	cut := strings.Index(sampleGPUTraceJSON, `"name":"blit"`)
	if cut < 0 {
		t.Fatal("failed to locate cut point")
	}
	truncated := sampleGPUTraceJSON[:cut+10]

	sum, err := analyzeTraceData("killed.json", []byte(truncated))
	if err != nil {
		t.Fatalf("truncated recovery failed: %v", err)
	}
	if !sum.Truncated {
		t.Fatal("expected Truncated=true")
	}
	if sum.Device != "Kido Virtual GPU" {
		t.Fatalf("device = %q, want Kido Virtual GPU", sum.Device)
	}
	if sum.CommandBuffers != 3 {
		t.Fatalf("recovered command buffers = %d, want 3", sum.CommandBuffers)
	}
	if !approxEqual(sum.GPUActiveUs, 1800.0, 0.01) {
		t.Fatalf("recovered GPUActiveUs = %.3f, want 1800.0", sum.GPUActiveUs)
	}

	var textBuf bytes.Buffer
	writeTraceSummaryText(&textBuf, sum, 10)
	if !strings.Contains(textBuf.String(), "truncated") {
		t.Fatalf("expected truncated note in text output:\n%s", textBuf.String())
	}
}

func TestAnalyzeTraceDataFallbackAndErrors(t *testing.T) {
	// Raw array format with device derived from process_name metadata.
	rawArray := `[
{"ph":"M","pid":1,"tid":0,"name":"process_name","args":{"name":"GPU Execution (Mali-G610)"}},
{"ph":"X","cat":"gpu.compute","pid":1,"tid":1,"name":"vec_add","ts":10.0,"dur":42.5,"args":{"dispatch_count":1,"status":"ok","timing_source":"hardware"}}
]`
	sum, err := analyzeTraceData("raw.json", []byte(rawArray))
	if err != nil {
		t.Fatalf("raw array failed: %v", err)
	}
	if sum.Device != "Mali-G610" || sum.CommandBuffers != 1 || !approxEqual(sum.GPUActiveUs, 42.5, 0.01) {
		t.Fatalf("unexpected raw array summary: %+v", sum)
	}

	// Empty / invalid inputs must fail cleanly.
	for _, bad := range []string{"", "not json", `{"unrelated": true}`, `{"broken": 1`} {
		if _, err := analyzeTraceData("bad.json", []byte(bad)); err == nil {
			t.Errorf("expected error for invalid trace input %q", bad)
		}
	}
}

func TestBuildTraceRunArgs(t *testing.T) {
	cfg := &traceRunConfig{
		gpu:         true,
		interactive: true,
		tty:         true,
		autoRemove:  true,
		name:        "bench1",
		entrypoint:  ctrOptString{value: "/bin/sh", set: true},
		env:         ctrList{"FOO=bar"},
		workdir:     "/work",
		cpus:        4,
		memory:      "2g",
		gpuMemory:   "1g",
		gpuWorker:   "/opt/worker",
		pull:        "never",
		mounts:      &ctrMounts{vols: ctrList{"/host:/guest:ro"}, copyDirs: true},
	}
	got := buildTraceRunArgs(cfg, "/tmp/out.json", []string{"darwin", "-c", "echo hi"})
	wantSeq := []string{
		"-i", "-t", "--rm",
		"--name", "bench1",
		"--entrypoint", "/bin/sh",
		"-e", "FOO=bar",
		"-w", "/work",
		"--cpus", "4",
		"--memory", "2g",
		"--gpu", "--gpu-trace", "/tmp/out.json",
		"--gpu-memory", "1g",
		"--gpu-worker", "/opt/worker",
		"--pull", "never",
		"-v", "/host:/guest:ro",
		"--copy-mounts",
		"darwin", "-c", "echo hi",
	}
	if !slices.Equal(got, wantSeq) {
		t.Fatalf("buildTraceRunArgs mismatch:\ngot:  %v\nwant: %v", got, wantSeq)
	}
}

func TestTraceCLISubcommandAndFlags(t *testing.T) {
	// Missing --gpu on trace run returns 125.
	if code := ctrTrace(context.Background(), []string{"darwin", "echo", "hi"}); code != 125 {
		t.Fatalf("ctrTrace without --gpu returned %d, want 125", code)
	}

	// `kido trace summary` works end-to-end on a real file (with interspersed flags).
	dir := t.TempDir()
	path := filepath.Join(dir, "trace.json")
	if err := os.WriteFile(path, []byte(sampleGPUTraceJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := ctrTrace(context.Background(), []string{"summary", path, "--top", "2", "--json"}); code != 0 {
		t.Fatalf("ctrTrace summary returned %d, want 0", code)
	}
	if code := ctrTrace(context.Background(), []string{"summary", "--top", "-1", path}); code != 125 {
		t.Fatalf("ctrTrace summary negative --top returned %d, want 125", code)
	}

	// Introspection for shell completions sees trace flags.
	opts := ctrCommandFlags(ctrTrace, nil)
	found := map[string]bool{}
	for _, o := range opts {
		for _, n := range o.Names() {
			found[n] = true
		}
	}
	for _, want := range []string{"--gpu", "-o", "--output", "--summary", "--top", "--json", "--rm", "--gpu-memory"} {
		if !found[want] {
			t.Errorf("ctrCommandFlags(ctrTrace) missing %s", want)
		}
	}
}
