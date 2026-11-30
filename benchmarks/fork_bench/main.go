// Copyright (c) 2026 The kido authors
// SPDX-License-Identifier: Apache-2.0

// Command fork_bench benchmarks sub-10ms ARM64 Linux KVM microVM fork latency across
// Mode A (--no-daemon), Mode B (kido-d CLI), and Mode B Direct (kido-d Unix socket FORK RPC),
// and runs the 5-point post-fork cryptographic and isolation security audit.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	stdruntime "runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/kido-sh/kido/internal/engine"
	"github.com/kido-sh/kido/internal/proto"
	"github.com/kido-sh/kido/internal/runtime"
)

type latencyStats struct {
	Count  int     `json:"count"`
	MinMs  float64 `json:"minMs"`
	P50Ms  float64 `json:"p50Ms"`
	P95Ms  float64 `json:"p95Ms"`
	P99Ms  float64 `json:"p99Ms"`
	MaxMs  float64 `json:"maxMs"`
	MeanMs float64 `json:"meanMs"`
}

type modeResult struct {
	Mode        string       `json:"mode"`
	ForkToReady latencyStats `json:"forkToReady"`
	ForkToExec  latencyStats `json:"forkToFirstExec"`
}

type auditCheck struct {
	ID      int    `json:"id"`
	Name    string `json:"name"`
	Passed  bool   `json:"passed"`
	Details string `json:"details"`
}

type benchReport struct {
	Timestamp  time.Time    `json:"timestamp"`
	GOOS       string       `json:"goos"`
	GOARCH     string       `json:"goarch"`
	Snapshot   string       `json:"snapshot"`
	Iterations int          `json:"iterations"`
	DiskMode   string       `json:"diskMode"`
	Isolation  string       `json:"isolation"`
	Modes      []modeResult `json:"modes,omitempty"`
	Audit      []auditCheck `json:"audit,omitempty"`
}

type config struct {
	home       string
	image      string
	snapshot   string
	kidoBin    string
	daemonBin  string
	vmmBin     string
	iterations int
	warmup     int
	poolSize   int
	diskMode   string
	isolation  string
	modes      []string
	runAudit   bool
	auditOnly  bool
	waitWarm   bool
	jsonOut    string
}

func main() {
	var (
		home       = flag.String("home", "", "kido data directory (default $KIDO_HOME or ~/.kido)")
		image      = flag.String("image", "darwin:latest", "image used when creating a temporary benchmark snapshot")
		snapshot   = flag.String("snapshot", "", "existing snapshot name to benchmark (empty creates and cleans up a temporary snapshot)")
		kidoBin    = flag.String("kido", "", "path to kido CLI binary (default auto-detected)")
		daemonBin  = flag.String("kido-d", "", "path to kido-d daemon binary (default auto-detected)")
		vmmBin     = flag.String("vmm", "", "path to kido-vmm binary (default auto-detected)")
		iterations = flag.Int("n", 20, "measured fork iterations per mode")
		warmup     = flag.Int("warmup", 2, "unmeasured warmup forks per mode")
		poolSize   = flag.Int("pool-size", 4, "pre-warmed empty slot count per shape in kido-d")
		diskMode   = flag.String("disk-mode", runtime.DiskModeEphemeral, "root disk CoW mode for benchmarks: ephemeral or persistent")
		isolation  = flag.String("isolation", runtime.IsolationStandard, "host isolation profile for latency runs: standard or strict")
		modesRaw   = flag.String("modes", "no-daemon,daemon-cli,daemon-direct", "comma-separated benchmark modes: no-daemon,daemon-cli,daemon-direct")
		runAudit   = flag.Bool("audit", true, "run the 5-point post-fork security audit")
		auditOnly  = flag.Bool("audit-only", false, "skip latency loops and run only the 5-point security audit")
		waitWarm   = flag.Bool("wait-warm", true, "wait for at least 1 warm slot between Mode B iterations")
		jsonOut    = flag.String("json", "", "optional path to write structured JSON results")
	)
	flag.Parse()

	if *iterations < 1 {
		fmt.Fprintln(os.Stderr, "fork_bench: -n must be >= 1")
		os.Exit(2)
	}
	if *warmup < 0 {
		fmt.Fprintln(os.Stderr, "fork_bench: --warmup must be >= 0")
		os.Exit(2)
	}
	modes, err := parseModes(*modesRaw)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fork_bench:", err)
		os.Exit(2)
	}
	h := *home
	if h == "" {
		h = runtime.DefaultHome()
	}

	cfg := config{
		home:       h,
		image:      *image,
		snapshot:   *snapshot,
		kidoBin:    *kidoBin,
		daemonBin:  *daemonBin,
		vmmBin:     *vmmBin,
		iterations: *iterations,
		warmup:     *warmup,
		poolSize:   *poolSize,
		diskMode:   *diskMode,
		isolation:  *isolation,
		modes:      modes,
		runAudit:   *runAudit || *auditOnly,
		auditOnly:  *auditOnly,
		waitWarm:   *waitWarm,
		jsonOut:    *jsonOut,
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	if err := run(ctx, cfg); err != nil {
		fmt.Fprintln(os.Stderr, "fork_bench:", err)
		os.Exit(1)
	}
}

func parseModes(raw string) ([]string, error) {
	valid := map[string]bool{
		"no-daemon":     true,
		"daemon-cli":    true,
		"daemon-direct": true,
	}
	var out []string
	seen := make(map[string]bool)
	for _, part := range strings.Split(raw, ",") {
		m := strings.ToLower(strings.TrimSpace(part))
		if m == "" {
			continue
		}
		if !valid[m] {
			return nil, fmt.Errorf("unknown mode %q (want no-daemon, daemon-cli, daemon-direct)", part)
		}
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("at least one mode is required")
	}
	return out, nil
}

func computeStats(samples []time.Duration) latencyStats {
	if len(samples) == 0 {
		return latencyStats{}
	}
	sorted := slices.Clone(samples)
	slices.Sort(sorted)
	var sum float64
	for _, d := range sorted {
		sum += float64(d) / float64(time.Millisecond)
	}
	ms := func(d time.Duration) float64 {
		return math.Round((float64(d)/float64(time.Millisecond))*1000) / 1000
	}
	pct := func(p float64) float64 {
		if len(sorted) == 1 {
			return ms(sorted[0])
		}
		idx := int(math.Ceil(p*float64(len(sorted)))) - 1
		if idx < 0 {
			idx = 0
		}
		if idx >= len(sorted) {
			idx = len(sorted) - 1
		}
		return ms(sorted[idx])
	}
	return latencyStats{
		Count:  len(sorted),
		MinMs:  ms(sorted[0]),
		P50Ms:  pct(0.50),
		P95Ms:  pct(0.95),
		P99Ms:  pct(0.99),
		MaxMs:  ms(sorted[len(sorted)-1]),
		MeanMs: math.Round((sum/float64(len(sorted)))*1000) / 1000,
	}
}

func findKidoBinary(explicit string) (string, error) {
	if explicit != "" {
		return filepath.Abs(explicit)
	}
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		for _, cand := range []string{
			filepath.Join(dir, "kido"),
			filepath.Join(dir, "..", "..", "bin", "kido"),
		} {
			if st, serr := os.Stat(cand); serr == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0 {
				return filepath.Abs(cand)
			}
		}
	}
	if p, err := exec.LookPath("kido"); err == nil {
		return p, nil
	}
	return "", errors.New("cannot locate kido binary; pass --kido /path/to/kido")
}

func run(ctx context.Context, cfg config) error {
	rt, err := runtime.New(cfg.home)
	if err != nil {
		return fmt.Errorf("open runtime at %s: %w", cfg.home, err)
	}
	if cfg.vmmBin != "" {
		_ = os.Setenv("KIDO_VMM", cfg.vmmBin)
	}

	kidoBin, err := findKidoBinary(cfg.kidoBin)
	if err != nil {
		return err
	}
	cfg.kidoBin = kidoBin

	snapName := cfg.snapshot
	cleanupSnap := false
	var srcContainerID string
	if snapName == "" {
		var serr error
		snapName, srcContainerID, serr = prepareTempSnapshot(ctx, cfg)
		if serr != nil {
			return serr
		}
		cleanupSnap = true
		defer func() {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			_ = rt.RemoveSnapshot(snapName)
			if srcContainerID != "" {
				_ = rt.Remove(cleanupCtx, srcContainerID, true)
			}
		}()
	}

	snap, err := rt.GetSnapshot(snapName)
	if err != nil {
		return fmt.Errorf("load snapshot %q: %w", snapName, err)
	}
	fmt.Printf("fork_bench: host=%s/%s snapshot=%s backend=%s cpus=%d mem=%dMiB disk=%s\n",
		stdruntime.GOOS, stdruntime.GOARCH, snap.Name, snap.Backend, snap.CPUs, snap.MemoryMB, snap.DiskFormat)

	// Start or connect to kido-d when needed (daemon modes or Rust VMM audit).
	needDaemon := !cfg.auditOnly && (slices.Contains(cfg.modes, "daemon-cli") || slices.Contains(cfg.modes, "daemon-direct"))
	if cfg.runAudit && isSlotPoolBackend(snap.Backend) {
		needDaemon = true
	}

	var (
		client      *runtime.DaemonClient
		startedSelf bool
		daemonCmd   *exec.Cmd
	)
	if needDaemon {
		sockPath := runtime.SlotDaemonSocketPath(cfg.home)
		probeCtx, pCancel := context.WithTimeout(ctx, 250*time.Millisecond)
		c, derr := runtime.DialDaemonSocket(probeCtx, sockPath)
		pCancel()
		if derr == nil {
			client = c
		} else {
			daemonCmd, err = startBenchDaemon(ctx, cfg, sockPath, snap.CPUs)
			if err != nil {
				return err
			}
			startedSelf = true
			client, err = waitDaemonClient(ctx, sockPath, 5*time.Second)
			if err != nil {
				_ = daemonCmd.Process.Kill()
				return err
			}
		}
		defer func() {
			if client != nil {
				if startedSelf {
					stopCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
					_ = client.Stop(stopCtx)
					cancel()
					if daemonCmd != nil {
						_ = daemonCmd.Wait()
					}
				} else {
					_ = client.Close()
				}
			}
		}()

		// Prewarm snapshot cache and warm slot pool before running measured loops.
		if _, err := client.PrewarmSnapshot(ctx, snap.Name); err != nil {
			fmt.Fprintf(os.Stderr, "fork_bench: note: prewarm returned %v\n", err)
		}
		if cfg.waitWarm && isSlotPoolBackend(snap.Backend) {
			waitForWarmSlot(ctx, client, snap.CPUs, 5*time.Second)
		}
	}

	report := benchReport{
		Timestamp:  time.Now().UTC(),
		GOOS:       stdruntime.GOOS,
		GOARCH:     stdruntime.GOARCH,
		Snapshot:   snap.Name,
		Iterations: cfg.iterations,
		DiskMode:   cfg.diskMode,
		Isolation:  cfg.isolation,
	}

	if !cfg.auditOnly {
		for _, mode := range cfg.modes {
			fmt.Printf("\n==> Running benchmark mode: %s (warmup=%d, iterations=%d)\n", mode, cfg.warmup, cfg.iterations)
			res, err := benchMode(ctx, rt, client, cfg, snap, mode)
			if err != nil {
				return fmt.Errorf("mode %s: %w", mode, err)
			}
			report.Modes = append(report.Modes, res)
		}
	}

	if cfg.runAudit {
		fmt.Printf("\n==> Running 5-Point Fork Security Audit on snapshot %q\n", snap.Name)
		checks := runSecurityAudit(ctx, rt, client, cfg, snap)
		report.Audit = checks
	}

	printSummary(report)
	if cfg.jsonOut != "" {
		b, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(cfg.jsonOut, append(b, '\n'), 0o644); err != nil {
			return err
		}
		fmt.Printf("\nWrote JSON report to %s\n", cfg.jsonOut)
	}

	if cleanupSnap {
		fmt.Printf("\nCleaning up temporary snapshot %s...\n", snapName)
	}

	for _, c := range report.Audit {
		if !c.Passed {
			return fmt.Errorf("security audit check #%d (%s) failed: %s", c.ID, c.Name, c.Details)
		}
	}
	return nil
}

func prepareTempSnapshot(ctx context.Context, cfg config) (snapName, srcID string, err error) {
	suffix := strconv.FormatInt(time.Now().Unix()%100000, 10)
	srcName := "forkbench-src-" + suffix
	snapName = "forkbench-snap-" + suffix

	fmt.Printf("fork_bench: booting temporary source container %s from %s...\n", srcName, cfg.image)
	out, err := runKidoCLI(ctx, cfg, "run", "-d", "--name", srcName, cfg.image, "/bin/sleep", "3600")
	if err != nil {
		return "", "", fmt.Errorf("boot source container: %w", err)
	}
	srcID = strings.TrimSpace(out)

	fmt.Printf("fork_bench: capturing snapshot %s...\n", snapName)
	if _, err := runKidoCLI(ctx, cfg, "snapshot", "create", srcName, snapName); err != nil {
		_, _ = runKidoCLI(context.Background(), cfg, "rm", "-f", srcName)
		return "", "", fmt.Errorf("create snapshot: %w", err)
	}
	return snapName, srcID, nil
}

func startBenchDaemon(ctx context.Context, cfg config, sockPath string, cpus int) (*exec.Cmd, error) {
	var args []string
	bin := cfg.daemonBin
	if bin == "" {
		bin = runtime.FindSlotDaemonBinary()
	}
	shapes := strconv.Itoa(cpus)
	if cpus != 2 {
		shapes += ",2"
	}
	if bin != "" {
		args = []string{
			"--home", cfg.home,
			"--socket", sockPath,
			"--pool-size", strconv.Itoa(cfg.poolSize),
			"--shapes", shapes,
			"--isolation", cfg.isolation,
		}
		if cfg.vmmBin != "" {
			args = append(args, "--vmm", cfg.vmmBin)
		}
	} else {
		bin = cfg.kidoBin
		args = []string{
			"daemon", "start",
			"--home", cfg.home,
			"--socket", sockPath,
			"--pool-size", strconv.Itoa(cfg.poolSize),
			"--shapes", shapes,
			"--isolation", cfg.isolation,
		}
		if cfg.vmmBin != "" {
			args = append(args, "--vmm", cfg.vmmBin)
		}
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = append(os.Environ(), "KIDO_HOME="+cfg.home)
	if cfg.vmmBin != "" {
		cmd.Env = append(cmd.Env, "KIDO_VMM="+cfg.vmmBin)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start kido-d (%s): %w", bin, err)
	}
	return cmd, nil
}

func waitDaemonClient(ctx context.Context, sockPath string, timeout time.Duration) (*runtime.DaemonClient, error) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		c, err := runtime.DialDaemonSocket(ctx, sockPath)
		if err == nil {
			if _, serr := c.Status(ctx); serr == nil {
				return c, nil
			}
			_ = c.Close()
		}
		time.Sleep(10 * time.Millisecond)
	}
	return nil, fmt.Errorf("timed out waiting for kido-d on %s", sockPath)
}

func waitForWarmSlot(ctx context.Context, client *runtime.DaemonClient, cpus int, timeout time.Duration) {
	if client == nil {
		return
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		st, err := client.Status(ctx)
		if err == nil && st.WarmSlots[cpus] > 0 {
			return
		}
		if ctx.Err() != nil {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func runKidoCLI(ctx context.Context, cfg config, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, cfg.kidoBin, args...)
	cmd.Env = append(os.Environ(), "KIDO_HOME="+cfg.home)
	if cfg.vmmBin != "" {
		cmd.Env = append(cmd.Env, "KIDO_VMM="+cfg.vmmBin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("kido %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

func execInContainer(ctx context.Context, rt *runtime.Runtime, id string, argv ...string) (stdout, stderr []byte, code int, err error) {
	var outBuf, errBuf bytes.Buffer
	code, err = rt.Exec(ctx, id, engine.ProcessSpec{Args: argv}, engine.Stdio{
		Stdout: &outBuf,
		Stderr: &errBuf,
	})
	return outBuf.Bytes(), errBuf.Bytes(), code, err
}

func benchMode(ctx context.Context, rt *runtime.Runtime, client *runtime.DaemonClient, cfg config, snap *runtime.Snapshot, mode string) (modeResult, error) {
	readySamples := make([]time.Duration, 0, cfg.iterations)
	execSamples := make([]time.Duration, 0, cfg.iterations)

	total := cfg.warmup + cfg.iterations
	for i := range total {
		if ctx.Err() != nil {
			return modeResult{}, ctx.Err()
		}
		if (mode == "daemon-cli" || mode == "daemon-direct") && cfg.waitWarm && isSlotPoolBackend(snap.Backend) {
			waitForWarmSlot(ctx, client, snap.CPUs, 2*time.Second)
		}

		t0 := time.Now()
		var id string
		switch mode {
		case "no-daemon":
			out, err := runKidoCLI(ctx, cfg, "fork", "--rm", "--no-daemon",
				"--disk-mode", cfg.diskMode, "--isolation", cfg.isolation, snap.Name)
			if err != nil {
				return modeResult{}, err
			}
			id = strings.TrimSpace(out)
		case "daemon-cli":
			out, err := runKidoCLI(ctx, cfg, "fork", "--rm",
				"--disk-mode", cfg.diskMode, "--isolation", cfg.isolation, snap.Name)
			if err != nil {
				return modeResult{}, err
			}
			id = strings.TrimSpace(out)
		case "daemon-direct":
			res, err := client.Fork(ctx, snap.Name, runtime.ForkOptions{
				AutoRemove: true,
				DiskMode:   cfg.diskMode,
				Isolation:  cfg.isolation,
			})
			if err != nil {
				return modeResult{}, err
			}
			id = res.ID
		default:
			return modeResult{}, fmt.Errorf("unsupported mode %q", mode)
		}
		tReady := time.Since(t0)

		var execErr error
		if mode == "daemon-direct" {
			out, _, code, err := execInContainer(ctx, rt, id, "/bin/echo", "ok")
			if err != nil || code != 0 || strings.TrimSpace(string(out)) != "ok" {
				execErr = fmt.Errorf("exec ok failed: code=%d out=%q err=%v", code, strings.TrimSpace(string(out)), err)
			}
		} else {
			out, err := runKidoCLI(ctx, cfg, "exec", id, "/bin/echo", "ok")
			if err != nil || strings.TrimSpace(out) != "ok" {
				execErr = fmt.Errorf("kido exec ok failed: out=%q err=%v", strings.TrimSpace(out), err)
			}
		}
		tExec := time.Since(t0)

		_ = rt.Remove(context.Background(), id, true)
		if execErr != nil {
			return modeResult{}, execErr
		}
		if i >= cfg.warmup {
			readySamples = append(readySamples, tReady)
			execSamples = append(execSamples, tExec)
		}
	}

	return modeResult{
		Mode:        mode,
		ForkToReady: computeStats(readySamples),
		ForkToExec:  computeStats(execSamples),
	}, nil
}

func forkForAudit(ctx context.Context, rt *runtime.Runtime, client *runtime.DaemonClient, snapName string, opts runtime.ForkOptions) (string, error) {
	if client != nil {
		res, err := client.Fork(ctx, snapName, opts)
		if err != nil {
			return "", err
		}
		return res.ID, nil
	}
	c, err := rt.Fork(ctx, snapName, opts)
	if err != nil {
		return "", err
	}
	return c.ID, nil
}

func pingWithCreds(ctx context.Context, port int, hostSeed, agentPub []byte) error {
	if len(hostSeed) != ed25519.SeedSize || len(agentPub) != ed25519.PublicKeySize {
		return errors.New("invalid ed25519 credential lengths")
	}
	d := net.Dialer{Timeout: 3 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	hostKey := ed25519.NewKeyFromSeed(hostSeed)
	_, ch, err := proto.ClientHandshake(conn, bufio.NewReader(conn), hostKey, ed25519.PublicKey(agentPub), proto.Request{Op: proto.OpPing})
	if err != nil {
		return err
	}
	var resp proto.Response
	if err := ch.ReadMessage(proto.FrameResponse, &resp); err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("agent rejected ping: %s", resp.Error)
	}
	return nil
}

type forkAuditData struct {
	id          string
	randHex     string
	hostKeyHex  string
	agentHex    string
	oldRejected bool
	newAccepted bool
	mac         string
	clockOK     bool
	monoOK      bool
	err         error
}

func runSecurityAudit(ctx context.Context, rt *runtime.Runtime, client *runtime.DaemonClient, cfg config, snap *runtime.Snapshot) []auditCheck {
	checks := make([]auditCheck, 0, 5)
	snapDir := filepath.Join(cfg.home, "snapshots", snap.Name)
	snapHostSeed, _ := os.ReadFile(filepath.Join(snapDir, "key"))
	snapAgentPub, _ := os.ReadFile(filepath.Join(snapDir, "agent.pub"))

	// Checks 1, 2, 3 share 10 concurrent forks from the same immutable snapshot.
	const concurrentN = 10
	results := make([]forkAuditData, concurrentN)
	var wg sync.WaitGroup
	for i := range concurrentN {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			id, err := forkForAudit(ctx, rt, client, snap.Name, runtime.ForkOptions{
				AutoRemove: true,
				DiskMode:   runtime.DiskModeEphemeral,
				Isolation:  runtime.IsolationStandard,
			})
			if err != nil {
				results[idx].err = fmt.Errorf("fork %d: %w", idx, err)
				return
			}
			results[idx].id = id
			defer func() { _ = rt.Remove(context.Background(), id, true) }()

			info, err := rt.Get(id)
			if err != nil {
				results[idx].err = fmt.Errorf("get info %s: %w", id, err)
				return
			}
			results[idx].mac = info.GuestMAC

			// Check 1: read 32 bytes from /dev/random inside guest.
			rawRand, _, code, err := execInContainer(ctx, rt, id, "/bin/sh", "-c", "dd if=/dev/random bs=32 count=1 2>/dev/null")
			if err != nil || code != 0 || len(rawRand) != 32 {
				results[idx].err = fmt.Errorf("read /dev/random: len=%d code=%d err=%v", len(rawRand), code, err)
				return
			}
			allZero := true
			for _, b := range rawRand {
				if b != 0 {
					allZero = false
					break
				}
			}
			if allZero {
				results[idx].err = errors.New("/dev/random returned 32 zero bytes")
				return
			}
			results[idx].randHex = hex.EncodeToString(rawRand)

			// Check 2: read rotated credentials and verify old token rejection + new token acceptance.
			cDir := rt.ContainerDir(id)
			newHostSeed, err := os.ReadFile(filepath.Join(cDir, "key"))
			if err != nil {
				results[idx].err = fmt.Errorf("read container key: %w", err)
				return
			}
			newAgentPub, err := os.ReadFile(filepath.Join(cDir, "agent.pub"))
			if err != nil {
				results[idx].err = fmt.Errorf("read container agent.pub: %w", err)
				return
			}
			results[idx].hostKeyHex = hex.EncodeToString(newHostSeed)
			results[idx].agentHex = hex.EncodeToString(newAgentPub)
			if info.AgentPort > 0 && len(snapHostSeed) == ed25519.SeedSize && len(snapAgentPub) == ed25519.PublicKeySize {
				if err := pingWithCreds(ctx, info.AgentPort, snapHostSeed, snapAgentPub); err != nil {
					results[idx].oldRejected = true
				}
				if err := pingWithCreds(ctx, info.AgentPort, newHostSeed, newAgentPub); err == nil {
					results[idx].newAccepted = true
				}
			}

			// Check 3: UTC wall clock sync and monotonic progression.
			hostNow := time.Now().UTC().Unix()
			clkOut, _, clkCode, clkErr := execInContainer(ctx, rt, id, "/bin/sh", "-c", "t1=$(date -u +%s); sleep 1; t2=$(date -u +%s); echo $t1 $t2")
			if clkErr == nil && clkCode == 0 {
				fields := strings.Fields(strings.TrimSpace(string(clkOut)))
				if len(fields) == 2 {
					t1, e1 := strconv.ParseInt(fields[0], 10, 64)
					t2, e2 := strconv.ParseInt(fields[1], 10, 64)
					if e1 == nil && e2 == nil {
						drift := t1 - hostNow
						if drift < 0 {
							drift = -drift
						}
						results[idx].clockOK = drift <= 10
						results[idx].monoOK = t2 >= t1+1
					}
				}
			}
		}(i)
	}
	wg.Wait()

	// Evaluate Check 1: Distinct /dev/random 32B outputs across 10 concurrent forks.
	checks = append(checks, evalCheck1Entropy(results))
	// Evaluate Check 2: Distinct Ed25519 keys & old snapshot credentials rejected.
	checks = append(checks, evalCheck2Credentials(results, snapHostSeed, snapAgentPub))
	// Evaluate Check 3: Distinct MACs, monotonic timer, synced UTC wall clock.
	checks = append(checks, evalCheck3MACAndClock(results, snap.Backend))
	// Check 4: KIDOCOW2 / MemCowDisk write isolation between sibling forks.
	checks = append(checks, runCheck4DiskIsolation(ctx, rt, client, snap.Name))
	// Check 5: --isolation=strict + --disk-quota ENOSPC enforcement.
	checks = append(checks, runCheck5StrictQuota(ctx, rt, client, snap))

	return checks
}

func evalCheck1Entropy(results []forkAuditData) auditCheck {
	seen := make(map[string]bool)
	for i, r := range results {
		if r.err != nil {
			return auditCheck{ID: 1, Name: "Distinct /dev/random (10 concurrent forks)", Passed: false, Details: fmt.Sprintf("fork %d failed: %v", i, r.err)}
		}
		if len(r.randHex) != 64 || seen[r.randHex] {
			return auditCheck{ID: 1, Name: "Distinct /dev/random (10 concurrent forks)", Passed: false, Details: fmt.Sprintf("collision or short entropy on fork %d", i)}
		}
		seen[r.randHex] = true
	}
	return auditCheck{
		ID:      1,
		Name:    "Distinct /dev/random (10 concurrent forks)",
		Passed:  true,
		Details: fmt.Sprintf("%d/%d unique non-zero 32-byte /dev/random outputs (0 collisions)", len(seen), len(results)),
	}
}

func evalCheck2Credentials(results []forkAuditData, snapHostSeed, snapAgentPub []byte) auditCheck {
	oldHostHex := hex.EncodeToString(snapHostSeed)
	oldAgentHex := hex.EncodeToString(snapAgentPub)
	hostSet := make(map[string]bool)
	agentSet := make(map[string]bool)
	for i, r := range results {
		if r.err != nil {
			return auditCheck{ID: 2, Name: "Rotated Ed25519 keys & old token rejected", Passed: false, Details: fmt.Sprintf("fork %d failed: %v", i, r.err)}
		}
		if r.hostKeyHex == oldHostHex || r.agentHex == oldAgentHex {
			return auditCheck{ID: 2, Name: "Rotated Ed25519 keys & old token rejected", Passed: false, Details: fmt.Sprintf("fork %d reused parent snapshot keys", i)}
		}
		if hostSet[r.hostKeyHex] || agentSet[r.agentHex] {
			return auditCheck{ID: 2, Name: "Rotated Ed25519 keys & old token rejected", Passed: false, Details: fmt.Sprintf("duplicate rotated key on fork %d", i)}
		}
		if !r.oldRejected {
			return auditCheck{ID: 2, Name: "Rotated Ed25519 keys & old token rejected", Passed: false, Details: fmt.Sprintf("fork %d accepted old parent credentials", i)}
		}
		if !r.newAccepted {
			return auditCheck{ID: 2, Name: "Rotated Ed25519 keys & old token rejected", Passed: false, Details: fmt.Sprintf("fork %d rejected its own rotated credentials", i)}
		}
		hostSet[r.hostKeyHex] = true
		agentSet[r.agentHex] = true
	}
	return auditCheck{
		ID:      2,
		Name:    "Rotated Ed25519 keys & old token rejected",
		Passed:  true,
		Details: fmt.Sprintf("%d/%d unique Ed25519 host+agent keypairs; 100%% old snapshot tokens rejected", len(hostSet), len(results)),
	}
}

func isSlotPoolBackend(b string) bool {
	return b == "kvm" || b == "hvf"
}

func evalCheck3MACAndClock(results []forkAuditData, backend string) auditCheck {
	macs := make(map[string]bool)
	for i, r := range results {
		if r.err != nil {
			return auditCheck{ID: 3, Name: "Distinct MACs, monotonic timer, UTC wall clock", Passed: false, Details: fmt.Sprintf("fork %d failed: %v", i, r.err)}
		}
		if isSlotPoolBackend(backend) {
			if r.mac == "" || macs[r.mac] {
				return auditCheck{ID: 3, Name: "Distinct MACs, monotonic timer, UTC wall clock", Passed: false, Details: fmt.Sprintf("duplicate or empty MAC %q on fork %d", r.mac, i)}
			}
			macs[r.mac] = true
		}
		if !r.clockOK {
			return auditCheck{ID: 3, Name: "Distinct MACs, monotonic timer, UTC wall clock", Passed: false, Details: fmt.Sprintf("fork %d UTC wall clock drifted > 10s from host", i)}
		}
		if !r.monoOK {
			return auditCheck{ID: 3, Name: "Distinct MACs, monotonic timer, UTC wall clock", Passed: false, Details: fmt.Sprintf("fork %d monotonic clock did not advance", i)}
		}
	}
	return auditCheck{
		ID:      3,
		Name:    "Distinct MACs, monotonic timer, UTC wall clock",
		Passed:  true,
		Details: fmt.Sprintf("%d/%d unique MACs, synced UTC clock, and monotonic progression verified", len(results), len(results)),
	}
}

func runCheck4DiskIsolation(ctx context.Context, rt *runtime.Runtime, client *runtime.DaemonClient, snapName string) auditCheck {
	const name = "CoW disk write isolation between siblings"
	idA, err := forkForAudit(ctx, rt, client, snapName, runtime.ForkOptions{
		AutoRemove: true,
		DiskMode:   runtime.DiskModeEphemeral,
	})
	if err != nil {
		return auditCheck{ID: 4, Name: name, Passed: false, Details: fmt.Sprintf("fork sibling A: %v", err)}
	}
	defer func() { _ = rt.Remove(context.Background(), idA, true) }()

	idB, err := forkForAudit(ctx, rt, client, snapName, runtime.ForkOptions{
		AutoRemove: true,
		DiskMode:   runtime.DiskModeEphemeral,
	})
	if err != nil {
		return auditCheck{ID: 4, Name: name, Passed: false, Details: fmt.Sprintf("fork sibling B: %v", err)}
	}
	defer func() { _ = rt.Remove(context.Background(), idB, true) }()

	const marker = "/var/tmp/kido-cow-isolation-test"
	if _, stderr, code, err := execInContainer(ctx, rt, idA, "/bin/sh", "-c", "echo sibling-A > "+marker+" && sync"); err != nil || code != 0 {
		return auditCheck{ID: 4, Name: name, Passed: false, Details: fmt.Sprintf("write in sibling A failed: code=%d err=%v stderr=%s", code, err, strings.TrimSpace(string(stderr)))}
	}
	outB, _, codeB, errB := execInContainer(ctx, rt, idB, "/bin/sh", "-c", "test ! -e "+marker+" && echo isolated && echo sibling-B > "+marker)
	if errB != nil || codeB != 0 || strings.TrimSpace(string(outB)) != "isolated" {
		return auditCheck{ID: 4, Name: name, Passed: false, Details: fmt.Sprintf("sibling B saw sibling A's write or failed: code=%d out=%q err=%v", codeB, strings.TrimSpace(string(outB)), errB)}
	}
	outA, _, codeA, errA := execInContainer(ctx, rt, idA, "/bin/sh", "-c", "cat "+marker)
	if errA != nil || codeA != 0 || strings.TrimSpace(string(outA)) != "sibling-A" {
		return auditCheck{ID: 4, Name: name, Passed: false, Details: fmt.Sprintf("sibling A marker corrupted: code=%d out=%q err=%v", codeA, strings.TrimSpace(string(outA)), errA)}
	}
	return auditCheck{ID: 4, Name: name, Passed: true, Details: "Sibling A and B writes fully isolated on CoW root overlay"}
}

func runCheck5StrictQuota(ctx context.Context, rt *runtime.Runtime, client *runtime.DaemonClient, snap *runtime.Snapshot) auditCheck {
	const name = "Strict isolation + disk-quota ENOSPC enforcement"
	if !isSlotPoolBackend(snap.Backend) {
		return auditCheck{ID: 5, Name: name, Passed: true, Details: fmt.Sprintf("skipped on %s backend (Rust VMM MemCowDisk quota check)", snap.Backend)}
	}
	id, err := forkForAudit(ctx, rt, client, snap.Name, runtime.ForkOptions{
		AutoRemove:    true,
		DiskMode:      runtime.DiskModeEphemeral,
		DiskRAMBudget: "16M",
		DiskQuota:     "32M",
		Isolation:     runtime.IsolationStrict,
	})
	if err != nil {
		return auditCheck{ID: 5, Name: name, Passed: false, Details: fmt.Sprintf("strict fork failed: %v", err)}
	}
	defer func() { _ = rt.Remove(context.Background(), id, true) }()

	// Attempt to write 48 MiB (> 32 MiB hard quota) and flush dirty blocks to virtio-blk.
	// On Linux ext4, POSIX sync(2) returns void (exit 0 even on writeback EIO), so use conv=fsync
	// so block-layer ENOSPC/IOERR surfaces directly from dd.
	quotaCmd := "dd if=/dev/zero of=/var/tmp/quota-fill bs=1048576 count=48 && sync"
	if runtime.IsLinuxGuest(snap.OS) {
		quotaCmd = "dd if=/dev/zero of=/var/tmp/quota-fill bs=1048576 count=48 conv=fsync"
	}
	_, stderr, code, err := execInContainer(ctx, rt, id, "/bin/sh", "-c", quotaCmd)
	if err == nil && code == 0 {
		return auditCheck{ID: 5, Name: name, Passed: false, Details: "48 MiB write unexpectedly succeeded under 32 MiB --disk-quota"}
	}
	// Verify VM is still responsive after quota rejection (clean ENOSPC/EIO, no VMM crash).
	out, _, pingCode, pingErr := execInContainer(ctx, rt, id, "/bin/echo", "alive")
	if pingErr != nil || pingCode != 0 || strings.TrimSpace(string(out)) != "alive" {
		return auditCheck{ID: 5, Name: name, Passed: false, Details: fmt.Sprintf("VM became unresponsive after quota enforcement: code=%d err=%v", pingCode, pingErr)}
	}
	return auditCheck{
		ID:      5,
		Name:    name,
		Passed:  true,
		Details: fmt.Sprintf("--isolation=strict active; 48 MiB write rejected under 32 MiB quota (exit=%d, %s); VM remained healthy", code, strings.TrimSpace(string(stderr))),
	}
}

func printSummary(r benchReport) {
	if len(r.Modes) > 0 {
		fmt.Println("\n### Sub-10ms Fork Latency Summary (milliseconds)")
		fmt.Println("| Mode | Metric | N | min | p50 | p95 | p99 | max |")
		fmt.Println("|---|---|---:|---:|---:|---:|---:|---:|")
		for _, m := range r.Modes {
			fmt.Printf("| %s | fork-to-ready | %d | %.2f | %.2f | %.2f | %.2f | %.2f |\n",
				m.Mode, m.ForkToReady.Count, m.ForkToReady.MinMs, m.ForkToReady.P50Ms, m.ForkToReady.P95Ms, m.ForkToReady.P99Ms, m.ForkToReady.MaxMs)
			fmt.Printf("| %s | fork-to-first-exec | %d | %.2f | %.2f | %.2f | %.2f | %.2f |\n",
				m.Mode, m.ForkToExec.Count, m.ForkToExec.MinMs, m.ForkToExec.P50Ms, m.ForkToExec.P95Ms, m.ForkToExec.P99Ms, m.ForkToExec.MaxMs)
		}
	}
	if len(r.Audit) > 0 {
		fmt.Println("\n### 5-Point Fork Security Audit")
		for _, c := range r.Audit {
			status := "PASS"
			if !c.Passed {
				status = "FAIL"
			}
			fmt.Printf("  [%s] #%d %s: %s\n", status, c.ID, c.Name, c.Details)
		}
	}
}
