package main

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
)

func TestPhase2CLIFlagsPresentInSpecs(t *testing.T) {
	specs := ctrCompletionSpecs()
	findOpts := func(cmd string) map[string]bool {
		out := map[string]bool{}
		for _, c := range specs {
			if c.Name == cmd {
				for _, o := range c.Options {
					for _, l := range o.Long {
						out[l] = true
					}
				}
			}
		}
		return out
	}

	forkOpts := findOpts("fork")
	for _, flag := range []string{"rm", "no-daemon", "disk-mode", "disk-ram-budget", "disk-quota", "hugepages", "isolation"} {
		if !forkOpts[flag] {
			t.Errorf("kido fork missing flag --%s", flag)
		}
	}

	runOpts := findOpts("run")
	for _, flag := range []string{"rm", "disk-mode", "disk-ram-budget", "disk-quota", "hugepages", "isolation"} {
		if !runOpts[flag] {
			t.Errorf("kido run missing flag --%s", flag)
		}
	}

	var foundDaemon bool
	for _, c := range specs {
		if c.Name == "daemon" {
			foundDaemon = true
			subs := map[string]bool{}
			for _, s := range c.Subs {
				subs[s.Name] = true
			}
			for _, want := range []string{"start", "status", "stop"} {
				if !subs[want] {
					t.Errorf("kido daemon missing subcommand %s", want)
				}
			}
		}
	}
	if !foundDaemon {
		t.Fatal("kido daemon command group not registered")
	}
}

func TestForkRejectsInvalidPhase2Flags(t *testing.T) {
	t.Setenv("KIDO_HOME", t.TempDir())
	cases := [][]string{
		{"--disk-mode", "invalid", "mysnap"},
		{"--isolation", "invalid", "mysnap"},
		{"--disk-ram-budget", "not-a-size", "mysnap"},
		{"--disk-quota", "-1G", "mysnap"},
	}
	for _, args := range cases {
		oldStderr := os.Stderr
		r, w, _ := os.Pipe()
		os.Stderr = w
		code := ctrFork(context.Background(), args)
		w.Close()
		os.Stderr = oldStderr
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r)
		r.Close()
		if code == 0 {
			t.Errorf("ctrFork(%v) unexpectedly succeeded", args)
		}
		if strings.TrimSpace(buf.String()) == "" {
			t.Errorf("ctrFork(%v) printed no error message", args)
		}
	}
}

func TestDaemonStartRejectsNegativeLimits(t *testing.T) {
	t.Setenv("KIDO_HOME", t.TempDir())
	for _, args := range [][]string{
		{"--max-ram-mib", "-1"},
		{"--max-cached-snapshots", "-1"},
	} {
		if code := ctrDaemonStart(context.Background(), args); code == 0 {
			t.Errorf("ctrDaemonStart(%v) unexpectedly succeeded", args)
		}
	}
}
