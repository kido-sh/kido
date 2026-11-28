package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/kido-sh/kido/internal/runtime"
)

func init() {
	register("fork", "Fork a new running container from a snapshot or running container", ctrFork)
}

func ctrFork(ctx context.Context, args []string) int {
	fs := ctrFlags("fork", "[OPTIONS] SNAPSHOT|CONTAINER")
	name := fs.String("name", "", "name for the new forked container")
	var ports ctrList
	fs.Var(&ports, "p", "publish a port: [IP:]HOST:GUEST[/tcp|udp] (host IP defaults to 127.0.0.1)")
	fs.Var(&ports, "publish", "publish a port: [IP:]HOST:GUEST[/tcp|udp]")
	network := fs.String("network", "", "network for the forked container (default, none, or a user network on vz)")
	if err := fs.Parse(ctrInterspersed(fs, args)); err != nil {
		return 125
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return 125
	}
	opts := runtime.ForkOptions{
		Name:    *name,
		Network: *network,
	}
	for _, s := range ports {
		p, err := ctrPort(s)
		if err != nil {
			return ctrFail(err)
		}
		opts.Ports = append(opts.Ports, p)
	}
	rt, err := ctrOpen()
	if err != nil {
		return ctrFail(err)
	}
	defer ctrGuard()()
	forkCtx, cancel := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGHUP)
	defer cancel()
	c, err := rt.Fork(forkCtx, fs.Arg(0), opts)
	if err != nil {
		return ctrFail(err)
	}
	fmt.Println(c.ID)
	return 0
}
