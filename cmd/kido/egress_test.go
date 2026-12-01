package main

import (
	"testing"
)

func TestNetEgressCLIFlagRegisteredAcrossCommands(t *testing.T) {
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

	for _, cmd := range []string{"run", "create", "fork", "rollback"} {
		opts := findOpts(cmd)
		if !opts["net-egress"] {
			t.Errorf("kido %s missing --net-egress flag", cmd)
		}
	}
}
