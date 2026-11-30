package main

import "testing"

func TestLinuxImportRollbackForkCommandsRegistered(t *testing.T) {
	for _, name := range []string{"import-linux", "rollback", "fork"} {
		if _, ok := commands[name]; !ok {
			t.Fatalf("command %q is not registered on this platform", name)
		}
	}
}
