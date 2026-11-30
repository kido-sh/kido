//go:build darwin

package runtime

import "testing"

func TestResolveDarwinCPUsClampsHVFToKVMMax(t *testing.T) {
	if got, err := resolveDarwinCPUs(32, backendHVF, 64); err != nil || got != 32 {
		t.Fatalf("resolveDarwinCPUs(32, hvf, 64) = (%d, %v), want (32, nil)", got, err)
	}
	if _, err := resolveDarwinCPUs(33, backendHVF, 64); err == nil {
		t.Fatal("resolveDarwinCPUs(33, hvf, 64) unexpectedly succeeded")
	}
	if got, err := resolveDarwinCPUs(48, backendVZ, 64); err != nil || got != 48 {
		t.Fatalf("resolveDarwinCPUs(48, vz, 64) = (%d, %v), want (48, nil)", got, err)
	}
	if _, err := resolveDarwinCPUs(19, backendHVF, 18); err == nil {
		t.Fatal("resolveDarwinCPUs(19, hvf, 18) unexpectedly succeeded")
	}
}
