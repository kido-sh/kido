//go:build darwin

package runtime

import "testing"

func TestResolveDarwinCPUsUncappedUpToHostAndSanityMax(t *testing.T) {
	if got, err := resolveDarwinCPUs(32, backendHVF, 64); err != nil || got != 32 {
		t.Fatalf("resolveDarwinCPUs(32, hvf, 64) = (%d, %v), want (32, nil)", got, err)
	}
	if got, err := resolveDarwinCPUs(48, backendHVF, 64); err != nil || got != 48 {
		t.Fatalf("resolveDarwinCPUs(48, hvf, 64) = (%d, %v), want (48, nil)", got, err)
	}
	if got, err := resolveDarwinCPUs(64, backendHVF, 64); err != nil || got != 64 {
		t.Fatalf("resolveDarwinCPUs(64, hvf, 64) = (%d, %v), want (64, nil)", got, err)
	}
	if _, err := resolveDarwinCPUs(kvmMaxCPUs+1, backendHVF, kvmMaxCPUs+128); err == nil {
		t.Fatalf("resolveDarwinCPUs(%d, hvf) unexpectedly succeeded", kvmMaxCPUs+1)
	}
	if got, err := resolveDarwinCPUs(48, backendVZ, 64); err != nil || got != 48 {
		t.Fatalf("resolveDarwinCPUs(48, vz, 64) = (%d, %v), want (48, nil)", got, err)
	}
	if _, err := resolveDarwinCPUs(19, backendHVF, 18); err == nil {
		t.Fatal("resolveDarwinCPUs(19, hvf, 18) unexpectedly succeeded")
	}
}
