package runtime

import (
	"fmt"
	"os"
	goruntime "runtime"
	"strconv"
	"strings"

	"github.com/kido-sh/kido/internal/engine"
)

const (
	backendQEMU      = "qemu"
	backendVZ        = "vz"
	backendHVF       = "hvf"
	backendKVM       = "kvm"
	hvfMinMacOSMajor = 15
)

var hvfSupportedCheck = hvfSupported

func checkHVFMacOSVersion(v string) error {
	major, _, _ := strings.Cut(v, ".")
	if n, err := strconv.Atoi(major); err != nil || n < hvfMinMacOSMajor {
		return fmt.Errorf("the hvf backend requires macOS 15 or later on Apple Silicon (this is %s); use KIDO_BACKEND=vz", v)
	}
	return nil
}

func isRustVMMBackend(b string) bool {
	return b == backendKVM || b == backendHVF
}

func BackendFromEnv() (string, error) {
	return backendFromEnv(goruntime.GOOS, goruntime.GOARCH, os.Getenv("KIDO_BACKEND"), linuxKVMAvailable())
}

func backendFromEnv(goos, goarch, b string, linuxKVM bool) (string, error) {
	switch b {
	case "":
		if goos == "darwin" {
			return backendVZ, nil
		}
		if goos == "linux" && linuxKVM {
			return backendKVM, nil
		}
		return backendQEMU, nil
	case backendVZ:
		if goos != "darwin" {
			return "", fmt.Errorf("KIDO_BACKEND=%s requires macOS (Virtualization.framework is not available on %s); use %s", backendVZ, goos, backendQEMU)
		}
		return backendVZ, nil
	case backendHVF:
		if goos != "darwin" || goarch != "arm64" {
			if goos == "darwin" {
				return "", fmt.Errorf("KIDO_BACKEND=%s requires macOS on Apple Silicon (not supported on %s/%s); use %s or %s", backendHVF, goos, goarch, backendVZ, backendQEMU)
			}
			return "", fmt.Errorf("KIDO_BACKEND=%s requires macOS on Apple Silicon (Hypervisor.framework is not available on %s); use %s or %s", backendHVF, goos, backendKVM, backendQEMU)
		}
		return backendHVF, nil
	case backendKVM:
		if goos != "linux" {
			return "", fmt.Errorf("KIDO_BACKEND=%s requires Linux (/dev/kvm is not available on %s); use %s, %s, or %s", backendKVM, goos, backendHVF, backendVZ, backendQEMU)
		}
		return backendKVM, nil
	case backendQEMU:
		return backendQEMU, nil
	default:
		if goos == "linux" {
			return "", fmt.Errorf("KIDO_BACKEND=%q: must be %s or %s on %s", b, backendKVM, backendQEMU, goos)
		}
		if goos != "darwin" {
			return "", fmt.Errorf("KIDO_BACKEND=%q: must be %s on %s", b, backendQEMU, goos)
		}
		if goarch != "arm64" {
			return "", fmt.Errorf("KIDO_BACKEND=%q: must be %s or %s on %s/%s", b, backendVZ, backendQEMU, goos, goarch)
		}
		return "", fmt.Errorf("KIDO_BACKEND=%q: must be %s, %s, or %s", b, backendVZ, backendHVF, backendQEMU)
	}
}

// resolveContainerBackend picks the effective backend for a newly created container.
// On macOS 15+ arm64 with no explicit KIDO_BACKEND, Linux guests without --gpu/--display/custom
// vmnet networks auto-select native Hypervisor.framework (hvf) when kido-vmm-hvf is present.
func (r *Runtime) resolveContainerBackend(imgOS string, opts engine.CreateOptions) string {
	netName := opts.Network
	if netName == "default" || netName == "bridge" {
		netName = ""
	}
	if !r.BackendExplicit && r.Backend == backendVZ &&
		!opts.GPU && !opts.Display && (netName == "" || netName == NetworkNone || IsUnixNetwork(netName)) &&
		IsLinuxGuest(imgOS) && hvfSupportedCheck() == nil && HVFVMMPath() != "" {
		return backendHVF
	}
	return r.Backend
}
