package runtime

import (
	"context"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"

	"github.com/kido-sh/kido/internal/engine"
	"github.com/kido-sh/kido/internal/imageref"
	"github.com/kido-sh/kido/internal/registry"
)

// OCIImportOptions configures Runtime.ImportOCI.
type OCIImportOptions struct {
	Source          string    // local OCI dir, OCI/docker-save tar, or remote OCI registry ref
	TargetRef       string    // destination local image NAME[:TAG]; empty derives from Source
	Platform        string    // os/arch[/variant]; empty defaults to linux/<host-arch>
	KernelPath      string    // Linux kernel path (auto-discovered when empty)
	InitrdPath      string    // optional initramfs cpio path (auto-discovered when empty)
	AgentPath       string    // static musl kido-agent binary path (auto-discovered when empty)
	DiskSizeBytes   int64     // logical ext4 size in bytes (0 = auto)
	ScanISA         bool      // opt-in bounded ELF/Mach-O scan (default false = zero scan)
	ExplicitISA     string    // explicit --isa override (e.g., armv8.2-a, x86-64-v3)
	RequireFeatures []string  // explicit --require-feature entries
	Force           bool      // overwrite existing local image if unused
	Progress        io.Writer // optional status/progress stream
}

// OCIImportResult summarizes a completed OCI-to-microVM image import.
type OCIImportResult struct {
	Image       *engine.Image
	Target      *engine.TargetDescriptor
	KernelPath  string
	InitrdPath  string
	AgentPath   string
	LayerCount  int
	ScannedBins int
}

// ImportOCI imports a standard OCI or Docker container image (from a local tarball, local OCI
// layout directory, or remote OCI v2 registry) as a bootable Kido Linux microVM image.
// By default (ScanISA=false), zero binary scanning is performed and OCI-declared platform metadata
// is faithfully recorded with cpu.verified=false.
func (r *Runtime) ImportOCI(ctx context.Context, opts OCIImportOptions) (*OCIImportResult, error) {
	if strings.TrimSpace(opts.Source) == "" {
		return nil, errors.New("source image path or reference is required")
	}

	// Validate explicit --require-feature flags early before downloading/unpacking.
	var extraReqs []engine.TargetRequirement
	for _, spec := range opts.RequireFeatures {
		req, err := engine.ParseRequirementFlag(spec)
		if err != nil {
			return nil, fmt.Errorf("--require-feature %q: %w", spec, err)
		}
		extraReqs = append(extraReqs, req)
	}
	if opts.ExplicitISA != "" {
		isaReq, err := engine.ParseRequirementFlag("cpu.isa=" + strings.TrimSpace(opts.ExplicitISA))
		if err != nil {
			return nil, fmt.Errorf("--isa %q: %w", opts.ExplicitISA, err)
		}
		extraReqs = append(extraReqs, isaReq)
	}

	work, err := r.ociWorkDir("import-oci-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)

	// Resolve source from a local path or remote OCI registry.
	var src *localOCISource
	if _, statErr := os.Stat(opts.Source); statErr == nil {
		src, err = loadLocalOCISource(ctx, opts.Source, opts.Platform, work)
		if err != nil {
			return nil, err
		}
	} else if looksLikeLocalPath(opts.Source) {
		return nil, fmt.Errorf("local OCI source %q: %w", opts.Source, statErr)
	} else {
		pulled, perr := registry.PullStandardOCI(ctx, registry.OCIPullOptions{
			Remote:   opts.Source,
			Platform: opts.Platform,
			WorkDir:  work,
			Progress: opts.Progress,
		})
		if perr != nil {
			return nil, perr
		}
		src = &localOCISource{
			OS:         pulled.OS,
			Arch:       pulled.Arch,
			Variant:    pulled.Variant,
			Config:     pulled.Config,
			Layers:     pulled.Layers,
			DefaultRef: pulled.DefaultRef,
		}
	}
	if err := registry.ValidateImageConfig(src.Config); err != nil {
		return nil, err
	}

	if src.OS != "" && src.OS != GuestOSLinux {
		return nil, fmt.Errorf("OCI image OS is %q (import-oci builds Linux microVM images)", src.OS)
	}
	normArch, err := NormalizeGuestArch(src.Arch)
	if err != nil {
		return nil, err
	}

	// Resolve destination image reference.
	targetRefStr := strings.TrimSpace(opts.TargetRef)
	if targetRefStr == "" {
		targetRefStr = strings.TrimSpace(src.DefaultRef)
	}
	if targetRefStr == "" {
		return nil, errors.New("could not determine target image name from source; pass TARGET_IMAGE[:TAG]")
	}
	ref, err := imageref.Parse(targetRefStr)
	if err != nil {
		return nil, err
	}
	if !opts.Force {
		if _, err := os.Lstat(ref.Dir(r.Home)); err == nil {
			return nil, fmt.Errorf("image %s already exists; pass --force to replace it", ref)
		}
	} else if users := r.imageUsers(ref); len(users) > 0 {
		return nil, fmt.Errorf("image %s is in use by container %s", ref, users[0])
	}

	// Resolve and validate Linux kernel, optional initrd, and static musl kido-agent.
	kernelPath, initrdPath, err := r.resolveLinuxBootAssets(normArch, opts.KernelPath, opts.InitrdPath)
	if err != nil {
		return nil, err
	}
	detectedArch, err := DetectLinuxKernelArch(kernelPath)
	if err != nil {
		return nil, fmt.Errorf("kernel %s: %w", kernelPath, err)
	}
	if detectedArch != normArch {
		return nil, fmt.Errorf("kernel %s is %s but OCI image is %s", kernelPath, detectedArch, normArch)
	}

	agentPath, err := r.resolveLinuxAgentAsset(normArch, opts.AgentPath)
	if err != nil {
		return nil, err
	}
	if err := validateLinuxAgentBinary(agentPath, normArch); err != nil {
		return nil, err
	}

	// Unpack OCI layers securely into virtual rootfs tree.
	vfsDataDir := filepath.Join(work, "vfs-data")
	tree, err := newVFSTree(vfsDataDir, vfsMaxTotalBytes)
	if err != nil {
		return nil, err
	}
	for i, layer := range src.Layers {
		lf, _, lerr := openRegularNoBlock(layer.Path)
		if lerr != nil {
			return nil, fmt.Errorf("layer %d: %w", i+1, lerr)
		}
		aerr := tree.ApplyTarLayer(ctx, lf, layer.MediaType, i)
		lf.Close()
		if aerr != nil {
			return nil, fmt.Errorf("unpack layer %d: %w", i+1, aerr)
		}
	}

	// Build sh.kido.target.v1 descriptor (zero binary scanning unless --scan-isa=true).
	targetDesc := buildOCITargetDescriptor(GuestOSLinux, normArch, src.Variant)
	scannedBins := 0
	if opts.ScanISA {
		if scanRes := scanVFSTreeBinaries(tree, normArch, src.Config); scanRes != nil && scanRes.ScannedFiles > 0 {
			scannedBins = scanRes.ScannedFiles
			ApplyScanToTarget(targetDesc, scanRes)
		}
	}
	for _, req := range extraReqs {
		targetDesc.MergeRequirement(req)
	}
	if err := engine.ValidateTargetDescriptor(targetDesc); err != nil {
		return nil, err
	}

	// Inject essential Linux mountpoints and static musl kido-agent (/sbin/kido-init).
	if err := injectLinuxGuestRuntime(tree, agentPath); err != nil {
		return nil, err
	}

	// Build sparse ext4 disk.img and store atomically in KIDO_HOME/images.
	storedArch := ""
	if normArch == GuestArchAMD64 {
		storedArch = GuestArchAMD64
	}
	meta := &imageJSON{
		OS:     GuestOSLinux,
		Arch:   storedArch,
		Config: src.Config,
		Target: targetDesc.FilterForArch(),
	}
	img, err := r.storeImageOpts(ref, meta, opts.Force, func(tmp string) error {
		stagedDisk := filepath.Join(tmp, "disk.img")
		uuid, berr := buildExt4FromVFS(tree, stagedDisk, opts.DiskSizeBytes)
		if berr != nil {
			return fmt.Errorf("build ext4 rootfs: %w", berr)
		}
		meta.RootUUID = uuid

		stagedKernel := filepath.Join(tmp, "kernel")
		if err := cloneFile(kernelPath, stagedKernel); err != nil {
			return err
		}
		dstInitrd := filepath.Join(tmp, "initrd.cpio")
		if initrdPath == "" {
			return writeFileAtomic(dstInitrd, emptyInitrdCpio())
		}
		return cloneFile(initrdPath, dstInitrd)
	})
	if err != nil {
		return nil, err
	}
	return &OCIImportResult{
		Image:       img,
		Target:      img.EffectiveTarget().FilterForArch(),
		KernelPath:  kernelPath,
		InitrdPath:  initrdPath,
		AgentPath:   agentPath,
		LayerCount:  len(src.Layers),
		ScannedBins: scannedBins,
	}, nil
}

func buildOCITargetDescriptor(osName, archName, ociVariant string) *engine.TargetDescriptor {
	td := &engine.TargetDescriptor{
		Schema: engine.TargetSchemaV1,
		Requires: []engine.TargetRequirement{
			{Key: "os.name", Value: osName, Critical: true},
			{Key: "cpu.arch", Value: archName, Critical: true},
			{Key: "cpu.endian", Value: "le", Critical: true},
			{Key: "abi.ptr_bits", Value: 64, Critical: true},
		},
		Provides: map[string]any{
			"cpu.verified": false,
		},
	}
	if v := strings.ToLower(strings.TrimSpace(ociVariant)); v != "" {
		td.Provides["cpu.oci_variant"] = v
	}
	return td
}

func injectLinuxGuestRuntime(tree *vfsTree, agentPath string) error {
	for _, d := range []struct {
		path string
		mode uint32
	}{
		{"proc", 0o555},
		{"sys", 0o555},
		{"dev", 0o755},
		{"dev/pts", 0o755},
		{"dev/shm", 0o1777},
		{"run", 0o755},
		{"tmp", 0o1777},
		{"root", 0o700},
		{"etc", 0o755},
	} {
		if err := tree.EnsureDir(d.path, d.mode); err != nil {
			return err
		}
	}
	// Handle merged-/usr distros where /sbin is a symlink to usr/sbin or /usr/sbin.
	sbinNode, err := tree.resolveNode("sbin", false)
	if err == nil && sbinNode != nil && sbinNode.kind == vfsKindSymlink {
		if err := tree.EnsureDir("usr/sbin", 0o755); err != nil {
			return err
		}
		if err := tree.InstallFile("sbin/kido-init", agentPath, 0o755); err != nil {
			return err
		}
		return tree.InstallSymlink("sbin/kido-agent", "kido-init")
	}
	if err := tree.EnsureDir("sbin", 0o755); err != nil {
		return err
	}
	if err := tree.InstallFile("sbin/kido-init", agentPath, 0o755); err != nil {
		return err
	}
	usrSbin, uerr := tree.resolveNode("usr/sbin", false)
	if uerr != nil || usrSbin == nil || usrSbin.kind != vfsKindSymlink {
		if err := tree.EnsureDir("usr/sbin", 0o755); err != nil {
			return err
		}
		return tree.InstallSymlink("usr/sbin/kido-agent", "/sbin/kido-init")
	}
	return nil
}

func (r *Runtime) resolveLinuxBootAssets(arch, explicitKernel, explicitInitrd string) (kernelPath, initrdPath string, err error) {
	if explicitKernel != "" {
		kp, err := resolveRegularFile(explicitKernel)
		if err != nil {
			return "", "", fmt.Errorf("--kernel %s: %w", explicitKernel, err)
		}
		kernelPath = kp
	}
	if explicitInitrd != "" {
		ip, err := resolveRegularFile(explicitInitrd)
		if err != nil {
			return "", "", fmt.Errorf("--initrd %s: %w", explicitInitrd, err)
		}
		initrdPath = ip
	}
	if kernelPath != "" {
		if initrdPath == "" {
			if sib := filepath.Join(filepath.Dir(kernelPath), "initrd.cpio"); isRegularFile(sib) {
				initrdPath = sib
			}
		}
		return kernelPath, initrdPath, nil
	}

	// Check env overrides.
	for _, envKey := range []string{"KIDO_LINUX_KERNEL_" + strings.ToUpper(arch), "KIDO_LINUX_KERNEL"} {
		if p := strings.TrimSpace(os.Getenv(envKey)); p != "" {
			if kp, rerr := resolveRegularFile(p); rerr == nil {
				kernelPath = kp
				break
			}
		}
	}
	if initrdPath == "" {
		for _, envKey := range []string{"KIDO_LINUX_INITRD_" + strings.ToUpper(arch), "KIDO_LINUX_INITRD"} {
			if p := strings.TrimSpace(os.Getenv(envKey)); p != "" {
				if ip, rerr := resolveRegularFile(p); rerr == nil {
					initrdPath = ip
					break
				}
			}
		}
	}

	// Check cached kernel directories ($KIDO_HOME/kernels/linux-<arch>/kernel and installed libexec/share).
	if kernelPath == "" {
		var dirs []string
		dirs = append(dirs, filepath.Join(r.Home, "kernels", "linux-"+arch))
		if exe, eerr := os.Executable(); eerr == nil {
			if real, serr := filepath.EvalSymlinks(exe); serr == nil {
				exe = real
			}
			exeDir := filepath.Dir(exe)
			dirs = append(dirs,
				filepath.Join(exeDir, "kernels", "linux-"+arch),
				filepath.Join(exeDir, "..", "libexec", "kido", "kernels", "linux-"+arch),
				filepath.Join(exeDir, "..", "share", "kido", "kernels", "linux-"+arch),
			)
		}
		for _, d := range dirs {
			kp := filepath.Join(d, "kernel")
			if isRegularFile(kp) {
				if det, derr := DetectLinuxKernelArch(kp); derr == nil && det == arch {
					kernelPath = kp
					if initrdPath == "" {
						if sib := filepath.Join(d, "initrd.cpio"); isRegularFile(sib) {
							initrdPath = sib
						}
					}
					break
				}
			}
		}
	}

	// Fallback: reuse verified kernel + initrd from an existing local Linux image of matching arch.
	if kernelPath == "" {
		if imgs, ierr := r.Images(context.Background()); ierr == nil {
			for _, img := range imgs {
				if !IsLinuxGuest(img.OS) {
					continue
				}
				imgArch, _ := NormalizeGuestArch(img.Arch)
				if imgArch != arch {
					continue
				}
				imgRef := imageref.Ref{Name: img.Name, Tag: img.Tag}
				dir := imgRef.Dir(r.Home)
				kp := filepath.Join(dir, "kernel")
				if det, derr := DetectLinuxKernelArch(kp); derr == nil && det == arch {
					kernelPath = kp
					if initrdPath == "" {
						if sib := filepath.Join(dir, "initrd.cpio"); isRegularFile(sib) {
							initrdPath = sib
						}
					}
					break
				}
			}
		}
	}

	if kernelPath == "" {
		return "", "", fmt.Errorf(
			"no Linux %s kernel found: pass --kernel PATH, place a kernel at %s, or load a base Linux kido image first",
			arch, filepath.Join(r.Home, "kernels", "linux-"+arch, "kernel"),
		)
	}
	return kernelPath, initrdPath, nil
}

func (r *Runtime) resolveLinuxAgentAsset(arch, explicitAgent string) (string, error) {
	if explicitAgent != "" {
		p, err := resolveRegularFile(explicitAgent)
		if err != nil {
			return "", fmt.Errorf("--agent %s: %w", explicitAgent, err)
		}
		return p, nil
	}
	var cands []string
	for _, envKey := range []string{"KIDO_AGENT_LINUX_" + strings.ToUpper(arch), "KIDO_AGENT_LINUX"} {
		if p := strings.TrimSpace(os.Getenv(envKey)); p != "" {
			cands = append(cands, p)
		}
	}
	cands = append(cands,
		filepath.Join(r.Home, "kernels", "linux-"+arch, "kido-agent"),
		filepath.Join(r.Home, "bin", "kido-agent-linux-"+arch),
	)
	if arch == GuestArchARM64 {
		cands = append(cands, filepath.Join(r.Home, "bin", "kido-agent-linux"))
	}
	if exe, err := os.Executable(); err == nil {
		if real, serr := filepath.EvalSymlinks(exe); serr == nil {
			exe = real
		}
		exeDir := filepath.Dir(exe)
		names := []string{"kido-agent-linux-" + arch}
		if arch == GuestArchARM64 {
			names = append(names, "kido-agent-linux")
		}
		for _, base := range []string{exeDir, filepath.Join(exeDir, "..", "libexec", "kido")} {
			for _, n := range names {
				cands = append(cands, filepath.Join(base, n))
			}
		}
	}
	for _, c := range cands {
		if !isRegularFile(c) {
			continue
		}
		if validateLinuxAgentBinary(c, arch) == nil {
			return c, nil
		}
	}
	makeTarget := "kido-agent-linux"
	if arch == GuestArchAMD64 {
		makeTarget = "kido-agent-linux-amd64"
	}
	return "", fmt.Errorf(
		"no static Linux %s kido-agent binary found: pass --agent PATH, build with 'make %s', or place it at %s",
		arch, makeTarget, filepath.Join(r.Home, "kernels", "linux-"+arch, "kido-agent"),
	)
}

func validateLinuxAgentBinary(path, wantArch string) error {
	f, _, err := openRegularNoBlock(path)
	if err != nil {
		return fmt.Errorf("agent %s: %w", path, err)
	}
	defer f.Close()
	ef, err := elf.NewFile(f)
	if err != nil {
		return fmt.Errorf("agent %s is not a Linux ELF binary: %w", path, err)
	}
	var gotArch string
	switch ef.Machine {
	case elf.EM_AARCH64:
		gotArch = GuestArchARM64
	case elf.EM_X86_64:
		gotArch = GuestArchAMD64
	default:
		return fmt.Errorf("agent %s has unsupported ELF machine %v", path, ef.Machine)
	}
	if gotArch != wantArch {
		return fmt.Errorf("agent %s is %s ELF, want %s", path, gotArch, wantArch)
	}
	if ef.Data != elf.ELFDATA2LSB {
		return fmt.Errorf("agent %s must be little-endian ELF", path)
	}
	for _, p := range ef.Progs {
		if p.Type == elf.PT_INTERP {
			return fmt.Errorf("agent %s is dynamically linked (PT_INTERP present); static musl kido-agent is required", path)
		}
	}
	return nil
}

func resolveRegularFile(p string) (string, error) {
	resolved, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", err
	}
	st, err := os.Stat(resolved)
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", p)
	}
	return resolved, nil
}

func isRegularFile(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

func looksLikeLocalPath(s string) bool {
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") || strings.HasPrefix(s, "~") {
		return true
	}
	low := strings.ToLower(s)
	for _, suf := range []string{".tar", ".tar.gz", ".tgz", ".tar.zst", ".tzst", ".oci"} {
		if strings.HasSuffix(low, suf) {
			return true
		}
	}
	return false
}

// DefaultOCIPlatform returns "linux/<host-arch>" for import-oci.
func DefaultOCIPlatform() string {
	return GuestOSLinux + "/" + engine.NormalizeTargetArch(goruntime.GOARCH)
}
