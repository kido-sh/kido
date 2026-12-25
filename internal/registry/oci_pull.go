package registry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	goruntime "runtime"
	"sort"
	"strings"

	"github.com/kido-sh/kido/internal/engine"
	"github.com/kido-sh/kido/internal/imageref"
)

const (
	mtDockerManifestList = "application/vnd.docker.distribution.manifest.list.v2+json"
	mtDockerManifestV2   = "application/vnd.docker.distribution.manifest.v2+json"
	mtOCIImageConfig     = "application/vnd.oci.image.config.v1+json"
	mtDockerImageConfig  = "application/vnd.docker.container.image.v1+json"
	mtOCILayerTar        = "application/vnd.oci.image.layer.v1.tar"
	mtOCILayerGzip       = "application/vnd.oci.image.layer.v1.tar+gzip"
	mtOCILayerZstd       = "application/vnd.oci.image.layer.v1.tar+zstd"
	mtDockerLayerTar     = "application/vnd.docker.image.rootfs.diff.tar"
	mtDockerLayerGzip    = "application/vnd.docker.image.rootfs.diff.tar.gzip"
	mtDockerLayerZstd    = "application/vnd.docker.image.rootfs.diff.tar.zstd"

	maxOCIConfigSize = 4 << 20
	maxOCILayerCount = 256
	maxOCILayerBytes = 32 << 30
	maxOCITotalBytes = 64 << 30
	maxIndexDepth    = 2

	maxCfgSliceLen = 256
	maxCfgMapLen   = 256
	maxCfgStrLen   = 8192
)

// OCILayerBlob describes one verified downloaded layer blob on disk.
type OCILayerBlob struct {
	Path      string
	MediaType string
	Digest    string
	Size      int64
}

// OCIPulledImage holds the metadata and verified layer files downloaded from a remote OCI registry.
type OCIPulledImage struct {
	OS         string
	Arch       string
	Variant    string
	Config     engine.ImageConfig
	Layers     []OCILayerBlob
	DefaultRef string
	Digest     string
}

// OCIPullOptions configures PullStandardOCI.
type OCIPullOptions struct {
	Remote   string    // e.g. "alpine:3.21", "python:3.12-slim", "ghcr.io/org/img:tag"
	Platform string    // e.g. "linux/arm64", "linux/amd64" (empty defaults to linux/<host-arch>)
	WorkDir  string    // temporary directory owned by caller
	Progress io.Writer // optional progress output
}

// ociRemotePlatform holds platform metadata parsed from an OCI/Docker index or config.
type ociRemotePlatform struct {
	Architecture string `json:"architecture"`
	OS           string `json:"os"`
	Variant      string `json:"variant,omitempty"`
}

type ociRemoteDesc struct {
	MediaType    string             `json:"mediaType"`
	Digest       string             `json:"digest"`
	Size         int64              `json:"size"`
	ArtifactType string             `json:"artifactType,omitempty"`
	Platform     *ociRemotePlatform `json:"platform,omitempty"`
	Annotations  map[string]string  `json:"annotations,omitempty"`
}

type ociRemoteManifest struct {
	SchemaVersion int             `json:"schemaVersion"`
	MediaType     string          `json:"mediaType"`
	ArtifactType  string          `json:"artifactType,omitempty"`
	Config        ociRemoteDesc   `json:"config"`
	Layers        []ociRemoteDesc `json:"layers"`
}

type ociRemoteIndex struct {
	SchemaVersion int             `json:"schemaVersion"`
	MediaType     string          `json:"mediaType"`
	Manifests     []ociRemoteDesc `json:"manifests"`
}

// OCIImageSpecConfig matches the OCI Image Spec / Docker v2 config JSON.
type OCIImageSpecConfig struct {
	Architecture string `json:"architecture"`
	OS           string `json:"os"`
	Variant      string `json:"variant,omitempty"`
	Config       struct {
		User         string              `json:"User,omitempty"`
		ExposedPorts map[string]struct{} `json:"ExposedPorts,omitempty"`
		Env          []string            `json:"Env,omitempty"`
		Entrypoint   []string            `json:"Entrypoint,omitempty"`
		Cmd          []string            `json:"Cmd,omitempty"`
		WorkingDir   string              `json:"WorkingDir,omitempty"`
		Labels       map[string]string   `json:"Labels,omitempty"`
	} `json:"config"`
}

// ToEngineImageConfig converts standard OCI config fields into engine.ImageConfig.
func (c *OCIImageSpecConfig) ToEngineImageConfig() engine.ImageConfig {
	cfg := engine.ImageConfig{
		Entrypoint: append([]string(nil), c.Config.Entrypoint...),
		Cmd:        append([]string(nil), c.Config.Cmd...),
		Env:        append([]string(nil), c.Config.Env...),
		WorkingDir: c.Config.WorkingDir,
		User:       c.Config.User,
	}
	if len(c.Config.ExposedPorts) > 0 {
		ports := make([]string, 0, len(c.Config.ExposedPorts))
		for p := range c.Config.ExposedPorts {
			if p = strings.TrimSpace(p); p != "" {
				ports = append(ports, p)
			}
		}
		sort.Strings(ports)
		cfg.ExposedPorts = ports
	}
	if len(c.Config.Labels) > 0 {
		cfg.Labels = make(map[string]string, len(c.Config.Labels))
		for k, v := range c.Config.Labels {
			cfg.Labels[k] = v
		}
	}
	return cfg
}

// ValidateImageConfig rejects oversized or control-character-injected OCI config metadata.
func ValidateImageConfig(cfg engine.ImageConfig) error {
	checkMetaStr := func(field, s string) error {
		if len(s) > maxCfgStrLen {
			return fmt.Errorf("image config %s exceeds %d bytes", field, maxCfgStrLen)
		}
		for _, r := range s {
			if r == 0 || r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
				return fmt.Errorf("image config %s contains disallowed control character", field)
			}
		}
		return nil
	}
	checkArgStr := func(field, s string) error {
		if len(s) > maxCfgStrLen {
			return fmt.Errorf("image config %s exceeds %d bytes", field, maxCfgStrLen)
		}
		if strings.ContainsRune(s, 0) {
			return fmt.Errorf("image config %s contains NUL byte", field)
		}
		return nil
	}
	if err := checkMetaStr("workingDir", cfg.WorkingDir); err != nil {
		return err
	}
	if err := checkMetaStr("user", cfg.User); err != nil {
		return err
	}
	if len(cfg.Entrypoint) > maxCfgSliceLen {
		return fmt.Errorf("image config entrypoint has %d elements (max %d)", len(cfg.Entrypoint), maxCfgSliceLen)
	}
	for _, s := range cfg.Entrypoint {
		if err := checkArgStr("entrypoint", s); err != nil {
			return err
		}
	}
	if len(cfg.Cmd) > maxCfgSliceLen {
		return fmt.Errorf("image config cmd has %d elements (max %d)", len(cfg.Cmd), maxCfgSliceLen)
	}
	for _, s := range cfg.Cmd {
		if err := checkArgStr("cmd", s); err != nil {
			return err
		}
	}
	if len(cfg.Env) > maxCfgSliceLen {
		return fmt.Errorf("image config env has %d entries (max %d)", len(cfg.Env), maxCfgSliceLen)
	}
	for _, s := range cfg.Env {
		if err := checkArgStr("env", s); err != nil {
			return err
		}
		eq := strings.IndexByte(s, '=')
		if eq <= 0 {
			return fmt.Errorf("image config env entry %q must have non-empty KEY=VALUE format", printable(s))
		}
	}
	if len(cfg.ExposedPorts) > maxCfgSliceLen {
		return fmt.Errorf("image config exposedPorts has %d entries (max %d)", len(cfg.ExposedPorts), maxCfgSliceLen)
	}
	for _, s := range cfg.ExposedPorts {
		if err := checkMetaStr("exposedPorts", s); err != nil {
			return err
		}
	}
	if len(cfg.Labels) > maxCfgMapLen {
		return fmt.Errorf("image config labels has %d entries (max %d)", len(cfg.Labels), maxCfgMapLen)
	}
	for k, v := range cfg.Labels {
		if err := checkMetaStr("label key", k); err != nil {
			return err
		}
		if err := checkArgStr("label value", v); err != nil {
			return err
		}
	}
	return nil
}

// ParsePlatform parses an OCI platform string like "linux/arm64" or "linux/arm64/v8".
func ParsePlatform(s string) (osName, archName, variant string, err error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "linux", engine.NormalizeTargetArch(goruntime.GOARCH), "", nil
	}
	parts := strings.Split(s, "/")
	if len(parts) < 2 || len(parts) > 3 {
		return "", "", "", fmt.Errorf("invalid --platform %q (want os/arch or os/arch/variant)", s)
	}
	osName = strings.ToLower(strings.TrimSpace(parts[0]))
	archName = engine.NormalizeTargetArch(parts[1])
	if len(parts) == 3 {
		variant = strings.ToLower(strings.TrimSpace(parts[2]))
	}
	if osName == "" || archName == "" {
		return "", "", "", fmt.Errorf("invalid --platform %q", s)
	}
	return osName, archName, variant, nil
}

// parseOCIRemote resolves standard container image refs (defaulting bare names like "alpine:3.21"
// to Docker Hub library/alpine:3.21).
func parseOCIRemote(s string) (remote, error) {
	ref, err := imageref.Parse(s)
	if err != nil {
		return remote{}, err
	}
	r := remote{ref: ref, host: dockerHubHost, repo: ref.Name}
	if first, rest, ok := strings.Cut(ref.Name, "/"); ok && isRegistryHost(first) {
		r.host, r.repo = first, rest
	}
	if r.host == "docker.io" || r.host == "index.docker.io" {
		r.host = dockerHubHost
	}
	r.authKey = r.host
	if r.host == dockerHubHost {
		r.authKey = dockerHubAuthKey
		if !strings.Contains(r.repo, "/") {
			r.repo = "library/" + r.repo
		}
	}
	r.insecure = isLoopback(r.host)
	return r, nil
}

// PullStandardOCI downloads a standard OCI/Docker container image's config and layer blobs into
// opts.WorkDir using the hardened OCI Distribution v2 client.
func PullStandardOCI(ctx context.Context, opts OCIPullOptions) (*OCIPulledImage, error) {
	if opts.WorkDir == "" {
		return nil, errors.New("WorkDir is required")
	}
	explicitPlat := strings.TrimSpace(opts.Platform) != ""
	wantOS, wantArch, wantVariant, err := ParsePlatform(opts.Platform)
	if err != nil {
		return nil, err
	}
	r, err := parseOCIRemote(opts.Remote)
	if err != nil {
		return nil, err
	}
	c, err := newClient(ctx, r, false)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", r, err)
	}
	m, digest, plat, err := c.resolveStandardOCI(ctx, r.ref.Tag, wantOS, wantArch, wantVariant, "", 0, "", 0)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", r, err)
	}
	if m.ArtifactType == ArtifactType || m.Config.MediaType == MediaTypeConfig {
		return nil, fmt.Errorf("%s is already a kido VM image; use 'kido pull %s' instead", opts.Remote, opts.Remote)
	}
	if m.ArtifactType != "" {
		return nil, fmt.Errorf("%s: unsupported OCI artifactType %q", r.ref, printable(m.ArtifactType))
	}
	if !digestRE.MatchString(m.Config.Digest) || m.Config.Size <= 0 || m.Config.Size > maxOCIConfigSize {
		return nil, fmt.Errorf("%s: invalid OCI config descriptor", r.ref)
	}
	if len(m.Layers) == 0 {
		return nil, fmt.Errorf("%s: image has no layers", r.ref)
	}
	if len(m.Layers) > maxOCILayerCount {
		return nil, fmt.Errorf("%s: too many layers (%d > %d)", r.ref, len(m.Layers), maxOCILayerCount)
	}

	var totalLayerBytes int64
	for i, ld := range m.Layers {
		if !digestRE.MatchString(ld.Digest) || ld.Size <= 0 || ld.Size > maxOCILayerBytes {
			return nil, fmt.Errorf("%s: invalid layer %d descriptor", r.ref, i+1)
		}
		if totalLayerBytes > maxOCITotalBytes-ld.Size {
			return nil, fmt.Errorf("%s: total layer size exceeds %d bytes", r.ref, maxOCITotalBytes)
		}
		totalLayerBytes += ld.Size
		if !IsSupportedOCILayerMediaType(ld.MediaType) {
			return nil, fmt.Errorf("%s: unsupported layer media type %q", r.ref, printable(ld.MediaType))
		}
	}

	var cfgBuf bytes.Buffer
	cfgDesc := descriptor{MediaType: m.Config.MediaType, Digest: m.Config.Digest, Size: m.Config.Size}
	if err := c.fetchBlob(ctx, cfgDesc, &cfgBuf, newProgress(nil, "", "", 0)); err != nil {
		return nil, fmt.Errorf("%s: config: %w", r.ref, err)
	}
	var specCfg OCIImageSpecConfig
	if err := json.Unmarshal(cfgBuf.Bytes(), &specCfg); err != nil {
		return nil, fmt.Errorf("%s: parse OCI config: %w", r.ref, err)
	}
	engCfg := specCfg.ToEngineImageConfig()
	if err := ValidateImageConfig(engCfg); err != nil {
		return nil, fmt.Errorf("%s: %w", r.ref, err)
	}

	imgOS := strings.ToLower(strings.TrimSpace(specCfg.OS))
	imgArch := ""
	if strings.TrimSpace(specCfg.Architecture) != "" {
		imgArch = engine.NormalizeTargetArch(specCfg.Architecture)
	}
	imgVariant := strings.ToLower(strings.TrimSpace(specCfg.Variant))
	if plat != nil {
		if imgOS == "" {
			imgOS = strings.ToLower(strings.TrimSpace(plat.OS))
		}
		if imgArch == "" && plat.Architecture != "" {
			imgArch = engine.NormalizeTargetArch(plat.Architecture)
		}
		if imgVariant == "" {
			imgVariant = strings.ToLower(strings.TrimSpace(plat.Variant))
		}
	}
	if imgOS == "" {
		imgOS = wantOS
	}
	if imgArch == "" {
		imgArch = wantArch
	}
	if explicitPlat && (imgOS != wantOS || imgArch != wantArch || (wantVariant != "" && imgVariant != wantVariant)) {
		return nil, fmt.Errorf("%s: image platform %s/%s does not match requested --platform %s", r.ref, imgOS, imgArch, opts.Platform)
	}

	layersDir := filepath.Join(opts.WorkDir, "layers")
	if err := os.MkdirAll(layersDir, 0o700); err != nil {
		return nil, err
	}
	layers := make([]OCILayerBlob, 0, len(m.Layers))
	for i, ld := range m.Layers {
		dst := filepath.Join(layersDir, fmt.Sprintf("layer-%03d.blob", i))
		d := descriptor{MediaType: ld.MediaType, Digest: ld.Digest, Size: ld.Size}
		label := fmt.Sprintf("layer %d/%d", i+1, len(m.Layers))
		if err := downloadBlob(ctx, c, d, dst, label, opts.Progress); err != nil {
			return nil, err
		}
		layers = append(layers, OCILayerBlob{
			Path:      dst,
			MediaType: ld.MediaType,
			Digest:    ld.Digest,
			Size:      ld.Size,
		})
	}

	return &OCIPulledImage{
		OS:         imgOS,
		Arch:       imgArch,
		Variant:    imgVariant,
		Config:     engCfg,
		Layers:     layers,
		DefaultRef: r.ref.String(),
		Digest:     digest,
	}, nil
}

// IsSupportedOCILayerMediaType reports whether mt is a supported standard OCI/Docker tar layer type.
func IsSupportedOCILayerMediaType(mt string) bool {
	switch mt {
	case "", mtOCILayerTar, mtOCILayerGzip, mtOCILayerZstd,
		mtDockerLayerTar, mtDockerLayerGzip, mtDockerLayerZstd:
		return true
	default:
		return false
	}
}

func isRecognizedManifestMediaType(mt string) bool {
	switch mt {
	case mediaTypeIndex, mtDockerManifestList, mediaTypeManifest, mtDockerManifestV2:
		return true
	default:
		return false
	}
}

func (c *client) getStandardManifest(ctx context.Context, ref string) ([]byte, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url("/manifests/"+ref), nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Accept", strings.Join([]string{
		mediaTypeIndex,
		mtDockerManifestList,
		mediaTypeManifest,
		mtDockerManifestV2,
	}, ", "))
	resp, err := c.do(req)
	if err != nil {
		return nil, "", err
	}
	defer drain(resp)
	if resp.StatusCode != http.StatusOK {
		return nil, "", responseError(resp, "manifest "+c.r.repo+":"+ref)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxManifestSize+1))
	if err != nil {
		return nil, "", err
	}
	if len(body) > maxManifestSize {
		return nil, "", fmt.Errorf("manifest %s is larger than %d bytes", ref, maxManifestSize)
	}
	actualDigest := digestOf(body)
	if digestRE.MatchString(ref) && actualDigest != ref {
		return nil, "", fmt.Errorf("manifest %s: digest mismatch (got %s)", ref, actualDigest)
	}
	if got := resp.Header.Get("Docker-Content-Digest"); got != "" && got != actualDigest {
		return nil, "", fmt.Errorf("manifest %s: digest %s, registry says %s", ref, actualDigest, printable(got))
	}
	var probe struct {
		SchemaVersion int    `json:"schemaVersion"`
		MediaType     string `json:"mediaType"`
		Manifests     []any  `json:"manifests"`
		Layers        []any  `json:"layers"`
	}
	if err := json.Unmarshal(body, &probe); err != nil {
		return nil, "", fmt.Errorf("manifest %s: %w", ref, err)
	}
	if probe.SchemaVersion != 2 {
		return nil, "", fmt.Errorf("manifest %s: unsupported schemaVersion %d", ref, probe.SchemaVersion)
	}
	header, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	mt := probe.MediaType
	if mt == "" {
		mt = header
	}
	if mt == "" {
		if len(probe.Manifests) > 0 {
			mt = mediaTypeIndex
		} else if len(probe.Layers) > 0 {
			mt = mediaTypeManifest
		}
	}
	if isRecognizedManifestMediaType(header) && probe.MediaType != "" && header != probe.MediaType {
		return nil, "", fmt.Errorf("manifest %s: Content-Type %q disagrees with mediaType %q", ref, printable(header), printable(probe.MediaType))
	}
	return body, mt, nil
}

func (c *client) resolveStandardOCI(ctx context.Context, ref, wantOS, wantArch, wantVariant, expectedDigest string, expectedSize int64, expectedMT string, depth int) (*ociRemoteManifest, string, *ociRemotePlatform, error) {
	if depth > maxIndexDepth {
		return nil, "", nil, errors.New("nested OCI index exceeds max depth")
	}
	body, mt, err := c.getStandardManifest(ctx, ref)
	if err != nil {
		return nil, "", nil, err
	}
	top := digestOf(body)
	if expectedDigest != "" {
		if top != expectedDigest {
			return nil, "", nil, fmt.Errorf("manifest %s: digest mismatch (got %s)", expectedDigest, top)
		}
		if expectedSize > 0 && int64(len(body)) != expectedSize {
			return nil, "", nil, fmt.Errorf("manifest %s: size %d != descriptor size %d", expectedDigest, len(body), expectedSize)
		}
		if expectedMT != "" && mt != expectedMT {
			return nil, "", nil, fmt.Errorf("manifest %s: mediaType %q != descriptor mediaType %q", expectedDigest, printable(mt), printable(expectedMT))
		}
	}
	switch mt {
	case mediaTypeIndex, mtDockerManifestList:
		var idx ociRemoteIndex
		if err := json.Unmarshal(body, &idx); err != nil {
			return nil, "", nil, fmt.Errorf("index %s: %w", ref, err)
		}
		d := selectStandardOCIDescriptor(idx.Manifests, wantOS, wantArch, wantVariant)
		if d == nil {
			wantPlat := wantOS + "/" + wantArch
			if wantVariant != "" {
				wantPlat += "/" + wantVariant
			}
			return nil, "", nil, fmt.Errorf("no manifest matching platform %s in OCI index", wantPlat)
		}
		if d.ArtifactType == ArtifactType {
			return nil, "", nil, fmt.Errorf("%s is already a kido VM image; use 'kido pull %s' instead", c.r.ref, c.r.ref)
		}
		if !digestRE.MatchString(d.Digest) || d.Size <= 0 || d.Size > maxManifestSize {
			return nil, "", nil, errors.New("invalid manifest descriptor in OCI index")
		}
		sub, _, subPlat, err := c.resolveStandardOCI(ctx, d.Digest, wantOS, wantArch, wantVariant, d.Digest, d.Size, d.MediaType, depth+1)
		if err != nil {
			return nil, "", nil, err
		}
		if subPlat == nil {
			subPlat = d.Platform
		}
		return sub, top, subPlat, nil
	case mediaTypeManifest, mtDockerManifestV2:
		var m ociRemoteManifest
		if err := json.Unmarshal(body, &m); err != nil {
			return nil, "", nil, fmt.Errorf("manifest %s: %w", ref, err)
		}
		return &m, top, nil, nil
	default:
		return nil, "", nil, fmt.Errorf("unsupported OCI media type %q", printable(mt))
	}
}

func selectStandardOCIDescriptor(manifests []ociRemoteDesc, wantOS, wantArch, wantVariant string) *ociRemoteDesc {
	var best *ociRemoteDesc
	for i := range manifests {
		d := &manifests[i]
		if d.MediaType != "" && !isRecognizedManifestMediaType(d.MediaType) {
			continue
		}
		if d.ArtifactType != "" && d.ArtifactType != ArtifactType {
			continue
		}
		if d.Annotations["vnd.docker.reference.type"] == "attestation-manifest" {
			continue
		}
		if d.Platform == nil {
			continue
		}
		pOS := strings.ToLower(strings.TrimSpace(d.Platform.OS))
		pArch := engine.NormalizeTargetArch(d.Platform.Architecture)
		pVar := strings.ToLower(strings.TrimSpace(d.Platform.Variant))
		if pOS == "" || pOS == "unknown" || pArch == "" || pArch == "unknown" {
			continue
		}
		if pOS != wantOS || pArch != wantArch {
			continue
		}
		if wantVariant != "" && pVar != wantVariant {
			continue
		}
		if wantVariant == "" && best != nil {
			if pVar == "" || pVar == "v8" {
				best = d
			}
			continue
		}
		best = d
		if wantVariant != "" {
			return best
		}
	}
	return best
}
