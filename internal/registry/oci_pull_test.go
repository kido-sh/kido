package registry

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseOCIRemoteDefaultsToDockerHub(t *testing.T) {
	r1, err := parseOCIRemote("alpine:3.21")
	if err != nil {
		t.Fatal(err)
	}
	if r1.host != dockerHubHost || r1.repo != "library/alpine" || r1.ref.Tag != "3.21" {
		t.Fatalf("alpine:3.21 -> %+v", r1)
	}
	r2, err := parseOCIRemote("myorg/myimg:v2")
	if err != nil {
		t.Fatal(err)
	}
	if r2.host != dockerHubHost || r2.repo != "myorg/myimg" {
		t.Fatalf("myorg/myimg:v2 -> %+v", r2)
	}
	r3, err := parseOCIRemote("ghcr.io/foo/bar:1.0")
	if err != nil {
		t.Fatal(err)
	}
	if r3.host != "ghcr.io" || r3.repo != "foo/bar" {
		t.Fatalf("ghcr.io/foo/bar:1.0 -> %+v", r3)
	}
}

func TestPullStandardOCIMultiArchIndex(t *testing.T) {
	var layerBuf bytes.Buffer
	gz := gzip.NewWriter(&layerBuf)
	tw := tar.NewWriter(gz)
	payload := []byte("hello from oci\n")
	if err := tw.WriteHeader(&tar.Header{Name: "etc/hello.txt", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(payload))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(payload); err != nil {
		t.Fatal(err)
	}
	tw.Close()
	gz.Close()
	layerBytes := layerBuf.Bytes()
	layerDigest := digestOf(layerBytes)

	cfgObj := map[string]any{
		"architecture": "arm64",
		"os":           "linux",
		"variant":      "v8",
		"config": map[string]any{
			"Env":          []string{"PATH=/usr/bin:/bin", "APP=demo"},
			"WorkingDir":   "/app",
			"Entrypoint":   []string{"/bin/sh"},
			"Cmd":          []string{"-c", "echo hi"},
			"User":         "1000:1000",
			"ExposedPorts": map[string]any{"8080/tcp": struct{}{}, "443/tcp": struct{}{}},
			"Labels":       map[string]string{"org.example": "1"},
		},
	}
	cfgBytes, _ := json.Marshal(cfgObj)
	cfgDigest := digestOf(cfgBytes)

	manifestBytes, _ := json.Marshal(ociRemoteManifest{
		SchemaVersion: 2,
		MediaType:     mediaTypeManifest,
		Config:        ociRemoteDesc{MediaType: mtOCIImageConfig, Digest: cfgDigest, Size: int64(len(cfgBytes))},
		Layers:        []ociRemoteDesc{{MediaType: mtOCILayerGzip, Digest: layerDigest, Size: int64(len(layerBytes))}},
	})
	manifestDigest := digestOf(manifestBytes)

	idxBytes, _ := json.Marshal(ociRemoteIndex{
		SchemaVersion: 2,
		MediaType:     mediaTypeIndex,
		Manifests: []ociRemoteDesc{
			{
				MediaType:   mediaTypeManifest,
				Digest:      digestOf([]byte("attestation")),
				Size:        11,
				Platform:    &ociRemotePlatform{OS: "unknown", Architecture: "unknown"},
				Annotations: map[string]string{"vnd.docker.reference.type": "attestation-manifest"},
			},
			{
				MediaType: mediaTypeManifest,
				Digest:    digestOf([]byte("amd64-manifest")),
				Size:      14,
				Platform:  &ociRemotePlatform{OS: "linux", Architecture: "amd64"},
			},
			{
				MediaType: mediaTypeManifest,
				Digest:    manifestDigest,
				Size:      int64(len(manifestBytes)),
				Platform:  &ociRemotePlatform{OS: "linux", Architecture: "arm64", Variant: "v8"},
			},
		},
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/":
			w.WriteHeader(http.StatusOK)
		case "/v2/demo/alpine/manifests/3.21":
			w.Header().Set("Content-Type", mediaTypeIndex)
			w.Header().Set("Docker-Content-Digest", digestOf(idxBytes))
			w.Write(idxBytes)
		case "/v2/demo/alpine/manifests/" + manifestDigest:
			w.Header().Set("Content-Type", mediaTypeManifest)
			w.Header().Set("Docker-Content-Digest", manifestDigest)
			w.Write(manifestBytes)
		case "/v2/demo/alpine/blobs/" + cfgDigest:
			w.Write(cfgBytes)
		case "/v2/demo/alpine/blobs/" + layerDigest:
			w.Write(layerBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "http://")
	pulled, err := PullStandardOCI(context.Background(), OCIPullOptions{
		Remote:   host + "/demo/alpine:3.21",
		Platform: "linux/arm64",
		WorkDir:  t.TempDir(),
	})
	if err != nil {
		t.Fatalf("PullStandardOCI failed: %v", err)
	}
	if pulled.OS != "linux" || pulled.Arch != "arm64" || pulled.Variant != "v8" {
		t.Fatalf("platform = %s/%s/%s, want linux/arm64/v8", pulled.OS, pulled.Arch, pulled.Variant)
	}
	if pulled.Config.WorkingDir != "/app" || pulled.Config.User != "1000:1000" {
		t.Fatalf("config = %+v", pulled.Config)
	}
	if len(pulled.Config.ExposedPorts) != 2 || pulled.Config.ExposedPorts[0] != "443/tcp" || pulled.Config.ExposedPorts[1] != "8080/tcp" {
		t.Fatalf("ExposedPorts = %v", pulled.Config.ExposedPorts)
	}
	if len(pulled.Layers) != 1 || pulled.Layers[0].Digest != layerDigest {
		t.Fatalf("Layers = %+v", pulled.Layers)
	}
}

func TestPullStandardOCIRejectsForgedChildManifestAndBadConfig(t *testing.T) {
	realManifest := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:` + strings.Repeat("a", 64) + `","size":10},"layers":[]}`)
	forgedManifest := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:` + strings.Repeat("b", 64) + `","size":10},"layers":[]}`)
	wantDigest := digestOf(realManifest)

	idxBytes, _ := json.Marshal(ociRemoteIndex{
		SchemaVersion: 2,
		MediaType:     mediaTypeIndex,
		Manifests: []ociRemoteDesc{{
			MediaType: mediaTypeManifest,
			Digest:    wantDigest,
			Size:      int64(len(realManifest)),
			Platform:  &ociRemotePlatform{OS: "linux", Architecture: "arm64"},
		}},
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/":
			w.WriteHeader(http.StatusOK)
		case "/v2/evil/img/manifests/latest":
			w.Header().Set("Content-Type", mediaTypeIndex)
			w.Write(idxBytes)
		case "/v2/evil/img/manifests/" + wantDigest:
			// Omit Docker-Content-Digest header and serve a forged manifest of identical size.
			w.Header().Set("Content-Type", mediaTypeManifest)
			w.Write(forgedManifest)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "http://")
	_, err := PullStandardOCI(context.Background(), OCIPullOptions{
		Remote:   host + "/evil/img:latest",
		Platform: "linux/arm64",
		WorkDir:  t.TempDir(),
	})
	if err == nil || !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("expected child manifest digest mismatch error, got %v", err)
	}

	// Untrusted OCI config with terminal escape sequence must fail ValidateImageConfig.
	var badCfg OCIImageSpecConfig
	badCfg.Config.WorkingDir = "/app\x1b[31m"
	if err := ValidateImageConfig(badCfg.ToEngineImageConfig()); err == nil {
		t.Fatal("expected control character in WorkingDir to fail validation")
	}
	var nulCfg OCIImageSpecConfig
	nulCfg.Config.Env = []string{"A=B\x00C"}
	if err := ValidateImageConfig(nulCfg.ToEngineImageConfig()); err == nil {
		t.Fatal("expected NUL byte in Env to fail validation")
	}
}
