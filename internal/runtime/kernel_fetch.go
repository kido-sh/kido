package runtime

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/kido-sh/kido/internal/zstd"
)

const (
	defaultAlpineMirror = "https://dl-cdn.alpinelinux.org/alpine/v3.21/main"

	// Bounded download and decompression limits for kernel/initrd provisioning.
	maxKernelDownloadBytes = 96 << 20  // 96 MiB compressed APK / kernel / bundle
	maxInitrdDownloadBytes = 64 << 20  // 64 MiB compressed initrd
	maxAPKIndexCompBytes   = 8 << 20   // 8 MiB compressed APKINDEX.tar.gz
	maxAPKIndexUncompBytes = 32 << 20  // 32 MiB decompressed APKINDEX stream
	maxAPKSigUncompBytes   = 1 << 20   // 1 MiB signature stream tar
	maxAPKCtlUncompBytes   = 4 << 20   // 4 MiB control stream tar
	maxAPKDataUncompBytes  = 192 << 20 // 192 MiB decompressed linux-virt data tar
	maxBusyboxCompBytes    = 8 << 20   // 8 MiB compressed busybox-static APK
	maxBusyboxUncompBytes  = 16 << 20  // 16 MiB decompressed busybox-static data tar
	maxSingleFileBytes     = 96 << 20  // 96 MiB single extracted kernel/file
	maxModuleUncompBytes   = 8 << 20   // 8 MiB single decompressed .ko module
	maxZbootUncompBytes    = 96 << 20  // 96 MiB decompressed ARM64 Image from zboot/gzip
	maxKernelTarEntries    = 10_000
	maxKernelRedirects     = 5
	kernelFetchTimeout     = 5 * time.Minute

	zbootMagicOffset  = 4
	zbootOffsetField  = 8
	zbootSizeField    = 12
	zbootCompField    = 24
	zbootHeaderMinLen = 32
)

type alpinePinnedPkg struct {
	Name    string
	Version string
	SHA256  string
}

type alpineArchSpec struct {
	APKArch    string
	KeyName    string
	PubKeyPEM  string
	KernelPkg  alpinePinnedPkg
	BusyboxPkg alpinePinnedPkg
}

// Official Alpine Linux v3.21 release RSA-4096 keys and pinned package digests.
// If Alpine rotates a v3.21 patch version (HTTP 404 on the pinned URL), the
// fetcher falls back to APKINDEX.tar.gz verified by these pinned RSA keys and
// validates .PKGINFO datahash (SHA-256) on the downloaded package.
var alpineV321Specs = map[string]alpineArchSpec{
	GuestArchARM64: {
		APKArch: "aarch64",
		KeyName: "alpine-devel@lists.alpinelinux.org-616ae350.rsa.pub",
		PubKeyPEM: `-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAyduVzi1mWm+lYo2Tqt/0
XkCIWrDNP1QBMVPrE0/ZlU2bCGSoo2Z9FHQKz/mTyMRlhNqTfhJ5qU3U9XlyGOPJ
piM+b91g26pnpXJ2Q2kOypSgOMOPA4cQ42PkHBEqhuzssfj9t7x47ppS94bboh46
xLSDRff/NAbtwTpvhStV3URYkxFG++cKGGa5MPXBrxIp+iZf9GnuxVdST5PGiVGP
ODL/b69sPJQNbJHVquqUTOh5Ry8uuD2WZuXfKf7/C0jC/ie9m2+0CttNu9tMciGM
EyKG1/Xhk5iIWO43m4SrrT2WkFlcZ1z2JSf9Pjm4C2+HovYpihwwdM/OdP8Xmsnr
DzVB4YvQiW+IHBjStHVuyiZWc+JsgEPJzisNY0Wyc/kNyNtqVKpX6dRhMLanLmy+
f53cCSI05KPQAcGj6tdL+D60uKDkt+FsDa0BTAobZ31OsFVid0vCXtsbplNhW1IF
HwsGXBTVcfXg44RLyL8Lk/2dQxDHNHzAUslJXzPxaHBLmt++2COa2EI1iWlvtznk
Ok9WP8SOAIj+xdqoiHcC4j72BOVVgiITIJNHrbppZCq6qPR+fgXmXa+sDcGh30m6
9Wpbr28kLMSHiENCWTdsFij+NQTd5S47H7XTROHnalYDuF1RpS+DpQidT5tUimaT
JZDr++FjKrnnijbyNF8b98UCAwEAAQ==
-----END PUBLIC KEY-----`,
		KernelPkg: alpinePinnedPkg{
			Name:    "linux-virt",
			Version: "6.12.119-r0",
			SHA256:  "6896f92db08f102100abc44065242b15231610aa98954478f7b00129d8bf9376",
		},
		BusyboxPkg: alpinePinnedPkg{
			Name:    "busybox-static",
			Version: "1.37.0-r14",
			SHA256:  "6fd7ea97062beb51fa785ba858f823e1dfe4daf6bfa91ff4d5359b1061988c69",
		},
	},
	GuestArchAMD64: {
		APKArch: "x86_64",
		KeyName: "alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub",
		PubKeyPEM: `-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAutQkua2CAig4VFSJ7v54
ALyu/J1WB3oni7qwCZD3veURw7HxpNAj9hR+S5N/pNeZgubQvJWyaPuQDm7PTs1+
tFGiYNfAsiibX6Rv0wci3M+z2XEVAeR9Vzg6v4qoofDyoTbovn2LztaNEjTkB+oK
tlvpNhg1zhou0jDVYFniEXvzjckxswHVb8cT0OMTKHALyLPrPOJzVtM9C1ew2Nnc
3848xLiApMu3NBk0JqfcS3Bo5Y2b1FRVBvdt+2gFoKZix1MnZdAEZ8xQzL/a0YS5
Hd0wj5+EEKHfOd3A75uPa/WQmA+o0cBFfrzm69QDcSJSwGpzWrD1ScH3AK8nWvoj
v7e9gukK/9yl1b4fQQ00vttwJPSgm9EnfPHLAtgXkRloI27H6/PuLoNvSAMQwuCD
hQRlyGLPBETKkHeodfLoULjhDi1K2gKJTMhtbnUcAA7nEphkMhPWkBpgFdrH+5z4
Lxy+3ek0cqcI7K68EtrffU8jtUj9LFTUC8dERaIBs7NgQ/LfDbDfGh9g6qVj1hZl
k9aaIPTm/xsi8v3u+0qaq7KzIBc9s59JOoA8TlpOaYdVgSQhHHLBaahOuAigH+VI
isbC9vmqsThF2QdDtQt37keuqoda2E6sL7PUvIyVXDRfwX7uMDjlzTxHTymvq2Ck
htBqojBnThmjJQFgZXocHG8CAwEAAQ==
-----END PUBLIC KEY-----`,
		KernelPkg: alpinePinnedPkg{
			Name:    "linux-virt",
			Version: "6.12.119-r0",
			SHA256:  "f38080002de00ef122a108439a7086179c2d81e599f695b8980a4f6c5a8ea317",
		},
		BusyboxPkg: alpinePinnedPkg{
			Name:    "busybox-static",
			Version: "1.37.0-r14",
			SHA256:  "feef45f02f31ee30b6b47eed9b643a0f99e63a21a08a90e7c680066a712405bd",
		},
	},
}

// Kernel modules required by Alpine linux-virt to mount virtio-blk ext4 rootfs
// and enable virtio-net, virtio-rng, virtiofs, and virtio-vsock, in dependency
// load order.
type initrdModuleSpec struct {
	Order   string
	RelPath string
}

var alpineInitrdModules = []initrdModuleSpec{
	{"00", "kernel/drivers/virtio/virtio_mmio.ko"},
	{"01", "kernel/drivers/block/virtio_blk.ko"},
	{"02", "kernel/net/core/failover.ko"},
	{"03", "kernel/drivers/net/net_failover.ko"},
	{"04", "kernel/drivers/net/virtio_net.ko"},
	{"05", "kernel/drivers/char/hw_random/rng-core.ko"},
	{"06", "kernel/drivers/char/hw_random/virtio-rng.ko"},
	{"07", "kernel/fs/fuse/fuse.ko"},
	{"08", "kernel/fs/fuse/virtiofs.ko"},
	{"09", "kernel/lib/crc16.ko"},
	{"10", "kernel/crypto/crc32c_generic.ko"},
	{"10a", "kernel/arch/x86/crypto/crc32c-intel.ko"},
	{"11", "kernel/lib/libcrc32c.ko"},
	{"12", "kernel/fs/mbcache.ko"},
	{"13", "kernel/fs/jbd2/jbd2.ko"},
	{"14", "kernel/fs/ext4/ext4.ko"},
	{"15", "kernel/net/vmw_vsock/vsock.ko"},
	{"16", "kernel/net/vmw_vsock/vmw_vsock_virtio_transport_common.ko"},
	{"17", "kernel/net/vmw_vsock/vmw_vsock_virtio_transport.ko"},
}

const alpineInitrdInitScript = `#!/bin/sh
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t devtmpfs devtmpfs /dev 2>/dev/null || /bin/busybox mount -t tmpfs tmpfs /dev

for m in /lib/modules/*.ko; do
  [ -f "$m" ] && /bin/busybox insmod "$m" 2>/dev/null || true
done

ROOT_SPEC=""
INIT_BIN="/sbin/kido-init"
set -f
for tok in $(/bin/busybox cat /proc/cmdline); do
  case "$tok" in
    root=*) ROOT_SPEC="${tok#root=}" ;;
    init=*) INIT_BIN="${tok#init=}" ;;
  esac
done
set +f

ROOT_DEV=""
i=0
while [ "$i" -lt 250 ]; do
  case "$ROOT_SPEC" in
    UUID=*)
      ROOT_DEV="$(/bin/busybox findfs "$ROOT_SPEC" 2>/dev/null || true)"
      ;;
    /dev/*)
      [ -b "$ROOT_SPEC" ] && ROOT_DEV="$ROOT_SPEC"
      ;;
    "")
      [ -b /dev/vda ] && ROOT_DEV="/dev/vda"
      ;;
  esac
  if [ -n "$ROOT_DEV" ] && [ -b "$ROOT_DEV" ]; then
    break
  fi
  /bin/busybox usleep 20000
  i=$((i + 1))
done

if [ -z "$ROOT_DEV" ] && [ -b /dev/vda ]; then
  ROOT_DEV="/dev/vda"
fi

if [ -z "$ROOT_DEV" ]; then
  echo "kido-initrd: root device not found ($ROOT_SPEC)" >&2
  exit 1
fi

/bin/busybox mount -t ext4 -o rw "$ROOT_DEV" /newroot
if [ -f /kido/host.pub ] && [ ! -L /kido/host.pub ]; then
  [ -L /newroot/run ] && /bin/busybox rm -f /newroot/run
  /bin/busybox mkdir -p /newroot/run
  if /bin/busybox mount -t tmpfs -o mode=0755,nosuid,nodev,noexec tmpfs /newroot/run; then
    /bin/busybox mkdir -p /newroot/run/kido
    /bin/busybox chmod 0755 /newroot/run/kido
    /bin/busybox cp /kido/host.pub /newroot/run/kido/host.pub
    /bin/busybox chmod 0444 /newroot/run/kido/host.pub
  fi
  /bin/busybox rm -f /kido/host.pub
fi
/bin/busybox umount /dev 2>/dev/null || true
/bin/busybox umount /sys 2>/dev/null || true
/bin/busybox umount /proc 2>/dev/null || true
exec /bin/busybox switch_root /newroot "$INIT_BIN"
`

var alpineVersionRE = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._+-]{0,63}$`)

var errHTTPNotFound = errors.New("http 404 not found")

func isOfflineEnv() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("KIDO_OFFLINE"))) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

func envArchLookup(baseKey, arch string) string {
	if v := strings.TrimSpace(os.Getenv(baseKey + "_" + strings.ToUpper(arch))); v != "" {
		return v
	}
	return strings.TrimSpace(os.Getenv(baseKey))
}

func parseSHA256Hex(s string) ([]byte, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.TrimPrefix(s, "sha256:")
	if len(s) != 64 {
		return nil, fmt.Errorf("invalid SHA-256 digest %q (expected 64 hex characters)", s)
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != sha256.Size {
		return nil, fmt.Errorf("invalid SHA-256 digest %q", s)
	}
	return b, nil
}

func isLoopbackHost(host string) bool {
	host = strings.TrimSpace(strings.ToLower(host))
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func validateDownloadURL(rawURL string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("invalid download URL: %w", err)
	}
	if u.Opaque != "" {
		return nil, fmt.Errorf("download URL %q must not use opaque syntax", u.Redacted())
	}
	if u.User != nil {
		return nil, fmt.Errorf("download URL %q must not embed credentials", u.Redacted())
	}
	hostname := u.Hostname()
	if u.Host == "" || hostname == "" {
		return nil, fmt.Errorf("download URL %q must include a host", u.Redacted())
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return u, nil
	case "http":
		if isLoopbackHost(hostname) {
			return u, nil
		}
		return nil, fmt.Errorf("refusing non-HTTPS download URL %q (only https:// or loopback http:// is allowed)", u.Redacted())
	default:
		return nil, fmt.Errorf("unsupported URL scheme %q in %q (only https:// is allowed)", u.Scheme, u.Redacted())
	}
}

func newKernelHTTPClient() *http.Client {
	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       60 * time.Second,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   kernelFetchTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxKernelRedirects {
				return fmt.Errorf("stopped after %d redirects", maxKernelRedirects)
			}
			if _, err := validateDownloadURL(req.URL.String()); err != nil {
				return fmt.Errorf("redirect blocked: %w", err)
			}
			// Never allow downgrading from HTTPS to HTTP across any hop in the redirect chain.
			for _, prev := range via {
				if strings.EqualFold(prev.URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
					return errors.New("refusing HTTPS-to-HTTP redirect downgrade")
				}
			}
			return nil
		},
	}
}

// downloadVerifiedBytes downloads rawURL with strict scheme, redirect, and size bounds.
// If wantSHA256Hex is non-empty, the exact SHA-256 digest is enforced before returning.
func downloadVerifiedBytes(ctx context.Context, client *http.Client, rawURL string, maxBytes int64, wantSHA256Hex string) ([]byte, error) {
	parsedURL, err := validateDownloadURL(rawURL)
	if err != nil {
		return nil, err
	}
	safeURL := parsedURL.Redacted()
	var wantSum []byte
	if wantSHA256Hex != "" {
		wantSum, err = parseSHA256Hex(wantSHA256Hex)
		if err != nil {
			return nil, err
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "kido/"+Version)
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", safeURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("%w: %s", errHTTPNotFound, safeURL)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download %s: unexpected HTTP status %s", safeURL, resp.Status)
	}
	if resp.ContentLength > maxBytes {
		return nil, fmt.Errorf("download %s: content length %d exceeds limit %d bytes", safeURL, resp.ContentLength, maxBytes)
	}

	h := sha256.New()
	lr := io.LimitReader(resp.Body, maxBytes+1)
	data, err := io.ReadAll(io.TeeReader(lr, h))
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", safeURL, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("download %s: payload exceeds limit %d bytes", safeURL, maxBytes)
	}
	if len(wantSum) > 0 {
		got := h.Sum(nil)
		if subtle.ConstantTimeCompare(got, wantSum) != 1 {
			return nil, fmt.Errorf("download %s: SHA-256 mismatch (got %s, want %s)", safeURL, hex.EncodeToString(got), hex.EncodeToString(wantSum))
		}
	}
	return data, nil
}

func rejectSparsePAX(hdr *tar.Header) error {
	if hdr.Typeflag == tar.TypeGNUSparse {
		return fmt.Errorf("archive entry %q uses disallowed GNU sparse type", hdr.Name)
	}
	for k := range hdr.PAXRecords {
		if strings.HasPrefix(k, "GNU.sparse.") {
			return fmt.Errorf("archive entry %q uses disallowed PAX sparse record %s", hdr.Name, k)
		}
	}
	return nil
}

// cleanArchiveMemberPath validates a tar entry path and returns a clean relative
// slash path, rejecting traversal, absolute paths, NUL bytes, and backslashes.
func cleanArchiveMemberPath(name string) (string, error) {
	if strings.ContainsRune(name, 0) {
		return "", fmt.Errorf("archive entry %q contains NUL byte", name)
	}
	if strings.ContainsRune(name, '\\') {
		return "", fmt.Errorf("archive entry %q contains disallowed backslash", name)
	}
	if strings.HasPrefix(name, "/") {
		return "", fmt.Errorf("archive entry %q must not be an absolute path", name)
	}
	s := name
	for strings.HasPrefix(s, "./") {
		s = strings.TrimPrefix(s, "./")
	}
	s = strings.TrimSuffix(s, "/")
	if s == "" || s == "." {
		return "", nil
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == ".." {
			return "", fmt.Errorf("archive entry %q contains path traversal", name)
		}
	}
	cleaned := path.Clean(s)
	if cleaned == "." {
		return "", nil
	}
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("archive entry %q escapes extraction root", name)
	}
	return cleaned, nil
}

type gzipStream struct {
	compressed   []byte
	decompressed []byte
}

func readSingleGzipStream(br *bytes.Reader, raw []byte, streamIdx int, limit int64) (gzipStream, error) {
	if br.Len() == 0 {
		return gzipStream{}, fmt.Errorf("gzip stream %d missing", streamIdx)
	}
	start := len(raw) - br.Len()
	gz, err := gzip.NewReader(br)
	if err != nil {
		return gzipStream{}, fmt.Errorf("gzip stream %d header: %w", streamIdx, err)
	}
	gz.Multistream(false)
	out, err := io.ReadAll(io.LimitReader(gz, limit+1))
	if err != nil {
		_ = gz.Close()
		return gzipStream{}, fmt.Errorf("gzip stream %d decode: %w", streamIdx, err)
	}
	if int64(len(out)) > limit {
		_ = gz.Close()
		return gzipStream{}, fmt.Errorf("gzip stream %d decompressed size exceeds %d bytes", streamIdx, limit)
	}
	if err := gz.Close(); err != nil {
		return gzipStream{}, fmt.Errorf("gzip stream %d trailer: %w", streamIdx, err)
	}
	end := len(raw) - br.Len()
	if end <= start {
		return gzipStream{}, fmt.Errorf("gzip stream %d made zero progress", streamIdx)
	}
	return gzipStream{
		compressed:   raw[start:end],
		decompressed: out,
	}, nil
}

// splitGzipStreams splits a concatenated multi-stream gzip payload into its
// constituent raw compressed byte slices and bounded decompressed payloads.
func splitGzipStreams(raw []byte, maxStreams int, perStreamLimits []int64) ([]gzipStream, error) {
	br := bytes.NewReader(raw)
	var streams []gzipStream
	for br.Len() > 0 {
		if len(streams) >= maxStreams {
			return nil, fmt.Errorf("archive has more than %d gzip streams", maxStreams)
		}
		st, err := readSingleGzipStream(br, raw, len(streams), perStreamLimits[len(streams)])
		if err != nil {
			return nil, err
		}
		streams = append(streams, st)
	}
	if len(streams) == 0 {
		return nil, errors.New("empty gzip archive")
	}
	return streams, nil
}

func parseRSAPublicKeyPEM(pemData string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemData))
	if block == nil {
		return nil, errors.New("invalid PEM public key")
	}
	pubAny, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse RSA public key: %w", err)
	}
	pub, ok := pubAny.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("public key is not RSA")
	}
	return pub, nil
}

// verifyAlpineStreamSignature verifies stream 0's .SIGN.RSA[256].<keyName>
// signature over stream 1's raw compressed bytes using the trusted pinned RSA key.
func verifyAlpineStreamSignature(sigTarBytes, signedCompressed []byte, expectedKeyName string, pub *rsa.PublicKey) error {
	tr := tar.NewReader(bytes.NewReader(sigTarBytes))
	entries := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read APK signature tar: %w", err)
		}
		entries++
		if entries > 16 {
			return errors.New("APK signature stream exceeds maximum entry count")
		}
		if err := rejectSparsePAX(hdr); err != nil {
			return err
		}
		name, err := cleanArchiveMemberPath(hdr.Name)
		if err != nil {
			return err
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != 0 {
			continue
		}
		var hashAlg crypto.Hash
		var keyName string
		switch {
		case strings.HasPrefix(name, ".SIGN.RSA256."):
			hashAlg = crypto.SHA256
			keyName = strings.TrimPrefix(name, ".SIGN.RSA256.")
		case strings.HasPrefix(name, ".SIGN.RSA."):
			hashAlg = crypto.SHA1
			keyName = strings.TrimPrefix(name, ".SIGN.RSA.")
		default:
			continue
		}
		if keyName != expectedKeyName {
			continue
		}
		if hdr.Size <= 0 || hdr.Size > 8192 {
			return fmt.Errorf("invalid APK signature length %d", hdr.Size)
		}
		sig, err := io.ReadAll(io.LimitReader(tr, 8193))
		if err != nil {
			return fmt.Errorf("read APK signature %s: %w", name, err)
		}
		if int64(len(sig)) > 8192 {
			return errors.New("APK signature exceeds 8192 bytes")
		}
		var digest []byte
		if hashAlg == crypto.SHA256 {
			d := sha256.Sum256(signedCompressed)
			digest = d[:]
		} else {
			d := sha1.Sum(signedCompressed)
			digest = d[:]
		}
		if err := rsa.VerifyPKCS1v15(pub, hashAlg, digest, sig); err != nil {
			return fmt.Errorf("APK signature verification failed for %s: %w", keyName, err)
		}
		return nil
	}
	return fmt.Errorf("no valid APK signature found for trusted key %s", expectedKeyName)
}

type alpineIndexEntry struct {
	Name        string
	Version     string
	Checksum    string // C:Q1<base64(sha1(control_stream))>
	PackageSize int64
}

func parseAlpineAPKIndex(indexTarBytes []byte, wantPkgs map[string]bool) (map[string]alpineIndexEntry, error) {
	tr := tar.NewReader(bytes.NewReader(indexTarBytes))
	entries := 0
	var indexText string
	found := false
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read APKINDEX tar: %w", err)
		}
		entries++
		if entries > 64 {
			return nil, errors.New("APKINDEX tar has too many entries")
		}
		if err := rejectSparsePAX(hdr); err != nil {
			return nil, err
		}
		name, err := cleanArchiveMemberPath(hdr.Name)
		if err != nil {
			return nil, err
		}
		if name != "APKINDEX" {
			continue
		}
		if found {
			return nil, errors.New("duplicate APKINDEX entry in APKINDEX.tar.gz")
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != 0 {
			return nil, errors.New("APKINDEX entry is not a regular file")
		}
		if hdr.Size <= 0 || hdr.Size > maxAPKIndexUncompBytes {
			return nil, fmt.Errorf("APKINDEX size %d exceeds limit %d", hdr.Size, maxAPKIndexUncompBytes)
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxAPKIndexUncompBytes+1))
		if err != nil {
			return nil, fmt.Errorf("read APKINDEX: %w", err)
		}
		if int64(len(b)) > maxAPKIndexUncompBytes {
			return nil, errors.New("APKINDEX exceeds size limit")
		}
		indexText = string(b)
		found = true
	}
	if !found {
		return nil, errors.New("APKINDEX member missing from APKINDEX.tar.gz")
	}

	out := make(map[string]alpineIndexEntry, len(wantPkgs))
	for _, stanza := range strings.Split(indexText, "\n\n") {
		stanza = strings.TrimSpace(stanza)
		if stanza == "" {
			continue
		}
		var e alpineIndexEntry
		for _, line := range strings.Split(stanza, "\n") {
			k, v, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			switch k {
			case "P":
				e.Name = v
			case "V":
				e.Version = v
			case "C":
				e.Checksum = v
			case "S":
				if sz, err := strconv.ParseInt(v, 10, 64); err == nil && sz > 0 {
					e.PackageSize = sz
				}
			}
		}
		if !wantPkgs[e.Name] {
			continue
		}
		if !alpineVersionRE.MatchString(e.Version) {
			return nil, fmt.Errorf("APKINDEX entry %s has unsafe version %q", e.Name, e.Version)
		}
		if !strings.HasPrefix(e.Checksum, "Q1") {
			return nil, fmt.Errorf("APKINDEX entry %s missing Q1 control checksum", e.Name)
		}
		out[e.Name] = e
	}
	return out, nil
}

type apkControlInfo struct {
	PkgName  string
	PkgVer   string
	DataHash string
}

func parseAPKControlStream(ctlTarBytes []byte) (*apkControlInfo, error) {
	tr := tar.NewReader(bytes.NewReader(ctlTarBytes))
	entries := 0
	var info *apkControlInfo
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read APK control tar: %w", err)
		}
		entries++
		if entries > 64 {
			return nil, errors.New("APK control tar exceeds entry limit")
		}
		if err := rejectSparsePAX(hdr); err != nil {
			return nil, err
		}
		name, err := cleanArchiveMemberPath(hdr.Name)
		if err != nil {
			return nil, err
		}
		if name != ".PKGINFO" {
			continue
		}
		if info != nil {
			return nil, errors.New("duplicate .PKGINFO entry in APK control stream")
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != 0 {
			return nil, errors.New(".PKGINFO is not a regular file")
		}
		if hdr.Size <= 0 || hdr.Size > maxAPKCtlUncompBytes {
			return nil, fmt.Errorf(".PKGINFO size %d exceeds limit %d", hdr.Size, maxAPKCtlUncompBytes)
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxAPKCtlUncompBytes+1))
		if err != nil {
			return nil, fmt.Errorf("read .PKGINFO: %w", err)
		}
		if int64(len(b)) > maxAPKCtlUncompBytes {
			return nil, errors.New(".PKGINFO exceeds size limit")
		}
		parsed := &apkControlInfo{}
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			k = strings.TrimSpace(k)
			v = strings.TrimSpace(v)
			switch k {
			case "pkgname":
				parsed.PkgName = v
			case "pkgver":
				parsed.PkgVer = v
			case "datahash":
				parsed.DataHash = strings.ToLower(v)
			}
		}
		info = parsed
	}
	if info == nil {
		return nil, errors.New(".PKGINFO missing from APK control stream")
	}
	return info, nil
}

func tarContainsPkgInfo(tarBytes []byte) bool {
	tr := tar.NewReader(bytes.NewReader(tarBytes))
	for i := 0; i < 64; i++ {
		hdr, err := tr.Next()
		if err != nil {
			return false
		}
		clean, err := cleanArchiveMemberPath(hdr.Name)
		if err != nil {
			return false
		}
		if clean == ".PKGINFO" {
			return true
		}
	}
	return false
}

// verifyAndExtractAPKData splits an Alpine APK, enforces optional whole-file SHA-256
// and/or RSA signature + control checksum checks, verifies .PKGINFO datahash (SHA-256)
// over the data stream, and returns the decompressed data tar bytes.
func verifyAndExtractAPKData(
	raw []byte,
	maxDataUncomp int64,
	wantPkgName, wantPkgVer string,
	requireRSASig bool,
	keyName string,
	pub *rsa.PublicKey,
	wantControlChecksum string,
) ([]byte, error) {
	var sigStream, ctlStream, dataStream gzipStream
	if requireRSASig {
		streams, err := splitGzipStreams(raw, 3, []int64{maxAPKSigUncompBytes, maxAPKCtlUncompBytes, maxDataUncomp})
		if err != nil {
			return nil, err
		}
		if len(streams) != 3 {
			return nil, fmt.Errorf("unexpected signed APK gzip stream count %d (want 3)", len(streams))
		}
		sigStream, ctlStream, dataStream = streams[0], streams[1], streams[2]
	} else {
		br := bytes.NewReader(raw)
		first, err := readSingleGzipStream(br, raw, 0, maxAPKCtlUncompBytes)
		if err != nil {
			return nil, err
		}
		if tarContainsPkgInfo(first.decompressed) {
			// 2-stream unsigned APK: stream 0 is control (.PKGINFO), stream 1 is data tar.
			data, err := readSingleGzipStream(br, raw, 1, maxDataUncomp)
			if err != nil {
				return nil, err
			}
			if br.Len() > 0 {
				return nil, errors.New("unexpected trailing data after 2-stream APK")
			}
			ctlStream, dataStream = first, data
		} else {
			// 3-stream signed APK: stream 0 is signature, stream 1 is control, stream 2 is data.
			if int64(len(first.decompressed)) > maxAPKSigUncompBytes {
				return nil, fmt.Errorf("gzip stream 0 decompressed size exceeds %d bytes", maxAPKSigUncompBytes)
			}
			ctl, err := readSingleGzipStream(br, raw, 1, maxAPKCtlUncompBytes)
			if err != nil {
				return nil, err
			}
			data, err := readSingleGzipStream(br, raw, 2, maxDataUncomp)
			if err != nil {
				return nil, err
			}
			if br.Len() > 0 {
				return nil, errors.New("archive has more than 3 gzip streams")
			}
			sigStream, ctlStream, dataStream = first, ctl, data
		}
	}

	if requireRSASig {
		if err := verifyAlpineStreamSignature(sigStream.decompressed, ctlStream.compressed, keyName, pub); err != nil {
			return nil, err
		}
	}
	if wantControlChecksum != "" {
		sum := sha1.Sum(ctlStream.compressed)
		gotC := "Q1" + base64.StdEncoding.EncodeToString(sum[:])
		if subtle.ConstantTimeCompare([]byte(gotC), []byte(wantControlChecksum)) != 1 {
			return nil, fmt.Errorf("APK control checksum mismatch (got %s, want %s)", gotC, wantControlChecksum)
		}
	}

	info, err := parseAPKControlStream(ctlStream.decompressed)
	if err != nil {
		return nil, err
	}
	if wantPkgName != "" && info.PkgName != wantPkgName {
		return nil, fmt.Errorf("APK pkgname %q does not match expected %q", info.PkgName, wantPkgName)
	}
	if wantPkgVer != "" && info.PkgVer != wantPkgVer {
		return nil, fmt.Errorf("APK pkgver %q does not match expected %q", info.PkgVer, wantPkgVer)
	}
	if info.DataHash == "" {
		return nil, errors.New("APK .PKGINFO missing datahash")
	}
	wantDataSum, err := parseSHA256Hex(info.DataHash)
	if err != nil {
		return nil, fmt.Errorf("APK .PKGINFO %w", err)
	}
	gotDataSum := sha256.Sum256(dataStream.compressed)
	if subtle.ConstantTimeCompare(gotDataSum[:], wantDataSum) != 1 {
		return nil, fmt.Errorf("APK data stream SHA-256 mismatch (got %s, want %s)", hex.EncodeToString(gotDataSum[:]), info.DataHash)
	}
	return dataStream.decompressed, nil
}

// extractLinuxKernelImage converts a raw vmlinuz/Image/bzImage/EFI-zboot payload
// into the uncompressed ARM64 Image or x86_64 bzImage expected by vmm-linux/HVF/KVM.
func extractLinuxKernelImage(raw []byte, arch string) ([]byte, error) {
	if len(raw) < 64 {
		return nil, errors.New("kernel payload is too small")
	}
	if arch == GuestArchAMD64 {
		if len(raw) < x86HeaderMinLen {
			return nil, errors.New("x86_64 kernel payload is smaller than bzImage header")
		}
		bootFlag := binary.LittleEndian.Uint16(raw[x86BootFlagOff : x86BootFlagOff+2])
		if bootFlag != x86BootFlag || string(raw[x86HdrMagicOff:x86HdrMagicOff+4]) != "HdrS" {
			return nil, errors.New("x86_64 kernel does not carry valid bzImage HdrS/0xaa55 header")
		}
		return raw, nil
	}

	// ARM64: support EFI zboot ("zimg"), raw uncompressed ARM64 Image ("ARMd"),
	// or plain gzip-compressed ARM64 Image.
	var armImg []byte
	switch {
	case len(raw) >= zbootHeaderMinLen && string(raw[zbootMagicOffset:zbootMagicOffset+4]) == "zimg":
		off := uint64(binary.LittleEndian.Uint32(raw[zbootOffsetField : zbootOffsetField+4]))
		sz := uint64(binary.LittleEndian.Uint32(raw[zbootSizeField : zbootSizeField+4]))
		if off < zbootHeaderMinLen || sz == 0 || off > uint64(len(raw)) || sz > uint64(len(raw))-off {
			return nil, fmt.Errorf("invalid EFI zboot payload bounds (offset=%d size=%d len=%d)", off, sz, len(raw))
		}
		comp := strings.TrimRight(string(raw[zbootCompField:zbootCompField+8]), "\x00")
		payload := raw[off : off+sz]
		var err error
		switch comp {
		case "gzip":
			armImg, err = gunzipBounded(payload, maxZbootUncompBytes)
		case "zstd":
			armImg, err = zstdDecompressBounded(payload, maxZbootUncompBytes)
		default:
			return nil, fmt.Errorf("unsupported EFI zboot compression %q", comp)
		}
		if err != nil {
			return nil, err
		}
	case binary.LittleEndian.Uint32(raw[arm64MagicOffset:arm64MagicOffset+4]) == arm64Magic:
		armImg = raw
	case len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b:
		var err error
		armImg, err = gunzipBounded(raw, maxZbootUncompBytes)
		if err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("unrecognized ARM64 kernel format (expected EFI zboot, uncompressed ARM64 Image, or gzip Image)")
	}
	if len(armImg) < 64 || binary.LittleEndian.Uint32(armImg[arm64MagicOffset:arm64MagicOffset+4]) != arm64Magic {
		return nil, errors.New("extracted ARM64 kernel does not carry valid ARM64 Image magic")
	}
	if binary.LittleEndian.Uint64(armImg[arm64FlagsOffset:arm64FlagsOffset+8])&1 != 0 {
		return nil, errors.New("extracted ARM64 kernel is big-endian (only little-endian is supported)")
	}
	return armImg, nil
}

func gunzipBounded(compressed []byte, maxBytes int64) ([]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, fmt.Errorf("gzip open: %w", err)
	}
	defer gz.Close()
	out, err := io.ReadAll(io.LimitReader(gz, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("gzip decompress: %w", err)
	}
	if int64(len(out)) > maxBytes {
		return nil, fmt.Errorf("decompressed payload exceeds %d byte limit", maxBytes)
	}
	return out, nil
}

func zstdDecompressBounded(compressed []byte, maxBytes int64) ([]byte, error) {
	zr, err := zstd.NewReader(bytes.NewReader(compressed), zstd.WithDecoderMaxWindow(uint64(maxBytes)))
	if err != nil {
		return nil, fmt.Errorf("zstd open: %w", err)
	}
	defer zr.Close()
	out, err := io.ReadAll(io.LimitReader(zr, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("zstd decompress: %w", err)
	}
	if int64(len(out)) > maxBytes {
		return nil, fmt.Errorf("decompressed payload exceeds %d byte limit", maxBytes)
	}
	return out, nil
}

type extractedAlpineKernel struct {
	Vmlinuz []byte
	Modules map[string][]byte // initrd filename "<ord>-<name>.ko" -> decompressed .ko bytes
}

func extractAlpineKernelDataTar(tarBytes []byte) (*extractedAlpineKernel, error) {
	wantMods := make(map[string]initrdModuleSpec, len(alpineInitrdModules)*2)
	for _, m := range alpineInitrdModules {
		wantMods[m.RelPath] = m
		wantMods[m.RelPath+".gz"] = m
	}

	res := &extractedAlpineKernel{
		Modules: make(map[string][]byte),
	}
	tr := tar.NewReader(bytes.NewReader(tarBytes))
	entries := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read linux-virt data tar: %w", err)
		}
		entries++
		if entries > maxKernelTarEntries {
			return nil, fmt.Errorf("linux-virt data tar exceeds %d entries", maxKernelTarEntries)
		}
		if err := rejectSparsePAX(hdr); err != nil {
			return nil, err
		}
		clean, err := cleanArchiveMemberPath(hdr.Name)
		if err != nil {
			return nil, err
		}
		if clean == "" {
			continue
		}

		if clean == "boot/vmlinuz-virt" {
			if len(res.Vmlinuz) > 0 {
				return nil, errors.New("duplicate boot/vmlinuz-virt entry in linux-virt APK")
			}
			if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != 0 {
				return nil, errors.New("boot/vmlinuz-virt is not a regular file")
			}
			if hdr.Size <= 0 || hdr.Size > maxSingleFileBytes {
				return nil, fmt.Errorf("boot/vmlinuz-virt size %d exceeds limit %d", hdr.Size, maxSingleFileBytes)
			}
			b, err := io.ReadAll(io.LimitReader(tr, maxSingleFileBytes+1))
			if err != nil {
				return nil, fmt.Errorf("read boot/vmlinuz-virt: %w", err)
			}
			if int64(len(b)) > maxSingleFileBytes {
				return nil, fmt.Errorf("boot/vmlinuz-virt exceeds %d byte limit", maxSingleFileBytes)
			}
			res.Vmlinuz = b
			continue
		}

		if strings.HasPrefix(clean, "lib/modules/") {
			rest := strings.TrimPrefix(clean, "lib/modules/")
			_, modRel, ok := strings.Cut(rest, "/")
			if !ok {
				continue
			}
			spec, needed := wantMods[modRel]
			if !needed {
				continue
			}
			if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != 0 {
				return nil, fmt.Errorf("module %s is not a regular file", clean)
			}
			if hdr.Size <= 0 || hdr.Size > maxModuleUncompBytes {
				return nil, fmt.Errorf("module %s size %d exceeds limit %d", clean, hdr.Size, maxModuleUncompBytes)
			}
			rawMod, err := io.ReadAll(io.LimitReader(tr, maxModuleUncompBytes+1))
			if err != nil {
				return nil, fmt.Errorf("read module %s: %w", clean, err)
			}
			if int64(len(rawMod)) > maxModuleUncompBytes {
				return nil, fmt.Errorf("module %s exceeds %d byte limit", clean, maxModuleUncompBytes)
			}
			koBytes := rawMod
			if strings.HasSuffix(modRel, ".gz") {
				koBytes, err = gunzipBounded(rawMod, maxModuleUncompBytes)
				if err != nil {
					return nil, fmt.Errorf("decompress module %s: %w", clean, err)
				}
			}
			dstName := spec.Order + "-" + path.Base(spec.RelPath)
			if _, exists := res.Modules[dstName]; exists {
				return nil, fmt.Errorf("duplicate kernel module %s in linux-virt APK", dstName)
			}
			res.Modules[dstName] = koBytes
		}
	}

	if len(res.Vmlinuz) == 0 {
		return nil, errors.New("boot/vmlinuz-virt not found in linux-virt APK")
	}
	return res, nil
}

func extractBusyboxStaticDataTar(tarBytes []byte) ([]byte, error) {
	tr := tar.NewReader(bytes.NewReader(tarBytes))
	entries := 0
	var out []byte
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read busybox-static data tar: %w", err)
		}
		entries++
		if entries > 256 {
			return nil, errors.New("busybox-static data tar exceeds entry limit")
		}
		if err := rejectSparsePAX(hdr); err != nil {
			return nil, err
		}
		clean, err := cleanArchiveMemberPath(hdr.Name)
		if err != nil {
			return nil, err
		}
		if clean != "bin/busybox.static" {
			continue
		}
		if len(out) > 0 {
			return nil, errors.New("duplicate bin/busybox.static entry in busybox-static APK")
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != 0 {
			return nil, errors.New("bin/busybox.static is not a regular file")
		}
		if hdr.Size <= 0 || hdr.Size > maxBusyboxUncompBytes {
			return nil, fmt.Errorf("bin/busybox.static size %d exceeds limit %d", hdr.Size, maxBusyboxUncompBytes)
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxBusyboxUncompBytes+1))
		if err != nil {
			return nil, fmt.Errorf("read bin/busybox.static: %w", err)
		}
		if int64(len(b)) > maxBusyboxUncompBytes {
			return nil, errors.New("bin/busybox.static exceeds size limit")
		}
		out = b
	}
	if len(out) == 0 {
		return nil, errors.New("bin/busybox.static not found in busybox-static APK")
	}
	return out, nil
}

// buildMinimalLinuxInitrd constructs a gzip-compressed SVR4 newc cpio initramfs
// containing static busybox, virtio/ext4 kernel modules, and /init.
func buildMinimalLinuxInitrd(busybox []byte, modules map[string][]byte) ([]byte, error) {
	if len(busybox) == 0 {
		return nil, errors.New("busybox binary is empty")
	}
	if _, ok := modules["01-virtio_blk.ko"]; !ok {
		return nil, errors.New("virtio_blk.ko missing from kernel package")
	}
	if _, ok := modules["14-ext4.ko"]; !ok {
		return nil, errors.New("ext4.ko missing from kernel package")
	}

	var out bytes.Buffer
	gz, err := gzip.NewWriterLevel(&out, gzip.BestSpeed)
	if err != nil {
		return nil, err
	}
	ino := uint32(1)
	writeEntry := func(name string, mode uint32, nlink uint32, body []byte) error {
		if strings.ContainsRune(name, 0) {
			return fmt.Errorf("cpio entry name %q contains NUL byte", name)
		}
		if uint64(len(name))+1 > math.MaxUint32 {
			return fmt.Errorf("cpio entry name exceeds uint32 length")
		}
		if uint64(len(body)) > math.MaxUint32 {
			return fmt.Errorf("cpio entry %q exceeds uint32 body length", name)
		}
		nameBytes := append([]byte(name), 0)
		hdr := fmt.Sprintf("070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x",
			ino, mode, 0, 0, nlink, 0, uint32(len(body)), 0, 0, 0, 0, uint32(len(nameBytes)), 0)
		ino++
		if _, err := gz.Write([]byte(hdr)); err != nil {
			return err
		}
		if _, err := gz.Write(nameBytes); err != nil {
			return err
		}
		if pad := (4 - ((len(hdr) + len(nameBytes)) % 4)) % 4; pad > 0 {
			if _, err := gz.Write(make([]byte, pad)); err != nil {
				return err
			}
		}
		if len(body) > 0 {
			if _, err := gz.Write(body); err != nil {
				return err
			}
			if pad := (4 - (len(body) % 4)) % 4; pad > 0 {
				if _, err := gz.Write(make([]byte, pad)); err != nil {
					return err
				}
			}
		}
		return nil
	}

	const (
		cpioModeDir     = 0o040755
		cpioModeRegExec = 0o100755
		cpioModeRegFile = 0o100644
		cpioModeSymlink = 0o120777
	)

	for _, dir := range []string{"bin", "dev", "lib", "lib/modules", "newroot", "proc", "sys"} {
		if err := writeEntry(dir, cpioModeDir, 2, nil); err != nil {
			_ = gz.Close()
			return nil, err
		}
	}
	if err := writeEntry("bin/busybox", cpioModeRegExec, 1, busybox); err != nil {
		_ = gz.Close()
		return nil, err
	}
	applets := []string{"blkid", "cat", "chmod", "cp", "findfs", "insmod", "mkdir", "mknod", "mount", "rm", "sh", "sleep", "switch_root", "umount", "usleep"}
	for _, app := range applets {
		if err := writeEntry("bin/"+app, cpioModeSymlink, 1, []byte("busybox")); err != nil {
			_ = gz.Close()
			return nil, err
		}
	}

	modNames := make([]string, 0, len(modules))
	for name := range modules {
		modNames = append(modNames, name)
	}
	sort.Strings(modNames)
	for _, name := range modNames {
		if err := writeEntry("lib/modules/"+name, cpioModeRegFile, 1, modules[name]); err != nil {
			_ = gz.Close()
			return nil, err
		}
	}

	if err := writeEntry("init", cpioModeRegExec, 1, []byte(alpineInitrdInitScript)); err != nil {
		_ = gz.Close()
		return nil, err
	}

	// SVR4 newc trailer record (ino=0, mode=0, nlink=1).
	ino = 0
	if err := writeEntry("TRAILER!!!", 0, 1, nil); err != nil {
		_ = gz.Close()
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// extractKernelTarBundle unpacks a custom tar or tar.gz bundle containing "kernel"
// (and optionally "initrd.cpio"), rejecting traversal, symlinks, and oversized entries.
func extractKernelTarBundle(raw []byte, arch string) (kernelBytes, initrdBytes []byte, err error) {
	var tarStream []byte
	if len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		tarStream, err = gunzipBounded(raw, maxAPKDataUncompBytes)
		if err != nil {
			return nil, nil, fmt.Errorf("decompress kernel bundle: %w", err)
		}
	} else {
		tarStream = raw
	}

	tr := tar.NewReader(bytes.NewReader(tarStream))
	entries := 0
	var seenKernel, seenInitrd bool
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("read kernel bundle tar: %w", err)
		}
		entries++
		if entries > maxKernelTarEntries {
			return nil, nil, fmt.Errorf("kernel bundle tar exceeds %d entries", maxKernelTarEntries)
		}
		if err := rejectSparsePAX(hdr); err != nil {
			return nil, nil, err
		}
		clean, err := cleanArchiveMemberPath(hdr.Name)
		if err != nil {
			return nil, nil, err
		}
		if clean == "" {
			continue
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != 0 && hdr.Typeflag != tar.TypeDir {
			return nil, nil, fmt.Errorf("kernel bundle entry %q has disallowed file type %q", hdr.Name, hdr.Typeflag)
		}
		switch clean {
		case "kernel", "boot/vmlinuz-virt":
			if seenKernel {
				return nil, nil, fmt.Errorf("duplicate kernel entry %q in kernel bundle tar", clean)
			}
			if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != 0 {
				return nil, nil, fmt.Errorf("kernel bundle entry %q is not a regular file", clean)
			}
			if hdr.Size <= 0 || hdr.Size > maxSingleFileBytes {
				return nil, nil, fmt.Errorf("kernel bundle entry %q size %d exceeds limit %d", clean, hdr.Size, maxSingleFileBytes)
			}
			b, err := io.ReadAll(io.LimitReader(tr, maxSingleFileBytes+1))
			if err != nil {
				return nil, nil, err
			}
			if int64(len(b)) > maxSingleFileBytes {
				return nil, nil, fmt.Errorf("kernel bundle entry %q exceeds %d bytes", clean, maxSingleFileBytes)
			}
			kernelBytes, err = extractLinuxKernelImage(b, arch)
			if err != nil {
				return nil, nil, err
			}
			seenKernel = true
		case "initrd.cpio":
			if seenInitrd {
				return nil, nil, errors.New("duplicate initrd.cpio entry in kernel bundle tar")
			}
			if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != 0 {
				return nil, nil, errors.New("kernel bundle initrd.cpio is not a regular file")
			}
			if hdr.Size <= 0 || hdr.Size > maxInitrdDownloadBytes {
				return nil, nil, fmt.Errorf("kernel bundle initrd.cpio size %d exceeds limit %d", hdr.Size, maxInitrdDownloadBytes)
			}
			b, err := io.ReadAll(io.LimitReader(tr, maxInitrdDownloadBytes+1))
			if err != nil {
				return nil, nil, err
			}
			if int64(len(b)) > maxInitrdDownloadBytes {
				return nil, nil, fmt.Errorf("kernel bundle initrd.cpio exceeds %d bytes", maxInitrdDownloadBytes)
			}
			initrdBytes = b
			seenInitrd = true
		}
	}
	if !seenKernel || len(kernelBytes) == 0 {
		return nil, nil, errors.New("kernel bundle tar does not contain a kernel entry")
	}
	return kernelBytes, initrdBytes, nil
}

func isTarArchiveBytes(raw []byte) bool {
	return len(raw) >= 265 && string(raw[257:262]) == "ustar"
}

func writeKernelFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-"+filepath.Base(path)+"-")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

func syncDirBestEffort(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

// ensureLinuxKernel downloads, verifies, extracts, and atomically installs a
// minimal Linux kernel + initrd into $KIDO_HOME/kernels/linux-<arch>/.
func (r *Runtime) ensureLinuxKernel(ctx context.Context, arch string, progress io.Writer) (kernelPath, initrdPath string, err error) {
	normArch, err := NormalizeGuestArch(arch)
	if err != nil {
		return "", "", err
	}
	kernelsRoot := filepath.Join(r.Home, "kernels")
	if err := os.MkdirAll(kernelsRoot, 0o700); err != nil {
		return "", "", fmt.Errorf("create kernels dir: %w", err)
	}
	if err := checkPrivateDir(kernelsRoot, false); err != nil {
		return "", "", err
	}
	excludeFromTimeMachine(kernelsRoot)
	unlock, err := lock(filepath.Join(kernelsRoot, ".linux-"+normArch+".lock"))
	if err != nil {
		return "", "", fmt.Errorf("lock kernel cache: %w", err)
	}
	defer unlock()

	destDir := filepath.Join(kernelsRoot, "linux-"+normArch)
	if _, lerr := os.Lstat(destDir); lerr == nil {
		if err := checkPrivateDir(destDir, false); err != nil {
			return "", "", err
		}
	}
	destKernel := filepath.Join(destDir, "kernel")
	destInitrd := filepath.Join(destDir, "initrd.cpio")

	// Re-check after acquiring lock in case a concurrent process already provisioned it.
	if isRegularFile(destKernel) {
		if det, derr := DetectLinuxKernelArch(destKernel); derr == nil && det == normArch {
			if isRegularFile(destInitrd) {
				return destKernel, destInitrd, nil
			}
			return destKernel, "", nil
		}
	}

	client := newKernelHTTPClient()
	var kernelBytes, initrdBytes []byte

	if customURL := envArchLookup("KIDO_KERNEL_URL", normArch); customURL != "" {
		kernelBytes, initrdBytes, err = fetchCustomLinuxKernel(ctx, client, normArch, customURL, progress)
		if err != nil {
			return "", "", err
		}
	} else {
		kernelBytes, initrdBytes, err = fetchAlpineLinuxKernel(ctx, client, normArch, progress)
		if err != nil {
			return "", "", err
		}
	}

	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return "", "", fmt.Errorf("create kernel dir %s: %w", destDir, err)
	}
	if err := checkPrivateDir(destDir, false); err != nil {
		return "", "", err
	}

	// Write and validate extracted kernel on disk before publishing atomically.
	stageKernel, err := os.CreateTemp(destDir, ".tmp-kernel-verify-")
	if err != nil {
		return "", "", err
	}
	stageKernelPath := stageKernel.Name()
	defer os.Remove(stageKernelPath)
	if _, err := stageKernel.Write(kernelBytes); err != nil {
		stageKernel.Close()
		return "", "", err
	}
	if err := stageKernel.Chmod(0o600); err != nil {
		stageKernel.Close()
		return "", "", err
	}
	if err := stageKernel.Sync(); err != nil {
		stageKernel.Close()
		return "", "", err
	}
	if err := stageKernel.Close(); err != nil {
		return "", "", err
	}

	detArch, err := DetectLinuxKernelArch(stageKernelPath)
	if err != nil {
		return "", "", fmt.Errorf("downloaded Linux %s kernel failed validation: %w", normArch, err)
	}
	if detArch != normArch {
		return "", "", fmt.Errorf("downloaded kernel arch is %s, expected %s", detArch, normArch)
	}

	// Publish initrd.cpio BEFORE kernel so lockless readers never see a new kernel
	// paired with a missing or stale initrd.
	if len(initrdBytes) > 0 {
		if err := writeKernelFileAtomic(destInitrd, initrdBytes, 0o600); err != nil {
			return "", "", fmt.Errorf("install initrd.cpio: %w", err)
		}
	} else {
		if err := writeKernelFileAtomic(destInitrd, emptyInitrdCpio(), 0o600); err != nil {
			return "", "", fmt.Errorf("install empty initrd.cpio: %w", err)
		}
	}
	if err := os.Rename(stageKernelPath, destKernel); err != nil {
		return "", "", fmt.Errorf("install kernel: %w", err)
	}
	syncDirBestEffort(destDir)

	if progress != nil {
		fmt.Fprintf(progress, "Installed Linux %s kernel to %s\n", normArch, destDir)
	}
	return destKernel, destInitrd, nil
}

func fetchCustomLinuxKernel(ctx context.Context, client *http.Client, arch, kernelURL string, progress io.Writer) (kernelBytes, initrdBytes []byte, err error) {
	parsedURL, err := validateDownloadURL(kernelURL)
	if err != nil {
		return nil, nil, err
	}
	wantSHA := envArchLookup("KIDO_KERNEL_SHA256", arch)
	if wantSHA == "" {
		return nil, nil, errors.New("KIDO_KERNEL_URL requires KIDO_KERNEL_SHA256 for SHA-256 verification")
	}
	if progress != nil {
		fmt.Fprintf(progress, "Downloading Linux %s kernel from %s...\n", arch, parsedURL.Redacted())
	}
	raw, err := downloadVerifiedBytes(ctx, client, kernelURL, maxKernelDownloadBytes, wantSHA)
	if err != nil {
		return nil, nil, err
	}

	initrdURL := envArchLookup("KIDO_INITRD_URL", arch)
	if initrdURL != "" {
		wantInitrdSHA := envArchLookup("KIDO_INITRD_SHA256", arch)
		if wantInitrdSHA == "" {
			return nil, nil, errors.New("KIDO_INITRD_URL requires KIDO_INITRD_SHA256 for SHA-256 verification")
		}
		initrdBytes, err = downloadVerifiedBytes(ctx, client, initrdURL, maxInitrdDownloadBytes, wantInitrdSHA)
		if err != nil {
			return nil, nil, err
		}
	}

	// Detect format from URL path (ignoring presigned query parameters): Alpine APK,
	// tar/tar.gz bundle, or raw/zboot/gzip kernel binary.
	lowPath := strings.ToLower(parsedURL.Path)
	if strings.HasSuffix(lowPath, ".apk") {
		dataTar, err := verifyAndExtractAPKData(raw, maxAPKDataUncompBytes, "", "", false, "", nil, "")
		if err != nil {
			return nil, nil, fmt.Errorf("extract kernel APK: %w", err)
		}
		extracted, err := extractAlpineKernelDataTar(dataTar)
		if err != nil {
			return nil, nil, err
		}
		kernelBytes, err = extractLinuxKernelImage(extracted.Vmlinuz, arch)
		if err != nil {
			return nil, nil, err
		}
		if len(initrdBytes) == 0 {
			busybox, berr := fetchCustomOrAlpineBusybox(ctx, client, arch)
			if berr != nil {
				return nil, nil, berr
			}
			initrdBytes, err = buildMinimalLinuxInitrd(busybox, extracted.Modules)
			if err != nil {
				return nil, nil, err
			}
		}
		return kernelBytes, initrdBytes, nil
	}

	if strings.HasSuffix(lowPath, ".tar.gz") || strings.HasSuffix(lowPath, ".tgz") || strings.HasSuffix(lowPath, ".tar") || isTarArchiveBytes(raw) {
		kb, ib, terr := extractKernelTarBundle(raw, arch)
		if terr != nil {
			return nil, nil, terr
		}
		if len(initrdBytes) == 0 {
			initrdBytes = ib
		}
		return kb, initrdBytes, nil
	}

	// If gzip-compressed, inspect whether decompressed content is a tar bundle or a kernel Image.
	if len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		uncomp, gerr := gunzipBounded(raw, maxAPKDataUncompBytes)
		if gerr != nil {
			return nil, nil, fmt.Errorf("decompress custom kernel download: %w", gerr)
		}
		if isTarArchiveBytes(uncomp) {
			kb, ib, terr := extractKernelTarBundle(uncomp, arch)
			if terr != nil {
				return nil, nil, terr
			}
			if len(initrdBytes) == 0 {
				initrdBytes = ib
			}
			return kb, initrdBytes, nil
		}
		kb, kerr := extractLinuxKernelImage(uncomp, arch)
		if kerr != nil {
			return nil, nil, kerr
		}
		return kb, initrdBytes, nil
	}

	kernelBytes, err = extractLinuxKernelImage(raw, arch)
	if err != nil {
		return nil, nil, err
	}
	return kernelBytes, initrdBytes, nil
}

func newAlpineIndexLoader(ctx context.Context, client *http.Client, mirror string, spec alpineArchSpec) func() (map[string]alpineIndexEntry, error) {
	var indexCache map[string]alpineIndexEntry
	return func() (map[string]alpineIndexEntry, error) {
		if indexCache != nil {
			return indexCache, nil
		}
		pub, err := parseRSAPublicKeyPEM(spec.PubKeyPEM)
		if err != nil {
			return nil, err
		}
		idxURL := fmt.Sprintf("%s/%s/APKINDEX.tar.gz", mirror, spec.APKArch)
		rawIdx, err := downloadVerifiedBytes(ctx, client, idxURL, maxAPKIndexCompBytes, "")
		if err != nil {
			return nil, fmt.Errorf("fetch Alpine APKINDEX: %w", err)
		}
		streams, err := splitGzipStreams(rawIdx, 2, []int64{maxAPKSigUncompBytes, maxAPKIndexUncompBytes})
		if err != nil {
			return nil, fmt.Errorf("decode Alpine APKINDEX: %w", err)
		}
		if len(streams) != 2 {
			return nil, fmt.Errorf("unexpected Alpine APKINDEX stream count %d (want 2)", len(streams))
		}
		if err := verifyAlpineStreamSignature(streams[0].decompressed, streams[1].compressed, spec.KeyName, pub); err != nil {
			return nil, fmt.Errorf("verify Alpine APKINDEX signature: %w", err)
		}
		parsed, err := parseAlpineAPKIndex(streams[1].decompressed, map[string]bool{
			"linux-virt":     true,
			"busybox-static": true,
		})
		if err != nil {
			return nil, err
		}
		indexCache = parsed
		return indexCache, nil
	}
}

func fetchCustomOrAlpineBusybox(ctx context.Context, client *http.Client, arch string) ([]byte, error) {
	if bbURL := envArchLookup("KIDO_BUSYBOX_URL", arch); bbURL != "" {
		wantSHA := envArchLookup("KIDO_BUSYBOX_SHA256", arch)
		if wantSHA == "" {
			return nil, errors.New("KIDO_BUSYBOX_URL requires KIDO_BUSYBOX_SHA256 for SHA-256 verification")
		}
		raw, err := downloadVerifiedBytes(ctx, client, bbURL, maxBusyboxCompBytes, wantSHA)
		if err != nil {
			return nil, err
		}
		dataTar, err := verifyAndExtractAPKData(raw, maxBusyboxUncompBytes, "busybox-static", "", false, "", nil, "")
		if err != nil {
			return nil, err
		}
		bb, err := extractBusyboxStaticDataTar(dataTar)
		if err != nil {
			return nil, err
		}
		if err := validateStaticELFBytes(bb, arch, "busybox.static"); err != nil {
			return nil, err
		}
		return bb, nil
	}
	spec, ok := alpineV321Specs[arch]
	if !ok {
		return nil, fmt.Errorf("no Alpine kernel spec for arch %q", arch)
	}
	mirror := alpineMirrorBase()
	if _, err := validateDownloadURL(mirror); err != nil {
		return nil, err
	}
	loadIndex := newAlpineIndexLoader(ctx, client, mirror, spec)
	_, bbData, err := downloadAlpinePackage(ctx, client, mirror, spec, spec.BusyboxPkg, maxBusyboxCompBytes, maxBusyboxUncompBytes, loadIndex)
	if err != nil {
		return nil, err
	}
	bb, err := extractBusyboxStaticDataTar(bbData)
	if err != nil {
		return nil, err
	}
	if err := validateStaticELFBytes(bb, arch, "busybox.static"); err != nil {
		return nil, err
	}
	return bb, nil
}

func alpineMirrorBase() string {
	if m := strings.TrimSpace(os.Getenv("KIDO_ALPINE_MIRROR")); m != "" {
		return strings.TrimRight(m, "/")
	}
	return defaultAlpineMirror
}

// fetchAlpineLinuxKernel downloads and cryptographically verifies Alpine Linux
// linux-virt + busybox-static packages for arch and builds a bootable kernel + initrd.
func fetchAlpineLinuxKernel(ctx context.Context, client *http.Client, arch string, progress io.Writer) (kernelBytes, initrdBytes []byte, err error) {
	spec, ok := alpineV321Specs[arch]
	if !ok {
		return nil, nil, fmt.Errorf("automatic Linux kernel provisioning is not supported for arch %q", arch)
	}
	return fetchAlpineLinuxKernelWithSpec(ctx, client, arch, alpineMirrorBase(), spec, progress)
}

func fetchAlpineLinuxKernelWithSpec(ctx context.Context, client *http.Client, arch, mirror string, spec alpineArchSpec, progress io.Writer) (kernelBytes, initrdBytes []byte, err error) {
	if _, err := validateDownloadURL(mirror); err != nil {
		return nil, nil, err
	}
	if progress != nil {
		fmt.Fprintf(progress, "No local Linux %s kernel found; downloading verified Alpine linux-virt (%s)...\n", arch, spec.APKArch)
	}

	loadIndex := newAlpineIndexLoader(ctx, client, mirror, spec)

	_, kernelDataTar, err := downloadAlpinePackage(ctx, client, mirror, spec, spec.KernelPkg, maxKernelDownloadBytes, maxAPKDataUncompBytes, loadIndex)
	if err != nil {
		return nil, nil, fmt.Errorf("fetch Alpine linux-virt (%s): %w", spec.APKArch, err)
	}
	extracted, err := extractAlpineKernelDataTar(kernelDataTar)
	if err != nil {
		return nil, nil, err
	}
	kernelBytes, err = extractLinuxKernelImage(extracted.Vmlinuz, arch)
	if err != nil {
		return nil, nil, err
	}

	_, busyboxDataTar, err := downloadAlpinePackage(ctx, client, mirror, spec, spec.BusyboxPkg, maxBusyboxCompBytes, maxBusyboxUncompBytes, loadIndex)
	if err != nil {
		return nil, nil, fmt.Errorf("fetch Alpine busybox-static (%s): %w", spec.APKArch, err)
	}
	busyboxBytes, err := extractBusyboxStaticDataTar(busyboxDataTar)
	if err != nil {
		return nil, nil, err
	}
	if err := validateStaticELFBytes(busyboxBytes, arch, "busybox.static"); err != nil {
		return nil, nil, err
	}

	initrdBytes, err = buildMinimalLinuxInitrd(busyboxBytes, extracted.Modules)
	if err != nil {
		return nil, nil, fmt.Errorf("build Linux initrd: %w", err)
	}
	return kernelBytes, initrdBytes, nil
}

// compareAlpineVersion compares two Alpine APK version strings (e.g. 6.12.120-r0 vs 6.12.119-r0),
// returning -1 if a < b, 0 if a == b, and 1 if a > b.
func compareAlpineVersion(a, b string) int {
	aBase, aRevStr, aHasRev := strings.Cut(a, "-r")
	bBase, bRevStr, bHasRev := strings.Cut(b, "-r")
	if cmp := compareVersionTokens(aBase, bBase); cmp != 0 {
		return cmp
	}
	if aHasRev != bHasRev {
		if aHasRev {
			return 1
		}
		return -1
	}
	if aHasRev {
		aRev, aErr := strconv.ParseUint(aRevStr, 10, 64)
		bRev, bErr := strconv.ParseUint(bRevStr, 10, 64)
		if aErr == nil && bErr == nil {
			if aRev < bRev {
				return -1
			}
			if aRev > bRev {
				return 1
			}
			return 0
		}
		return strings.Compare(aRevStr, bRevStr)
	}
	return 0
}

func compareVersionTokens(a, b string) int {
	ia, ib := 0, 0
	for ia < len(a) || ib < len(b) {
		for ia < len(a) && (a[ia] == '.' || a[ia] == '_' || a[ia] == '-' || a[ia] == '+') {
			ia++
		}
		for ib < len(b) && (b[ib] == '.' || b[ib] == '_' || b[ib] == '-' || b[ib] == '+') {
			ib++
		}
		if ia >= len(a) && ib >= len(b) {
			return 0
		}
		if ia >= len(a) {
			return -1
		}
		if ib >= len(b) {
			return 1
		}
		da := a[ia] >= '0' && a[ia] <= '9'
		db := b[ib] >= '0' && b[ib] <= '9'
		if da && db {
			ja := ia
			for ja < len(a) && a[ja] >= '0' && a[ja] <= '9' {
				ja++
			}
			jb := ib
			for jb < len(b) && b[jb] >= '0' && b[jb] <= '9' {
				jb++
			}
			na := strings.TrimLeft(a[ia:ja], "0")
			nb := strings.TrimLeft(b[ib:jb], "0")
			if len(na) != len(nb) {
				if len(na) < len(nb) {
					return -1
				}
				return 1
			}
			if cmp := strings.Compare(na, nb); cmp != 0 {
				return cmp
			}
			ia, ib = ja, jb
		} else {
			ja := ia
			for ja < len(a) && !(a[ja] >= '0' && a[ja] <= '9') && a[ja] != '.' && a[ja] != '_' && a[ja] != '-' && a[ja] != '+' {
				ja++
			}
			jb := ib
			for jb < len(b) && !(b[jb] >= '0' && b[jb] <= '9') && b[jb] != '.' && b[jb] != '_' && b[jb] != '-' && b[jb] != '+' {
				jb++
			}
			if cmp := strings.Compare(a[ia:ja], b[ib:jb]); cmp != 0 {
				return cmp
			}
			ia, ib = ja, jb
		}
	}
	return 0
}

// downloadAlpinePackage tries the pinned SHA-256 package URL first. Only on HTTP 404
// (point release rotated out on the mirror) does it fall back to the RSA-signed APKINDEX.
func downloadAlpinePackage(
	ctx context.Context,
	client *http.Client,
	mirror string,
	spec alpineArchSpec,
	pinned alpinePinnedPkg,
	maxCompBytes, maxUncompBytes int64,
	loadIndex func() (map[string]alpineIndexEntry, error),
) (version string, dataTar []byte, err error) {
	pinnedURL := fmt.Sprintf("%s/%s/%s-%s.apk", mirror, spec.APKArch, pinned.Name, pinned.Version)
	raw, dlErr := downloadVerifiedBytes(ctx, client, pinnedURL, maxCompBytes, pinned.SHA256)
	if dlErr == nil {
		dataTar, err = verifyAndExtractAPKData(raw, maxUncompBytes, pinned.Name, pinned.Version, false, "", nil, "")
		if err != nil {
			return "", nil, err
		}
		return pinned.Version, dataTar, nil
	}
	if !errors.Is(dlErr, errHTTPNotFound) || loadIndex == nil {
		return "", nil, dlErr
	}

	// Pinned patch release rotated off mirror: resolve latest via RSA-signed APKINDEX.
	idx, err := loadIndex()
	if err != nil {
		return "", nil, err
	}
	entry, ok := idx[pinned.Name]
	if !ok {
		return "", nil, fmt.Errorf("package %s not found in signed APKINDEX", pinned.Name)
	}
	if compareAlpineVersion(entry.Version, pinned.Version) < 0 {
		return "", nil, fmt.Errorf("refusing downgrade of %s from pinned %s to older APKINDEX version %s", entry.Name, pinned.Version, entry.Version)
	}
	if entry.PackageSize > maxCompBytes {
		return "", nil, fmt.Errorf("package %s-%s size %d exceeds limit %d", entry.Name, entry.Version, entry.PackageSize, maxCompBytes)
	}
	pub, err := parseRSAPublicKeyPEM(spec.PubKeyPEM)
	if err != nil {
		return "", nil, err
	}
	latestURL := fmt.Sprintf("%s/%s/%s-%s.apk", mirror, spec.APKArch, entry.Name, entry.Version)
	raw, err = downloadVerifiedBytes(ctx, client, latestURL, maxCompBytes, "")
	if err != nil {
		return "", nil, err
	}
	if entry.PackageSize > 0 && int64(len(raw)) != entry.PackageSize {
		return "", nil, fmt.Errorf("package %s-%s length %d does not match signed APKINDEX size %d", entry.Name, entry.Version, len(raw), entry.PackageSize)
	}
	dataTar, err = verifyAndExtractAPKData(raw, maxUncompBytes, entry.Name, entry.Version, true, spec.KeyName, pub, entry.Checksum)
	if err != nil {
		return "", nil, err
	}
	return entry.Version, dataTar, nil
}
