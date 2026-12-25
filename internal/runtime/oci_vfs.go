package runtime

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/kido-sh/kido/internal/engine"
	"github.com/kido-sh/kido/internal/registry"
	"github.com/kido-sh/kido/internal/zstd"
)

const (
	vfsKindReg     = 1
	vfsKindDir     = 2
	vfsKindSymlink = 3

	vfsMaxPathLen    = 4096
	vfsMaxNameLen    = 255
	vfsMaxLinkLen    = 4095 // fits NUL-terminated inside one 4 KiB ext4 block
	vfsMaxDepth      = 128
	vfsMaxSymHops    = 40
	vfsMaxEntries    = 2_000_000
	vfsMaxTotalBytes = 64 << 30
	vfsMaxFileBytes  = 32 << 30
	vfsMaxLayerCount = 256
	vfsMaxManifest   = 4 << 20
	vfsMaxConfig     = 4 << 20
	vfsMaxIndexDepth = 2
	vfsMaxOuterItems = 10_000
)

type vfsNode struct {
	kind     int
	mode     uint32 // 0o7777 permission + special bits (suid/sgid/sticky)
	uid      uint32
	gid      uint32
	mtime    int64
	size     int64
	nlink    uint32
	dataPath string // for vfsKindReg (empty when size == 0)
	linkDest string // for vfsKindSymlink
	children map[string]*vfsDirEntry
}

type vfsDirEntry struct {
	node     *vfsNode
	layerIdx int
}

type vfsTree struct {
	root           *vfsNode
	dataDir        string
	fileSeq        int64
	entryCount     int
	totalBytes     int64
	streamBytes    int64
	extractedBytes int64
	maxBytes       int64
	maxEntries     int
	curLayerIdx    int
}

func newVFSTree(dataDir string, maxBytes int64) (*vfsTree, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	if maxBytes <= 0 || maxBytes > vfsMaxTotalBytes {
		maxBytes = vfsMaxTotalBytes
	}
	now := time.Now().Unix()
	root := &vfsNode{
		kind:     vfsKindDir,
		mode:     0o755,
		mtime:    now,
		nlink:    2,
		children: map[string]*vfsDirEntry{},
	}
	return &vfsTree{
		root:       root,
		dataDir:    dataDir,
		maxBytes:   maxBytes,
		maxEntries: vfsMaxEntries,
	}, nil
}

// cleanVFSPath validates and splits an archive entry path inside rootfs.
// Returns (nil, nil) for the root directory itself ("", ".", "/").
func cleanVFSPath(raw string) ([]string, error) {
	if strings.ContainsRune(raw, 0) {
		return nil, fmt.Errorf("invalid archive path %q: contains NUL byte", Sanitize(raw))
	}
	if len(raw) > vfsMaxPathLen {
		return nil, fmt.Errorf("archive path exceeds %d bytes", vfsMaxPathLen)
	}
	s := strings.TrimLeft(raw, "/")
	for strings.HasPrefix(s, "./") {
		s = strings.TrimPrefix(s, "./")
		s = strings.TrimLeft(s, "/")
	}
	s = strings.TrimRight(s, "/")
	if s == "" || s == "." {
		return nil, nil
	}
	parts := strings.Split(s, "/")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" || p == "." {
			continue
		}
		if p == ".." {
			return nil, fmt.Errorf("archive entry %q escapes rootfs", Sanitize(raw))
		}
		if len(p) > vfsMaxNameLen {
			return nil, fmt.Errorf("archive path component exceeds %d bytes", vfsMaxNameLen)
		}
		out = append(out, p)
	}
	if len(out) > vfsMaxDepth {
		return nil, fmt.Errorf("archive path depth exceeds %d", vfsMaxDepth)
	}
	return out, nil
}

// resolveNode walks a relative rootfs path inside the virtual tree.
// If followFinal is true, a trailing symlink is also resolved.
func (t *vfsTree) resolveNode(rel string, followFinal bool) (*vfsNode, error) {
	parts, err := cleanVFSPath(rel)
	if err != nil {
		return nil, err
	}
	return t.walkParts(parts, followFinal, 0)
}

func (t *vfsTree) walkParts(parts []string, followFinal bool, hops int) (*vfsNode, error) {
	if hops > vfsMaxSymHops {
		return nil, errors.New("too many levels of symbolic links in rootfs")
	}
	if len(parts) > vfsMaxDepth {
		return nil, fmt.Errorf("path depth exceeds %d after symlink resolution", vfsMaxDepth)
	}
	cur := t.root
	var curPath []string
	for i, name := range parts {
		if cur.kind != vfsKindDir {
			return nil, fmt.Errorf("%q is not a directory", strings.Join(curPath, "/"))
		}
		de, ok := cur.children[name]
		if !ok {
			return nil, os.ErrNotExist
		}
		isLast := i == len(parts)-1
		if de.node.kind == vfsKindSymlink && (!isLast || followFinal) {
			nextParts, err := resolveSymlinkInRoot(curPath, de.node.linkDest)
			if err != nil {
				return nil, err
			}
			rem := make([]string, 0, len(nextParts)+len(parts)-i-1)
			rem = append(rem, nextParts...)
			rem = append(rem, parts[i+1:]...)
			if len(rem) > vfsMaxDepth {
				return nil, fmt.Errorf("path depth exceeds %d after symlink resolution", vfsMaxDepth)
			}
			return t.walkParts(rem, followFinal, hops+1)
		}
		cur = de.node
		curPath = append(curPath, name)
	}
	return cur, nil
}

// resolveSymlinkInRoot resolves linkDest relative to baseDir strictly inside virtual rootfs.
// A relative symlink that climbs past virtual root "/" fails-closed.
func resolveSymlinkInRoot(baseDir []string, linkDest string) ([]string, error) {
	if strings.ContainsRune(linkDest, 0) {
		return nil, errors.New("symlink target contains NUL byte")
	}
	if len(linkDest) > vfsMaxLinkLen {
		return nil, fmt.Errorf("symlink target exceeds %d bytes", vfsMaxLinkLen)
	}
	var stack []string
	raw := linkDest
	if !strings.HasPrefix(raw, "/") {
		stack = append(stack, baseDir...)
	} else {
		raw = strings.TrimLeft(raw, "/")
	}
	for _, seg := range strings.Split(raw, "/") {
		switch seg {
		case "", ".":
			continue
		case "..":
			if len(stack) == 0 {
				return nil, fmt.Errorf("symlink %q escapes rootfs", Sanitize(linkDest))
			}
			stack = stack[:len(stack)-1]
		default:
			if len(seg) > vfsMaxNameLen {
				return nil, errors.New("symlink target component too long")
			}
			stack = append(stack, seg)
			if len(stack) > vfsMaxDepth {
				return nil, errors.New("symlink resolution depth exceeded")
			}
		}
	}
	return stack, nil
}

// ensureParentDir resolves or creates parent directories inside virtual rootfs, following
// in-bounds directory symlinks (e.g. merged-/usr /sbin -> usr/sbin) while refusing escapes.
func (t *vfsTree) ensureParentDir(parts []string, hops int) (*vfsNode, error) {
	if hops > vfsMaxSymHops {
		return nil, errors.New("too many levels of symbolic links in rootfs")
	}
	if len(parts) > vfsMaxDepth {
		return nil, fmt.Errorf("path depth exceeds %d after symlink resolution", vfsMaxDepth)
	}
	cur := t.root
	var curPath []string
	for i, name := range parts {
		if cur.kind != vfsKindDir {
			return nil, fmt.Errorf("cannot create directory under non-directory %q", strings.Join(curPath, "/"))
		}
		de, ok := cur.children[name]
		if !ok {
			child := &vfsNode{
				kind:     vfsKindDir,
				mode:     0o755,
				mtime:    cur.mtime,
				nlink:    2,
				children: map[string]*vfsDirEntry{},
			}
			cur.children[name] = &vfsDirEntry{node: child, layerIdx: t.curLayerIdx}
			cur.nlink++
			cur = child
			curPath = append(curPath, name)
			continue
		}
		if de.node.kind == vfsKindSymlink {
			nextParts, err := resolveSymlinkInRoot(curPath, de.node.linkDest)
			if err != nil {
				return nil, err
			}
			rem := make([]string, 0, len(nextParts)+len(parts)-i-1)
			rem = append(rem, nextParts...)
			rem = append(rem, parts[i+1:]...)
			if len(rem) > vfsMaxDepth {
				return nil, fmt.Errorf("path depth exceeds %d after symlink resolution", vfsMaxDepth)
			}
			return t.ensureParentDir(rem, hops+1)
		}
		if de.node.kind != vfsKindDir {
			return nil, fmt.Errorf("path component %q exists and is not a directory", strings.Join(append(curPath, name), "/"))
		}
		cur = de.node
		curPath = append(curPath, name)
	}
	return cur, nil
}

func (t *vfsTree) detachEntry(parent *vfsNode, name string) {
	de, ok := parent.children[name]
	if !ok {
		return
	}
	delete(parent.children, name)
	if de.node.kind == vfsKindDir {
		if parent.nlink > 2 {
			parent.nlink--
		}
		t.releaseSubtree(de.node)
		return
	}
	t.releaseNode(de.node)
}

func (t *vfsTree) releaseSubtree(dir *vfsNode) {
	for name, de := range dir.children {
		delete(dir.children, name)
		if de.node.kind == vfsKindDir {
			t.releaseSubtree(de.node)
		} else {
			t.releaseNode(de.node)
		}
	}
}

func (t *vfsTree) releaseNode(n *vfsNode) {
	if n.nlink > 0 {
		n.nlink--
	}
	if n.nlink == 0 && n.kind == vfsKindReg && n.dataPath != "" {
		_ = os.Remove(n.dataPath)
		if t.totalBytes >= n.size {
			t.totalBytes -= n.size
		}
		n.dataPath = ""
	}
}

// pruneLowerLayer removes every descendant originating from layers < curLayer, preserving entries
// added or recreated in curLayer regardless of archive entry order within the layer.
func (t *vfsTree) pruneLowerLayer(dir *vfsNode, curLayer int) {
	for name, de := range dir.children {
		if de.node.kind == vfsKindDir {
			t.pruneLowerLayer(de.node, curLayer)
			if de.layerIdx < curLayer && len(de.node.children) == 0 {
				t.detachEntry(dir, name)
			}
			continue
		}
		if de.layerIdx < curLayer {
			t.detachEntry(dir, name)
		}
	}
}

func (t *vfsTree) applyOpaqueWhiteout(parent *vfsNode) {
	t.pruneLowerLayer(parent, t.curLayerIdx)
}

func validateWhiteoutTarget(target string) error {
	if target == "" || target == "." || target == ".." || strings.Contains(target, "/") || strings.HasPrefix(target, ".wh.") {
		return fmt.Errorf("invalid whiteout target %q", Sanitize(target))
	}
	return nil
}

func (t *vfsTree) applyWhiteout(parent *vfsNode, target string) error {
	if err := validateWhiteoutTarget(target); err != nil {
		return err
	}
	de, ok := parent.children[target]
	if !ok {
		return nil
	}
	if de.node.kind == vfsKindDir {
		t.pruneLowerLayer(de.node, t.curLayerIdx)
		if de.layerIdx < t.curLayerIdx && len(de.node.children) == 0 {
			t.detachEntry(parent, target)
		}
		return nil
	}
	if de.layerIdx < t.curLayerIdx {
		t.detachEntry(parent, target)
	}
	return nil
}

func isSparseTarEntry(hdr *tar.Header) bool {
	if hdr.Typeflag == tar.TypeGNUSparse {
		return true
	}
	for k := range hdr.PAXRecords {
		if strings.HasPrefix(k, "GNU.sparse.") {
			return true
		}
	}
	return false
}

// ApplyTarLayer unpacks one OCI/Docker tar layer stream (auto-detecting gzip/zstd/raw) into t.
func (t *vfsTree) ApplyTarLayer(ctx context.Context, r io.Reader, mediaType string, layerIdx int) error {
	t.curLayerIdx = layerIdx
	decReader, closer, err := openLayerStream(r, mediaType)
	if err != nil {
		return err
	}
	defer closer()

	streamCap := t.maxBytes*2 - t.streamBytes
	if streamCap <= 0 {
		return fmt.Errorf("OCI image exceeds decompressed stream limit (%d bytes)", t.maxBytes*2)
	}
	lr := &io.LimitedReader{R: ociCtxReader{ctx: ctx, r: decReader}, N: streamCap + 1}
	tr := tar.NewReader(lr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			if lr.N <= 0 {
				return fmt.Errorf("OCI layer exceeds decompressed stream limit (%d bytes)", streamCap)
			}
			t.streamBytes += (streamCap + 1) - lr.N
			return nil
		}
		if err != nil {
			if lr.N <= 0 {
				return fmt.Errorf("OCI layer exceeds decompressed stream limit (%d bytes)", streamCap)
			}
			return fmt.Errorf("read layer tar: %w", err)
		}
		if hdr.Typeflag == tar.TypeXGlobalHeader || hdr.Typeflag == tar.TypeXHeader || hdr.Typeflag == tar.TypeGNULongName || hdr.Typeflag == tar.TypeGNULongLink {
			continue
		}
		if isSparseTarEntry(hdr) {
			return fmt.Errorf("refusing sparse tar entry %q", Sanitize(hdr.Name))
		}
		t.entryCount++
		if t.entryCount > t.maxEntries {
			return fmt.Errorf("OCI layer exceeds max entry limit (%d)", t.maxEntries)
		}
		parts, err := cleanVFSPath(hdr.Name)
		if err != nil {
			return err
		}
		mode := uint32(hdr.Mode) & 0o7777
		uid, err := checkedU32(hdr.Uid, "uid")
		if err != nil {
			return fmt.Errorf("entry %q: %w", Sanitize(hdr.Name), err)
		}
		gid, err := checkedU32(hdr.Gid, "gid")
		if err != nil {
			return fmt.Errorf("entry %q: %w", Sanitize(hdr.Name), err)
		}
		mtime := hdr.ModTime.Unix()
		if mtime < 0 {
			mtime = 0
		}

		// Root directory metadata update.
		if len(parts) == 0 {
			if hdr.Typeflag == tar.TypeDir {
				if mode != 0 {
					t.root.mode = mode
				}
				t.root.uid, t.root.gid, t.root.mtime = uid, gid, mtime
			}
			continue
		}

		base := parts[len(parts)-1]
		// Handle OCI whiteouts without materializing missing parent directories.
		if base == ".wh..wh..opq" || strings.HasPrefix(base, ".wh.") {
			if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
				return fmt.Errorf("whiteout %q must be a regular file (got %s)", Sanitize(hdr.Name), ociTypeName(hdr.Typeflag))
			}
			if base != ".wh..wh..opq" {
				if err := validateWhiteoutTarget(strings.TrimPrefix(base, ".wh.")); err != nil {
					return err
				}
			}
			parent, perr := t.walkParts(parts[:len(parts)-1], true, 0)
			if perr != nil {
				if errors.Is(perr, os.ErrNotExist) {
					continue
				}
				return fmt.Errorf("whiteout %q: %w", Sanitize(hdr.Name), perr)
			}
			if parent.kind != vfsKindDir {
				continue
			}
			if base == ".wh..wh..opq" {
				t.applyOpaqueWhiteout(parent)
			} else if err := t.applyWhiteout(parent, strings.TrimPrefix(base, ".wh.")); err != nil {
				return err
			}
			continue
		}

		parent, err := t.ensureParentDir(parts[:len(parts)-1], 0)
		if err != nil {
			return fmt.Errorf("entry %q: %w", Sanitize(hdr.Name), err)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if de, exists := parent.children[base]; exists {
				if de.node.kind == vfsKindDir {
					de.node.mode, de.node.uid, de.node.gid, de.node.mtime = mode, uid, gid, mtime
					de.layerIdx = layerIdx
					continue
				}
				t.detachEntry(parent, base)
			}
			dn := &vfsNode{
				kind:     vfsKindDir,
				mode:     mode,
				uid:      uid,
				gid:      gid,
				mtime:    mtime,
				nlink:    2,
				children: map[string]*vfsDirEntry{},
			}
			parent.children[base] = &vfsDirEntry{node: dn, layerIdx: layerIdx}
			parent.nlink++

		case tar.TypeReg, tar.TypeRegA:
			if hdr.Size < 0 || hdr.Size > vfsMaxFileBytes {
				return fmt.Errorf("entry %q: invalid size %d", Sanitize(hdr.Name), hdr.Size)
			}
			if hdr.Size > t.maxBytes-t.totalBytes {
				return fmt.Errorf("OCI image exceeds max unpacked size (%d bytes)", t.maxBytes)
			}
			if hdr.Size > t.maxBytes*2-t.extractedBytes {
				return fmt.Errorf("OCI image exceeds cumulative extracted byte limit (%d bytes)", t.maxBytes*2)
			}
			dataPath := ""
			if hdr.Size > 0 {
				t.fileSeq++
				dataPath = filepath.Join(t.dataDir, fmt.Sprintf("f-%08d", t.fileSeq))
				f, err := os.OpenFile(dataPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
				if err != nil {
					return err
				}
				if ferr := ociCheckFree(f, hdr.Size); ferr != nil {
					f.Close()
					_ = os.Remove(dataPath)
					return fmt.Errorf("extract %q: %w", Sanitize(hdr.Name), ferr)
				}
				n, cerr := io.Copy(f, io.LimitReader(tr, hdr.Size+1))
				if closeErr := f.Close(); cerr == nil {
					cerr = closeErr
				}
				if cerr != nil {
					_ = os.Remove(dataPath)
					return fmt.Errorf("extract %q: %w", Sanitize(hdr.Name), cerr)
				}
				if n != hdr.Size {
					_ = os.Remove(dataPath)
					return fmt.Errorf("extract %q: size mismatch (%d != %d)", Sanitize(hdr.Name), n, hdr.Size)
				}
				t.totalBytes += n
				t.extractedBytes += n
			}
			t.detachEntry(parent, base)
			parent.children[base] = &vfsDirEntry{
				node: &vfsNode{
					kind:     vfsKindReg,
					mode:     mode,
					uid:      uid,
					gid:      gid,
					mtime:    mtime,
					size:     hdr.Size,
					nlink:    1,
					dataPath: dataPath,
				},
				layerIdx: layerIdx,
			}

		case tar.TypeSymlink:
			if strings.ContainsRune(hdr.Linkname, 0) || len(hdr.Linkname) > vfsMaxLinkLen {
				return fmt.Errorf("entry %q: invalid symlink target", Sanitize(hdr.Name))
			}
			t.detachEntry(parent, base)
			parent.children[base] = &vfsDirEntry{
				node: &vfsNode{
					kind:     vfsKindSymlink,
					mode:     0o777,
					uid:      uid,
					gid:      gid,
					mtime:    mtime,
					size:     int64(len(hdr.Linkname)),
					nlink:    1,
					linkDest: hdr.Linkname,
				},
				layerIdx: layerIdx,
			}

		case tar.TypeLink:
			linkParts, err := cleanVFSPath(hdr.Linkname)
			if err != nil || len(linkParts) == 0 {
				return fmt.Errorf("refusing hard link %q -> %q", Sanitize(hdr.Name), Sanitize(hdr.Linkname))
			}
			// Never follow symlinks when resolving a hardlink target.
			targetNode, err := t.walkParts(linkParts, false, 0)
			if err != nil || targetNode == nil || targetNode.kind != vfsKindReg {
				return fmt.Errorf("refusing hard link %q -> %q: target must be an existing regular file", Sanitize(hdr.Name), Sanitize(hdr.Linkname))
			}
			// Short-circuit self-hardlink so the backing file is never detached.
			if cur, exists := parent.children[base]; exists && cur.node == targetNode {
				cur.layerIdx = layerIdx
				continue
			}
			if targetNode.nlink >= ext4MaxLinks {
				return fmt.Errorf("hard link %q exceeds ext4 link limit (%d)", Sanitize(hdr.Name), ext4MaxLinks)
			}
			// Increment nlink before detaching any replaced entry so shared targets stay alive.
			targetNode.nlink++
			t.detachEntry(parent, base)
			parent.children[base] = &vfsDirEntry{node: targetNode, layerIdx: layerIdx}

		case tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
			return fmt.Errorf("refusing special file %q (%s)", Sanitize(hdr.Name), ociTypeName(hdr.Typeflag))

		default:
			return fmt.Errorf("unsupported tar entry %q (%s)", Sanitize(hdr.Name), ociTypeName(hdr.Typeflag))
		}
	}
}

func checkedU32(v int, field string) (uint32, error) {
	if v < 0 || int64(v) > math.MaxUint32 {
		return 0, fmt.Errorf("invalid %s %d", field, v)
	}
	return uint32(v), nil
}

func openLayerStream(r io.Reader, mediaType string) (io.Reader, func(), error) {
	br := bufio.NewReaderSize(r, 64<<10)
	hdr, err := br.Peek(4)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, bufio.ErrBufferFull) {
		return nil, func() {}, err
	}
	isGzip := len(hdr) >= 2 && hdr[0] == 0x1f && hdr[1] == 0x8b
	isZstd := len(hdr) >= 4 && hdr[0] == 0x28 && hdr[1] == 0xb5 && hdr[2] == 0x2f && hdr[3] == 0xfd

	switch {
	case isGzip || strings.HasSuffix(mediaType, "+gzip") || strings.HasSuffix(mediaType, ".gzip"):
		if !isGzip && len(hdr) > 0 {
			return br, func() {}, nil
		}
		gz, err := gzip.NewReader(br)
		if err != nil {
			return nil, func() {}, fmt.Errorf("gzip layer: %w", err)
		}
		return gz, func() { gz.Close() }, nil
	case isZstd || strings.HasSuffix(mediaType, "+zstd") || strings.HasSuffix(mediaType, ".zstd"):
		if !isZstd && len(hdr) > 0 {
			return br, func() {}, nil
		}
		zr, err := zstd.NewReader(br, zstd.WithDecoderMaxWindow(ociMaxWindow))
		if err != nil {
			return nil, func() {}, fmt.Errorf("zstd layer: %w", err)
		}
		return zr, func() { zr.Close() }, nil
	default:
		return br, func() {}, nil
	}
}

// EnsureDir creates a directory path inside virtual rootfs if missing, leaving existing dirs/symlinks intact.
func (t *vfsTree) EnsureDir(rel string, mode uint32) error {
	parts, err := cleanVFSPath(rel)
	if err != nil || len(parts) == 0 {
		return err
	}
	parent, err := t.ensureParentDir(parts[:len(parts)-1], 0)
	if err != nil {
		return err
	}
	base := parts[len(parts)-1]
	if de, ok := parent.children[base]; ok {
		if de.node.kind == vfsKindDir || de.node.kind == vfsKindSymlink {
			return nil
		}
		return fmt.Errorf("guest path /%s exists and is not a directory", rel)
	}
	parent.children[base] = &vfsDirEntry{
		node: &vfsNode{
			kind:     vfsKindDir,
			mode:     mode & 0o7777,
			mtime:    time.Now().Unix(),
			nlink:    2,
			children: map[string]*vfsDirEntry{},
		},
		layerIdx: t.curLayerIdx + 1,
	}
	parent.nlink++
	return nil
}

// InstallFile copies hostSrc into the virtual rootfs at rel, safely resolving in-tree symlinks
// (such as merged-/usr /sbin -> usr/sbin) without touching any path outside dataDir.
func (t *vfsTree) InstallFile(rel, hostSrc string, mode uint32) error {
	parts, err := cleanVFSPath(rel)
	if err != nil || len(parts) == 0 {
		return fmt.Errorf("invalid guest file path %q", rel)
	}
	src, st, err := openRegularNoBlock(hostSrc)
	if err != nil {
		return err
	}
	defer src.Close()

	parent, err := t.ensureParentDir(parts[:len(parts)-1], 0)
	if err != nil {
		return err
	}
	base := parts[len(parts)-1]
	t.fileSeq++
	dst := filepath.Join(t.dataDir, fmt.Sprintf("f-%08d", t.fileSeq))
	f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if ferr := ociCheckFree(f, st.Size()); ferr != nil {
		f.Close()
		_ = os.Remove(dst)
		return ferr
	}
	n, cerr := io.Copy(f, src)
	if closeErr := f.Close(); cerr == nil {
		cerr = closeErr
	}
	if cerr != nil {
		_ = os.Remove(dst)
		return cerr
	}
	if n != st.Size() {
		_ = os.Remove(dst)
		return fmt.Errorf("short copy of %s", hostSrc)
	}
	t.totalBytes += n
	t.detachEntry(parent, base)
	parent.children[base] = &vfsDirEntry{
		node: &vfsNode{
			kind:     vfsKindReg,
			mode:     mode & 0o7777,
			mtime:    time.Now().Unix(),
			size:     n,
			nlink:    1,
			dataPath: dst,
		},
		layerIdx: t.curLayerIdx + 1,
	}
	return nil
}

// InstallSymlink creates or replaces a symlink inside virtual rootfs at rel.
func (t *vfsTree) InstallSymlink(rel, target string) error {
	if len(target) > vfsMaxLinkLen || strings.ContainsRune(target, 0) {
		return fmt.Errorf("invalid symlink target %q", Sanitize(target))
	}
	parts, err := cleanVFSPath(rel)
	if err != nil || len(parts) == 0 {
		return fmt.Errorf("invalid guest symlink path %q", rel)
	}
	parent, err := t.ensureParentDir(parts[:len(parts)-1], 0)
	if err != nil {
		return err
	}
	base := parts[len(parts)-1]
	t.detachEntry(parent, base)
	parent.children[base] = &vfsDirEntry{
		node: &vfsNode{
			kind:     vfsKindSymlink,
			mode:     0o777,
			mtime:    time.Now().Unix(),
			size:     int64(len(target)),
			nlink:    1,
			linkDest: target,
		},
		layerIdx: t.curLayerIdx + 1,
	}
	return nil
}

// localOCISource holds a parsed local OCI layout directory, OCI tar, or docker-save tar.
type localOCISource struct {
	OS         string
	Arch       string
	Variant    string
	Config     engine.ImageConfig
	Layers     []registry.OCILayerBlob
	DefaultRef string
}

type localOCIPlatform struct {
	Architecture string `json:"architecture"`
	OS           string `json:"os"`
	Variant      string `json:"variant,omitempty"`
}

type localOCIDesc struct {
	MediaType    string            `json:"mediaType"`
	Digest       string            `json:"digest"`
	Size         int64             `json:"size"`
	ArtifactType string            `json:"artifactType,omitempty"`
	Platform     *localOCIPlatform `json:"platform,omitempty"`
	Annotations  map[string]string `json:"annotations,omitempty"`
}

type localOCIIndex struct {
	SchemaVersion int            `json:"schemaVersion"`
	MediaType     string         `json:"mediaType"`
	Manifests     []localOCIDesc `json:"manifests"`
}

type localOCIManifest struct {
	SchemaVersion int            `json:"schemaVersion"`
	MediaType     string         `json:"mediaType"`
	ArtifactType  string         `json:"artifactType,omitempty"`
	Config        localOCIDesc   `json:"config"`
	Layers        []localOCIDesc `json:"layers"`
}

type dockerSaveEntry struct {
	Config   string   `json:"Config"`
	RepoTags []string `json:"RepoTags"`
	Layers   []string `json:"Layers"`
}

// loadLocalOCISource reads an OCI layout directory, OCI tar/tar.gz, or docker-save tar into workDir.
func loadLocalOCISource(ctx context.Context, srcPath, platformSpec, workDir string) (*localOCISource, error) {
	explicitPlat := strings.TrimSpace(platformSpec) != ""
	wantOS, wantArch, wantVar, err := registry.ParsePlatform(platformSpec)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(srcPath)
	if err != nil {
		return nil, err
	}
	var src *localOCISource
	if st.IsDir() {
		src, err = loadLocalOCIDir(srcPath, wantOS, wantArch, wantVar)
	} else if st.Mode().IsRegular() {
		src, err = loadLocalOCITar(ctx, srcPath, wantOS, wantArch, wantVar, workDir)
	} else {
		return nil, fmt.Errorf("%s is neither a regular file nor a directory", srcPath)
	}
	if err != nil {
		return nil, err
	}
	if explicitPlat && (src.OS != wantOS || src.Arch != wantArch || (wantVar != "" && src.Variant != wantVar)) {
		return nil, fmt.Errorf("%s: image platform %s/%s does not match requested --platform %s", srcPath, src.OS, src.Arch, platformSpec)
	}
	return src, nil
}

func loadLocalOCIDir(dir, wantOS, wantArch, wantVar string) (*localOCISource, error) {
	layoutBytes, err := ociReadFile(filepath.Join(dir, ociLayoutFile), ociMaxLayout)
	if err != nil {
		return nil, fmt.Errorf("%s: missing or unreadable oci-layout: %w", dir, err)
	}
	var layout struct {
		Version string `json:"imageLayoutVersion"`
	}
	if err := json.Unmarshal(layoutBytes, &layout); err != nil || layout.Version != "1.0.0" {
		return nil, fmt.Errorf("%s: unsupported oci-layout", dir)
	}
	idxBytes, err := ociReadFile(filepath.Join(dir, ociIndexFile), ociMaxIndex)
	if err != nil {
		return nil, fmt.Errorf("%s: missing or unreadable index.json: %w", dir, err)
	}
	blobLookup := func(digest string, wantSize int64) (string, error) {
		if !ociDigestRE.MatchString(digest) {
			return "", fmt.Errorf("invalid digest %q", ociQuote(digest))
		}
		p := filepath.Join(dir, "blobs", "sha256", strings.TrimPrefix(digest, "sha256:"))
		f, _, err := openRegularNoFollowNoBlock(p)
		if err != nil {
			return "", fmt.Errorf("missing blob %s: %w", digest, err)
		}
		defer f.Close()
		limit := wantSize
		if limit <= 0 || limit > vfsMaxFileBytes {
			limit = vfsMaxFileBytes
		}
		h := sha256.New()
		n, err := io.Copy(h, io.LimitReader(f, limit+1))
		if err != nil {
			return "", err
		}
		if n > limit {
			return "", fmt.Errorf("blob %s exceeds size limit %d", digest, limit)
		}
		if wantSize > 0 && n != wantSize {
			return "", fmt.Errorf("blob %s size %d != %d", digest, n, wantSize)
		}
		if got := "sha256:" + hex.EncodeToString(h.Sum(nil)); got != digest {
			return "", fmt.Errorf("blob %s digest mismatch (got %s)", digest, got)
		}
		return p, nil
	}
	return resolveLocalOCIIndex(idxBytes, wantOS, wantArch, wantVar, blobLookup)
}

func loadLocalOCITar(ctx context.Context, tarPath, wantOS, wantArch, wantVar, workDir string) (*localOCISource, error) {
	f, _, err := openRegularNoBlock(tarPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	stream, closer, err := openLayerStream(f, "")
	if err != nil {
		return nil, err
	}
	defer closer()

	spoolDir := filepath.Join(workDir, "src-blobs")
	if err := os.MkdirAll(spoolDir, 0o700); err != nil {
		return nil, err
	}

	var layoutBytes, indexBytes, dockerManifestBytes []byte
	blobs := map[string]ociBlob{}
	filesByRel := map[string]string{}
	seen := map[string]bool{}
	fileSeq := 0
	outerCount := 0
	var outerBytes int64

	outerCap := int64(vfsMaxTotalBytes) * 2
	lr := &io.LimitedReader{R: ociCtxReader{ctx: ctx, r: stream}, N: outerCap + 1}
	tr := tar.NewReader(lr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			if lr.N <= 0 {
				return nil, fmt.Errorf("archive %s exceeds decompressed stream limit", tarPath)
			}
			break
		}
		if err != nil {
			if lr.N <= 0 {
				return nil, fmt.Errorf("archive %s exceeds decompressed stream limit", tarPath)
			}
			return nil, fmt.Errorf("read %s: %w", tarPath, err)
		}
		if hdr.Typeflag == tar.TypeXGlobalHeader || hdr.Typeflag == tar.TypeXHeader {
			continue
		}
		if isSparseTarEntry(hdr) {
			return nil, fmt.Errorf("archive entry %q is a sparse file: unsupported in image archive", Sanitize(hdr.Name))
		}
		outerCount++
		if outerCount > vfsMaxOuterItems {
			return nil, fmt.Errorf("archive %s exceeds max outer entry limit (%d)", tarPath, vfsMaxOuterItems)
		}
		parts, err := cleanVFSPath(hdr.Name)
		if err != nil {
			return nil, err
		}
		if len(parts) == 0 || hdr.Typeflag == tar.TypeDir {
			continue
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink {
				return nil, fmt.Errorf("archive entry %q is %s: only regular files and directories are allowed in image layout", Sanitize(hdr.Name), ociTypeName(hdr.Typeflag))
			}
			return nil, fmt.Errorf("archive entry %q is %s: unsupported in image archive", Sanitize(hdr.Name), ociTypeName(hdr.Typeflag))
		}
		if hdr.Size < 0 || hdr.Size > vfsMaxFileBytes {
			return nil, fmt.Errorf("archive entry %q has invalid size %d", Sanitize(hdr.Name), hdr.Size)
		}
		if hdr.Size > vfsMaxTotalBytes-outerBytes {
			return nil, fmt.Errorf("archive %s exceeds total spooled size limit (%d bytes)", tarPath, vfsMaxTotalBytes)
		}
		rel := strings.Join(parts, "/")
		if seen[rel] {
			return nil, fmt.Errorf("archive %s holds duplicate entry %q", tarPath, rel)
		}
		seen[rel] = true

		switch {
		case rel == ociLayoutFile:
			layoutBytes, err = ociReadEntry(tr, hdr, ociMaxLayout, rel)
			outerBytes += int64(len(layoutBytes))
		case rel == ociIndexFile:
			indexBytes, err = ociReadEntry(tr, hdr, ociMaxIndex, rel)
			outerBytes += int64(len(indexBytes))
		case rel == "manifest.json":
			dockerManifestBytes, err = ociReadEntry(tr, hdr, vfsMaxManifest, rel)
			outerBytes += int64(len(dockerManifestBytes))
		case ociBlobRE.MatchString(rel):
			digest := "sha256:" + strings.TrimPrefix(rel, ociBlobPrefix)
			var b ociBlob
			b, _, err = ociSpool(ctx, io.LimitReader(tr, hdr.Size+1), spoolDir, false, hdr.Size)
			if err == nil && b.size != hdr.Size {
				_ = os.Remove(b.path)
				err = fmt.Errorf("blob %s size %d != header size %d", digest, b.size, hdr.Size)
			}
			if err == nil && b.digest != digest {
				_ = os.Remove(b.path)
				err = fmt.Errorf("blob %s does not match its digest", digest)
			}
			if err == nil {
				blobs[digest] = b
				filesByRel[rel] = b.path
				outerBytes += b.size
			}
		default:
			fileSeq++
			dst := filepath.Join(spoolDir, fmt.Sprintf("item-%06d", fileSeq))
			out, oerr := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if oerr != nil {
				return nil, oerr
			}
			if ferr := ociCheckFree(out, hdr.Size); ferr != nil {
				out.Close()
				_ = os.Remove(dst)
				return nil, fmt.Errorf("spool %q: %w", rel, ferr)
			}
			n, cerr := io.Copy(out, io.LimitReader(tr, hdr.Size+1))
			if clerr := out.Close(); cerr == nil {
				cerr = clerr
			}
			if cerr != nil {
				_ = os.Remove(dst)
				return nil, cerr
			}
			if n != hdr.Size {
				_ = os.Remove(dst)
				return nil, fmt.Errorf("archive entry %q truncated (%d != %d)", rel, n, hdr.Size)
			}
			filesByRel[rel] = dst
			outerBytes += n
		}
		if err != nil {
			return nil, err
		}
	}

	if layoutBytes != nil && indexBytes != nil {
		var layout struct {
			Version string `json:"imageLayoutVersion"`
		}
		if err := json.Unmarshal(layoutBytes, &layout); err != nil || layout.Version != "1.0.0" {
			return nil, errors.New("unsupported oci-layout version")
		}
		blobLookup := func(digest string, wantSize int64) (string, error) {
			b, ok := blobs[digest]
			if !ok {
				return "", fmt.Errorf("blob %s is missing from archive", ociQuote(digest))
			}
			if wantSize > 0 && b.size != wantSize {
				return "", fmt.Errorf("blob %s has %d bytes, manifest says %d", digest, b.size, wantSize)
			}
			return b.path, nil
		}
		src, err := resolveLocalOCIIndex(indexBytes, wantOS, wantArch, wantVar, blobLookup)
		if err == nil {
			if src.DefaultRef == "" && dockerManifestBytes != nil {
				src.DefaultRef = firstDockerSaveTag(dockerManifestBytes)
			}
			return src, nil
		}
		if strings.Contains(err.Error(), "kido VM image archive") {
			return nil, err
		}
		if dockerManifestBytes == nil {
			return nil, err
		}
	}

	if dockerManifestBytes != nil {
		return resolveDockerSave(dockerManifestBytes, filesByRel, wantOS, wantArch)
	}
	return nil, errors.New("unsupported archive: expected OCI layout (oci-layout + index.json) or docker save (manifest.json)")
}

func firstDockerSaveTag(manifestBytes []byte) string {
	var entries []dockerSaveEntry
	if json.Unmarshal(manifestBytes, &entries) != nil || len(entries) == 0 {
		return ""
	}
	for _, tag := range entries[0].RepoTags {
		if tag != "" && tag != "<none>:<none>" {
			return tag
		}
	}
	return ""
}

func resolveDockerSave(manifestBytes []byte, files map[string]string, wantOS, wantArch string) (*localOCISource, error) {
	var entries []dockerSaveEntry
	if err := json.Unmarshal(manifestBytes, &entries); err != nil {
		return nil, fmt.Errorf("docker manifest.json: %w", err)
	}
	if len(entries) == 0 {
		return nil, errors.New("docker manifest.json holds no image")
	}
	entry := entries[0]
	cfgRel, err := cleanRelString(entry.Config)
	if err != nil {
		return nil, fmt.Errorf("docker manifest.json Config: %w", err)
	}
	cfgPath, ok := files[cfgRel]
	if !ok {
		return nil, fmt.Errorf("docker archive missing config %q", cfgRel)
	}
	cfgBytes, err := ociReadFile(cfgPath, vfsMaxConfig)
	if err != nil {
		return nil, err
	}
	var specCfg registry.OCIImageSpecConfig
	if err := json.Unmarshal(cfgBytes, &specCfg); err != nil {
		return nil, fmt.Errorf("docker config %q: %w", cfgRel, err)
	}
	engCfg := specCfg.ToEngineImageConfig()
	if err := registry.ValidateImageConfig(engCfg); err != nil {
		return nil, fmt.Errorf("docker config: %w", err)
	}
	if len(entry.Layers) == 0 {
		return nil, errors.New("docker archive image has no layers")
	}
	if len(entry.Layers) > vfsMaxLayerCount {
		return nil, fmt.Errorf("docker archive has too many layers (%d > %d)", len(entry.Layers), vfsMaxLayerCount)
	}
	layers := make([]registry.OCILayerBlob, 0, len(entry.Layers))
	for _, lr := range entry.Layers {
		lrel, err := cleanRelString(lr)
		if err != nil {
			return nil, fmt.Errorf("docker layer path %q: %w", Sanitize(lr), err)
		}
		lp, ok := files[lrel]
		if !ok {
			return nil, fmt.Errorf("docker archive missing layer %q", lrel)
		}
		st, err := os.Stat(lp)
		if err != nil {
			return nil, err
		}
		layers = append(layers, registry.OCILayerBlob{Path: lp, Size: st.Size()})
	}
	imgOS := strings.ToLower(strings.TrimSpace(specCfg.OS))
	if imgOS == "" {
		imgOS = wantOS
	}
	imgArch := wantArch
	if strings.TrimSpace(specCfg.Architecture) != "" {
		imgArch = engine.NormalizeTargetArch(specCfg.Architecture)
	}
	defaultRef := ""
	for _, tag := range entry.RepoTags {
		if tag != "" && tag != "<none>:<none>" {
			defaultRef = tag
			break
		}
	}
	return &localOCISource{
		OS:         imgOS,
		Arch:       imgArch,
		Variant:    strings.ToLower(strings.TrimSpace(specCfg.Variant)),
		Config:     engCfg,
		Layers:     layers,
		DefaultRef: defaultRef,
	}, nil
}

func cleanRelString(s string) (string, error) {
	parts, err := cleanVFSPath(s)
	if err != nil {
		return "", err
	}
	if len(parts) == 0 {
		return "", errors.New("empty relative path")
	}
	return strings.Join(parts, "/"), nil
}

func resolveLocalOCIIndex(idxBytes []byte, wantOS, wantArch, wantVar string, blobLookup func(string, int64) (string, error)) (*localOCISource, error) {
	return resolveLocalOCIIndexDepth(idxBytes, wantOS, wantArch, wantVar, blobLookup, 0)
}

func resolveLocalOCIIndexDepth(idxBytes []byte, wantOS, wantArch, wantVar string, blobLookup func(string, int64) (string, error), depth int) (*localOCISource, error) {
	if depth > vfsMaxIndexDepth {
		return nil, errors.New("OCI index nested too deeply")
	}
	var idx localOCIIndex
	if err := json.Unmarshal(idxBytes, &idx); err != nil {
		return nil, fmt.Errorf("index.json: %w", err)
	}
	if idx.SchemaVersion != 2 {
		return nil, fmt.Errorf("index.json: unsupported schemaVersion %d", idx.SchemaVersion)
	}
	if len(idx.Manifests) == 0 {
		return nil, errors.New("index.json contains no manifests")
	}
	d := selectLocalOCIDescriptor(idx.Manifests, wantOS, wantArch, wantVar)
	if d == nil {
		return nil, fmt.Errorf("no manifest matching platform %s/%s in OCI index", wantOS, wantArch)
	}
	if d.ArtifactType == registry.ArtifactType {
		return nil, errors.New("source is already a kido VM image archive (application/vnd.kido.image.v1); use 'kido load -i <file>' instead")
	}
	if !ociDigestRE.MatchString(d.Digest) || d.Size <= 0 || d.Size > vfsMaxManifest {
		return nil, errors.New("invalid manifest descriptor in index.json")
	}
	mPath, err := blobLookup(d.Digest, d.Size)
	if err != nil {
		return nil, err
	}
	mb, err := ociReadFile(mPath, vfsMaxManifest)
	if err != nil {
		return nil, err
	}
	defaultRef := d.Annotations[ociAnnotationImageName]
	if defaultRef == "" {
		defaultRef = d.Annotations[ociAnnotationRefName]
	}

	if d.MediaType == ociMediaTypeIndex || d.MediaType == "application/vnd.docker.distribution.manifest.list.v2+json" {
		src, err := resolveLocalOCIIndexDepth(mb, wantOS, wantArch, wantVar, blobLookup, depth+1)
		if err != nil {
			return nil, err
		}
		if src.DefaultRef == "" {
			src.DefaultRef = defaultRef
		}
		return src, nil
	}

	var m localOCIManifest
	if err := json.Unmarshal(mb, &m); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	if m.SchemaVersion != 2 {
		return nil, fmt.Errorf("manifest: unsupported schemaVersion %d", m.SchemaVersion)
	}
	if m.ArtifactType == registry.ArtifactType || m.Config.MediaType == registry.MediaTypeConfig {
		return nil, errors.New("source is already a kido VM image archive (application/vnd.kido.image.v1); use 'kido load -i <file>' instead")
	}
	if m.ArtifactType != "" {
		return nil, fmt.Errorf("unsupported OCI artifactType %q", ociQuote(m.ArtifactType))
	}
	if !ociDigestRE.MatchString(m.Config.Digest) || m.Config.Size <= 0 || m.Config.Size > vfsMaxConfig {
		return nil, errors.New("invalid OCI config descriptor")
	}
	if len(m.Layers) == 0 {
		return nil, errors.New("OCI manifest has no layers")
	}
	if len(m.Layers) > vfsMaxLayerCount {
		return nil, fmt.Errorf("OCI manifest has too many layers (%d > %d)", len(m.Layers), vfsMaxLayerCount)
	}
	cfgPath, err := blobLookup(m.Config.Digest, m.Config.Size)
	if err != nil {
		return nil, fmt.Errorf("config blob: %w", err)
	}
	cfgBytes, err := ociReadFile(cfgPath, vfsMaxConfig)
	if err != nil {
		return nil, err
	}
	var specCfg registry.OCIImageSpecConfig
	if err := json.Unmarshal(cfgBytes, &specCfg); err != nil {
		return nil, fmt.Errorf("parse OCI config: %w", err)
	}
	engCfg := specCfg.ToEngineImageConfig()
	if err := registry.ValidateImageConfig(engCfg); err != nil {
		return nil, fmt.Errorf("OCI config: %w", err)
	}

	layers := make([]registry.OCILayerBlob, 0, len(m.Layers))
	var totalLayerBytes int64
	for i, ld := range m.Layers {
		if !ociDigestRE.MatchString(ld.Digest) || ld.Size <= 0 || ld.Size > vfsMaxFileBytes {
			return nil, fmt.Errorf("layer %d has invalid descriptor", i+1)
		}
		if totalLayerBytes > vfsMaxTotalBytes-ld.Size {
			return nil, fmt.Errorf("OCI layers exceed total size limit (%d bytes)", vfsMaxTotalBytes)
		}
		totalLayerBytes += ld.Size
		if !registry.IsSupportedOCILayerMediaType(ld.MediaType) {
			return nil, fmt.Errorf("layer %d has unsupported media type %q", i+1, ociQuote(ld.MediaType))
		}
		lp, err := blobLookup(ld.Digest, ld.Size)
		if err != nil {
			return nil, fmt.Errorf("layer %d: %w", i+1, err)
		}
		layers = append(layers, registry.OCILayerBlob{
			Path:      lp,
			MediaType: ld.MediaType,
			Digest:    ld.Digest,
			Size:      ld.Size,
		})
	}

	imgOS := strings.ToLower(strings.TrimSpace(specCfg.OS))
	imgArch := ""
	if strings.TrimSpace(specCfg.Architecture) != "" {
		imgArch = engine.NormalizeTargetArch(specCfg.Architecture)
	}
	imgVar := strings.ToLower(strings.TrimSpace(specCfg.Variant))
	if d.Platform != nil {
		if imgOS == "" {
			imgOS = strings.ToLower(strings.TrimSpace(d.Platform.OS))
		}
		if imgArch == "" && d.Platform.Architecture != "" {
			imgArch = engine.NormalizeTargetArch(d.Platform.Architecture)
		}
		if imgVar == "" {
			imgVar = strings.ToLower(strings.TrimSpace(d.Platform.Variant))
		}
	}
	if imgOS == "" {
		imgOS = wantOS
	}
	if imgArch == "" {
		imgArch = wantArch
	}
	return &localOCISource{
		OS:         imgOS,
		Arch:       imgArch,
		Variant:    imgVar,
		Config:     engCfg,
		Layers:     layers,
		DefaultRef: defaultRef,
	}, nil
}

func isValidLocalManifestMT(mt string) bool {
	switch mt {
	case "", ociMediaTypeManifest, ociMediaTypeIndex,
		"application/vnd.docker.distribution.manifest.v2+json",
		"application/vnd.docker.distribution.manifest.list.v2+json":
		return true
	default:
		return false
	}
}

func selectLocalOCIDescriptor(manifests []localOCIDesc, wantOS, wantArch, wantVar string) *localOCIDesc {
	var best, fallback *localOCIDesc
	for i := range manifests {
		d := &manifests[i]
		if !isValidLocalManifestMT(d.MediaType) {
			continue
		}
		if d.ArtifactType != "" && d.ArtifactType != registry.ArtifactType {
			continue
		}
		if d.Annotations["vnd.docker.reference.type"] == "attestation-manifest" {
			continue
		}
		if d.Platform == nil {
			if fallback == nil {
				fallback = d
			}
			continue
		}
		pOS := strings.ToLower(strings.TrimSpace(d.Platform.OS))
		pArch := engine.NormalizeTargetArch(d.Platform.Architecture)
		pVar := strings.ToLower(strings.TrimSpace(d.Platform.Variant))
		if pOS == "" || pOS == "unknown" || pArch == "" || pArch == "unknown" {
			continue
		}
		if pOS == wantOS && pArch == wantArch {
			if wantVar != "" && pVar != wantVar {
				continue
			}
			if best == nil || pVar == "" || pVar == "v8" {
				best = d
			}
			if wantVar != "" {
				return best
			}
		}
	}
	if best != nil {
		return best
	}
	return fallback
}
