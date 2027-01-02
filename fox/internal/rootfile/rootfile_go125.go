//go:build go1.25

// Package rootfile provides workspace-confined, symlink-rejecting atomic file
// reads and writes backed entirely by pinned *os.Root directory descriptors.
package rootfile

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
)

// SupportsAtomicWrite reports whether the current Go toolchain supports
// crash-atomic directory-relative file replacement via *os.Root.Rename.
const SupportsAtomicWrite = true

// ErrAtomicWriteUnsupported is defined for API parity with Go 1.24 builds.
var ErrAtomicWriteUnsupported = errors.New("atomic schema baseline updates require Go 1.25 or later (os.Root.Rename)")

var tmpSeq atomic.Uint64

// PreparedWrite holds a fully synced temporary file and pinned *os.Root parent
// directory descriptor ready for atomic Rename (Commit) or Rollback.
type PreparedWrite struct {
	root             *os.Root
	ownsRoot         bool
	dirRoot          *os.Root
	relPath          string
	baseName         string
	tmpName          string
	tmpInfo          os.FileInfo
	dataLen          int64
	dataSHA256       [32]byte
	filePerm         os.FileMode
	maxExistingBytes int64
	prevExists       bool
	prevInfo         os.FileInfo
	prevBytes        []byte
	prevSHA256       [32]byte
	prevPerm         os.FileMode
	committed        bool
	closed           bool
}

// PrepareAtomic validates every parent directory segment via pinned *os.Root
// descriptors (verifying os.SameFile across Lstat + OpenRoot), snapshots any
// existing regular file (including inode identity and SHA-256 content digest)
// after passing verifyExisting, and writes + fsyncs the replacement payload to
// a sibling temporary file without touching the target.
func PrepareAtomic(rootDir, relPath string, data []byte, filePerm os.FileMode, maxExistingBytes int64, verifyExisting func([]byte) error) (*PreparedWrite, error) {
	if _, err := cleanRelativeTarget(relPath); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, fmt.Errorf("open workspace root: %w", err)
	}
	pw, err := prepareAtomicWithRoot(root, true, relPath, data, filePerm, maxExistingBytes, verifyExisting)
	if err != nil {
		_ = root.Close()
		return nil, err
	}
	return pw, nil
}

// PrepareAtomicInRoot behaves like PrepareAtomic using a caller-owned pinned
// *os.Root descriptor (never closing pinnedRoot on Finish) so multi-file batches
// share one verified root descriptor without host-path re-opening races.
func PrepareAtomicInRoot(pinnedRoot *os.Root, relPath string, data []byte, filePerm os.FileMode, maxExistingBytes int64, verifyExisting func([]byte) error) (*PreparedWrite, error) {
	if pinnedRoot == nil {
		return nil, errors.New("nil workspace root")
	}
	return prepareAtomicWithRoot(pinnedRoot, false, relPath, data, filePerm, maxExistingBytes, verifyExisting)
}

func prepareAtomicWithRoot(root *os.Root, ownsRoot bool, relPath string, data []byte, filePerm os.FileMode, maxExistingBytes int64, verifyExisting func([]byte) error) (*PreparedWrite, error) {
	cleanRel, err := cleanRelativeTarget(relPath)
	if err != nil {
		return nil, err
	}

	dirRoot, baseName, err := ensureVerifiedParentRoot(root, cleanRel)
	if err != nil {
		return nil, err
	}
	cleanupDirRoot := func() {
		if dirRoot != root {
			_ = dirRoot.Close()
		}
	}

	var (
		prevExists bool
		prevInfo   os.FileInfo
		prevBytes  []byte
		prevSHA256 [32]byte
		prevPerm   = filePerm
	)
	if info, lErr := dirRoot.Lstat(baseName); lErr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			cleanupDirRoot()
			return nil, fmt.Errorf("refusing to overwrite symlink %q", relPath)
		}
		if !info.Mode().IsRegular() {
			cleanupDirRoot()
			return nil, fmt.Errorf("refusing to overwrite non-regular file %q", relPath)
		}
		existingBytes, rErr := readRegularBoundedFromRoot(dirRoot, baseName, maxExistingBytes)
		if rErr != nil {
			cleanupDirRoot()
			return nil, fmt.Errorf("existing target %q cannot be verified", relPath)
		}
		if verifyExisting != nil {
			if vErr := verifyExisting(existingBytes); vErr != nil {
				cleanupDirRoot()
				return nil, fmt.Errorf("refusing to overwrite non-schema file %q", relPath)
			}
		}
		prevExists = true
		prevInfo = info
		prevBytes = existingBytes
		prevSHA256 = sha256.Sum256(existingBytes)
		if p := info.Mode().Perm(); p != 0 {
			prevPerm = p
		}
	} else if !errors.Is(lErr, os.ErrNotExist) {
		cleanupDirRoot()
		return nil, fmt.Errorf("inspect target %q: %w", relPath, lErr)
	}

	tmpName := fmt.Sprintf(".%s.tmp.%d.%d", baseName, os.Getpid(), tmpSeq.Add(1))
	f, err := dirRoot.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, filePerm)
	if err != nil {
		cleanupDirRoot()
		return nil, fmt.Errorf("create temporary file for %q: %w", relPath, err)
	}
	_, wErr := f.Write(data)
	sErr := f.Sync()
	tmpInfo, stErr := f.Stat()
	cErr := f.Close()
	if wErr != nil || sErr != nil || stErr != nil || cErr != nil {
		_ = dirRoot.Remove(tmpName)
		cleanupDirRoot()
		return nil, errors.Join(wErr, sErr, stErr, cErr)
	}

	return &PreparedWrite{
		root:             root,
		ownsRoot:         ownsRoot,
		dirRoot:          dirRoot,
		relPath:          relPath,
		baseName:         baseName,
		tmpName:          tmpName,
		tmpInfo:          tmpInfo,
		dataLen:          int64(len(data)),
		dataSHA256:       sha256.Sum256(data),
		filePerm:         filePerm,
		maxExistingBytes: maxExistingBytes,
		prevExists:       prevExists,
		prevInfo:         prevInfo,
		prevBytes:        prevBytes,
		prevSHA256:       prevSHA256,
		prevPerm:         prevPerm,
	}, nil
}

// Commit atomically publishes the prepared temporary file over the target inside
// the pinned parent directory *os.Root after verifying the staged temporary file
// identity + SHA-256 digest and checking that the target entry was not replaced,
// deleted, or modified in place since PrepareAtomic. (Note: standard POSIX
// renameat cannot eliminate a microsecond race against an untrusted concurrent
// writer holding write permissions to the same directory; cross-process shared
// baseline writes require external coordination.)
func (p *PreparedWrite) Commit() error {
	if p == nil || p.closed {
		return errors.New("prepared write is closed")
	}
	if p.committed {
		return nil
	}
	abortTmp := func() {
		if p.tmpName != "" {
			_ = p.dirRoot.Remove(p.tmpName)
			p.tmpName = ""
		}
	}

	curTmpInfo, tErr := p.dirRoot.Lstat(p.tmpName)
	if tErr != nil || curTmpInfo.Mode()&os.ModeSymlink != 0 || !curTmpInfo.Mode().IsRegular() ||
		p.tmpInfo == nil || !os.SameFile(p.tmpInfo, curTmpInfo) || curTmpInfo.Size() != p.dataLen {
		abortTmp()
		return fmt.Errorf("staged temporary file for %q was altered before commit", p.relPath)
	}
	tmpBytes, tReadErr := readRegularBoundedFromRoot(p.dirRoot, p.tmpName, max(p.maxExistingBytes, p.dataLen))
	if tReadErr != nil || int64(len(tmpBytes)) != p.dataLen || sha256.Sum256(tmpBytes) != p.dataSHA256 {
		abortTmp()
		return fmt.Errorf("staged temporary file content for %q was modified before commit", p.relPath)
	}

	if info, lErr := p.dirRoot.Lstat(p.baseName); lErr == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			abortTmp()
			return fmt.Errorf("refusing to overwrite non-regular target %q", p.relPath)
		}
		if !p.prevExists {
			abortTmp()
			return fmt.Errorf("target %q appeared concurrently before atomic replace", p.relPath)
		}
		if p.prevInfo == nil || !os.SameFile(p.prevInfo, info) {
			abortTmp()
			return fmt.Errorf("target %q inode changed concurrently before atomic replace", p.relPath)
		}
		curBytes, rErr := readRegularBoundedFromRoot(p.dirRoot, p.baseName, p.maxExistingBytes)
		if rErr != nil || sha256.Sum256(curBytes) != p.prevSHA256 {
			abortTmp()
			return fmt.Errorf("target %q content changed concurrently before atomic replace", p.relPath)
		}
	} else if errors.Is(lErr, os.ErrNotExist) {
		if p.prevExists {
			abortTmp()
			return fmt.Errorf("target %q was deleted concurrently before atomic replace", p.relPath)
		}
	} else {
		abortTmp()
		return fmt.Errorf("re-inspect target %q: %w", p.relPath, lErr)
	}

	if err := p.dirRoot.Rename(p.tmpName, p.baseName); err != nil {
		abortTmp()
		return fmt.Errorf("atomic rename %q: %w", p.relPath, err)
	}
	p.tmpName = ""
	p.committed = true
	syncDirBestEffort(p.dirRoot)
	return nil
}

// Rollback restores the target file to its pre-PrepareAtomic state inside the
// pinned parent directory *os.Root ONLY if the target is still the exact inode
// and content published by Commit (never clobbering or deleting an external
// concurrent update).
func (p *PreparedWrite) Rollback() error {
	if p == nil || p.closed {
		return nil
	}
	defer p.Finish()
	if !p.committed {
		return nil
	}
	p.committed = false

	curInfo, lErr := p.dirRoot.Lstat(p.baseName)
	if lErr != nil {
		if errors.Is(lErr, os.ErrNotExist) && !p.prevExists {
			return nil
		}
		return fmt.Errorf("rollback inspect %q: %w", p.relPath, lErr)
	}
	if curInfo.Mode()&os.ModeSymlink != 0 || !curInfo.Mode().IsRegular() || p.tmpInfo == nil || !os.SameFile(p.tmpInfo, curInfo) {
		return fmt.Errorf("refusing to roll back %q: target was replaced externally after commit", p.relPath)
	}
	curBytes, rErr := readRegularBoundedFromRoot(p.dirRoot, p.baseName, max(p.maxExistingBytes, p.dataLen))
	if rErr != nil || int64(len(curBytes)) != p.dataLen || sha256.Sum256(curBytes) != p.dataSHA256 {
		return fmt.Errorf("refusing to roll back %q: target content was modified externally after commit", p.relPath)
	}

	if !p.prevExists {
		err := p.dirRoot.Remove(p.baseName)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		syncDirBestEffort(p.dirRoot)
		return err
	}
	rbTmp := fmt.Sprintf(".%s.rb.%d.%d", p.baseName, os.Getpid(), tmpSeq.Add(1))
	f, err := p.dirRoot.OpenFile(rbTmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, p.prevPerm)
	if err != nil {
		return err
	}
	_, wErr := f.Write(p.prevBytes)
	sErr := f.Sync()
	cErr := f.Close()
	if wErr != nil || sErr != nil || cErr != nil {
		_ = p.dirRoot.Remove(rbTmp)
		return errors.Join(wErr, sErr, cErr)
	}
	if rErr := p.dirRoot.Rename(rbTmp, p.baseName); rErr != nil {
		_ = p.dirRoot.Remove(rbTmp)
		return rErr
	}
	syncDirBestEffort(p.dirRoot)
	return nil
}

// Finish removes any uncommitted temporary file and closes the pinned *os.Root
// descriptors. Safe to call multiple times.
func (p *PreparedWrite) Finish() {
	if p == nil || p.closed {
		return
	}
	p.closed = true
	if !p.committed && p.tmpName != "" && p.dirRoot != nil {
		_ = p.dirRoot.Remove(p.tmpName)
		p.tmpName = ""
	}
	if p.dirRoot != nil && p.dirRoot != p.root {
		_ = p.dirRoot.Close()
	}
	if p.ownsRoot && p.root != nil {
		_ = p.root.Close()
	}
}

// PrevFileInfo returns the pre-existing regular target file's os.FileInfo if
// the target existed when PrepareAtomic ran, or nil if creating a new file.
func (p *PreparedWrite) PrevFileInfo() os.FileInfo {
	if p == nil || !p.prevExists {
		return nil
	}
	return p.prevInfo
}

// CommittedFileInfo returns the os.FileInfo of the newly published file
// (the staged temporary inode renamed over the target on Commit).
func (p *PreparedWrite) CommittedFileInfo() os.FileInfo {
	if p == nil {
		return nil
	}
	return p.tmpInfo
}

// WriteAtomic writes data atomically to relPath beneath rootDir using pinned
// *os.Root directory descriptors (Mkdir, Lstat, OpenRoot, OpenFile, Rename)
// with zero host-path re-resolution outside root.
func WriteAtomic(rootDir, relPath string, data []byte, filePerm os.FileMode, maxExistingBytes int64, verifyExisting func([]byte) error) error {
	pw, err := PrepareAtomic(rootDir, relPath, data, filePerm, maxExistingBytes, verifyExisting)
	if err != nil {
		return err
	}
	defer pw.Finish()
	return pw.Commit()
}

func ensureVerifiedParentRoot(root *os.Root, cleanRel string) (*os.Root, string, error) {
	return traverseParentRoot(root, cleanRel, true)
}

func openVerifiedParentRoot(root *os.Root, cleanRel string) (*os.Root, string, error) {
	return traverseParentRoot(root, cleanRel, false)
}

func traverseParentRoot(root *os.Root, cleanRel string, createMissing bool) (*os.Root, string, error) {
	parentRel := filepath.Dir(cleanRel)
	baseName := filepath.Base(cleanRel)
	if parentRel == "." || parentRel == "" {
		return root, baseName, nil
	}
	cur := root
	closeCur := func() {
		if cur != root {
			_ = cur.Close()
		}
	}
	for _, seg := range strings.Split(filepath.ToSlash(parentRel), "/") {
		if seg == "" || seg == "." {
			continue
		}
		info, lErr := cur.Lstat(seg)
		if errors.Is(lErr, os.ErrNotExist) && createMissing {
			if mErr := cur.Mkdir(seg, 0o700); mErr != nil && !errors.Is(mErr, os.ErrExist) {
				closeCur()
				return nil, "", fmt.Errorf("create directory %q: %w", seg, mErr)
			}
			info, lErr = cur.Lstat(seg)
		}
		if lErr != nil {
			closeCur()
			return nil, "", lErr
		}
		if info.Mode()&os.ModeSymlink != 0 {
			closeCur()
			return nil, "", fmt.Errorf("refusing symlink parent directory %q", seg)
		}
		if !info.IsDir() {
			closeCur()
			return nil, "", fmt.Errorf("parent path %q is not a directory", seg)
		}
		next, oErr := cur.OpenRoot(seg)
		if oErr != nil {
			closeCur()
			return nil, "", oErr
		}
		df, fErr := next.Open(".")
		if fErr != nil {
			_ = next.Close()
			closeCur()
			return nil, "", fErr
		}
		fInfo, sErr := df.Stat()
		_ = df.Close()
		if sErr != nil || !fInfo.IsDir() || !os.SameFile(info, fInfo) {
			_ = next.Close()
			closeCur()
			return nil, "", fmt.Errorf("parent directory %q changed during traversal", seg)
		}
		closeCur()
		cur = next
	}
	return cur, baseName, nil
}

func syncDirBestEffort(dirRoot *os.Root) {
	if dirRoot == nil {
		return
	}
	if df, err := dirRoot.Open("."); err == nil {
		_ = df.Sync()
		_ = df.Close()
	}
}

// ReadRegularBounded reads a regular file beneath rootDir via pinned *os.Root
// directory descriptors, rejecting symlinks on any parent directory segment or
// target file, non-regular entries, and files exceeding maxBytes.
func ReadRegularBounded(rootDir, relPath string, maxBytes int64) ([]byte, error) {
	cleanRel, err := cleanRelativeTarget(relPath)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	dirRoot, baseName, err := openVerifiedParentRoot(root, cleanRel)
	if err != nil {
		return nil, err
	}
	if dirRoot != root {
		defer func() { _ = dirRoot.Close() }()
	}
	return readRegularBoundedFromRoot(dirRoot, baseName, maxBytes)
}

func readRegularBoundedFromRoot(root *os.Root, baseName string, maxBytes int64) ([]byte, error) {
	info, err := root.Lstat(baseName)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing symlink %q", baseName)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("path %q is not a regular file", baseName)
	}
	if maxBytes > 0 && info.Size() > maxBytes {
		return nil, fmt.Errorf("file %q size %d exceeds maximum %d bytes", baseName, info.Size(), maxBytes)
	}
	f, err := root.Open(baseName)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fInfo, sErr := f.Stat()
	if sErr != nil {
		return nil, sErr
	}
	if !fInfo.Mode().IsRegular() || !os.SameFile(info, fInfo) {
		return nil, fmt.Errorf("opened descriptor %q is not the expected regular file", baseName)
	}
	if maxBytes <= 0 {
		return io.ReadAll(f)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("file %q exceeds maximum %d bytes", baseName, maxBytes)
	}
	return raw, nil
}

func cleanRelativeTarget(relPath string) (string, error) {
	cleanRel := filepath.Clean(strings.TrimSpace(relPath))
	if cleanRel == "" || cleanRel == "." || cleanRel == ".." || filepath.IsAbs(cleanRel) || strings.HasPrefix(cleanRel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q escapes workspace root", relPath)
	}
	return cleanRel, nil
}
