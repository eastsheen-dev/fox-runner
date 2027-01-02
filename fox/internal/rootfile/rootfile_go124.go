//go:build !go1.25

package rootfile

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// SupportsAtomicWrite reports whether the current Go toolchain supports
// crash-atomic directory-relative file replacement via *os.Root.Rename (Go 1.25+).
const SupportsAtomicWrite = false

// ErrAtomicWriteUnsupported is returned on Go 1.24 when attempting to create or
// update schema baseline files, preventing non-atomic O_TRUNC writes from ever
// truncating or corrupting existing baselines. Read-only validation remains available.
var ErrAtomicWriteUnsupported = errors.New("atomic schema baseline updates require Go 1.25 or later (os.Root.Rename)")

// PreparedWrite represents a staged atomic file replacement inside an *os.Root.
type PreparedWrite struct{}

// PrepareAtomic fails closed on Go 1.24 without opening or truncating any file.
func PrepareAtomic(rootDir, relPath string, data []byte, filePerm os.FileMode, maxExistingBytes int64, verifyExisting func([]byte) error) (*PreparedWrite, error) {
	if _, err := cleanRelativeTarget(relPath); err != nil {
		return nil, err
	}
	return nil, ErrAtomicWriteUnsupported
}

// PrepareAtomicInRoot fails closed on Go 1.24 without opening or truncating any file.
func PrepareAtomicInRoot(pinnedRoot *os.Root, relPath string, data []byte, filePerm os.FileMode, maxExistingBytes int64, verifyExisting func([]byte) error) (*PreparedWrite, error) {
	if pinnedRoot == nil {
		return nil, errors.New("nil workspace root")
	}
	if _, err := cleanRelativeTarget(relPath); err != nil {
		return nil, err
	}
	return nil, ErrAtomicWriteUnsupported
}

// Commit is unreachable on Go 1.24 because PrepareAtomic fails closed.
func (p *PreparedWrite) Commit() error {
	return ErrAtomicWriteUnsupported
}

// Rollback is a no-op on Go 1.24.
func (p *PreparedWrite) Rollback() error {
	return nil
}

// Finish releases any resources held by PreparedWrite.
func (p *PreparedWrite) Finish() {}

// PrevFileInfo returns nil on Go 1.24.
func (p *PreparedWrite) PrevFileInfo() os.FileInfo { return nil }

// CommittedFileInfo returns nil on Go 1.24.
func (p *PreparedWrite) CommittedFileInfo() os.FileInfo { return nil }

// WriteAtomic fails closed on Go 1.24 without opening or truncating any file.
func WriteAtomic(rootDir, relPath string, data []byte, filePerm os.FileMode, maxExistingBytes int64, verifyExisting func([]byte) error) error {
	if _, err := cleanRelativeTarget(relPath); err != nil {
		return err
	}
	return ErrAtomicWriteUnsupported
}

// ReadRegularBounded reads a regular file beneath rootDir via *os.Root,
// verifying every parent directory segment is a regular non-symlink directory
// and rejecting symlinks, directories, FIFOs/devices, and oversized files.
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

	dirRoot, baseName, closeDir, err := openVerifiedParentRoot(root, cleanRel)
	if err != nil {
		return nil, err
	}
	defer closeDir()

	return readRegularBoundedFromRoot(dirRoot, baseName, maxBytes)
}

func openVerifiedParentRoot(root *os.Root, cleanRel string) (*os.Root, string, func(), error) {
	parentRel := filepath.Dir(cleanRel)
	baseName := filepath.Base(cleanRel)
	if parentRel == "." || parentRel == "" {
		return root, baseName, func() {}, nil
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
		if lErr != nil {
			closeCur()
			return nil, "", nil, lErr
		}
		if info.Mode()&os.ModeSymlink != 0 {
			closeCur()
			return nil, "", nil, fmt.Errorf("refusing symlink parent directory %q", seg)
		}
		if !info.IsDir() {
			closeCur()
			return nil, "", nil, fmt.Errorf("parent path %q is not a directory", seg)
		}
		next, oErr := cur.OpenRoot(seg)
		if oErr != nil {
			closeCur()
			return nil, "", nil, oErr
		}
		df, fErr := next.Open(".")
		if fErr != nil {
			_ = next.Close()
			closeCur()
			return nil, "", nil, fErr
		}
		fInfo, sErr := df.Stat()
		_ = df.Close()
		if sErr != nil || !fInfo.IsDir() || !os.SameFile(info, fInfo) {
			_ = next.Close()
			closeCur()
			return nil, "", nil, fmt.Errorf("parent directory %q changed during traversal", seg)
		}
		closeCur()
		cur = next
	}
	finalDir := cur
	return finalDir, baseName, func() {
		if finalDir != root {
			_ = finalDir.Close()
		}
	}, nil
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
