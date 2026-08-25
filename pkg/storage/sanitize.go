package storage

import (
	"errors"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Sentinel errors from path validation. Callers match with errors.Is.
var (
	ErrEmptyPath    = errors.New("storage: empty path")
	ErrNULInPath    = errors.New("storage: path contains NUL byte")
	ErrBackslash    = errors.New("storage: virtual path contains backslash")
	ErrAbsolutePath = errors.New("storage: absolute path rejected in virtual namespace")
	ErrEscapesRoot  = errors.New("storage: path escapes the mount root")
)

// CleanVirtual validates and normalizes a virtual relative path. The
// virtual namespace is slash-separated and rooted at the pool; every rule
// here exists to make traversal ("../../", absolute paths, separator
// smuggling) impossible at the boundary (spec: eliminate path traversal).
//
// The result is path.Clean-ed and guaranteed to:
//   - be non-empty and not "."
//   - contain no ".." elements, no leading slash, no backslashes, no NULs
func CleanVirtual(p string) (string, error) {
	if p == "" {
		return "", ErrEmptyPath
	}
	if strings.ContainsRune(p, 0) {
		return "", ErrNULInPath
	}
	if strings.ContainsRune(p, '\\') {
		return "", ErrBackslash
	}
	if path.IsAbs(p) {
		return "", ErrAbsolutePath
	}
	cleaned := path.Clean(p)
	if cleaned == "." {
		return "", ErrEmptyPath
	}
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", ErrEscapesRoot
	}
	return cleaned, nil
}

// ResolvePhysical maps a validated virtual path to a physical path that is
// guaranteed to stay inside the mount root. Defense in depth: even though
// CleanVirtual already removed traversal elements, the join result is
// re-verified against the root with filepath.Rel (safety rule 7).
func ResolvePhysical(root, vpath string) (string, error) {
	if root == "" {
		return "", errors.New("storage: empty mount root")
	}
	cleanedRoot := filepath.Clean(root)
	if !filepath.IsAbs(cleanedRoot) {
		return "", errors.New("storage: mount root must be absolute")
	}
	v, err := CleanVirtual(vpath)
	if err != nil {
		return "", err
	}
	joined := filepath.Join(cleanedRoot, filepath.FromSlash(v))
	rel, err := filepath.Rel(cleanedRoot, joined)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", ErrEscapesRoot
	}
	return joined, nil
}
