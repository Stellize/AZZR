package vfs

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// WalkFn receives every entry as a slash-separated relative path.
// skip() records the entry as unreadable/filtered without stopping the
// walk; returning a non-nil error stops the walk with that error.
type WalkFn func(rel string, d fs.DirEntry, skip func())

// WalkMount iterates a physical root with filepath.WalkDir — the standard
// library's iterative walker (safety rule 1: no custom unbounded
// recursion). Execution is bounded by ctx and maxEntries (0 = unlimited).
// Unreadable entries are skipped and counted, never fatal. The root itself
// is visited first with rel == ".".
func WalkMount(ctx context.Context, root string, maxEntries int64, fn WalkFn) (visited, skipped int64, err error) {
	if fn == nil {
		return 0, 0, fmt.Errorf("vfs: nil walk function")
	}
	if ctx == nil {
		return 0, 0, fmt.Errorf("vfs: nil context")
	}
	root = filepath.Clean(root)
	fi, statErr := os.Stat(root)
	if statErr != nil {
		return 0, 0, fmt.Errorf("vfs: stat %s: %w", root, statErr)
	}
	if !fi.IsDir() {
		return 0, 0, fmt.Errorf("vfs: %s is not a directory", root)
	}
	walkErr := filepath.WalkDir(root, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			skipped++
			return nil
		}
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if maxEntries > 0 && visited >= maxEntries {
			return ErrEntryLimit
		}
		visited++
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			skipped++
			return nil
		}
		return fn(filepath.ToSlash(rel), d, func() { skipped++ })
	})
	if walkErr != nil {
		return visited, skipped, walkErr
	}
	return visited, skipped, nil
}
