// Package vfs implements AZAR's union-style virtual file system: a
// thread-safe, strictly read-only io/fs namespace that merges multiple
// physical archive mounts, deduplicates identical copies by SHA-256, and
// keeps every colliding version reachable through a source-tagged view.
//
// Guarantees:
//   - Read-only: every handle is opened O_RDONLY; there is no write path.
//   - Immutable publication: Rebuild assembles a full snapshot and swaps it
//     in with one atomic store; readers never see a half-built index.
//   - Traversal-proof: all names pass fs.ValidPath and, for physical
//     access, storage.ResolvePhysical's containment check.
package vfs

import (
	"errors"
	"io"
	"log"
	"sync"
	"sync/atomic"

	"github.com/Stellize/AZZR/azar/pkg/storage"
)

// SrcNamespace is the reserved top-level directory that exposes a
// source-tagged view of every physical mount: __src__/<mountID>/...
// It is the collision strategy's "no overwrite" guarantee: every copy that
// does not win canonical resolution remains readable under this namespace.
// A physical directory literally named "__src__" at a mount root is shadowed
// at the virtual root and stays reachable at __src__/<mountID>/__src__/.
const SrcNamespace = "__src__"

// DefaultMaxEntriesPerMount bounds entries indexed per mount per rebuild
// (safety rule 2: bounded execution).
const DefaultMaxEntriesPerMount = 5_000_000

// ErrNotReady is returned if the namespace is used before the first
// successful Rebuild.
var ErrNotReady = errors.New("vfs: index not built; call Rebuild first")

// ErrEntryLimit stops a single mount's walk when the entry bound is hit.
// The partial tree is still publishable; the limit is reported, not fatal.
var ErrEntryLimit = errors.New("vfs: per-mount entry limit reached")

// HashSource optionally supplies known SHA-256 digests so the union index
// can confirm deduplication instead of assuming it. The VFS never computes
// hashes itself; hashing is owned by pkg/integrity (single responsibility).
type HashSource interface {
	// Hash returns the digest (lowercase hex) for one physical copy, and
	// whether a value is known for that mount+path pair.
	Hash(mountID, relPath string) (string, bool)
}

// Options configures a UnionFS.
type Options struct {
	// MaxEntriesPerMount caps entries indexed per mount per rebuild.
	// Values <= 0 select DefaultMaxEntriesPerMount.
	MaxEntriesPerMount int64
	// HashSource is optional; nil means "hashes unknown".
	HashSource HashSource
	// Logger is optional; a discarded logger is used when nil.
	Logger *log.Logger
}

// UnionFS is the merged namespace. It implements fs.FS, fs.ReadDirFS and
// fs.StatFS. After a successful Rebuild the published snapshot is
// immutable; readers take an atomic load only, so reads never block on
// rebuilds (rebuilds serialize among themselves via mu).
type UnionFS struct {
	mounts *storage.MountTable
	opts   Options
	mu     sync.Mutex               // serializes rebuilds only
	index  atomic.Pointer[snapshot] // immutable once published
}

// New creates a UnionFS over the given mount table. The index is empty
// until Rebuild succeeds. A nil table is a programming error and panics
// fast rather than producing a silently broken namespace.
func New(mounts *storage.MountTable, opts Options) *UnionFS {
	if mounts == nil {
		panic("vfs: New requires a non-nil MountTable")
	}
	if opts.Logger == nil {
		opts.Logger = log.New(io.Discard, "", 0)
	}
	if opts.MaxEntriesPerMount <= 0 {
		opts.MaxEntriesPerMount = DefaultMaxEntriesPerMount
	}
	return &UnionFS{mounts: mounts, opts: opts}
}
