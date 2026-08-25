package vfs

import (
	"sort"
	"time"

	"github.com/Stellize/AZZR/azar/pkg/storage"
)

// sourceRef points at one physical copy of a virtual path.
type sourceRef struct {
	MountID string
	Root    string
	RelPath string // slash-separated, cleaned
	Size    int64
	ModTime time.Time
	SHA256  string // lowercase hex, "" when unknown
	IsDir   bool
}

// entry is the merged view of one virtual path across all mounts.
type entry struct {
	refs []sourceRef // ordered by mount priority (best first)
	// IsDir is the canonical kind after priority resolution.
	IsDir bool
	// Dedup is true when every ref is a file sharing one non-empty hash.
	Dedup bool
	// Conflict is true on a known hash mismatch or a file/dir type clash.
	Conflict bool
	// Canonical display metadata (size of refs[0], max mtime across refs).
	Size    int64
	ModTime time.Time
}

// childInfo is one directory listing record.
type childInfo struct {
	Name     string
	IsDir    bool
	Size     int64
	ModTime  time.Time
	Conflict bool
}

// mountNode is one node in a per-mount directory trie.
type mountNode struct {
	name     string
	rel      string                // slash-separated from mount root; root node is "."
	isDir    bool
	size     int64
	modTime  time.Time
	children map[string]*mountNode
}

// childList renders this node's children as a sorted listing. Used by the
// __src__ namespace, where each mount is browsed independently.
func (n *mountNode) childList() []childInfo {
	if n.children == nil {
		return nil
	}
	out := make([]childInfo, 0, len(n.children))
	for _, c := range n.children {
		out = append(out, childInfo{Name: c.name, IsDir: c.isDir, Size: c.size, ModTime: c.modTime})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// snapshot is an immutable, published union index. It is stored via
// atomic.Pointer; every field is frozen after publication.
type snapshot struct {
	builtAt    time.Time
	mountOrder []string               // mount IDs in canonical (priority) order
	mountRoots map[string]string      // mountID -> physical root
	mountTrees map[string]*mountNode  // mountID -> directory trie
	paths      map[string]*entry      // slash relpath -> merged entry
	children   map[string][]childInfo // parent slash path -> sorted children
}

// newSnapshot seeds the snapshot shell from a priority-ordered mount list.
func newSnapshot(mounts []*storage.Mount) *snapshot {
	s := &snapshot{
		builtAt:    time.Now().UTC(),
		mountRoots: make(map[string]string, len(mounts)),
		mountTrees: make(map[string]*mountNode, len(mounts)),
		paths:      make(map[string]*entry),
		children:   make(map[string][]childInfo),
	}
	for _, m := range mounts { // already priority-ordered by MountTable
		s.mountOrder = append(s.mountOrder, m.ID)
		s.mountRoots[m.ID] = m.Root
	}
	return s
}
