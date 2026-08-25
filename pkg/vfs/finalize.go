package vfs

import (
	"sort"
	"strings"
)

// finalize merges the per-mount tries into the union structures: merged
// path entries (with priority, dedup and conflict resolution) and
// per-directory child listings. It is a pure in-memory transform over
// already-bounded data.
func (u *UnionFS) finalize(snap *snapshot) {
	u.collectPaths(snap)
	for _, e := range snap.paths {
		resolveEntry(e)
	}
	buildChildren(snap)
}

// collectPaths walks each mount trie in canonical (priority) order and
// appends one sourceRef per physical copy of a path, so refs end up
// sorted by priority without an extra sort pass.
func (u *UnionFS) collectPaths(snap *snapshot) {
	for _, id := range snap.mountOrder {
		var stack []*mountNode
		stack = append(stack, snap.mountTrees[id])
		for len(stack) > 0 {
			n := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			e, ok := snap.paths[n.rel]
			if !ok {
				e = &entry{}
				snap.paths[n.rel] = e
			}
			ref := sourceRef{
				MountID: id,
				Root:    snap.mountRoots[id],
				RelPath: n.rel,
				Size:    n.size,
				ModTime: n.modTime,
				IsDir:   n.isDir,
			}
			if u.opts.HashSource != nil {
				if h, known := u.opts.HashSource.Hash(id, n.rel); known {
					ref.SHA256 = h
				}
			}
			e.refs = append(e.refs, ref)
			if n.modTime.After(e.ModTime) {
				e.ModTime = n.modTime
			}
			for _, c := range n.children {
				stack = append(stack, c)
			}
		}
	}
}

// resolveEntry computes the canonical kind, conflict and dedup flags for
// one merged path. refs are already priority-ordered, so canonical is
// refs[0]. Dedup requires every copy to be a file with the same known
// hash; unknown hashes are conservative (no dedup claim, no false
// conflict).
func resolveEntry(e *entry) {
	if len(e.refs) == 0 {
		return
	}
	e.IsDir = e.refs[0].IsDir
	e.Size = e.refs[0].Size
	if len(e.refs) == 1 {
		return
	}
	typeClash := false
	for _, r := range e.refs[1:] {
		if r.IsDir != e.refs[0].IsDir {
			typeClash = true
			break
		}
	}
	if e.IsDir {
		e.Conflict = typeClash
		return
	}
	h0 := e.refs[0].SHA256
	allSame := h0 != ""
	conflictHash := false
	for _, r := range e.refs[1:] {
		if r.SHA256 == "" {
			allSame = false
			continue
		}
		if allSame && r.SHA256 != h0 {
			conflictHash = true
			allSame = false
		}
	}
	e.Conflict = conflictHash || typeClash
	e.Dedup = allSame && !typeClash
}

// buildChildren derives per-directory union listings from the merged path
// table, then reserves the __src__ namespace at the virtual root.
func buildChildren(snap *snapshot) {
	for rel, e := range snap.paths {
		if rel == "." {
			continue
		}
		parent, name := splitParent(rel)
		snap.children[parent] = append(snap.children[parent], childInfo{
			Name: name, IsDir: e.IsDir, Size: e.Size, ModTime: e.ModTime, Conflict: e.Conflict,
		})
	}
	for _, kids := range snap.children {
		sort.Slice(kids, func(i, j int) bool { return kids[i].Name < kids[j].Name })
	}
	snap.children["."] = append(snap.children["."], childInfo{
		Name: SrcNamespace, IsDir: true, ModTime: snap.builtAt,
	})
	sort.Slice(snap.children["."], func(i, j int) bool {
		return snap.children["."][i].Name < snap.children["."][j].Name
	})
}

// splitParent returns the parent directory and base name of a slash
// path; the top level has parent ".".
func splitParent(rel string) (parent, name string) {
	i := strings.LastIndex(rel, "/")
	if i < 0 {
		return ".", rel
	}
	return rel[:i], rel[i+1:]
}
