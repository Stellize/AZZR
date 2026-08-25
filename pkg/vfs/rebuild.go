package vfs

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"github.com/Stellize/AZZR/azar/pkg/storage"
)

// Rebuild re-walks every mount and atomically publishes a fresh snapshot.
// It is bounded by ctx and per-mount entry limits. A partial walk result
// (ErrEntryLimit, skipped entries) is still publishable; but if no mount
// could be indexed at all, the rebuild fails and the previous snapshot —
// or the not-ready state — stays in place. Readers are never served a
// half-built index.
func (u *UnionFS) Rebuild(ctx context.Context) error {
	if cerr := ctx.Err(); cerr != nil {
		return cerr
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if cerr := ctx.Err(); cerr != nil {
		return cerr
	}

	mounts := u.mounts.All()
	if len(mounts) == 0 {
		return errors.New("vfs: no mounts registered")
	}
	snap := newSnapshot(mounts)
	indexed := 0
	for _, m := range mounts {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if err := u.indexMount(ctx, m, snap); err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return err
			}
			u.opts.Logger.Printf("vfs: mount %s not indexed: %v", m.ID, err)
			continue
		}
		indexed++
	}
	if indexed == 0 {
		return errors.New("vfs: no mounts could be indexed")
	}
	u.finalize(snap)
	u.index.Store(snap)
	u.opts.Logger.Printf("vfs: index rebuilt: %d/%d mounts, %d virtual paths",
		indexed, len(mounts), len(snap.paths))
	return nil
}

// indexMount walks one mount root and attaches its directory trie to snap.
// Symlinks and special files never enter the archive (threat model: a
// symlink escaping the root would break the read-only containment
// guarantee). Unreadable entries are skipped, not fatal.
func (u *UnionFS) indexMount(ctx context.Context, m *storage.Mount, snap *snapshot) error {
	rootNode := &mountNode{name: ".", rel: ".", isDir: true, children: make(map[string]*mountNode)}
	snap.mountTrees[m.ID] = rootNode
	var stack []*mountNode
	stack = append(stack, rootNode)

	_, skipped, err := WalkMount(ctx, m.Root, u.opts.MaxEntriesPerMount, func(rel string, d fs.DirEntry, skip func()) error {
		if rel == "." {
			if info, ierr := d.Info(); ierr == nil {
				rootNode.modTime = info.ModTime()
			}
			return nil
		}
		mode := d.Type()
		if mode&fs.ModeSymlink != 0 || (!mode.IsDir() && mode&fs.ModeType != 0) {
			skip()
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil {
			skip()
			return nil
		}
		depth := strings.Count(rel, "/")
		for len(stack) > depth+1 {
			stack = stack[:len(stack)-1]
		}
		parent := stack[len(stack)-1]
		n := &mountNode{name: d.Name(), rel: rel, isDir: mode.IsDir(), size: info.Size(), modTime: info.ModTime()}
		if mode.IsDir() {
			n.children = make(map[string]*mountNode)
			stack = append(stack, n)
		}
		parent.children[d.Name()] = n
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrEntryLimit) {
			u.opts.Logger.Printf("vfs: mount %s: walk truncated at %d entries", m.ID, u.opts.MaxEntriesPerMount)
			return nil // partial tree is structurally valid
		}
		delete(snap.mountTrees, m.ID)
		return fmt.Errorf("vfs: index mount %s: %w", m.ID, err)
	}
	if skipped > 0 {
		u.opts.Logger.Printf("vfs: mount %s: %d entries skipped (unreadable or special files)", m.ID, skipped)
	}
	return nil
}
