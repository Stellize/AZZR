package vfs

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/Stellize/AZZR/azar/pkg/storage"
)

// current loads the published snapshot or reports ErrNotReady.
func (u *UnionFS) current() (*snapshot, error) {
	s := u.index.Load()
	if s == nil {
		return nil, ErrNotReady
	}
	return s, nil
}

// Open implements fs.FS. The returned handles are strictly read-only; the
// namespace has no write path at all.
func (u *UnionFS) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, fs.ErrInvalid
	}
	s, err := u.current()
	if err != nil {
		return nil, err
	}
	if name == "." {
		return dirFileFrom(".", s.children["."], s.builtAt), nil
	}
	if name == SrcNamespace || strings.HasPrefix(name, SrcNamespace+"/") {
		return u.openSrc(s, name)
	}
	e, ok := s.paths[name]
	if !ok {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	if e.IsDir {
		return dirFileFrom(name, s.children[name], e.ModTime), nil
	}
	p, perr := storage.ResolvePhysical(e.refs[0].Root, e.refs[0].RelPath)
	if perr != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: perr}
	}
	return openReadOnly(p, name)
}

// openSrc resolves names inside the reserved __src__/<mountID>/...
// namespace (source-tagged views of individual mounts).
func (u *UnionFS) openSrc(s *snapshot, name string) (fs.File, error) {
	if name == SrcNamespace {
		kids := make([]childInfo, 0, len(s.mountTrees))
		for _, id := range s.mountOrder {
			kids = append(kids, childInfo{Name: id, IsDir: true, ModTime: s.builtAt})
		}
		return dirFileFrom(name, kids, s.builtAt), nil
	}
	node, err := srcNode(s, name)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	if node.isDir {
		return dirFileFrom(name, node.childList(), node.modTime), nil
	}
	mountID := strings.Split(name, "/")[1]
	p, perr := storage.ResolvePhysical(s.mountRoots[mountID], node.rel)
	if perr != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: perr}
	}
	return openReadOnly(p, name)
}

// srcNode walks the __src__ namespace to a per-mount trie node.
func srcNode(s *snapshot, name string) (*mountNode, error) {
	parts := strings.Split(strings.TrimPrefix(name, SrcNamespace+"/"), "/")
	root, ok := s.mountTrees[parts[0]]
	if !ok {
		return nil, fs.ErrNotExist
	}
	node := root
	for _, seg := range parts[1:] {
		next, ok := node.children[seg]
		if !ok {
			return nil, fs.ErrNotExist
		}
		node = next
	}
	return node, nil
}

// resolveFile maps any readable file name (union or __src__) to its
// physical path.
func (u *UnionFS) resolveFile(name string, s *snapshot) (string, error) {
	if name == SrcNamespace || strings.HasPrefix(name, SrcNamespace+"/") {
		node, err := srcNode(s, name)
		if err != nil {
			return "", err
		}
		if node.isDir {
			return "", &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
		}
		mountID := strings.Split(name, "/")[1]
		return storage.ResolvePhysical(s.mountRoots[mountID], node.rel)
	}
	e, ok := s.paths[name]
	if !ok || e.IsDir {
		return "", &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	return storage.ResolvePhysical(e.refs[0].Root, e.refs[0].RelPath)
}

// OpenReader returns a structurally write-proof io.ReadSeekCloser over the
// file at name. The HTTP layer uses it for Range streaming; because the
// exposed interface has no Write method, delivery code cannot mutate
// archive bytes even in principle. Only regular files can be opened this
// way.
func (u *UnionFS) OpenReader(name string) (io.ReadSeekCloser, fs.FileInfo, error) {
	if !fs.ValidPath(name) {
		return nil, nil, fs.ErrInvalid
	}
	s, err := u.current()
	if err != nil {
		return nil, nil, err
	}
	p, err := u.resolveFile(name, s)
	if err != nil {
		return nil, nil, err
	}
	f, err := os.OpenFile(p, os.O_RDONLY, 0)
	if err != nil {
		return nil, nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	fi, serr := f.Stat()
	if serr != nil {
		if cerr := f.Close(); cerr != nil {
			return nil, nil, fmt.Errorf("vfs: open %s: %w (close: %v)", name, serr, cerr)
		}
		return nil, nil, &fs.PathError{Op: "open", Path: name, Err: serr}
	}
	return &roSeek{f: f}, fi, nil
}

// EntryInfo exposes merged metadata for one virtual path.
type EntryInfo struct {
	RelPath        string
	IsDir          bool
	Size           int64
	ModTime        time.Time
	SHA256         string    // canonical copy's hash, "" when unknown
	CanonicalMount string
	Conflict       bool
	Dedup          bool
	Sources        int
}

// Entry returns merged metadata for name (used by the HTTP layer for
// ETags and by operators to inspect collisions).
func (u *UnionFS) Entry(name string) (EntryInfo, error) {
	var info EntryInfo
	if !fs.ValidPath(name) {
		return info, fs.ErrInvalid
	}
	s, err := u.current()
	if err != nil {
		return info, err
	}
	e, ok := s.paths[name]
	if !ok || len(e.refs) == 0 {
		return info, &fs.PathError{Op: "entry", Path: name, Err: fs.ErrNotExist}
	}
	info = EntryInfo{
		RelPath:        name,
		IsDir:          e.IsDir,
		Size:           e.Size,
		ModTime:        e.ModTime,
		SHA256:         e.refs[0].SHA256,
		CanonicalMount: e.refs[0].MountID,
		Conflict:       e.Conflict,
		Dedup:          e.Dedup,
		Sources:        len(e.refs),
	}
	return info, nil
}
