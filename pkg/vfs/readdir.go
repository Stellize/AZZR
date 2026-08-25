package vfs

import (
	"io/fs"
	"path"
	"strings"
)

// ReadDir implements fs.ReadDirFS. Results are sorted by name; the virtual
// root always includes the reserved __src__ namespace.
func (u *UnionFS) ReadDir(name string) ([]fs.DirEntry, error) {
	if !fs.ValidPath(name) {
		return nil, fs.ErrInvalid
	}
	s, err := u.current()
	if err != nil {
		return nil, err
	}
	switch {
	case name == ".":
		return dirEntries(s.children["."]), nil
	case name == SrcNamespace:
		kids := make([]childInfo, 0, len(s.mountTrees))
		for _, id := range s.mountOrder {
			kids = append(kids, childInfo{Name: id, IsDir: true, ModTime: s.builtAt})
		}
		return dirEntries(kids), nil
	case strings.HasPrefix(name, SrcNamespace+"/"):
		node, nerr := srcNode(s, name)
		if nerr != nil {
			return nil, &fs.PathError{Op: "readdir", Path: name, Err: nerr}
		}
		if !node.isDir {
			return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrInvalid}
		}
		return dirEntries(node.childList()), nil
	}
	e, ok := s.paths[name]
	if !ok || !e.IsDir {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrNotExist}
	}
	return dirEntries(s.children[name]), nil
}

// dirEntries converts a merged child list into fs.DirEntry values.
func dirEntries(kids []childInfo) []fs.DirEntry {
	out := make([]fs.DirEntry, len(kids))
	for i := range kids {
		out[i] = &dirEntry{c: kids[i]}
	}
	return out
}

// Stat implements fs.StatFS.
func (u *UnionFS) Stat(name string) (fs.FileInfo, error) {
	if !fs.ValidPath(name) {
		return nil, fs.ErrInvalid
	}
	s, err := u.current()
	if err != nil {
		return nil, err
	}
	if name == "." {
		return &statInfo{name: ".", modTime: s.builtAt, isDir: true}, nil
	}
	if name == SrcNamespace || strings.HasPrefix(name, SrcNamespace+"/") {
		f, err := u.openSrc(s, name)
		if err != nil {
			return nil, err
		}
		return f.Stat()
	}
	e, ok := s.paths[name]
	if !ok {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrNotExist}
	}
	return &statInfo{name: path.Base(name), size: e.Size, modTime: e.ModTime, isDir: e.IsDir}, nil
}
