package vfs

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"time"
)

// fileRef is a read-only regular file handle.
type fileRef struct {
	f    *os.File
	fi   fs.FileInfo
	name string
}

func (r *fileRef) Read(p []byte) (int, error) { return r.f.Read(p) }
func (r *fileRef) Stat() (fs.FileInfo, error)  { return r.fi, nil }
func (r *fileRef) Close() error               { return r.f.Close() }

// roSeek exposes an opened file as io.ReadSeekCloser only — the interface
// has no Write method, so consumers (e.g. the HTTP layer) cannot mutate
// archive bytes even in principle (structural read-only guarantee).
type roSeek struct {
	f *os.File
}

func (r *roSeek) Read(p []byte) (int, error) { return r.f.Read(p) }
func (r *roSeek) Seek(offset int64, whence int) (int64, error) {
	return r.f.Seek(offset, whence)
}
func (r *roSeek) Close() error { return r.f.Close() }

// dirFile is a read-only directory handle.
type dirFile struct {
	name    string
	entries []fs.DirEntry
	modTime time.Time
	off     int
}

// dirFileFrom builds a directory handle over a child listing.
func dirFileFrom(name string, kids []childInfo, modTime time.Time) *dirFile {
	return &dirFile{name: name, entries: dirEntries(kids), modTime: modTime}
}

// Read always returns io.EOF: directories carry no data (io/fs contract).
func (d *dirFile) Read([]byte) (int, error) { return 0, io.EOF }

func (d *dirFile) Stat() (fs.FileInfo, error) {
	return &statInfo{name: path.Base(d.name), modTime: d.modTime, isDir: true}, nil
}

func (d *dirFile) Close() error { return nil }

// ReadDir implements the ReadDirer contract: n < 0 returns all remaining
// entries; once exhausted, further calls return io.EOF.
func (d *dirFile) ReadDir(n int) ([]fs.DirEntry, error) {
	if d.off >= len(d.entries) {
		return nil, io.EOF
	}
	remaining := len(d.entries) - d.off
	if n < 0 || n > remaining {
		n = remaining
	}
	out := d.entries[d.off : d.off+n]
	d.off += n
	return out, nil
}

// dirEntry implements fs.DirEntry over a childInfo.
type dirEntry struct {
	c childInfo
}

func (e *dirEntry) Name() string       { return e.c.Name }
func (e *dirEntry) IsDir() bool        { return e.c.IsDir }
func (e *dirEntry) Type() fs.FileMode  {
	if e.c.IsDir {
		return fs.ModeDir
	}
	return 0
}
func (e *dirEntry) Info() (fs.FileInfo, error) {
	return &statInfo{name: e.c.Name, size: e.c.Size, modTime: e.c.ModTime, isDir: e.c.IsDir}, nil
}

// statInfo implements fs.FileInfo for virtual entries. File modes are
// rendered read-only (0o444 / dirs 0o555) as a signal that the namespace
// is immutable.
type statInfo struct {
	name    string
	size    int64
	modTime time.Time
	isDir   bool
}

func (s *statInfo) Name() string     { return s.name }
func (s *statInfo) Size() int64      { return s.size }
func (s *statInfo) Mode() fs.FileMode {
	if s.isDir {
		return fs.ModeDir | 0o555
	}
	return 0o444
}
func (s *statInfo) ModTime() time.Time { return s.modTime }
func (s *statInfo) IsDir() bool        { return s.isDir }
func (s *statInfo) Sys() any           { return nil }

// openReadOnly opens a physical archive file read-only. O_RDONLY is the
// only open mode on archive paths in this codebase — the union namespace
// is immutable by construction (spec: strict read-only mounts).
func openReadOnly(physical, vname string) (fs.File, error) {
	f, err := os.OpenFile(physical, os.O_RDONLY, 0)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: vname, Err: err}
	}
	fi, serr := f.Stat()
	if serr != nil {
		if cerr := f.Close(); cerr != nil {
			return nil, fmt.Errorf("vfs: open %s: %w (close: %v)", vname, serr, cerr)
		}
		return nil, &fs.PathError{Op: "open", Path: vname, Err: serr}
	}
	return &fileRef{f: f, fi: fi, name: vname}, nil
}
