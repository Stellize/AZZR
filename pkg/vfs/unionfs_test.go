package vfs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Stellize/AZZR/azar/pkg/storage"
)

func writeFile(t *testing.T, dir, rel, content string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// fakeHashSource keys digests by "mountID/rel".
type fakeHashSource struct {
	m map[string]string
}

func (f fakeHashSource) Hash(mountID, rel string) (string, bool) {
	h, ok := f.m[mountID+"/"+rel]
	return h, ok
}

func buildFS(t *testing.T, mounts []*storage.Mount, hashes map[string]string) *UnionFS {
	t.Helper()
	tbl := storage.NewMountTable()
	for _, m := range mounts {
		if err := tbl.Add(m); err != nil {
			t.Fatal(err)
		}
	}
	u := New(tbl, Options{HashSource: fakeHashSource{m: hashes}})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := u.Rebuild(ctx); err != nil {
		t.Fatal(err)
	}
	return u
}

func readAll(t *testing.T, f fs.File) string {
	t.Helper()
	defer f.Close()
	b, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func mustOpen(t *testing.T, u *UnionFS, name string) fs.File {
	t.Helper()
	f, err := u.Open(name)
	if err != nil {
		t.Fatalf("open %s: %v", name, err)
	}
	return f
}

func names(t *testing.T, entries []fs.DirEntry) []string {
	t.Helper()
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = e.Name()
	}
	return out
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestUnionDedupAndPriority(t *testing.T) {
	m1 := t.TempDir()
	m2 := t.TempDir()
	// m2 has better (lower) priority.
	writeFile(t, m1, "dup.txt", "same")
	writeFile(t, m2, "dup.txt", "same")
	writeFile(t, m1, "conflict.txt", "v1")
	writeFile(t, m2, "conflict.txt", "v2")
	writeFile(t, m2, "only2.txt", "x")
	writeFile(t, m1, "sub/b.txt", "world")

	u := buildFS(t, []*storage.Mount{
		{ID: "m1", Label: "one", Root: m1, Priority: 10},
		{ID: "m2", Label: "two", Root: m2, Priority: 5},
	}, map[string]string{
		"m1/dup.txt": "abc", "m2/dup.txt": "abc",
		"m1/conflict.txt": "h1", "m2/conflict.txt": "h2",
	})

	root, err := fs.ReadDir(u, ".")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{SrcNamespace, "conflict.txt", "dup.txt", "only2.txt", "sub"}
	if got := names(t, root); !equalStrings(got, want) {
		t.Fatalf("root listing = %v, want %v", got, want)
	}

	if got := readAll(t, mustOpen(t, u, "dup.txt")); got != "same" {
		t.Fatalf("dup content = %q", got)
	}
	info, err := u.Entry("dup.txt")
	if err != nil {
		t.Fatal(err)
	}
	if info.Sources != 2 || !info.Dedup || info.Conflict {
		t.Fatalf("dup entry = %+v, want 2 sources, dedup, no conflict", info)
	}

	// Priority: m2 (prio 5) wins the conflict; v1 must not be lost.
	if got := readAll(t, mustOpen(t, u, "conflict.txt")); got != "v2" {
		t.Fatalf("conflict canonical = %q, want v2", got)
	}
	ci, err := u.Entry("conflict.txt")
	if err != nil {
		t.Fatal(err)
	}
	if !ci.Conflict || ci.Dedup {
		t.Fatalf("conflict entry = %+v, want conflict=true dedup=false", ci)
	}
	if got := readAll(t, mustOpen(t, u, SrcNamespace+"/m1/conflict.txt")); got != "v1" {
		t.Fatalf("src copy = %q, want v1", got)
	}
	if got := readAll(t, mustOpen(t, u, "sub/b.txt")); got != "world" {
		t.Fatalf("sub = %q", got)
	}
	srcs, err := fs.ReadDir(u, SrcNamespace)
	if err != nil {
		t.Fatal(err)
	}
	// Listed in canonical (priority) order: m2 (5) before m1 (10).
	if got := names(t, srcs); !equalStrings(got, []string{"m2", "m1"}) {
		t.Fatalf("src listing = %v", got)
	}
	sub, err := fs.ReadDir(u, SrcNamespace+"/m1/sub")
	if err != nil {
		t.Fatal(err)
	}
	if got := names(t, sub); !equalStrings(got, []string{"b.txt"}) {
		t.Fatalf("src sub listing = %v", got)
	}
}

func TestUnionTypeConflict(t *testing.T) {
	m1 := t.TempDir()
	m2 := t.TempDir()
	writeFile(t, m1, "d", "file-in-m1")
	writeFile(t, m2, "d/inner.txt", "dir-in-m2")
	u := buildFS(t, []*storage.Mount{
		{ID: "m1", Root: m1, Priority: 10},
		{ID: "m2", Root: m2, Priority: 5},
	}, nil)
	info, err := u.Entry("d")
	if err != nil {
		t.Fatal(err)
	}
	if !info.IsDir {
		t.Fatalf("canonical kind of 'd' = file, want dir (m2 has priority)")
	}
	if !info.Conflict {
		t.Fatalf("type clash must be flagged: %+v", info)
	}
	f, err := u.Open("d/inner.txt")
	if err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, f); got != "dir-in-m2" {
		t.Fatalf("inner = %q", got)
	}
	// The shadowed file copy stays reachable through the src namespace.
	if got := readAll(t, mustOpen(t, u, SrcNamespace+"/m1/d")); got != "file-in-m1" {
		t.Fatalf("shadowed copy = %q", got)
	}
}

func TestUnionTraversalRejected(t *testing.T) {
	m1 := t.TempDir()
	writeFile(t, m1, "a.txt", "x")
	u := buildFS(t, []*storage.Mount{{ID: "m1", Root: m1, Priority: 1}}, nil)
	for _, bad := range []string{"../etc/passwd", "/etc/passwd", "a/../a.txt", "a\\b", ""} {
		if _, err := u.Open(bad); err == nil {
			t.Errorf("Open(%q) should fail", bad)
		}
	}
	if _, err := u.Open("missing.txt"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("want fs.ErrNotExist, got %v", err)
	}
}

func TestRebuildEntryLimit(t *testing.T) {
	m1 := t.TempDir()
	for i := 0; i < 50; i++ {
		writeFile(t, m1, fmt.Sprintf("f%02d.txt", i), "x")
	}
	tbl := storage.NewMountTable()
	if err := tbl.Add(&storage.Mount{ID: "m1", Root: m1, Priority: 1}); err != nil {
		t.Fatal(err)
	}
	u := New(tbl, Options{MaxEntriesPerMount: 10})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := u.Rebuild(ctx); err != nil {
		t.Fatal(err)
	}
	entries, err := fs.ReadDir(u, ".")
	if err != nil {
		t.Fatal(err)
	}
	fileCount := 0
	for _, e := range entries {
		if !e.IsDir() {
			fileCount++
		}
	}
	if fileCount > 9 {
		t.Fatalf("entry limit not enforced: %d files visible", fileCount)
	}
}

func TestRebuildCanceled(t *testing.T) {
	m1 := t.TempDir()
	writeFile(t, m1, "a.txt", "x")
	tbl := storage.NewMountTable()
	if err := tbl.Add(&storage.Mount{ID: "m1", Root: m1, Priority: 1}); err != nil {
		t.Fatal(err)
	}
	u := New(tbl, Options{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := u.Rebuild(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
	if _, err := u.Open("a.txt"); !errors.Is(err, ErrNotReady) {
		t.Fatalf("want ErrNotReady, got %v", err)
	}
}

func TestOpenReaderSeek(t *testing.T) {
	m1 := t.TempDir()
	writeFile(t, m1, "big.txt", strings.Repeat("0123456789", 1000))
	u := buildFS(t, []*storage.Mount{{ID: "m1", Root: m1, Priority: 1}}, nil)
	rc, fi, err := u.OpenReader("big.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	if fi.Size() != 10000 {
		t.Fatalf("size = %d", fi.Size())
	}
	if _, err := rc.Seek(5, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 5)
	if _, err := io.ReadFull(rc, b); err != nil {
		t.Fatal(err)
	}
	if string(b) != "56789" {
		t.Fatalf("seek read = %q", b)
	}
	if _, _, err := u.OpenReader("nope.txt"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("want fs.ErrNotExist, got %v", err)
	}
}
