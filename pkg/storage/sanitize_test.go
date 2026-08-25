package storage

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestCleanVirtual(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr error
	}{
		{"a.txt", "a.txt", nil},
		{"sub/dir/b.txt", "sub/dir/b.txt", nil},
		{"a//b", "a/b", nil},
		{"a/./b", "a/b", nil},
		{"", "", ErrEmptyPath},
		{".", "", ErrEmptyPath},
		{"/abs", "", ErrAbsolutePath},
		{"../x", "", ErrEscapesRoot},
		{"a/../../x", "", ErrEscapesRoot},
		{"a\\b", "", ErrBackslash},
		{"a\x00b", "", ErrNULInPath},
	}
	for _, tc := range cases {
		got, err := CleanVirtual(tc.in)
		if tc.wantErr != nil {
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("CleanVirtual(%q) err = %v, want %v", tc.in, err, tc.wantErr)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("CleanVirtual(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
}

func TestResolvePhysical(t *testing.T) {
	root := "/mnt/archive"
	if _, err := ResolvePhysical(root, "../../etc/passwd"); !errors.Is(err, ErrEscapesRoot) {
		t.Fatalf("expected escape rejection, got %v", err)
	}
	want := filepath.Join(root, "a", "b.txt")
	got, err := ResolvePhysical(root, "a/b.txt")
	if err != nil || got != want {
		t.Fatalf("ResolvePhysical = (%q, %v), want %q", got, err, want)
	}
	if _, err := ResolvePhysical("", "a"); err == nil {
		t.Fatal("expected error for empty root")
	}
	if _, err := ResolvePhysical("relative/root", "a"); err == nil {
		t.Fatal("expected error for non-absolute root")
	}
}

func TestMountTable(t *testing.T) {
	tbl := NewMountTable()
	m1 := &Mount{ID: "m1", Label: "A", Root: "/mnt/a", Priority: 10}
	m2 := &Mount{ID: "m2", Label: "B", Root: "/mnt/b", Priority: 5}
	if err := tbl.Add(m1); err != nil {
		t.Fatal(err)
	}
	if err := tbl.Add(m2); err != nil {
		t.Fatal(err)
	}
	if err := tbl.Add(m1); err == nil {
		t.Fatal("duplicate add should fail")
	}
	if err := tbl.Add(&Mount{ID: "m3", Root: "not-absolute"}); err == nil {
		t.Fatal("invalid mount should be rejected")
	}
	all := tbl.All()
	if len(all) != 2 || all[0].ID != "m2" || all[1].ID != "m1" {
		t.Fatalf("priority ordering wrong: %+v", all)
	}
	if _, ok := tbl.Get("m2"); !ok {
		t.Fatal("Get(m2) should exist")
	}
	if err := tbl.Remove("m1"); err != nil {
		t.Fatal(err)
	}
	if err := tbl.Remove("m1"); err == nil {
		t.Fatal("remove of missing mount should fail")
	}
	if tbl.Len() != 1 {
		t.Fatalf("Len = %d, want 1", tbl.Len())
	}
}
