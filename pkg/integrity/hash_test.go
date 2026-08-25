package integrity

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// sha256("hello") — fixed test vector.
const helloSHA = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"

// sha256("") — fixed test vector.
const emptySHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

func TestHashFileKnownVector(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "h.txt")
	if err := os.WriteFile(p, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	buf := NewBufferPool(8) // tiny pool forces multi-chunk reads
	h, n, err := HashFile(context.Background(), buf, p)
	if err != nil {
		t.Fatal(err)
	}
	if h != helloSHA || n != 5 {
		t.Fatalf("hash = (%s, %d)", h, n)
	}
}

func TestHashFileEmpty(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "e")
	if err := os.WriteFile(p, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	h, n, err := HashFile(context.Background(), NewBufferPool(0), p)
	if err != nil {
		t.Fatal(err)
	}
	if h != emptySHA || n != 0 {
		t.Fatalf("empty hash = (%s, %d)", h, n)
	}
}

func TestHashFileMissing(t *testing.T) {
	_, _, err := HashFile(context.Background(), NewBufferPool(0), filepath.Join(t.TempDir(), "nope"))
	if err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestHashFileCanceled(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("/dev/null not present on windows")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := HashFile(ctx, NewBufferPool(0), "/dev/null"); err == nil {
		t.Fatal("expected context error")
	}
}

func TestBufferPoolReuse(t *testing.T) {
	p := NewBufferPool(16)
	b := p.Get()
	if cap(b) != 16 || len(b) != 16 {
		t.Fatalf("buffer = %d/%d", len(b), cap(b))
	}
	copy(b, "hello")
	p.Put(b)
	b2 := p.Get()
	if string(b2[:5]) != "hello" {
		t.Fatalf("pool did not recycle buffer: %q", b2[:5])
	}
}
