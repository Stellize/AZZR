package integrity

import (
	"testing"
)

func TestCheckpointRoundTrip(t *testing.T) {
	home := t.TempDir()
	st := newCheckpointState("p1", "fp", 10)
	st.mark(2)
	st.mark(7)
	if err := st.save(home); err != nil {
		t.Fatal(err)
	}
	stored, err := loadCheckpoint(home, "p1")
	if err != nil {
		t.Fatal(err)
	}
	if stored == nil || len(stored.Done) != 2 || stored.Done[0] != 2 || stored.Done[1] != 7 {
		t.Fatalf("stored = %+v", stored)
	}
	fresh := newCheckpointState("p1", "fp", 10)
	n := fresh.apply(stored)
	if n != 2 || !fresh.isDone(2) || !fresh.isDone(7) || fresh.isDone(0) {
		t.Fatalf("apply = %d, done=%v", n, fresh.done)
	}
	other := newCheckpointState("p1", "other-fp", 10)
	if other.valid(stored) {
		t.Fatal("fingerprint mismatch must invalidate")
	}
	wrongTotal := newCheckpointState("p1", "fp", 11)
	if wrongTotal.valid(stored) {
		t.Fatal("total mismatch must invalidate")
	}
	if err := removeCheckpoint(home, "p1"); err != nil {
		t.Fatal(err)
	}
	if err := removeCheckpoint(home, "p1"); err != nil {
		t.Fatal("double remove should be nil")
	}
}

func TestSafePoolFile(t *testing.T) {
	if got := safePoolFile("p-1_x"); got != "p-1_x.json" {
		t.Fatalf("safePoolFile = %q", got)
	}
	if got := safePoolFile("a/b c"); got != "a_b_c.json" {
		t.Fatalf("safePoolFile = %q", got)
	}
	if got := safePoolFile("///"); got != "___"+".json" {
		t.Fatalf("safePoolFile = %q", got)
	}
}
