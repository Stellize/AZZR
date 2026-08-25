package util

import (
	"regexp"
	"testing"
)

var hex32 = regexp.MustCompile(`^[0-9a-f]{32}$`)

func TestStableID(t *testing.T) {
	a := StableID("azar", "m1", "a.txt")
	b := StableID("azar", "m1", "a.txt")
	c := StableID("azar", "m2", "a.txt")
	d := StableID("azar", "m1", "b.txt")
	if a != b {
		t.Fatal("StableID is not deterministic")
	}
	if a == c || a == d {
		t.Fatal("different inputs must produce different ids")
	}
	if !hex32.MatchString(a) {
		t.Fatalf("unexpected id format %q", a)
	}
}
