package ledger

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Stellize/AZZR/azar/pkg/storage"
)

func TestMountsRoundTrip(t *testing.T) {
	home := t.TempDir()
	s, err := Open(home)
	if err != nil {
		t.Fatal(err)
	}
	ms := []*storage.Mount{
		{ID: "m1", Label: "Pool A", Root: "/mnt/a", Priority: 1},
		{ID: "m2", Label: `Pool, B "quoted"`, Root: "/mnt/b", Priority: 2},
	}
	if err := s.SaveMounts(ms); err != nil {
		t.Fatal(err)
	}
	got, err := s.LoadMounts()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Label != ms[0].Label || got[1].Label != ms[1].Label ||
		got[1].Root != "/mnt/b" || got[1].Priority != 2 {
		t.Fatalf("round trip = %+v", got)
	}
}

func TestPoolsRoundTrip(t *testing.T) {
	home := t.TempDir()
	s, err := Open(home)
	if err != nil {
		t.Fatal(err)
	}
	pools := []*Pool{{ID: "p1", Name: "Cold", MountIDs: []string{"m1", "m2"}}}
	if err := s.SavePools(pools); err != nil {
		t.Fatal(err)
	}
	got, err := s.LoadPools()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != "p1" || len(got[0].MountIDs) != 2 {
		t.Fatalf("pools = %+v", got)
	}
}

func TestCatalogAndGolden(t *testing.T) {
	home := t.TempDir()
	s, err := Open(home)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	rows := []*FileRow{{
		UUID: "u1", MountID: "m1", RelPath: "a.txt",
		Size: 5, MTimeNS: 1, Status: StatusTracked, UpdatedAt: now,
	}}
	if err := s.SaveCatalog(rows); err != nil {
		t.Fatal(err)
	}
	catalog, err := s.LoadCatalog()
	if err != nil {
		t.Fatal(err)
	}
	if len(catalog) != 1 || catalog[0].RelPath != "a.txt" || catalog[0].Status != StatusTracked {
		t.Fatalf("catalog = %+v", catalog)
	}
	ab := strings.Repeat("ab", 32)
	cd := strings.Repeat("cd", 32)
	if err := s.SaveGolden("p1", []GoldenRow{{PoolID: "p1", RelPath: "a.txt", SHA256: ab, CampaignID: "c1", CapturedAt: now}}); err != nil {
		t.Fatal(err)
	}
	// Saving pool p2 must not clobber pool p1's rows.
	if err := s.SaveGolden("p2", []GoldenRow{{PoolID: "p2", RelPath: "x", SHA256: cd, CampaignID: "c2", CapturedAt: now}}); err != nil {
		t.Fatal(err)
	}
	g1, err := s.LoadGolden("p1")
	if err != nil {
		t.Fatal(err)
	}
	if g1["a.txt"] != ab || len(g1) != 1 {
		t.Fatalf("golden p1 = %v", g1)
	}
	g2, err := s.LoadGolden("p2")
	if err != nil {
		t.Fatal(err)
	}
	if len(g2) != 1 || g2["x"] != cd {
		t.Fatalf("golden p2 = %v", g2)
	}
	if err := s.SaveGolden("p1", []GoldenRow{{PoolID: "p1", RelPath: "bad", SHA256: "nothex"}}); err == nil {
		t.Fatal("invalid sha256 must be rejected")
	}
}

func TestMergeGoldenPreservesUntouchedRows(t *testing.T) {
	store, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a := strings.Repeat("aa", 32)
	b := strings.Repeat("bb", 32)
	b2 := strings.Repeat("cc", 32)
	rows := []GoldenRow{
		{PoolID: "p1", RelPath: "x.txt", SHA256: a, CampaignID: "c1"},
		{PoolID: "p1", RelPath: "y.txt", SHA256: b, CampaignID: "c1"},
		{PoolID: "p2", RelPath: "x.txt", SHA256: a, CampaignID: "c1"},
	}
	if err := store.SaveGolden("p1", rows[:2]); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveGolden("p2", rows[2:]); err != nil {
		t.Fatal(err)
	}
	// A resumed campaign only re-baselines y.txt: x.txt and p2 must keep
	// their original rows.
	if err := store.MergeGolden("p1", []GoldenRow{{PoolID: "p1", RelPath: "y.txt", SHA256: b2, CampaignID: "c2"}}); err != nil {
		t.Fatal(err)
	}
	got, err := store.LoadGolden("p1")
	if err != nil {
		t.Fatal(err)
	}
	if got["x.txt"] != a || got["y.txt"] != b2 || len(got) != 2 {
		t.Fatalf("merged golden = %v", got)
	}
	if other, _ := store.LoadGolden("p2"); other["x.txt"] != a || len(other) != 1 {
		t.Fatalf("other pool disturbed: %v", other)
	}
}

func TestAuditAppendAndTail(t *testing.T) {
	home := t.TempDir()
	s, err := Open(home)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if err := s.AppendAudit(AuditEntry{Event: EvCorrupted, PoolID: "p1", RelPath: "f.txt", Detail: "det"}); err != nil {
			t.Fatal(err)
		}
	}
	tail, err := s.TailAudit(3)
	if err != nil {
		t.Fatal(err)
	}
	if len(tail) != 3 {
		t.Fatalf("tail = %d rows", len(tail))
	}
	data, err := os.ReadFile(filepath.Join(home, FileAudit))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(data), "\n"); got != 6 { // header + 5 records
		t.Fatalf("audit lines = %d, want 6", got)
	}
}

func TestWriteFileAtomic(t *testing.T) {
	home := t.TempDir()
	p := filepath.Join(home, "out.csv")
	if err := WriteFileAtomic(p, []byte("1\n2\n")); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "1\n2\n" {
		t.Fatalf("data = %q", data)
	}
	entries, err := os.ReadDir(home)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("leftover files: %+v", entries)
	}
}
