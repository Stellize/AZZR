package integrity

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Stellize/AZZR/azar/pkg/ledger"
)

func writeArchiveFile(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyDetectsCorruption(t *testing.T) {
	root := t.TempDir()
	home := t.TempDir()
	store, err := ledger.Open(home)
	if err != nil {
		t.Fatal(err)
	}
	writeArchiveFile(t, root, "a.txt", "alpha")
	writeArchiveFile(t, root, "sub/b.txt", "beta")
	writeArchiveFile(t, root, "new.txt", "gamma")

	golden := map[string]string{
		"a.txt":     hashOf(t, "alpha"),
		"sub/b.txt": hashOf(t, "NOT-beta"), // stale golden row -> mismatch
	}
	items := []Item{
		{UUID: "u1", MountID: "m1", RelPath: "a.txt", Physical: filepath.Join(root, "a.txt"), Size: 5},
		{UUID: "u2", MountID: "m1", RelPath: "sub/b.txt", Physical: filepath.Join(root, "sub", "b.txt"), Size: 4},
		{UUID: "u3", MountID: "m1", RelPath: "gone.txt", Physical: filepath.Join(root, "gone.txt"), Size: 1},
		{UUID: "u4", MountID: "m1", RelPath: "new.txt", Physical: filepath.Join(root, "new.txt"), Size: 5},
	}
	v, err := NewVerifier(VerifierConfig{Home: home, PoolID: "p1", Workers: 2}, store)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	report, statuses, hashes, err := v.Run(ctx, "c1", items, golden)
	if err != nil {
		t.Fatal(err)
	}
	if report.OK != 1 || report.Corrupted != 1 || report.Missing != 1 || report.Untracked != 1 {
		t.Fatalf("report = %+v", report)
	}
	if report.Status() != "FAIL" {
		t.Fatalf("status = %q, want FAIL", report.Status())
	}
	if statuses["u2"] != ledger.StatusCorrupted || statuses["u3"] != ledger.StatusMissing ||
		statuses["u4"] != ledger.StatusTracked || statuses["u1"] != ledger.StatusTracked {
		t.Fatalf("statuses = %v", statuses)
	}
	if _, ok := hashes["a.txt"]; !ok {
		t.Fatal("hashes missing a.txt")
	}
	// Clean campaign -> checkpoint removed.
	if _, serr := os.Stat(filepath.Join(home, ledger.DirCheckpoint, "p1.json")); !os.IsNotExist(serr) {
		t.Fatal("checkpoint should be removed after clean campaign")
	}
	// Audit trail must contain the anomaly events.
	tail, aerr := store.TailAudit(50)
	if aerr != nil {
		t.Fatal(aerr)
	}
	var sawCorrupt, sawMissing, sawStart, sawEnd bool
	for _, e := range tail {
		switch e.Event {
		case ledger.EvCorrupted:
			sawCorrupt = e.Expected != "" && e.Actual != ""
		case ledger.EvMissing:
			sawMissing = true
		case ledger.EvCampaignStart:
			sawStart = true
		case ledger.EvCampaignEnd:
			sawEnd = true
		}
	}
	if !sawCorrupt || !sawMissing || !sawStart || !sawEnd {
		t.Fatalf("audit events missing: corrupt=%v missing=%v start=%v end=%v",
			sawCorrupt, sawMissing, sawStart, sawEnd)
	}
}

// TestVerifyResumeFromCheckpoint aborts a campaign deterministically:
// item "a.txt" verifies first (single worker, sorted order), then the
// 300MB item hits the per-file deadline and the campaign aborts with its
// checkpoint intact. A second run with an unbounded per-file budget
// resumes: a.txt is restored from the checkpoint, not re-verified.
func TestVerifyResumeFromCheckpoint(t *testing.T) {
	root := t.TempDir()
	home := t.TempDir()
	store, err := ledger.Open(home)
	if err != nil {
		t.Fatal(err)
	}
	writeArchiveFile(t, root, "a.txt", "alpha")
	big := filepath.Join(root, "big.bin")
	if err := writeZeros(t, big, 300<<20); err != nil {
		t.Fatal(err)
	}
	items := []Item{
		{UUID: "u1", MountID: "m1", RelPath: "a.txt", Physical: filepath.Join(root, "a.txt"), Size: 5},
		{UUID: "u2", MountID: "m1", RelPath: "big.bin", Physical: big, Size: 300 << 20},
	}
	aborting, err := NewVerifier(VerifierConfig{
		Home: home, PoolID: "p1", Workers: 1, CheckpointEvery: 1,
		PerFileTimeout: 15 * time.Millisecond,
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	report1, _, _, err := aborting.Run(ctx, "c1", items, nil)
	if err == nil {
		t.Fatal("expected aborted campaign")
	}
	if !report1.Aborted {
		t.Fatalf("report1 = %+v, want Aborted", report1)
	}
	if _, serr := os.Stat(filepath.Join(home, ledger.DirCheckpoint, "p1.json")); serr != nil {
		t.Fatalf("checkpoint should survive abort: %v", serr)
	}
	// Second run: unbounded per-file budget, same item set (same
	// fingerprint) -> a.txt is restored, big.bin is verified.
	resuming, err := NewVerifier(VerifierConfig{
		Home: home, PoolID: "p1", Workers: 1, CheckpointEvery: 1,
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	report2, _, _, err := resuming.Run(ctx, "c1", items, nil)
	if err != nil {
		t.Fatal(err)
	}
	if report2.ResumedFrom != 1 || report2.Verified != 1 || report2.Untracked != 1 {
		t.Fatalf("resume report = %+v, want ResumedFrom=1 Verified=1 Untracked=1", report2)
	}
}

func writeZeros(t *testing.T, path string, size int64) error {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	chunk := make([]byte, 4<<20)
	for written := int64(0); written < size; written += int64(len(chunk)) {
		n := int64(len(chunk))
		if size-written < n {
			n = size - written
		}
		if _, err := f.Write(chunk[:n]); err != nil {
			return err
		}
	}
	return nil
}

func hashOf(t *testing.T, s string) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "h")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
	h, _, err := HashFile(context.Background(), NewBufferPool(8), f.Name())
	if err != nil {
		t.Fatal(err)
	}
	return h
}
