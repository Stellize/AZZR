package ledger

import (
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

var goldenHeader = []string{"pool_id", "rel_path", "sha256", "campaign_id", "captured_at"}

// GoldenRow is one immutable golden-master record. Verification never
// overwrites golden rows; re-baselining is an explicit, audited operation
// (azar verify --refresh).
type GoldenRow struct {
	PoolID     string
	RelPath    string
	SHA256     string
	CampaignID string
	CapturedAt time.Time
}

// ValidSHA256 reports whether h is a lowercase 64-hex SHA-256 digest.
func ValidSHA256(h string) bool {
	if len(h) != 64 {
		return false
	}
	if h != strings.ToLower(h) {
		return false
	}
	_, err := hex.DecodeString(h)
	return err == nil
}

// LoadGolden returns the golden map relPath -> sha256 for one pool.
func (s *Store) LoadGolden(poolID string) (map[string]string, error) {
	recs, err := readCSV(s.Path(FileGolden))
	if err != nil {
		return nil, err
	}
	out := make(map[string]string)
	for i, rec := range recs {
		where := fmt.Sprintf("golden.csv row %d", i+1)
		if err := fields(rec, len(goldenHeader), where); err != nil {
			return nil, err
		}
		if rec[0] != poolID {
			continue
		}
		if rec[1] == "" || !ValidSHA256(rec[2]) {
			return nil, fmt.Errorf("ledger: %s: invalid golden row", where)
		}
		out[rec[1]] = rec[2]
	}
	return out, nil
}

// MergeGolden upserts golden rows for poolID: each provided row replaces
// the existing row with the same rel_path (a re-baseline); golden rows
// whose rel_path is not present keep their original digest, campaign and
// capture time. This matters for resumed campaigns, where the caller only
// holds fresh hashes for the files verified this run. Rows for files that
// have since vanished from the catalog are preserved — they are what make
// the next campaign report data loss as MISSING. Other pools are
// untouched. Atomic whole-file rewrite.
func (s *Store) MergeGolden(poolID string, rows []GoldenRow) error {
	all, err := readCSV(s.Path(FileGolden))
	if err != nil {
		return err
	}
	replaced := make(map[string]bool, len(rows))
	for _, r := range rows {
		if r.RelPath == "" || !ValidSHA256(r.SHA256) {
			return fmt.Errorf("ledger: invalid golden row for pool %s", poolID)
		}
		replaced[r.RelPath] = true
	}
	kept := make([][]string, 0, len(all)+len(rows))
	for i, rec := range all {
		where := fmt.Sprintf("golden.csv row %d", i+1)
		if err := fields(rec, len(goldenHeader), where); err != nil {
			return err
		}
		if rec[0] != poolID || !replaced[rec[1]] {
			kept = append(kept, rec)
		}
	}
	for _, r := range rows {
		ts := r.CapturedAt
		if ts.IsZero() {
			ts = time.Now().UTC()
		}
		kept = append(kept, []string{poolID, r.RelPath, r.SHA256, r.CampaignID, ts.Format(time.RFC3339Nano)})
	}
	return writeCSV(s.Path(FileGolden), goldenHeader, kept)
}

// SaveGolden replaces all golden rows for poolID, leaving other pools'
// rows untouched (atomic whole-file rewrite).
func (s *Store) SaveGolden(poolID string, rows []GoldenRow) error {
	all, err := readCSV(s.Path(FileGolden))
	if err != nil {
		return err
	}
	kept := make([][]string, 0, len(all)+len(rows))
	for i, rec := range all {
		where := fmt.Sprintf("golden.csv row %d", i+1)
		if err := fields(rec, len(goldenHeader), where); err != nil {
			return err
		}
		if rec[0] != poolID {
			kept = append(kept, rec)
		}
	}
	for _, r := range rows {
		if r.RelPath == "" || !ValidSHA256(r.SHA256) {
			return fmt.Errorf("ledger: invalid golden row for pool %s", poolID)
		}
		ts := r.CapturedAt
		if ts.IsZero() {
			ts = time.Now().UTC()
		}
		kept = append(kept, []string{poolID, r.RelPath, r.SHA256, r.CampaignID, ts.Format(time.RFC3339Nano)})
	}
	return writeCSV(s.Path(FileGolden), goldenHeader, kept)
}
