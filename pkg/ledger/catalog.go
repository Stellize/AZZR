package ledger

import (
	"fmt"
	"strconv"
	"time"
)

var catalogHeader = []string{"uuid", "mount_id", "rel_path", "size", "mtime_ns", "status", "updated_at"}

// File catalog statuses.
const (
	StatusTracked   = "tracked"
	StatusCorrupted = "corrupted"
	StatusMissing   = "missing"
)

// FileRow is one catalog entry: one physical copy of a virtual path.
// UUID is a deterministic 128-bit id (util.StableID), never random —
// scans upsert by it and checkpoints rely on its stability.
type FileRow struct {
	UUID      string
	MountID   string
	RelPath   string
	Size      int64
	MTimeNS   int64
	Status    string
	UpdatedAt time.Time
}

func validStatus(s string) bool {
	return s == StatusTracked || s == StatusCorrupted || s == StatusMissing
}

// LoadCatalog reads and validates catalog.csv.
func (s *Store) LoadCatalog() ([]*FileRow, error) {
	recs, err := readCSV(s.Path(FileCatalog))
	if err != nil {
		return nil, err
	}
	out := make([]*FileRow, 0, len(recs))
	for i, rec := range recs {
		where := fmt.Sprintf("catalog.csv row %d", i+1)
		if err := fields(rec, len(catalogHeader), where); err != nil {
			return nil, err
		}
		size, err := parseSize(rec[3], where)
		if err != nil {
			return nil, err
		}
		mtime, err := parseSize(rec[4], where)
		if err != nil {
			return nil, err
		}
		ts, err := parseTime(rec[6], where)
		if err != nil {
			return nil, err
		}
		if rec[0] == "" || rec[1] == "" || rec[2] == "" || !validStatus(rec[5]) {
			return nil, fmt.Errorf("ledger: %s: invalid row", where)
		}
		out = append(out, &FileRow{
			UUID: rec[0], MountID: rec[1], RelPath: rec[2],
			Size: size, MTimeNS: mtime, Status: rec[5], UpdatedAt: ts,
		})
	}
	return out, nil
}

// SaveCatalog publishes the whole catalog atomically.
func (s *Store) SaveCatalog(rows []*FileRow) error {
	out := make([][]string, 0, len(rows))
	for i, r := range rows {
		if r == nil || r.UUID == "" || r.MountID == "" || r.RelPath == "" || !validStatus(r.Status) {
			return fmt.Errorf("ledger: catalog[%d]: invalid row", i)
		}
		ts := r.UpdatedAt
		if ts.IsZero() {
			ts = time.Now().UTC()
		}
		out = append(out, []string{
			r.UUID, r.MountID, r.RelPath,
			strconv.FormatInt(r.Size, 10), strconv.FormatInt(r.MTimeNS, 10),
			r.Status, ts.Format(time.RFC3339Nano),
		})
	}
	return writeCSV(s.Path(FileCatalog), catalogHeader, out)
}
