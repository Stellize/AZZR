package ledger

import (
	"fmt"
	"strings"
	"time"
)

var poolHeader = []string{"pool_id", "name", "mount_ids", "created_at"}

// Pool is a named union view over a set of mounts (the virtual pooling
// unit of the spec).
type Pool struct {
	ID        string
	Name      string
	MountIDs  []string
	CreatedAt time.Time
}

// LoadPools reads and validates pools.csv.
func (s *Store) LoadPools() ([]*Pool, error) {
	recs, err := readCSV(s.Path(FilePools))
	if err != nil {
		return nil, err
	}
	out := make([]*Pool, 0, len(recs))
	for i, rec := range recs {
		where := fmt.Sprintf("pools.csv row %d", i+1)
		if err := fields(rec, len(poolHeader), where); err != nil {
			return nil, err
		}
		ts, err := parseTime(rec[3], where)
		if err != nil {
			return nil, err
		}
		var ids []string
		if rec[2] != "" {
			ids = strings.Split(rec[2], ";")
		}
		if rec[0] == "" || rec[1] == "" || len(ids) == 0 {
			return nil, fmt.Errorf("ledger: %s: pool needs id, name and at least one mount", where)
		}
		out = append(out, &Pool{ID: rec[0], Name: rec[1], MountIDs: ids, CreatedAt: ts})
	}
	return out, nil
}

// SavePools publishes the pool table atomically.
func (s *Store) SavePools(ps []*Pool) error {
	rows := make([][]string, 0, len(ps))
	for i, p := range ps {
		if p == nil || p.ID == "" || p.Name == "" || len(p.MountIDs) == 0 {
			return fmt.Errorf("ledger: pools[%d]: invalid pool", i)
		}
		ts := p.CreatedAt
		if ts.IsZero() {
			ts = time.Now().UTC()
		}
		rows = append(rows, []string{
			p.ID, p.Name, strings.Join(p.MountIDs, ";"), ts.Format(time.RFC3339Nano),
		})
	}
	return writeCSV(s.Path(FilePools), poolHeader, rows)
}
