package ledger

import (
	"fmt"
	"strconv"

	"github.com/Stellize/AZZR/azar/pkg/storage"
)

var mountHeader = []string{"id", "label", "root", "priority"}

// LoadMounts reads and validates mounts.csv.
func (s *Store) LoadMounts() ([]*storage.Mount, error) {
	recs, err := readCSV(s.Path(FileMounts))
	if err != nil {
		return nil, err
	}
	out := make([]*storage.Mount, 0, len(recs))
	for i, rec := range recs {
		where := fmt.Sprintf("mounts.csv row %d", i+1)
		if err := fields(rec, len(mountHeader), where); err != nil {
			return nil, err
		}
		prio, err := strconv.Atoi(rec[3])
		if err != nil {
			return nil, fmt.Errorf("ledger: %s: bad priority %q", where, rec[3])
		}
		out = append(out, &storage.Mount{ID: rec[0], Label: rec[1], Root: rec[2], Priority: prio})
	}
	return out, nil
}

// SaveMounts publishes the mount table atomically after validation.
func (s *Store) SaveMounts(ms []*storage.Mount) error {
	rows := make([][]string, 0, len(ms))
	for i, m := range ms {
		if err := m.Validate(); err != nil {
			return fmt.Errorf("ledger: mounts[%d]: %w", i, err)
		}
		rows = append(rows, []string{m.ID, m.Label, m.Root, strconv.Itoa(m.Priority)})
	}
	return writeCSV(s.Path(FileMounts), mountHeader, rows)
}
