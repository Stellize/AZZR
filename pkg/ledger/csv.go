package ledger

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// removeBestEffort deletes a leftover temp file. Failure here only leaks an
// unlinked-from-ledgers dot-file in the home directory, so the error is
// explicitly acknowledged as non-actionable (documented safety-rule-5
// exception; the OS reclaims it at worst on reboot).
func removeBestEffort(name string) {
	if err := os.Remove(name); err != nil && !os.IsNotExist(err) {
		_ = err // best-effort cleanup; see doc comment
	}
}

// WriteFileAtomic writes data via temp file + fsync + rename so readers
// never observe a partial ledger (crash-safe state updates).
func WriteFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".azar-tmp-*")
	if err != nil {
		return fmt.Errorf("ledger: create temp file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	if _, werr := tmp.Write(data); werr != nil {
		if cerr := tmp.Close(); cerr != nil {
			removeBestEffort(tmpName)
			return fmt.Errorf("ledger: write temp file: %w (close: %v)", werr, cerr)
		}
		removeBestEffort(tmpName)
		return fmt.Errorf("ledger: write temp file: %w", werr)
	}
	if serr := tmp.Sync(); serr != nil {
		if cerr := tmp.Close(); cerr != nil {
			removeBestEffort(tmpName)
			return fmt.Errorf("ledger: sync temp file: %w (close: %v)", serr, cerr)
		}
		removeBestEffort(tmpName)
		return fmt.Errorf("ledger: sync temp file: %w", serr)
	}
	if cerr := tmp.Close(); cerr != nil {
		removeBestEffort(tmpName)
		return fmt.Errorf("ledger: close temp file: %w", cerr)
	}
	if rerr := os.Rename(tmpName, path); rerr != nil {
		removeBestEffort(tmpName)
		return fmt.Errorf("ledger: rename temp file: %w", rerr)
	}
	return nil
}

// writeCSV serializes header+rows and publishes them atomically.
func writeCSV(path string, header []string, rows [][]string) error {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err := w.Write(header); err != nil {
		return fmt.Errorf("ledger: write header: %w", err)
	}
	for _, row := range rows {
		if err := w.Write(row); err != nil {
			return fmt.Errorf("ledger: write row: %w", err)
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return fmt.Errorf("ledger: flush csv: %w", err)
	}
	return WriteFileAtomic(path, buf.Bytes())
}

// readCSV returns all records (header included) of a CSV file. A missing
// file is not an error: it means "no rows yet".
func readCSV(path string) ([][]string, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("ledger: open %s: %w", path, err)
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.FieldsPerRecord = -1 // strict field-count validation happens per entity
	recs, err := r.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("ledger: parse %s: %w", path, err)
	}
	return recs, nil
}

// fields validates that a CSV record has exactly n fields (rule 7).
func fields(row []string, n int, where string) error {
	if len(row) != n {
		return fmt.Errorf("ledger: %s: expected %d fields, got %d", where, n, len(row))
	}
	return nil
}

// parseTime parses the RFC3339Nano UTC timestamps used by the ledger.
func parseTime(s, where string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("ledger: %s: bad timestamp %q: %w", where, s, err)
	}
	return t.UTC(), nil
}

// parseSize parses a non-negative size value.
func parseSize(s, where string) (int64, error) {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("ledger: %s: bad size %q", where, s)
	}
	return n, nil
}
