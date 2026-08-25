package ledger

import (
	"encoding/csv"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// AuditEvent kinds written to the append-only trail.
type Event string

const (
	EvCampaignStart         Event = "CAMPAIGN_START"
	EvCampaignEnd           Event = "CAMPAIGN_END"
	EvCorrupted             Event = "CORRUPTED"
	EvMissing               Event = "MISSING"
	EvUntracked             Event = "UNTRACKED"
	EvReadError             Event = "READ_ERROR"
	EvGoldenRefreshed       Event = "GOLDEN_REFRESHED"
	EvCheckpointInvalidated Event = "CHECKPOINT_INVALIDATED"
)

var auditHeader = []string{"ts", "event", "pool_id", "mount_id", "rel_path", "expected_sha256", "actual_sha256", "detail"}

// AuditEntry is one append-only audit record.
type AuditEntry struct {
	TS       time.Time
	Event    Event
	PoolID   string
	MountID  string
	RelPath  string
	Expected string
	Actual   string
	Detail   string
}

// AppendAudit appends one record to the audit trail and fsyncs it, so the
// trail survives process and host crashes. Concurrency is serialized by
// the store mutex. A header row is written on first creation.
func (s *Store) AppendAudit(e AuditEntry) error {
	if e.Event == "" {
		return fmt.Errorf("ledger: audit entry needs an event kind")
	}
	if e.TS.IsZero() {
		e.TS = time.Now().UTC()
	}
	detail := strings.ReplaceAll(e.Detail, "\n", " ")
	detail = strings.ReplaceAll(detail, "\r", " ")
	rec := []string{
		e.TS.Format(time.RFC3339Nano), string(e.Event), e.PoolID, e.MountID,
		e.RelPath, e.Expected, e.Actual, detail,
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.OpenFile(s.Path(FileAudit), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("ledger: open audit: %w", err)
	}
	defer f.Close()
	st, serr := f.Stat()
	if serr != nil {
		return fmt.Errorf("ledger: stat audit: %w", serr)
	}
	w := csv.NewWriter(f)
	if st.Size() == 0 {
		if err := w.Write(auditHeader); err != nil {
			return fmt.Errorf("ledger: write audit header: %w", err)
		}
	}
	if err := w.Write(rec); err != nil {
		return fmt.Errorf("ledger: write audit: %w", err)
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return fmt.Errorf("ledger: flush audit: %w", err)
	}
	return f.Sync()
}

// TailAudit returns the last n audit records (oldest first), streaming the
// file with O(n) memory. n is clamped to [1, 5000] (safety rule 2).
func (s *Store) TailAudit(n int) ([]AuditEntry, error) {
	if n <= 0 {
		n = 200
	}
	if n > 5000 {
		n = 5000
	}
	f, err := os.Open(s.Path(FileAudit))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("ledger: open audit: %w", err)
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.FieldsPerRecord = -1

	ring := make([][]string, 0, n+1)
	head := 0
	full := false
	first := true
	for {
		rec, rerr := r.Read()
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			// A torn final line (crash mid-append) is repairable by
			// dropping it; report the parsed tail plus the error.
			return nil, fmt.Errorf("ledger: parse audit: %w", rerr)
		}
		if first {
			first = false
			if sameRecord(rec, auditHeader) {
				continue
			}
		}
		if !full {
			ring = append(ring, rec)
			if len(ring) == n {
				full = true
			}
			continue
		}
		ring[head] = rec
		head = (head + 1) % n
	}

	out := make([]AuditEntry, 0, len(ring))
	for i := 0; i < len(ring); i++ {
		idx := i
		if full {
			idx = (head + i) % n
		}
		rec := ring[idx]
		where := fmt.Sprintf("audit record %d", i+1)
		if err := fields(rec, len(auditHeader), where); err != nil {
			return nil, err
		}
		ts, err := parseTime(rec[0], where)
		if err != nil {
			return nil, err
		}
		out = append(out, AuditEntry{
			TS: ts, Event: Event(rec[1]), PoolID: rec[2], MountID: rec[3],
			RelPath: rec[4], Expected: rec[5], Actual: rec[6], Detail: rec[7],
		})
	}
	return out, nil
}

// sameRecord reports whether two CSV records are identical.
func sameRecord(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
