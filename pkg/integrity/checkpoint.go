package integrity

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/Stellize/AZZR/azar/pkg/ledger"
)

// Checkpoint is the resumable state of one verification campaign: the set
// of item indices already verified. It is written atomically every
// CheckpointEvery completions, so a restart resumes where it stopped
// (spec: state checkpoint & resume).
type Checkpoint struct {
	PoolID      string    `json:"pool_id"`
	Fingerprint string    `json:"fingerprint"`
	Total       int       `json:"total"`
	Done        []int     `json:"done"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// checkpointState is the in-memory view of a checkpoint: a done-bitmap
// plus the serializable form.
type checkpointState struct {
	cp    Checkpoint
	done  []bool
	dirty bool
}

func newCheckpointState(poolID, fingerprint string, total int) *checkpointState {
	return &checkpointState{
		cp:   Checkpoint{PoolID: poolID, Fingerprint: fingerprint, Total: total, UpdatedAt: time.Now().UTC()},
		done: make([]bool, total),
	}
}

func (cs *checkpointState) mark(i int)       { cs.done[i] = true; cs.dirty = true }
func (cs *checkpointState) isDone(i int) bool { return cs.done[i] }

// valid reports whether a stored checkpoint matches this campaign shape
// (pool + item-set fingerprint + total). Anything else must start fresh.
func (cs *checkpointState) valid(stored *Checkpoint) bool {
	if stored == nil || stored.PoolID != cs.cp.PoolID ||
		stored.Fingerprint != cs.cp.Fingerprint || stored.Total != cs.cp.Total {
		return false
	}
	return true
}

// apply seeds completed indices from a stored checkpoint; returns the
// number of items restored.
func (cs *checkpointState) apply(stored *Checkpoint) int {
	n := 0
	for _, i := range stored.Done {
		if i >= 0 && i < len(cs.done) && !cs.done[i] {
			cs.done[i] = true
			n++
		}
	}
	return n
}

// checkpointPath is the per-pool checkpoint file under home.
func checkpointPath(home, poolID string) string {
	return filepath.Join(home, ledger.DirCheckpoint, safePoolFile(poolID))
}

// safePoolFile renders a pool ID as a filesystem-safe file name.
func safePoolFile(poolID string) string {
	out := make([]rune, 0, len(poolID))
	for _, r := range poolID {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			out = append(out, r)
		default:
			out = append(out, '_')
		}
	}
	if len(out) == 0 {
		return "default.json"
	}
	return string(out) + ".json"
}

// loadCheckpoint reads the stored checkpoint; a missing file yields
// (nil, nil) meaning "no resumable state".
func loadCheckpoint(home, poolID string) (*Checkpoint, error) {
	data, err := os.ReadFile(checkpointPath(home, poolID))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("integrity: read checkpoint: %w", err)
	}
	var cp Checkpoint
	if err := json.Unmarshal(data, &cp); err != nil {
		return nil, fmt.Errorf("integrity: parse checkpoint: %w", err)
	}
	return &cp, nil
}

// save persists the checkpoint atomically (temp file + fsync + rename) so
// a crash mid-write never corrupts resumable state.
func (cs *checkpointState) save(home string) error {
	if !cs.dirty {
		return nil
	}
	dir := filepath.Join(home, ledger.DirCheckpoint)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("integrity: mkdir checkpoint dir: %w", err)
	}
	done := make([]int, 0, 16)
	for i := range cs.done {
		if cs.done[i] {
			done = append(done, i)
		}
	}
	cs.cp.Done = done
	cs.cp.UpdatedAt = time.Now().UTC()
	data, err := json.MarshalIndent(cs.cp, "", "  ")
	if err != nil {
		return fmt.Errorf("integrity: encode checkpoint: %w", err)
	}
	if err := ledger.WriteFileAtomic(checkpointPath(home, cs.cp.PoolID), data); err != nil {
		return fmt.Errorf("integrity: write checkpoint: %w", err)
	}
	cs.dirty = false
	return nil
}

// removeCheckpoint deletes the checkpoint file (called after a clean
// campaign completes); missing file is not an error.
func removeCheckpoint(home, poolID string) error {
	err := os.Remove(checkpointPath(home, poolID))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}
