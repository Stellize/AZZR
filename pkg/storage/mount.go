// Package storage owns physical mount handling: mount metadata, the
// thread-safe mount table, and traversal-proof path resolution between the
// virtual namespace and physical disk.
package storage

import (
	"fmt"
	"path/filepath"
	"strings"
)

// Mount describes one physical archive root. Metadata stores only the
// physical root plus a stable ID; cataloged files reference it through the
// mount ID and a logical relative path, so relocating hardware (D:\ to E:\,
// a moved mount point) requires updating only this record — never the file
// catalog or the golden hashes.
type Mount struct {
	ID       string // stable identifier, e.g. "m1"
	Label    string // human description
	Root     string // absolute physical root, e.g. "/mnt/archive-a"
	Priority int    // lower value wins canonical resolution
}

// ValidMountID reports whether id is acceptable as a mount identifier:
// short, printable, free of separators (it is embedded in virtual paths
// under the __src__ namespace and in file-based ledger names).
func ValidMountID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-' || r == '_':
		default:
			return false
		}
	}
	return true
}

// Validate checks mount invariants at the storage boundary
// (safety rule 7: mandatory parameter validation).
func (m *Mount) Validate() error {
	if !ValidMountID(m.ID) {
		return fmt.Errorf("storage: invalid mount id %q", m.ID)
	}
	if m.Root == "" {
		return fmt.Errorf("storage: mount %s has empty root", m.ID)
	}
	if !filepath.IsAbs(m.Root) {
		return fmt.Errorf("storage: mount %s root %q must be absolute", m.ID, m.Root)
	}
	if m.Priority < 0 {
		return fmt.Errorf("storage: mount %s has negative priority %d", m.ID, m.Priority)
	}
	if strings.ContainsAny(m.Label, "\r\n") {
		return fmt.Errorf("storage: mount %s label must be single-line", m.ID)
	}
	return nil
}
