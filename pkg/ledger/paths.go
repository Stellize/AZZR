// Package ledger implements AZAR's file-based master ledger: strict CSV
// schemas for mounts, pools, the file catalog, golden hashes, and an
// append-only audit trail, plus atomic state writes.
//
// CSV is the runtime format (standard library only — no driver supply
// chain). The equivalent SQL DDL lives in docs/SCHEMA.md for SQL-backed
// deployments.
package ledger

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// Store is the root of all ledger state under one home directory.
type Store struct {
	Home string
	mu   sync.Mutex // serializes audit appends and concurrent writers
}

// Ledger file layout under the home directory.
const (
	FileMounts    = "mounts.csv"
	FilePools     = "pools.csv"
	FileCatalog   = "catalog.csv"
	FileGolden    = "golden.csv"
	FileAudit     = "audit.csv"
	DirCheckpoint = "checkpoint"
	DirAuth       = "auth"
)

// Open prepares (or opens) the ledger home directory.
func Open(home string) (*Store, error) {
	home = filepath.Clean(home)
	if home == "" || home == "." {
		return nil, errors.New("ledger: empty home directory")
	}
	if err := os.MkdirAll(filepath.Join(home, DirCheckpoint), 0o755); err != nil {
		return nil, fmt.Errorf("ledger: mkdir checkpoint dir: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(home, DirAuth), 0o750); err != nil {
		return nil, fmt.Errorf("ledger: mkdir auth dir: %w", err)
	}
	return &Store{Home: home}, nil
}

// Path returns the absolute path of a ledger file under home.
func (s *Store) Path(name string) string {
	return filepath.Join(s.Home, name)
}
