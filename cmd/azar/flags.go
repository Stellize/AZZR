package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/Stellize/AZZR/azar/pkg/ledger"
	"github.com/Stellize/AZZR/azar/pkg/storage"
)

// homeFlag registers the shared --home flag with a sane default.
func homeFlag(f *flag.FlagSet) *string {
	def := os.Getenv("AZAR_HOME")
	if def == "" {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			def = ".azar"
		} else {
			def = filepath.Join(home, ".azar")
		}
	}
	return f.String("home", def, "AZAR state directory (env: AZAR_HOME)")
}

// openStore opens (creating) the ledger under the given home.
func openStore(home string) (*ledger.Store, error) {
	store, err := ledger.Open(home)
	if err != nil {
		return nil, fmt.Errorf("open ledger: %w", err)
	}
	return store, nil
}

// newLogger builds the CLI logger.
func newLogger() *log.Logger {
	return log.New(os.Stderr, "azar ", log.LstdFlags|log.Lmsgprefix)
}

// loadMountTable loads mounts.csv into a validated, priority-ordered table.
func loadMountTable(store *ledger.Store) (*storage.MountTable, error) {
	mounts, err := store.LoadMounts()
	if err != nil {
		return nil, err
	}
	table := storage.NewMountTable()
	for _, m := range mounts {
		if err := table.Add(m); err != nil {
			return nil, err
		}
	}
	return table, nil
}

// parseList splits a comma-separated CLI list, trimming blanks.
func parseList(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
