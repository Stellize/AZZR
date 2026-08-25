package main

import (
	"context"
	"flag"
	"fmt"
	"io/fs"
	"sort"
	"time"

	"github.com/Stellize/AZZR/azar/pkg/ledger"
	"github.com/Stellize/AZZR/azar/pkg/vfs"
	"github.com/Stellize/AZZR/azar/pkg/util"
)

func cmdScan(args []string) error {
	f := flag.NewFlagSet("scan", flag.ContinueOnError)
	home := homeFlag(f)
	mountFilter := f.String("mounts", "", "comma-separated mount ids to scan (default: all)")
	maxEntries := f.Int64("max-entries", vfs.DefaultMaxEntriesPerMount, "per-mount entry bound")
	timeout := f.Duration("timeout", 30*time.Minute, "scan deadline (0 = none)")
	if err := f.Parse(args); err != nil {
		return err
	}
	ctx := context.Background()
	if *timeout > 0 {
		cctx, cancel := context.WithTimeout(ctx, *timeout)
		defer cancel()
		ctx = cctx
	}
	store, err := openStore(*home)
	if err != nil {
		return err
	}
	return runScan(ctx, store, parseList(*mountFilter), *maxEntries)
}

// runScan walks the selected mounts and upserts the file catalog. Files
// that disappear from a scanned mount are marked "missing". Unscanned
// mounts' rows are left untouched. Shared by `azar scan` and the daemon's
// rescan task.
func runScan(ctx context.Context, store *ledger.Store, mountFilter []string, maxEntries int64) error {
	table, err := loadMountTable(store)
	if err != nil {
		return err
	}
	mounts := table.All()
	if len(mountFilter) > 0 {
		keep := make(map[string]bool, len(mountFilter))
		for _, id := range mountFilter {
			keep[id] = true
		}
		filtered := mounts[:0]
		for _, m := range mounts {
			if keep[m.ID] {
				filtered = append(filtered, m)
			}
		}
		mounts = filtered
	}
	if len(mounts) == 0 {
		return fmt.Errorf("no mounts to scan (azar mount add first)")
	}
	catalog, err := store.LoadCatalog()
	if err != nil {
		return err
	}
	byUUID := make(map[string]*ledger.FileRow, len(catalog))
	for _, r := range catalog {
		byUUID[r.UUID] = r
	}
	seen := make(map[string]bool)
	scanned := make(map[string]bool, len(mounts))
	log := newLogger()
	total := 0
	for _, m := range mounts {
		scanned[m.ID] = true
		visited, skipped, werr := vfs.WalkMount(ctx, m.Root, maxEntries, func(rel string, d fs.DirEntry, skip func()) error {
			if rel == "." {
				return nil
			}
			mode := d.Type()
			if mode&fs.ModeSymlink != 0 || (!mode.IsDir() && mode&fs.ModeType != 0) {
				skip()
				return nil
			}
			if d.IsDir() {
				return nil // the catalog stores files only
			}
			info, ierr := d.Info()
			if ierr != nil {
				skip()
				return nil
			}
			uuid := util.StableID("azar", m.ID, rel)
			seen[uuid] = true
			row, ok := byUUID[uuid]
			if !ok {
				row = &ledger.FileRow{UUID: uuid, MountID: m.ID, RelPath: rel, Status: ledger.StatusTracked}
			}
			row.Size = info.Size()
			row.MTimeNS = info.ModTime().UnixNano()
			row.UpdatedAt = time.Now().UTC()
			byUUID[uuid] = row
			total++
			return nil
		})
		if werr != nil {
			log.Printf("scan: mount %s stopped: %v (partial results kept)", m.ID, werr)
			continue
		}
		log.Printf("scan: mount %s: %d entries, %d skipped", m.ID, visited, skipped)
	}
	out := make([]*ledger.FileRow, 0, len(byUUID))
	for _, r := range byUUID {
		if scanned[r.MountID] && !seen[r.UUID] {
			r.Status = ledger.StatusMissing
			r.UpdatedAt = time.Now().UTC()
		}
		out = append(out, r)
	}
	// deterministic order for stable diffs
	sort.Slice(out, func(i, j int) bool {
		if out[i].MountID != out[j].MountID {
			return out[i].MountID < out[j].MountID
		}
		return out[i].RelPath < out[j].RelPath
	})
	if err := store.SaveCatalog(out); err != nil {
		return err
	}
	fmt.Printf("scan complete: %d files cataloged across %d mounts\n", total, len(mounts))
	return nil
}
