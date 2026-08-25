package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sort"
	"syscall"
	"time"

	"github.com/Stellize/AZZR/azar/pkg/integrity"
	"github.com/Stellize/AZZR/azar/pkg/ledger"
	"github.com/Stellize/AZZR/azar/pkg/storage"
)

// verifyParams carries the tunable knobs of one verification pass.
type verifyParams struct {
	workers     int
	bufferBytes int
	perFile     time.Duration
	campaignID  string
}

func cmdVerify(args []string) error {
	f := flag.NewFlagSet("verify", flag.ContinueOnError)
	home := homeFlag(f)
	poolID := f.String("pool", "default", "pool to verify")
	workers := f.Int("workers", 3, "concurrent read workers (2-4 recommended)")
	buffer := f.Int("buffer", integrity.DefaultBufferBytes, "hash read buffer bytes")
	perFile := f.Duration("per-file-timeout", 0, "per-file hash deadline (0 = none)")
	timeout := f.Duration("timeout", 0, "campaign deadline (0 = none)")
	campaign := f.String("campaign", "run", "campaign id (checkpoint key)")
	refresh := f.Bool("refresh", false, "re-baseline the golden master from current hashes")
	if err := f.Parse(args); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *timeout > 0 {
		cctx, cancel := context.WithTimeout(ctx, *timeout)
		defer cancel()
		ctx = cctx
	}
	store, err := openStore(*home)
	if err != nil {
		return err
	}
	report, statuses, hashes, runErr := runVerify(ctx, store, *poolID, verifyParams{
		workers:    *workers,
		bufferBytes: *buffer,
		perFile:    *perFile,
		campaignID: *campaign,
	})
	if len(statuses) > 0 {
		applyStatuses(store, statuses)
	}
	if *refresh && runErr == nil {
		pool, perr := resolvePool(store, *poolID)
		if perr != nil {
			return perr
		}
		rows := make([]ledger.GoldenRow, 0, len(hashes))
		rels := make([]string, 0, len(hashes))
		for rel := range hashes {
			rels = append(rels, rel)
		}
		sort.Strings(rels) // stable golden file content
		for _, rel := range rels {
			rows = append(rows, ledger.GoldenRow{
				PoolID: pool.ID, RelPath: rel, SHA256: hashes[rel], CampaignID: *campaign,
			})
		}
		// Merge, not replace: files restored from a checkpoint carry no
		// fresh hash this run and must keep their existing baseline.
		if err := store.MergeGolden(pool.ID, rows); err != nil {
			return fmt.Errorf("save golden: %w", err)
		}
		if aerr := store.AppendAudit(ledger.AuditEntry{
			Event: ledger.EvGoldenRefreshed, PoolID: pool.ID,
			Detail: fmt.Sprintf("rows=%d campaign=%s", len(rows), *campaign),
		}); aerr != nil {
			fmt.Fprintf(os.Stderr, "azar: audit append: %v\n", aerr)
		}
		fmt.Printf("golden master refreshed for pool %s: %d rows\n", pool.ID, len(rows))
	}
	if report != nil {
		fmt.Print(report.String())
	}
	if runErr != nil {
		return runErr
	}
	if report.Corrupted > 0 || report.Missing > 0 {
		return errIntegrityFound
	}
	return nil
}

// applyStatuses persists catalog status updates after a campaign.
func applyStatuses(store *ledger.Store, statuses map[string]string) {
	catalog, err := store.LoadCatalog()
	if err != nil {
		newLogger().Printf("verify: load catalog for status update: %v", err)
		return
	}
	now := time.Now().UTC()
	for _, row := range catalog {
		if st, ok := statuses[row.UUID]; ok {
			row.Status = st
			row.UpdatedAt = now
		}
	}
	if err := store.SaveCatalog(catalog); err != nil {
		newLogger().Printf("verify: save catalog: %v", err)
	}
}

// runVerify executes one full verify pass against a pool (resolve pool →
// build items from the catalog → campaign → return report, status updates
// and fresh hashes). Shared by `azar verify` and the daemon's schedule.
func runVerify(ctx context.Context, store *ledger.Store, poolWant string, p verifyParams) (*integrity.Report, map[string]string, map[string]string, error) {
	pool, err := resolvePool(store, poolWant)
	if err != nil {
		return nil, nil, nil, err
	}
	table, err := loadMountTable(store)
	if err != nil {
		return nil, nil, nil, err
	}
	catalog, err := store.LoadCatalog()
	if err != nil {
		return nil, nil, nil, err
	}
	mountRoot := make(map[string]string, table.Len())
	for _, m := range table.All() {
		mountRoot[m.ID] = m.Root
	}
	poolMounts := make(map[string]bool, len(pool.MountIDs))
	for _, id := range pool.MountIDs {
		poolMounts[id] = true
	}
	items := make([]integrity.Item, 0)
	for _, row := range catalog {
		if !poolMounts[row.MountID] {
			continue
		}
		root, ok := mountRoot[row.MountID]
		if !ok {
			return nil, nil, nil, fmt.Errorf("catalog references unknown mount %s", row.MountID)
		}
		physical, rerr := storage.ResolvePhysical(root, row.RelPath)
		if rerr != nil {
			return nil, nil, nil, fmt.Errorf("catalog row %s: %w", row.UUID, rerr)
		}
		items = append(items, integrity.Item{
			UUID: row.UUID, MountID: row.MountID, RelPath: row.RelPath,
			Physical: physical, Size: row.Size,
		})
	}
	if len(items) == 0 {
		return nil, nil, nil, fmt.Errorf("no catalog entries for pool %q (run: azar scan)", pool.ID)
	}
	golden, err := store.LoadGolden(pool.ID)
	if err != nil {
		return nil, nil, nil, err
	}
	v, err := integrity.NewVerifier(integrity.VerifierConfig{
		Home: store.Home, PoolID: pool.ID,
		Workers: p.workers, BufferBytes: p.bufferBytes, PerFileTimeout: p.perFile,
	}, store)
	if err != nil {
		return nil, nil, nil, err
	}
	report, statuses, hashes, err := v.Run(ctx, p.campaignID, items, golden)
	return report, statuses, hashes, err
}

// resolvePool resolves the wanted pool: by explicit id, then the single
// defined pool, then an implicit all-mounts "default" pool.
func resolvePool(store *ledger.Store, want string) (*ledger.Pool, error) {
	pools, err := store.LoadPools()
	if err != nil {
		return nil, err
	}
	for _, p := range pools {
		if p.ID == want {
			return p, nil
		}
	}
	if len(pools) == 1 {
		return pools[0], nil
	}
	if want == "default" {
		mounts, merr := store.LoadMounts()
		if merr != nil {
			return nil, merr
		}
		ids := make([]string, 0, len(mounts))
		for _, m := range mounts {
			ids = append(ids, m.ID)
		}
		if len(ids) == 0 {
			return nil, fmt.Errorf("no mounts registered (azar mount add first)")
		}
		return &ledger.Pool{ID: "default", Name: "all mounts (implicit)", MountIDs: ids}, nil
	}
	return nil, fmt.Errorf("unknown pool %q (azar pool list)", want)
}
