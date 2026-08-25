package main

import (
	"flag"
	"fmt"
	"strings"

	"github.com/Stellize/AZZR/azar/pkg/ledger"
)

func cmdPool(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: azar pool add|list|remove [flags]")
	}
	switch args[0] {
	case "add":
		return poolAdd(args[1:])
	case "list":
		return poolList(args[1:])
	case "remove":
		return poolRemove(args[1:])
	default:
		return fmt.Errorf("unknown pool subcommand %q", args[0])
	}
}

func poolAdd(args []string) error {
	f := flag.NewFlagSet("pool add", flag.ContinueOnError)
	home := homeFlag(f)
	id := f.String("id", "", "pool id (required)")
	name := f.String("name", "", "pool name (required)")
	mounts := f.String("mounts", "", "comma-separated mount ids (required)")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *id == "" || *name == "" {
		return fmt.Errorf("--id and --name are required")
	}
	ids := parseList(*mounts)
	if len(ids) == 0 {
		return fmt.Errorf("--mounts must list at least one mount id")
	}
	store, err := openStore(*home)
	if err != nil {
		return err
	}
	table, err := loadMountTable(store)
	if err != nil {
		return err
	}
	for _, mid := range ids {
		if _, ok := table.Get(mid); !ok {
			return fmt.Errorf("mount %q not registered (azar mount list)", mid)
		}
	}
	pools, err := store.LoadPools()
	if err != nil {
		return err
	}
	for _, p := range pools {
		if p.ID == *id {
			return fmt.Errorf("pool %s already exists", *id)
		}
	}
	pools = append(pools, &ledger.Pool{ID: *id, Name: *name, MountIDs: ids})
	if err := store.SavePools(pools); err != nil {
		return err
	}
	fmt.Printf("pool %s created: %s (mounts: %s)\n", *id, *name, *mounts)
	return nil
}

func poolList(args []string) error {
	f := flag.NewFlagSet("pool list", flag.ContinueOnError)
	home := homeFlag(f)
	if err := f.Parse(args); err != nil {
		return err
	}
	store, err := openStore(*home)
	if err != nil {
		return err
	}
	pools, err := store.LoadPools()
	if err != nil {
		return err
	}
	if len(pools) == 0 {
		fmt.Println("no pools defined (azar pool add --id p1 --mounts m1,m2)")
		return nil
	}
	fmt.Printf("%-12s %-24s %s\n", "ID", "NAME", "MOUNTS")
	for _, p := range pools {
		fmt.Printf("%-12s %-24s %s\n", p.ID, p.Name, strings.Join(p.MountIDs, ","))
	}
	return nil
}

func poolRemove(args []string) error {
	f := flag.NewFlagSet("pool remove", flag.ContinueOnError)
	home := homeFlag(f)
	id := f.String("id", "", "pool id (required)")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *id == "" {
		return fmt.Errorf("--id is required")
	}
	store, err := openStore(*home)
	if err != nil {
		return err
	}
	pools, err := store.LoadPools()
	if err != nil {
		return err
	}
	kept := pools[:0]
	found := false
	for _, p := range pools {
		if p.ID == *id {
			found = true
			continue
		}
		kept = append(kept, p)
	}
	if !found {
		return fmt.Errorf("pool %s not found", *id)
	}
	if err := store.SavePools(kept); err != nil {
		return err
	}
	fmt.Printf("pool %s removed\n", *id)
	return nil
}
