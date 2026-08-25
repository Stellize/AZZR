package main

import (
	"flag"
	"fmt"

	"github.com/Stellize/AZZR/azar/pkg/storage"
)

func cmdMount(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: azar mount add|list|remove [flags]")
	}
	switch args[0] {
	case "add":
		return mountAdd(args[1:])
	case "list":
		return mountList(args[1:])
	case "remove":
		return mountRemove(args[1:])
	default:
		return fmt.Errorf("unknown mount subcommand %q", args[0])
	}
}

func mountAdd(args []string) error {
	f := flag.NewFlagSet("mount add", flag.ContinueOnError)
	home := homeFlag(f)
	id := f.String("id", "", "mount id (required)")
	label := f.String("label", "", "human label")
	root := f.String("root", "", "absolute physical root (required)")
	priority := f.Int("priority", 100, "canonical-resolution priority (lower wins)")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *id == "" || *root == "" {
		return fmt.Errorf("--id and --root are required")
	}
	store, err := openStore(*home)
	if err != nil {
		return err
	}
	table, err := loadMountTable(store)
	if err != nil {
		return err
	}
	m := &storage.Mount{ID: *id, Label: *label, Root: *root, Priority: *priority}
	if err := table.Add(m); err != nil {
		return err
	}
	if err := store.SaveMounts(table.All()); err != nil {
		return err
	}
	fmt.Printf("mount %s registered: root=%s priority=%d\n", m.ID, m.Root, m.Priority)
	return nil
}

func mountList(args []string) error {
	f := flag.NewFlagSet("mount list", flag.ContinueOnError)
	home := homeFlag(f)
	if err := f.Parse(args); err != nil {
		return err
	}
	store, err := openStore(*home)
	if err != nil {
		return err
	}
	table, err := loadMountTable(store)
	if err != nil {
		return err
	}
	ms := table.All()
	if len(ms) == 0 {
		fmt.Println("no mounts registered (azar mount add --id m1 --root /path)")
		return nil
	}
	fmt.Printf("%-12s %-8s %-40s %s\n", "ID", "PRIO", "ROOT", "LABEL")
	for _, m := range ms {
		fmt.Printf("%-12s %-8d %-40s %s\n", m.ID, m.Priority, m.Root, m.Label)
	}
	return nil
}

func mountRemove(args []string) error {
	f := flag.NewFlagSet("mount remove", flag.ContinueOnError)
	home := homeFlag(f)
	id := f.String("id", "", "mount id (required)")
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
	table, err := loadMountTable(store)
	if err != nil {
		return err
	}
	if err := table.Remove(*id); err != nil {
		return err
	}
	if err := store.SaveMounts(table.All()); err != nil {
		return err
	}
	fmt.Printf("mount %s removed\n", *id)
	return nil
}
