package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Stellize/AZZR/azar/pkg/auth"
	"github.com/Stellize/AZZR/azar/pkg/ledger"
)

func cmdToken(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: azar token add|list [flags]")
	}
	switch args[0] {
	case "add":
		return tokenAdd(args[1:])
	case "list":
		return tokenList(args[1:])
	default:
		return fmt.Errorf("unknown token subcommand %q", args[0])
	}
}

func policyPath(home string) string {
	return filepath.Join(home, ledger.DirAuth, "tokens.csv")
}

func loadOrCreatePolicy(home string) (*auth.Policy, error) {
	p, err := auth.LoadPolicy(policyPath(home))
	if err != nil {
		if os.IsNotExist(err) {
			return auth.NewPolicy(), nil
		}
		return nil, err
	}
	return p, nil
}

func tokenAdd(args []string) error {
	f := flag.NewFlagSet("token add", flag.ContinueOnError)
	home := homeFlag(f)
	role := f.String("role", string(auth.RoleViewer), "role: viewer|auditor|admin")
	pools := f.String("pools", "", "pool scope (comma-separated; empty = all pools)")
	note := f.String("note", "", "free-text note")
	if err := f.Parse(args); err != nil {
		return err
	}
	raw, err := auth.GenerateToken()
	if err != nil {
		return err
	}
	policy, err := loadOrCreatePolicy(*home)
	if err != nil {
		return err
	}
	if err := policy.AddToken(raw, auth.Role(*role), parseList(*pools), *note); err != nil {
		return err
	}
	if err := auth.SavePolicy(policyPath(*home), policy); err != nil {
		return err
	}
	scope := *pools
	if scope == "" {
		scope = "*"
	}
	fmt.Printf("token created (role=%s, pools=%s)\nkeep this secret — it is shown once:\n%s\n", *role, scope, raw)
	return nil
}

func tokenList(args []string) error {
	f := flag.NewFlagSet("token list", flag.ContinueOnError)
	home := homeFlag(f)
	if err := f.Parse(args); err != nil {
		return err
	}
	policy, err := loadOrCreatePolicy(*home)
	if err != nil {
		return err
	}
	tokens := policy.List()
	if len(tokens) == 0 {
		fmt.Println("no tokens configured (azar token add --role viewer)")
		return nil
	}
	fmt.Printf("%-16s %-10s %-16s %s\n", "TOKEN (prefix)", "ROLE", "POOLS", "NOTE")
	for _, t := range tokens {
		scope := "*"
		if len(t.Pools) > 0 {
			scope = joinComma(t.Pools)
		}
		fmt.Printf("%-16s %-10s %-16s %s\n", t.Digest[:12]+"…", t.Role, scope, t.Note)
	}
	return nil
}

func joinComma(ss []string) string {
	out := ""
	for i, s := range ss {
		if i > 0 {
			out += ","
		}
		out += s
	}
	return out
}
