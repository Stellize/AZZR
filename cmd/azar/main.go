// Command azar is the headless CLI/daemon entry point of the AZAR engine
// (Headless Digital Archive, Virtual Storage Pool & Integrity Management
// Engine). Standard library only; see docs/ARCHITECTURE.md.
package main

import (
	"errors"
	"fmt"
	"os"
)

// errIntegrityFound signals "verification completed, violations found" —
// it maps to exit code 2 so cron/systemd can react: 0 = clean, 1 = error,
// 2 = integrity violations.
var errIntegrityFound = errors.New("verification found integrity violations")

func main() {
	code := 0
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "azar: %v\n", err)
		if errors.Is(err, errIntegrityFound) {
			code = 2
		} else {
			code = 1
		}
	}
	os.Exit(code)
}

func run(args []string) error {
	if len(args) == 0 {
		usage()
		return nil
	}
	switch args[0] {
	case "mount":
		return cmdMount(args[1:])
	case "pool":
		return cmdPool(args[1:])
	case "scan":
		return cmdScan(args[1:])
	case "verify":
		return cmdVerify(args[1:])
	case "token":
		return cmdToken(args[1:])
	case "serve":
		return cmdServe(args[1:])
	case "daemon":
		return cmdDaemon(args[1:])
	case "help", "-h", "--help":
		usage()
		return nil
	default:
		return fmt.Errorf("unknown command %q (see 'azar help')", args[0])
	}
}

func usage() {
	const text = `azar — headless digital archive, virtual storage pool & integrity engine

usage:
  azar mount add --id m1 --label "Pool A" --root /mnt/archive-a --priority 10
  azar mount list
  azar mount remove --id m1

  azar pool add --id p1 --name "Cold archive" --mounts m1,m2
  azar pool list
  azar pool remove --id p1

  azar scan [--mounts m1,m2] [--timeout 30m]
  azar verify [--pool p1] [--workers 3] [--refresh] [--timeout 30m]
  azar token add --role viewer [--pools p1,p2] [--note dev]
  azar token list

  azar serve [--listen 127.0.0.1:8080]
  azar daemon [--listen 127.0.0.1:8080] [--every 6h] [--rescan 24h]

global flag:
  --home DIR   state directory (default: $AZAR_HOME or ~/.azar)
`
	fmt.Print(text)
}
