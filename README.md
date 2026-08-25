# AZAR

**Headless Digital Archive, Virtual Storage Pool & Integrity Management Engine** — written in Go, **standard library only** (zero external dependencies, zero supply-chain surface).

AZAR merges multiple physical read-only archive mounts into one virtual
union namespace, catalogs every file, and verifies SHA-256 integrity on a
schedule or on demand — with throttled I/O, checkpoint/resume, an immutable
golden master, and an append-only audit trail.

> **Design documents:** [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) (architecture, safety rules mapping, threat model) · [docs/SCHEMA.md](docs/SCHEMA.md) (CSV/JSON/SQL schemas)

## Features

- **Virtual UnionFS (read-only).** Multiple physical mounts are merged into
  one `io/fs` namespace (`fs.FS`, `fs.ReadDirFS`, `fs.StatFS`).
  - *Same relative path + same SHA-256* → deduplicated into one virtual entry.
  - *Same relative path + mismatched SHA-256* → canonical copy chosen by
    mount priority; **every** copy stays reachable under the reserved
    `__src__/<mountID>/...` namespace. Nothing is ever overwritten.
  - Every handle opens `O_RDONLY`; `OpenReader` exposes
    `io.ReadSeekCloser` only (no `Write` method exists on the interface).
- **Hardware-independent metadata.** File records store
  `mount_id + logical relative path` only. Move a disk from `D:\` to `E:\`
  (or change a Linux mount point) → update one mount row; catalog and golden
  hashes stay valid.
- **Throttled scheduled verification.** Worker pool (default 3, bounded
  queue) of concurrent readers; `sync.Pool`-recycled 32 KB buffers on the
  hashing hot path; every run bounded by `context.Context` deadlines.
- **Checkpoint & resume.** Campaign cursor state is written atomically every
  N completions; a restart resumes exactly where it stopped (failed items
  are retried, never skipped).
- **Golden master + audit trail.** Verified digests live in an immutable
  golden ledger; mismatches are flagged `CORRUPTED` and appended to an
  append-only, fsync'd audit CSV.
- **CLI-first, headless.** `azar daemon`, `azar verify`, `azar scan`,
  `azar mount`, `azar pool`, `azar token`. A thin `net/http` layer
  (Range requests, SHA-256 ETags, RBAC) is optional.
- **Traversal-proof by construction.** Client input is either an opaque
  128-bit file ID or a virtual path that must pass `fs.ValidPath` and a
  physical containment check. Symlinks never enter the archive index.

## Layout

```
cmd/azar/            CLI + daemon entry point (flag-based subcommands)
pkg/vfs/             UnionFS engine: io/fs over N mounts, dedup, __src__ views
pkg/integrity/       Hash worker pool, sync.Pool buffers, checkpoint, campaigns
pkg/storage/         Mount registry + traversal-proof path resolution
pkg/ledger/          CSV master ledger: mounts, pools, catalog, golden, audit
pkg/auth/            RBAC: digest-only token store, roles, pool scopes
pkg/httpapi/         HTTP Range/ETag streaming + RBAC middleware wiring
pkg/scheduler/       Bounded interval runner (verify/rescan loops)
pkg/util/            Deterministic 128-bit stable IDs
docs/                ARCHITECTURE.md, SCHEMA.md
```

## Quickstart

```bash
go build ./... && go test ./...

# 1. Register physical archive roots (read-only by design)
./azar mount add --id m1 --label "Archive A" --root /mnt/archive-a --priority 10
./azar mount add --id m2 --label "Archive B" --root /mnt/archive-b --priority 5

# 2. Pool them into one virtual root
./azar pool add --id p1 --name "Cold archive" --mounts m1,m2

# 3. Build the catalog
./azar scan

# 4. Baseline the golden master, then verify
./azar verify --pool p1 --refresh --workers 3
./azar verify --pool p1            # exit 2 if CORRUPTED/MISSING

# 5. Optional: HTTP delivery + scheduled daemon
./azar token add --role viewer --pools p1
./azar serve --listen 127.0.0.1:8080
./azar daemon --every 6h --rescan 24h
```

All state lives under `--home` (default `$AZAR_HOME` or `~/.azar`).

## Exit codes

| code | meaning                                        |
|------|------------------------------------------------|
| 0    | success / clean verification                   |
| 1    | operational error (bad flags, I/O, abort, …)   |
| 2    | verification completed with integrity violations |

## Requirements

Go **1.22+** (used for `net/http` method/wildcard routing patterns).
No third-party modules; `go.sum` stays empty by design.
