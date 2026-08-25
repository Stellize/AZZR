# AZAR Architecture

AZAR is a headless digital archive engine: it pools read-only physical
storage into virtual union namespaces, catalogs files, and verifies
SHA-256 integrity on schedules with bounded, resumable, audited execution.

This document is the engineering blueprint. Code is in the repository; every
claim below is traceable to a package.

---

## 1. Goals & non-goals

**Goals**

- Merge N physical archive roots (disks/tapes/objects) into one cohesive,
  *read-only* virtual root with per-mount priority and transparent
  collision handling.
- Hardware migration must be a metadata edit (one mount row), never a
  catalog or hash migration.
- Integrity verification must be: scheduled (non-continuous), I/O-throttled,
  resumable after any interruption, and auditable.
- Zero external dependencies: standard library only (supply-chain posture).

**Non-goals**

- Writes, replication, compression, encryption at rest, multi-tenant
  isolation beyond role/pool scopes, GUI.

---

## 2. Package layout & dependency graph

```
                        ┌────────────────────────────────────────────┐
                        │                 cmd/azar                   │  CLI + daemon
                        │  main, mount, pool, scan, verify, token,   │  (flag stdlib)
                        │  serve, daemon                             │
                        └──┬─────────┬─────────┬─────────┬───────────┘
                           │         │         │         │
                 ┌─────────▼──┐ ┌────▼─────┐ ┌─▼────────┐┌▼──────────────┐
                 │ pkg/schedu-│ │ pkg/http-│ │ pkg/integ-│ │  pkg/auth    │
                 │ ler        │ │ api      │ │ rity      │ │ (RBAC, digests)
                 └─────┬──────┘ └────┬─────┘ └─┬────────┘└┬──────────────┘
                       │             │         │          │
        ┌──────────────▼─────────────▼─────────▼──────────▼──────────────┐
        │                      pkg/ledger (CSV master state)             │
        │  mounts · pools · catalog · golden · audit · checkpoint dir    │
        └──────────────┬──────────────────────────────┬──────────────────┘
                       │                              │
             ┌─────────▼────────┐            ┌────────▼────────┐
             │   pkg/vfs        │            │  pkg/storage    │
             │  UnionFS (io/fs) │◄───────────│  MountTable,    │
             │  dedup · __src__ │  resolve   │  path sanitizer │
             └──────────────────┘            └─────────────────┘
                       │
             ┌─────────▼────────┐
             │   pkg/util       │  StableID (deterministic 128-bit ids)
             └──────────────────┘
```

Dependency rule: arrows point only downward; `pkg/vfs` never imports
`pkg/integrity` (hashes enter the VFS through the `vfs.HashSource`
interface, supplied by the caller) — single responsibility per package.

| package        | responsibility (SRP)                                                        |
|----------------|-----------------------------------------------------------------------------|
| `cmd/azar`     | argument parsing, command dispatch, daemon composition                       |
| `pkg/vfs`      | read-only union namespace: index build, merge, dedup, `io/fs` surface        |
| `pkg/integrity`| hashing, worker pool, checkpoint state, campaign orchestration, classification |
| `pkg/storage`  | mount metadata, priority registry, virtual→physical path resolution          |
| `pkg/ledger`   | durable CSV state (atomic writes), append-only audit                         |
| `pkg/auth`     | token digests, roles, pool scopes, HTTP auth middleware                      |
| `pkg/httpapi`  | HTTP routes, Range/ETag streaming, RBAC wiring                               |
| `pkg/scheduler`| bounded periodic task runner                                                 |
| `pkg/util`     | deterministic stable IDs                                                     |

---

## 3. VFS / UnionFS design (`pkg/vfs`)

### 3.1 Model

```
physical mounts (O_RDONLY)                virtual union namespace
┌────────────┐  m1 prio 10                ┌──────────────────────────────┐
│ /mnt/archive-a │                        │  dup.txt        (dedup: 1 entry) │
│   dup.txt = "same" │                    │  conflict.txt   (canonical: m2,  │
│   conflict.txt= "v1" │                  │    collision flagged; v1 still   │
│   sub/b.txt    │   Rebuild ──────────►  │    readable under __src__/m1)   │
└────────────┘                           │  only2.txt      (from m2)       │
┌────────────┐  m2 prio 5                │  sub/           (union children) │
│ /mnt/archive-b │                        │  __src__/m1/... (source-tagged) │
│   dup.txt = "same" │                    │  __src__/m2/...                 │
│   conflict.txt= "v2" │                  └──────────────────────────────┘
│   only2.txt    │
└────────────┘
```

- `Mount {ID, Label, Root, Priority}` — metadata stores **only the physical
  root** (migration story). `MountTable` is a mutex-guarded, priority-
  ordered registry returning defensive copies.
- `Rebuild(ctx)` walks each root with `filepath.WalkDir` (iterative — no
  custom recursion), assembles per-mount directory tries, merges them into
  one immutable `snapshot`, and publishes it with a single
  `atomic.Pointer` store. Readers never block on rebuilds; rebuilds
  serialize among themselves. A rebuild that indexes zero mounts fails and
  leaves the previous snapshot in place.
- **Dedup:** same relative path across mounts → one `entry` with ordered
  `refs`. `Dedup=true` only when every ref is a file with the *same known*
  SHA-256 (unknown hashes are conservative: no dedup claim, no false
  conflict).
- **Collisions:** known hash mismatch or file/dir type clash →
  `Conflict=true`; the canonical copy is the highest-priority ref (never an
  overwrite); the shadowed copies remain readable at
  `__src__/<mountID>/<relpath>` (reserved namespace, `vfs.SrcNamespace`).
- **Read-only proof:** every physical open is `os.O_RDONLY`; file handles
  implement only `Read/Stat/Close`; `OpenReader` returns
  `io.ReadSeekCloser` (no `Write` in the interface — structural
  immutability for the HTTP layer). `statInfo.Mode()` renders `0o444`/`0o555`.
- **Traversal-proof:** `fs.ValidPath` at the namespace boundary
  (rejects `..`, absolute paths, backslashes on Unix, NULs) plus
  `storage.ResolvePhysical` containment re-check (`filepath.Rel` must not
  escape the root) at every physical open.

### 3.2 Interface surface

```go
type UnionFS struct{ /* ... */ }
func New(mounts *storage.MountTable, opts Options) *UnionFS
func (u *UnionFS) Rebuild(ctx context.Context) error  // bounded, atomic publish
func (u *UnionFS) Open(name string) (fs.File, error)          // fs.FS
func (u *UnionFS) ReadDir(name string) ([]fs.DirEntry, error) // fs.ReadDirFS
func (u *UnionFS) Stat(name string) (fs.FileInfo, error)      // fs.StatFS
func (u *UnionFS) OpenReader(name string) (io.ReadSeekCloser, fs.FileInfo, error)
func (u *UnionFS) Entry(name string) (EntryInfo, error) // dedup/conflict/etag metadata
```

---

## 4. Integrity engine (`pkg/integrity`)

### 4.1 Campaign flow

```
catalog rows ──► items (sorted by mount, relPath)      ← deterministic order
                     │
        campaignFingerprint(uuids+sizes)               ← checkpoint validity
                     │
        load/validate/apply checkpoint                 ← resume set
                     │
   ┌─────────────────▼──────────┐        ┌────────────────────────────┐
   │ producer: Submit(jobs)     │ ─────► │ consumer: single goroutine │
   │ (bounded queue, ctx-aware) │  chan  │ consume(): classify, audit,│
   └────────────────────────────┘        │ mark done, save every N    │
            ▲                            └────────────────────────────┘
   ┌────────┴─────────┐
   │ Pool (W workers) │  HashFile: sync.Pool 32KB buffers, ctx check
   │ throttled I/O    │  per chunk, optional per-file deadline
   └──────────────────┘
                     │
        golden compare:  match→OK · mismatch→CORRUPTED · no golden→UNTRACKED
                         file gone→MISSING · other I/O→READ_ERROR
                     │
        report + status write-back + audit (fsync'd, append-only)
```

- **Throttling:** `Pool` with fixed workers (default 3, spec suggests 2–4)
  and a bounded job queue (`workers*16`); `Submit` yields to ctx.
- **Bounded execution:** campaign ctx (CLI `--timeout`, daemon per-run
  deadline = interval so runs never overlap), optional per-file deadline
  (`--per-file-timeout`), entry limits on walks.
- **Checkpoint:** `checkpoint/<pool>.json` = `{pool_id, fingerprint, total,
  done[], updated_at}`, written atomically (temp+fsync+rename) every
  `CheckpointEvery` (default 256) completions and at abort. Resume requires
  *same pool + same fingerprint + same total*; otherwise the checkpoint is
  invalidated and audited. **Failed items are not marked done** — resume
  retries them; success is the only thing that retires a slot.
- **Golden master:** `golden.csv` rows are immutable during verification;
  re-baselining is an explicit, audited `verify --refresh`.
- **Audit:** append-only CSV, one `fsync` per record; events:
  `CAMPAIGN_START/END`, `CORRUPTED` (expected vs actual), `MISSING`,
  `UNTRACKED`, `READ_ERROR`, `GOLDEN_REFRESHED`, `CHECKPOINT_INVALIDATED`.

### 4.2 Worker pool invariants

1. One producer (`Submit`), one consumer (`Results()`), one `Done()`.
2. On cancel: job queue closes, workers finish their in-flight file (one
   hash is atomic per file), results drain, channel closes — no deadlock,
   no partial hashes published.
3. Queue and result buffer are fixed-size at construction (bounded memory).

---

## 5. Delivery layer (`pkg/httpapi`, `pkg/auth`)

| route | verb | auth | notes |
|---|---|---|---|
| `GET /healthz` | – | none | liveness |
| `GET /api/v1/pools` | `pools:list` | any role | pool inventory |
| `GET /api/v1/pools/{pool}/dirs[/{path...}]` | `dir:list` | pool-scoped | JSON listing incl. `conflict` flag |
| `GET /api/v1/pools/{pool}/files/by-path/{path...}` | `file:read` | pool-scoped | canonical copy, Range + ETag |
| `GET /api/v1/files/{uuid}` | `file:read` | pool of the mount | exact physical copy via `__src__` |
| `GET /api/v1/audit?limit=N` | `audit:read` | auditor/admin | tail of the audit trail |

- **Path traversal eliminated by construction:** client input is either an
  opaque 32-hex UUID (catalog lookup) or a virtual path that must pass
  `fs.ValidPath` inside the VFS — raw filesystem paths never cross the wire.
- **Range/ETag:** `http.ServeContent` (206/416/If-Range) over
  `io.ReadSeekCloser`; ETag = SHA-256 of the canonical copy (only when the
  copy *is* canonical, so digest↔bytes always agree); `If-None-Match` → 304.
- **RBAC:** tokens are stored **only as SHA-256 digests** (`auth/tokens.csv`);
  roles `viewer < auditor < admin`; per-token pool scope; 401 (no/unknown
  token) vs 403 (verb/scope denied).

---

## 6. Safety rules mapping (NASA "Power of 10", adapted)

| # | rule | concrete mechanism in AZAR |
|---|------|----------------------------|
| 1 | Simple control flow, no deep recursion | All walks use `filepath.WalkDir` or explicit stack-based trie iteration (`rebuild.go`, `finalize.go`); no recursive user code |
| 2 | Bounded execution & loops | Every background loop takes `context.Context`: campaign ctx + per-file deadlines + daemon per-run timeout; walk entry limits; bounded channels/queues; audit tail clamped to 5000 |
| 3 | Controlled memory allocation | `sync.Pool` 32 KB buffers on the hashing hot path (`hash.go`); fixed-size result/queue buffers; catalog cache invalidated instead of duplicated; audit tail O(n) ring |
| 4 | Function size discipline | Handlers/loops kept short; campaign split into `Run`/`consume`/`runJob`/`newCampaignState`; VFS split into `rebuild`/`finalize`/`open`/`readdir`/`file` |
| 5 | Mandatory error checking & input validation | Zero unchecked errors in non-test code (the single documented exception: best-effort temp-file cleanup in `ledger.removeBestEffort`); `Mount.Validate`, `CleanVirtual`, CSV field-count + type validation per entity, UUID/format checks at HTTP boundaries |
| 6 | Smallest variable scope | `if err := fn(); err != nil` style throughout; goroutine-local state; no package-level mutable variables (tables/snapshots are value copies or atomically published) |
| 7 | Strict memory & pointer safety | No `unsafe`; MountTable/Store return defensive copies; published `snapshot` is immutable; `atomic.Pointer` for lock-free reads; no aliasing of internal slices across the API |

---

## 7. Threat model (archive-specific)

| threat | mitigation |
|---|---|
| Path traversal via API (`../../`) | `fs.ValidPath` + `ResolvePhysical` containment re-check; UUID-only route for copy access |
| Symlink escaping a mount root during indexing | Symlinks and special files are skipped during `Rebuild`/`scan` and never enter the catalog or index |
| Plaintext secrets on disk | Tokens stored as SHA-256 digests only; raw token printed once at creation |
| Unauthorized read | RBAC middleware + per-pool token scope; 401/403 separation |
| Corrupt/partial ledger state | Atomic temp+fsync+rename for every state file; strict per-row CSV validation on load |
| Torn audit record (crash mid-append) | One record per `Write+Flush+Sync`; `TailAudit` reports parse errors explicitly |
| Runaway scan/verify (huge trees, stuck disks) | Per-mount entry limits, campaign/per-file deadlines, daemon per-run timeout = interval (no overlap) |
| Overwrite during collision | Priority-based canonical selection + `__src__` source tagging; zero write paths in `pkg/vfs` |

---

## 8. Failure modes & recovery

| failure | behavior |
|---|---|
| Mount root missing during rebuild | Mount skipped with log; rebuild proceeds with the rest; all-missing → rebuild error, previous snapshot stays |
| Unreadable file mid-verify | `READ_ERROR` (or `MISSING` if ENOENT) → audit + catalog status; **not** marked done → retried on resume |
| Campaign interrupted (SIGINT, timeout, crash) | Checkpoint kept; next run with identical item set resumes; changed catalog → checkpoint invalidated + audited |
| Golden row mismatch | `CORRUPTED` + audit (expected vs actual); golden is never auto-rewritten; `--refresh` is explicit and audited |
| HTTP client disconnect mid-stream | ServeContent/encoder errors are logged; no state mutation (read-only) |
| Daemon crash | systemd/cron restarts it; rescan + verify are idempotent; checkpoint resumes |

---

## 9. Operations reference

```
azar mount add|list|remove      manage physical roots
azar pool add|list|remove       manage virtual union pools
azar scan [--mounts …]          (re)build the file catalog (deterministic UUIDs)
azar verify [--pool p1] [--workers N] [--refresh] [--timeout 30m]
                                one campaign; exit 2 on violations
azar token add|list             RBAC tokens (digest-only storage)
azar serve [--listen …]         HTTP delivery only
azar daemon [--every 6h] [--rescan 24h] [--listen …]
                                scheduled verify + rescan + HTTP, graceful shutdown
```

State directory layout: see [SCHEMA.md](SCHEMA.md).
