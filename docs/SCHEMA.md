# AZAR Ledger Schemas

Runtime storage is **CSV under one home directory** (standard library only —
no DB driver, no supply chain). Every state file is written atomically
(temp + fsync + rename). The SQL DDL at the end is the portable equivalent
for SQL-backed deployments; the column sets match one-to-one.

## Home layout

```
$AZAR_HOME/                     (default: ~/.azar)
├── mounts.csv                  physical mount registry
├── pools.csv                   virtual union pools
├── catalog.csv                 file catalog (one row per physical copy)
├── golden.csv                  golden-master SHA-256 records (immutable per pool)
├── audit.csv                   append-only audit trail
├── checkpoint/
│   └── <pool>.json             resumable campaign state (per pool)
└── auth/
    └── tokens.csv              RBAC tokens (digests only)
```

Timestamps are RFC 3339 Nano UTC. CSV quoting follows RFC 4180 (the
`encoding/csv` package). Every load validates field count and types per row
(strict; one bad row = load error, never silent corruption).

---

## 1. `mounts.csv` — physical mount registry

| column | type | constraint |
|---|---|---|
| `id` | string | 1–64 chars `[A-Za-z0-9_-]`, unique; embedded in `__src__` paths |
| `label` | string | single-line, human description |
| `root` | string | **absolute** physical root (the only physical fact stored) |
| `priority` | int ≥ 0 | lower wins canonical resolution; ties broken by id |

```csv
id,label,root,priority
m1,Archive A,/mnt/archive-a,10
m2,Archive B,/mnt/archive-b,5
```

**Migration story:** move the hardware → update `root` on this row only.
Catalog (`mount_id + rel_path`) and golden (pool + `rel_path`) are untouched.

## 2. `pools.csv` — virtual union pools

| column | type | constraint |
|---|---|---|
| `pool_id` | string | unique, non-empty |
| `name` | string | non-empty |
| `mount_ids` | string | `;`-joined mount ids, ≥ 1, must exist in `mounts.csv` |
| `created_at` | RFC3339Nano | |

```csv
pool_id,name,mount_ids,created_at
p1,Cold archive,m1;m2,2026-08-25T09:00:00Z
```

A pool with no row is implicitly formed over all mounts under id `default`
(zero-config path; explicit pools always win).

## 3. `catalog.csv` — file catalog

One row per **physical copy** (mount × relative path). `uuid` is a
deterministic 128-bit id: `hex(sha256("azar/<mount_id>/<rel_path>")[0:16])`
— stable across scans, hosts and restarts (checkpoint-safe upserts).

| column | type | constraint |
|---|---|---|
| `uuid` | 32 hex | unique; derived, never random |
| `mount_id` | string | FK → `mounts.csv` |
| `rel_path` | string | slash-separated, cleaned, no `..` |
| `size` | int ≥ 0 | bytes at last scan |
| `mtime_ns` | int ≥ 0 | Unix nanoseconds at last scan |
| `status` | enum | `tracked` \| `corrupted` \| `missing` |
| `updated_at` | RFC3339Nano | |

```csv
uuid,mount_id,rel_path,size,mtime_ns,status,updated_at
3f9a…,m1,a.txt,5,1756174800000000000,tracked,2026-08-25T09:05:00Z
b1c2…,m2,a.txt,5,1756174800000000000,tracked,2026-08-25T09:05:00Z
```

Rows whose file disappeared from a *scanned* mount get `status=missing`
(rows for unscanned mounts are untouched).

## 4. `golden.csv` — golden master (immutable during verify)

| column | type | constraint |
|---|---|---|
| `pool_id` | string | scopes the golden set |
| `rel_path` | string | unique per pool (logical path, not per-copy) |
| `sha256` | 64 lowercase hex | validated on load and save |
| `campaign_id` | string | which run captured the baseline |
| `captured_at` | RFC3339Nano | |

```csv
pool_id,rel_path,sha256,campaign_id,captured_at
p1,a.txt,2cf24dba…,run-p1,2026-08-25T09:06:00Z
```

Verification never rewrites golden rows. `azar verify --refresh` is the only
mutation path and appends a `GOLDEN_REFRESHED` audit event.

## 5. `audit.csv` — append-only audit trail

Header on first creation; one record per `Write + Flush + Sync`. Never
truncated by the engine (operators may rotate externally).

| column | type | notes |
|---|---|---|
| `ts` | RFC3339Nano | |
| `event` | enum | `CAMPAIGN_START` `CAMPAIGN_END` `CORRUPTED` `MISSING` `UNTRACKED` `READ_ERROR` `GOLDEN_REFRESHED` `CHECKPOINT_INVALIDATED` |
| `pool_id` | string | |
| `mount_id` | string | copy-level events |
| `rel_path` | string | |
| `expected_sha256` | hex | `CORRUPTED` only (golden value) |
| `actual_sha256` | hex | `CORRUPTED`/`UNTRACKED` |
| `detail` | string | free text, newlines flattened |

## 6. `checkpoint/<pool>.json` — campaign cursor

Written atomically every 256 completions (configurable) and at abort;
deleted after a clean campaign.

```json
{
  "pool_id": "p1",
  "fingerprint": "9c1f…",   // sha256 over (uuid, size) of the sorted item list
  "total": 1204,
  "done": [0, 1, 2, 5],
  "updated_at": "2026-08-25T09:10:00.123Z"
}
```

Resume is accepted **only** if `pool_id`, `fingerprint` and `total` all
match the current item set; otherwise the checkpoint is discarded and a
`CHECKPOINT_INVALIDATED` event is audited. Failed items are never in
`done` — resume retries them.

## 7. `auth/tokens.csv` — RBAC tokens (digests only)

| column | type | constraint |
|---|---|---|
| `token_sha256` | 64 hex | digest of the raw token (raw is never stored) |
| `role` | enum | `viewer` \| `auditor` \| `admin` |
| `pools` | string | `;`-joined pool ids; empty = all pools |
| `note` | string | |

```csv
token_sha256,role,pools,note
8f3a…,viewer,p1;,ci viewer
```

---

## 8. SQL DDL (portable equivalent, SQLite/PostgreSQL dialect)

For deployments that prefer a SQL master ledger. Column names and
constraints mirror the CSV schemas above.

```sql
-- 1. Physical mount registry
CREATE TABLE mounts (
    id        TEXT PRIMARY KEY CHECK (id GLOB '[A-Za-z0-9_-]*'),
    label     TEXT NOT NULL DEFAULT '',
    root      TEXT NOT NULL CHECK (root LIKE '/%' OR root GLOB '[A-Z]:\\%'),
    priority  INTEGER NOT NULL DEFAULT 100 CHECK (priority >= 0),
    UNIQUE (root)
);

-- 2. Virtual union pools
CREATE TABLE pools (
    pool_id   TEXT PRIMARY KEY,
    name      TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE pool_mounts (
    pool_id   TEXT NOT NULL REFERENCES pools(pool_id) ON DELETE CASCADE,
    mount_id  TEXT NOT NULL REFERENCES mounts(id) ON DELETE CASCADE,
    PRIMARY KEY (pool_id, mount_id)
);

-- 3. File catalog (one row per physical copy)
CREATE TABLE catalog_files (
    uuid       TEXT PRIMARY KEY CHECK (length(uuid) = 32),
    mount_id   TEXT NOT NULL REFERENCES mounts(id) ON DELETE CASCADE,
    rel_path   TEXT NOT NULL,
    size       INTEGER NOT NULL CHECK (size >= 0),
    mtime_ns   INTEGER NOT NULL CHECK (mtime_ns >= 0),
    status     TEXT NOT NULL DEFAULT 'tracked'
               CHECK (status IN ('tracked','corrupted','missing')),
    updated_at TEXT NOT NULL,
    UNIQUE (mount_id, rel_path)
);
CREATE INDEX idx_catalog_mount ON catalog_files(mount_id);

-- 4. Golden master (immutable rows; refresh = delete+insert per pool)
CREATE TABLE golden_hashes (
    pool_id     TEXT NOT NULL REFERENCES pools(pool_id) ON DELETE CASCADE,
    rel_path    TEXT NOT NULL,
    sha256      TEXT NOT NULL CHECK (length(sha256) = 64),
    campaign_id TEXT NOT NULL,
    captured_at TEXT NOT NULL,
    PRIMARY KEY (pool_id, rel_path)
);

-- 5. Append-only audit trail (INSERT only; no UPDATE/DELETE grants)
CREATE TABLE audit_log (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    ts           TEXT NOT NULL,
    event        TEXT NOT NULL CHECK (event IN (
                     'CAMPAIGN_START','CAMPAIGN_END','CORRUPTED','MISSING',
                     'UNTRACKED','READ_ERROR','GOLDEN_REFRESHED',
                     'CHECKPOINT_INVALIDATED')),
    pool_id      TEXT NOT NULL DEFAULT '',
    mount_id     TEXT NOT NULL DEFAULT '',
    rel_path     TEXT NOT NULL DEFAULT '',
    expected_sha256 TEXT NOT NULL DEFAULT '',
    actual_sha256   TEXT NOT NULL DEFAULT '',
    detail       TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_audit_pool ON audit_log(pool_id, ts);

-- 6. Verification checkpoint (one row per pool, current campaign only)
CREATE TABLE verify_checkpoints (
    pool_id     TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL,
    total       INTEGER NOT NULL,
    done_json   TEXT NOT NULL,          -- compact JSON int array
    updated_at  TEXT NOT NULL
);

-- 7. RBAC tokens (digests only)
CREATE TABLE tokens (
    token_sha256 TEXT PRIMARY KEY CHECK (length(token_sha256) = 64),
    role         TEXT NOT NULL CHECK (role IN ('viewer','auditor','admin')),
    pools        TEXT NOT NULL DEFAULT '',   -- ';'-joined; '' = all
    note         TEXT NOT NULL DEFAULT ''
);
```
