package integrity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Stellize/AZZR/azar/pkg/ledger"
)

// VerifierConfig configures a verification engine.
type VerifierConfig struct {
	Home            string
	PoolID          string
	Workers         int
	Queue           int
	BufferBytes     int
	PerFileTimeout  time.Duration
	CheckpointEvery int
	Logger          *log.Logger
}

// Verifier runs bounded, checkpointed SHA-256 campaigns against a golden
// master. One instance handles one pool.
type Verifier struct {
	cfg           VerifierConfig
	bufs          *BufferPool
	audit         *ledger.Store
	golden        map[string]string
	report        *Report
	done          *checkpointState
	statusUpdates map[string]string
	hashes        map[string]string
}

// NewVerifier validates configuration and prepares the engine.
func NewVerifier(cfg VerifierConfig, store *ledger.Store) (*Verifier, error) {
	if cfg.Home == "" {
		return nil, errors.New("integrity: empty home")
	}
	if cfg.PoolID == "" {
		return nil, errors.New("integrity: empty pool id")
	}
	if store == nil {
		return nil, errors.New("integrity: nil ledger store")
	}
	if cfg.Workers <= 0 {
		cfg.Workers = 3
	}
	if cfg.Workers > 16 {
		cfg.Workers = 16
	}
	if cfg.BufferBytes <= 0 {
		cfg.BufferBytes = DefaultBufferBytes
	}
	if cfg.CheckpointEvery <= 0 {
		cfg.CheckpointEvery = 256
	}
	if cfg.Logger == nil {
		cfg.Logger = log.New(io.Discard, "", 0)
	}
	return &Verifier{cfg: cfg, bufs: NewBufferPool(cfg.BufferBytes), audit: store}, nil
}

// Item is one catalog entry to verify (physical path already resolved and
// containment-checked by the caller).
type Item struct {
	UUID     string
	MountID  string
	RelPath  string
	Physical string
	Size     int64
}

// Report summarizes one campaign.
type Report struct {
	PoolID      string
	CampaignID  string
	StartedAt   time.Time
	EndedAt     time.Time
	Total       int // campaign scope (all items)
	Verified    int // items verified this run
	OK          int
	Corrupted   int
	Missing     int
	Untracked   int
	ReadErrors  int
	Bytes       int64
	Aborted     bool
	ResumedFrom int // items restored from checkpoint
}

// Elapsed returns the campaign wall time.
func (r *Report) Elapsed() time.Duration { return r.EndedAt.Sub(r.StartedAt) }

// Status is the campaign verdict.
func (r *Report) Status() string {
	if r.Aborted {
		return "ABORTED"
	}
	if r.Corrupted > 0 || r.Missing > 0 {
		return "FAIL"
	}
	return "PASS"
}

// String renders the operator-facing report.
func (r *Report) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "AZAR verification report\n")
	fmt.Fprintf(&b, "  pool:        %s (campaign %s)\n", r.PoolID, r.CampaignID)
	fmt.Fprintf(&b, "  window:      %s -> %s (%s)\n",
		r.StartedAt.Format(time.RFC3339), r.EndedAt.Format(time.RFC3339), r.Elapsed().Round(time.Millisecond))
	if r.ResumedFrom > 0 {
		fmt.Fprintf(&b, "  resumed:     %d items restored from checkpoint\n", r.ResumedFrom)
	}
	throughput := 0.0
	if r.Elapsed() > 0 {
		throughput = float64(r.Bytes) / r.Elapsed().Seconds() / (1 << 20)
	}
	fmt.Fprintf(&b, "  files:       %d total, %d verified this run, %.1f MiB/s\n", r.Total, r.Verified, throughput)
	fmt.Fprintf(&b, "    OK:          %d\n", r.OK)
	fmt.Fprintf(&b, "    CORRUPTED:   %d\n", r.Corrupted)
	fmt.Fprintf(&b, "    MISSING:     %d\n", r.Missing)
	fmt.Fprintf(&b, "    UNTRACKED:   %d\n", r.Untracked)
	fmt.Fprintf(&b, "    READ_ERROR:  %d\n", r.ReadErrors)
	fmt.Fprintf(&b, "  bytes:       %d\n", r.Bytes)
	fmt.Fprintf(&b, "  status:      %s\n", r.Status())
	return b.String()
}

// Run executes one bounded campaign:
//
//  1. sort items deterministically (mount, relPath) — checkpoint layout;
//  2. load or invalidate the checkpoint for this exact item set;
//  3. fan remaining work out to the throttled pool;
//  4. classify each result against the golden map (relPath -> sha256);
//  5. checkpoint every CheckpointEvery completions; audit anomalies.
//
// Returns the report, catalog status updates keyed by file UUID, and the
// freshly computed hashes keyed by relPath (for --refresh golden). A
// non-nil error means the campaign was aborted (checkpoint is kept for
// resumption).
func (v *Verifier) Run(ctx context.Context, campaignID string, items []Item, golden map[string]string) (*Report, map[string]string, map[string]string, error) {
	if campaignID == "" {
		return nil, nil, nil, errors.New("integrity: empty campaign id")
	}
	if ctx == nil {
		return nil, nil, nil, errors.New("integrity: nil context")
	}
	sorted := make([]Item, len(items))
	copy(sorted, items)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].MountID != sorted[j].MountID {
			return sorted[i].MountID < sorted[j].MountID
		}
		return sorted[i].RelPath < sorted[j].RelPath
	})

	st, restored, err := newCampaignState(v.cfg, v.cfg.Logger, campaignID, len(sorted), v.audit, sorted)
	if err != nil {
		return nil, nil, nil, err
	}
	jobs := make([]Job, len(sorted))
	for i, it := range sorted {
		jobs[i] = Job{
			Index: i, UUID: it.UUID, MountID: it.MountID,
			RelPath: it.RelPath, Physical: it.Physical, Size: it.Size,
		}
	}

	v.golden = golden
	v.report = &Report{
		PoolID: v.cfg.PoolID, CampaignID: campaignID,
		StartedAt: time.Now().UTC(), Total: len(jobs), ResumedFrom: restored,
	}
	v.statusUpdates = make(map[string]string, len(jobs))
	v.hashes = make(map[string]string, len(jobs))
	v.done = st

	pool := NewPool(v.cfg.Workers, v.cfg.Queue)
	var procWg sync.WaitGroup
	procWg.Add(1)
	go func() {
		defer procWg.Done()
		for res := range pool.Results() {
			v.consume(res)
		}
	}()

	v.auditLog(ledger.AuditEntry{
		Event: ledger.EvCampaignStart, PoolID: v.cfg.PoolID,
		Detail: fmt.Sprintf("items=%d workers=%d resumed=%d", len(jobs), v.cfg.Workers, restored),
	})

	pool.Start(ctx, v.runJob)
	var submitErr error
	for _, j := range jobs {
		if v.done.isDone(j.Index) {
			continue
		}
		if err := pool.Submit(ctx, j); err != nil {
			submitErr = err
			break
		}
	}
	pool.Done()
	procWg.Wait()

	if err := v.done.save(v.cfg.Home); err != nil {
		v.cfg.Logger.Printf("integrity: checkpoint save: %v", err)
	}
	if submitErr != nil || ctx.Err() != nil {
		v.report.Aborted = true
	}
	v.report.EndedAt = time.Now().UTC()
	if !v.report.Aborted {
		if err := removeCheckpoint(v.cfg.Home, v.cfg.PoolID); err != nil {
			v.cfg.Logger.Printf("integrity: checkpoint cleanup: %v", err)
		}
	}
	v.auditLog(ledger.AuditEntry{
		Event: ledger.EvCampaignEnd, PoolID: v.cfg.PoolID,
		Detail: fmt.Sprintf("status=%s ok=%d corrupted=%d missing=%d",
			v.report.Status(), v.report.OK, v.report.Corrupted, v.report.Missing),
	})
	if v.report.Aborted {
		switch {
		case submitErr != nil:
			return v.report, v.statusUpdates, v.hashes, fmt.Errorf("integrity: campaign aborted: %w", submitErr)
		case ctx.Err() != nil:
			return v.report, v.statusUpdates, v.hashes, fmt.Errorf("integrity: campaign aborted: %w", ctx.Err())
		default:
			// Aborted by per-file deadlines without campaign-level cancel.
			return v.report, v.statusUpdates, v.hashes, errors.New("integrity: campaign aborted (per-file deadline exceeded)")
		}
	}
	return v.report, v.statusUpdates, v.hashes, nil
}

// runJob hashes one file with an optional per-file deadline (safety rule
// 2: no single read may block the campaign forever).
func (v *Verifier) runJob(ctx context.Context, j Job) Result {
	if v.cfg.PerFileTimeout > 0 {
		cctx, cancel := context.WithTimeout(ctx, v.cfg.PerFileTimeout)
		defer cancel()
		ctx = cctx
	}
	start := time.Now()
	h, n, err := HashFile(ctx, v.bufs, j.Physical)
	return Result{Job: j, SHA256: h, Bytes: n, Elapsed: time.Since(start), Err: err}
}

// consume applies one result: classification, audit, status update and
// periodic checkpointing. Called from exactly one goroutine.
//
// Failed items are NOT marked done: they stay pending so a resumed
// campaign retries them (interrupts and transient I/O errors must not
// silently skip files forever).
func (v *Verifier) consume(res Result) {
	v.report.Verified++
	v.report.Bytes += res.Bytes
	if res.Err != nil {
		if errors.Is(res.Err, os.ErrNotExist) {
			v.report.Missing++
			v.statusUpdates[res.UUID] = ledger.StatusMissing
			v.auditLog(ledger.AuditEntry{
				Event: ledger.EvMissing, PoolID: v.cfg.PoolID,
				MountID: res.MountID, RelPath: res.RelPath, Detail: res.Err.Error(),
			})
			return
		}
		v.report.ReadErrors++
		if errors.Is(res.Err, context.Canceled) || errors.Is(res.Err, context.DeadlineExceeded) {
			v.report.Aborted = true
		}
		v.auditLog(ledger.AuditEntry{
			Event: ledger.EvReadError, PoolID: v.cfg.PoolID,
			MountID: res.MountID, RelPath: res.RelPath, Detail: res.Err.Error(),
		})
		return
	}
	v.hashes[res.RelPath] = res.SHA256
	want, known := v.golden[res.RelPath]
	switch {
	case !known:
		v.report.Untracked++
		v.statusUpdates[res.UUID] = ledger.StatusTracked
		v.auditLog(ledger.AuditEntry{
			Event: ledger.EvUntracked, PoolID: v.cfg.PoolID,
			MountID: res.MountID, RelPath: res.RelPath, Actual: res.SHA256,
		})
	case want == res.SHA256:
		v.report.OK++
		v.statusUpdates[res.UUID] = ledger.StatusTracked
	default:
		v.report.Corrupted++
		v.statusUpdates[res.UUID] = ledger.StatusCorrupted
		v.auditLog(ledger.AuditEntry{
			Event: ledger.EvCorrupted, PoolID: v.cfg.PoolID,
			MountID: res.MountID, RelPath: res.RelPath,
			Expected: want, Actual: res.SHA256,
		})
	}
	v.done.mark(res.Index)
	if v.report.Verified%v.cfg.CheckpointEvery == 0 {
		if err := v.done.save(v.cfg.Home); err != nil {
			v.cfg.Logger.Printf("integrity: checkpoint save: %v", err)
		}
	}
}

// auditLog appends one audit record; append failures are logged, not
// fatal (verification must not stop because the trail file is locked).
func (v *Verifier) auditLog(e ledger.AuditEntry) {
	if e.TS.IsZero() {
		e.TS = time.Now().UTC()
	}
	if err := v.audit.AppendAudit(e); err != nil {
		v.cfg.Logger.Printf("integrity: audit append: %v", err)
	}
}

// newCampaignState loads or invalidates the stored checkpoint for this
// campaign shape and returns ready-to-use state plus the resume count.
func newCampaignState(cfg VerifierConfig, logger *log.Logger, campaignID string, total int, audit *ledger.Store, items []Item) (*checkpointState, int, error) {
	st := newCheckpointState(cfg.PoolID, campaignFingerprint(items), total)
	stored, err := loadCheckpoint(cfg.Home, cfg.PoolID)
	if err != nil {
		return nil, 0, err
	}
	if stored == nil {
		return st, 0, nil
	}
	if !st.valid(stored) {
		e := ledger.AuditEntry{
			Event: ledger.EvCheckpointInvalidated, PoolID: cfg.PoolID,
			Detail: "campaign shape changed; checkpoint discarded",
		}
		if aerr := audit.AppendAudit(e); aerr != nil {
			logger.Printf("integrity: audit append: %v", aerr)
		}
		return st, 0, nil
	}
	return st, st.apply(stored), nil
}

// campaignFingerprint binds checkpoint validity to the exact item set and
// their sizes, so a changed catalog invalidates stale resume state.
func campaignFingerprint(items []Item) string {
	h := sha256.New()
	for _, it := range items {
		h.Write([]byte(it.UUID))
		h.Write([]byte{0})
		h.Write([]byte(strconv.FormatInt(it.Size, 10)))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}
