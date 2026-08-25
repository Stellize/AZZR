// Package httpapi is AZAR's thin, stateless HTTP delivery layer:
// Range-capable file streaming with SHA-256 ETags and RBAC. Client input
// is either an opaque catalog UUID or a virtual path that must pass the
// traversal-proof VFS namespace — raw filesystem paths never cross the
// wire (spec: eliminate path traversal).
package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/Stellize/AZZR/azar/pkg/auth"
	"github.com/Stellize/AZZR/azar/pkg/ledger"
	"github.com/Stellize/AZZR/azar/pkg/storage"
	"github.com/Stellize/AZZR/azar/pkg/vfs"
)

// View is one pool's read-only namespace plus its pool metadata.
type View struct {
	Pool *ledger.Pool
	FS   *vfs.UnionFS
}

// Config for NewServer.
type Config struct {
	Store        *ledger.Store
	Policy       *auth.Policy
	Logger       *log.Logger
	BuildTimeout time.Duration // bound on per-pool index rebuilds
}

type catalogCache struct {
	mu     sync.RWMutex
	rows   []*ledger.FileRow
	loaded bool
}

func (c *catalogCache) get(store *ledger.Store) ([]*ledger.FileRow, error) {
	c.mu.RLock()
	if c.loaded {
		rows := c.rows
		c.mu.RUnlock()
		return rows, nil
	}
	c.mu.RUnlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.loaded {
		return c.rows, nil
	}
	rows, err := store.LoadCatalog()
	if err != nil {
		return nil, err
	}
	c.rows = rows
	c.loaded = true
	return rows, nil
}

func (c *catalogCache) invalidate() {
	c.mu.Lock()
	c.loaded = false
	c.rows = nil
	c.mu.Unlock()
}

// Server is the HTTP handler for all pools.
type Server struct {
	store         *ledger.Store
	policy        *auth.Policy
	log           *log.Logger
	views         map[string]*View
	poolOfMount   map[string]string
	catalog       catalogCache
	buildTimeout  time.Duration
	mux           *http.ServeMux
}

// NewServer assembles pool views (rebuilding their union indexes) and
// returns the HTTP handler. Every pool in the store gets a view; with no
// pools defined, an implicit "default" pool over all mounts is created so
// the zero-config setup stays useful.
func NewServer(ctx context.Context, cfg Config) (*Server, error) {
	if cfg.Store == nil {
		return nil, errors.New("httpapi: nil store")
	}
	if cfg.Policy == nil {
		return nil, errors.New("httpapi: nil policy (run: azar token add)")
	}
	if ctx == nil {
		return nil, errors.New("httpapi: nil context")
	}
	if cfg.Logger == nil {
		cfg.Logger = log.New(io.Discard, "", 0)
	}
	if cfg.BuildTimeout <= 0 {
		cfg.BuildTimeout = 5 * time.Minute
	}
	mounts, err := cfg.Store.LoadMounts()
	if err != nil {
		return nil, err
	}
	table := storage.NewMountTable()
	for _, m := range mounts {
		if err := table.Add(m); err != nil {
			return nil, err
		}
	}
	pools, err := cfg.Store.LoadPools()
	if err != nil {
		return nil, err
	}
	if len(pools) == 0 {
		all := make([]string, 0, len(mounts))
		for _, m := range mounts {
			all = append(all, m.ID)
		}
		if len(all) > 0 {
			pools = append(pools, &ledger.Pool{ID: "default", Name: "all mounts (implicit)", MountIDs: all})
		}
	}
	s := &Server{
		store: cfg.Store, policy: cfg.Policy, log: cfg.Logger,
		views: make(map[string]*View), poolOfMount: make(map[string]string),
		buildTimeout: cfg.BuildTimeout,
	}
	for _, p := range pools {
		view, verr := s.buildView(ctx, table, p)
		if verr != nil {
			return nil, fmt.Errorf("httpapi: pool %s: %w", p.ID, verr)
		}
		s.views[p.ID] = view
		for _, mid := range p.MountIDs {
			if _, ok := s.poolOfMount[mid]; !ok {
				s.poolOfMount[mid] = p.ID
			}
		}
	}
	s.routes()
	return s, nil
}

// buildView constructs one pool's UnionFS with golden hashes wired in as
// the HashSource, so dedup decisions and ETags use verified digests.
func (s *Server) buildView(ctx context.Context, table *storage.MountTable, p *ledger.Pool) (*View, error) {
	memberTable := storage.NewMountTable()
	for _, id := range p.MountIDs {
		m, ok := table.Get(id)
		if !ok {
			return nil, fmt.Errorf("pool references unknown mount %q", id)
		}
		if err := memberTable.Add(m); err != nil {
			return nil, err
		}
	}
	golden, err := s.store.LoadGolden(p.ID)
	if err != nil {
		return nil, err
	}
	u := vfs.New(memberTable, vfs.Options{
		HashSource: goldenHashSource{m: golden},
		Logger:     s.log,
	})
	bctx, cancel := context.WithTimeout(ctx, s.buildTimeout)
	defer cancel()
	if err := u.Rebuild(bctx); err != nil {
		return nil, err
	}
	return &View{Pool: p, FS: u}, nil
}

type goldenHashSource struct {
	m map[string]string
}

func (g goldenHashSource) Hash(mountID, relPath string) (string, bool) {
	h, ok := g.m[relPath]
	return h, ok
}

// Refresh rebuilds every pool's union index (after a catalog rescan) and
// invalidates cached catalog lookups.
func (s *Server) Refresh(ctx context.Context) error {
	s.catalog.invalidate()
	for id, v := range s.views {
		bctx, cancel := context.WithTimeout(ctx, s.buildTimeout)
		err := v.FS.Rebuild(bctx)
		cancel()
		if err != nil {
			return fmt.Errorf("httpapi: refresh pool %s: %w", id, err)
		}
	}
	return nil
}

// routes registers the API. Method+path patterns come from Go 1.22's
// ServeMux, so routing is declarative and versioned under /api/v1.
func (s *Server) routes() {
	s.mux = http.NewServeMux()
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.Handle("GET /api/v1/pools", s.policy.Require(auth.VerbListPools)(s.handleListPools))
	s.mux.Handle("GET /api/v1/audit", s.policy.Require(auth.VerbReadAudit)(s.handleAudit))
	s.mux.HandleFunc("GET /api/v1/pools/{pool}/dirs", s.handleDir)
	s.mux.HandleFunc("GET /api/v1/pools/{pool}/dirs/{path...}", s.handleDir)
	s.mux.HandleFunc("GET /api/v1/pools/{pool}/files/by-path/{path...}", s.handleFileByPath)
	s.mux.HandleFunc("GET /api/v1/files/{uuid}", s.handleFileByUUID)
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	s.writeJSON(w, http.StatusOK, map[string]string{
		"status": "ok",
		"pools":  fmt.Sprintf("%d", len(s.views)),
	})
}

type poolInfo struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	MountIDs []string `json:"mount_ids"`
}

func (s *Server) handleListPools(w http.ResponseWriter, _ *http.Request) {
	out := make([]poolInfo, 0, len(s.views))
	for id, v := range s.views {
		out = append(out, poolInfo{ID: id, Name: v.Pool.Name, MountIDs: v.Pool.MountIDs})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	s.writeJSON(w, http.StatusOK, out)
}

// authorize performs the pool-scoped RBAC check for a pool route and
// returns the pool's view.
func (s *Server) authorize(w http.ResponseWriter, r *http.Request, verb auth.Verb, pool string) (*View, bool) {
	view, ok := s.views[pool]
	if !ok {
		http.Error(w, "unknown pool", http.StatusNotFound)
		return nil, false
	}
	if _, err := s.policy.Authorize(auth.TokenFromRequest(r), verb, pool); err != nil {
		s.writeAuthError(w, err)
		return nil, false
	}
	return view, true
}

type dirItem struct {
	Name     string    `json:"name"`
	IsDir    bool      `json:"is_dir"`
	Size     int64     `json:"size"`
	ModTime  time.Time `json:"mod_time"`
	Conflict bool      `json:"conflict"`
}

func (s *Server) handleDir(w http.ResponseWriter, r *http.Request) {
	pool := r.PathValue("pool")
	view, ok := s.authorize(w, r, auth.VerbListDir, pool)
	if !ok {
		return
	}
	name := r.PathValue("path")
	if name == "" {
		name = "."
	}
	entries, err := fs.ReadDir(view.FS, name)
	if err != nil {
		s.writeFSError(w, name, err)
		return
	}
	out := make([]dirItem, 0, len(entries))
	for _, e := range entries {
		info, ierr := e.Info()
		if ierr != nil {
			http.Error(w, ierr.Error(), http.StatusInternalServerError)
			return
		}
		item := dirItem{Name: e.Name(), IsDir: e.IsDir(), Size: info.Size(), ModTime: info.ModTime()}
		child := e.Name()
		if name != "." {
			child = name + "/" + e.Name()
		}
		if ce, cerr := view.FS.Entry(child); cerr == nil {
			item.Conflict = ce.Conflict
		}
		out = append(out, item)
	}
	s.writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleFileByPath(w http.ResponseWriter, r *http.Request) {
	pool := r.PathValue("pool")
	view, ok := s.authorize(w, r, auth.VerbReadFile, pool)
	if !ok {
		return
	}
	name := r.PathValue("path")
	if name == "" {
		http.Error(w, "path required", http.StatusBadRequest)
		return
	}
	etag := ""
	if info, err := view.FS.Entry(name); err == nil && !info.IsDir {
		etag = info.SHA256
	}
	rc, fi, err := view.FS.OpenReader(name)
	if err != nil {
		s.writeFSError(w, name, err)
		return
	}
	serveStream(w, r, rc, fi, etag)
}

// validUUID is a 32-hex catalog identifier (128-bit, util.StableID).
func validUUID(u string) bool {
	if len(u) != 32 {
		return false
	}
	for _, c := range u {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func (s *Server) handleFileByUUID(w http.ResponseWriter, r *http.Request) {
	uuid := r.PathValue("uuid")
	if !validUUID(uuid) {
		http.Error(w, "invalid file id", http.StatusBadRequest)
		return
	}
	rows, err := s.catalog.get(s.store)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var row *ledger.FileRow
	for _, cand := range rows {
		if cand.UUID == uuid {
			row = cand
			break
		}
	}
	if row == nil {
		http.Error(w, "unknown file id", http.StatusNotFound)
		return
	}
	poolID, ok := s.poolOfMount[row.MountID]
	if !ok {
		http.Error(w, "mount is not part of any pool", http.StatusConflict)
		return
	}
	view, ok := s.authorize(w, r, auth.VerbReadFile, poolID)
	if !ok {
		return
	}
	// Exact physical copy: served through the source-tagged namespace so
	// the bytes are guaranteed to come from the cataloged mount.
	name := vfs.SrcNamespace + "/" + row.MountID + "/" + row.RelPath
	etag := ""
	if info, err := view.FS.Entry(row.RelPath); err == nil && info.SHA256 != "" &&
		info.CanonicalMount == row.MountID {
		// Only serve an ETag when this copy is the canonical one, so the
		// digest is guaranteed to match the bytes on the wire.
		etag = info.SHA256
	}
	rc, fi, err := view.FS.OpenReader(name)
	if err != nil {
		s.writeFSError(w, name, err)
		return
	}
	serveStream(w, r, rc, fi, etag)
}

type auditItem struct {
	TS       time.Time `json:"ts"`
	Event    string    `json:"event"`
	PoolID   string    `json:"pool_id,omitempty"`
	MountID  string    `json:"mount_id,omitempty"`
	RelPath  string    `json:"rel_path,omitempty"`
	Expected string    `json:"expected_sha256,omitempty"`
	Actual   string    `json:"actual_sha256,omitempty"`
	Detail   string    `json:"detail,omitempty"`
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	limit := 200
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			http.Error(w, "limit must be a positive integer", http.StatusBadRequest)
			return
		}
		limit = n
	}
	entries, err := s.store.TailAudit(limit)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	out := make([]auditItem, 0, len(entries))
	for _, e := range entries {
		out = append(out, auditItem{
			TS: e.TS, Event: string(e.Event), PoolID: e.PoolID, MountID: e.MountID,
			RelPath: e.RelPath, Expected: e.Expected, Actual: e.Actual, Detail: e.Detail,
		})
	}
	s.writeJSON(w, http.StatusOK, out)
}

func (s *Server) writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		s.log.Printf("httpapi: encode response: %v", err)
	}
}

func (s *Server) writeAuthError(w http.ResponseWriter, err error) {
	http.Error(w, err.Error(), auth.StatusFor(err))
}

// writeFSError maps VFS errors to HTTP status codes.
func (s *Server) writeFSError(w http.ResponseWriter, name string, err error) {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		http.Error(w, "not found: "+name, http.StatusNotFound)
	case errors.Is(err, fs.ErrInvalid), errors.Is(err, fs.ErrPermission):
		http.Error(w, "invalid path: "+name, http.StatusBadRequest)
	case errors.Is(err, vfs.ErrNotReady):
		http.Error(w, "index not ready", http.StatusServiceUnavailable)
	default:
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}
