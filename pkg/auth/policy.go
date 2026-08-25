// Package auth implements AZAR's role-based access control: a static
// token -> role -> pool-scope policy. Token material is stored only as a
// SHA-256 digest, so plaintext secrets never rest on disk.
package auth

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Role is a coarse-grained permission class.
type Role string

const (
	RoleViewer  Role = "viewer"  // read files and directory listings
	RoleAuditor Role = "auditor" // viewer + audit trail
	RoleAdmin   Role = "admin"   // everything
)

// Verb names one checkable action.
type Verb string

const (
	VerbListPools Verb = "pools:list"
	VerbReadFile  Verb = "file:read"
	VerbListDir   Verb = "dir:list"
	VerbReadAudit Verb = "audit:read"
)

// Errors from Authorize; matched with errors.Is.
var (
	ErrNoToken      = errors.New("auth: no token presented")
	ErrUnknownToken = errors.New("auth: unknown token")
	ErrForbidden    = errors.New("auth: role lacks permission")
	ErrPoolDenied   = errors.New("auth: token not scoped to pool")
)

// Token is one policy row.
type Token struct {
	Digest string   // SHA-256 hex of the raw token
	Role   Role
	Pools  []string // empty = all pools
	Note   string
}

// Policy is an immutable-after-load, concurrent-safe token table.
type Policy struct {
	byDigest map[string]Token
}

var roleVerbs = map[Role]map[Verb]struct{}{
	RoleViewer:  {VerbListPools: {}, VerbReadFile: {}, VerbListDir: {}},
	RoleAuditor: {VerbListPools: {}, VerbReadFile: {}, VerbListDir: {}, VerbReadAudit: {}},
	RoleAdmin:   {VerbListPools: {}, VerbReadFile: {}, VerbListDir: {}, VerbReadAudit: {}},
}

// NewPolicy creates an empty policy.
func NewPolicy() *Policy {
	return &Policy{byDigest: make(map[string]Token)}
}

// AddToken registers a raw token under a role and optional pool scope.
func (p *Policy) AddToken(raw string, role Role, pools []string, note string) error {
	if len(raw) < 16 {
		return errors.New("auth: token must be at least 16 bytes")
	}
	if _, ok := roleVerbs[role]; !ok {
		return fmt.Errorf("auth: unknown role %q", role)
	}
	t := Token{Digest: Digest(raw), Role: role, Note: note}
	t.Pools = append([]string(nil), pools...)
	p.byDigest[t.Digest] = t
	return nil
}

// List returns all tokens sorted by role then digest (stable output).
func (p *Policy) List() []Token {
	out := make([]Token, 0, len(p.byDigest))
	for _, t := range p.byDigest {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Role != out[j].Role {
			return out[i].Role < out[j].Role
		}
		return out[i].Digest < out[j].Digest
	})
	return out
}

// Digest returns the SHA-256 hex of a raw token.
func Digest(raw string) string {
	h := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(h[:])
}

// GenerateToken returns a cryptographically random 32-byte token rendered
// as 64 hex characters.
func GenerateToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("auth: rand: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// Authorize checks token + verb + pool (pool "" means pool-independent
// verbs). It is safe for concurrent use.
func (p *Policy) Authorize(raw string, verb Verb, pool string) (Role, error) {
	if raw == "" {
		return "", ErrNoToken
	}
	t, ok := p.byDigest[Digest(raw)]
	if !ok {
		return "", ErrUnknownToken
	}
	if _, allowed := roleVerbs[t.Role][verb]; !allowed {
		return "", ErrForbidden
	}
	if pool != "" && len(t.Pools) > 0 {
		for _, id := range t.Pools {
			if id == pool {
				return t.Role, nil
			}
		}
		return "", ErrPoolDenied
	}
	return t.Role, nil
}

var policyHeader = []string{"token_sha256", "role", "pools", "note"}

// SavePolicy writes the policy table (digests only) atomically.
func SavePolicy(path string, p *Policy) error {
	rows := make([][]string, 0, len(p.byDigest))
	for _, t := range p.List() {
		rows = append(rows, []string{t.Digest, string(t.Role), strings.Join(t.Pools, ";"), t.Note})
	}
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err := w.Write(policyHeader); err != nil {
		return fmt.Errorf("auth: write header: %w", err)
	}
	for _, row := range rows {
		if err := w.Write(row); err != nil {
			return fmt.Errorf("auth: write row: %w", err)
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return fmt.Errorf("auth: flush csv: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".azar-tok-*")
	if err != nil {
		return fmt.Errorf("auth: create temp: %w", err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(buf.Bytes()); err != nil {
		if cerr := tmp.Close(); cerr != nil {
			return fmt.Errorf("auth: write temp: %w (close: %v)", err, cerr)
		}
		return fmt.Errorf("auth: write temp: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		if cerr := tmp.Close(); cerr != nil {
			return fmt.Errorf("auth: sync temp: %w (close: %v)", err, cerr)
		}
		return fmt.Errorf("auth: sync temp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("auth: close temp: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("auth: rename temp: %w", err)
	}
	return nil
}

// LoadPolicy reads a policy CSV (token_sha256,role,pools,note).
func LoadPolicy(path string) (*Policy, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("auth: open %s: %w", path, err)
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.FieldsPerRecord = -1
	p := NewPolicy()
	first := true
	for {
		rec, rerr := r.Read()
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return nil, fmt.Errorf("auth: parse %s: %w", path, rerr)
		}
		if first {
			first = false
			if samePolicyHeader(rec) {
				continue
			}
		}
		if len(rec) != 4 {
			return nil, fmt.Errorf("auth: %s: expected 4 fields, got %d", path, len(rec))
		}
		if !validDigest(rec[0]) {
			return nil, fmt.Errorf("auth: %s: malformed token digest", path)
		}
		var pools []string
		if rec[2] != "" {
			pools = strings.Split(rec[2], ";")
		}
		t := Token{Digest: rec[0], Role: Role(rec[1]), Pools: pools, Note: rec[3]}
		if _, ok := roleVerbs[t.Role]; !ok {
			return nil, fmt.Errorf("auth: %s: unknown role %q", path, rec[1])
		}
		p.byDigest[t.Digest] = t
	}
	return p, nil
}

func validDigest(d string) bool {
	if len(d) != 64 {
		return false
	}
	_, err := hex.DecodeString(d)
	return err == nil
}

func samePolicyHeader(rec []string) bool {
	if len(rec) != len(policyHeader) {
		return false
	}
	for i := range rec {
		if rec[i] != policyHeader[i] {
			return false
		}
	}
	return true
}
