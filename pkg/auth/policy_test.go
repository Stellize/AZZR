package auth

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mustRequest(t *testing.T) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "http://example.invalid/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer tok1234567890123")
	return req
}

func TestPolicyAuthorize(t *testing.T) {
	p := NewPolicy()
	raw, err := GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.AddToken(raw, RoleViewer, nil, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Authorize("", VerbReadFile, ""); err != ErrNoToken {
		t.Fatalf("empty token: %v", err)
	}
	if _, err := p.Authorize("wrong-token-12345678901234", VerbReadFile, ""); err != ErrUnknownToken {
		t.Fatalf("unknown: %v", err)
	}
	if _, err := p.Authorize(raw, VerbReadFile, ""); err != nil {
		t.Fatalf("viewer file read: %v", err)
	}
	if _, err := p.Authorize(raw, VerbReadDir, ""); err != nil {
		t.Fatalf("viewer dir list: %v", err)
	}
	if _, err := p.Authorize(raw, VerbReadAudit, ""); err != ErrForbidden {
		t.Fatalf("viewer audit: %v", err)
	}
}

func TestPolicyPoolScope(t *testing.T) {
	p := NewPolicy()
	raw, err := GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.AddToken(raw, RoleViewer, []string{"p1"}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Authorize(raw, VerbReadFile, "p1"); err != nil {
		t.Fatalf("scoped pool: %v", err)
	}
	if _, err := p.Authorize(raw, VerbReadFile, "p2"); err != ErrPoolDenied {
		t.Fatalf("other pool: %v", err)
	}
}

func TestPolicyAdminAndAuditor(t *testing.T) {
	p := NewPolicy()
	auditor, err := GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	admin, err := GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.AddToken(auditor, RoleAuditor, nil, ""); err != nil {
		t.Fatal(err)
	}
	if err := p.AddToken(admin, RoleAdmin, nil, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Authorize(auditor, VerbReadAudit, ""); err != nil {
		t.Fatalf("auditor audit: %v", err)
	}
	if _, err := p.Authorize(admin, VerbReadAudit, ""); err != nil {
		t.Fatalf("admin audit: %v", err)
	}
}

func TestPolicyRoundTrip(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, "tokens.csv")
	p := NewPolicy()
	raw, err := GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.AddToken(raw, RoleAuditor, []string{"p1", "p2"}, "ci"); err != nil {
		t.Fatal(err)
	}
	if err := SavePolicy(path, p); err != nil {
		t.Fatal(err)
	}
	// Only the digest may rest on disk — never the raw secret.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), raw) {
		t.Fatal("raw token must not be stored")
	}
	loaded, err := LoadPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := loaded.Authorize(raw, VerbReadAudit, "p2"); err != nil {
		t.Fatalf("loaded policy: %v", err)
	}
}

func TestTokenFromRequest(t *testing.T) {
	req := mustRequest(t)
	if got := TokenFromRequest(req); got != "tok1234567890123" {
		t.Fatalf("bearer = %q", got)
	}
	req.Header.Del("Authorization")
	req.Header.Set("X-Azar-Token", "tok9999999999999")
	if got := TokenFromRequest(req); got != "tok9999999999999" {
		t.Fatalf("header = %q", got)
	}
}
