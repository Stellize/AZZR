package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Stellize/AZZR/azar/pkg/auth"
	"github.com/Stellize/AZZR/azar/pkg/ledger"
	"github.com/Stellize/AZZR/azar/pkg/storage"
)

const testBody = "hello-range-0123456789"

func newTestServer(t *testing.T, rawToken string) *httptest.Server {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte(testBody), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "sub", "b.txt"), []byte("beta"), 0o644); err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	store, err := ledger.Open(home)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveMounts([]*storage.Mount{{ID: "m1", Root: root, Priority: 1}}); err != nil {
		t.Fatal(err)
	}
	// Golden row for a.txt so the server can serve a SHA-256 ETag.
	sum := sha256.Sum256([]byte(testBody))
	h := hex.EncodeToString(sum[:])
	if err := store.SaveGolden("default", []ledger.GoldenRow{{
		PoolID: "default", RelPath: "a.txt", SHA256: h,
		CampaignID: "test", CapturedAt: time.Now().UTC(),
	}}); err != nil {
		t.Fatal(err)
	}
	policy := auth.NewPolicy()
	if err := policy.AddToken(rawToken, auth.RoleViewer, nil, "test"); err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(context.Background(), Config{
		Store: store, Policy: policy, BuildTimeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	return ts
}

func doReq(t *testing.T, ts *httptest.Server, token, target string, headers map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, ts.URL+target, nil)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func TestAPIAuthAndListing(t *testing.T) {
	const tok = "test-token-12345678901234"
	ts := newTestServer(t, tok)
	if r := doReq(t, ts, "", "/api/v1/pools"); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no token: %d", r.StatusCode)
	}
	if r := doReq(t, ts, "bad-token-0000000000000", "/api/v1/pools"); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad token: %d", r.StatusCode)
	}
	if r := doReq(t, ts, tok, "/api/v1/pools"); r.StatusCode != http.StatusOK {
		t.Fatalf("pools: %d", r.StatusCode)
	}
	if r := doReq(t, ts, tok, "/api/v1/pools/default/dirs"); r.StatusCode != http.StatusOK {
		t.Fatalf("dirs: %d", r.StatusCode)
	}
	// viewer role may not read the audit trail
	if r := doReq(t, ts, tok, "/api/v1/audit"); r.StatusCode != http.StatusForbidden {
		t.Fatalf("audit as viewer: %d", r.StatusCode)
	}
	if r := doReq(t, ts, tok, "/healthz"); r.StatusCode != http.StatusOK {
		t.Fatalf("healthz: %d", r.StatusCode)
	}
}

func TestAPIRangeAndETag(t *testing.T) {
	const tok = "test-token-12345678901234"
	ts := newTestServer(t, tok)
	target := "/api/v1/pools/default/files/by-path/a.txt"

	r := doReq(t, ts, tok, target, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("file: %d", r.StatusCode)
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != testBody {
		t.Fatalf("body = %q", body)
	}
	etag := r.Header.Get("ETag")
	if etag == "" {
		t.Fatal("expected ETag")
	}

	// Range request: bytes 6..10 of testBody is "range".
	r = doReq(t, ts, tok, target, map[string]string{"Range": "bytes=6-10"})
	if r.StatusCode != http.StatusPartialContent {
		t.Fatalf("range status = %d", r.StatusCode)
	}
	rb, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(rb) != "range" {
		t.Fatalf("range body = %q", rb)
	}

	// ETag caching: If-None-Match must yield 304.
	r = doReq(t, ts, tok, target, map[string]string{"If-None-Match": etag})
	if r.StatusCode != http.StatusNotModified {
		t.Fatalf("304 expected, got %d", r.StatusCode)
	}
}

func TestAPIByUUID(t *testing.T) {
	const tok = "test-token-12345678901234"
	ts := newTestServer(t, tok)
	if r := doReq(t, ts, tok, "/api/v1/files/notahexid", nil); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad uuid: %d", r.StatusCode)
	}
}

func TestAPITraversalBlocked(t *testing.T) {
	const tok = "test-token-12345678901234"
	ts := newTestServer(t, tok)
	targets := []string{
		"/api/v1/pools/default/files/by-path/..%2F..%2Fetc%2Fpasswd",
		"/api/v1/pools/default/files/by-path/%2e%2e%2f%2e%2e%2fetc%2fpasswd",
		"/api/v1/pools/default/files/by-path/../../etc/passwd",
	}
	for _, target := range targets {
		r := doReq(t, ts, tok, target, nil)
		if r.StatusCode != http.StatusBadRequest && r.StatusCode != http.StatusNotFound {
			t.Fatalf("traversal %s: status %d (body: %s)", target, r.StatusCode, readBody(t, r))
		}
	}
}

func readBody(t *testing.T, r *http.Response) string {
	t.Helper()
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return ""
	}
	return string(b)
}
