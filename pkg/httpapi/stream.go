package httpapi

import (
	"io"
	"io/fs"
	"net/http"
	"strings"
)

// serveStream delivers a file with full HTTP Range support (via
// http.ServeContent: 206/416, If-Range, Content-Range) plus SHA-256 ETag
// caching. The reader is structurally read-only: io.ReadSeekCloser has no
// Write method, so delivery code cannot mutate archive bytes.
func serveStream(w http.ResponseWriter, r *http.Request, rc io.ReadSeekCloser, fi fs.FileInfo, etag string) {
	defer rc.Close()
	if etag != "" {
		w.Header().Set("ETag", `"`+etag+`"`)
		if ifNone := r.Header.Get("If-None-Match"); ifNone != "" && etagMatches(ifNone, etag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	http.ServeContent(w, r, fi.Name(), fi.ModTime(), rc)
}

// etagMatches implements the If-None-Match comparison (RFC 9110 subset:
// strong etags, comma lists, optional W/ prefix, "*").
func etagMatches(ifNone, etag string) bool {
	if ifNone == "*" {
		return true
	}
	for _, part := range strings.Split(ifNone, ",") {
		cand := strings.TrimSpace(part)
		cand = strings.TrimPrefix(cand, "W/")
		cand = strings.Trim(cand, `"`)
		if cand == etag {
			return true
		}
	}
	return false
}
