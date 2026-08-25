// Package util provides small, dependency-free helpers shared across AZAR.
package util

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// StableID derives a deterministic 128-bit identifier (32 hex chars) from
// the given parts joined by "/". Because the identifier is a pure function
// of its inputs, the same logical object always maps to the same ID across
// scans, restarts and hosts — which is what makes checkpoint resumption and
// catalog upserts safe. It is a UUID-class surrogate chosen so the project
// stays on the standard library (no external UUID dependency).
func StableID(parts ...string) string {
	if len(parts) == 0 {
		return ""
	}
	h := sha256.Sum256([]byte(strings.Join(parts, "/")))
	return hex.EncodeToString(h[:16])
}
