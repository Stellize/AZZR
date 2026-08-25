// Package integrity implements AZAR's scheduled, throttled SHA-256
// verification engine: bounded worker pool, pooled read buffers,
// checkpoint/resume state, golden-master comparison and the audit trail
// interface into the ledger.
package integrity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
)

// DefaultBufferBytes is the pooled read-buffer size on the hot hashing
// path (safety rule 3: controlled allocation — fixed-size chunks recycled
// through sync.Pool, no per-file heap churn).
const DefaultBufferBytes = 32 * 1024

// BufferPool recycles fixed-size read buffers across hash operations.
type BufferPool struct {
	pool sync.Pool
	size int
}

// NewBufferPool creates a pool of buffers of the given size; size <= 0
// selects DefaultBufferBytes.
func NewBufferPool(size int) *BufferPool {
	if size <= 0 {
		size = DefaultBufferBytes
	}
	p := &BufferPool{size: size}
	p.pool.New = func() any {
		return make([]byte, size)
	}
	return p
}

// Get checks a buffer out of the pool.
func (p *BufferPool) Get() []byte { return p.pool.Get().([]byte) }

// Put returns a buffer to the pool.
func (p *BufferPool) Put(b []byte) { p.pool.Put(b) }

// HashFile computes the SHA-256 of the file at path using a pooled buffer.
// The read loop checks ctx before every chunk, so cancellation is honored
// within one buffer of latency (safety rule 2: bounded execution).
// Returns the lowercase hex digest and the number of bytes hashed.
func HashFile(ctx context.Context, buf *BufferPool, path string) (string, int64, error) {
	if buf == nil {
		return "", 0, errors.New("integrity: nil buffer pool")
	}
	if path == "" {
		return "", 0, errors.New("integrity: empty path")
	}
	f, err := os.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		return "", 0, fmt.Errorf("integrity: open %s: %w", path, err)
	}
	defer f.Close()

	b := buf.Get()
	defer buf.Put(b)
	h := sha256.New()
	var total int64
	for {
		if cerr := ctx.Err(); cerr != nil {
			return "", 0, cerr
		}
		n, rerr := f.Read(b)
		if n > 0 {
			h.Write(b[:n]) // hash.Write never errors
			total += int64(n)
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return "", 0, fmt.Errorf("integrity: read %s: %w", path, rerr)
		}
	}
	return hex.EncodeToString(h.Sum(nil)), total, nil
}
