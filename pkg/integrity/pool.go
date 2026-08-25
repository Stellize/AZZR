package integrity

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// Job is one unit of verification work. Index identifies the job's slot in
// the deterministic campaign ordering, which is what makes checkpoint
// state meaningful under out-of-order completion.
type Job struct {
	Index    int
	UUID     string
	MountID  string
	RelPath  string
	Physical string
	Size     int64
}

// Result is the outcome of one Job.
type Result struct {
	Job
	SHA256  string
	Bytes   int64
	Elapsed time.Duration
	Err     error
}

// Pool is a fixed-size worker pool with a bounded job queue. It provides
// the I/O throttling the spec requires (2–4 concurrent readers by
// default) plus context-driven cancellation and a clean drain.
//
// Usage contract:
//  1. Start(ctx, work) once.
//  2. Submit jobs from the producer (at most one producer).
//  3. Consume Results() from a single consumer until the channel closes.
//  4. Call Done() exactly once after the producer stops.
type Pool struct {
	workers     int
	jobs        chan Job
	results     chan Result
	stop        chan struct{}
	closeJobs   sync.Once
	closeResult sync.Once
	wg          sync.WaitGroup
}

// NewPool creates an unstarted pool. workers <= 0 defaults to 1;
// queue <= 0 defaults to workers*16 (always bounded — safety rule 2).
func NewPool(workers, queue int) *Pool {
	if workers <= 0 {
		workers = 1
	}
	if queue <= 0 {
		queue = workers * 16
	}
	return &Pool{
		workers: workers,
		jobs:    make(chan Job, queue),
		results: make(chan Result, queue),
		stop:    make(chan struct{}),
	}
}

// Results returns the single-consumer result channel. It is closed after
// Done returns.
func (p *Pool) Results() <-chan Result { return p.results }

// Start launches the workers. On ctx cancellation (or Done) the job queue
// is closed and workers finish their in-flight job — one file hash at a
// time — so no partial hash is ever published.
func (p *Pool) Start(baseCtx context.Context, work func(ctx context.Context, j Job) Result) {
	go func() {
		select {
		case <-baseCtx.Done():
		case <-p.stop:
		}
		p.stopFeeding()
	}()
	for i := 0; i < p.workers; i++ {
		p.wg.Add(1)
		go p.worker(baseCtx, work)
	}
}

// Submit queues a job. It blocks only while the bounded queue is full and
// yields immediately to ctx cancellation (safety rule 2).
func (p *Pool) Submit(ctx context.Context, j Job) error {
	select {
	case p.jobs <- j:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("integrity: submit: %w", ctx.Err())
	}
}

func (p *Pool) stopFeeding() {
	p.closeJobs.Do(func() { close(p.jobs) })
}

// Done stops the producer side, waits for all workers to drain, then
// closes the results channel. Call exactly once per pool.
func (p *Pool) Done() {
	close(p.stop)
	p.stopFeeding()
	p.wg.Wait()
	p.closeResult.Do(func() { close(p.results) })
}

func (p *Pool) worker(baseCtx context.Context, work func(ctx context.Context, j Job) Result) {
	defer p.wg.Done()
	for j := range p.jobs {
		p.results <- work(baseCtx, j)
	}
}
