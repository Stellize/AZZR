package integrity

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestPoolThroughputAndBounds(t *testing.T) {
	const n = 200
	p := NewPool(4, 32)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var (
		mu      sync.Mutex
		cur, mx int
		worked  int
	)
	p.Start(ctx, func(ctx context.Context, j Job) Result {
		mu.Lock()
		cur++
		if cur > mx {
			mx = cur
		}
		mu.Unlock()
		time.Sleep(time.Millisecond)
		mu.Lock()
		cur--
		worked++
		mu.Unlock()
		return Result{Job: j, SHA256: "x"}
	})
	doneCh := make(chan struct{})
	go func() {
		for range p.Results() {
		}
		close(doneCh)
	}()
	for i := 0; i < n; i++ {
		if err := p.Submit(ctx, Job{Index: i}); err != nil {
			t.Fatalf("submit %d: %v", i, err)
		}
	}
	p.Done()
	<-doneCh
	if worked != n {
		t.Fatalf("worked = %d, want %d", worked, n)
	}
	mu.Lock()
	if mx > 4 {
		t.Fatalf("concurrency %d exceeded worker bound", mx)
	}
	mu.Unlock()
}

func TestPoolCancelStops(t *testing.T) {
	p := NewPool(2, 4)
	ctx, cancel := context.WithCancel(context.Background())
	p.Start(ctx, func(ctx context.Context, j Job) Result {
		time.Sleep(50 * time.Millisecond)
		return Result{Job: j}
	})
	drainDone := make(chan struct{})
	go func() {
		for range p.Results() {
		}
		close(drainDone)
	}()
	for i := 0; i < 4; i++ {
		if err := p.Submit(ctx, Job{Index: i}); err != nil {
			t.Fatalf("submit: %v", err)
		}
	}
	time.Sleep(10 * time.Millisecond)
	cancel()
	done := make(chan struct{})
	go func() {
		p.Done()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Done did not return after cancel")
	}
	<-drainDone
}

func TestPoolSubmitHonorsCtx(t *testing.T) {
	p := NewPool(1, 1)
	p.Start(context.Background(), func(ctx context.Context, j Job) Result {
		time.Sleep(20 * time.Millisecond)
		return Result{Job: j}
	})
	ctx, cancel := context.WithCancel(context.Background())
	// Fill the single-slot queue and occupy the worker.
	if err := p.Submit(ctx, Job{Index: 0}); err != nil {
		t.Fatal(err)
	}
	if err := p.Submit(ctx, Job{Index: 1}); err != nil {
		t.Fatal(err)
	}
	go cancel()
	if err := p.Submit(ctx, Job{Index: 2}); err == nil {
		t.Fatal("expected submit to bail out on cancelled ctx")
	}
	p.Done()
}
