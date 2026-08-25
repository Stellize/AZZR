// Package scheduler runs periodic campaigns on a bounded interval: each
// run gets its own deadline, runs never overlap, and the loop exits
// promptly on context cancellation (safety rule 2).
package scheduler

import (
	"context"
	"errors"
	"io"
	"log"
	"time"
)

// Task describes one periodic job.
type Task struct {
	Name       string
	Every      time.Duration
	RunTimeout time.Duration                   // per-run deadline; 0 = inherit caller ctx only
	Run        func(ctx context.Context) error
	Log        *log.Logger
}

// Run executes the task immediately, then on every tick, until ctx is
// cancelled. It blocks; call it from a dedicated goroutine. It returns the
// context error when cancelled.
func (t *Task) Run(ctx context.Context) error {
	if ctx == nil {
		return errors.New("scheduler: nil context")
	}
	if t.Every <= 0 {
		return errors.New("scheduler: non-positive interval")
	}
	if t.Run == nil {
		return errors.New("scheduler: nil run function")
	}
	if t.Log == nil {
		t.Log = log.New(io.Discard, "", 0)
	}
	for {
		runCtx := ctx
		cancel := func() {}
		if t.RunTimeout > 0 {
			var c context.CancelFunc
			runCtx, c = context.WithTimeout(ctx, t.RunTimeout)
			cancel = c
		}
		start := time.Now()
		err := t.Run(runCtx)
		cancel()
		if err != nil {
			t.Log.Printf("scheduler: %s: run failed after %s: %v",
				t.Name, time.Since(start).Round(time.Millisecond), err)
		} else {
			t.Log.Printf("scheduler: %s: ok in %s", t.Name, time.Since(start).Round(time.Millisecond))
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		timer := time.NewTimer(t.Every)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}
