package scheduler

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestTaskRunsAndStops(t *testing.T) {
	count := 0
	task := &Task{
		Name:  "t",
		Every: 20 * time.Millisecond,
		Run: func(ctx context.Context) error {
			count++
			return nil
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		task.Run(ctx)
		close(done)
	}()
	time.Sleep(150 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("task did not stop")
	}
	if count < 3 {
		t.Fatalf("count = %d, want >= 3", count)
	}
}

func TestTaskRunFailureDoesNotStopLoop(t *testing.T) {
	failures := 0
	task := &Task{
		Name:  "f",
		Every: 10 * time.Millisecond,
		Run: func(ctx context.Context) error {
			failures++
			return errors.New("boom")
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		task.Run(ctx)
		close(done)
	}()
	time.Sleep(100 * time.Millisecond)
	cancel()
	<-done
	if failures < 3 {
		t.Fatalf("failures = %d, want >= 3 (loop must survive run errors)", failures)
	}
}

func TestTaskValidation(t *testing.T) {
	ctx := context.Background()
	if err := (&Task{Run: func(context.Context) error { return nil }}).Run(ctx); err == nil {
		t.Fatal("zero interval must fail")
	}
	if err := (&Task{Every: time.Second}).Run(ctx); err == nil {
		t.Fatal("nil Run must fail")
	}
}
