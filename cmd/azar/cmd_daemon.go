package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"sync"
	"time"

	"github.com/Stellize/AZZR/azar/pkg/httpapi"
	"github.com/Stellize/AZZR/azar/pkg/scheduler"
)

// cmdDaemon runs the headless service: scheduled verification, periodic
// catalog rescans, and (optionally) the HTTP delivery layer. All long
// loops are context-bounded and exit on SIGINT/SIGTERM.
func cmdDaemon(args []string) error {
	f := flag.NewFlagSet("daemon", flag.ContinueOnError)
	home := homeFlag(f)
	listen := f.String("listen", "127.0.0.1:8080", "HTTP listen address (empty disables HTTP)")
	every := f.Duration("every", 6*time.Hour, "verification interval")
	rescanEvery := f.Duration("rescan", 24*time.Hour, "catalog rescan interval")
	workers := f.Int("workers", 3, "concurrent read workers")
	if err := f.Parse(args); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	store, err := openStore(*home)
	if err != nil {
		return err
	}
	policy, err := loadOrCreatePolicy(*home)
	if err != nil {
		return err
	}

	var views *httpapi.Server
	if *listen != "" {
		if len(policy.List()) == 0 {
			return fmt.Errorf("no tokens configured (azar token add --role viewer)")
		}
		views, err = httpapi.NewServer(ctx, httpapi.Config{Store: store, Policy: policy})
		if err != nil {
			return err
		}
	}
	log := newLogger()
	verifyTask := scheduler.Task{
		Name: "verify", Every: *every, RunTimeout: *every, Log: log,
		Run: func(ctx context.Context) error {
			report, _, _, verr := runVerify(ctx, store, "default", verifyParams{
				workers: *workers, campaignID: "daemon",
			})
			if verr != nil {
				return verr
			}
			if report.Corrupted > 0 || report.Missing > 0 {
				log.Printf("daemon: verify: violations found (corrupted=%d missing=%d)",
					report.Corrupted, report.Missing)
			}
			return nil
		},
	}
	rescanTask := scheduler.Task{
		Name: "rescan", Every: *rescanEvery, RunTimeout: 2 * time.Hour, Log: log,
		Run: func(ctx context.Context) error {
			if err := runScan(ctx, store, nil, 0); err != nil {
				return err
			}
			if views != nil {
				return views.Refresh(ctx)
			}
			return nil
		},
	}

	var wg sync.WaitGroup
	var httpSrv *http.Server
	if views != nil {
		httpSrv = &http.Server{
			Handler:           views,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       2 * time.Minute,
		}
		ln, lerr := net.Listen("tcp", *listen)
		if lerr != nil {
			return fmt.Errorf("listen %s: %w", *listen, lerr)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if serr := httpSrv.Serve(ln); serr != nil && !errors.Is(serr, http.ErrServerClosed) {
				log.Printf("daemon: http server: %v", serr)
			}
		}()
	}
	runTask := func(t scheduler.Task) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := t.Run(ctx); err != nil &&
				!errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
				log.Printf("daemon: task %s stopped: %v", t.Name, err)
			}
		}()
	}
	runTask(verifyTask)
	runTask(rescanTask)

	log.Printf("daemon: started (verify every %s, rescan every %s, http=%s)",
		*every, *rescanEvery, *listen)
	<-ctx.Done()
	log.Printf("daemon: shutting down")
	if httpSrv != nil {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if serr := httpSrv.Shutdown(shutdownCtx); serr != nil {
			log.Printf("daemon: http shutdown: %v", serr)
		}
	}
	wg.Wait()
	return nil
}
