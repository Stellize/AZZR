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
	"time"

	"github.com/Stellize/AZZR/azar/pkg/httpapi"
)

func cmdServe(args []string) error {
	f := flag.NewFlagSet("serve", flag.ContinueOnError)
	home := homeFlag(f)
	listen := f.String("listen", "127.0.0.1:8080", "listen address")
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
	if len(policy.List()) == 0 {
		return fmt.Errorf("no tokens configured (azar token add --role viewer)")
	}
	srv, err := httpapi.NewServer(ctx, httpapi.Config{Store: store, Policy: policy})
	if err != nil {
		return err
	}
	httpSrv := &http.Server{
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return fmt.Errorf("listen %s: %w", *listen, err)
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- httpSrv.Serve(ln)
	}()
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if serr := httpSrv.Shutdown(shutdownCtx); serr != nil {
			return fmt.Errorf("graceful shutdown: %w", serr)
		}
		return nil
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("serve: %w", err)
		}
		return nil
	}
}
