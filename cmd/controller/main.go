package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ai-builder/controller/internal/app"
	"github.com/ai-builder/controller/internal/buildinfo"
)

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "--version" || os.Args[1] == "-v") {
		fmt.Printf("ai-builder-controller %s (channel=%s commit=%s built=%s)\n",
			buildinfo.BuildVersion, buildinfo.BuildChannel, buildinfo.BuildCommit, buildinfo.BuildTime)
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil {
		slog.Error("controller stopped", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	certFile, keyFile := os.Getenv("AI_BUILDER_TLS_CERT_FILE"), os.Getenv("AI_BUILDER_TLS_KEY_FILE")
	if err := validateTLSFiles(certFile, keyFile); err != nil {
		return err
	}
	config, err := app.ConfigureEnvironment()
	if err != nil {
		return err
	}
	platform, err := app.New(ctx, config)
	if err != nil {
		return err
	}
	defer platform.Close()
	address := os.Getenv("AI_BUILDER_HTTP_ADDR")
	if address == "" {
		address = "127.0.0.1:24000"
	}
	server := &http.Server{Addr: address, Handler: platform, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
	failures := make(chan error, 1)
	go func() {
		slog.Info("starting agent platform controller", "address", address, "version", buildinfo.BuildVersion, "channel", buildinfo.BuildChannel)
		if certFile != "" {
			failures <- server.ListenAndServeTLS(certFile, keyFile)
		} else {
			failures <- server.ListenAndServe()
		}
	}()
	var fatalErr error
	select {
	case err := <-failures:
		if !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("serve HTTP: %w", err)
		}
	case err := <-platform.Fatal():
		slog.Error("controller fatal condition; initiating fail-fast graceful shutdown", "error", err)
		fatalErr = err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := server.Shutdown(shutdown); err != nil {
		return fmt.Errorf("shutdown HTTP: %w", err)
	}
	return fatalErr
}

func validateTLSFiles(certFile, keyFile string) error {
	if (certFile == "") != (keyFile == "") {
		return errors.New("AI_BUILDER_TLS_CERT_FILE and AI_BUILDER_TLS_KEY_FILE must be provided together")
	}
	if certFile != "" {
		if _, err := tls.LoadX509KeyPair(certFile, keyFile); err != nil {
			return errors.New("Controller TLS certificate/key pair could not be loaded")
		}
	}
	return nil
}
