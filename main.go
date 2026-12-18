// ovn-port-metrics-exporter collects per-port traffic counters for OVN
// logical router ports (and optionally VM VIF ports) from OpenFlow flow
// statistics on the local integration bridge, enriches them with OVN
// Southbound metadata, and exposes them in Prometheus format.
//
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/janotherson/ovn-port-metrics-exporter/internal/collector"
	"github.com/janotherson/ovn-port-metrics-exporter/internal/config"
	"github.com/janotherson/ovn-port-metrics-exporter/internal/ovsdbclient"
)

// version is stamped at build time via -ldflags "-X main.version=...".
var version = "dev"

func resolvedVersion() string {
	if version != "" && version != "dev" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		if v := bi.Main.Version; v != "" && v != "(devel)" {
			return v
		}
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" && s.Value != "" {
				if len(s.Value) > 12 {
					return "dev-" + s.Value[:12]
				}
				return "dev-" + s.Value
			}
		}
	}
	if version != "" {
		return version
	}
	return "dev"
}

func versionRequested(args []string) bool {
	for _, arg := range args {
		if arg == "--" {
			break
		}
		if arg == "--version" || arg == "-version" ||
			arg == "--version=true" || arg == "-version=true" {
			return true
		}
	}
	return false
}

func newLogger(w io.Writer, level, format string) *slog.Logger {
	if w == nil {
		w = io.Discard
	}
	lvl := slog.LevelInfo
	if strings.EqualFold(strings.TrimSpace(level), "debug") {
		lvl = slog.LevelDebug
	}
	opts := &slog.HandlerOptions{Level: lvl}
	var handler slog.Handler
	if strings.EqualFold(strings.TrimSpace(format), "json") {
		handler = slog.NewJSONHandler(w, opts)
	} else {
		handler = slog.NewTextHandler(w, opts)
	}
	return slog.New(handler)
}

func buildMux(cfg *config.Config, exp *collector.Exporter, logger *slog.Logger) *http.ServeMux {
	if logger == nil {
		logger = newLogger(io.Discard, "info", "text")
	}
	errLog := slog.NewLogLogger(logger.Handler(), slog.LevelError)
	mux := http.NewServeMux()
	// Bound concurrent HTTP metric requests; in-flight scrape sharing inside
	// Exporter ensures overlapping requests share one backend collection cycle.
	sem := make(chan struct{}, 4)
	mux.Handle(cfg.MetricsPath, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != cfg.MetricsPath {
			http.NotFound(w, r)
			return
		}
		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
		default:
			http.Error(w, "too many concurrent scrape requests", http.StatusServiceUnavailable)
			return
		}
		reqReg := prometheus.NewRegistry()
		if err := reqReg.Register(exp.CollectorFor(r.Context())); err != nil {
			errLog.Printf("register collector: %v", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		promhttp.HandlerFor(reqReg, promhttp.HandlerOpts{
			ErrorLog: errLog,
		}).ServeHTTP(w, r)
	}))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		if exp.Ready() {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok\n"))
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("not ready\n"))
	})
	if cfg.MetricsPath != "/" {
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/" {
				http.NotFound(w, r)
				return
			}
			http.Redirect(w, r, cfg.MetricsPath, http.StatusFound)
		})
	}
	return mux
}

func main() {
	bootLog := newLogger(os.Stderr, "info", "text")
	slog.SetDefault(bootLog)

	cfg, err := config.Parse(os.Args[1:])
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		if versionRequested(os.Args[1:]) {
			fmt.Printf("ovn-port-metrics-exporter %s\n", resolvedVersion())
			return
		}
		bootLog.Error("config error", "err", err)
		os.Exit(1)
	}
	if cfg.ShowVersion {
		fmt.Printf("ovn-port-metrics-exporter %s\n", resolvedVersion())
		return
	}

	logger := newLogger(os.Stderr, cfg.LogLevel, cfg.LogFormat)
	slog.SetDefault(logger)

	if cfg.OvnSSLCA != "" || cfg.OvnSSLCert != "" || cfg.OvnSSLKey != "" {
		if _, err := ovsdbclient.LoadTLSConfig(cfg.OvnSSLCA, cfg.OvnSSLCert, cfg.OvnSSLKey); err != nil {
			logger.Error("invalid OVSDB TLS configuration", "err", err)
			os.Exit(1)
		}
	}

	exp := collector.New(cfg, logger)
	mux := buildMux(cfg, exp, logger)

	writeTimeout := 360 * time.Second
	if cfg.ScrapeBudget > 0 {
		writeTimeout = max(60*time.Second, 2*cfg.ScrapeBudget+30*time.Second)
	}

	errLog := slog.NewLogLogger(logger.Handler(), slog.LevelError)
	logger.Info("listening",
		"addr", cfg.WebListen,
		"path", cfg.MetricsPath,
		"bridge", cfg.Bridge,
		"chassis", cfg.Chassis,
		"cms", cfg.CMS,
		"router_ports", cfg.RouterPortsEnabled,
		"vm_ports", cfg.VMPortsEnabled,
	)
	srv := &http.Server{
		Addr:              cfg.WebListen,
		Handler:           mux,
		ErrorLog:          errLog,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	exp.Start()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()
	select {
	case err := <-errCh:
		exp.Close()
		if err != nil && err != http.ErrServerClosed {
			logger.Error("http server error", "err", err)
			os.Exit(1)
		}
	case <-ctx.Done():
		logger.Info("shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			logger.Error("http shutdown error", "err", err)
		}
		exp.Close()
	}
}
