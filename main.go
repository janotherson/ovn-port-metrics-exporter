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
	"log"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/janotherson/ovn-port-metrics-exporter/internal/collector"
	"github.com/janotherson/ovn-port-metrics-exporter/internal/config"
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

func buildMux(cfg *config.Config, exp *collector.Exporter, reg *prometheus.Registry, logger *log.Logger) *http.ServeMux {
	mux := http.NewServeMux()
	// MaxRequestsInFlight=2 allows one scrape to queue while the other runs.
	// Without it, a slow scrape (OVSDB dial+deadline up to ~70s per endpoint —
	// the persistent client retries the whole call once, and the OF dumps take
	// up to 30s each) blocks the next Prometheus scrape and returns
	// 503, which Prometheus interprets as target DOWN.  The degradation spiral
	// is guarded by WriteTimeout=360s.
	//
	// The request context is pushed to the collector before delegating to
	// promhttp (which calls Collect without a context parameter): the
	// scrape budget is derived from it. The pushed context is decoupled
	// from the handler's lifetime (see scrapeCtxHolder): the handler's
	// return does not cancel a scrape running under it, and an aborted
	// client costs one bounded cycle instead of poisoning a concurrently
	// queued scrape with a dead context. DropScrapeContext removes a push
	// that was never picked up (a gather that failed before reaching
	// Collect).
	metricsHandler := promhttp.HandlerFor(reg, promhttp.HandlerOpts{
		ErrorLog:            logger,
		MaxRequestsInFlight: 2,
	})
	mux.Handle(cfg.MetricsPath, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != cfg.MetricsPath {
			http.NotFound(w, r)
			return
		}
		exp.PushScrapeContext(r.Context())
		defer exp.DropScrapeContext(r.Context())
		metricsHandler.ServeHTTP(w, r)
	}))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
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
	logger := log.New(os.Stderr, "ore ", log.LstdFlags|log.LUTC)

	cfg, err := config.Parse(os.Args[1:])
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		if versionRequested(os.Args[1:]) {
			fmt.Printf("ovn-port-metrics-exporter %s\n", resolvedVersion())
			return
		}
		logger.Fatalf("config: %v", err)
	}
	if cfg.ShowVersion {
		fmt.Printf("ovn-port-metrics-exporter %s\n", resolvedVersion())
		return
	}

	exp := collector.New(cfg, logger)
	reg := prometheus.NewRegistry()
	if err := reg.Register(exp); err != nil {
		logger.Fatalf("register collector: %v", err)
	}

	mux := buildMux(cfg, exp, reg, logger)

	writeTimeout := 360 * time.Second
	if cfg.ScrapeBudget > 0 {
		writeTimeout = max(60*time.Second, 2*cfg.ScrapeBudget+30*time.Second)
	}

	logger.Printf("listening on %s%s (bridge=%s chassis=%q cms=%s router-ports=%v vm-ports=%v)",
		cfg.WebListen, cfg.MetricsPath, cfg.Bridge, cfg.Chassis, cfg.CMS,
		cfg.RouterPortsEnabled, cfg.VMPortsEnabled)
	srv := &http.Server{
		Addr:              cfg.WebListen,
		Handler:           mux,
		ErrorLog:          logger,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		// Worst-case collect cycle without a scrape budget: each OVSDB
		// endpoint attempt costs up to ~70s (5s dial + 30s deadline, with
		// the persistent client retrying the call once — ~35s per try),
		// several endpoints are tried in sequence on failover, plus up to
		// 5 sequential OF/sysfs calls at up to 30s each -> budget ~350s.
		// With --scrape.budget the cycle is bounded by the budget itself;
		// the raised ceiling only matters when the budget is disabled (0).
		// A scrape that got the single in-flight slot must finish writing
		// instead of being cut mid-Collect; Prometheus limits its own wait
		// via scrape_timeout, so the raised ceiling costs nothing healthy.
		WriteTimeout:   writeTimeout,
		IdleTimeout:    120 * time.Second,
		MaxHeaderBytes: 64 << 10,
	}
	// Graceful shutdown: SIGTERM stops accepting connections and gives
	// in-flight scrapes a 10s grace before exit. A scrape is normally much
	// faster, but a slow one (see the WriteTimeout budget above) may be
	// cut at exit - acceptable: Prometheus marks the scrape failed either
	// way.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()
	select {
	case err := <-errCh:
		if err != nil && err != http.ErrServerClosed {
			logger.Fatalf("http: %v", err)
		}
	case <-ctx.Done():
		logger.Printf("shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			logger.Printf("shutdown: %v", err)
		}
		exp.Close()
	}
}
