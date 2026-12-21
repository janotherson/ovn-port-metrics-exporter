// SPDX-License-Identifier: Apache-2.0

package collector

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/janotherson/ovn-port-metrics-exporter/internal/config"
)

// TestScrapeDetachedFromClientCancel verifies that canceling the initiating
// client's context does not cancel or poison the shared doScrape flight.
func TestScrapeDetachedFromClientCancel(t *testing.T) {
	cfg := &config.Config{
		Bridge:             "br-test",
		OvsRundir:          filepath.Join(t.TempDir(), "missing"),
		RouterPortsEnabled: true,
		OvnSB:              "unix:/nonexistent-ore-test.sock",
		ScrapeBudget:       time.Minute,
	}
	e := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer e.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	res := e.scrape(ctx)
	if res == nil {
		t.Fatal("initiating caller got nil scrapeResult")
	}
	if err := res.errs["sb"]; err == nil || strings.Contains(err.Error(), "scrape budget exceeded") {
		t.Fatalf("sb error = %v: canceled client leaked into scrape, want transport error", err)
	}
	if res.routerOK {
		t.Fatal("traffic section must be degraded when the SB load failed")
	}
}

// TestScrapeBudgetSkipsLateSBPhase verifies the <2s guard skips starting a
// doomed SB select when the scrape budget is already exhausted.
func TestScrapeBudgetSkipsLateSBPhase(t *testing.T) {
	cfg := &config.Config{
		Bridge:             "br-test",
		OvsRundir:          filepath.Join(t.TempDir(), "missing"),
		RouterPortsEnabled: true,
		OvnSB:              "unix:/nonexistent-ore-test.sock",
		ScrapeBudget:       time.Nanosecond,
	}
	e := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer e.Close()

	res := e.scrape(context.Background())
	err := res.errs["sb"]
	if err == nil || !strings.Contains(err.Error(), "not starting a new SB load") {
		t.Fatalf("sb error = %v, want the <2s-guard skip error", err)
	}
}

// startSlowFakeOVS listens on a unix OVSDB socket, counts transact calls, and
// blocks each transact until release is closed (after signaling entered).
func startSlowFakeOVS(t *testing.T, sock string, delay time.Duration, calls *atomic.Int64, release <-chan struct{}, entered chan<- struct{}) {
	t.Helper()
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen %s: %v", sock, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				dec := json.NewDecoder(conn)
				enc := json.NewEncoder(conn)
				for {
					var req struct {
						ID     any    `json:"id"`
						Method string `json:"method"`
					}
					if err := dec.Decode(&req); err != nil {
						return
					}
					if req.Method == "transact" {
						calls.Add(1)
						if entered != nil {
							select {
							case entered <- struct{}{}:
							default:
							}
						}
						if release != nil {
							<-release
						}
						if delay > 0 {
							time.Sleep(delay)
						}
					}
					reply := map[string]any{
						"id": req.ID,
						"result": []any{
							map[string]any{"rows": []any{}},
							map[string]any{"rows": []any{}},
							map[string]any{"rows": []any{}},
							map[string]any{"rows": []any{}},
							map[string]any{"rows": []any{}},
						},
						"error": nil,
					}
					if err := enc.Encode(reply); err != nil {
						return
					}
				}
			}(c)
		}
	}()
}

// TestScrapeInFlightCoalescingAndNoDoubleCount verifies that concurrent scrapes
// share one backend flight, a waiter canceling its context does NOT poison the
// shared flight, and scrape_errors_total is incremented exactly once.
func TestScrapeInFlightCoalescingAndNoDoubleCount(t *testing.T) {
	dir, err := os.MkdirTemp("", "coal")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	var calls atomic.Int64
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	startSlowFakeOVS(t, filepath.Join(dir, "db.sock"), 0, &calls, release, entered)

	cfg := &config.Config{
		Bridge:               "br-test",
		OvsRundir:            dir,
		Chassis:              "ch-coal",
		InternalPortsEnabled: false,
		OfAggregateEnabled:   true, // mgmt socket missing -> records of-aggregate error once
		ScrapeBudget:         10 * time.Second,
	}
	e := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer e.Close()

	var (
		res1, res2, res3 *scrapeResult
		wg               sync.WaitGroup
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		res1 = e.scrape(context.Background())
	}()

	<-entered

	// Second caller shares the in-flight scrape and gets the same result.
	wg.Add(1)
	go func() {
		defer wg.Done()
		res2 = e.scrape(context.Background())
	}()

	// Third caller cancels while waiting; must return nil without aborting flight.
	waitCtx, waitCancel := context.WithCancel(context.Background())
	wg.Add(1)
	go func() {
		defer wg.Done()
		res3 = e.scrape(waitCtx)
	}()

	time.Sleep(30 * time.Millisecond)
	waitCancel()
	time.Sleep(20 * time.Millisecond)
	close(release)
	wg.Wait()

	if calls.Load() != 1 {
		t.Fatalf("OVS transact calls = %d, want 1 (in-flight coalescing broken)", calls.Load())
	}
	if res1 == nil || res2 == nil {
		t.Fatalf("expected non-nil results for live callers: res1=%v res2=%v", res1, res2)
	}
	if res1 != res2 {
		t.Fatal("concurrent callers did not share the same *scrapeResult")
	}
	if res3 != nil {
		t.Fatal("canceled waiter should have returned nil")
	}

	// Emit through CollectWithContext for both shared callers; error counter must
	// still be exactly 1 (never double-counted).
	reg := prometheus.NewRegistry()
	_ = reg.Register(e.CollectorFor(context.Background()))
	ch := make(chan prometheus.Metric, 64)
	go func() {
		e.emitScrape(ch, res1)
		e.emitScrape(ch, res2)
		close(ch)
	}()
	var errCount float64
	for _, nm := range collectNamed(t, ch) {
		if nm.d.GetCounter() != nil && labels(nm.d)["source"] == "of-aggregate" {
			errCount = nm.d.GetCounter().GetValue()
		}
	}
	if errCount != 1 {
		t.Fatalf("ovn_port_metrics_scrape_errors_total{source=of-aggregate} = %v, want 1 (double-counted?)", errCount)
	}
}

// TestScrapeCoalesceTTL verifies that ScrapeCoalesce > 0 reuses a completed
// scrape result within the window and ScrapeCoalesce == 0 does not.
func TestScrapeCoalesceTTL(t *testing.T) {
	dir, err := os.MkdirTemp("", "ttlc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	var calls atomic.Int64
	startSlowFakeOVS(t, filepath.Join(dir, "db.sock"), 0, &calls, nil, nil)

	cfg := &config.Config{
		Bridge:         "br-test",
		OvsRundir:      dir,
		Chassis:        "ch-ttl",
		ScrapeCoalesce: 250 * time.Millisecond,
	}
	e := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer e.Close()

	r1 := e.scrape(context.Background())
	r2 := e.scrape(context.Background())
	if r1 != r2 || calls.Load() != 1 {
		t.Fatalf("expected TTL coalesce reuse (same ptr, calls=1), got same=%v calls=%d", r1 == r2, calls.Load())
	}

	// Disable TTL coalescing: sequential scrapes run fresh backend calls.
	cfg.ScrapeCoalesce = 0
	r3 := e.scrape(context.Background())
	r4 := e.scrape(context.Background())
	if r3 == r4 || calls.Load() != 3 {
		t.Fatalf("with ScrapeCoalesce=0 expected distinct scrapes (calls=3), got same=%v calls=%d", r3 == r4, calls.Load())
	}
}

// TestExporterReadyStartClose verifies Ready() and idempotent Start()/Close()
// lifecycle without spawning background goroutines in New().
func TestExporterReadyStartClose(t *testing.T) {
	// Traffic disabled -> ready immediately; Start is a no-op.
	eOff := New(&config.Config{Bridge: "br-test", OvsRundir: filepath.Join(t.TempDir(), "missing")}, nil)
	if !eOff.Ready() {
		t.Fatal("exporter with traffic disabled must be ready immediately")
	}
	eOff.Start()
	eOff.Start()
	eOff.Close()

	// Traffic enabled, cold -> not ready; Start+Close exits cleanly.
	eOn := New(&config.Config{
		Bridge:             "br-test",
		OvsRundir:          filepath.Join(t.TempDir(), "missing"),
		RouterPortsEnabled: true,
		CacheSBMonitor:     true,
		ScrapeBudget:       100 * time.Millisecond,
	}, nil)
	if eOn.Ready() {
		t.Fatal("cold exporter with traffic enabled must not be ready")
	}
	eOn.Start()
	eOn.Close()
}
