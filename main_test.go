// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/janotherson/ovn-port-metrics-exporter/internal/collector"
	"github.com/janotherson/ovn-port-metrics-exporter/internal/config"
)

func TestVersionRequested(t *testing.T) {
	cases := []struct {
		args []string
		want bool
	}{
		{[]string{"--version"}, true},
		{[]string{"-version"}, true},
		{[]string{"--version=true"}, true},
		{[]string{"--version=false"}, false},
		{[]string{"--", "--version"}, false},
		{[]string{"--web.listen-address=:10555"}, false},
		{[]string{"--ovs.rundir=/run/openvswitch", "--version"}, true},
		{nil, false},
	}
	for _, c := range cases {
		if got := versionRequested(c.args); got != c.want {
			t.Errorf("versionRequested(%q) = %v, want %v", c.args, got, c.want)
		}
	}
}

func TestResolvedVersion(t *testing.T) {
	old := version
	t.Cleanup(func() { version = old })

	version = "v0.5.0"
	if got := resolvedVersion(); got != "v0.5.0" {
		t.Fatalf("resolvedVersion with explicit version = %q, want v0.5.0", got)
	}
	version = "dev"
	if got := resolvedVersion(); got == "" {
		t.Fatal("resolvedVersion with dev must return non-empty fallback")
	}
}

func TestNewLogger(t *testing.T) {
	var textBuf bytes.Buffer
	tl := newLogger(&textBuf, "info", "text")
	tl.Debug("hidden debug")
	tl.Info("visible info", "k", "v")
	out := textBuf.String()
	if strings.Contains(out, "hidden debug") {
		t.Fatalf("info text logger leaked debug message: %s", out)
	}
	if !strings.Contains(out, "level=INFO") || !strings.Contains(out, "visible info") || !strings.Contains(out, "k=v") {
		t.Fatalf("unexpected text logger output: %s", out)
	}

	var jsonBuf bytes.Buffer
	jl := newLogger(&jsonBuf, "debug", "json")
	jl.Debug("debug visible", "n", 7)
	var rec map[string]any
	if err := json.Unmarshal(jsonBuf.Bytes(), &rec); err != nil {
		t.Fatalf("json logger produced invalid JSON %q: %v", jsonBuf.String(), err)
	}
	if rec["level"] != "DEBUG" || rec["msg"] != "debug visible" || rec["n"] != float64(7) {
		t.Fatalf("unexpected json record: %#v", rec)
	}
}

func TestBuildMuxRouting(t *testing.T) {
	newMux := func(metricsPath string, routerEnabled bool) (*http.ServeMux, *collector.Exporter) {
		cfg := &config.Config{
			Bridge:             "br-test",
			MetricsPath:        metricsPath,
			OvsRundir:          filepath.Join(t.TempDir(), "missing"),
			RouterPortsEnabled: routerEnabled,
		}
		logger := newLogger(io.Discard, "info", "text")
		exp := collector.New(cfg, logger)
		t.Cleanup(exp.Close)
		return buildMux(cfg, exp, logger), exp
	}

	mux, _ := newMux("/metrics", false)
	// /healthz returns 200 "ok\n".
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "ok\n" {
		t.Fatalf("/healthz = (%d, %q), want (200, \"ok\\n\")", rec.Code, rec.Body.String())
	}
	// /readyz returns 200 when all traffic sections are disabled.
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "ok\n" {
		t.Fatalf("/readyz (traffic off) = (%d, %q), want (200, \"ok\\n\")", rec.Code, rec.Body.String())
	}
	// / redirects to /metrics; unrelated paths 404 without scraping.
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/metrics" {
		t.Fatalf("/ redirect = (%d, %q), want (302, /metrics)", rec.Code, rec.Header().Get("Location"))
	}
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics/extra", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("/metrics/extra = %d, want 404 (exact path required)", rec.Code)
	}
	// Exact /metrics serves Prometheus exposition.
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ovn_port_metrics_scrape_duration_seconds") {
		t.Fatalf("/metrics = (%d), body missing scrape_duration metric:\n%s", rec.Code, rec.Body.String())
	}

	// Traffic enabled without SB snapshot/replica -> /readyz returns 503.
	coldMux, _ := newMux("/metrics", true)
	rec = httptest.NewRecorder()
	coldMux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable || rec.Body.String() != "not ready\n" {
		t.Fatalf("/readyz (cold traffic on) = (%d, %q), want (503, \"not ready\\n\")", rec.Code, rec.Body.String())
	}

	// MetricsPath="/": /healthz works and /favicon.ico 404s instead of triggering a catch-all scrape.
	rootMux, _ := newMux("/", false)
	rec = httptest.NewRecorder()
	rootMux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "ok\n" {
		t.Fatalf("rootMux /healthz = (%d, %q), want (200, \"ok\\n\")", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	rootMux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/favicon.ico", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("rootMux /favicon.ico = %d, want 404 (must not catch-all scrape)", rec.Code)
	}
}

func startFakeSBUnix(t *testing.T, sock string) {
	t.Helper()
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen %s: %v", sock, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				dec := json.NewDecoder(c)
				enc := json.NewEncoder(c)
				for {
					var req struct {
						ID     any    `json:"id"`
						Method string `json:"method"`
						Params []any  `json:"params"`
					}
					if err := dec.Decode(&req); err != nil {
						return
					}
					nOps := max(len(req.Params)-1, 1)
					res := make([]any, nOps)
					for i := range res {
						res[i] = map[string]any{"rows": []any{}}
					}
					if err := enc.Encode(map[string]any{"id": req.ID, "result": res, "error": nil}); err != nil {
						return
					}
				}
			}(conn)
		}
	}()
}

func TestReadyzAfterSnapshotLoad(t *testing.T) {
	dir, err := os.MkdirTemp("", "readyz")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	sbSock := filepath.Join(dir, "sb.sock")
	startFakeSBUnix(t, sbSock)

	cfg := &config.Config{
		Bridge:             "br-test",
		MetricsPath:        "/metrics",
		OvsRundir:          filepath.Join(dir, "missing"),
		OvnSB:              "unix:" + sbSock,
		RouterPortsEnabled: true,
		CacheSBTTL:         time.Minute,
		ScrapeBudget:       5 * time.Second,
	}
	logger := newLogger(io.Discard, "info", "text")
	exp := collector.New(cfg, logger)
	defer exp.Close()
	mux := buildMux(cfg, exp, logger)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("cold /readyz = %d, want 503", rec.Code)
	}

	// Trigger one scrape to populate the SB snapshot cache.
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/metrics = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "ok\n" {
		t.Fatalf("warm /readyz = (%d, %q), want (200, \"ok\\n\")", rec.Code, rec.Body.String())
	}
}

func TestBuildMuxInFlightSemaphore(t *testing.T) {
	dir, err := os.MkdirTemp("", "inflight")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	ln, err := net.Listen("unix", filepath.Join(dir, "db.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				dec := json.NewDecoder(c)
				enc := json.NewEncoder(c)
				for {
					var req struct {
						ID     any    `json:"id"`
						Method string `json:"method"`
					}
					if err := dec.Decode(&req); err != nil {
						return
					}
					if req.Method == "transact" {
						select {
						case entered <- struct{}{}:
						default:
						}
						<-release
					}
					res := []any{
						map[string]any{"rows": []any{}},
						map[string]any{"rows": []any{}},
						map[string]any{"rows": []any{}},
						map[string]any{"rows": []any{}},
						map[string]any{"rows": []any{}},
					}
					if err := enc.Encode(map[string]any{"id": req.ID, "result": res, "error": nil}); err != nil {
						return
					}
				}
			}(conn)
		}
	}()

	cfg := &config.Config{
		Bridge:       "br-test",
		MetricsPath:  "/metrics",
		OvsRundir:    dir,
		Chassis:      "ch-sem",
		ScrapeBudget: 5 * time.Second,
	}
	logger := newLogger(io.Discard, "info", "text")
	exp := collector.New(cfg, logger)
	defer exp.Close()
	mux := buildMux(cfg, exp, logger)

	var wg sync.WaitGroup
	var okCount, rejectCount atomic.Int64
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
			if rec.Code == http.StatusOK {
				okCount.Add(1)
			}
		}()
		if i == 0 {
			<-entered
		}
	}
	// Give the 3 waiting goroutines a moment to acquire semaphore slots.
	time.Sleep(40 * time.Millisecond)

	// A 5th concurrent request should be rejected with 503.
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code == http.StatusServiceUnavailable {
		rejectCount.Add(1)
	}
	close(release)
	wg.Wait()

	if okCount.Load() != 4 {
		t.Fatalf("expected 4 in-flight requests to succeed, got %d", okCount.Load())
	}
	if rejectCount.Load() != 1 {
		t.Fatalf("expected 5th concurrent request to return 503, got %d", rec.Code)
	}
}
