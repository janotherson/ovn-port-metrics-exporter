// SPDX-License-Identifier: Apache-2.0

package main

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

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

func TestBuildMuxRouting(t *testing.T) {
	newMux := func(metricsPath string) *http.ServeMux {
		cfg := &config.Config{
			Bridge:      "br-test",
			MetricsPath: metricsPath,
			OvsRundir:   filepath.Join(t.TempDir(), "missing"),
		}
		logger := log.New(io.Discard, "", 0)
		exp := collector.New(cfg, logger)
		t.Cleanup(exp.Close)
		reg := prometheus.NewRegistry()
		_ = reg.Register(exp)
		return buildMux(cfg, exp, reg, logger)
	}

	mux := newMux("/metrics")
	// /healthz returns 200 "ok\n".
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "ok\n" {
		t.Fatalf("/healthz = (%d, %q), want (200, \"ok\\n\")", rec.Code, rec.Body.String())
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

	// MetricsPath="/": /healthz works and /favicon.ico 404s instead of triggering a catch-all scrape.
	rootMux := newMux("/")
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
