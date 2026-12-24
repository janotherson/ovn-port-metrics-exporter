// SPDX-License-Identifier: Apache-2.0

package collector

import (
	"io"
	"log/slog"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/janotherson/ovn-port-metrics-exporter/internal/config"
)

// TestSBEndpointInfoEmitted pins the ovn_port_metrics_sb_endpoint_info
// gauge: emitted with value 1 on the ACTIVE SB endpoint (the loader's
// last-good winner) once one exists, and absent before the first
// successful load (no endpoint to report yet).
func TestSBEndpointInfoEmitted(t *testing.T) {
	cfg := &config.Config{} // all sections disabled: serverless scrape
	e := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))

	// Before any successful load: no endpoint series.
	if got := e.loader.SBEndpoint(); got != "" {
		t.Fatalf("fresh loader SBEndpoint = %q, want empty", got)
	}
	ch := make(chan prometheus.Metric, 128)
	go func() {
		e.Collect(ch)
		close(ch)
	}()
	var before int
	for _, nm := range collectNamed(t, ch) {
		if nm.desc == e.sbEndpoint {
			before++
		}
	}
	if before != 0 {
		t.Fatalf("sb_endpoint_info emitted before the first load (%d series), want none", before)
	}

	// Seed the loader's last-good endpoint the way a successful load would.
	e.loader.SetSBEndpointForTest("tcp:198.51.100.7:6642")

	ch2 := make(chan prometheus.Metric, 128)
	go func() {
		e.Collect(ch2)
		close(ch2)
	}()
	named := collectNamed(t, ch2)
	var matches []namedMetric
	for _, nm := range named {
		if nm.desc == e.sbEndpoint {
			matches = append(matches, nm)
		}
	}
	if len(matches) != 1 {
		t.Fatalf("expected exactly 1 sb_endpoint_info metric, got %d", len(matches))
	}
	m := matches[0].d
	if v := m.GetGauge().GetValue(); v != 1 {
		t.Fatalf("sb_endpoint_info value = %v, want 1", v)
	}
	l := labels(m)
	if l["endpoint"] != "tcp:198.51.100.7:6642" {
		t.Fatalf("endpoint label = %q, want the active SB endpoint", l["endpoint"])
	}
	if l["chassis"] == "" {
		t.Fatal("chassis label missing")
	}
}
