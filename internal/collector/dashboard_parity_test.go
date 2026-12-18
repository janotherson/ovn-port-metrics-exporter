// SPDX-License-Identifier: Apache-2.0

package collector

import (
	"encoding/json"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/janotherson/ovn-port-metrics-exporter/internal/config"
)

var (
	promMetricRe   = regexp.MustCompile(`\bovn_[a-z0-9_]+\b`)
	descFQNameRe   = regexp.MustCompile(`fqName:\s*"([^"]+)"`)
	descVarLabelRe = regexp.MustCompile(`variableLabels:\s*\{([^}]*)\}`)
)

func describeExporter(t *testing.T, cfg *config.Config) map[string][]string {
	t.Helper()
	e := New(cfg, log.New(io.Discard, "", 0))
	defer e.Close()

	ch := make(chan *prometheus.Desc, 128)
	go func() {
		e.Describe(ch)
		close(ch)
	}()

	out := map[string][]string{}
	for d := range ch {
		s := d.String()
		nm := descFQNameRe.FindStringSubmatch(s)
		if len(nm) != 2 {
			t.Fatalf("could not parse fqName from Desc.String(): %s", s)
		}
		var labels []string
		if lm := descVarLabelRe.FindStringSubmatch(s); len(lm) == 2 && strings.TrimSpace(lm[1]) != "" {
			for _, part := range strings.Split(lm[1], ",") {
				if lbl := strings.TrimSpace(part); lbl != "" {
					labels = append(labels, lbl)
				}
			}
		}
		out[nm[1]] = labels
	}
	return out
}

func collectDashboardMetrics(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read dashboard %s: %v", path, err)
	}
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal dashboard %s: %v", path, err)
	}
	seen := map[string]bool{}
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, val := range x {
				if k == "expr" || k == "query" {
					if s, ok := val.(string); ok {
						for _, m := range promMetricRe.FindAllString(s, -1) {
							seen[m] = true
						}
					} else {
						walk(val)
					}
					continue
				}
				walk(val)
			}
		case []any:
			for _, item := range x {
				walk(item)
			}
		}
	}
	walk(doc)

	out := make([]string, 0, len(seen))
	for m := range seen {
		out = append(out, m)
	}
	slices.Sort(out)
	return out
}

func collectRecordingRuleMetrics(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read recording rules %s: %v", path, err)
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "expr:") {
			continue
		}
		expr := strings.TrimPrefix(trimmed, "expr:")
		for _, m := range promMetricRe.FindAllString(expr, -1) {
			seen[m] = true
		}
	}
	out := make([]string, 0, len(seen))
	for m := range seen {
		out = append(out, m)
	}
	slices.Sort(out)
	return out
}

func TestDashboardAndRulesMetricParity(t *testing.T) {
	allEnabled := func(cms string) *config.Config {
		return &config.Config{
			CMS:                  cms,
			RouterPortsEnabled:   true,
			VMPortsEnabled:       true,
			FIPEnabled:           true,
			TrafficChassisRollup: true,
			OfPortStatsEnabled:   true,
			OfAggregateEnabled:   true,
			OfTableStatsEnabled:  true,
			InternalPortsEnabled: true,
		}
	}

	osDescs := describeExporter(t, allEnabled("openstack"))

	dashboards, err := filepath.Glob(filepath.Join("..", "..", "dashboards", "*.json"))
	if err != nil {
		t.Fatalf("glob dashboards: %v", err)
	}
	if len(dashboards) == 0 {
		t.Fatal("expected at least one dashboard JSON under ../../dashboards/")
	}
	for _, path := range dashboards {
		for _, metric := range collectDashboardMetrics(t, path) {
			if _, ok := osDescs[metric]; !ok {
				t.Errorf("dashboard %s references metric %q not exposed by Exporter.Describe()", filepath.Base(path), metric)
			}
		}
	}

	rulesPath := filepath.Join("..", "..", "recording-rules", "ovn-port-metrics.rules.yaml")
	ruleMetrics := collectRecordingRuleMetrics(t, rulesPath)
	if len(ruleMetrics) == 0 {
		t.Fatalf("expected at least one metric in %s", rulesPath)
	}
	for _, metric := range ruleMetrics {
		if _, ok := osDescs[metric]; !ok {
			t.Errorf("recording rules %s reference metric %q not exposed by Exporter.Describe()", filepath.Base(rulesPath), metric)
		}
	}

	// Verify CMS="none" descriptor set omits all OpenStack-only labels while
	// keeping base labels (including base "fip" IP on ovn_fip_*).
	noneDescs := describeExporter(t, allEnabled("none"))
	wantNoneLabels := map[string][]string{
		"ovn_router_port_info":          {"chassis", "router", "port", "network", "addresses"},
		"ovn_vm_port_info":              {"chassis", "port", "network", "addresses"},
		"ovn_fip_info":                  {"chassis", "router", "fip", "logical_ip", "port"},
		"ovn_fip_traffic_packets_total": {"chassis", "router", "fip", "direction"},
		"ovn_fip_traffic_bytes_total":   {"chassis", "router", "fip", "direction"},
	}
	wantOSLabels := map[string][]string{
		"ovn_router_port_info":          {"chassis", "router", "port", "network", "addresses", "ext_gw"},
		"ovn_vm_port_info":              {"chassis", "port", "network", "addresses", "project_id", "device_id", "fip"},
		"ovn_fip_info":                  {"chassis", "router", "fip", "logical_ip", "port", "project_id", "port_name", "entry_kind", "device_id"},
		"ovn_fip_traffic_packets_total": {"chassis", "router", "fip", "direction", "project_id"},
		"ovn_fip_traffic_bytes_total":   {"chassis", "router", "fip", "direction", "project_id"},
	}
	for metric, want := range wantNoneLabels {
		if got := noneDescs[metric]; !slices.Equal(got, want) {
			t.Errorf("cms=none %s labels = %v, want %v", metric, got, want)
		}
	}
	for metric, want := range wantOSLabels {
		if got := osDescs[metric]; !slices.Equal(got, want) {
			t.Errorf("cms=openstack %s labels = %v, want %v", metric, got, want)
		}
	}
}
