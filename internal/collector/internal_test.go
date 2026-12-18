// SPDX-License-Identifier: Apache-2.0

package collector

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	"github.com/janotherson/ovn-port-metrics-exporter/internal/config"
	"github.com/janotherson/ovn-port-metrics-exporter/internal/state"
)

// collectLabels decodes a metric into its label map and value.
func collectLabels(t *testing.T, m prometheus.Metric) (map[string]string, float64) {
	t.Helper()
	d := &dto.Metric{}
	if err := m.Write(d); err != nil {
		t.Fatalf("write metric: %v", err)
	}
	labels := map[string]string{}
	for _, lp := range d.GetLabel() {
		labels[lp.GetName()] = lp.GetValue()
	}
	return labels, descValue(t, m)
}

func TestEmitInternalIfaceStats(t *testing.T) {
	e := New(&config.Config{Bridge: "br-int"}, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	res := &scrapeResult{
		st: &state.State{
			ChassisID: "test-ch",
			// tunnel remote IP resolves to the peer chassis name
			ChassisByEncapIP: map[string]string{"198.51.100.53": "peer-ch"},
			InternalIfaces: []state.InternalIface{
				// geneve tunnel vport: OVSDB reports packets/bytes only
				{Name: "ovn-peer-0", Type: "geneve", Remote: "198.51.100.53",
					Stats: map[string]uint64{"rx_packets": 1000, "tx_packets": 200, "rx_bytes": 500000, "tx_bytes": 30000}},
				// internal bridge device: full counter set
				{Name: "br-ex", Type: "internal", Remote: "",
					Stats: map[string]uint64{"rx_packets": 2000, "tx_packets": 100, "rx_bytes": 400000, "tx_bytes": 15000, "rx_dropped": 500, "tx_dropped": 0, "rx_errors": 0, "tx_errors": 0}},
			},
		},
	}
	ch := make(chan prometheus.Metric, 64)
	n := e.emitInternalIfaceStats(ch, res, "test-ch")
	close(ch)

	// geneve: 4 counters, br-ex: 8 counters
	if n != 12 {
		t.Fatalf("emitted %d series, want 12", n)
	}

	got := map[string]map[*prometheus.Desc]float64{}
	perIface := map[string]int{}
	for m := range ch {
		labels, v := collectLabels(t, m)
		if labels["chassis"] != "test-ch" {
			t.Errorf("chassis label = %q, want test-ch", labels["chassis"])
		}
		switch labels["interface"] {
		case "ovn-peer-0":
			if labels["type"] != "geneve" || labels["remote"] != "peer-ch" {
				t.Errorf("geneve labels = %v", labels)
			}
			if got["ovn-peer-0"] == nil {
				got["ovn-peer-0"] = map[*prometheus.Desc]float64{}
			}
			got["ovn-peer-0"][m.Desc()] = v
		case "br-ex":
			if labels["type"] != "internal" || labels["remote"] != "" {
				t.Errorf("br-ex labels = %v", labels)
			}
			if got["br-ex"] == nil {
				got["br-ex"] = map[*prometheus.Desc]float64{}
			}
			got["br-ex"][m.Desc()] = v
		default:
			t.Errorf("unexpected interface label %q", labels["interface"])
		}
		perIface[labels["interface"]]++
	}
	// geneve vports report 4 counters (no drops/errors in OVSDB stats);
	// absence of the series is the signal, not a zero.
	if perIface["ovn-peer-0"] != 4 {
		t.Errorf("geneve emitted %d series, want 4", perIface["ovn-peer-0"])
	}
	if perIface["br-ex"] != 8 {
		t.Errorf("br-ex emitted %d series, want 8", perIface["br-ex"])
	}
	if v, ok := got["ovn-peer-0"][e.internalStats[0].doc]; !ok || v != 1000 {
		t.Errorf("geneve rx_packets = %v %v, want 1000", v, ok)
	}
	if v, ok := got["br-ex"][e.internalStats[4].doc]; !ok || v != 500 {
		t.Errorf("br-ex rx_dropped = %v %v, want 500", v, ok)
	}
}

func TestReadNetdevStats(t *testing.T) {
	dir := t.TempDir()
	write := func(dev, file, val string) {
		p := filepath.Join(dir, dev, "statistics")
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, file), []byte(val+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("genev_sys_6081", "tx_dropped", "420")
	write("genev_sys_6081", "rx_dropped", "0")
	write("genev_sys_6081", "tx_errors", "7")
	write("br-ex", "tx_dropped", "999") // not a genev_sys device: ignored

	nd, err := readNetdevStats(dir)
	if err != nil {
		t.Fatalf("readNetdevStats: %v", err)
	}
	if len(nd) != 1 || nd[0].Name != "genev_sys_6081" {
		t.Fatalf("devices = %+v, want only genev_sys_6081", nd)
	}
	if nd[0].Stats["tx_dropped"] != 420 || nd[0].Stats["rx_dropped"] != 0 || nd[0].Stats["tx_errors"] != 7 {
		t.Fatalf("stats = %+v", nd[0].Stats)
	}
	if _, ok := nd[0].Stats["rx_errors"]; ok {
		t.Fatalf("missing counter must be absent from the map")
	}

	// Missing statistics dir for a device: tolerated.
	if err := os.MkdirAll(filepath.Join(dir, "genev_sys_9999"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := readNetdevStats(dir); err != nil {
		t.Fatalf("missing statistics dir must be tolerated: %v", err)
	}
}

// TestReadNetdevStatsErrorMessages pins the two distinct stat-failure
// messages: a missing path ("unavailable", wrapping the stat error) vs a
// path that exists but is not a directory ("not a directory" — the old
// combined branch wrapped a nil error and produced "%!w(<nil>)").
func TestReadNetdevStatsErrorMessages(t *testing.T) {
	dir := t.TempDir()
	notDir := filepath.Join(dir, "notadir")
	if err := os.WriteFile(notDir, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := readNetdevStats(notDir)
	if err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("not-a-dir error = %v, want a 'not a directory' message", err)
	}
	if strings.Contains(err.Error(), "%!w") {
		t.Fatalf("error must not contain an unwrapped nil verb: %v", err)
	}
	_, err = readNetdevStats(filepath.Join(dir, "missing"))
	if err == nil || !strings.Contains(err.Error(), "unavailable") {
		t.Fatalf("missing-dir error = %v, want an 'unavailable' message", err)
	}
}

func TestEmitNetdevStats(t *testing.T) {
	e := New(&config.Config{}, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	res := &scrapeResult{
		netdev: []netdevStat{{Name: "genev_sys_6081", Stats: map[string]uint64{"tx_dropped": 420, "rx_dropped": 0}}},
	}
	ch := make(chan prometheus.Metric, 16)
	n := e.emitNetdevStats(ch, res, "test-ch")
	close(ch)
	// 2 drops counters present; errors counters absent from the map -> skipped
	if n != 2 {
		t.Fatalf("emitted %d series, want 2", n)
	}
	for m := range ch {
		labels, v := collectLabels(t, m)
		if labels["interface"] != "genev_sys_6081" || labels["chassis"] != "test-ch" {
			t.Errorf("labels = %v", labels)
		}
		switch m.Desc() {
		case e.netdevStats[0].doc: // rx_dropped
			if v != 0 {
				t.Errorf("rx_dropped = %v, want 0", v)
			}
		case e.netdevStats[1].doc: // tx_dropped
			if v != 420 {
				t.Errorf("tx_dropped = %v, want 420", v)
			}
		default:
			t.Errorf("unexpected desc %s", m.Desc().String())
		}
	}
}

func TestEmitInternalIfaceStatsSBOutageWithOVS(t *testing.T) {
	e := New(&config.Config{Bridge: "br-int"}, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	res := &scrapeResult{
		st: nil,
		ovs: &state.State{
			ChassisID: "test-ch",
			InternalIfaces: []state.InternalIface{
				{Name: "ovn-peer-0", Type: "geneve", Remote: "198.51.100.53",
					Stats: map[string]uint64{"rx_packets": 100, "tx_packets": 200, "rx_bytes": 300, "tx_bytes": 400}},
				{Name: "br-ex", Type: "internal", Remote: "",
					Stats: map[string]uint64{"rx_packets": 50, "tx_packets": 60, "rx_bytes": 70, "tx_bytes": 80}},
			},
		},
	}
	ch := make(chan prometheus.Metric, 32)
	n := e.emitInternalIfaceStats(ch, res, "test-ch")
	close(ch)
	if n != 8 {
		t.Fatalf("emitted %d series, want 8", n)
	}
	gotRemote := map[string]string{}
	for m := range ch {
		labels, _ := collectLabels(t, m)
		gotRemote[labels["interface"]] = labels["remote"]
	}
	if gotRemote["ovn-peer-0"] != "198.51.100.53" {
		t.Errorf("ovn-peer-0 remote = %q, want raw IP 198.51.100.53", gotRemote["ovn-peer-0"])
	}
	if gotRemote["br-ex"] != "" {
		t.Errorf("br-ex remote = %q, want empty", gotRemote["br-ex"])
	}
}
