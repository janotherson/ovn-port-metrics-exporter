// SPDX-License-Identifier: Apache-2.0

package collector

import (
	"io"
	"log/slog"
	"os"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	"github.com/janotherson/ovn-port-metrics-exporter/internal/config"
	"github.com/janotherson/ovn-port-metrics-exporter/internal/ofclient"
	"github.com/janotherson/ovn-port-metrics-exporter/internal/state"
)

// descValue decodes a metric into its dto value (counter or gauge).
func descValue(t *testing.T, m prometheus.Metric) float64 {
	t.Helper()
	d := &dto.Metric{}
	if err := m.Write(d); err != nil {
		t.Fatalf("write metric: %v", err)
	}
	if d.GetCounter() != nil {
		return d.GetCounter().GetValue()
	}
	if d.GetGauge() != nil {
		return d.GetGauge().GetValue()
	}
	t.Fatal("metric is neither counter nor gauge")
	return 0
}

func TestEmitPortStats(t *testing.T) {
	e := New(&config.Config{CMS: "openstack", Bridge: "br-int"}, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	st := &state.State{
		ChassisID: "test-ch",
		IfNameByOfPort: map[int64]string{
			2:   "tap00000000-01",
			5:   "patch-br-int-to-provnet-x",
			100: "ovn-00000001-0",
		},
		PortByName: map[string]*state.Port{
			"provnet-x": {UUID: "pn", LogicalPort: "provnet-x", Type: "localnet", DPKey: 9},
		},
		PortByUUID: map[string]*state.Port{
			"pn": {UUID: "pn", LogicalPort: "provnet-x", Type: "localnet", DPKey: 9},
		},
		Datapaths: map[uint64]*state.Datapath{
			9: {TunnelKey: 9, Type: "logical-switch", Name: "neutron-n1", Name2: "probe-net"},
		},
	}
	st.SetCMS(e.cms)
	res := &scrapeResult{
		sbLoaded: true,
		st:       st,
		portStats: []ofclient.PortStat{
			{PortNo: 2, RxPackets: 10, TxPackets: 20, RxBytes: 30, TxBytes: 40,
				RxDropped: 1, TxDropped: 2, RxErrors: 3, TxErrors: 4},
			{PortNo: 5},  // localnet patch iface -> resolved via Port_Binding
			{PortNo: 55}, // not in the OVS DB snapshot -> ofport label
		},
	}
	ch := make(chan prometheus.Metric, 64)
	n := e.emitPortStats(ch, res)
	close(ch)

	if n != 24 { // 3 ports x 8 counters
		t.Fatalf("emitted %d series, want 24", n)
	}

	// Index by desc pointer and interface label.
	type key struct {
		desc  *prometheus.Desc
		iface string
	}
	vals := map[key]float64{}
	netLabels := map[string]string{}
	for m := range ch {
		d := &dto.Metric{}
		if err := m.Write(d); err != nil {
			t.Fatalf("write metric: %v", err)
		}
		iface, network := "", ""
		for _, lp := range d.GetLabel() {
			switch lp.GetName() {
			case "interface":
				iface = lp.GetValue()
			case "network":
				network = lp.GetValue()
			}
		}
		if network != "" {
			netLabels[iface] = network
		}
		vals[key{m.Desc(), iface}] = descValue(t, m)
	}
	if netLabels["patch-br-int-to-provnet-x"] != "probe-net" {
		t.Errorf("localnet patch network label = %q, want probe-net", netLabels["patch-br-int-to-provnet-x"])
	}
	if _, ok := netLabels["ovn-00000001-0"]; ok {
		t.Errorf("tunnel interface must have no network label")
	}

	wantTap := map[*prometheus.Desc]float64{
		e.ifaceStats[0].doc: 10, // receive packets
		e.ifaceStats[1].doc: 20, // transmit packets
		e.ifaceStats[2].doc: 30, // receive bytes
		e.ifaceStats[3].doc: 40, // transmit bytes
		e.ifaceStats[4].doc: 1,  // receive dropped
		e.ifaceStats[5].doc: 2,  // transmit dropped
		e.ifaceStats[6].doc: 3,  // receive errors
		e.ifaceStats[7].doc: 4,  // transmit errors
	}
	for desc, want := range wantTap {
		if got := vals[key{desc, "tap00000000-01"}]; got != want {
			t.Errorf("tap port: %s = %v, want %v", desc.String(), got, want)
		}
	}
	for _, is := range e.ifaceStats {
		if got := vals[key{is.doc, "ofport:55"}]; got != 0 {
			t.Errorf("fallback port: %s = %v, want 0", is.doc.String(), got)
		}
	}
	if len(vals) != 24 {
		t.Errorf("got %d series, want 24", len(vals))
	}
}

func TestEmitAggregate(t *testing.T) {
	e := New(&config.Config{Bridge: "br-int"}, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	res := &scrapeResult{
		st:  &state.State{ChassisID: "test-ch"},
		agg: &ofclient.AggregateStat{PacketCount: 111, ByteCount: 222, FlowCount: 333},
	}
	ch := make(chan prometheus.Metric, 16)
	e.emitAggregate(ch, res, "test-ch")
	close(ch)

	vals := map[*prometheus.Desc]float64{}
	for m := range ch {
		vals[m.Desc()] = descValue(t, m)
	}
	want := map[*prometheus.Desc]float64{
		e.bridgePkts:  111,
		e.bridgeByts:  222,
		e.bridgeFlows: 333,
	}
	for desc, w := range want {
		if got := vals[desc]; got != w {
			t.Errorf("%s = %v, want %v", desc.String(), got, w)
		}
	}
}

func TestEmitPortStatsClampsUnsupported(t *testing.T) {
	// ovs-vswitchd reports unsupported counters (drops/errors on tunnels,
	// patch ports) as all-ones; the exporter must not emit UINT64_MAX.
	e := New(&config.Config{Bridge: "br-int"}, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	res := &scrapeResult{
		st: &state.State{
			ChassisID:      "test-ch",
			IfNameByOfPort: map[int64]string{7: "ovn-remote-0"},
		},
		portStats: []ofclient.PortStat{
			{PortNo: 7, RxDropped: ^uint64(0), TxDropped: ^uint64(0), RxPackets: 5},
		},
	}
	ch := make(chan prometheus.Metric, 64)
	n := e.emitPortStats(ch, res)
	close(ch)

	if n != 8 {
		t.Fatalf("emitted %d series, want 8", n)
	}
	vals := map[*prometheus.Desc]float64{}
	for m := range ch {
		vals[m.Desc()] = descValue(t, m)
	}
	if got := vals[e.ifaceStats[4].doc]; got != 0 { // receive dropped
		t.Errorf("rx_dropped = %v, want 0 (unsupported clamped)", got)
	}
	if got := vals[e.ifaceStats[5].doc]; got != 0 { // transmit dropped
		t.Errorf("tx_dropped = %v, want 0 (unsupported clamped)", got)
	}
	if got := vals[e.ifaceStats[0].doc]; got != 5 { // receive packets
		t.Errorf("rx_packets = %v, want 5", got)
	}
}

// TestEmitPortStatsWithoutSB pins the degraded-mode contract: with the SB
// source unavailable (res.st == nil) emitPortStats must not panic and must
// still emit the bridge-level port statistics with fallback "ofport:<N>"
// labels (OVN 24.03 regression: SB schema 20.33 vs exporter 21.8).
func TestEmitPortStatsWithoutSB(t *testing.T) {
	e := New(&config.Config{Bridge: "br-int"}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	res := &scrapeResult{
		st: nil,
		portStats: []ofclient.PortStat{
			{PortNo: 2, RxPackets: 10, TxPackets: 20, RxBytes: 30, TxBytes: 40,
				RxDropped: 1, TxDropped: 2, RxErrors: 3, TxErrors: 4},
			{PortNo: 55},
		},
	}
	ch := make(chan prometheus.Metric, 64)
	n := e.emitPortStats(ch, res)
	close(ch)

	if n != 16 { // 2 ports x 8 counters
		t.Fatalf("emitted %d series, want 16", n)
	}
	ifaces := map[string]int{}
	for m := range ch {
		d := &dto.Metric{}
		if err := m.Write(d); err != nil {
			t.Fatalf("write metric: %v", err)
		}
		for _, lp := range d.GetLabel() {
			if lp.GetName() == "interface" {
				ifaces[lp.GetValue()]++
			}
		}
	}
	if ifaces["ofport:2"] != 8 || ifaces["ofport:55"] != 8 {
		t.Fatalf("fallback labels = %v, want 8 series each for ofport:2 and ofport:55", ifaces)
	}
}

func TestEmitPortStatsSBOutageWithOVS(t *testing.T) {
	e := New(&config.Config{Bridge: "br-int"}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	res := &scrapeResult{
		st: nil,
		ovs: &state.State{
			ChassisID: "test-ch",
			IfNameByOfPort: map[int64]string{
				2: "tap00000000-01",
			},
			IfByOfPort: map[int64]string{
				2: "iface-uuid-1",
			},
		},
		portStats: []ofclient.PortStat{
			{PortNo: 2, RxPackets: 10},
			{PortNo: 55, RxPackets: 1},
		},
	}
	ch := make(chan prometheus.Metric, 32)
	n := e.emitPortStats(ch, res)
	close(ch)
	if n != 16 {
		t.Fatalf("emitted %d series, want 16", n)
	}
	gotPort := map[string]string{}
	gotNet := map[string]string{}
	for m := range ch {
		d := &dto.Metric{}
		if err := m.Write(d); err != nil {
			t.Fatalf("write metric: %v", err)
		}
		var iface, port, network string
		for _, lp := range d.GetLabel() {
			switch lp.GetName() {
			case "interface":
				iface = lp.GetValue()
			case "port":
				port = lp.GetValue()
			case "network":
				network = lp.GetValue()
			}
		}
		gotPort[iface] = port
		gotNet[iface] = network
	}
	if gotPort["tap00000000-01"] != "iface-uuid-1" || gotNet["tap00000000-01"] != "" {
		t.Errorf("tap labels = port:%q network:%q, want port:%q network:%q",
			gotPort["tap00000000-01"], gotNet["tap00000000-01"], "iface-uuid-1", "")
	}
	if _, ok := gotPort["ofport:55"]; !ok {
		t.Errorf("missing ofport:55 fallback label, got keys=%v", gotPort)
	}
}

func TestEmitPortStatsWithoutSBLoadedFallsBackToIfaceID(t *testing.T) {
	// Models --collector.router-ports=false --collector.vm-ports=false --collector.fip=false:
	// collect() aliases res.st = res.ovs with sbLoaded=false. emitPortStats must
	// still preserve the iface-id fallback in the port label instead of clearing it.
	e := New(&config.Config{Bridge: "br-int"}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer e.Close()

	ovs := &state.State{
		ChassisID:      "test-ch",
		IfNameByOfPort: map[int64]string{2: "tap00000000-01"},
		IfByOfPort:     map[int64]string{2: "iface-uuid-1"},
	}
	res := &scrapeResult{
		sbLoaded:  false,
		st:        ovs,
		ovs:       ovs,
		portStats: []ofclient.PortStat{{PortNo: 2, RxPackets: 10}},
	}
	ch := make(chan prometheus.Metric, 16)
	n := e.emitPortStats(ch, res)
	close(ch)
	if n != 8 {
		t.Fatalf("emitted %d series, want 8", n)
	}
	for m := range ch {
		d := &dto.Metric{}
		if err := m.Write(d); err != nil {
			t.Fatalf("write metric: %v", err)
		}
		if got := labels(d)["port"]; got != "iface-uuid-1" {
			t.Fatalf("port label with sbLoaded=false = %q, want iface-uuid-1", got)
		}
	}
}
