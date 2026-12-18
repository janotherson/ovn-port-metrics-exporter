// SPDX-License-Identifier: Apache-2.0

package collector

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	"github.com/janotherson/ovn-port-metrics-exporter/internal/config"
	"github.com/janotherson/ovn-port-metrics-exporter/internal/ofclient"
	"github.com/janotherson/ovn-port-metrics-exporter/internal/state"
)

// collect drains a metric channel into decoded dto metrics.
func collect(t *testing.T, ch <-chan prometheus.Metric) []*dto.Metric {
	t.Helper()
	var out []*dto.Metric
	for m := range ch {
		d := &dto.Metric{}
		if err := m.Write(d); err != nil {
			t.Fatalf("write metric: %v", err)
		}
		out = append(out, d)
	}
	return out
}

// labels extracts label name->value from a dto metric.
func labels(d *dto.Metric) map[string]string {
	m := map[string]string{}
	for _, lp := range d.GetLabel() {
		m[lp.GetName()] = lp.GetValue()
	}
	return m
}

// namedMetric pairs a decoded dto metric with the exact Desc pointer it was
// emitted on (MustNewConstMetric passes the desc through unchanged), so
// tests can tell metric families apart instead of guessing from labels.
type namedMetric struct {
	desc *prometheus.Desc
	d    *dto.Metric
}

// collectNamed drains a metric channel keeping the emitted Desc pointer.
func collectNamed(t *testing.T, ch <-chan prometheus.Metric) []namedMetric {
	t.Helper()
	var out []namedMetric
	for m := range ch {
		d := &dto.Metric{}
		if err := m.Write(d); err != nil {
			t.Fatalf("write metric: %v", err)
		}
		out = append(out, namedMetric{desc: m.Desc(), d: d})
	}
	return out
}

func mustOpenStackCMS(t *testing.T) state.CMS {
	t.Helper()
	cms, err := state.NewCMS("openstack")
	if err != nil {
		t.Fatalf("NewCMS(openstack): %v", err)
	}
	return cms
}

func TestInfoEmitted(t *testing.T) {
	cfg := &config.Config{CMS: "openstack", VMPortsEnabled: true}
	e := New(cfg, slog.New(slog.NewTextHandler(os.Stderr, nil)))

	portA := &state.Port{UUID: "a", LogicalPort: "lrp-x", Type: "patch", TunnelKey: 1, DPKey: 7,
		ExternalIDs: map[string]string{"neutron:network_name": "probe-net-2"}}
	// Switch-side patch port (the LSP) carries neutron:cidrs.
	lspA := &state.Port{UUID: "a2", LogicalPort: "x", Type: "patch", TunnelKey: 1, DPKey: 5,
		ExternalIDs: map[string]string{"neutron:cidrs": "192.0.2.1/24 fd00::1/64"}}
	portB := &state.Port{UUID: "b", LogicalPort: "vm1", Type: "", TunnelKey: 8, DPKey: 5, Chassis: "ch-b",
		ExternalIDs: map[string]string{"neutron:project_id": "proj", "neutron:device_id": "inst-1", "neutron:cidrs": "192.0.2.15/24"}}
	st := &state.State{
		ChassisID:         "test-ch",
		ChassisNameByUUID: map[string]string{"ch-b": "test-ch"},
		Datapaths: map[uint64]*state.Datapath{
			7: {TunnelKey: 7, Type: "logical-router", Name: "neutron-r1", Name2: "dummy"},
			5: {TunnelKey: 5, Type: "logical-switch", Name: "neutron-n1", Name2: "probe-net-2"},
		},
		PortByUUID: map[string]*state.Port{"a": portA, "a2": lspA, "b": portB},
		PortByName: map[string]*state.Port{"lrp-x": portA, "x": lspA, "vm1": portB},
		PortByDP:   map[uint64][]*state.Port{7: {portA}, 5: {portB}},
	}
	st.SetCMS(e.cms)

	ch := make(chan prometheus.Metric, 200)
	go func() {
		e.emitRouterInfo(ch, &scrapeResult{st: st}, "test-ch")
		e.emitVMInfo(ch, &scrapeResult{st: st}, "test-ch")
		close(ch)
	}()
	metrics := collectNamed(t, ch)

	var routerInfo, vmInfo *dto.Metric
	for _, m := range metrics {
		switch m.desc {
		case e.routerInfo:
			if labels(m.d)["port"] == "lrp-x" {
				routerInfo = m.d
			}
		case e.vmInfo:
			if labels(m.d)["port"] == "vm1" {
				vmInfo = m.d
			}
		}
	}
	if len(metrics) != 2 || routerInfo == nil || vmInfo == nil {
		t.Fatalf("expected exactly 2 info metrics (lrp-x, vm1), got %d: %+v", len(metrics), metrics)
	}

	rl := labels(routerInfo)
	if rl["network"] != "probe-net-2" || rl["router"] != "dummy" {
		t.Errorf("router info labels = %v, want network=probe-net-2 router=dummy", rl)
	}
	if want := "192.0.2.1/24,fd00::1/64"; rl["addresses"] != want {
		t.Errorf("router info addresses = %q, want %q", rl["addresses"], want)
	}
	vl := labels(vmInfo)
	if vl["network"] != "probe-net-2" || vl["project_id"] != "proj" || vl["device_id"] != "inst-1" {
		t.Errorf("vm info labels = %v, want network=probe-net-2 project_id=proj device_id=inst-1", vl)
	}
	if want := "192.0.2.15/24"; vl["addresses"] != want {
		t.Errorf("vm info addresses = %q, want %q", vl["addresses"], want)
	}
}

func TestRouterPortAddressesChassisredirect(t *testing.T) {
	lsp := &state.Port{UUID: "a2", LogicalPort: "x", Type: "patch", DPKey: 5,
		ExternalIDs: map[string]string{"neutron:cidrs": "10.0.0.1/24 10.0.0.1/24"}}
	lrp := &state.Port{UUID: "a", LogicalPort: "lrp-x", Type: "patch", DPKey: 7}
	cr := &state.Port{UUID: "b", LogicalPort: "cr-lrp-x", Type: "chassisredirect", DPKey: 7}
	st := &state.State{
		Datapaths: map[uint64]*state.Datapath{
			5: {TunnelKey: 5, Type: "logical-switch"},
			7: {TunnelKey: 7, Type: "logical-router"},
		},
		PortByName: map[string]*state.Port{"lrp-x": lrp, "x": lsp},
	}
	st.SetCMS(mustOpenStackCMS(t))
	got := st.RouterPortAddresses(cr)
	if len(got) != 1 || got[0] != "10.0.0.1/24" {
		t.Errorf("RouterPortAddresses(cr) = %v, want [10.0.0.1/24] (dedup via LSP peer)", got)
	}
	// Direct patch (router-side) port resolves through the lrp- convention.
	got = st.RouterPortAddresses(lrp)
	if len(got) != 1 || got[0] != "10.0.0.1/24" {
		t.Errorf("RouterPortAddresses(lrp) = %v, want [10.0.0.1/24]", got)
	}
}

// TestRouterPortNetworkPeerSwitchWins pins the semantic network resolution:
// the network label comes from DisplayName of the PEER logical-switch
// datapath (same label space as the VM-side ovn_vm_port_info network), NOT from
// the LRP's own neutron:network_name external id — on live neutron the LRP
// ext-id ("neutron-<uuid>") differs from the LS name2
// ("<name>-<uuid_nodashes>") and the two label spaces are disjoint. The
// ext-id is only a fallback when the peer switch cannot be resolved.
func TestRouterPortNetworkPeerSwitchWins(t *testing.T) {
	const switchName2 = "net-00000000000000000000000000000001"
	const lrpExtID = "neutron-aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

	lrp := &state.Port{UUID: "a", LogicalPort: "lrp-x", Type: "patch", DPKey: 7,
		ExternalIDs: map[string]string{"neutron:network_name": lrpExtID}}
	cr := &state.Port{UUID: "b", LogicalPort: "cr-lrp-x", Type: "chassisredirect", DPKey: 7}
	lsp := &state.Port{UUID: "a2", LogicalPort: "x", Type: "patch", DPKey: 5}
	lr := &state.Datapath{TunnelKey: 7, Type: "logical-router", Name: "neutron-r1", Name2: "router-1"}
	sw := &state.Datapath{TunnelKey: 5, Type: "logical-switch", Name: "neutron-n1", Name2: switchName2}
	st := &state.State{
		Datapaths:  map[uint64]*state.Datapath{7: lr, 5: sw},
		PortByName: map[string]*state.Port{"lrp-x": lrp, "cr-lrp-x": cr, "x": lsp},
		PortByDP:   map[uint64][]*state.Port{7: {lrp, cr}, 5: {lsp}},
	}
	st.SetCMS(mustOpenStackCMS(t))

	for _, p := range []*state.Port{lrp, cr} {
		if got := st.RouterPortNetwork(p); got != switchName2 {
			t.Errorf("RouterPortNetwork(%s) = %q, want peer-switch DisplayName %q", p.LogicalPort, got, switchName2)
		}
	}
	// Fallback: unresolvable peer -> the port's own ext-id.
	orphan := &state.Port{UUID: "c", LogicalPort: "lrp-orphan", Type: "patch", DPKey: 7,
		ExternalIDs: map[string]string{"neutron:network_name": lrpExtID}}
	if got := st.RouterPortNetwork(orphan); got != lrpExtID {
		t.Errorf("RouterPortNetwork(orphan) = %q, want ext-id fallback %q", got, lrpExtID)
	}
	// Ingress join LSPs live on the switch datapath directly.
	if got := st.RouterPortNetwork(lsp); got != switchName2 {
		t.Errorf("RouterPortNetwork(join LSP) = %q, want own switch DisplayName %q", got, switchName2)
	}
}

// TestRouterInfoNetworkPeerSwitchWins checks the emitRouterInfo wiring: the
// ovn_router_port_info series carries the peer-switch DisplayName even when the
// LRP's own neutron:network_name external id differs.
func TestRouterInfoNetworkPeerSwitchWins(t *testing.T) {
	e := New(&config.Config{CMS: "openstack"}, slog.New(slog.NewTextHandler(os.Stderr, nil)))

	lrp := &state.Port{UUID: "a", LogicalPort: "lrp-x", Type: "patch", TunnelKey: 1, DPKey: 7,
		ExternalIDs: map[string]string{"neutron:network_name": "neutron-aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}}
	lsp := &state.Port{UUID: "a2", LogicalPort: "x", Type: "patch", TunnelKey: 1, DPKey: 5}
	lr := &state.Datapath{TunnelKey: 7, Type: "logical-router", Name: "neutron-r1", Name2: "router-1"}
	sw := &state.Datapath{TunnelKey: 5, Type: "logical-switch", Name: "neutron-n1",
		Name2: "net-00000000000000000000000000000001"}
	st := &state.State{
		Datapaths:  map[uint64]*state.Datapath{7: lr, 5: sw},
		PortByName: map[string]*state.Port{"lrp-x": lrp, "x": lsp},
		PortByDP:   map[uint64][]*state.Port{7: {lrp}},
	}
	st.SetCMS(e.cms)

	ch := make(chan prometheus.Metric, 8)
	go func() {
		e.emitRouterInfo(ch, &scrapeResult{st: st}, "test-ch")
		close(ch)
	}()
	metrics := collect(t, ch)
	if len(metrics) != 1 {
		t.Fatalf("want exactly 1 router info metric, got %d", len(metrics))
	}
	l := labels(metrics[0])
	if l["network"] != sw.Name2 {
		t.Errorf("router info network = %q, want peer-switch DisplayName %q", l["network"], sw.Name2)
	}
}

func TestInfoFiltersNonRouterPorts(t *testing.T) {
	e := New(&config.Config{}, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	portL := &state.Port{UUID: "l", LogicalPort: "lsp-local", Type: "localnet", TunnelKey: 2, DPKey: 7}
	st := &state.State{
		Datapaths: map[uint64]*state.Datapath{
			7: {TunnelKey: 7, Type: "logical-router", Name2: "router-1"},
		},
		PortByUUID: map[string]*state.Port{"l": portL},
		PortByDP:   map[uint64][]*state.Port{7: {portL}},
	}
	ch := make(chan prometheus.Metric, 8)
	go func() {
		n := e.emitRouterInfo(ch, &scrapeResult{st: st}, "test-ch")
		if n != 0 {
			t.Errorf("emitRouterInfo = %d, want 0 for localnet-only datapath", n)
		}
		close(ch)
	}()
	if got := len(collect(t, ch)); got != 0 {
		t.Fatalf("expected no metrics for localnet port, got %d", got)
	}
}

func TestVMInfoOnlyLocalPorts(t *testing.T) {
	e := New(&config.Config{}, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	local := &state.Port{UUID: "l1", LogicalPort: "vm-local", Type: "", TunnelKey: 2, DPKey: 5, Chassis: "ch-1"}
	remote := &state.Port{UUID: "l2", LogicalPort: "vm-remote", Type: "", TunnelKey: 3, DPKey: 5, Chassis: "ch-2"}
	st := &state.State{
		ChassisID:         "host-1",
		ChassisNameByUUID: map[string]string{"ch-1": "host-1", "ch-2": "host-2"},
		Datapaths:         map[uint64]*state.Datapath{5: {TunnelKey: 5, Type: "logical-switch"}},
		PortByUUID:        map[string]*state.Port{"l1": local, "l2": remote},
	}
	ch := make(chan prometheus.Metric, 8)
	go func() {
		n := e.emitVMInfo(ch, &scrapeResult{st: st}, "host-1")
		if n != 1 {
			t.Errorf("emitVMInfo = %d, want 1 (only the local port)", n)
		}
		close(ch)
	}()
	metrics := collect(t, ch)
	if len(metrics) != 1 || labels(metrics[0])["port"] != "vm-local" {
		t.Fatalf("expected only vm-local info series, got %+v", metrics)
	}
}

func TestRouterInfoEmittedByEveryChassis(t *testing.T) {
	// Router info must have no election: every exporter emits the full
	// chassis-global inventory labeled with its own chassis, so a dead
	// exporter cannot take inventory data down with it. Same state, two
	// chassis -> both emit the same port set.
	e := New(&config.Config{}, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	st := &state.State{
		Datapaths: map[uint64]*state.Datapath{7: {TunnelKey: 7, Type: "logical-router", Name: "r", Name2: "router-1"}},
		PortByDP: map[uint64][]*state.Port{7: {
			{UUID: "p1", LogicalPort: "lrp-1", Type: "patch", TunnelKey: 8, DPKey: 7},
		}},
	}
	for _, chassis := range []string{"host-1", "host-2"} {
		ch := make(chan prometheus.Metric, 8)
		go func() {
			if n := e.emitRouterInfo(ch, &scrapeResult{st: st}, chassis); n != 1 {
				t.Errorf("emitRouterInfo on %s = 1? got %d", chassis, n)
			}
			close(ch)
		}()
		metrics := collect(t, ch)
		if len(metrics) != 1 || labels(metrics[0])["chassis"] != chassis || labels(metrics[0])["port"] != "lrp-1" {
			t.Fatalf("chassis %s: expected lrp-1 info labeled with its own chassis, got %+v", chassis, metrics)
		}
	}
}

func TestChassisOverride(t *testing.T) {
	// Chassis identity comes from the local OVS DB (res.ovs), independent
	// of SB availability: a failed/budget-skipped SB load (st == nil) must
	// not relabel the whole cycle as unknown.
	res := &scrapeResult{ovs: &state.State{ChassisID: "sys-id"}}

	e := New(&config.Config{}, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if got := e.chassisLabel(res); got != "sys-id" {
		t.Errorf("default chassis = %q, want sys-id", got)
	}
	if got := e.chassisLabel(&scrapeResult{ovs: res.ovs, st: nil}); got != "sys-id" {
		t.Errorf("chassis with SB failed = %q, want sys-id", got)
	}

	e = New(&config.Config{Chassis: "override"}, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if got := e.chassisLabel(res); got != "override" {
		t.Errorf("overridden chassis = %q, want override", got)
	}

	// OVS DB load failure: no identity source at all.
	e = New(&config.Config{}, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if got := e.chassisLabel(&scrapeResult{}); got != "unknown" {
		t.Errorf("chassis without OVS DB = %q, want unknown", got)
	}
}

func TestEmitRouterAggregation(t *testing.T) {
	e := New(&config.Config{CMS: "openstack", Chassis: "override-ch", TrafficChassisRollup: true}, slog.New(slog.NewTextHandler(os.Stderr, nil)))

	st := &state.State{
		Datapaths: map[uint64]*state.Datapath{
			7: {TunnelKey: 7, Type: "logical-router", Name: "r", Name2: "router-1"},
		},
		PortByKey: map[state.DPPortKey]*state.Port{
			{DPKey: 7, PortKey: 1}: {UUID: "a", LogicalPort: "lrp-x", Type: "patch", TunnelKey: 1, DPKey: 7,
				ExternalIDs: map[string]string{"neutron:network_name": "probe-net"}},
			{DPKey: 7, PortKey: 2}: {UUID: "b", LogicalPort: "lrp-y", Type: "patch", TunnelKey: 2, DPKey: 7,
				ExternalIDs: map[string]string{"neutron:network_name": "probe-net-2"}},
		},
	}
	st.SetCMS(e.cms)
	oxm := func(meta uint64, reg15 uint32) ofclient.OXM {
		mb := make([]byte, 8)
		rb := make([]byte, 4)
		binary.BigEndian.PutUint64(mb, meta)
		binary.BigEndian.PutUint32(rb, reg15)
		return ofclient.OXM{0x80000408: mb, 0x00011E04: rb} // metadata, reg15
	}
	// Two clone flows for the same port must aggregate into one counter pair;
	// a second LRP of the same router must roll up into the same
	// (router, direction) series.
	res := &scrapeResult{
		st:       st,
		routerOK: true,
		flows65: []ofclient.FlowStat{
			{PacketCount: 10, ByteCount: 100, Match: oxm(7, 1), HasClone: true},
			{PacketCount: 5, ByteCount: 50, Match: oxm(7, 1), HasClone: true},
			{PacketCount: 7, ByteCount: 70, Match: oxm(7, 2), HasClone: true},
		},
	}

	ch := make(chan prometheus.Metric, 32)
	go func() {
		// 4 per-port series (2 ports x packets/bytes) + 2 object rollup
		// series + 4 network-tier rollup series (2 networks x
		// packets/bytes, both ports share "egress").
		n := e.emitRouter(ch, res)
		if n != 10 {
			t.Errorf("emitRouter = %d series, want 10", n)
		}
		close(ch)
	}()
	metrics := collectNamed(t, ch)
	if len(metrics) != 10 {
		t.Fatalf("expected 10 aggregated metrics, got %d", len(metrics))
	}
	// Exact metric family: the rollup must be emitted on ovn_router_traffic_*
	// descs, not on the per-port ovn_port_traffic_* descs with an empty
	// port label.
	byDesc := map[*prometheus.Desc][]*dto.Metric{}
	for _, m := range metrics {
		byDesc[m.desc] = append(byDesc[m.desc], m.d)
	}
	if len(byDesc[e.routerPkts]) != 1 || len(byDesc[e.routerByts]) != 1 {
		t.Fatalf("want exactly 1 rollup series per family, got packets=%d bytes=%d",
			len(byDesc[e.routerPkts]), len(byDesc[e.routerByts]))
	}
	if len(byDesc[e.netPkts]) != 2 || len(byDesc[e.netByts]) != 2 {
		t.Fatalf("want exactly 2 network rollup series per family, got packets=%d bytes=%d",
			len(byDesc[e.netPkts]), len(byDesc[e.netByts]))
	}
	if len(byDesc[e.trafficPkts]) != 2 || len(byDesc[e.trafficByts]) != 2 {
		t.Fatalf("want exactly 2 per-port series per family, got packets=%d bytes=%d",
			len(byDesc[e.trafficPkts]), len(byDesc[e.trafficByts]))
	}
	// Rollup sums both ports of the router: packets 10+5+7, bytes 100+50+70.
	l := labels(byDesc[e.routerPkts][0])
	if _, hasKind := l["kind"]; hasKind || l["chassis"] != "override-ch" ||
		l["router"] != "router-1" || l["direction"] != "egress" {
		t.Errorf("unexpected rollup labels: %v", l)
	}
	if got := byDesc[e.routerPkts][0].GetCounter().GetValue(); got != 22 {
		t.Errorf("rollup packets = %v, want 22", got)
	}
	l = labels(byDesc[e.routerByts][0])
	if _, hasKind := l["kind"]; hasKind || l["chassis"] != "override-ch" ||
		l["router"] != "router-1" || l["direction"] != "egress" {
		t.Errorf("unexpected rollup labels: %v", l)
	}
	if got := byDesc[e.routerByts][0].GetCounter().GetValue(); got != 220 {
		t.Errorf("rollup bytes = %v, want 220", got)
	}
	// Per-port series stay separate: lrp-x 15/150, lrp-y 7/70.
	wantPort := map[string][2]float64{"lrp-x": {15, 150}, "lrp-y": {7, 70}}
	for _, m := range metrics {
		l := labels(m.d)
		if m.desc != e.trafficPkts && m.desc != e.trafficByts {
			continue
		}
		if l["kind"] != "router" || l["chassis"] != "override-ch" ||
			l["router"] != "router-1" || l["direction"] != "egress" {
			t.Errorf("unexpected per-port labels: %v", l)
		}
		w, ok := wantPort[l["port"]]
		if !ok {
			t.Errorf("unexpected port label %q", l["port"])
			continue
		}
		var got float64
		if m.desc == e.trafficPkts {
			got = m.d.GetCounter().GetValue()
			if got != w[0] {
				t.Errorf("port %s packets = %v, want %v", l["port"], got, w[0])
			}
		} else {
			got = m.d.GetCounter().GetValue()
			if got != w[1] {
				t.Errorf("port %s bytes = %v, want %v", l["port"], got, w[1])
			}
		}
	}
}

func TestEmitTableStatsFiltering(t *testing.T) {
	e := New(&config.Config{}, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	res := &scrapeResult{
		tableStats: []ofclient.TableStat{
			{TableID: 16, ActiveCount: 5, LookupCount: 100, MatchedCount: 50}, // OVN pipeline table
			{TableID: 8},                   // OVN pipeline table, all-zero: still emitted
			{TableID: 253},                 // empty unnamed high slot: skipped
			{TableID: 120, LookupCount: 7}, // unknown but busy: emitted
			{TableID: 86, ActiveCount: 1},  // beyond the reference, active: emitted
		},
	}
	ch := make(chan prometheus.Metric, 64)
	go func() {
		if n := e.emitTableStats(ch, res, "test-ch"); n != 12 {
			t.Errorf("emitTableStats = %d series, want 12 (4 tables x 3, one skipped)", n)
		}
		close(ch)
	}()
	metrics := collectNamed(t, ch)
	if len(metrics) != 12 {
		t.Fatalf("expected 12 metrics, got %d", len(metrics))
	}
	byDesc := map[*prometheus.Desc][]*dto.Metric{}
	for _, m := range metrics {
		byDesc[m.desc] = append(byDesc[m.desc], m.d)
	}
	var tables []string
	for _, d := range byDesc[e.bridgeTableFlows] {
		tables = append(tables, labels(d)["table"])
	}
	sort.Strings(tables)
	want := []string{"120", "16", "8", "86"}
	if !reflect.DeepEqual(tables, want) {
		t.Errorf("emitted tables = %v, want %v", tables, want)
	}
	// Sanity: the empty high slot (253) must not appear in any family.
	for _, desc := range []*prometheus.Desc{e.bridgeTableFlows, e.bridgeTableLookups, e.bridgeTableMatched} {
		for _, d := range byDesc[desc] {
			if labels(d)["table"] == "253" {
				t.Errorf("empty unnamed table 253 must be filtered out")
			}
		}
	}
}

func TestEmitVMAggregation(t *testing.T) {
	e := New(&config.Config{CMS: "openstack", Chassis: "override-ch", TrafficChassisRollup: true}, slog.New(slog.NewTextHandler(os.Stderr, nil)))

	// One logical switch with one local VIF; ofport 8 maps to the OVS
	// interface backing the logical port (needed for delivery checks and
	// the table-0 in_port path).
	vm := &state.Port{UUID: "c", LogicalPort: "vm1", Type: "", TunnelKey: 8, DPKey: 5, Chassis: "test-ch",
		ExternalIDs: map[string]string{"neutron:network_name": "probe-net"}}
	st := &state.State{
		ChassisID: "test-ch",
		Datapaths: map[uint64]*state.Datapath{
			5: {TunnelKey: 5, Type: "logical-switch", Name: "n", Name2: "probe-net"},
		},
		PortByKey: map[state.DPPortKey]*state.Port{
			{DPKey: 5, PortKey: 8}: vm,
		},
		PortByName: map[string]*state.Port{"vm1": vm},
		IfByOfPort: map[int64]string{8: "vm1"},
	}
	st.SetCMS(e.cms)
	oxm := func(meta uint64, reg15 uint32) ofclient.OXM {
		mb := make([]byte, 8)
		rb := make([]byte, 4)
		binary.BigEndian.PutUint64(mb, meta)
		binary.BigEndian.PutUint32(rb, reg15)
		return ofclient.OXM{0x80000408: mb, 0x00011E04: rb} // metadata, reg15
	}
	inPort := make([]byte, 4)
	binary.BigEndian.PutUint32(inPort, 8)
	res := &scrapeResult{
		st: st,
		// Inbound: plain table-65 delivery flow (no clone) to the local VIF.
		flows65: []ofclient.FlowStat{
			{PacketCount: 3, ByteCount: 30, Match: oxm(5, 8), OutputPorts: []uint16{8}},
		},
		// Outbound: table-0 priority-100 in_port flow from the local VIF.
		flows0: []ofclient.FlowStat{
			{PacketCount: 4, ByteCount: 40, Match: ofclient.OXM{0x80000004: inPort}, Priority: 100},
		},
	}

	ch := make(chan prometheus.Metric, 32)
	go func() {
		// 4 per-port series (2 directions x packets/bytes) + 4 object
		// rollup series (2 directions x packets/bytes) + 4 network-tier
		// rollup series (1 network x 2 directions x packets/bytes).
		n := e.emitVM(ch, res)
		if n != 12 {
			t.Errorf("emitVM = %d series, want 12", n)
		}
		close(ch)
	}()
	metrics := collectNamed(t, ch)
	if len(metrics) != 12 {
		t.Fatalf("expected 12 aggregated metrics, got %d", len(metrics))
	}
	byDesc := map[*prometheus.Desc][]*dto.Metric{}
	for _, m := range metrics {
		byDesc[m.desc] = append(byDesc[m.desc], m.d)
	}
	if len(byDesc[e.netPkts]) != 2 || len(byDesc[e.netByts]) != 2 {
		t.Fatalf("want 2 network rollup series per family (ingress+egress), got packets=%d bytes=%d",
			len(byDesc[e.netPkts]), len(byDesc[e.netByts]))
	}
	if len(byDesc[e.vmChassisPkts]) != 2 || len(byDesc[e.vmChassisByts]) != 2 {
		t.Fatalf("want 2 rollup series per family (ingress+egress), got packets=%d bytes=%d",
			len(byDesc[e.vmChassisPkts]), len(byDesc[e.vmChassisByts]))
	}
	if len(byDesc[e.trafficPkts]) != 2 || len(byDesc[e.trafficByts]) != 2 {
		t.Fatalf("want 2 per-port series per family (ingress+egress), got packets=%d bytes=%d",
			len(byDesc[e.trafficPkts]), len(byDesc[e.trafficByts]))
	}
	// Rollup: one series per direction, only chassis + direction labels.
	wantRollup := map[string][2]float64{"ingress": {3, 30}, "egress": {4, 40}}
	for _, m := range metrics {
		if m.desc != e.vmChassisPkts && m.desc != e.vmChassisByts {
			continue
		}
		l := labels(m.d)
		if _, hasKind := l["kind"]; hasKind {
			t.Errorf("ovn_chassis_vm_traffic_* must not have kind label: %v", l)
		}
		if _, hasRouter := l["router"]; hasRouter {
			t.Errorf("ovn_chassis_vm_traffic_* must not have router label: %v", l)
		}
		if l["chassis"] != "override-ch" {
			t.Errorf("unexpected rollup labels: %v", l)
		}
		w, ok := wantRollup[l["direction"]]
		if !ok {
			t.Errorf("unexpected direction label %q", l["direction"])
			continue
		}
		var got float64
		if m.desc == e.vmChassisPkts {
			got = m.d.GetCounter().GetValue()
			if got != w[0] {
				t.Errorf("rollup %s packets = %v, want %v", l["direction"], got, w[0])
			}
		} else {
			got = m.d.GetCounter().GetValue()
			if got != w[1] {
				t.Errorf("rollup %s bytes = %v, want %v", l["direction"], got, w[1])
			}
		}
	}
}

// TestScrapeNetdevOnSessionFailure verifies that a broken bridge mgmt
// socket (session-open failure) degrades the OF sections but still runs
// the netdev phase: ovn_netdev_* data is a local sysfs read independent
// of the OF session and must not silently vanish.
func TestScrapeNetdevOnSessionFailure(t *testing.T) {
	sysfs := t.TempDir()
	stats := filepath.Join(sysfs, "genev_sys_0", "statistics")
	if err := os.MkdirAll(stats, 0o755); err != nil {
		t.Fatal(err)
	}
	for key, v := range map[string]string{
		"rx_dropped": "3", "tx_dropped": "4", "rx_errors": "5", "tx_errors": "6",
	} {
		if err := os.WriteFile(filepath.Join(stats, key), []byte(v+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Nonexistent rundir: the OVS DB and the bridge mgmt socket are both
	// unavailable, so OpenSession fails and the traffic sections degrade.
	cfg := &config.Config{
		Bridge:               "br-test",
		OvsRundir:            filepath.Join(t.TempDir(), "missing"),
		NetdevSysfs:          sysfs,
		RouterPortsEnabled:   true,
		VMPortsEnabled:       true,
		OfAggregateEnabled:   true,
		InternalPortsEnabled: true,
	}
	e := New(cfg, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	res := e.scrape(t.Context())

	if res.errs["of-session"] == nil {
		t.Error("expected the session-open failure to be recorded as errs[of-session]")
	}
	if res.routerOK || res.vmOK {
		t.Error("router/vm sections must be degraded (up=0) on session-open failure")
	}
	if len(res.netdev) != 1 {
		t.Fatalf("netdev stats must still be collected on session-open failure, got %d entries", len(res.netdev))
	}
	if res.netdev[0].Name != "genev_sys_0" {
		t.Errorf("netdev name = %q, want genev_sys_0", res.netdev[0].Name)
	}
	if got := res.netdev[0].Stats["rx_dropped"]; got != 3 {
		t.Errorf("netdev rx_dropped = %v, want 3", got)
	}
	if res.errs["netdev"] != nil {
		t.Errorf("unexpected netdev error: %v", res.errs["netdev"])
	}
	if res.durNetdev <= 0 {
		t.Errorf("netdev phase duration = %v, want > 0", res.durNetdev)
	}
}

// TestCollectNoDuplicateFIPPhaseOnSessionFailure pins the MAJOR regression:
// with --traffic.fip in auto-detect mode and a dead bridge mgmt socket, the
// failed session leaves the FIP table pair unresolved (fipAllDump=false,
// fipDnatT=fipSnatT=0); the phase emission used to write phase="0_dump"
// TWICE with identical label sets, which the Prometheus registry rejects —
// every scrape returned 500 and ALL metrics were lost while the socket was
// down. A full Gather must succeed and emit no per-table FIP dump phase at
// all (dumps that never ran emit no phase series).
func TestCollectNoDuplicateFIPPhaseOnSessionFailure(t *testing.T) {
	cfg := &config.Config{
		Bridge:     "br-test",
		OvsRundir:  filepath.Join(t.TempDir(), "missing"),
		FIPEnabled: true, // auto-detect mode: TableFIPDnat/TableFIPSnat left at 0
	}
	e := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	reg := prometheus.NewRegistry()
	if err := reg.Register(e); err != nil {
		t.Fatalf("register: %v", err)
	}
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather failed on a failed-OF-session scrape (duplicate series?): %v", err)
	}
	zeroDump := 0
	for _, mf := range mfs {
		if mf.GetName() != "ovn_port_metrics_phase_duration_seconds" {
			continue
		}
		for _, m := range mf.GetMetric() {
			for _, lp := range m.GetLabel() {
				if lp.GetName() == "phase" && lp.GetValue() == "0_dump" {
					zeroDump++
				}
			}
		}
	}
	if zeroDump != 0 {
		t.Errorf("phase=\"0_dump\" emitted %d times with an unresolved FIP pair, want 0", zeroDump)
	}
	// The degraded section is still observable: up{section="fip"}=0.
	up := 0.0
	found := false
	for _, mf := range mfs {
		if mf.GetName() != "ovn_port_metrics_up" {
			continue
		}
		for _, m := range mf.GetMetric() {
			var section string
			for _, lp := range m.GetLabel() {
				if lp.GetName() == "section" {
					section = lp.GetValue()
				}
			}
			if section == "fip" {
				found = true
				up = m.GetGauge().GetValue()
			}
		}
	}
	if !found || up != 0 {
		t.Errorf("up{section=\"fip\"} = %v (found=%v), want 0", up, found)
	}
}

// TestNetworkRollupsRouterAndVM pins the network-tier rollup families
// (ovn_network_traffic_{packets,bytes}_total): aggregated per
// (kind, network, direction) from the SAME flow pass, values equal to the
// sum of their member ports, and emitted on their own descs.
func TestNetworkRollupsRouterAndVM(t *testing.T) {
	e := New(&config.Config{CMS: "openstack", Chassis: "ch-1", TrafficChassisRollup: true}, slog.New(slog.NewTextHandler(os.Stderr, nil)))

	lrpA := &state.Port{UUID: "a", LogicalPort: "lrp-a", Type: "patch", TunnelKey: 1, DPKey: 7,
		ExternalIDs: map[string]string{"neutron:network_name": "net-a"}}
	lrpB := &state.Port{UUID: "b", LogicalPort: "lrp-b", Type: "patch", TunnelKey: 2, DPKey: 7,
		ExternalIDs: map[string]string{"neutron:network_name": "net-a"}}
	// Peer LSPs so the ingress flows resolve (logical-switch side); the
	// ingress network label comes from the switch-side port's
	// neutron:network_name.
	lspA := &state.Port{UUID: "a2", LogicalPort: "a", Type: "patch", TunnelKey: 1, DPKey: 5,
		ExternalIDs: map[string]string{"neutron:network_name": "net-a"}}
	lspB := &state.Port{UUID: "b2", LogicalPort: "b", Type: "patch", TunnelKey: 2, DPKey: 5,
		ExternalIDs: map[string]string{"neutron:network_name": "net-a"}}
	lr := &state.Datapath{TunnelKey: 7, Type: "logical-router", Name: "r", Name2: "router-1"}
	sw := &state.Datapath{TunnelKey: 5, Type: "logical-switch", Name: "n", Name2: "net-a"}
	st := &state.State{
		Datapaths: map[uint64]*state.Datapath{7: lr, 5: sw},
		PortByKey: map[state.DPPortKey]*state.Port{
			{DPKey: 7, PortKey: 1}: lrpA,
			{DPKey: 7, PortKey: 2}: lrpB,
			{DPKey: 5, PortKey: 1}: lspA,
			{DPKey: 5, PortKey: 2}: lspB,
		},
		PortByName: map[string]*state.Port{"lrp-a": lrpA, "lrp-b": lrpB},
	}
	st.SetCMS(e.cms)
	oxm := func(meta uint64, reg15 uint32) ofclient.OXM {
		mb := make([]byte, 8)
		rb := make([]byte, 4)
		binary.BigEndian.PutUint64(mb, meta)
		binary.BigEndian.PutUint32(rb, reg15)
		return ofclient.OXM{0x80000408: mb, 0x00011E04: rb} // metadata, reg15
	}
	res := &scrapeResult{
		st: st,
		// Router: ingress (join LSP side) and egress (LRP side) of net-a.
		flows65: []ofclient.FlowStat{
			{PacketCount: 10, ByteCount: 100, Match: oxm(7, 1), HasClone: true},
			{PacketCount: 5, ByteCount: 50, Match: oxm(7, 2), HasClone: true},
			{PacketCount: 3, ByteCount: 30, Match: oxm(5, 1), HasClone: true},
			{PacketCount: 4, ByteCount: 40, Match: oxm(5, 2), HasClone: true},
		},
	}

	ch := make(chan prometheus.Metric, 64)
	go func() {
		e.emitRouter(ch, res)
		close(ch)
	}()
	byDesc := map[*prometheus.Desc][]*dto.Metric{}
	for _, m := range collectNamed(t, ch) {
		byDesc[m.desc] = append(byDesc[m.desc], m.d)
	}

	want := map[string][2]float64{
		// egress: lrp-a (10/100) + lrp-b (5/50); ingress: lsp-a (3/30) +
		// lsp-b (4/40) — both switch-side ports resolve to router-1.
		"egress":  {15, 150},
		"ingress": {7, 70},
	}
	if len(byDesc[e.netPkts]) != 2 || len(byDesc[e.netByts]) != 2 {
		t.Fatalf("want 2 network rollup series per family, got packets=%d bytes=%d",
			len(byDesc[e.netPkts]), len(byDesc[e.netByts]))
	}
	for _, m := range append(append([]*dto.Metric{}, byDesc[e.netPkts]...), byDesc[e.netByts]...) {
		l := labels(m)
		if l["kind"] != "router" || l["chassis"] != "ch-1" || l["network"] != "net-a" {
			t.Errorf("unexpected network rollup labels: %v", l)
		}
		if _, ok := want[l["direction"]]; !ok {
			t.Errorf("unexpected direction %q", l["direction"])
		}
	}

	// Compare values per family/direction explicitly (map iteration order
	// is random, so key by direction+family).
	get := func(desc *prometheus.Desc, dir string) float64 {
		for _, m := range byDesc[desc] {
			if labels(m)["direction"] == dir {
				return m.GetCounter().GetValue()
			}
		}
		t.Fatalf("no %v series for direction %q", desc, dir)
		return 0
	}
	for dir, w := range want {
		if got := get(e.netPkts, dir); got != w[0] {
			t.Errorf("net rollup %s packets = %v, want %v", dir, got, w[0])
		}
		if got := get(e.netByts, dir); got != w[1] {
			t.Errorf("net rollup %s bytes = %v, want %v", dir, got, w[1])
		}
	}
}

// TestChassisRollupDisabled pins the --traffic.chassis-rollup=false
// behavior: the per-chassis network-tier rollup families
// (ovn_network_traffic_*) and the router rollups
// (ovn_router_traffic_*) are not emitted, while the per-port
// families and the VM chassis totals (ovn_chassis_vm_traffic_*) stay.
func TestChassisRollupDisabled(t *testing.T) {
	e := New(&config.Config{CMS: "openstack", Chassis: "ch-1", TrafficChassisRollup: false}, slog.New(slog.NewTextHandler(os.Stderr, nil)))

	lrp := &state.Port{UUID: "a", LogicalPort: "lrp-a", Type: "patch", TunnelKey: 1, DPKey: 7,
		ExternalIDs: map[string]string{"neutron:network_name": "net-a"}}
	vm := &state.Port{UUID: "c", LogicalPort: "vm1", Type: "", TunnelKey: 8, DPKey: 5, Chassis: "ch-1",
		ExternalIDs: map[string]string{"neutron:network_name": "net-a"}}
	st := &state.State{
		ChassisID: "ch-1",
		Datapaths: map[uint64]*state.Datapath{
			7: {TunnelKey: 7, Type: "logical-router", Name: "r", Name2: "router-1"},
			5: {TunnelKey: 5, Type: "logical-switch", Name: "n", Name2: "net-a"},
		},
		PortByKey: map[state.DPPortKey]*state.Port{
			{DPKey: 7, PortKey: 1}: lrp,
			{DPKey: 5, PortKey: 8}: vm,
		},
		PortByName: map[string]*state.Port{"lrp-a": lrp, "vm1": vm},
		IfByOfPort: map[int64]string{8: "vm1"},
	}
	st.SetCMS(e.cms)
	oxm := func(meta uint64, reg15 uint32) ofclient.OXM {
		mb := make([]byte, 8)
		rb := make([]byte, 4)
		binary.BigEndian.PutUint64(mb, meta)
		binary.BigEndian.PutUint32(rb, reg15)
		return ofclient.OXM{0x80000408: mb, 0x00011E04: rb} // metadata, reg15
	}
	inPort := make([]byte, 4)
	binary.BigEndian.PutUint32(inPort, 8)
	res := &scrapeResult{
		st: st,
		flows65: []ofclient.FlowStat{
			{PacketCount: 10, ByteCount: 100, Match: oxm(7, 1), HasClone: true},         // router port
			{PacketCount: 3, ByteCount: 30, Match: oxm(5, 8), OutputPorts: []uint16{8}}, // VIF delivery
		},
		flows0: []ofclient.FlowStat{
			{PacketCount: 4, ByteCount: 40, Match: ofclient.OXM{0x80000004: inPort}, Priority: 100},
		},
	}

	ch := make(chan prometheus.Metric, 64)
	go func() {
		// 2 per-port router series; rollups (router + network tier) gated off.
		if n := e.emitRouter(ch, res); n != 2 {
			t.Errorf("emitRouter = %d series, want 2 (rollups gated off)", n)
		}
		// 4 per-port vm series (2 directions x packets/bytes) + 4 chassis
		// totals (2 directions x packets/bytes); network rollup gated off.
		if n := e.emitVM(ch, res); n != 8 {
			t.Errorf("emitVM = %d series, want 8 (network rollup gated off)", n)
		}
		close(ch)
	}()
	byDesc := map[*prometheus.Desc][]*dto.Metric{}
	for _, m := range collectNamed(t, ch) {
		byDesc[m.desc] = append(byDesc[m.desc], m.d)
	}
	// Per-port series must land on the traffic families: 1 router port +
	// 2 vm directions, per family.
	if len(byDesc[e.trafficPkts]) != 3 || len(byDesc[e.trafficByts]) != 3 {
		t.Errorf("want 3 per-port series per family (1 router + 2 vm directions), got packets=%d bytes=%d",
			len(byDesc[e.trafficPkts]), len(byDesc[e.trafficByts]))
	}
	// Pin the documented 6-label signature (without dp_key/port_key):
	// MustNewConstMetric emits every variable label of the Desc (empty
	// values included), so the emitted label-name set IS the Desc
	// signature — re-adding the removed labels would resurrect them here.
	wantNames := map[string]bool{"kind": true, "chassis": true, "router": true,
		"port": true, "network": true, "direction": true}
	for _, m := range append(append([]*dto.Metric{}, byDesc[e.trafficPkts]...), byDesc[e.trafficByts]...) {
		names := map[string]bool{}
		for _, lp := range m.GetLabel() {
			names[lp.GetName()] = true
		}
		if !reflect.DeepEqual(names, wantNames) {
			t.Errorf("per-port series label names = %v, want %v", names, wantNames)
		}
	}
	for _, desc := range []*prometheus.Desc{e.netPkts, e.netByts, e.routerPkts, e.routerByts} {
		if len(byDesc[desc]) != 0 {
			t.Errorf("rollup %v emitted despite --traffic.chassis-rollup=false", desc)
		}
	}
	// Chassis totals (ovn_chassis_vm_traffic_*, one series per direction) must survive the gate.
	if len(byDesc[e.vmChassisPkts]) != 2 || len(byDesc[e.vmChassisByts]) != 2 {
		t.Errorf("want 2 vm chassis total series per family (ingress+egress), got packets=%d bytes=%d",
			len(byDesc[e.vmChassisPkts]), len(byDesc[e.vmChassisByts]))
	}
}

// TestRouterFallbackMerge pins the routerPort="" merge: multiple join LSPs
// that resolve only through the neutron:device_id fallback (no NB
// options:router-port mapping, no lrp-<uuid> naming convention) share ONE
// per-port series (empty port label). Before the dp_key/port_key removal
// each flow contributed a separate port_key-split series, so the same
// fixture emitted two per-port series.
func TestRouterFallbackMerge(t *testing.T) {
	e := New(&config.Config{CMS: "openstack", Chassis: "ch-1", TrafficChassisRollup: true}, slog.New(slog.NewTextHandler(os.Stderr, nil)))

	join1 := &state.Port{UUID: "j1", LogicalPort: "join-1", Type: "patch", TunnelKey: 1, DPKey: 5,
		ExternalIDs: map[string]string{"neutron:network_name": "net-a", "neutron:device_id": "router-uuid"}}
	join2 := &state.Port{UUID: "j2", LogicalPort: "join-2", Type: "patch", TunnelKey: 2, DPKey: 5,
		ExternalIDs: map[string]string{"neutron:network_name": "net-a", "neutron:device_id": "router-uuid"}}
	lr := &state.Datapath{TunnelKey: 7, Type: "logical-router", Name: "router-uuid", Name2: "router-1"}
	sw := &state.Datapath{TunnelKey: 5, Type: "logical-switch", Name: "n", Name2: "net-a"}
	st := &state.State{
		Datapaths: map[uint64]*state.Datapath{7: lr, 5: sw},
		PortByKey: map[state.DPPortKey]*state.Port{
			{DPKey: 5, PortKey: 1}: join1,
			{DPKey: 5, PortKey: 2}: join2,
		},
		// PortByName stays empty: neither the lspRouterPort mapping nor the
		// lrp-<lsp> naming convention resolves, forcing the fallback path.
	}
	st.SetCMS(e.cms)
	oxm := func(meta uint64, reg15 uint32) ofclient.OXM {
		mb := make([]byte, 8)
		rb := make([]byte, 4)
		binary.BigEndian.PutUint64(mb, meta)
		binary.BigEndian.PutUint32(rb, reg15)
		return ofclient.OXM{0x80000408: mb, 0x00011E04: rb} // metadata, reg15
	}
	res := &scrapeResult{
		st: st,
		flows65: []ofclient.FlowStat{
			{PacketCount: 3, ByteCount: 30, Match: oxm(5, 1), HasClone: true},
			{PacketCount: 4, ByteCount: 40, Match: oxm(5, 2), HasClone: true},
		},
	}

	ch := make(chan prometheus.Metric, 32)
	go func() {
		// 2 per-port (merged) + 2 router rollup + 2 network rollup.
		if n := e.emitRouter(ch, res); n != 6 {
			t.Errorf("emitRouter = %d series, want 6", n)
		}
		close(ch)
	}()
	byDesc := map[*prometheus.Desc][]*dto.Metric{}
	for _, m := range collectNamed(t, ch) {
		byDesc[m.desc] = append(byDesc[m.desc], m.d)
	}
	if len(byDesc[e.trafficPkts]) != 1 || len(byDesc[e.trafficByts]) != 1 {
		t.Fatalf("want 1 merged per-port series per family, got packets=%d bytes=%d",
			len(byDesc[e.trafficPkts]), len(byDesc[e.trafficByts]))
	}
	l := labels(byDesc[e.trafficPkts][0])
	if l["kind"] != "router" || l["router"] != "router-1" || l["port"] != "" ||
		l["network"] != "net-a" || l["direction"] != "ingress" {
		t.Errorf("unexpected merged per-port labels: %v", l)
	}
	if got := byDesc[e.trafficPkts][0].GetCounter().GetValue(); got != 7 {
		t.Errorf("merged per-port packets = %v, want 7 (3+4)", got)
	}
	if got := byDesc[e.trafficByts][0].GetCounter().GetValue(); got != 70 {
		t.Errorf("merged per-port bytes = %v, want 70 (30+40)", got)
	}
}

func startFakeDBUnix(t *testing.T, sock string, rows map[string][]map[string]any) {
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
				dec := json.NewDecoder(bufio.NewReader(c))
				for {
					var req struct {
						Method string            `json:"method"`
						Params []json.RawMessage `json:"params"`
						ID     json.RawMessage   `json:"id"`
					}
					if err := dec.Decode(&req); err != nil {
						return
					}
					if req.Method == "transact" {
						var results []any
						for _, raw := range req.Params[1:] {
							var op struct {
								Table string `json:"table"`
							}
							_ = json.Unmarshal(raw, &op)
							r := rows[op.Table]
							if r == nil {
								r = []map[string]any{}
							}
							results = append(results, map[string]any{"rows": r, "error": ""})
						}
						b, _ := json.Marshal(map[string]any{"result": results, "error": nil, "id": req.ID})
						_, _ = c.Write(b)
					}
				}
			}(conn)
		}
	}()
}

func startFakeOFUnix(t *testing.T, sock string, tableFlows map[uint8][]byte) {
	t.Helper()
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen %s: %v", sock, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	readMsg := func(c net.Conn) ([]byte, error) {
		hdr := make([]byte, 8)
		if _, err := io.ReadFull(c, hdr); err != nil {
			return nil, err
		}
		n := binary.BigEndian.Uint16(hdr[2:4])
		msg := make([]byte, n)
		copy(msg, hdr)
		if n > 8 {
			if _, err := io.ReadFull(c, msg[8:]); err != nil {
				return nil, err
			}
		}
		return msg, nil
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				for {
					msg, err := readMsg(c)
					if err != nil {
						return
					}
					switch msg[1] {
					case 0: // OFPT_HELLO
						_, _ = c.Write([]byte{0x04, 0, 0, 8, 0, 0, 0, 0})
					case 18: // OFPT_MULTIPART_REQUEST
						xid := binary.BigEndian.Uint32(msg[4:8])
						mt := binary.BigEndian.Uint16(msg[8:10])
						var body []byte
						if mt == 1 && len(msg) > 16 {
							body = tableFlows[msg[16]]
						}
						rep := make([]byte, 16+len(body))
						rep[0] = 0x04
						rep[1] = 19 // OFPT_MULTIPART_REPLY
						binary.BigEndian.PutUint16(rep[2:4], uint16(len(rep)))
						binary.BigEndian.PutUint32(rep[4:8], xid)
						binary.BigEndian.PutUint16(rep[8:10], mt)
						copy(rep[16:], body)
						_, _ = c.Write(rep)
					}
				}
			}(conn)
		}
	}()
}

func makeOFTestFlow(priority uint16, pkts, bytes uint64, oxms []byte, outPort *uint32) []byte {
	matchLen := 4 + len(oxms)
	matchPadded := (matchLen + 7) &^ 7
	instLen := 0
	if outPort != nil {
		instLen = 24
	}
	total := 48 + matchPadded + instLen
	e := make([]byte, total)
	binary.BigEndian.PutUint16(e[0:2], uint16(total))
	binary.BigEndian.PutUint16(e[12:14], priority)
	binary.BigEndian.PutUint64(e[32:40], pkts)
	binary.BigEndian.PutUint64(e[40:48], bytes)
	binary.BigEndian.PutUint16(e[48:50], 1) // OFPMT_OXM
	binary.BigEndian.PutUint16(e[50:52], uint16(matchLen))
	copy(e[52:], oxms)
	if outPort != nil {
		inst := e[48+matchPadded:]
		binary.BigEndian.PutUint16(inst[0:2], 4)  // OFPIT_APPLY_ACTIONS
		binary.BigEndian.PutUint16(inst[2:4], 24) // length
		act := inst[8:]
		binary.BigEndian.PutUint16(act[0:2], 0)  // OFPAT_OUTPUT
		binary.BigEndian.PutUint16(act[2:4], 16) // length
		binary.BigEndian.PutUint32(act[4:8], *outPort)
		binary.BigEndian.PutUint16(act[8:10], 0xffff)
	}
	return e
}

func TestScrapeVMOnlyDumpsTable65(t *testing.T) {
	dir, err := os.MkdirTemp("", "colvm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	sbSock := filepath.Join(dir, "sb.sock")
	startFakeDBUnix(t, sbSock, map[string][]map[string]any{
		"Datapath_Binding": {
			{"_uuid": []any{"uuid", "dp-sw"}, "tunnel_key": float64(5),
				"external_ids": []any{"map", []any{[]any{"logical-switch", ""}, []any{"name2", "net-1"}}}},
		},
		"Port_Binding": {
			{"_uuid": []any{"uuid", "p-vm1"}, "tunnel_key": float64(2), "logical_port": "vm1",
				"type": "", "datapath": []any{"uuid", "dp-sw"}, "chassis": []any{"uuid", "ch-u"}},
		},
		"Chassis": {
			{"_uuid": []any{"uuid", "ch-u"}, "name": "test-ch"},
		},
	})
	startFakeDBUnix(t, filepath.Join(dir, "db.sock"), map[string][]map[string]any{
		"Open_vSwitch": {
			{"external_ids": []any{"map", []any{[]any{"system-id", "test-ch"}, []any{"ovn-remote", "unix:" + sbSock}}}},
		},
		"Bridge": {
			{"name": "br-test", "ports": []any{"uuid", "p-u"}},
		},
		"Port": {
			{"_uuid": []any{"uuid", "p-u"}, "interfaces": []any{"uuid", "if-u"}},
		},
		"Interface": {
			{"_uuid": []any{"uuid", "if-u"}, "name": "tap-vm1", "ofport": float64(8),
				"external_ids": []any{"map", []any{[]any{"iface-id", "vm1"}}}},
		},
	})

	// Table 65 flow: metadata=5, reg15=2 -> output:8 (VM ingress = 12 pkts / 1200 B).
	var oxm65 [20]byte
	binary.BigEndian.PutUint32(oxm65[0:4], 0x80000408) // OXM_OF_METADATA
	binary.BigEndian.PutUint64(oxm65[4:12], 5)
	binary.BigEndian.PutUint32(oxm65[12:16], 0x00011E04) // NXM_NX_REG15
	binary.BigEndian.PutUint32(oxm65[16:20], 2)
	out8 := uint32(8)
	f65 := makeOFTestFlow(100, 12, 1200, oxm65[:], &out8)

	// Table 0 flow: in_port=8 (VM egress = 7 pkts / 700 B).
	var oxm0 [8]byte
	binary.BigEndian.PutUint32(oxm0[0:4], 0x80000004) // OXM_OF_IN_PORT
	binary.BigEndian.PutUint32(oxm0[4:8], 8)
	f0 := makeOFTestFlow(100, 7, 700, oxm0[:], nil)

	startFakeOFUnix(t, filepath.Join(dir, "br-test.mgmt"), map[uint8][]byte{65: f65, 0: f0})

	cfg := &config.Config{
		Bridge:             "br-test",
		OvsRundir:          dir,
		CMS:                "openstack",
		RouterPortsEnabled: false,
		VMPortsEnabled:     true,
		TableLogToPhy:      65,
		TablePhyToLog:      0,
		CacheSBTTL:         time.Minute,
	}
	e := New(cfg, nil)
	defer e.loader.Close()
	reg := prometheus.NewRegistry()
	if err := reg.Register(e); err != nil {
		t.Fatalf("register: %v", err)
	}
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}

	gotTraffic := map[string]float64{}
	var vmUp float64 = -1
	for _, mf := range mfs {
		for _, m := range mf.GetMetric() {
			l := labels(m)
			if l["kind"] == "router" || l["section"] == "router" {
				t.Fatalf("unexpected router metric in VM-only mode: %s %v", mf.GetName(), l)
			}
			if mf.GetName() == "ovn_port_metrics_up" && l["section"] == "vm" {
				vmUp = m.GetGauge().GetValue()
			}
			if mf.GetName() == "ovn_port_traffic_packets_total" && l["kind"] == "vm" {
				gotTraffic[l["direction"]] = m.GetCounter().GetValue()
			}
		}
	}
	if vmUp != 1 {
		t.Fatalf("up{section=vm} = %v, want 1", vmUp)
	}
	if gotTraffic["ingress"] != 12 || gotTraffic["egress"] != 7 {
		t.Fatalf("vm traffic packets = %+v, want ingress=12 egress=7", gotTraffic)
	}
}

func TestCollectDegradedGatingAndNilLogger(t *testing.T) {
	cfg := &config.Config{
		Bridge:             "br-test",
		OvsRundir:          filepath.Join(t.TempDir(), "missing"),
		RouterPortsEnabled: true,
		VMPortsEnabled:     true,
	}
	e := New(cfg, nil) // nil logger must never panic
	defer e.loader.Close()

	// Also verify Collect never emits partial router/vm traffic or info when
	// routerOK/vmOK are false even if res.st is populated.
	st := &state.State{
		ChassisID: "ch-1",
		Datapaths: map[uint64]*state.Datapath{
			7: {TunnelKey: 7, Type: "logical-router", Name2: "r1"},
			5: {TunnelKey: 5, Type: "logical-switch", Name2: "sw1"},
		},
		PortByDP: map[uint64][]*state.Port{
			7: {{UUID: "p1", LogicalPort: "lrp-1", Type: "patch", TunnelKey: 1, DPKey: 7}},
		},
		PortByUUID: map[string]*state.Port{
			"v1": {UUID: "v1", LogicalPort: "vm-1", Type: "", TunnelKey: 2, DPKey: 5, Options: map[string]string{"requested-chassis": "ch-1"}},
		},
	}
	res := &scrapeResult{
		st:       st,
		routerOK: false,
		vmOK:     false,
		errs:     map[string]error{"of": os.ErrNotExist},
	}
	ch := make(chan prometheus.Metric, 64)
	go func() {
		e.emitScrape(ch, res)
		close(ch)
	}()
	for _, nm := range collectNamed(t, ch) {
		if nm.desc == e.routerInfo || nm.desc == e.vmInfo || nm.desc == e.trafficPkts || nm.desc == e.seriesEmit {
			t.Fatalf("degraded section emitted %v when routerOK/vmOK=false", nm.desc)
		}
	}

	// End-to-end Collect with nil logger on missing sockets must not panic.
	ch2 := make(chan prometheus.Metric, 64)
	go func() {
		e.Collect(ch2)
		close(ch2)
	}()
	if len(collectNamed(t, ch2)) == 0 {
		t.Fatal("expected up=0 self metrics from degraded Collect")
	}
}

func TestEmitRouterInfoConsistentExtGWOnOrder(t *testing.T) {
	e := New(&config.Config{CMS: "openstack", Bridge: "br-int", Chassis: "ch-1"}, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	defer e.loader.Close()

	cr := &state.Port{
		UUID:        "cr-uuid",
		LogicalPort: "cr-lrp-ext",
		Type:        "chassisredirect",
		DPKey:       7,
		ExternalIDs: map[string]string{},
	}
	lrp := &state.Port{
		UUID:        "lrp-uuid",
		LogicalPort: "lrp-ext",
		Type:        "patch",
		DPKey:       7,
		ExternalIDs: map[string]string{
			"neutron:network_name": "ext-net",
			"neutron:is_ext_gw":    "True",
		},
		Options: map[string]string{"peer": "cr-lrp-ext"},
	}

	for _, tc := range []struct {
		name  string
		ports []*state.Port
	}{
		{name: "cr_before_lrp", ports: []*state.Port{cr, lrp}},
		{name: "lrp_before_cr", ports: []*state.Port{lrp, cr}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := &state.State{
				ChassisID: "ch-1",
				Datapaths: map[uint64]*state.Datapath{
					7: {TunnelKey: 7, Type: "logical-router", Name2: "r1"},
				},
				PortByDP: map[uint64][]*state.Port{
					7: tc.ports,
				},
				PortByName: map[string]*state.Port{
					cr.LogicalPort:  cr,
					lrp.LogicalPort: lrp,
				},
			}
			st.SetCMS(e.cms)
			ch := make(chan prometheus.Metric, 8)
			n := e.emitRouterInfo(ch, &scrapeResult{st: st}, "ch-1")
			close(ch)
			if n != 1 {
				t.Fatalf("emitted %d router info series, want 1", n)
			}
			m := <-ch
			d := &dto.Metric{}
			if err := m.Write(d); err != nil {
				t.Fatalf("write metric: %v", err)
			}
			got := map[string]string{}
			for _, lp := range d.GetLabel() {
				got[lp.GetName()] = lp.GetValue()
			}
			if got["port"] != "lrp-ext" || got["ext_gw"] != "true" || got["network"] != "ext-net" {
				t.Fatalf("labels = %v, want port=lrp-ext ext_gw=true network=ext-net", got)
			}
		})
	}
}

// TestOvnDBLoadPhaseOnlyWhenRan pins the phase contract: the
// phase_duration_seconds{phase="ovn_db_load"} series is emitted only when
// the SB load actually ran (sbLoadRan) — with every traffic section
// disabled (teSB nil) or a scrape-budget skip the phase never executed,
// and a misleading 0 must not be reported. ovs_db_load always runs and
// stays unconditional.
func TestOvnDBLoadPhaseOnlyWhenRan(t *testing.T) {
	e := New(&config.Config{Chassis: "ch", RouterPortsEnabled: true}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer e.loader.Close()
	countPhase := func(res *scrapeResult, phase string) int {
		ch := make(chan prometheus.Metric, 64)
		go func() {
			e.emitScrape(ch, res)
			close(ch)
		}()
		n := 0
		for _, m := range collectNamed(t, ch) {
			if m.desc == e.phaseDur && labels(m.d)["phase"] == phase {
				n++
			}
		}
		return n
	}
	if n := countPhase(&scrapeResult{}, "ovn_db_load"); n != 0 {
		t.Errorf("ovn_db_load phase emitted %d times without a ran SB load, want 0", n)
	}
	if n := countPhase(&scrapeResult{sbLoadRan: true}, "ovn_db_load"); n != 1 {
		t.Errorf("ovn_db_load phase emitted %d times with a ran SB load, want 1", n)
	}
	if n := countPhase(&scrapeResult{}, "ovs_db_load"); n != 1 {
		t.Errorf("ovs_db_load phase emitted %d times, want 1 (always runs)", n)
	}
}

// TestFlowsSeenDecoupledFromSB pins the dump-heaviness contract: the
// per-table flows_seen series flow whenever their OF dump ran (session
// ok), regardless of SB health — a dead SB load must not hide them. A
// dump that never ran (or failed) emits no flows_seen at all: a 0 there
// would be a lie.
func TestFlowsSeenDecoupledFromSB(t *testing.T) {
	e := New(&config.Config{Chassis: "ch", RouterPortsEnabled: true, VMPortsEnabled: true,
		TableLogToPhy: 65, TablePhyToLog: 0},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer e.loader.Close()
	flowsSeen := func(res *scrapeResult) map[string]float64 {
		ch := make(chan prometheus.Metric, 64)
		go func() {
			e.emitScrape(ch, res)
			close(ch)
		}()
		out := map[string]float64{}
		for _, m := range collectNamed(t, ch) {
			if m.desc == e.flowsSeen {
				out[labels(m.d)["table"]] = m.d.GetGauge().GetValue()
			}
		}
		return out
	}
	// SB load failed (sbLoaded=false), dumps ran: signal must still flow.
	got := flowsSeen(&scrapeResult{
		flows65:   make([]ofclient.FlowStat, 2),
		flows65OK: true,
		flows0:    make([]ofclient.FlowStat, 1),
		flows0OK:  true,
	})
	if got["65"] != 2 || got["0"] != 1 {
		t.Errorf("flows_seen with a dead SB = %v, want table 65=2, table 0=1", got)
	}
	// Dumps never ran (or failed): no flows_seen series whatsoever.
	if got := flowsSeen(&scrapeResult{}); len(got) != 0 {
		t.Errorf("flows_seen without successful dumps = %v, want none", got)
	}
}

// TestSeriesEmittedTable pins the series_emitted parity: the table-stats
// section reports series_emitted{section="table"} like the bridge_port and
// internal sections do (the return value of emitTableStats used to be
// discarded).
func TestSeriesEmittedTable(t *testing.T) {
	e := New(&config.Config{Chassis: "ch", OfTableStatsEnabled: true}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer e.loader.Close()
	res := &scrapeResult{
		tableStats: []ofclient.TableStat{
			{TableID: 16, ActiveCount: 5, LookupCount: 100, MatchedCount: 50},
			{TableID: 253}, // empty unnamed high slot: filtered out
		},
	}
	ch := make(chan prometheus.Metric, 64)
	go func() {
		e.emitScrape(ch, res)
		close(ch)
	}()
	found := false
	for _, m := range collectNamed(t, ch) {
		if m.desc == e.seriesEmit && labels(m.d)["section"] == "table" {
			found = true
			if m.d.GetGauge().GetValue() != 3 {
				t.Errorf("series_emitted{section=table} = %v, want 3 (1 pipeline table x 3 families)", m.d.GetGauge().GetValue())
			}
		}
	}
	if !found {
		t.Fatal("series_emitted{section=table} must be emitted when table stats ran")
	}
}

// TestNoOFPhaseSeriesOnDeadSession pins the dead-OF-session contract: with
// every OF-consuming section enabled and a dead bridge mgmt socket, the
// scrape emits NO phase_duration series for the OF dumps that never
// launched (<n>_dump, aggregate, port_dump, table_dump, all_tables_dump —
// a 0 from a dump that never ran would be a lie; absence carries the
// signal together with up=0), while ovs_db_load (always runs) stays.
func TestNoOFPhaseSeriesOnDeadSession(t *testing.T) {
	cfg := &config.Config{
		Bridge:              "br-test",
		OvsRundir:           filepath.Join(t.TempDir(), "missing"),
		RouterPortsEnabled:  true,
		VMPortsEnabled:      true,
		FIPEnabled:          true, // auto-detect mode: no tables pinned
		OfAggregateEnabled:  true,
		OfPortStatsEnabled:  true,
		OfTableStatsEnabled: true,
	}
	e := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer e.loader.Close()
	reg := prometheus.NewRegistry()
	if err := reg.Register(e); err != nil {
		t.Fatalf("register: %v", err)
	}
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather failed on a dead-session scrape (duplicate series?): %v", err)
	}
	wantAbsent := map[string]bool{
		"65_dump": false, "0_dump": false, "aggregate": false,
		"port_dump": false, "table_dump": false, "all_tables_dump": false,
	}
	ovsDBLoad := 0
	for _, mf := range mfs {
		if mf.GetName() != "ovn_port_metrics_phase_duration_seconds" {
			continue
		}
		for _, m := range mf.GetMetric() {
			for _, lp := range m.GetLabel() {
				if lp.GetName() != "phase" {
					continue
				}
				phase := lp.GetValue()
				if phase == "ovs_db_load" {
					ovsDBLoad++
					continue
				}
				if _, of := wantAbsent[phase]; of {
					wantAbsent[phase] = true
				}
			}
		}
	}
	for phase, seen := range wantAbsent {
		if seen {
			t.Errorf("phase %q emitted on a dead OF session, want absent (the dump never launched)", phase)
		}
	}
	if ovsDBLoad != 1 {
		t.Errorf("phase ovs_db_load emitted %d times, want 1 (always runs)", ovsDBLoad)
	}
}

// TestEmitRouterInfoDeterministicDedup pins the deterministic winner of the
// emitRouterInfo dedup: SB churn can duplicate a (router, port) pair across
// datapath rows, and the Datapaths map iteration order must not decide the
// winner (the labels would flap between scrapes) — the lowest-UUID row wins
// on every repeated emission.
func TestEmitRouterInfoDeterministicDedup(t *testing.T) {
	e := New(&config.Config{CMS: "openstack", Bridge: "br-int", Chassis: "ch-1"}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer e.loader.Close()

	// SB churn: two logical-router datapath rows resolving to the same
	// DisplayName, each carrying one port of the same logical name.
	dpA := &state.Datapath{TunnelKey: 7, Type: "logical-router", Name2: "r1"}
	dpB := &state.Datapath{TunnelKey: 8, Type: "logical-router", Name2: "r1"}
	portA := &state.Port{UUID: "aaa", LogicalPort: "lrp-x", Type: "patch", DPKey: 7,
		ExternalIDs: map[string]string{"neutron:cidrs": "10.0.0.1"}}
	portB := &state.Port{UUID: "bbb", LogicalPort: "lrp-x", Type: "patch", DPKey: 8,
		ExternalIDs: map[string]string{"neutron:cidrs": "10.0.0.2"}}
	st := &state.State{
		Datapaths: map[uint64]*state.Datapath{7: dpA, 8: dpB},
		PortByDP: map[uint64][]*state.Port{
			7: {portA},
			8: {portB},
		},
	}
	st.SetCMS(e.cms)
	emit := func() string {
		ch := make(chan prometheus.Metric, 8)
		go func() {
			e.emitRouterInfo(ch, &scrapeResult{st: st}, "ch-1")
			close(ch)
		}()
		ms := collectNamed(t, ch)
		if len(ms) != 1 {
			t.Fatalf("emitted %d series for a duplicated (router, port) pair, want 1", len(ms))
		}
		return labels(ms[0].d)["addresses"]
	}
	// The lowest UUID wins on every repeated emission (map iteration order
	// is randomized per iteration).
	for i := 0; i < 50; i++ {
		if got := emit(); got != "10.0.0.1" {
			t.Fatalf("iteration %d: addresses label = %q, want the lowest-UUID row's 10.0.0.1", i, got)
		}
	}
}

// TestEmitVMInfoDeterministicDedup: SB churn can duplicate a logical_port across rows,
// and PortByUUID iteration order must not decide the winner — a row carrying
// neutron:device_id beats unbound rows regardless of UUID, and lowest UUID breaks ties
// among bound rows.
func TestEmitVMInfoDeterministicDedup(t *testing.T) {
	e := New(&config.Config{CMS: "openstack", Bridge: "br-int", Chassis: "ch-1"}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer e.Close()

	sw := &state.Datapath{TunnelKey: 5, Type: "logical-switch", Name2: "sw1"}
	unbound := &state.Port{UUID: "000", LogicalPort: "vm-1", Type: "", DPKey: 5,
		Options:     map[string]string{"requested-chassis": "ch-1"},
		ExternalIDs: map[string]string{"neutron:port_fip": "1.2.3.9"}}
	boundA := &state.Port{UUID: "aaa", LogicalPort: "vm-1", Type: "", DPKey: 5,
		Options:     map[string]string{"requested-chassis": "ch-1"},
		ExternalIDs: map[string]string{"neutron:device_id": "dev-1", "neutron:port_fip": "1.2.3.4"}}
	boundB := &state.Port{UUID: "bbb", LogicalPort: "vm-1", Type: "", DPKey: 5,
		Options:     map[string]string{"requested-chassis": "ch-1"},
		ExternalIDs: map[string]string{"neutron:device_id": "dev-2", "neutron:port_fip": "1.2.3.5"}}
	st := &state.State{
		ChassisID:  "ch-1",
		Datapaths:  map[uint64]*state.Datapath{5: sw},
		PortByUUID: map[string]*state.Port{"000": unbound, "aaa": boundA, "bbb": boundB},
	}
	st.SetCMS(e.cms)
	emit := func() string {
		ch := make(chan prometheus.Metric, 8)
		go func() {
			e.emitVMInfo(ch, &scrapeResult{st: st}, "ch-1")
			close(ch)
		}()
		ms := collectNamed(t, ch)
		if len(ms) != 1 {
			t.Fatalf("emitted %d series for a duplicated logical_port, want 1", len(ms))
		}
		return labels(ms[0].d)["fip"]
	}
	for i := 0; i < 50; i++ {
		if got := emit(); got != "1.2.3.4" {
			t.Fatalf("iteration %d: fip label = %q, want boundA's 1.2.3.4", i, got)
		}
	}
}

func TestExporterCloseIdempotent(t *testing.T) {
	e := New(&config.Config{Bridge: "br-int", Chassis: "ch-1"}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	e.Close()
	e.Close()
}

func TestCMSNoneVsOpenStackEmissionAndWiring(t *testing.T) {
	// Verify NeedPortMAC wiring in collector.New.
	for _, tc := range []struct {
		name          string
		cms           string
		routerEnabled bool
		vmEnabled     bool
		wantMAC       bool
	}{
		{"none_router_on", "none", true, false, true},
		{"none_vm_on", "none", false, true, true},
		{"empty_vm_on", "", false, true, true},
		{"openstack_both_on", "openstack", true, true, false},
		{"none_both_off", "none", false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := New(&config.Config{CMS: tc.cms, RouterPortsEnabled: tc.routerEnabled, VMPortsEnabled: tc.vmEnabled}, slog.New(slog.NewTextHandler(io.Discard, nil)))
			defer e.Close()
			if e.loader.NeedPortMAC != tc.wantMAC {
				t.Fatalf("NeedPortMAC = %v, want %v", e.loader.NeedPortMAC, tc.wantMAC)
			}
		})
	}

	buildFixture := func(cms state.CMS) *state.State {
		lr := &state.Datapath{TunnelKey: 7, Type: "logical-router", Name: "native-r1", Name2: "os-r1"}
		sw := &state.Datapath{TunnelKey: 5, Type: "logical-switch", Name: "native-sw1", Name2: "os-sw1"}
		lrp := &state.Port{
			UUID: "lrp-u", LogicalPort: "lrp-native", Type: "patch", TunnelKey: 1, DPKey: 7,
			Options: map[string]string{"peer": "lsp-native"},
			ExternalIDs: map[string]string{
				"neutron:network_name": "os-ext-net",
				"neutron:is_ext_gw":    "True",
			},
			Addresses: []string{"192.0.2.1"},
		}
		lsp := &state.Port{
			UUID: "lsp-u", LogicalPort: "lsp-native", Type: "patch", TunnelKey: 1, DPKey: 5,
			Options: map[string]string{"peer": "lrp-native"},
			ExternalIDs: map[string]string{
				"neutron:cidrs": "198.51.100.1/24",
			},
			Addresses: []string{"192.0.2.2"},
		}
		vm := &state.Port{
			UUID: "vm-u", LogicalPort: "vm-native", Type: "", TunnelKey: 2, DPKey: 5, Chassis: "ch-u",
			ExternalIDs: map[string]string{
				"neutron:project_id":   "os-proj",
				"neutron:device_id":    "os-dev",
				"neutron:device_owner": "compute:nova",
				"neutron:port_name":    "os-port",
				"neutron:port_fip":     "203.0.113.10",
				"neutron:cidrs":        "10.99.0.5/24",
			},
			Addresses: []string{"10.0.0.5"},
		}
		st := &state.State{
			ChassisID:         "ch-1",
			ChassisNameByUUID: map[string]string{"ch-u": "ch-1"},
			Datapaths:         map[uint64]*state.Datapath{7: lr, 5: sw},
			PortByUUID:        map[string]*state.Port{"lrp-u": lrp, "lsp-u": lsp, "vm-u": vm},
			PortByName:        map[string]*state.Port{"lrp-native": lrp, "lsp-native": lsp, "vm-native": vm},
			PortByDP:          map[uint64][]*state.Port{7: {lrp}, 5: {lsp, vm}},
			PortsByIP:         map[string][]string{"10.0.0.5": {"vm-native"}},
			FIPs: []state.FIP{
				{RouterDPKey: 7, RouterName: cms.DatapathDisplayName(lr), ExternalIP: "203.0.113.10", LogicalIP: "10.0.0.5"},
			},
			FIPsByExternalIP: map[string][]int{"203.0.113.10": {0}},
			FIPsByLogicalIP:  map[string][]int{"10.0.0.5": {0}},
		}
		st.SetCMS(cms)
		return st
	}

	routerMeta := make([]byte, 8)
	binary.BigEndian.PutUint64(routerMeta, 7)
	fipDst := make([]byte, 4)
	binary.BigEndian.PutUint32(fipDst, 0xcb00710a) // 203.0.113.10

	// Verify CMS="none": strict native OVN names/addresses, zero OpenStack-only labels.
	eNone := New(&config.Config{CMS: "none", Chassis: "ch-1", RouterPortsEnabled: true, VMPortsEnabled: true, FIPEnabled: true}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer eNone.Close()
	stNone := buildFixture(eNone.cms)
	resNone := &scrapeResult{
		st: stNone,
		fipDnat: []ofclient.FlowStat{
			{PacketCount: 5, ByteCount: 50, HasNAT: true, Match: ofclient.OXM{0x80000408: routerMeta, 0x80001804: fipDst}},
		},
	}
	chNone := make(chan prometheus.Metric, 32)
	go func() {
		eNone.emitRouterInfo(chNone, resNone, "ch-1")
		eNone.emitVMInfo(chNone, resNone, "ch-1")
		eNone.emitFIPInfo(chNone, resNone, "ch-1")
		eNone.emitFIPRouter(chNone, resNone, "ch-1")
		close(chNone)
	}()
	noneByDesc := map[*prometheus.Desc]map[string]string{}
	for _, m := range collectNamed(t, chNone) {
		noneByDesc[m.desc] = labels(m.d)
	}
	rLabels := noneByDesc[eNone.routerInfo]
	if rLabels["router"] != "native-r1" || rLabels["network"] != "native-sw1" || rLabels["addresses"] != "192.0.2.2" {
		t.Fatalf("cms=none router_port_info labels = %v", rLabels)
	}
	if _, has := rLabels["ext_gw"]; has {
		t.Fatalf("cms=none router_port_info must not have ext_gw: %v", rLabels)
	}
	vLabels := noneByDesc[eNone.vmInfo]
	if vLabels["network"] != "native-sw1" || vLabels["addresses"] != "10.0.0.5" {
		t.Fatalf("cms=none vm_port_info labels = %v", vLabels)
	}
	for _, forbidden := range []string{"project_id", "device_id", "fip"} {
		if _, has := vLabels[forbidden]; has {
			t.Fatalf("cms=none vm_port_info must not have %q: %v", forbidden, vLabels)
		}
	}
	fLabels := noneByDesc[eNone.fipInfo]
	if fLabels["router"] != "native-r1" || fLabels["fip"] != "203.0.113.10" || fLabels["port"] != "vm-native" {
		t.Fatalf("cms=none fip_info labels = %v", fLabels)
	}
	for _, forbidden := range []string{"project_id", "port_name", "entry_kind", "device_id"} {
		if _, has := fLabels[forbidden]; has {
			t.Fatalf("cms=none fip_info must not have %q: %v", forbidden, fLabels)
		}
	}
	ftLabels := noneByDesc[eNone.fipPkts]
	if ftLabels["fip"] != "203.0.113.10" || ftLabels["router"] != "native-r1" {
		t.Fatalf("cms=none fip_traffic labels = %v", ftLabels)
	}
	if _, has := ftLabels["project_id"]; has {
		t.Fatalf("cms=none fip_traffic must not have project_id: %v", ftLabels)
	}

	// Verify CMS="openstack": OpenStack labels present with expected values.
	eOS := New(&config.Config{CMS: "openstack", Chassis: "ch-1", RouterPortsEnabled: true, VMPortsEnabled: true, FIPEnabled: true}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer eOS.Close()
	stOS := buildFixture(eOS.cms)
	resOS := &scrapeResult{
		st: stOS,
		fipDnat: []ofclient.FlowStat{
			{PacketCount: 5, ByteCount: 50, HasNAT: true, Match: ofclient.OXM{0x80000408: routerMeta, 0x80001804: fipDst}},
		},
	}
	chOS := make(chan prometheus.Metric, 32)
	go func() {
		eOS.emitRouterInfo(chOS, resOS, "ch-1")
		eOS.emitVMInfo(chOS, resOS, "ch-1")
		eOS.emitFIPInfo(chOS, resOS, "ch-1")
		eOS.emitFIPRouter(chOS, resOS, "ch-1")
		close(chOS)
	}()
	osByDesc := map[*prometheus.Desc]map[string]string{}
	for _, m := range collectNamed(t, chOS) {
		osByDesc[m.desc] = labels(m.d)
	}
	if got := osByDesc[eOS.routerInfo]; got["router"] != "os-r1" || got["network"] != "os-sw1" || got["addresses"] != "198.51.100.1/24" || got["ext_gw"] != "true" {
		t.Fatalf("cms=openstack router_port_info = %v", got)
	}
	if got := osByDesc[eOS.vmInfo]; got["network"] != "os-sw1" || got["addresses"] != "10.99.0.5/24" || got["project_id"] != "os-proj" || got["device_id"] != "os-dev" || got["fip"] != "203.0.113.10" {
		t.Fatalf("cms=openstack vm_port_info = %v", got)
	}
	if got := osByDesc[eOS.fipInfo]; got["router"] != "os-r1" || got["project_id"] != "os-proj" || got["port_name"] != "os-port" || got["entry_kind"] != "vm" || got["device_id"] != "os-dev" {
		t.Fatalf("cms=openstack fip_info = %v", got)
	}
	if got := osByDesc[eOS.fipPkts]; got["router"] != "os-r1" || got["project_id"] != "os-proj" {
		t.Fatalf("cms=openstack fip_traffic = %v", got)
	}
}
