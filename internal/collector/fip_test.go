// SPDX-License-Identifier: Apache-2.0

package collector

import (
	"bytes"
	"encoding/binary"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/janotherson/ovn-port-metrics-exporter/internal/config"
	"github.com/janotherson/ovn-port-metrics-exporter/internal/ofclient"
	"github.com/janotherson/ovn-port-metrics-exporter/internal/state"
)

// fipTestState builds the SB/OVS joint state of one logical router (dp 7,
// carrying one FIP 203.0.113.7 -> 10.0.0.5) and one logical switch (dp 5)
// with one local VIF (vm1, ofport 8) carrying the internal address.
// withNeutron toggles the neutron external_ids (the vanilla-OVN case must
// emit the same series with EMPTY metadata labels).
func fipTestState(withNeutron bool) *state.State {
	ext := map[string]string{}
	if withNeutron {
		ext = map[string]string{
			"neutron:project_id":   "proj-1",
			"neutron:port_name":    "lb-vip-1",
			"neutron:device_owner": "compute:nova",
			"neutron:device_id":    "vm-uuid-1",
		}
	}
	vm := &state.Port{
		UUID: "c", LogicalPort: "vm1", TunnelKey: 8, DPKey: 5, Chassis: "c-uuid",
		ExternalIDs: ext,
		Addresses:   []string{"10.0.0.5"},
	}
	return &state.State{
		ChassisID:         "test-ch",
		ChassisNameByUUID: map[string]string{"c-uuid": "test-ch"},
		Datapaths: map[uint64]*state.Datapath{
			5: {TunnelKey: 5, Type: "logical-switch", Name: "n", Name2: "probe-net"},
			7: {TunnelKey: 7, Type: "logical-router", Name: "neutron-r1"},
		},
		PortByKey: map[state.DPPortKey]*state.Port{
			{DPKey: 5, PortKey: 8}: vm,
		},
		PortByName: map[string]*state.Port{"vm1": vm},
		IfByOfPort: map[int64]string{8: "vm1"},
		PortsByIP:  map[string][]string{"10.0.0.5": {"vm1"}},
		FIPs: []state.FIP{
			{RouterDPKey: 7, RouterName: "neutron-r1", ExternalIP: "203.0.113.7", LogicalIP: "10.0.0.5"},
		},
		FIPsByLogicalIP:  map[string][]int{"10.0.0.5": {0}},
		FIPsByExternalIP: map[string][]int{"203.0.113.7": {0}},
	}
}

// TestEmitFIPRouterAttribution pins the router-vantage matching: flows are
// counted only for their own router datapath (metadata), only for exact
// addresses known to the SB Logical_Flow inventory, and switches' tables
// never match.
func TestEmitFIPRouterAttribution(t *testing.T) {
	e := New(&config.Config{CMS: "openstack", Chassis: "ch", FIPEnabled: true, TableFIPDnat: 16, TableFIPSnat: 48},
		slog.New(slog.NewTextHandler(os.Stderr, nil)))
	st := fipTestState(true)
	st.SetCMS(e.cms)

	routerMeta := make([]byte, 8)
	binary.BigEndian.PutUint64(routerMeta, 7)
	switchMeta := make([]byte, 8)
	binary.BigEndian.PutUint64(switchMeta, 5)
	dst := make([]byte, 4)
	binary.BigEndian.PutUint32(dst, 0xcb007107) // 203.0.113.7
	otherDst := make([]byte, 4)
	binary.BigEndian.PutUint32(otherDst, 0xcb007108) // 203.0.113.8: not a FIP
	src := make([]byte, 4)
	binary.BigEndian.PutUint32(src, 0x0a000005) // 10.0.0.5
	otherSrc := make([]byte, 4)
	binary.BigEndian.PutUint32(otherSrc, 0x0a000006) // 10.0.0.6: not in the inventory

	res := &scrapeResult{
		st: st,
		fipDnat: []ofclient.FlowStat{
			// The FIP's ingress flow on its router: counted (bare-nat shape).
			{PacketCount: 9, ByteCount: 90, HasNAT: true, Match: ofclient.OXM{0x80000408: routerMeta, 0x80001804: dst}},
			// Conjunctive auxiliary flow on the same router+IP: never counted.
			{PacketCount: 50, ByteCount: 500, HasNAT: true, Match: ofclient.OXM{0x80000408: routerMeta, 0x80001804: dst, 0x00014A04: {0, 0, 0, 7}}},
			// Same address, but the flow lives in the SWITCH datapath
			// (table 16 is ACL eval there): never counted.
			{PacketCount: 99, ByteCount: 990, HasNAT: true, Match: ofclient.OXM{0x80000408: switchMeta, 0x80001804: dst}},
			// Unknown destination address: not a FIP.
			{PacketCount: 5, ByteCount: 50, HasNAT: true, Match: ofclient.OXM{0x80000408: routerMeta, 0x80001804: otherDst}},
		},
		fipSnat: []ofclient.FlowStat{
			// Egress via SNAT of the internal address: counted.
			{PacketCount: 6, ByteCount: 60, HasNAT: true, Match: ofclient.OXM{0x80000408: routerMeta, 0x80001604: src}},
			// Unknown internal address: not a FIP.
			{PacketCount: 4, ByteCount: 40, HasNAT: true, Match: ofclient.OXM{0x80000408: routerMeta, 0x80001604: otherSrc}},
		},
	}

	ch := make(chan prometheus.Metric, 32)
	go func() {
		n := e.emitFIPRouter(ch, res, "ch")
		if n != 4 {
			t.Errorf("emitFIPRouter = %d series, want 4 (2 directions x packets/bytes)", n)
		}
		close(ch)
	}()
	wantPkts := map[string]float64{"ingress": 9, "egress": 6}
	wantByts := map[string]float64{"ingress": 90, "egress": 60}
	seenPkts := map[string]bool{}
	seenByts := map[string]bool{}
	for _, m := range collectNamed(t, ch) {
		l := labels(m.d)
		if m.desc != e.fipPkts && m.desc != e.fipByts {
			t.Fatalf("unexpected metric family emitted")
		}
		if l["router"] != "neutron-r1" || l["fip"] != "203.0.113.7" || l["project_id"] != "proj-1" {
			t.Errorf("unexpected fip labels: %v", l)
		}
		dir := l["direction"]
		switch m.desc {
		case e.fipPkts:
			w, ok := wantPkts[dir]
			if !ok {
				t.Fatalf("unexpected direction %q", dir)
			}
			seenPkts[dir] = true
			if got := m.d.GetCounter().GetValue(); got != w {
				t.Errorf("fip %s packets = %v, want %v", dir, got, w)
			}
		case e.fipByts:
			w, ok := wantByts[dir]
			if !ok {
				t.Fatalf("unexpected direction %q", dir)
			}
			seenByts[dir] = true
			if got := m.d.GetCounter().GetValue(); got != w {
				t.Errorf("fip %s bytes = %v, want %v", dir, got, w)
			}
		}
	}
	if !seenPkts["ingress"] || !seenPkts["egress"] || !seenByts["ingress"] || !seenByts["egress"] {
		t.Fatalf("missing directions: pkts=%v byts=%v", seenPkts, seenByts)
	}
}

// TestEmitFIPRouterVanillaOvn pins CMS-scoped FIP labels: under --cms=none
// the OpenStack labels are omitted completely while core OVN labels (including
// fip) remain; under --cms=openstack on a landscape without neutron
// external_ids, the OpenStack labels are present with empty values.
func TestEmitFIPRouterVanillaOvn(t *testing.T) {
	routerMeta := make([]byte, 8)
	binary.BigEndian.PutUint64(routerMeta, 7)
	dst := make([]byte, 4)
	binary.BigEndian.PutUint32(dst, 0xcb007107)

	for _, tc := range []struct {
		cms           string
		wantOSPresent bool
	}{
		{"none", false},
		{"openstack", true},
	} {
		t.Run("cms="+tc.cms, func(t *testing.T) {
			e := New(&config.Config{CMS: tc.cms, Chassis: "ch", FIPEnabled: true}, slog.New(slog.NewTextHandler(os.Stderr, nil)))
			defer e.Close()
			st := fipTestState(false)
			st.SetCMS(e.cms)
			res := &scrapeResult{
				st:      st,
				fipDnat: []ofclient.FlowStat{{PacketCount: 9, ByteCount: 90, HasNAT: true, Match: ofclient.OXM{0x80000408: routerMeta, 0x80001804: dst}}},
			}
			ch := make(chan prometheus.Metric, 32)
			go func() {
				n := e.emitFIPRouter(ch, res, "ch")
				n += e.emitFIPInfo(ch, res, "ch")
				if n != 3 {
					t.Errorf("emitFIPRouter+Info = %d series, want 3 (2 traffic + 1 info)", n)
				}
				close(ch)
			}()
			seen := 0
			for _, m := range collectNamed(t, ch) {
				seen++
				l := labels(m.d)
				osNames := []string{"project_id"}
				if m.desc == e.fipInfo {
					osNames = []string{"project_id", "port_name", "entry_kind", "device_id"}
				}
				for _, name := range osNames {
					got, present := l[name]
					if present != tc.wantOSPresent {
						t.Errorf("label %q present=%v, want %v (labels=%v)", name, present, tc.wantOSPresent, l)
					}
					if present && got != "" {
						t.Errorf("label %q = %q, want empty on a non-neutron landscape", name, got)
					}
				}
				if l["fip"] != "203.0.113.7" {
					t.Errorf("core OVN labels must survive without neutron: %v", l)
				}
			}
			if seen != 3 {
				t.Fatalf("expected 3 series (2 traffic + 1 info), got %d", seen)
			}
		})
	}
}

// TestEmitFIPRouterEmptyInventory pins that an empty FIP inventory (e.g.
// the SB Logical_Flow join has not matched yet) emits ZERO traffic series
// — absence, not zeros — and zero info series.
func TestEmitFIPRouterEmptyInventory(t *testing.T) {
	e := New(&config.Config{Chassis: "ch", FIPEnabled: true}, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	st := fipTestState(true)
	st.FIPs = nil
	st.FIPsByLogicalIP = map[string][]int{}
	st.FIPsByExternalIP = map[string][]int{}
	routerMeta := make([]byte, 8)
	binary.BigEndian.PutUint64(routerMeta, 7)
	dst := make([]byte, 4)
	binary.BigEndian.PutUint32(dst, 0xcb007107)
	res := &scrapeResult{
		st:      st,
		fipDnat: []ofclient.FlowStat{{PacketCount: 9, ByteCount: 90, Match: ofclient.OXM{0x80000408: routerMeta, 0x80001804: dst}}},
		fipSnat: []ofclient.FlowStat{{PacketCount: 6, ByteCount: 60, Match: ofclient.OXM{0x80000408: routerMeta, 0x80001604: dst}}},
	}
	ch := make(chan prometheus.Metric, 32)
	go func() {
		n := e.emitFIPRouter(ch, res, "ch")
		n += e.emitFIPInfo(ch, res, "ch")
		if n != 0 {
			t.Errorf("empty inventory must emit 0 series, got %d", n)
		}
		close(ch)
	}()
	if metrics := collectNamed(t, ch); len(metrics) != 0 {
		t.Fatalf("expected no metrics on empty inventory, got %d", len(metrics))
	}
}

// TestCollectFIPRouterUpGating pins the Collect-level section contract:
// with --traffic.fip and a dead OF mgmt socket the section degrades to
// up{section="fip"}=0 (alertable), with the flag off no fip
// series are emitted at all (a disabled section emits nothing).
func TestCollectFIPRouterUpGating(t *testing.T) {
	// Dead OVS rundir: the OVS DB and the bridge mgmt socket are both
	// unavailable, so the OF session fails and the SB load has no
	// endpoint — the section must report up=0, not silently disappear.
	cfg := &config.Config{
		Bridge:       "br-test",
		OvsRundir:    filepath.Join(t.TempDir(), "missing"),
		FIPEnabled:   true,
		TableFIPDnat: 16, TableFIPSnat: 48,
	}
	e := New(cfg, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	ch := make(chan prometheus.Metric, 128)
	go func() {
		e.Collect(ch)
		close(ch)
	}()
	var sawFipUp bool
	for _, m := range collectNamed(t, ch) {
		l := labels(m.d)
		if l["section"] == "fip" {
			if m.desc == e.up {
				sawFipUp = true
				if m.d.GetGauge().GetValue() != 0 {
					t.Error("up{section=fip} must be 0 on a dead mgmt socket")
				}
			}
		}
	}
	if !sawFipUp {
		t.Fatal("with --traffic.fip the section must emit up{section=fip}")
	}

	// Flag off: no fip series whatsoever (up, series_emitted or
	// otherwise) — a disabled section emits nothing.
	cfg.FIPEnabled = false
	e = New(cfg, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	ch = make(chan prometheus.Metric, 128)
	go func() {
		e.Collect(ch)
		close(ch)
	}()
	for _, m := range collectNamed(t, ch) {
		if l := labels(m.d); l["section"] == "fip" {
			t.Fatalf("flag off must emit no fip series, got %v", l)
		}
	}
}

// TestWarnFIPInventoryEmpty pins the no-silent-degradation contract of the
// Collect emit path (warnFIPInventoryEmpty): FIPEnabled + healthy fipROK +
// empty inventory warns exactly ONCE across repeated scrape cycles (a
// legitimately FIP-free landscape must not spam), while a non-empty
// inventory, a degraded section and a disabled flag never warn.
func TestWarnFIPInventoryEmpty(t *testing.T) {
	newExporter := func() (*Exporter, *bytes.Buffer) {
		var buf bytes.Buffer
		e := New(&config.Config{Chassis: "ch", FIPEnabled: true}, slog.New(slog.NewTextHandler(&buf, nil)))
		return e, &buf
	}
	const wantMsg = "per-FIP inventory is empty while the section is healthy (up=1)"
	countWarns := func(buf *bytes.Buffer) int { return strings.Count(buf.String(), wantMsg) }

	emptyState := func() *state.State {
		st := fipTestState(true)
		st.FIPs = nil
		st.FIPsByLogicalIP = map[string][]int{}
		st.FIPsByExternalIP = map[string][]int{}
		return st
	}

	// Healthy section, empty inventory: warn once across repeated cycles.
	e, buf := newExporter()
	for i := 0; i < 3; i++ {
		e.warnFIPInventoryEmpty(&scrapeResult{st: emptyState(), fipROK: true})
	}
	if got := countWarns(buf); got != 1 {
		t.Fatalf("empty inventory across 3 cycles: %d warns, want exactly 1:\n%s", got, buf.String())
	}
	if !strings.Contains(buf.String(), "check OVN version / northd action format compatibility") {
		t.Errorf("warn must carry the actionable hint, got:\n%s", buf.String())
	}

	// Non-empty inventory: never warn.
	e, buf = newExporter()
	for i := 0; i < 2; i++ {
		e.warnFIPInventoryEmpty(&scrapeResult{st: fipTestState(true), fipROK: true})
	}
	if got := countWarns(buf); got != 0 {
		t.Errorf("non-empty inventory must not warn, got %d:\n%s", got, buf.String())
	}

	// Degraded section (fipROK=false): no warn (up=0 is the signal).
	e, buf = newExporter()
	e.warnFIPInventoryEmpty(&scrapeResult{st: emptyState(), fipROK: false})
	if got := countWarns(buf); got != 0 {
		t.Errorf("degraded section must not warn, got %d:\n%s", got, buf.String())
	}

	// Flag off: no warn at all.
	e, buf = newExporter()
	e.cfg.FIPEnabled = false
	e.warnFIPInventoryEmpty(&scrapeResult{st: emptyState(), fipROK: true})
	if got := countWarns(buf); got != 0 {
		t.Errorf("flag off must not warn, got %d:\n%s", got, buf.String())
	}
}

// TestEntryKind pins the device_owner classification used by ovn_fip_info
// under --cms=openstack: octavia* -> lb (device_id is the LB id),
// compute:* -> vm, everything else -> "". Matching is case-insensitive:
// octavia writes the owner as "Octavia" (capital O) into the SB external_ids.
func TestEntryKind(t *testing.T) {
	cms, err := state.NewCMS("openstack")
	if err != nil {
		t.Fatalf("NewCMS(openstack): %v", err)
	}
	cases := map[string]string{
		"octavia:lb":               "lb",
		"octavia:ovn:lb":           "lb",
		"Octavia":                  "lb",
		"OCTAVIA:ovn":              "lb",
		"Octavia:lb":               "lb",
		" Octavia:ovn ":            "lb",
		"compute:nova":             "vm",
		"Compute:nova":             "vm",
		"compute:nova:kvm":         "vm",
		"network:router_interface": "",
		"":                         "",
		"baremetal:none":           "",
	}
	for owner, want := range cases {
		vals := cms.FIPInfoValues(&state.Port{ExternalIDs: map[string]string{"neutron:device_owner": owner}})
		if got := vals[2]; got != want {
			t.Errorf("entry_kind(%q) = %q, want %q", owner, got, want)
		}
	}
}

// TestEmitFIPInfoVirtualVIP pins the octavia VIP handling: the VIP logical
// port is a Port_Binding type=virtual (never bound to a chassis), so its
// inventory series is emitted from the chassis of the bound parent from
// options:virtual-parents (the active amphora) — or from the chassis column
// of the virtual binding itself when ovn-controller has it populated. With
// no bound parent the entry point is not realized anywhere: zero series.
func TestEmitFIPInfoVirtualVIP(t *testing.T) {
	newState := func(ampAChassis, vipChassis string) *state.State {
		vip := &state.Port{
			UUID: "v", LogicalPort: "vip1", TunnelKey: 9, DPKey: 5, Type: "virtual",
			Chassis: vipChassis,
			ExternalIDs: map[string]string{
				"neutron:project_id":   "proj-1",
				"neutron:port_name":    "octavia-lb-1",
				"neutron:device_owner": "Octavia",
				"neutron:device_id":    "lb-uuid-1",
			},
			Options:   map[string]string{"virtual-parents": "ampA,ampB"},
			Addresses: []string{"10.0.0.5"},
		}
		ampA := &state.Port{
			UUID: "a", LogicalPort: "ampA", TunnelKey: 10, DPKey: 5,
			Chassis: ampAChassis,
			ExternalIDs: map[string]string{
				"neutron:project_id":   "octavia-svc",
				"neutron:device_owner": "compute:nova",
			},
			Addresses: []string{"10.0.0.9"},
		}
		return &state.State{
			ChassisID:         "test-ch",
			ChassisNameByUUID: map[string]string{"c-uuid": "test-ch"},
			Datapaths: map[uint64]*state.Datapath{
				5: {TunnelKey: 5, Type: "logical-switch", Name: "n", Name2: "probe-net"},
				7: {TunnelKey: 7, Type: "logical-router", Name: "neutron-r1"},
			},
			PortByName: map[string]*state.Port{"vip1": vip, "ampA": ampA},
			PortsByIP:  map[string][]string{"10.0.0.5": {"vip1"}},
			FIPs: []state.FIP{
				{RouterDPKey: 7, RouterName: "neutron-r1", ExternalIP: "203.0.113.7", LogicalIP: "10.0.0.5"},
			},
			FIPsByLogicalIP:  map[string][]int{"10.0.0.5": {0}},
			FIPsByExternalIP: map[string][]int{"203.0.113.7": {0}},
		}
	}

	collectInfo := func(t *testing.T, st *state.State) []namedMetric {
		t.Helper()
		e := New(&config.Config{CMS: "openstack", Chassis: "test-ch", FIPEnabled: true}, slog.New(slog.NewTextHandler(os.Stderr, nil)))
		st.SetCMS(e.cms)
		res := &scrapeResult{st: st, fipROK: true}
		ch := make(chan prometheus.Metric, 32)
		go func() {
			e.emitFIPInfo(ch, res, "test-ch")
			close(ch)
		}()
		return collectNamed(t, ch)
	}

	t.Run("resolved via bound parent", func(t *testing.T) {
		ms := collectInfo(t, newState("c-uuid", ""))
		if len(ms) != 1 {
			t.Fatalf("virtual VIP with a bound parent: %d info series, want 1", len(ms))
		}
		l := labels(ms[0].d)
		want := map[string]string{
			"port":       "vip1",
			"entry_kind": "lb",
			"device_id":  "lb-uuid-1",
			"port_name":  "octavia-lb-1",
			"project_id": "proj-1",
			"fip":        "203.0.113.7",
			"logical_ip": "10.0.0.5",
		}
		for k, v := range want {
			if l[k] != v {
				t.Errorf("label %q = %q, want %q", k, l[k], v)
			}
		}
	})

	t.Run("resolved via own chassis column", func(t *testing.T) {
		ms := collectInfo(t, newState("", "c-uuid"))
		if len(ms) != 1 {
			t.Fatalf("virtual VIP with populated chassis column: %d info series, want 1", len(ms))
		}
	})

	t.Run("no bound parent emits nothing", func(t *testing.T) {
		if ms := collectInfo(t, newState("", "")); len(ms) != 0 {
			t.Fatalf("virtual VIP with no bound parent: %d info series, want 0", len(ms))
		}
	})

	t.Run("other chassis emits nothing", func(t *testing.T) {
		st := newState("c-uuid", "")
		st.ChassisNameByUUID["c-uuid"] = "other-ch"
		if ms := collectInfo(t, st); len(ms) != 0 {
			t.Fatalf("virtual VIP parent on another chassis: %d info series, want 0", len(ms))
		}
	})
}

// TestEmitFIPInfoVirtualAndDedupAndRouterScoping pins the router-switch
// scoping of FIPPortCandidates (a same-address VM on an unrelated router's
// switch must not leak its project), the virtual-port candidate path via
// the populated chassis column, and the deduplication of duplicate FIP
// inventory rows in emitFIPInfo.
func TestEmitFIPInfoVirtualAndDedupAndRouterScoping(t *testing.T) {
	e := New(&config.Config{CMS: "openstack", Chassis: "test-ch", FIPEnabled: true}, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	st := &state.State{
		ChassisID:         "test-ch",
		ChassisNameByUUID: map[string]string{"c-uuid": "test-ch"},
		Datapaths: map[uint64]*state.Datapath{
			1: {TunnelKey: 1, Type: "logical-router", Name: "r1"},
			2: {TunnelKey: 2, Type: "logical-router", Name: "r2"},
			5: {TunnelKey: 5, Type: "logical-switch", Name: "sw1"},
			6: {TunnelKey: 6, Type: "logical-switch", Name: "sw2"},
		},
		PortByDP: map[uint64][]*state.Port{
			1: {{UUID: "lrp1", LogicalPort: "lrp-sw1", Type: "patch", DPKey: 1, Options: map[string]string{"peer": "lsp-r1"}}},
			2: {{UUID: "lrp2", LogicalPort: "lrp-sw2", Type: "patch", DPKey: 2, Options: map[string]string{"peer": "lsp-r2"}}},
		},
		PortByName: map[string]*state.Port{},
		PortsByIP:  map[string][]string{"10.0.0.5": {"vip1", "vm2"}},
		FIPs: []state.FIP{
			{RouterDPKey: 1, RouterName: "r1", ExternalIP: "203.0.113.10", LogicalIP: "10.0.0.5"},
			{RouterDPKey: 1, RouterName: "r1", ExternalIP: "203.0.113.10", LogicalIP: "10.0.0.5"}, // duplicate FIP entry
			{RouterDPKey: 1, RouterName: "r1", ExternalIP: "203.0.113.11", LogicalIP: "10.0.0.5"},
		},
	}
	st.SetCMS(e.cms)
	lsp1 := &state.Port{UUID: "lsp1", LogicalPort: "lsp-r1", Type: "router", DPKey: 5}
	lsp2 := &state.Port{UUID: "lsp2", LogicalPort: "lsp-r2", Type: "router", DPKey: 6}
	vip1 := &state.Port{
		UUID: "v1", LogicalPort: "vip1", Type: "virtual", DPKey: 5, Chassis: "c-uuid",
		ExternalIDs: map[string]string{"neutron:project_id": "proj-1", "neutron:device_owner": "Octavia:lb"},
		Addresses:   []string{"10.0.0.5"},
	}
	vm2 := &state.Port{
		UUID: "vm2", LogicalPort: "vm2", Type: "", DPKey: 6, Chassis: "c-uuid",
		ExternalIDs: map[string]string{"neutron:project_id": "proj-2", "neutron:device_owner": "Compute:nova"},
		Addresses:   []string{"10.0.0.5"},
	}
	st.PortByName["lsp-r1"] = lsp1
	st.PortByName["lsp-r2"] = lsp2
	st.PortByName["vip1"] = vip1
	st.PortByName["vm2"] = vm2

	if vals := e.cms.FIPTrafficValues(st, st.FIPs[0]); len(vals) != 1 || vals[0] != "proj-1" {
		t.Fatalf("FIPTrafficValues = %v, want [proj-1] (must not leak proj-2 from unrelated router)", vals)
	}

	ch := make(chan prometheus.Metric, 16)
	go func() {
		n := e.emitFIPInfo(ch, &scrapeResult{st: st}, "test-ch")
		if n != 2 {
			t.Errorf("emitFIPInfo = %d series, want 2 deduplicated virtual port series", n)
		}
		close(ch)
	}()
	metrics := collectNamed(t, ch)
	if len(metrics) != 2 {
		t.Fatalf("collected %d metrics, want 2", len(metrics))
	}
	for _, m := range metrics {
		l := labels(m.d)
		if l["port"] != "vip1" || l["project_id"] != "proj-1" || l["entry_kind"] != "lb" {
			t.Fatalf("unexpected labels: %v", l)
		}
	}
}

// TestEmitFIPInfoEmptyChassisNoVirtualEmit pins the guard against an empty
// local ChassisID: with ChassisID == "" and an unrealized VIP (no chassis
// column, no bound parent) VirtualPortChassis returns "" — the naive
// `vc == ChassisID` comparison would match "" == "" and emit an inventory
// series for an entry point realized nowhere.
func TestEmitFIPInfoEmptyChassisNoVirtualEmit(t *testing.T) {
	e := New(&config.Config{Chassis: "test-ch", FIPEnabled: true}, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	vip := &state.Port{
		UUID: "v1", LogicalPort: "vip1", Type: "virtual", DPKey: 5,
		ExternalIDs: map[string]string{"neutron:project_id": "proj-1", "neutron:device_owner": "Octavia:lb"},
		Addresses:   []string{"10.0.0.5"},
	}
	st := &state.State{
		ChassisID: "", // OVS external_ids:system-id missing
		Datapaths: map[uint64]*state.Datapath{
			1: {TunnelKey: 1, Type: "logical-router", Name: "r1"},
			5: {TunnelKey: 5, Type: "logical-switch", Name: "sw1"},
		},
		PortByDP: map[uint64][]*state.Port{
			1: {{UUID: "lrp1", LogicalPort: "lrp-sw1", Type: "patch", DPKey: 1, Options: map[string]string{"peer": "lsp-r1"}}},
		},
		PortByName: map[string]*state.Port{
			"vip1":   vip,
			"lsp-r1": {UUID: "lsp1", LogicalPort: "lsp-r1", Type: "router", DPKey: 5},
		},
		PortsByIP: map[string][]string{"10.0.0.5": {"vip1"}},
		FIPs:      []state.FIP{{RouterDPKey: 1, RouterName: "r1", ExternalIP: "203.0.113.10", LogicalIP: "10.0.0.5"}},
	}
	if cands := st.FIPPortCandidates(st.FIPs[0]); len(cands) != 1 || cands[0] != vip {
		t.Fatalf("FIPPortCandidates = %+v, want [vip1] so virtual guard is exercised", cands)
	}
	ch := make(chan prometheus.Metric, 4)
	go func() {
		if n := e.emitFIPInfo(ch, &scrapeResult{st: st}, ""); n != 0 {
			t.Errorf("emitFIPInfo = %d series with empty ChassisID and unrealized VIP, want 0", n)
		}
		close(ch)
	}()
	if metrics := collectNamed(t, ch); len(metrics) != 0 {
		t.Fatalf("collected %d metrics, want 0", len(metrics))
	}
}

func TestFIPMetricsDecoupledFromSBAndGatedOnDumpSuccess(t *testing.T) {
	e := New(&config.Config{Chassis: "test-ch", FIPEnabled: true}, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	defer e.loader.Close()

	// Case 1: SB failed (fipROK=false, st=nil) while both FIP OF dumps succeeded.
	// flows_seen and <t>_dump phase_duration_seconds must still be emitted.
	resSBDown := &scrapeResult{
		fipTablesResolved: true,
		fipDnatT:          13,
		fipSnatT:          49,
		fipDnat:           make([]ofclient.FlowStat, 3),
		fipSnat:           make([]ofclient.FlowStat, 4),
		fipDnatOK:         true,
		fipSnatOK:         true,
		durFIPDnat:        0.1,
		durFIPSnat:        0.2,
		fipROK:            false,
	}
	collect := func(res *scrapeResult) (map[string]float64, map[string]bool) {
		ch := make(chan prometheus.Metric, 64)
		go func() {
			e.emitScrape(ch, res)
			close(ch)
		}()
		flows := map[string]float64{}
		phases := map[string]bool{}
		for _, m := range collectNamed(t, ch) {
			switch m.desc {
			case e.flowsSeen:
				flows[labels(m.d)["table"]] = m.d.GetGauge().GetValue()
			case e.phaseDur:
				phases[labels(m.d)["phase"]] = true
			}
		}
		return flows, phases
	}

	flows, phases := collect(resSBDown)
	if flows["13"] != 3 || flows["49"] != 4 {
		t.Fatalf("FIP flows_seen when SB down = %v, want table 13=3 table 49=4", flows)
	}
	if !phases["13_dump"] || !phases["49_dump"] {
		t.Fatalf("FIP phase durations when SB down = %v, want 13_dump and 49_dump", phases)
	}

	// Case 2: SNAT dump failed (fipSnatOK=false) -> 49_dump and table 49 flows_seen omitted.
	resSnatFail := &scrapeResult{
		fipTablesResolved: true,
		fipDnatT:          13,
		fipSnatT:          49,
		fipDnat:           make([]ofclient.FlowStat, 2),
		fipDnatOK:         true,
		fipSnatOK:         false,
	}
	flows, phases = collect(resSnatFail)
	if _, has49 := flows["49"]; has49 || phases["49_dump"] {
		t.Fatalf("failed snat dump leaked metrics: flows=%v phases=%v", flows, phases)
	}
	if flows["13"] != 2 || !phases["13_dump"] {
		t.Fatalf("healthy dnat dump missing metrics: flows=%v phases=%v", flows, phases)
	}

	// Case 3: Auto-detection all_tables_dump failed -> all_tables_dump omitted.
	resAllFail := &scrapeResult{fipAllDump: true, fipAllOK: false}
	flows, phases = collect(resAllFail)
	if phases["all_tables_dump"] || len(flows) != 0 {
		t.Fatalf("failed all_tables_dump leaked metrics: flows=%v phases=%v", flows, phases)
	}
}

func TestWarnFIPZeroRawLFRowsSmokeCheck(t *testing.T) {
	const zeroLFWarn = "SB Logical_Flow monitor/select returned 0 rows while logical routers exist"
	const recoveredInfo = "SB Logical_Flow filter recovered (received 4 raw rows)"

	newExporter := func() (*Exporter, *bytes.Buffer) {
		var buf bytes.Buffer
		e := New(&config.Config{Chassis: "ch", FIPEnabled: true}, slog.New(slog.NewTextHandler(&buf, nil)))
		return e, &buf
	}
	stateWithRouters := func(routers bool, rawLF int) *state.State {
		dps := map[uint64]*state.Datapath{
			5: {TunnelKey: 5, Type: "logical-switch", Name: "sw1"},
		}
		if routers {
			dps[7] = &state.Datapath{TunnelKey: 7, Type: "logical-router", Name: "r1"}
		}
		return &state.State{
			ChassisID:        "ch",
			Datapaths:        dps,
			FIPsByLogicalIP:  map[string][]int{},
			FIPsByExternalIP: map[string][]int{},
			RawLFRows:        rawLF,
		}
	}

	// 1. Routers present, RawLFRows == 0, FIPs == 0: warns once across repeats.
	e, buf := newExporter()
	for i := 0; i < 3; i++ {
		e.warnFIPInventoryEmpty(&scrapeResult{st: stateWithRouters(true, 0), fipROK: true})
	}
	if n := strings.Count(buf.String(), zeroLFWarn); n != 1 {
		t.Fatalf("zero-LF warn count = %d, want 1:\n%s", n, buf.String())
	}

	// 2. Recovery when RawLFRows > 0 (even with FIPs == 0, legitimately FIP-free cluster):
	// clears the zero-LF flag so a later 0-row episode warns again.
	e.warnFIPInventoryEmpty(&scrapeResult{st: stateWithRouters(true, 4), fipROK: true})
	if !strings.Contains(buf.String(), recoveredInfo) {
		t.Fatalf("expected recovery log %q, got:\n%s", recoveredInfo, buf.String())
	}
	e.warnFIPInventoryEmpty(&scrapeResult{st: stateWithRouters(true, 0), fipROK: true})
	if n := strings.Count(buf.String(), zeroLFWarn); n != 2 {
		t.Fatalf("zero-LF warn count after recovery = %d, want 2:\n%s", n, buf.String())
	}

	// 3. RawLFRows > 0 from start: never fires zero-LF smoke-check warning.
	e2, buf2 := newExporter()
	e2.warnFIPInventoryEmpty(&scrapeResult{st: stateWithRouters(true, 4), fipROK: true})
	if strings.Contains(buf2.String(), zeroLFWarn) {
		t.Fatalf("RawLFRows=4 must not fire zero-LF smoke-check warning:\n%s", buf2.String())
	}

	// 4. Switch-only topology (no logical routers) with RawLFRows == 0:
	// must NOT fire zero-LF smoke-check warning.
	e3, buf3 := newExporter()
	e3.warnFIPInventoryEmpty(&scrapeResult{st: stateWithRouters(false, 0), fipROK: true})
	if strings.Contains(buf3.String(), zeroLFWarn) {
		t.Fatalf("switch-only topology must not fire zero-LF smoke-check warning:\n%s", buf3.String())
	}
}

func TestEmitSBObjectsFIPCounts(t *testing.T) {
	collectSBObjects := func(fipEnabled bool) map[string]float64 {
		e := New(&config.Config{Chassis: "test-ch", FIPEnabled: fipEnabled}, slog.New(slog.NewTextHandler(os.Stderr, nil)))
		defer e.loader.Close()
		res := &scrapeResult{
			sbLoaded: true,
			sbDPs:    2,
			sbPorts:  5,
			sbLFRows: 12,
			sbFIPs:   3,
		}
		ch := make(chan prometheus.Metric, 64)
		go func() {
			e.emitScrape(ch, res)
			close(ch)
		}()
		got := map[string]float64{}
		for _, m := range collectNamed(t, ch) {
			if m.desc == e.sbObjects {
				got[labels(m.d)["type"]] = m.d.GetGauge().GetValue()
			}
		}
		return got
	}

	withFIP := collectSBObjects(true)
	wantFIP := map[string]float64{
		"datapath":     2,
		"port":         5,
		"logical_flow": 12,
		"fip":          3,
	}
	if len(withFIP) != len(wantFIP) {
		t.Fatalf("sb_objects with FIPEnabled=true = %v, want %v", withFIP, wantFIP)
	}
	for k, w := range wantFIP {
		if withFIP[k] != w {
			t.Errorf("sb_objects{type=%q} = %v, want %v", k, withFIP[k], w)
		}
	}

	withoutFIP := collectSBObjects(false)
	if _, hasLF := withoutFIP["logical_flow"]; hasLF {
		t.Fatalf("sb_objects emitted logical_flow when FIPEnabled=false: %v", withoutFIP)
	}
	if _, hasFIP := withoutFIP["fip"]; hasFIP {
		t.Fatalf("sb_objects emitted fip when FIPEnabled=false: %v", withoutFIP)
	}
	if withoutFIP["datapath"] != 2 || withoutFIP["port"] != 5 {
		t.Fatalf("sb_objects base counts when FIPEnabled=false = %v", withoutFIP)
	}
}

func fipIPv6TestState() *state.State {
	vm := &state.Port{
		UUID: "v6", LogicalPort: "vm-v6", TunnelKey: 9, DPKey: 5, Chassis: "c-uuid",
		Addresses: []string{"fd00::5"},
	}
	return &state.State{
		ChassisID:         "test-ch",
		ChassisNameByUUID: map[string]string{"c-uuid": "test-ch"},
		Datapaths: map[uint64]*state.Datapath{
			5: {TunnelKey: 5, Type: "logical-switch", Name: "n", Name2: "probe-net-v6"},
			7: {TunnelKey: 7, Type: "logical-router", Name: "neutron-r1"},
		},
		PortByKey: map[state.DPPortKey]*state.Port{
			{DPKey: 5, PortKey: 9}: vm,
		},
		PortByName: map[string]*state.Port{"vm-v6": vm},
		IfByOfPort: map[int64]string{9: "vm-v6"},
		PortsByIP:  map[string][]string{"fd00::5": {"vm-v6"}},
		FIPs: []state.FIP{
			{RouterDPKey: 7, RouterName: "neutron-r1", ExternalIP: "2001:db8::7", LogicalIP: "fd00::5"},
		},
		FIPsByLogicalIP:  map[string][]int{"fd00::5": {0}},
		FIPsByExternalIP: map[string][]int{"2001:db8::7": {0}},
	}
}

func TestEmitFIPRouterAndInfoIPv6(t *testing.T) {
	e := New(&config.Config{CMS: "none", Chassis: "ch", FIPEnabled: true, TableFIPDnat: 13, TableFIPSnat: 49},
		slog.New(slog.NewTextHandler(os.Stderr, nil)))
	defer e.Close()
	st := fipIPv6TestState()
	st.SetCMS(e.cms)

	routerMeta := make([]byte, 8)
	binary.BigEndian.PutUint64(routerMeta, 7)
	extIP := ip6b("2001:db8::7")
	logIP := ip6b("fd00::5")
	otherIP := ip6b("2001:db8::99")

	res := &scrapeResult{
		st: st,
		fipDnat: []ofclient.FlowStat{
			{PacketCount: 11, ByteCount: 1100, HasNAT: true, Match: ofclient.OXM{0x80000408: routerMeta, 0x80003610: extIP}},
			// Unknown IPv6 dst: ignored.
			{PacketCount: 5, ByteCount: 500, HasNAT: true, Match: ofclient.OXM{0x80000408: routerMeta, 0x80003610: otherIP}},
			// Commit-shaped NAT(dst=...): ignored.
			{PacketCount: 7, ByteCount: 700, HasNAT: true, NATDst: true, Match: ofclient.OXM{0x80000408: routerMeta, 0x80003610: extIP}},
		},
		fipSnat: []ofclient.FlowStat{
			{PacketCount: 8, ByteCount: 800, HasNAT: true, Match: ofclient.OXM{0x80000408: routerMeta, 0x80003410: logIP}},
		},
	}

	ch := make(chan prometheus.Metric, 32)
	go func() {
		n := e.emitFIPRouter(ch, res, "ch")
		n += e.emitFIPInfo(ch, res, "ch")
		if n != 5 {
			t.Errorf("emitFIPRouter+Info IPv6 = %d series, want 5 (4 traffic + 1 info)", n)
		}
		close(ch)
	}()

	gotPkts := map[string]float64{}
	gotInfo := 0
	for _, m := range collectNamed(t, ch) {
		l := labels(m.d)
		switch m.desc {
		case e.fipPkts:
			if l["fip"] != "2001:db8::7" {
				t.Errorf("fip label = %q, want 2001:db8::7", l["fip"])
			}
			gotPkts[l["direction"]] = m.d.GetCounter().GetValue()
		case e.fipInfo:
			gotInfo++
			if l["fip"] != "2001:db8::7" || l["logical_ip"] != "fd00::5" || l["port"] != "vm-v6" {
				t.Errorf("unexpected IPv6 fip info labels: %v", l)
			}
		}
	}
	if gotPkts["ingress"] != 11 || gotPkts["egress"] != 8 {
		t.Fatalf("IPv6 fip packets = %v, want ingress=11 egress=8", gotPkts)
	}
	if gotInfo != 1 {
		t.Fatalf("IPv6 fip info count = %d, want 1", gotInfo)
	}
}

func ip6b(ip string) []byte {
	parsed := net.ParseIP(ip).To16()
	if parsed == nil {
		panic("invalid IPv6: " + ip)
	}
	return parsed
}
