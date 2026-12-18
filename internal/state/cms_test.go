// SPDX-License-Identifier: Apache-2.0

package state

import (
	"encoding/json"
	"slices"
	"testing"
	"time"
)

func mustCMS(t *testing.T, name string) CMS {
	t.Helper()
	cms, err := NewCMS(name)
	if err != nil {
		t.Fatalf("NewCMS(%q): %v", name, err)
	}
	return cms
}

func TestNewCMSAndStateDefaults(t *testing.T) {
	none := mustCMS(t, "none")
	if none.Name() != "none" {
		t.Fatalf("none.Name() = %q, want none", none.Name())
	}
	osCMS := mustCMS(t, "openstack")
	if osCMS.Name() != "openstack" {
		t.Fatalf("openstack.Name() = %q, want openstack", osCMS.Name())
	}
	for _, bad := range []string{"", "auto", "OPENSTACK", "None", "k8s"} {
		if _, err := NewCMS(bad); err == nil {
			t.Fatalf("NewCMS(%q): expected error, got nil", bad)
		}
	}

	var nilState *State
	if got := nilState.CMS().Name(); got != "none" {
		t.Fatalf("(*State)(nil).CMS().Name() = %q, want none", got)
	}
	if got := nilState.DisplayName(&Datapath{Name: "n1", Name2: "n2"}); got != "n1" {
		t.Fatalf("(*State)(nil).DisplayName = %q, want n1", got)
	}
	nilState.SetCMS(osCMS) // must not panic

	zero := &State{}
	if got := zero.CMS().Name(); got != "none" {
		t.Fatalf("zero State.CMS().Name() = %q, want none", got)
	}
	zero.SetCMS(osCMS)
	if got := zero.CMS().Name(); got != "openstack" {
		t.Fatalf("after SetCMS(openstack): %q, want openstack", got)
	}
	cloned := zero.Clone()
	if got := cloned.CMS().Name(); got != "openstack" {
		t.Fatalf("Clone().CMS().Name() = %q, want openstack", got)
	}
	zero.SetCMS(nil)
	if got := zero.CMS().Name(); got != "none" {
		t.Fatalf("after SetCMS(nil): %q, want none", got)
	}
	if got := cloned.CMS().Name(); got != "openstack" {
		t.Fatalf("Clone().CMS() mutated by original SetCMS(nil): %q", got)
	}
}

func TestCMSNoneIgnoresOpenStackConventions(t *testing.T) {
	cms := mustCMS(t, "none")

	dpSwitch := &Datapath{TunnelKey: 5, Type: "logical-switch", Name: "native-sw", Name2: "os-net"}
	dpRouter := &Datapath{TunnelKey: 7, Type: "logical-router", Name: "native-rtr", Name2: "os-rtr"}
	dpRouterNoName := &Datapath{TunnelKey: 8, Type: "logical-router", Name: "", Name2: "only-name2"}

	if got := cms.DatapathDisplayName(dpSwitch); got != "native-sw" {
		t.Fatalf("DatapathDisplayName(sw) = %q, want native-sw", got)
	}
	if got := cms.DatapathDisplayName(dpRouterNoName); got != "" {
		t.Fatalf("DatapathDisplayName(no name) = %q, want empty (must ignore Name2)", got)
	}
	if got := cms.DatapathDisplayName(nil); got != "" {
		t.Fatalf("DatapathDisplayName(nil) = %q, want empty", got)
	}

	// Switch port named with UUID + neutron:device_id, matching lrp-<uuid> in PortByName,
	// but WITHOUT options:peer or NB lspRouterPort: none must NOT resolve it.
	lspConvOnly := &Port{
		UUID:        "u-lsp-conv",
		LogicalPort: "1111-2222",
		Type:        "router",
		TunnelKey:   1,
		DPKey:       5,
		ExternalIDs: map[string]string{
			"neutron:device_id":    "native-rtr",
			"neutron:cidrs":        "192.0.2.1/24",
			"neutron:network_name": "os-net",
		},
	}
	lrpConvOnly := &Port{
		UUID:        "u-lrp-conv",
		LogicalPort: "lrp-1111-2222",
		Type:        "patch",
		TunnelKey:   1,
		DPKey:       7,
		ExternalIDs: map[string]string{"neutron:network_name": "os-rtr-net"},
	}

	// Native OVN pair linked by options:peer (plus a second pair linked via NB).
	lspNative := &Port{
		UUID:        "u-lsp-nat",
		LogicalPort: "sw-to-rtr",
		Type:        "router",
		TunnelKey:   2,
		DPKey:       5,
		Options:     map[string]string{"peer": "rtr-to-sw"},
		Addresses:   []string{"10.10.0.1", "10.10.0.1"},
	}
	lrpNative := &Port{
		UUID:        "u-lrp-nat",
		LogicalPort: "rtr-to-sw",
		Type:        "patch",
		TunnelKey:   2,
		DPKey:       7,
		Options:     map[string]string{"peer": "sw-to-rtr"},
		Addresses:   []string{"10.10.0.254"},
	}
	crNative := &Port{
		UUID:        "u-cr-nat",
		LogicalPort: "cr-rtr-to-sw",
		Type:        "chassisredirect",
		TunnelKey:   3,
		DPKey:       7,
	}
	lspNB := &Port{
		UUID:        "u-lsp-nb",
		LogicalPort: "nb-lsp",
		Type:        "router",
		TunnelKey:   3,
		DPKey:       5,
		Options:     map[string]string{"peer": "rtr-to-sw"}, // NB takes precedence over peer
	}
	lrpNB := &Port{
		UUID:        "u-lrp-nb",
		LogicalPort: "nb-lrp",
		Type:        "patch",
		TunnelKey:   4,
		DPKey:       7,
	}

	st := &State{
		cms: cms,
		Datapaths: map[uint64]*Datapath{
			5: dpSwitch,
			7: dpRouter,
			8: dpRouterNoName,
		},
		PortByName: map[string]*Port{
			"1111-2222":     lspConvOnly,
			"lrp-1111-2222": lrpConvOnly,
			"sw-to-rtr":     lspNative,
			"rtr-to-sw":     lrpNative,
			"cr-rtr-to-sw":  crNative,
			"nb-lsp":        lspNB,
			"nb-lrp":        lrpNB,
		},
		PortByKey: map[DPPortKey]*Port{
			{DPKey: 5, PortKey: 1}: lspConvOnly,
			{DPKey: 5, PortKey: 2}: lspNative,
			{DPKey: 7, PortKey: 1}: lrpConvOnly,
			{DPKey: 7, PortKey: 2}: lrpNative,
		},
		lspRouterPort: map[string]string{
			"nb-lsp": "nb-lrp",
		},
	}

	if _, _, ok := cms.ResolvePeerLRP(lspConvOnly, st); ok {
		t.Fatal("cmsNone.ResolvePeerLRP resolved lrp-*/neutron:device_id without options:peer or NB")
	}
	if name, dp, ok := cms.ResolvePeerLRP(lspNative, st); !ok || name != "rtr-to-sw" || dp != dpRouter {
		t.Fatalf("cmsNone.ResolvePeerLRP(native) = (%q, %v, %v)", name, dp, ok)
	}
	if name, dp, ok := cms.ResolvePeerLRP(lspNB, st); !ok || name != "nb-lrp" || dp != dpRouter {
		t.Fatalf("cmsNone.ResolvePeerLRP(NB) = (%q, %v, %v)", name, dp, ok)
	}

	if _, ok := cms.ResolvePeerLSP(lrpConvOnly, st); ok {
		t.Fatal("cmsNone.ResolvePeerLSP resolved lrp- stripped name without options:peer")
	}
	if got, ok := cms.ResolvePeerLSP(crNative, st); !ok || got != lspNative {
		t.Fatalf("cmsNone.ResolvePeerLSP(crNative) = (%v, %v), want lspNative", got, ok)
	}

	if got := cms.PortAddresses(lspConvOnly); len(got) != 0 {
		t.Fatalf("cmsNone.PortAddresses must ignore neutron:cidrs, got %v", got)
	}
	if got := cms.PortAddresses(lspNative); !slices.Equal(got, []string{"10.10.0.1"}) {
		t.Fatalf("cmsNone.PortAddresses(lspNative) = %v, want [10.10.0.1]", got)
	}
	if got := st.RouterPortAddresses(crNative); !slices.Equal(got, []string{"10.10.0.1"}) {
		t.Fatalf("st.RouterPortAddresses(crNative) = %v, want [10.10.0.1]", got)
	}
	if got := st.RouterPortNetwork(crNative); got != "native-sw" {
		t.Fatalf("st.RouterPortNetwork(crNative) = %q, want native-sw", got)
	}
	if got := st.RouterPortNetwork(lrpConvOnly); got != "" {
		t.Fatalf("st.RouterPortNetwork(lrpConvOnly) = %q, want empty (must ignore neutron:network_name)", got)
	}

	// PreferVMInfoPort returns 0 regardless of neutron:device_id.
	vmWithDev := &Port{UUID: "a", ExternalIDs: map[string]string{
		"neutron:device_id":    "dev-1",
		"neutron:project_id":   "proj-1",
		"neutron:port_fip":     "203.0.113.10",
		"neutron:port_name":    "my-port",
		"neutron:device_owner": "compute:nova",
		"neutron:is_ext_gw":    "True",
	}}
	vmNoDev := &Port{UUID: "b"}
	if got := cms.PreferVMInfoPort(vmWithDev, vmNoDev); got != 0 {
		t.Fatalf("cmsNone.PreferVMInfoPort = %d, want 0", got)
	}

	noneLabels := cms.Labels()
	if noneLabels.RouterPortInfo != nil || cms.RouterPortInfoValues(vmWithDev) != nil {
		t.Fatal("cmsNone RouterPortInfo labels/values must be nil")
	}
	if noneLabels.VMPortInfo != nil || cms.VMPortInfoValues(vmWithDev) != nil {
		t.Fatal("cmsNone VMPortInfo labels/values must be nil")
	}
	if noneLabels.FIPInfo != nil || cms.FIPInfoValues(vmWithDev) != nil {
		t.Fatal("cmsNone FIPInfo labels/values must be nil")
	}
	if noneLabels.FIPTraffic != nil || cms.FIPTrafficValues(st, FIP{}) != nil {
		t.Fatal("cmsNone FIPTraffic labels/values must be nil")
	}
}

func TestCMSOpenStackPrecedenceAndLabels(t *testing.T) {
	cms := mustCMS(t, "openstack")

	dpSwitch := &Datapath{TunnelKey: 5, Type: "logical-switch", Name: "neutron-sw", Name2: "net-blue"}
	dpRouter := &Datapath{TunnelKey: 7, Type: "logical-router", Name: "router-uuid-1", Name2: "rtr-main"}
	dpRouterFallback := &Datapath{TunnelKey: 8, Type: "logical-router", Name: "router-uuid-2"}

	if got := cms.DatapathDisplayName(dpRouter); got != "rtr-main" {
		t.Fatalf("DatapathDisplayName(dpRouter) = %q, want rtr-main", got)
	}
	if got := cms.DatapathDisplayName(dpRouterFallback); got != "router-uuid-2" {
		t.Fatalf("DatapathDisplayName(dpRouterFallback) = %q, want router-uuid-2", got)
	}

	lspNB := &Port{
		UUID: "u1", LogicalPort: "lsp-1", Type: "router", DPKey: 5,
		Options:     map[string]string{"peer": "lrp-peer-fallback"},
		ExternalIDs: map[string]string{"neutron:device_id": "router-uuid-2"},
	}
	lrpNB := &Port{UUID: "u2", LogicalPort: "lrp-nb-target", Type: "patch", DPKey: 7}
	lrpConv := &Port{UUID: "u3", LogicalPort: "lrp-lsp-1", Type: "patch", DPKey: 7}
	lrpPeer := &Port{UUID: "u4", LogicalPort: "lrp-peer-fallback", Type: "patch", DPKey: 7}

	lspConv := &Port{
		UUID: "u5", LogicalPort: "lsp-conv", Type: "router", DPKey: 5,
		ExternalIDs: map[string]string{"neutron:cidrs": "10.0.0.1/24 10.0.0.1/24 10.0.0.2/24"},
		Addresses:   []string{"10.0.0.99"},
	}
	lrpForConv := &Port{UUID: "u6", LogicalPort: "lrp-lsp-conv", Type: "patch", DPKey: 7}
	crForConv := &Port{UUID: "u7", LogicalPort: "cr-lrp-lsp-conv", Type: "chassisredirect", DPKey: 7}

	lspDevOnly := &Port{
		UUID: "u8", LogicalPort: "lsp-dev-only", Type: "router", DPKey: 5,
		ExternalIDs: map[string]string{"neutron:device_id": "router-uuid-2"},
	}
	lrpOrphan := &Port{
		UUID: "u9", LogicalPort: "lrp-orphan", Type: "patch", DPKey: 7,
		ExternalIDs: map[string]string{"neutron:network_name": "ext-fallback-net", "neutron:is_ext_gw": "True"},
	}

	vm1 := &Port{
		UUID: "vm-u1", LogicalPort: "vm1", Type: "", DPKey: 5,
		Addresses: []string{"10.0.0.5"},
		ExternalIDs: map[string]string{
			"neutron:project_id":   "proj-a",
			"neutron:device_id":    "inst-1",
			"neutron:port_fip":     "203.0.113.5",
			"neutron:port_name":    "web-0",
			"neutron:device_owner": "compute:nova",
		},
	}
	vipLB := &Port{
		UUID: "vip-u1", LogicalPort: "vip1", Type: "virtual", DPKey: 5,
		Addresses: []string{"10.0.0.20"},
		ExternalIDs: map[string]string{
			"neutron:project_id":   "proj-lb",
			"neutron:device_id":    "lb-1",
			"neutron:port_name":    "octavia-lb-port",
			"neutron:device_owner": "Octavia",
		},
	}

	st := &State{
		cms: cms,
		Datapaths: map[uint64]*Datapath{
			5: dpSwitch,
			7: dpRouter,
			8: dpRouterFallback,
		},
		PortByName: map[string]*Port{
			"lsp-1":             lspNB,
			"lrp-nb-target":     lrpNB,
			"lrp-lsp-1":         lrpConv,
			"lrp-peer-fallback": lrpPeer,
			"lsp-conv":          lspConv,
			"lrp-lsp-conv":      lrpForConv,
			"cr-lrp-lsp-conv":   crForConv,
			"lsp-dev-only":      lspDevOnly,
			"lrp-orphan":        lrpOrphan,
			"vm1":               vm1,
			"vip1":              vipLB,
		},
		PortByDP: map[uint64][]*Port{
			5: {lspNB, lspConv, lspDevOnly, vm1, vipLB},
			7: {lrpNB, lrpConv, lrpPeer, lrpForConv, crForConv, lrpOrphan},
		},
		PortsByIP: map[string][]string{
			"10.0.0.5":  {"lrp-orphan", "vm1"}, // non-workload lrp-orphan sorted first to test filter
			"10.0.0.20": {"vip1"},
		},
		lspRouterPort: map[string]string{
			"lsp-1": "lrp-nb-target",
		},
	}

	// Precedence 1: NB lspRouterPort wins over lrp-<lsp> and options:peer.
	if name, dp, ok := cms.ResolvePeerLRP(lspNB, st); !ok || name != "lrp-nb-target" || dp != dpRouter {
		t.Fatalf("ResolvePeerLRP(NB) = (%q, %v, %v)", name, dp, ok)
	}
	// Precedence 2: remove NB entry -> lrp-<lsp> wins over options:peer.
	delete(st.lspRouterPort, "lsp-1")
	if name, dp, ok := cms.ResolvePeerLRP(lspNB, st); !ok || name != "lrp-lsp-1" || dp != dpRouter {
		t.Fatalf("ResolvePeerLRP(lrp-) = (%q, %v, %v)", name, dp, ok)
	}
	// Precedence 3: remove lrp-<lsp> -> options:peer wins over neutron:device_id.
	delete(st.PortByName, "lrp-lsp-1")
	if name, dp, ok := cms.ResolvePeerLRP(lspNB, st); !ok || name != "lrp-peer-fallback" || dp != dpRouter {
		t.Fatalf("ResolvePeerLRP(options:peer) = (%q, %v, %v)", name, dp, ok)
	}
	// Precedence 4: neutron:device_id router-level match returns empty lrpName.
	if name, dp, ok := cms.ResolvePeerLRP(lspDevOnly, st); !ok || name != "" || dp != dpRouterFallback {
		t.Fatalf("ResolvePeerLRP(device_id) = (%q, %v, %v)", name, dp, ok)
	}

	// PortAddresses prioritizes neutron:cidrs over Addresses, falls back to Addresses.
	if got := cms.PortAddresses(lspConv); !slices.Equal(got, []string{"10.0.0.1/24", "10.0.0.2/24"}) {
		t.Fatalf("PortAddresses(neutron:cidrs) = %v", got)
	}
	if got := cms.PortAddresses(vm1); !slices.Equal(got, []string{"10.0.0.5"}) {
		t.Fatalf("PortAddresses(fallback) = %v", got)
	}

	if got := st.RouterPortAddresses(crForConv); !slices.Equal(got, []string{"10.0.0.1/24", "10.0.0.2/24"}) {
		t.Fatalf("RouterPortAddresses(crForConv) = %v", got)
	}
	if got := st.RouterPortNetwork(crForConv); got != "net-blue" {
		t.Fatalf("RouterPortNetwork(crForConv) = %q, want net-blue", got)
	}
	if got := st.RouterPortNetwork(lrpOrphan); got != "ext-fallback-net" {
		t.Fatalf("RouterPortNetwork(orphan) = %q, want ext-fallback-net", got)
	}

	if cms.PreferVMInfoPort(vm1, lrpOrphan) != 1 || cms.PreferVMInfoPort(lrpOrphan, vm1) != -1 || cms.PreferVMInfoPort(vm1, vipLB) != 0 {
		t.Fatal("PreferVMInfoPort returned unexpected ordering")
	}

	labels := cms.Labels()
	if !slices.Equal(labels.RouterPortInfo, []string{"ext_gw"}) {
		t.Fatalf("RouterPortInfo = %v", labels.RouterPortInfo)
	}
	if !slices.Equal(cms.RouterPortInfoValues(lrpOrphan), []string{"true"}) {
		t.Fatalf("RouterPortInfoValues = %v", cms.RouterPortInfoValues(lrpOrphan))
	}
	if !slices.Equal(labels.VMPortInfo, []string{"project_id", "device_id", "fip"}) {
		t.Fatalf("VMPortInfo = %v", labels.VMPortInfo)
	}
	if !slices.Equal(cms.VMPortInfoValues(vm1), []string{"proj-a", "inst-1", "203.0.113.5"}) {
		t.Fatalf("VMPortInfoValues = %v", cms.VMPortInfoValues(vm1))
	}
	if !slices.Equal(labels.FIPInfo, []string{"project_id", "port_name", "entry_kind", "device_id"}) {
		t.Fatalf("FIPInfo = %v", labels.FIPInfo)
	}
	if !slices.Equal(cms.FIPInfoValues(vm1), []string{"proj-a", "web-0", "vm", "inst-1"}) {
		t.Fatalf("FIPInfoValues(vm1) = %v", cms.FIPInfoValues(vm1))
	}
	if !slices.Equal(cms.FIPInfoValues(vipLB), []string{"proj-lb", "octavia-lb-port", "lb", "lb-1"}) {
		t.Fatalf("FIPInfoValues(vipLB) = %v", cms.FIPInfoValues(vipLB))
	}
	if !slices.Equal(labels.FIPTraffic, []string{"project_id"}) {
		t.Fatalf("FIPTraffic = %v", labels.FIPTraffic)
	}
	if got := cms.FIPTrafficValues(st, FIP{RouterDPKey: 7, LogicalIP: "10.0.0.5"}); !slices.Equal(got, []string{"proj-a"}) {
		t.Fatalf("FIPTrafficValues(vm) = %v, want [proj-a]", got)
	}
	if got := cms.FIPTrafficValues(st, FIP{RouterDPKey: 7, LogicalIP: "10.0.0.20"}); !slices.Equal(got, []string{"proj-lb"}) {
		t.Fatalf("FIPTrafficValues(virtual) = %v, want [proj-lb]", got)
	}
	if got := cms.FIPTrafficValues(st, FIP{RouterDPKey: 7, LogicalIP: "10.0.0.250"}); !slices.Equal(got, []string{""}) {
		t.Fatalf("FIPTrafficValues(unassociated) = %v, want [\"\"]", got)
	}
}

func TestLoaderNeedPortMACAndCMSSelectAndMonitor(t *testing.T) {
	rows := map[string][]map[string]any{
		"Datapath_Binding": {
			{"_uuid": []any{"uuid", "dpr"}, "tunnel_key": float64(7),
				"external_ids": extMap("logical-router", "lr-1", "name", "native-r1", "name2", "os-r1")},
			{"_uuid": []any{"uuid", "dps"}, "tunnel_key": float64(5),
				"external_ids": extMap("logical-switch", "ls-1", "name", "native-s1", "name2", "os-s1")},
		},
		"Port_Binding": {
			{"_uuid": []any{"uuid", "vm1"}, "tunnel_key": float64(2), "logical_port": "vm1",
				"type": "", "datapath": []any{"uuid", "dps"},
				"mac":          setVal("fa:16:3e:00:00:01 10.0.0.5"),
				"external_ids": extMap("neutron:cidrs", "10.0.0.5/24"), "options": extMap()},
		},
	}

	// 1. Select path with NeedPortMAC=true and FIPEnabled=false under --cms=none.
	sb := newFakeOVSDB(t)
	sb.rows = rows

	l := NewLoader(0)
	l.CMS = mustCMS(t, "none")
	l.NeedPortMAC = true
	l.FIPEnabled = false
	defer l.Close()

	st, err := l.LoadSB([]string{sb.endpoint()}, nil)
	if err != nil {
		t.Fatalf("LoadSB: %v", err)
	}
	if st.CMS().Name() != "none" {
		t.Fatalf("st.CMS().Name() = %q, want none", st.CMS().Name())
	}
	if got := st.DisplayName(st.Datapaths[7]); got != "native-r1" {
		t.Fatalf("DisplayName(router) = %q, want native-r1", got)
	}
	if got := st.PortAddresses(st.PortByName["vm1"]); !slices.Equal(got, []string{"10.0.0.5"}) {
		t.Fatalf("PortAddresses(vm1) = %v, want [10.0.0.5]", got)
	}
	var sawPB, sawLF bool
	for _, op := range sb.lastTransactOps() {
		switch op["table"] {
		case "Port_Binding":
			sawPB = true
			cols, _ := op["columns"].([]any)
			var hasMAC bool
			for _, c := range cols {
				if s, _ := c.(string); s == "mac" {
					hasMAC = true
				}
			}
			if !hasMAC {
				t.Fatalf("NeedPortMAC select must include mac column on Port_Binding: %v", cols)
			}
		case lfTable:
			sawLF = true
		}
	}
	if !sawPB || sawLF {
		t.Fatalf("sawPB=%v sawLF=%v, want true and false", sawPB, sawLF)
	}

	// 2. Monitor replica path with NeedPortMAC=true and CMS=openstack.
	shrinkDefaultLadder(t)
	mon := newFakeMon(t)
	mon.rows = rows

	lMon := NewLoaderWithLogger(time.Second, nil)
	lMon.MonitorEnabled = true
	lMon.SelectFallback = false
	lMon.FIPEnabled = false
	lMon.NeedPortMAC = true
	lMon.CMS = mustCMS(t, "openstack")
	defer lMon.Close()

	stMon, err := lMon.LoadSB([]string{mon.endpoint()}, nil)
	if err != nil {
		t.Fatalf("monitor LoadSB: %v", err)
	}
	if stMon.CMS().Name() != "openstack" {
		t.Fatalf("monitor stMon.CMS().Name() = %q, want openstack", stMon.CMS().Name())
	}
	if got := stMon.DisplayName(stMon.Datapaths[7]); got != "os-r1" {
		t.Fatalf("monitor DisplayName(router) = %q, want os-r1", got)
	}
	if got := stMon.PortAddresses(stMon.PortByName["vm1"]); !slices.Equal(got, []string{"10.0.0.5/24"}) {
		t.Fatalf("monitor PortAddresses(vm1) = %v, want [10.0.0.5/24]", got)
	}

	mon.mu.Lock()
	pbRaw := mon.monReqs["Port_Binding"]
	mon.mu.Unlock()
	var pbEntries []struct {
		Columns []string `json:"columns"`
	}
	if err := json.Unmarshal(pbRaw, &pbEntries); err != nil || len(pbEntries) != 1 {
		t.Fatalf("Port_Binding monitor request = %s (err=%v)", pbRaw, err)
	}
	if !slices.Contains(pbEntries[0].Columns, "mac") {
		t.Fatalf("monitor_cond_since Port_Binding columns = %v, want mac included", pbEntries[0].Columns)
	}
}

type fakeBadCMS struct {
	name   string
	schema LabelSchema
	rpVals []string
	vmVals []string
	fiVals []string
	ftVals []string
}

func (f fakeBadCMS) Name() string                                         { return f.name }
func (fakeBadCMS) DatapathDisplayName(*Datapath) string                   { return "" }
func (fakeBadCMS) ResolvePeerLRP(*Port, *State) (string, *Datapath, bool) { return "", nil, false }
func (fakeBadCMS) ResolvePeerLSP(*Port, *State) (*Port, bool)             { return nil, false }
func (fakeBadCMS) PortAddresses(*Port) []string                           { return nil }
func (fakeBadCMS) PortNetworkFallback(*Port) string                       { return "" }
func (fakeBadCMS) PreferVMInfoPort(_, _ *Port) int                        { return 0 }
func (f fakeBadCMS) Labels() LabelSchema                                  { return f.schema }
func (f fakeBadCMS) RouterPortInfoValues(*Port) []string                  { return f.rpVals }
func (f fakeBadCMS) VMPortInfoValues(*Port) []string                      { return f.vmVals }
func (f fakeBadCMS) FIPInfoValues(*Port) []string                         { return f.fiVals }
func (f fakeBadCMS) FIPTrafficValues(*State, FIP) []string                { return f.ftVals }

func TestValidateCMS(t *testing.T) {
	if err := ValidateCMS(nil); err == nil {
		t.Fatal("ValidateCMS(nil) = nil, want error")
	}
	if err := ValidateCMS(cmsNone{}); err != nil {
		t.Fatalf("ValidateCMS(cmsNone) = %v", err)
	}
	if err := ValidateCMS(cmsOpenStack{}); err != nil {
		t.Fatalf("ValidateCMS(cmsOpenStack) = %v", err)
	}
	cases := []struct {
		name string
		cms  CMS
	}{
		{
			name: "invalid label regex",
			cms: fakeBadCMS{
				name:   "bad-regex",
				schema: LabelSchema{RouterPortInfo: []string{"bad-label"}},
				rpVals: []string{""},
			},
		},
		{
			name: "duplicate label in family",
			cms: fakeBadCMS{
				name:   "dup",
				schema: LabelSchema{VMPortInfo: []string{"tenant", "tenant"}},
				vmVals: []string{"", ""},
			},
		},
		{
			name: "collision with base label",
			cms: fakeBadCMS{
				name:   "collide",
				schema: LabelSchema{FIPInfo: []string{"logical_ip"}},
				fiVals: []string{""},
			},
		},
		{
			name: "nil-safe value length mismatch",
			cms: fakeBadCMS{
				name:   "mismatch",
				schema: LabelSchema{FIPTraffic: []string{"tenant", "zone"}},
				ftVals: []string{""},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateCMS(tc.cms); err == nil {
				t.Fatalf("ValidateCMS(%s) = nil, want error", tc.name)
			}
		})
	}
}

func TestAlignLabelValues(t *testing.T) {
	in := []string{"a", "b"}
	exact := AlignLabelValues(in, 2)
	if !slices.Equal(exact, in) {
		t.Fatalf("exact = %v, want %v", exact, in)
	}
	exact[0] = "z"
	if in[0] != "z" {
		t.Fatal("exact-length path unexpectedly allocated a copy")
	}
	if got := AlignLabelValues([]string{"a"}, 3); !slices.Equal(got, []string{"a", "", ""}) {
		t.Fatalf("padded = %v, want [a \"\" \"\"]", got)
	}
	if got := AlignLabelValues([]string{"a", "b", "c"}, 2); !slices.Equal(got, []string{"a", "b"}) {
		t.Fatalf("truncated = %v, want [a b]", got)
	}
	if got := AlignLabelValues([]string{"a"}, 0); got != nil {
		t.Fatalf("want=0 got %v, want nil", got)
	}
}
