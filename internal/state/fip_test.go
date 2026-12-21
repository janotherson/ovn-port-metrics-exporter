// SPDX-License-Identifier: Apache-2.0

package state

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// extMap wraps key/value pairs in the OVSDB map wire format that
// AsStringMap decodes (["map", [[k, v], ...]]).
func extMap(kv ...string) any {
	pairs := make([]any, 0, len(kv)/2)
	for i := 0; i+1 < len(kv); i += 2 {
		pairs = append(pairs, []any{kv[i], kv[i+1]})
	}
	return []any{"map", pairs}
}

// setVal wraps elements in the OVSDB set wire format (["set", [...]]),
// as ovsdb-server sends multi-element sets.
func setVal(elem ...string) []any {
	elems := make([]any, 0, len(elem))
	for _, e := range elem {
		elems = append(elems, e)
	}
	return []any{"set", elems}
}

// fipSBRows assembles raw SB rows of one router datapath, one switch
// datapath and one VIF.
func fipSBRows() map[string][]map[string]any {
	return map[string][]map[string]any{
		"Datapath_Binding": {
			{"_uuid": []any{"uuid", "dpr"}, "tunnel_key": float64(7),
				"external_ids": extMap("logical-router", "lr-uuid", "name", "neutron-r1")},
			{"_uuid": []any{"uuid", "dps"}, "tunnel_key": float64(5),
				"external_ids": extMap("logical-switch", "ls-uuid", "name", "neutron-n1", "name2", "net1")},
		},
		"Port_Binding": {
			// VM VIF carrying the internal address; a multi-element
			// addresses set arrives in the wrapped ["set", [...]] wire
			// form, elements mix "mac ip" strings and OVN keywords.
			{"_uuid": []any{"uuid", "p1"}, "tunnel_key": float64(8), "logical_port": "vm1",
				"type": "", "datapath": []any{"uuid", "dps"},
				"mac":          setVal("fa:16:3e:aa:bb:cc 10.0.0.5", "unknown"),
				"external_ids": extMap(), "options": extMap()},
		},
	}
}

// fipLFRows assembles raw SB Logical_Flow rows: the FIP translation pair
// on the router datapath plus the noise rows northd also generates there.
// Matches use the 26.03 northd compound shape and rows carry the SB
// 21.8.0 logical_datapath column and external_ids["stage-name"]. Both
// server-side stage filtering (lfStageWhere) and strict client-side row
// validation ensure noise rows are excluded.
func fipLFRows() []map[string]any {
	return []map[string]any{
		// The FIP pair: dnat (ingress) + snat (egress) on the router
		// datapath, compound matches with the router-port clause exactly
		// as 26.03 northd writes them, and the snat action in the
		// dominant 26.03 compound statement form (eth.src preamble).
		// Both are kept and joined.
		{"_uuid": []any{"uuid", "lf-dnat"}, "match": `ip && ip4.dst == 203.0.113.7 && inport == "lrp-4a2f"`,
			"actions": "ct_dnat(10.0.0.5);", "logical_datapath": []any{"uuid", "dpr"}},
		{"_uuid": []any{"uuid", "lf-snat"}, "match": `ip && ip4.src == 10.0.0.5 && outport == "lrp-4a2f"`,
			"actions": "ct_snat(203.0.113.7);", "logical_datapath": []any{"uuid", "dpr"}},
		// Subnet SNAT (a plain NB snat rule): the /22 match is rejected —
		// only bare host addresses enter the inventory.
		{"_uuid": []any{"uuid", "lf-subnet"}, "match": "ip && ip4.src == 10.0.0.0/22",
			"actions": "ct_snat(203.0.113.1);", "logical_datapath": []any{"uuid", "dpr"}},
		// CIDR on the dnat side: equally rejected.
		{"_uuid": []any{"uuid", "lf-cidr-dnat"}, "match": "ip && ip4.dst == 10.0.0.0/22",
			"actions": "ct_dnat(10.0.0.5);", "logical_datapath": []any{"uuid", "dpr"}},
		// Ambiguous match: two different ip4.dst addresses in one row.
		{"_uuid": []any{"uuid", "lf-ambiguous"}, "match": "ip && ip4.dst == 203.0.113.7 && ip4.dst == 203.0.113.8",
			"actions": "ct_dnat(10.0.0.5);", "logical_datapath": []any{"uuid", "dpr"}},
		// Load-balancing flow: multi-argument ct_dnat must fail the
		// single-IPv4 action regex.
		{"_uuid": []any{"uuid", "lf-lb"}, "match": "ip && ip4.dst == 203.0.113.7",
			"actions": "ct_dnat(10.0.0.5,10.0.0.6);", "logical_datapath": []any{"uuid", "dpr"}},
		// Hairpin flow: no-argument ct_dnat must fail too.
		{"_uuid": []any{"uuid", "lf-hairpin"}, "match": "ip && ip4.dst == 10.0.0.5",
			"actions": "ct_dnat;", "logical_datapath": []any{"uuid", "dpr"}},
		// dnat-only rule (no SNAT counterpart on the same datapath): fails
		// the join, by design — a FIP entry point is a bidirectional pair.
		{"_uuid": []any{"uuid", "lf-dnat-only"}, "match": "ip && ip4.dst == 203.0.113.9",
			"actions": "ct_dnat(10.0.0.9);", "logical_datapath": []any{"uuid", "dpr"}},
		// Same translation pair but on the SWITCH datapath (hairpin rules
		// land there): not a router entry point, skipped by the join.
		{"_uuid": []any{"uuid", "lf-sw-dnat"}, "match": "ip && ip4.dst == 203.0.113.10",
			"actions": "ct_dnat(10.0.0.10);", "logical_datapath": []any{"uuid", "dps"}},
		{"_uuid": []any{"uuid", "lf-sw-snat"}, "match": "ip && ip4.src == 10.0.0.10",
			"actions": "ct_snat(203.0.113.10);", "logical_datapath": []any{"uuid", "dps"}},
	}
}

// TestLoadSBFIPJoin covers the Logical_Flow parsing and the FIP join:
// only complete dnat+snat pairs on a router datapath form a FIP, parser
// noise (subnet SNAT, LB multi-arg, hairpin, switch-datapath pairs) is
// dropped, and the SNAT-side logical_ip joins to ports via the mac
// addresses (pure OVN, no neutron external_ids needed).
func TestLoadSBFIPJoin(t *testing.T) {
	sb := newFakeOVSDB(t)
	sb.rows = fipSBRows()
	sb.rows["Logical_Flow"] = fipLFRows()

	st, err := LoadSB([]string{sb.endpoint()}, nil)
	if err != nil {
		t.Fatalf("load failed: %v", err)
	}
	if len(st.FIPs) != 1 {
		t.Fatalf("want exactly 1 FIP (joined dnat+snat pair), got %d: %+v", len(st.FIPs), st.FIPs)
	}
	fip := st.FIPs[0]
	if fip.RouterDPKey != 7 || fip.RouterName != "neutron-r1" ||
		fip.ExternalIP != "203.0.113.7" || fip.LogicalIP != "10.0.0.5" {
		t.Fatalf("resolved FIP: %+v", fip)
	}
	if got := st.FIPsByExternalIP["203.0.113.7"]; len(got) != 1 || got[0] != 0 {
		t.Fatalf("FIPsByExternalIP index: %v", got)
	}
	if got := st.FIPsByLogicalIP["10.0.0.5"]; len(got) != 1 || got[0] != 0 {
		t.Fatalf("FIPsByLogicalIP index: %v", got)
	}

	vm := st.PortByName["vm1"]
	if vm == nil {
		t.Fatal("vm1 not resolved")
	}
	if got := parsePortBindingAddresses(setVal("fa:16:3e:aa:bb:cc 10.0.0.5", "unknown")); len(got) != 1 || got[0] != "10.0.0.5" {
		t.Fatalf("addresses parse (wrapped set): %v", got)
	}
	// Wire-form variants: single-element sets may arrive abbreviated
	// (bare string or one-element bare array), and the FIP address may
	// sit on a non-first element of a wrapped set.
	if got := parsePortBindingAddresses("fa:16:3e:aa:bb:cc 10.0.0.5"); len(got) != 1 || got[0] != "10.0.0.5" {
		t.Fatalf("addresses parse (abbreviated string): %v", got)
	}
	if got := parsePortBindingAddresses([]any{"fa:16:3e:aa:bb:cc 10.0.0.5"}); len(got) != 1 || got[0] != "10.0.0.5" {
		t.Fatalf("addresses parse (abbreviated array): %v", got)
	}
	if got := parsePortBindingAddresses(setVal("unknown", "fa:16:3e:aa:bb:cc 10.0.0.5", "fa:16:3e:aa:bb:cd 10.0.0.6")); len(got) != 2 || got[0] != "10.0.0.5" || got[1] != "10.0.0.6" {
		t.Fatalf("addresses parse (wrapped set, ip on later elements): %v", got)
	}

	// Reverse direction: candidates of the FIP resolve to vm1.
	cands := st.FIPPortCandidates(fip)
	if len(cands) != 1 || cands[0].LogicalPort != "vm1" {
		t.Fatalf("FIPPortCandidates = %+v", cands)
	}

	// Wire contract: the SB select carries two server-side filtered Logical_Flow
	// ops (lr_in_dnat and lr_out_snat via external_ids:stage-name + non-empty
	// logical_datapath) and NO NAT op.
	var lfOps int
	for _, op := range sb.lastTransactOps() {
		table, _ := op["table"].(string)
		switch table {
		case "NAT":
			t.Fatalf("SB select must not query NAT (SB has no NAT table): %v", op)
		case "Logical_Flow":
			lfOps++
			where, ok := op["where"].([]any)
			if !ok || len(where) != 2 {
				t.Fatalf("Logical_Flow op must carry 2 server-side where clauses (stage-name + logical_datapath!=[]): %v", op)
			}
			cols, ok := op["columns"].([]any)
			if !ok || len(cols) != 3 || cols[0] != "match" || cols[1] != "actions" || cols[2] != "logical_datapath" {
				t.Fatalf("Logical_Flow op must select exactly [match actions logical_datapath] ('datapath' is not a valid SB 21.8.0 column): %v", op)
			}
		case "Port_Binding":
			// The Port_Binding select must not ask for the NB-only
			// "addresses" column (the SB column is "mac": an unknown
			// column fails the whole select).
			for _, c := range op["columns"].([]any) {
				if s, _ := c.(string); s == "addresses" {
					t.Fatalf("SB Port_Binding select must use 'mac', not the NB-only 'addresses' column: %v", op)
				}
			}
		}
	}
	if lfOps != 2 {
		t.Fatalf("SB select must carry exactly 2 filtered Logical_Flow ops (dnat + snat), got %d", lfOps)
	}
}

// TestLoadSBFIPWithNB pins that configuring an NB endpoint no longer
// involves NAT for the per-FIP families: the NB select asks only for the
// router-port map (Logical_Switch_Port), and the FIPs are still built
// entirely from the SB Logical_Flow join.
func TestLoadSBFIPWithNB(t *testing.T) {
	sb := newFakeOVSDB(t)
	sb.rows = fipSBRows()
	sb.rows["Logical_Flow"] = fipLFRows()
	nb := newFakeOVSDB(t)
	nb.rows = map[string][]map[string]any{
		"Logical_Switch_Port": {
			{"_uuid": []any{"uuid", "lsp-join"}, "name": "join-r1",
				"type": "router", "options": extMap("router-port", "lrp-r1")},
		},
	}

	st, err := LoadSB([]string{sb.endpoint()}, []string{nb.endpoint()})
	if err != nil {
		t.Fatalf("load failed: %v", err)
	}
	if len(st.FIPs) != 1 || st.FIPs[0].ExternalIP != "203.0.113.7" {
		t.Fatalf("FIPs must be built from SB even with NB configured: %+v", st.FIPs)
	}
	if st.lspRouterPort["join-r1"] != "lrp-r1" {
		t.Fatalf("NB router-port map missing: %v", st.lspRouterPort)
	}
	for _, op := range nb.lastTransactOps() {
		switch table, _ := op["table"].(string); table {
		case "Logical_Router", "NAT":
			t.Fatalf("NB select must not query %s (per-FIP is SB-only now): %v", table, op)
		}
	}
	var sawLSP bool
	for _, op := range nb.lastTransactOps() {
		if table, _ := op["table"].(string); table == "Logical_Switch_Port" {
			sawLSP = true
		}
	}
	if !sawLSP {
		t.Fatal("NB select must cover Logical_Switch_Port (router-port map)")
	}
}

// TestBuildSBStateFIPSharedIP pins the multi-port case: two ports
// advertising the same internal address (allowed_address_pairs / VIP)
// both appear as candidates, in sorted order.
func TestBuildSBStateFIPSharedIP(t *testing.T) {
	sb := newFakeOVSDB(t)
	sb.rows = fipSBRows()
	sb.rows["Port_Binding"] = append(sb.rows["Port_Binding"],
		map[string]any{"_uuid": []any{"uuid", "p2"}, "tunnel_key": float64(9), "logical_port": "vm2",
			"type": "", "datapath": []any{"uuid", "dps"},
			"mac":          setVal("fa:16:3e:dd:ee:ff 10.0.0.5"),
			"external_ids": extMap(), "options": extMap()})
	sb.rows["Logical_Flow"] = []map[string]any{
		{"_uuid": []any{"uuid", "lf-dnat"}, "match": `ip && ip4.dst == 203.0.113.7 && inport == "lrp-4a2f"`,
			"actions": "ct_dnat(10.0.0.5);", "logical_datapath": []any{"uuid", "dpr"}},
		{"_uuid": []any{"uuid", "lf-snat"}, "match": `ip && ip4.src == 10.0.0.5 && outport == "lrp-4a2f"`,
			"actions": "ct_snat(203.0.113.7);", "logical_datapath": []any{"uuid", "dpr"}},
	}
	st, err := LoadSB([]string{sb.endpoint()}, nil)
	if err != nil {
		t.Fatalf("load failed: %v", err)
	}
	cands := st.FIPPortCandidates(st.FIPs[0])
	if len(cands) != 2 || cands[0].LogicalPort != "vm1" || cands[1].LogicalPort != "vm2" {
		t.Fatalf("shared-IP candidates: %+v (want vm1, vm2 sorted)", cands)
	}
}

// TestParseFIPFlows is the parser table: the accepted shapes (bare and
// quoted arguments, compound 26.03 matches with inport/outport clauses,
// compound statement actions — `eth.src = ...; ct_snat(...)`, bare
// `ct_commit` companions, flexible whitespace) and everything northd also
// writes to the same pipeline stages that must be skipped (CIDR matches
// incl. /32 suffixes, trailing junk after the address or closing quote,
// ambiguous multi-address matches, LB multi-arg, no-arg hairpin, foreign
// ct_* statements (ct_lb, ct_nat, ct_snat_to_gw), opposite-op statements,
// garbage tokens, IPv6, invalid addresses).
func TestParseFIPFlows(t *testing.T) {
	dnat := []struct {
		name, match, actions string
		ok                   bool
		fip, internal        string
	}{
		{name: "dnat bare", match: "ip4.dst == 203.0.113.7", actions: "ct_dnat(10.0.0.5);", ok: true, fip: "203.0.113.7", internal: "10.0.0.5"},
		{name: "dnat quoted", match: `ip4.dst == "203.0.113.7"`, actions: `ct_dnat("10.0.0.5");`, ok: true, fip: "203.0.113.7", internal: "10.0.0.5"},
		{name: "dnat 26.03 compound match", match: `ip && ip4.dst == 203.0.113.7 && inport == "lrp-4a2f"`, actions: "ct_dnat(10.0.0.5);", ok: true, fip: "203.0.113.7", internal: "10.0.0.5"},
		{name: "dnat 26.03 compound quoted", match: `ip && ip4.dst == "203.0.113.7" && inport == "lrp-4a2f"`, actions: "ct_dnat(10.0.0.5);", ok: true, fip: "203.0.113.7", internal: "10.0.0.5"},
		{name: "dnat compound with src token too", match: `ip && ip4.src == 10.0.0.5 && ip4.dst == 203.0.113.7`, actions: "ct_dnat(10.0.0.5);", ok: true, fip: "203.0.113.7", internal: "10.0.0.5"},
		{name: "dnat duplicate identical dst tokens", match: "ip4.dst == 203.0.113.7 && ip4.dst == 203.0.113.7", actions: "ct_dnat(10.0.0.5);", ok: true, fip: "203.0.113.7", internal: "10.0.0.5"},
		{name: "dnat tight spacing", match: "ip4.dst==  203.0.113.7", actions: "ct_dnat( 10.0.0.5 );", ok: true, fip: "203.0.113.7", internal: "10.0.0.5"},
		{name: "dnat /32 suffix rejected", match: "ip4.dst == 203.0.113.7/32", actions: "ct_dnat(10.0.0.5);"},
		{name: "dnat cidr /22 rejected", match: "ip && ip4.dst == 10.0.0.0/22", actions: "ct_dnat(10.0.0.5);"},
		{name: "dnat trailing word char", match: "ip4.dst == 1.2.3.4x", actions: "ct_dnat(10.0.0.5);"},
		{name: "dnat junk after closing quote", match: `ip4.dst == "203.0.113.7"garbage`, actions: "ct_dnat(10.0.0.5);"},
		{name: "dnat two different dst addresses", match: "ip && ip4.dst == 203.0.113.7 && ip4.dst == 203.0.113.8", actions: "ct_dnat(10.0.0.5);"},
		{name: "dnat unbalanced match quotes", match: `ip4.dst == "203.0.113.7`, actions: "ct_dnat(10.0.0.5);"},
		{name: "dnat subnet match CIDR", match: "ip4.dst == 203.0.113.0/24", actions: "ct_dnat(10.0.0.5);"},
		{name: "dnat lb multi-arg action", match: "ip4.dst == 203.0.113.7", actions: "ct_dnat(10.0.0.5,10.0.0.6);"},
		{name: "dnat hairpin no-arg action", match: "ip4.dst == 10.0.0.5", actions: "ct_dnat;"},
		{name: "dnat no-arg parens", match: "ip4.dst == 10.0.0.5", actions: "ct_dnat();"},
		{name: "dnat ct_commit statement accepted", match: "ip4.dst == 203.0.113.7", actions: "ct_commit; ct_dnat(10.0.0.5);", ok: true, fip: "203.0.113.7", internal: "10.0.0.5"},
		{name: "dnat eth.src preamble accepted", match: "ip4.dst == 203.0.113.7", actions: "eth.src = fa:16:3e:aa:bb:cc; ct_dnat(10.0.0.5);", ok: true, fip: "203.0.113.7", internal: "10.0.0.5"},
		{name: "dnat action without semicolon", match: "ip4.dst == 203.0.113.7", actions: "ct_dnat( 10.0.0.5 )", ok: true, fip: "203.0.113.7", internal: "10.0.0.5"},
		{name: "dnat opposite op present", match: "ip4.dst == 203.0.113.7", actions: "ct_dnat(10.0.0.5); ct_snat(203.0.113.7);"},
		{name: "dnat ct_lb companion rejected", match: "ip4.dst == 203.0.113.7", actions: "ct_lb; ct_dnat(10.0.0.5);"},
		{name: "dnat ct_nat companion rejected", match: "ip4.dst == 203.0.113.7", actions: "ct_nat(10.0.0.5);"},
		{name: "dnat ct_snat_to_gw rejected", match: "ip4.dst == 203.0.113.7", actions: "ct_snat_to_gw(10.0.0.5);"},
		{name: "dnat garbage token rejected", match: "ip4.dst == 203.0.113.7", actions: "foo; ct_dnat(10.0.0.5);"},
		{name: "dnat two target statements", match: "ip4.dst == 203.0.113.7", actions: "ct_dnat(10.0.0.5); ct_dnat(10.0.0.6);"},
		{name: "dnat ct_commit with args rejected", match: "ip4.dst == 203.0.113.7", actions: "ct_commit(1); ct_dnat(10.0.0.5);"},
		{name: "dnat unbalanced open quote", match: "ip4.dst == 203.0.113.7", actions: `ct_dnat("10.0.0.5);`},
		{name: "dnat unbalanced close quote", match: "ip4.dst == 203.0.113.7", actions: `ct_dnat(10.0.0.5");`},
		{name: "dnat ipv6 address", match: "ip4.dst == 203.0.113.7", actions: "ct_dnat(fd00::5);"},
		{name: "dnat invalid match ip", match: "ip4.dst == 999.999.999.999", actions: "ct_dnat(10.0.0.5);"},
		{name: "dnat truncated match ip", match: "ip4.dst == 1.2.3.4567", actions: "ct_dnat(10.0.0.5);"},
		{name: "dnat invalid action ip", match: "ip4.dst == 203.0.113.7", actions: "ct_dnat(999.999.999.999);"},
		{name: "dnat wrong match key", match: "ip6.dst == 203.0.113.7", actions: "ct_dnat(10.0.0.5);"},
		{name: "dnat no dst token", match: "ip && ip4.src == 10.0.0.5", actions: "ct_dnat(10.0.0.5);"},
		{name: "dnat snat action", match: "ip4.dst == 203.0.113.7", actions: "ct_snat(10.0.0.5);"},
		{name: "dnat czone action", match: "ip && ip4.dst == 203.0.113.7", actions: "ct_dnat_in_czone(10.0.0.5);", ok: true, fip: "203.0.113.7", internal: "10.0.0.5"},
		{name: "dnat next companion", match: "ip && ip4.dst == 203.0.113.7", actions: "ct_dnat(10.0.0.5); next;", ok: true, fip: "203.0.113.7", internal: "10.0.0.5"},
		{name: "dnat reg slice preamble", match: "ip && ip4.dst == 203.0.113.7", actions: "reg9[4] = 1; ct_dnat(10.0.0.5);", ok: true, fip: "203.0.113.7", internal: "10.0.0.5"},
		{name: "dnat opposite czone rejected", match: "ip4.dst == 203.0.113.7", actions: "ct_dnat(10.0.0.5); ct_snat_in_czone(203.0.113.7);"},
		{name: "dnat prefixed field rejected", match: "xip4.dst == 203.0.113.7", actions: "ct_dnat(10.0.0.5);"},
	}
	for _, tc := range dnat {
		t.Run(tc.name, func(t *testing.T) {
			fip, internal, ok := parseFIPDNATFlow(tc.match, tc.actions)
			if tc.ok {
				if !ok || fip != tc.fip || internal != tc.internal {
					t.Fatalf("parseFIPDNATFlow(%q, %q) = (%q, %q, %v)", tc.match, tc.actions, fip, internal, ok)
				}
				return
			}
			if ok {
				t.Fatalf("parseFIPDNATFlow(%q, %q) = (%q, %q), want skip", tc.match, tc.actions, fip, internal)
			}
		})
	}
	snat := []struct {
		name, match, actions string
		ok                   bool
		internal, fip        string
	}{
		{name: "snat bare", match: "ip4.src == 10.0.0.5", actions: "ct_snat(203.0.113.7);", ok: true, internal: "10.0.0.5", fip: "203.0.113.7"},
		{name: "snat quoted", match: `ip4.src == "10.0.0.5"`, actions: `ct_snat("203.0.113.7");`, ok: true, internal: "10.0.0.5", fip: "203.0.113.7"},
		{name: "snat 26.03 compound match", match: `ip && ip4.src == 10.0.0.5 && outport == "lrp-4a2f"`, actions: "ct_snat(203.0.113.7);", ok: true, internal: "10.0.0.5", fip: "203.0.113.7"},
		{name: "snat 26.03 compound quoted", match: `ip && ip4.src == "10.0.0.5" && outport == "lrp-4a2f"`, actions: "ct_snat(203.0.113.7);", ok: true, internal: "10.0.0.5", fip: "203.0.113.7"},
		{name: "snat 26.03 compound eth.src preamble (live form)", match: `ip && ip4.src == 10.0.0.5 && outport == "lrp-4a2f"`, actions: "eth.src = fa:16:3e:aa:bb:cc; ct_snat(203.0.113.7);", ok: true, internal: "10.0.0.5", fip: "203.0.113.7"},
		{name: "snat ct_commit statement accepted", match: "ip4.src == 10.0.0.5", actions: "ct_commit; ct_snat(203.0.113.7);", ok: true, internal: "10.0.0.5", fip: "203.0.113.7"},
		{name: "snat /32 suffix rejected", match: "ip4.src == 10.0.0.5/32", actions: "ct_snat(203.0.113.7);"},
		{name: "snat subnet /22 rejected", match: "ip && ip4.src == 10.0.0.0/22", actions: "ct_snat(203.0.113.1);"},
		{name: "snat subnet /25 rejected", match: "ip && ip4.src == 10.0.0.0/25", actions: "ct_snat(203.0.113.1);"},
		{name: "snat subnet match CIDR", match: "ip4.src == 10.0.0.0/24", actions: "ct_snat(203.0.113.1);"},
		{name: "snat two different src addresses", match: "ip && ip4.src == 10.0.0.5 && ip4.src == 10.0.0.6", actions: "ct_snat(203.0.113.7);"},
		{name: "snat no src token", match: "ip && ip4.dst == 203.0.113.7", actions: "ct_snat(203.0.113.7);"},
		{name: "snat lb multi-arg action", match: "ip4.src == 10.0.0.5", actions: "ct_snat(203.0.113.7,203.0.113.8);"},
		{name: "snat hairpin no-arg action", match: "ip4.src == 10.0.0.5", actions: "ct_snat;"},
		{name: "snat no-arg parens", match: "ip4.src == 10.0.0.5", actions: "ct_snat();"},
		{name: "snat opposite op present", match: "ip4.src == 10.0.0.5", actions: "ct_snat(203.0.113.7); ct_dnat(10.0.0.5);"},
		{name: "snat ct_lb companion rejected", match: "ip4.src == 10.0.0.5", actions: "ct_lb; ct_snat(203.0.113.7);"},
		{name: "snat garbage token rejected", match: "ip4.src == 10.0.0.5", actions: "foo; ct_snat(203.0.113.7);"},
		{name: "snat two target statements", match: "ip4.src == 10.0.0.5", actions: "ct_snat(203.0.113.7); ct_snat(203.0.113.8);"},
		{name: "snat unbalanced open quote", match: "ip4.src == 10.0.0.5", actions: `ct_snat("203.0.113.7);`},
		{name: "snat unbalanced close quote", match: "ip4.src == 10.0.0.5", actions: `ct_snat(203.0.113.7");`},
		{name: "snat ipv6 address", match: "ip4.src == 10.0.0.5", actions: "ct_snat(fd00::7);"},
		{name: "snat invalid match ip", match: "ip4.src == 999.999.999.999", actions: "ct_snat(203.0.113.7);"},
		{name: "snat dnat action", match: "ip4.src == 10.0.0.5", actions: "ct_dnat(203.0.113.7);"},
		{name: "snat czone action", match: "ip && ip4.src == 10.0.0.5", actions: "ct_snat_in_czone(203.0.113.7);", ok: true, internal: "10.0.0.5", fip: "203.0.113.7"},
		{name: "snat reg slice eth.src next", match: "ip && ip4.src == 10.0.0.5", actions: "reg9[4] = 1; eth.src = fa:16:3e:aa:bb:cc; ct_snat(203.0.113.7); next;", ok: true, internal: "10.0.0.5", fip: "203.0.113.7"},
		{name: "snat opposite czone rejected", match: "ip4.src == 10.0.0.5", actions: "ct_snat(203.0.113.7); ct_dnat_in_czone(10.0.0.5);"},
		{name: "snat prefixed field rejected", match: "xip4.src == 10.0.0.5", actions: "ct_snat(203.0.113.7);"},
	}
	for _, tc := range snat {
		t.Run(tc.name, func(t *testing.T) {
			internal, fip, ok := parseFIPSNATFlow(tc.match, tc.actions)
			if tc.ok {
				if !ok || fip != tc.fip || internal != tc.internal {
					t.Fatalf("parseFIPSNATFlow(%q, %q) = (%q, %q, %v)", tc.match, tc.actions, internal, fip, ok)
				}
				return
			}
			if ok {
				t.Fatalf("parseFIPSNATFlow(%q, %q) = (%q, %q), want skip", tc.match, tc.actions, internal, fip)
			}
		})
	}
}

// TestParsePortBindingAddressesMalformed pins the defensive branches:
// a malformed wrapped set (inner not an array) yields nil, and a bare
// multi-element array whose first element is not the "set" tag is still
// iterated as elements (lenient: strings parse, the rest is skipped).
func TestParsePortBindingAddressesMalformed(t *testing.T) {
	if got := parsePortBindingAddresses([]any{"set", "mac ip 10.0.0.5"}); got != nil {
		t.Fatalf("malformed set (string inner): %v, want nil", got)
	}
	if got := parsePortBindingAddresses([]any{"set", nil}); got != nil {
		t.Fatalf("malformed set (nil inner): %v, want nil", got)
	}
	if got := parsePortBindingAddresses(nil); got != nil {
		t.Fatalf("nil input: %v, want nil", got)
	}
	if got := parsePortBindingAddresses(42); got != nil {
		t.Fatalf("non-string scalar: %v, want nil", got)
	}
}

// TestSBTablesFIPGate pins the --traffic.fip gate on the select spec:
// disabled = no Logical_Flow ops at all, enabled = two server-side filtered
// Logical_Flow ops (lf_dnat / lf_snat using external_ids["stage-name"] and
// non-empty logical_datapath) with the SB column set (logical_datapath,
// not "datapath" — an invalid column name fails the whole select
// server-side).
func TestSBTablesFIPGate(t *testing.T) {
	off := sbTables(false)
	for _, op := range off {
		if table, _ := op["table"].(string); table == lfTable {
			t.Fatalf("sbTables(false) must not carry a Logical_Flow op: %v", op)
		}
	}
	if _, ok := off["Datapath_Binding"]; !ok {
		t.Fatal("sbTables(false) must keep the base tables")
	}
	// Port_Binding drops the mac column when FIP is disabled.
	pbColsOff := off["Port_Binding"]["columns"].([]string)
	if slices.Contains(pbColsOff, "mac") {
		t.Fatalf("sbTables(false) Port_Binding must omit mac column: %v", pbColsOff)
	}
	// omitVIFs filters Port_Binding server-side with type != "" when FIP is off.
	noVIF := sbTablesWithOpts(false, true, false)
	if w, ok := noVIF["Port_Binding"]["where"].([]any); !ok || len(w) != 1 {
		t.Fatalf("sbTablesWithOpts(false, true, false) Port_Binding where = %v, want 1 type!=\"\" clause", noVIF["Port_Binding"]["where"])
	}

	// NeedPortMAC adds mac on Port_Binding even when FIP is disabled.
	withMAC := sbTablesWithOpts(false, false, true)
	pbColsMAC := withMAC["Port_Binding"]["columns"].([]string)
	if !slices.Contains(pbColsMAC, "mac") {
		t.Fatalf("sbTablesWithOpts(false, false, true) Port_Binding must include mac column: %v", pbColsMAC)
	}
	for _, op := range withMAC {
		if table, _ := op["table"].(string); table == lfTable {
			t.Fatalf("sbTablesWithOpts(false, false, true) must not carry a Logical_Flow op: %v", op)
		}
	}

	on := sbTables(true)
	pbColsOn := on["Port_Binding"]["columns"].([]string)
	if !slices.Contains(pbColsOn, "mac") {
		t.Fatalf("sbTables(true) Port_Binding must include mac column: %v", pbColsOn)
	}
	for _, key := range []string{"lf_dnat", "lf_snat"} {
		op, ok := on[key]
		if !ok {
			t.Fatalf("sbTables(true) missing %q", key)
		}
		if table, _ := op["table"].(string); table != lfTable {
			t.Fatalf("%q must select %s: %v", key, lfTable, op)
		}
		cols, ok := op["columns"].([]string)
		if !ok || !slices.Equal(cols, []string{"match", "actions", "logical_datapath"}) {
			t.Fatalf("%q must select exactly [match actions logical_datapath]: %v", key, op)
		}
		where, ok := op["where"].([]any)
		if !ok || len(where) != 2 {
			t.Fatalf("%q must carry 2 where clauses (stage-name + logical_datapath!=[]): %v", key, op)
		}
	}
	if len(on) != len(off)+2 {
		t.Fatalf("sbTables(true) = %d ops, want base+2 LF ops", len(on))
	}
}

// TestLoadSBFIPDisabled pins the select path of the --traffic.fip gate:
// with Loader.FIPEnabled=false the SB select carries no Logical_Flow op
// and the state builds an empty FIP inventory even though the server
// serves LF rows.
func TestLoadSBFIPDisabled(t *testing.T) {
	sb := newFakeOVSDB(t)
	sb.rows = fipSBRows()
	sb.rows["Logical_Flow"] = fipLFRows()

	l := NewLoader(0)
	l.FIPEnabled = false
	st, err := l.LoadSB([]string{sb.endpoint()}, nil)
	if err != nil {
		t.Fatalf("load failed: %v", err)
	}
	if len(st.FIPs) != 0 {
		t.Fatalf("FIP mode disabled must build an empty inventory, got %+v", st.FIPs)
	}
	for _, op := range sb.lastTransactOps() {
		if table, _ := op["table"].(string); table == lfTable {
			t.Fatalf("FIP mode disabled must not select Logical_Flow: %v", op)
		}
	}

	// Enabled: same rows, the single LF op runs and the pair is resolved.
	l2 := NewLoader(0)
	l2.FIPEnabled = true
	st2, err := l2.LoadSB([]string{sb.endpoint()}, nil)
	if err != nil {
		t.Fatalf("enabled load failed: %v", err)
	}
	if len(st2.FIPs) != 1 || st2.FIPs[0].ExternalIP != "203.0.113.7" {
		t.Fatalf("FIP mode enabled must resolve the pair: %+v", st2.FIPs)
	}
	var lfOps int
	for _, op := range sb.lastTransactOps() {
		if table, _ := op["table"].(string); table == lfTable {
			lfOps++
		}
	}
	if lfOps != 2 {
		t.Fatalf("FIP mode enabled must select Logical_Flow twice (dnat + snat), got %d", lfOps)
	}
}

// TestReplicaFIPGate pins the monitor path of the --traffic.fip gate:
// a disabled replica's subscription carries no Logical_Flow table and its
// snapshot builds an empty FIP inventory; an enabled replica subscribes to
// Logical_Flow and resolves the pair.
func TestReplicaFIPGate(t *testing.T) {
	rows := func() map[string][]map[string]any {
		return map[string][]map[string]any{
			"Datapath_Binding": {
				{"_uuid": []any{"uuid", "dpr"}, "tunnel_key": float64(7),
					"external_ids": extMap("logical-router", "lr-uuid", "name", "neutron-r1")},
			},
			"Logical_Flow": {
				// 26.03-shaped rows: compound matches, the SB 21.8.0
				// logical_datapath column. The replica Snapshot passes
				// candidate rows under Logical_Flow; buildFIPsFromParsed splits dnat/snat
				// client-side and resolves the pair through the join.
				{"_uuid": []any{"uuid", "lf-dnat"}, "match": `ip && ip4.dst == 203.0.113.7 && inport == "lrp-4a2f"`,
					"actions": "ct_dnat(10.0.0.5);", "logical_datapath": []any{"uuid", "dpr"}},
				{"_uuid": []any{"uuid", "lf-snat"}, "match": `ip && ip4.src == 10.0.0.5 && outport == "lrp-4a2f"`,
					"actions": "eth.src = fa:16:3e:aa:bb:cc; ct_snat(203.0.113.7);", "logical_datapath": []any{"uuid", "dpr"}},
			},
		}
	}

	off := newFakeMon(t)
	off.rows = rows()
	r := newSBReplica(off.endpoint(), false)
	fastLadder(r)
	defer r.Close()
	go r.run(nil)
	waitFor(t, "disabled replica snapshot", func() bool {
		_, ok := r.Snapshot()
		return ok
	})
	if tables := off.monitoredTables(); tables != nil && tables[lfTable] {
		t.Fatalf("disabled replica must not subscribe to %s: %v", lfTable, tables)
	}
	if tables := off.monitoredTables(); !tables["Datapath_Binding"] {
		t.Fatalf("disabled replica lost the base tables: %v", tables)
	}
	if st, _ := r.Snapshot(); len(st.FIPs) != 0 {
		t.Fatalf("disabled replica must build an empty inventory: %+v", st.FIPs)
	}

	on := newFakeMon(t)
	on.rows = rows()
	r2 := newSBReplica(on.endpoint(), true)
	fastLadder(r2)
	defer r2.Close()
	go r2.run(nil)
	waitFor(t, "enabled replica snapshot with FIP", func() bool {
		st, ok := r2.Snapshot()
		return ok && len(st.FIPs) == 1
	})
	if tables := on.monitoredTables(); !tables[lfTable] {
		t.Fatalf("enabled replica must subscribe to %s: %v", lfTable, tables)
	}
	on.mu.Lock()
	gotMethod := on.monMethod
	gotLFReq := on.monReqs[lfTable]
	on.mu.Unlock()
	if gotMethod != "monitor_cond_since" {
		t.Fatalf("replica monitor method = %q, want monitor_cond_since", gotMethod)
	}
	var lfEntries []map[string]any
	if err := json.Unmarshal(gotLFReq, &lfEntries); err != nil || len(lfEntries) != 1 {
		t.Fatalf("Logical_Flow monitor_cond_since entries = %s (err=%v), want 1 single entry with OR-ed where clauses", gotLFReq, err)
	}
	whereRaw, err := json.Marshal(lfEntries[0]["where"])
	if err != nil {
		t.Fatalf("marshal where: %v", err)
	}
	whereSlice, _ := lfEntries[0]["where"].([]any)
	if len(whereSlice) != 2 {
		t.Fatalf("Logical_Flow monitor_cond_since where len = %d (%s), want 2 OR clauses (lr_in_dnat, lr_out_snat)", len(whereSlice), whereRaw)
	}
	whereStr := string(whereRaw)
	if !strings.Contains(whereStr, "lr_in_dnat") || !strings.Contains(whereStr, "lr_out_snat") {
		t.Fatalf("Logical_Flow monitor_cond_since where = %s, want lr_in_dnat and lr_out_snat", whereStr)
	}
	if strings.Contains(whereStr, "logical_datapath") {
		t.Fatalf("Logical_Flow monitor_cond_since where must not include logical_datapath (OR semantics): %s", whereStr)
	}
	colsRaw, _ := lfEntries[0]["columns"].([]any)
	if len(colsRaw) != 3 {
		t.Fatalf("Logical_Flow columns = %v, want 3 unique columns [match, actions, logical_datapath]", colsRaw)
	}
	st, _ := r2.Snapshot()
	if st.FIPs[0].RouterDPKey != 7 || st.FIPs[0].ExternalIP != "203.0.113.7" {
		t.Fatalf("enabled replica resolved FIP: %+v", st.FIPs[0])
	}
}

func TestFIPPortCandidatesScopedToRouterAndVirtualPort(t *testing.T) {
	sb := newFakeOVSDB(t)
	sb.rows = map[string][]map[string]any{
		"Datapath_Binding": {
			{"_uuid": []any{"uuid", "dpr1"}, "tunnel_key": float64(1), "external_ids": extMap("logical-router", "lr1", "name", "r1")},
			{"_uuid": []any{"uuid", "dpr2"}, "tunnel_key": float64(2), "external_ids": extMap("logical-router", "lr2", "name", "r2")},
			{"_uuid": []any{"uuid", "dps1"}, "tunnel_key": float64(5), "external_ids": extMap("logical-switch", "ls1", "name", "s1")},
			{"_uuid": []any{"uuid", "dps2"}, "tunnel_key": float64(6), "external_ids": extMap("logical-switch", "ls2", "name", "s2")},
		},
		"Port_Binding": {
			{"_uuid": []any{"uuid", "lrp1"}, "tunnel_key": float64(1), "logical_port": "lrp-1", "type": "patch", "datapath": []any{"uuid", "dpr1"}, "options": extMap("peer", "lsp-1")},
			{"_uuid": []any{"uuid", "lsp1"}, "tunnel_key": float64(1), "logical_port": "lsp-1", "type": "router", "datapath": []any{"uuid", "dps1"}, "options": extMap("peer", "lrp-1")},
			{"_uuid": []any{"uuid", "lrp2"}, "tunnel_key": float64(1), "logical_port": "lrp-2", "type": "patch", "datapath": []any{"uuid", "dpr2"}, "options": extMap("peer", "lsp-2")},
			{"_uuid": []any{"uuid", "lsp2"}, "tunnel_key": float64(1), "logical_port": "lsp-2", "type": "router", "datapath": []any{"uuid", "dps2"}, "options": extMap("peer", "lrp-2")},
			{"_uuid": []any{"uuid", "vm1"}, "tunnel_key": float64(2), "logical_port": "vm-r1", "type": "", "datapath": []any{"uuid", "dps1"}, "mac": setVal("fa:16:3e:00:00:01 10.0.0.5")},
			{"_uuid": []any{"uuid", "vm2"}, "tunnel_key": float64(2), "logical_port": "vm-r2", "type": "", "datapath": []any{"uuid", "dps2"}, "mac": setVal("fa:16:3e:00:00:02 10.0.0.5")},
			{"_uuid": []any{"uuid", "vm2b"}, "tunnel_key": float64(3), "logical_port": "vm-r2-only", "type": "", "datapath": []any{"uuid", "dps2"}, "mac": setVal("fa:16:3e:00:00:03 10.0.0.77")},
			{"_uuid": []any{"uuid", "vip1"}, "tunnel_key": float64(3), "logical_port": "vip-r1", "type": "virtual", "datapath": []any{"uuid", "dps1"}, "options": extMap("virtual-ip", "10.0.0.99")},
		},
		"Logical_Flow": {
			{"_uuid": []any{"uuid", "d1"}, "match": "ip4.dst == 203.0.113.10", "actions": "ct_dnat(10.0.0.5);", "logical_datapath": []any{"uuid", "dpr1"}},
			{"_uuid": []any{"uuid", "s1"}, "match": "ip4.src == 10.0.0.5", "actions": "ct_snat(203.0.113.10);", "logical_datapath": []any{"uuid", "dpr1"}},
			{"_uuid": []any{"uuid", "d2"}, "match": "ip4.dst == 203.0.113.20", "actions": "ct_dnat(10.0.0.5);", "logical_datapath": []any{"uuid", "dpr2"}},
			{"_uuid": []any{"uuid", "s2"}, "match": "ip4.src == 10.0.0.5", "actions": "ct_snat(203.0.113.20);", "logical_datapath": []any{"uuid", "dpr2"}},
		},
	}

	st, err := LoadSB([]string{sb.endpoint()}, nil)
	if err != nil {
		t.Fatalf("LoadSB: %v", err)
	}
	c1 := st.FIPPortCandidates(FIP{RouterDPKey: 1, LogicalIP: "10.0.0.5"})
	if len(c1) != 1 || c1[0].LogicalPort != "vm-r1" {
		t.Fatalf("r1 candidates for 10.0.0.5 = %+v, want [vm-r1]", c1)
	}
	c2 := st.FIPPortCandidates(FIP{RouterDPKey: 2, LogicalIP: "10.0.0.5"})
	if len(c2) != 1 || c2[0].LogicalPort != "vm-r2" {
		t.Fatalf("r2 candidates for 10.0.0.5 = %+v, want [vm-r2]", c2)
	}
	// IP only present on s2 must NOT leak onto r1 (r1 already has attached switch s1).
	if leak := st.FIPPortCandidates(FIP{RouterDPKey: 1, LogicalIP: "10.0.0.77"}); len(leak) != 0 {
		t.Fatalf("r1 leaked candidate from unrelated router switch: %+v", leak)
	}
	// Virtual port indexed by options:virtual-ip.
	cvip := st.FIPPortCandidates(FIP{RouterDPKey: 1, LogicalIP: "10.0.0.99"})
	if len(cvip) != 1 || cvip[0].LogicalPort != "vip-r1" || cvip[0].Type != "virtual" {
		t.Fatalf("virtual port candidates = %+v, want [vip-r1]", cvip)
	}
}

func TestParseFIPFlowsIPv6AndStrictRejections(t *testing.T) {
	dnatCases := []struct {
		name     string
		match    string
		actions  string
		wantFIP  string
		wantInt  string
		wantSkip bool
	}{
		{
			name:    "plain bare ipv6",
			match:   `ip6 && ip6.dst == 2001:0db8::0001 && inport == "lrp-ext"`,
			actions: `ct_dnat(fd00:0000::0010);`,
			wantFIP: "2001:db8::1",
			wantInt: "fd00::10",
		},
		{
			name:    "quoted ipv6 and czone",
			match:   `ip6.dst == "2001:0DB8:0000:0000::0002"`,
			actions: `ct_dnat_in_czone("fd00:0001::0020");`,
			wantFIP: "2001:db8::2",
			wantInt: "fd00:1::20",
		},
		{
			name:     "mixed v6 match v4 action rejected",
			match:    `ip6.dst == 2001:db8::1`,
			actions:  `ct_dnat(10.0.0.5);`,
			wantSkip: true,
		},
		{
			name:     "mixed v4 match v6 action rejected",
			match:    `ip4.dst == 198.51.100.1`,
			actions:  `ct_dnat(fd00::10);`,
			wantSkip: true,
		},
		{
			name:     "ipv4-mapped ipv6 rejected",
			match:    `ip6.dst == ::ffff:198.51.100.1`,
			actions:  `ct_dnat(fd00::10);`,
			wantSkip: true,
		},
		{
			name:     "ipv6 cidr /64 rejected",
			match:    `ip6.dst == 2001:db8::/64`,
			actions:  `ct_dnat(fd00::10);`,
			wantSkip: true,
		},
		{
			name:     "ipv6 cidr /128 rejected",
			match:    `ip6.dst == 2001:db8::1/128`,
			actions:  `ct_dnat(fd00::10);`,
			wantSkip: true,
		},
		{
			name:     "ipv6 zone id rejected in match",
			match:    `ip6.dst == fe80::1%eth0`,
			actions:  `ct_dnat(fd00::10);`,
			wantSkip: true,
		},
		{
			name:     "ipv6 zone id rejected in action",
			match:    `ip6.dst == 2001:db8::1`,
			actions:  `ct_dnat(fe80::1%eth0);`,
			wantSkip: true,
		},
		{
			name:     "unbalanced quote in ipv6 action rejected",
			match:    `ip6.dst == 2001:db8::1`,
			actions:  `ct_dnat("fd00::10);`,
			wantSkip: true,
		},
		{
			name:     "unbalanced quote in ipv6 match rejected",
			match:    `ip6.dst == 2001:db8::1"`,
			actions:  `ct_dnat(fd00::10);`,
			wantSkip: true,
		},
		{
			name:     "trailing colon junk rejected",
			match:    `ip6.dst == 2001:db8::1:xyz`,
			actions:  `ct_dnat(fd00::10);`,
			wantSkip: true,
		},
		{
			name:     "multi-arg ipv6 LB rejected",
			match:    `ip6.dst == 2001:db8::1`,
			actions:  `ct_dnat(fd00::10,fd00::11);`,
			wantSkip: true,
		},
		{
			name:     "conflicting family tokens in match rejected",
			match:    `ip4.dst == 198.51.100.1 && ip6.dst == 2001:db8::1`,
			actions:  `ct_dnat(fd00::10);`,
			wantSkip: true,
		},
	}
	for _, tc := range dnatCases {
		t.Run("dnat/"+tc.name, func(t *testing.T) {
			fip, internal, ok := parseFIPDNATFlow(tc.match, tc.actions)
			if tc.wantSkip {
				if ok {
					t.Fatalf("parseFIPDNATFlow(%q, %q) = (%q, %q), want skip", tc.match, tc.actions, fip, internal)
				}
				return
			}
			if !ok || fip != tc.wantFIP || internal != tc.wantInt {
				t.Fatalf("parseFIPDNATFlow(%q, %q) = (%q, %q, %v), want (%q, %q, true)",
					tc.match, tc.actions, fip, internal, ok, tc.wantFIP, tc.wantInt)
			}
		})
	}

	snatCases := []struct {
		name     string
		match    string
		actions  string
		wantInt  string
		wantFIP  string
		wantSkip bool
	}{
		{
			name:    "plain ipv6",
			match:   `ip6.src == fd00:0000::0010`,
			actions: `ct_snat(2001:0db8::0001);`,
			wantInt: "fd00::10",
			wantFIP: "2001:db8::1",
		},
		{
			name:    "compound eth.src and ct_snat_in_czone ipv6",
			match:   `ip6 && ip6.src == "fd00:0001::0020" && outport == "lrp-ext"`,
			actions: `eth.src = fa:16:3e:01:02:03; ct_snat_in_czone("2001:0DB8::0002");`,
			wantInt: "fd00:1::20",
			wantFIP: "2001:db8::2",
		},
		{
			name:     "mixed v6 match v4 action rejected",
			match:    `ip6.src == fd00::10`,
			actions:  `ct_snat(198.51.100.1);`,
			wantSkip: true,
		},
		{
			name:     "ipv4-mapped ipv6 action rejected",
			match:    `ip6.src == fd00::10`,
			actions:  `ct_snat(::ffff:198.51.100.1);`,
			wantSkip: true,
		},
		{
			name:     "ipv6 cidr /128 rejected",
			match:    `ip6.src == fd00::10/128`,
			actions:  `ct_snat(2001:db8::1);`,
			wantSkip: true,
		},
		{
			name:     "trailing junk after quoted ipv6 rejected",
			match:    `ip6.src == "fd00::10"x`,
			actions:  `ct_snat(2001:db8::1);`,
			wantSkip: true,
		},
	}
	for _, tc := range snatCases {
		t.Run("snat/"+tc.name, func(t *testing.T) {
			internal, fip, ok := parseFIPSNATFlow(tc.match, tc.actions)
			if tc.wantSkip {
				if ok {
					t.Fatalf("parseFIPSNATFlow(%q, %q) = (%q, %q), want skip", tc.match, tc.actions, internal, fip)
				}
				return
			}
			if !ok || internal != tc.wantInt || fip != tc.wantFIP {
				t.Fatalf("parseFIPSNATFlow(%q, %q) = (%q, %q, %v), want (%q, %q, true)",
					tc.match, tc.actions, internal, fip, ok, tc.wantInt, tc.wantFIP)
			}
		})
	}
}

func TestBuildFIPsDualStackAndCanonicalization(t *testing.T) {
	sb := newFakeOVSDB(t)
	sb.rows = map[string][]map[string]any{
		"Datapath_Binding": {
			{"_uuid": []any{"uuid", "dpr"}, "tunnel_key": float64(1),
				"external_ids": extMap("logical-router", "lr-1", "name", "dual-r1")},
			{"_uuid": []any{"uuid", "dps"}, "tunnel_key": float64(2),
				"external_ids": extMap("logical-switch", "ls-1", "name", "dual-s1")},
		},
		"Port_Binding": {
			{"_uuid": []any{"uuid", "lrp"}, "tunnel_key": float64(1), "logical_port": "lrp-s1",
				"type": "patch", "datapath": []any{"uuid", "dpr"},
				"external_ids": extMap(), "options": extMap("peer", "lsp-s1")},
			{"_uuid": []any{"uuid", "lsp"}, "tunnel_key": float64(1), "logical_port": "lsp-s1",
				"type": "patch", "datapath": []any{"uuid", "dps"},
				"external_ids": extMap(), "options": extMap("peer", "lrp-s1")},
			{"_uuid": []any{"uuid", "vm1"}, "tunnel_key": float64(2), "logical_port": "vm-dual",
				"type": "", "datapath": []any{"uuid", "dps"},
				"mac":          setVal("fa:16:3e:00:00:09 10.0.0.9 2001:0DB8:0000::0009 fe80::1%eth0"),
				"external_ids": extMap(), "options": extMap()},
			{"_uuid": []any{"uuid", "vip6"}, "tunnel_key": float64(3), "logical_port": "vip-v6",
				"type": "virtual", "datapath": []any{"uuid", "dps"},
				"mac":          setVal(),
				"external_ids": extMap(), "options": extMap("virtual-ip", "FD00:0000::0099")},
		},
		lfTable: {
			{"logical_datapath": []any{"uuid", "dpr"},
				"match":   `ip4.dst == 198.51.100.9 && inport == "lrp-ext"`,
				"actions": `ct_dnat(10.0.0.9);`},
			{"logical_datapath": []any{"uuid", "dpr"},
				"match":   `ip4.src == 10.0.0.9 && outport == "lrp-ext"`,
				"actions": `eth.src = fa:16:3e:00:00:01; ct_snat(198.51.100.9);`},
			{"logical_datapath": []any{"uuid", "dpr"},
				"match":   `ip6.dst == 2001:0db8:ffff::0009 && inport == "lrp-ext"`,
				"actions": `ct_dnat(2001:0db8::0009);`},
			{"logical_datapath": []any{"uuid", "dpr"},
				"match":   `ip6.src == 2001:0db8::0009 && outport == "lrp-ext"`,
				"actions": `eth.src = fa:16:3e:00:00:01; ct_snat(2001:0DB8:FFFF::9);`},
			{"logical_datapath": []any{"uuid", "dpr"},
				"match":   `ip6.dst == 2001:db8:ffff::99 && inport == "lrp-ext"`,
				"actions": `ct_dnat(fd00::99);`},
			{"logical_datapath": []any{"uuid", "dpr"},
				"match":   `ip6.src == fd00:0000::0099 && outport == "lrp-ext"`,
				"actions": `ct_snat(2001:db8:ffff::99);`},
		},
	}

	st, err := LoadSB([]string{sb.endpoint()}, nil)
	if err != nil {
		t.Fatalf("LoadSB: %v", err)
	}
	if len(st.FIPs) != 3 {
		t.Fatalf("got %d FIPs (%+v), want 3", len(st.FIPs), st.FIPs)
	}
	// Canonicalized Port_Binding.mac matched canonicalized IPv6 FIP.
	c6 := st.FIPPortCandidates(FIP{RouterDPKey: 1, LogicalIP: "2001:db8::9"})
	if len(c6) != 1 || c6[0].LogicalPort != "vm-dual" {
		t.Fatalf("IPv6 FIP candidates = %+v, want [vm-dual]", c6)
	}
	// Zone-scoped token in Port_Binding.mac must be skipped.
	if _, hasZone := st.PortsByIP["fe80::1%eth0"]; hasZone {
		t.Fatal("zone-scoped IPv6 address must not be indexed in PortsByIP")
	}
	// Canonicalized virtual-ip matched canonicalized IPv6 FIP.
	cvip := st.FIPPortCandidates(FIP{RouterDPKey: 1, LogicalIP: "fd00::99"})
	if len(cvip) != 1 || cvip[0].LogicalPort != "vip-v6" {
		t.Fatalf("IPv6 virtual port candidates = %+v, want [vip-v6]", cvip)
	}
}
