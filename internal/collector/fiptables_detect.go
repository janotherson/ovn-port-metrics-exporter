// FIP table auto-detection: resolve which OpenFlow tables of br-int carry
// the per-FIP router-pipeline flows by fingerprinting the switch's LIVE
// flows against the SB inventory.
//
// Why: the router-pipeline table numbers shift between OVN versions
// (24.03: unsnat=13, dnat=16, undnat=46, snat=48; 26.03: unsnat=13,
// dnat=18, undnat=49, snat=51 — the newer pipeline inserted pass-through
// stages at the old numbers), and a mixed SB/ovn-controller upgrade must
// follow what the controller actually programmed, not a build-time
// default.
//
// Fingerprint (verified live on OVN 26.03):
//   - unsnat (lr_in_unsnat) — the FIP ingress table: match
//     `ip/ip6, ..., nw_dst/ipv6_dst == <FIP external IP>` (from the SB
//     inventory) with a ct action carrying a BARE nat spec (`ct(...,nat)`, no
//     address).
//   - dnat commit (lr_in_dnat): the same match but `nat(dst=<logical ip>)`.
//   - undnat (lr_out_undnat) — the FIP egress table: match
//     `ip/ip6, ..., nw_src/ipv6_src == <FIP logical IP>` with a bare nat ct
//     action.
//   - snat commit (lr_out_snat): the same match but `nat(src=...)`.
//
// The bare-nat shape is what separates the unsnat/undnat tables — the ones
// full bidirectional FIP accounting needs (for a dnat_and_snat FIP the
// reply packets are conntrack-rewritten at undnat and never reach the snat
// commit table; measured live n_packets=0 there) — from the dnat/snat
// commit tables at the same address matches.
//
// SPDX-License-Identifier: Apache-2.0
package collector

import (
	"time"

	"github.com/janotherson/ovn-port-metrics-exporter/internal/ofclient"
	"github.com/janotherson/ovn-port-metrics-exporter/internal/state"
)

var (
	// Backoff window for repeated all-tables FIP table auto-detection probes
	// when a bridge realizes no FIP flows (healthy NoMatches) or detection
	// fails (Ambiguous/collision/dump error). Vars so unit tests can shorten them.
	fipDetectBackoffBase = time.Minute
	fipDetectBackoffMax  = 15 * time.Minute
)

// isBareNATCandidate pre-filters OFPTT_ALL flow entries while streaming
// multipart replies: only non-conjunctive flows carrying a bare `ct(...,nat)`
// action can ever match detectFIPTables/emitFIPRouter.
func isBareNATCandidate(f *ofclient.FlowStat) bool {
	return !f.Match.HasConjID() && f.HasNAT && !f.NATSrc && !f.NATDst
}

// fipDetectOutcome distinguishes the detection failure modes so the warn
// log can name the actual cause.
type fipDetectOutcome int

const (
	fipDetectOK          fipDetectOutcome = iota
	fipDetectNoInventory                  // empty SB inventory: nothing to fingerprint
	fipDetectNoMatches                    // non-empty inventory, zero fingerprint matches on the bridge (healthy: nothing realized locally)
	fipDetectAmbiguous                    // one table won BOTH roles (ingress == egress)
)

// fipFlowRouterMatches checks whether an OpenFlow rule matches the per-FIP
// router-pipeline shape expected by detection, vanish probing, and metric
// emission: non-conjunctive, router datapath metadata present, bare `ct(...,nat)`
// shape (no explicit src/dst nat addresses), exact IPv4 or IPv6 match against
// the SB inventory (external IP when ingress=true, logical IP when
// ingress=false), and at least one inventory FIP owned by that router datapath.
func fipFlowRouterMatches(f *ofclient.FlowStat, st *state.State, ingress bool) (uint64, []int, bool) {
	if st == nil || f.Match.HasConjID() {
		return 0, nil, false
	}
	meta, hasMeta := f.Match.Metadata()
	if !hasMeta {
		return 0, nil, false
	}
	if !f.HasNAT || f.NATSrc || f.NATDst {
		return 0, nil, false
	}
	dp := st.Datapaths[meta]
	if dp == nil || dp.Type != "logical-router" {
		return 0, nil, false
	}
	var indexes []int
	if ingress {
		if len(st.FIPsByExternalIP) == 0 {
			return 0, nil, false
		}
		dst, isDst := f.Match.IPDst()
		if !isDst {
			return 0, nil, false
		}
		indexes = st.FIPsByExternalIP[dst]
	} else {
		if len(st.FIPsByLogicalIP) == 0 {
			return 0, nil, false
		}
		src, isSrc := f.Match.IPSrc()
		if !isSrc {
			return 0, nil, false
		}
		indexes = st.FIPsByLogicalIP[src]
	}
	for _, idx := range indexes {
		if st.FIPs[idx].RouterDPKey == meta {
			return meta, indexes, true
		}
	}
	return 0, nil, false
}

// detectFIPTables picks the FIP ingress (unsnat) and egress (undnat) table
// numbers from one all-tables flow dump joined with the SB inventory:
//   - unsnat candidates: router-datapath flows matching an inventory external
//     IP (the same exact IPDst the emitFIPRouter join consumes) with a
//     bare-nat ct action;
//   - undnat candidates: router-datapath flows matching an inventory logical
//     IP (exact IPSrc) with a bare-nat ct action.
//
// Per role the table with the most matching flows wins (lowest table
// number on a tie, for determinism); a role with zero candidates, both
// empty inventory sets (nothing to fingerprint) or one table winning both
// roles (ambiguous) yields an outcome != fipDetectOK.
func detectFIPTables(flows []ofclient.FlowStat, st *state.State) (dnatTable, snatTable uint8, out fipDetectOutcome) {
	extIPs := len(st.FIPsByExternalIP)
	logIPs := len(st.FIPsByLogicalIP)
	if extIPs == 0 && logIPs == 0 {
		return 0, 0, fipDetectNoInventory
	}
	unsnat := map[uint8]int{}
	undnat := map[uint8]int{}
	for i := range flows {
		f := &flows[i]
		if _, _, ok := fipFlowRouterMatches(f, st, true); ok {
			unsnat[f.TableID]++
		}
		if _, _, ok := fipFlowRouterMatches(f, st, false); ok {
			undnat[f.TableID]++
		}
	}
	dnatTable, ok := mostMatchedTable(unsnat)
	if !ok {
		return 0, 0, fipDetectNoMatches
	}
	snatTable, ok = mostMatchedTable(undnat)
	if !ok {
		return 0, 0, fipDetectNoMatches
	}
	if dnatTable == snatTable {
		return 0, 0, fipDetectAmbiguous
	}
	return dnatTable, snatTable, fipDetectOK
}

// fipPairCollides reports whether a resolved pair hits a reserved table:
// the per-table phase labels and flow series (`<t>_dump`, `flows{table=t}`)
// would collide with the ordinary scrape families.
func fipPairCollides(dnat, snat uint8, phyToLog, logToPhy uint8) bool {
	return dnat == phyToLog || snat == phyToLog ||
		dnat == logToPhy || snat == logToPhy
}

// mostMatchedTable returns the table with the most entries (lowest table
// number wins ties); ok=false when the map is empty.
func mostMatchedTable(counts map[uint8]int) (uint8, bool) {
	best, n, ok := uint8(0), 0, false
	for t, c := range counts {
		if !ok || c > n || (c == n && t < best) {
			best, n, ok = t, c, true
		}
	}
	return best, ok
}

// flowsByTable carves the flows of one table out of an all-tables dump.
func flowsByTable(flows []ofclient.FlowStat, table uint8) []ofclient.FlowStat {
	var out []ofclient.FlowStat
	for _, f := range flows {
		if f.TableID == table {
			out = append(out, f)
		}
	}
	return out
}

// countFIPMatchedFlows reports how many of the dumped FIP-table flows per
// role actually match the SB inventory addresses (external IP on the ingress
// side, logical IP on the egress side; conjunction-auxiliary flows never
// count).
func countFIPMatchedFlows(dnat, snat []ofclient.FlowStat, st *state.State) (dnatMatched, snatMatched int) {
	for i := range dnat {
		if _, _, ok := fipFlowRouterMatches(&dnat[i], st, true); ok {
			dnatMatched++
		}
	}
	for i := range snat {
		if _, _, ok := fipFlowRouterMatches(&snat[i], st, false); ok {
			snatMatched++
		}
	}
	return dnatMatched, snatMatched
}

// fipDumpMode selects the FIP dump shape of a scrape.
type fipDumpMode int

const (
	fipDumpTables fipDumpMode = iota // per-table dumps at the resolved pair
	fipDumpAll                       // one all-tables dump feeds the detection
	fipDumpNone                      // healthy no-FIP state: no dumps at all
)
