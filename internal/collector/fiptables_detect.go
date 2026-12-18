// SPDX-License-Identifier: Apache-2.0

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
//     `ip, ..., nw_dst == <FIP external IP>` (from the SB inventory) with
//     a ct action carrying a BARE nat spec (`ct(...,nat)`, no address).
//   - dnat commit (lr_in_dnat): the same match but `nat(dst=<logical ip>)`.
//   - undnat (lr_out_undnat) — the FIP egress table: match
//     `ip, ..., nw_src == <FIP logical IP>` with a bare nat ct action.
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
// log can name the actual cause (the failure paths used to funnel into one
// "no matching flows anywhere" message that is factually wrong for the
// ambiguous case, where matching flows DO exist).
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
// shape (no explicit src/dst nat addresses), exact IPv4 match against the SB
// inventory (external IP when ingress=true, logical IP when ingress=false),
// and at least one inventory FIP owned by that router datapath.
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
		dst, isDst := f.Match.IPv4Dst()
		if !isDst {
			return 0, nil, false
		}
		indexes = st.FIPsByExternalIP[dst]
	} else {
		if len(st.FIPsByLogicalIP) == 0 {
			return 0, nil, false
		}
		src, isSrc := f.Match.IPv4Src()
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
//     IP (the same exact IPv4Dst the emitFIPRouter join consumes) with a
//     bare-nat ct action;
//   - undnat candidates: router-datapath flows matching an inventory logical
//     IP (exact IPv4Src) with a bare-nat ct action.
//
// Per role the table with the most matching flows wins (lowest table
// number on a tie, for determinism); a role with zero candidates, both
// empty inventory sets (nothing to fingerprint) or one table winning both
// roles (ambiguous) yields an outcome != fipDetectOK. Conjunction-
// auxiliary flows are skipped (never counted in the FIP join) and the
// metadata match must point to a logical-router datapath owning that FIP.
func detectFIPTables(flows []ofclient.FlowStat, st *state.State) (dnatTable, snatTable uint8, out fipDetectOutcome) {
	extIPs := len(st.FIPsByExternalIP)
	logIPs := len(st.FIPsByLogicalIP)
	if extIPs == 0 && logIPs == 0 {
		return 0, 0, fipDetectNoInventory // nothing to fingerprint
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
// would collide with the ordinary scrape families — the same hazard the
// explicit-flag validation rejects in config. The reserved set is the
// configured --of.table.phy-to-log/--of.table.log-to-phy pair (defaults 0
// and 65); the vote tiebreak prefers the lowest table, so the default
// phy-to-log 0 is the plausible accident. Such a resolution is treated as
// a detection failure rather than emitted.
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
// count). The exact same router-datapath, bare-nat shape, and metadata
// scoping checks as detectFIPTables/emitFIPRouter apply: a renumbered table
// holding commit-shaped flows (nat(src/dst=...)) or flows belonging to a
// switch or unrelated router must NOT keep a stale cache alive.
// The silent-vanish re-detection trigger checks BOTH roles individually
// (dnatMatched > 0 && snatMatched > 0): an OVN upgrade where only one side
// shifts (e.g. 24.03 -> 26.03 moving undnat 46 -> 49 while unsnat stays on
// 13) leaves the other role matched, so a combined sum would never re-detect.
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

// fipScheduleProbeBackoff advances the exponential cooldown before the next
// all-tables auto-detection probe (1m, 2m, 4m, 8m, capped at 15m). degraded
// distinguishes healthy NoMatches (up=1 during cooldown) from broken
// Ambiguous/collision/dump failures (up=0 during cooldown). Called under scrapeMu.
func (e *Exporter) fipScheduleProbeBackoff(degraded bool) {
	e.fipProbeDegraded = degraded
	if fipDetectBackoffBase <= 0 {
		return
	}
	shift := e.fipProbeFails
	if shift > 10 {
		shift = 10
	}
	d := fipDetectBackoffBase << shift
	if fipDetectBackoffMax > 0 && d > fipDetectBackoffMax {
		d = fipDetectBackoffMax
	}
	e.fipNextProbe = time.Now().Add(d)
	e.fipProbeFails++
}

func (e *Exporter) fipClearProbeBackoff() {
	e.fipNextProbe = time.Time{}
	e.fipProbeFails = 0
	e.fipProbeDegraded = false
}

// fipNoteTableStats watches OFPST_TABLE occupancy changes while auto-detection
// is backed off: if any non-reserved logical-pipeline table transitions 0 -> >0
// (or any active count changes while degraded), the probe backoff is cleared so
// the next scrape re-probes immediately instead of waiting for the cooldown.
// Called under scrapeMu.
func (e *Exporter) fipNoteTableStats(ts []ofclient.TableStat) {
	if len(ts) == 0 {
		return
	}
	cur := make(map[uint8]uint32, len(ts))
	for _, s := range ts {
		if s.TableID < 8 || s.TableID > 63 ||
			s.TableID == e.cfg.TablePhyToLog || s.TableID == e.cfg.TableLogToPhy {
			continue
		}
		if s.ActiveCount > 0 {
			cur[s.TableID] = s.ActiveCount
		}
	}
	if !e.fipNextProbe.IsZero() && e.fipLastTableFlows != nil {
		reset := false
		for t, n := range cur {
			prev := e.fipLastTableFlows[t]
			if prev == 0 && n > 0 {
				reset = true
				break
			}
			if e.fipProbeDegraded && prev != n {
				reset = true
				break
			}
		}
		if !reset && e.fipProbeDegraded {
			for t := range e.fipLastTableFlows {
				if cur[t] == 0 {
					reset = true
					break
				}
			}
		}
		if reset {
			e.fipNextProbe = time.Time{}
			e.fipProbeFails = 0
		}
	}
	e.fipLastTableFlows = cur
}

// fipResolvedTables resolves the FIP dump shape for this scrape: explicit
// --of.table.fip-dnat/--of.table.fip-snat flags win (override — detection
// never runs), otherwise the last successfully auto-detected pair is
// served from the cache. The suppressed no-inventory state (fipNoInv) or
// active backoff cooldown (fipNextProbe) dumps NOTHING; backoff resets on
// expiry, table activation (fipNoteTableStats), or inventory recovery
// (fipNoteInventory).
// Called only under scrapeMu (single-flight): the detection state is
// touched by scrape bookkeeping only.
func (e *Exporter) fipResolvedTables() ([2]uint8, fipDumpMode) {
	if e.cfg.TableFIPDnat != 0 || e.cfg.TableFIPSnat != 0 {
		return [2]uint8{e.cfg.TableFIPDnat, e.cfg.TableFIPSnat}, fipDumpTables
	}
	if e.fipNoInv {
		return [2]uint8{}, fipDumpNone
	}
	if e.fipDetected != nil {
		return *e.fipDetected, fipDumpTables
	}
	if !e.fipNextProbe.IsZero() && time.Now().Before(e.fipNextProbe) {
		return [2]uint8{}, fipDumpNone
	}
	return [2]uint8{}, fipDumpAll
}

// fipDetect runs the table detection on one all-tables dump, updates the
// cached pair and fills the scrape result. A table change (old->new) is
// logged at WARN level — ovn-controller reprogrammed the pipeline and the
// series identity (the table numbers in the phase/flows labels and the
// counter continuity) moves with it.
// Called under scrapeMu with res.st loaded.
func (e *Exporter) fipDetect(res *scrapeResult, flows []ofclient.FlowStat) {
	e.fipDetectWithCounts(res, flows, nil)
}

func (e *Exporter) fipDetectWithCounts(res *scrapeResult, flows []ofclient.FlowStat, counts map[uint8]int) {
	dnat, snat, out := detectFIPTables(flows, res.st)
	switch out {
	case fipDetectOK:
	case fipDetectNoInventory:
		// Nothing to fingerprint: keep the section healthy, suppress the
		// dump. Re-detection re-arms via fipNoteInventory once the SB
		// inventory is non-empty again.
		e.fipClearProbeBackoff()
		e.fipNoInv = true
		return
	case fipDetectNoMatches:
		// Healthy no-local-FIP state: fipROK stays true, backoff cools down
		// repeated OFPTT_ALL dumps, and warn fires once per episode.
		e.fipScheduleProbeBackoff(false)
		e.warnFIPDetectNoMatches()
		return
	default:
		res.fipROK = false
		e.fipScheduleProbeBackoff(true)
		e.warnFIPDetectAmbiguous()
		return
	}
	if fipPairCollides(dnat, snat, e.cfg.TablePhyToLog, e.cfg.TableLogToPhy) {
		res.fipROK = false
		e.fipScheduleProbeBackoff(true)
		e.warnFIPDetectReservedCollision(dnat, snat)
		return
	}
	e.fipNoInv = false
	e.fipClearProbeBackoff()
	e.fipLastTableFlows = nil
	old := e.fipPrevPair
	if old == nil {
		old = e.fipDetected
	}
	e.fipPrevPair = nil
	e.fipDetected = &[2]uint8{dnat, snat}
	res.fipTablesResolved = true
	e.fipDetectRecovered()
	res.fipDnatT, res.fipSnatT = dnat, snat
	res.fipDnat = flowsByTable(flows, dnat)
	res.fipSnat = flowsByTable(flows, snat)
	if counts != nil {
		res.fipDnatFlowCount = counts[dnat]
		res.fipSnatFlowCount = counts[snat]
		res.fipFlowCountsSet = true
	}
	switch {
	case old != nil && ((*old)[0] != dnat || (*old)[1] != snat):
		if e.logger != nil {
			e.logger.Printf("[warn] fip tables changed: %d/%d -> %d/%d (ovn-controller reprogrammed the router pipeline; auto-detection followed)",
				(*old)[0], (*old)[1], dnat, snat)
		}
	case old == nil:
		if e.logger != nil {
			e.logger.Printf("[info] fip tables auto-detected: ingress(unsnat)=%d egress(undnat)=%d", dnat, snat)
		}
	}
}

// fipNoteMatched updates the silent-vanish re-detection state for a scrape
// served from the cached pair (auto mode only): zero flows matching the SB
// inventory for 3 consecutive healthy scrapes means the resolved tables no
// longer hold the FIP flows — the cache is dropped so the next scrape
// re-detects from one all-tables dump. Conditions mirror
// warnFIPInventoryEmpty: the section must be healthy (dumps and SB load
// succeeded — a degraded scrape says nothing about the tables) and the
// inventory non-empty (an empty inventory is that warn's subject, not a
// table change). An empty inventory also RESETS the vanish counter: with
// a cached pair the dumps keep running while the inventory is empty, and
// a frozen mid-count would drop the recreated epoch's cache after a
// single scrape once the inventory returns. (Full dump suppression while
// the inventory is empty happens only without a cached pair —
// fipDetectNoInventory.) Explicit-flag override is exempt: the operator
// pinned the tables.
// Called under scrapeMu.
func (e *Exporter) fipNoteMatched(res *scrapeResult) {
	if e.cfg.TableFIPDnat != 0 || e.cfg.TableFIPSnat != 0 {
		return
	}
	if len(res.st.FIPs) == 0 {
		// With a cached pair the per-table dumps keep running while the
		// inventory is empty (no suppression engages here); reset the
		// vanish accounting instead of freezing a mid-count across epochs.
		e.fipVanish = 0
		return
	}
	if dnatN, snatN := countFIPMatchedFlows(res.fipDnat, res.fipSnat, res.st); dnatN > 0 && snatN > 0 {
		e.fipVanish = 0
		return
	}
	e.fipVanish++
	if e.fipVanish < 3 {
		return
	}
	e.fipPrevPair = e.fipDetected
	e.fipDetected = nil
	e.fipVanish = 0
}

// fipNoteInventory re-arms the suppressed all-tables dump once the SB FIP
// inventory is non-empty again (the healthy no-FIP episode ended — see
// fipDetect's fipDetectNoInventory handling): the dump-launch decision at
// the top of scrape() precedes the SB load of the same scrape, so the
// re-armed detection runs on the NEXT scrape. Called under scrapeMu.
func (e *Exporter) fipNoteInventory(res *scrapeResult) {
	if !e.fipNoInv || res.st == nil || len(res.st.FIPs) == 0 {
		return
	}
	e.fipNoInv = false
	e.fipClearProbeBackoff()
	if e.logger != nil {
		e.logger.Printf("[info] per-FIP inventory is non-empty again; fip table re-detection resumes on the next scrape")
	}
}

// checkOverrideCommitTables warns once per episode when explicit
// --of.table.fip-dnat/--of.table.fip-snat flags point at commit tables
// (lr_in_dnat/lr_out_snat, e.g. 16/48 or 18/51) whose NAT(src/dst=...) flows
// are filtered out by emitFIPRouter, causing silent zero-series emission.
func (e *Exporter) checkOverrideCommitTables(res *scrapeResult) {
	if (e.cfg.TableFIPDnat == 0 && e.cfg.TableFIPSnat == 0) || !res.fipROK || res.st == nil || len(res.st.FIPs) == 0 {
		return
	}
	dnatN, snatN := countFIPMatchedFlows(res.fipDnat, res.fipSnat, res.st)
	if dnatN > 0 || snatN > 0 {
		e.logMu.Lock()
		e.fipOverrideCommitWarned = false
		e.logMu.Unlock()
		return
	}
	hasCommitMatch := func(flows []ofclient.FlowStat, ingress bool) bool {
		for i := range flows {
			f := &flows[i]
			if f.Match.HasConjID() || !f.HasNAT || (!f.NATSrc && !f.NATDst) {
				continue
			}
			meta, hasMeta := f.Match.Metadata()
			if !hasMeta {
				continue
			}
			dp := res.st.Datapaths[meta]
			if dp == nil || dp.Type != "logical-router" {
				continue
			}
			var idxs []int
			if ingress {
				if ip, ok := f.Match.IPv4Dst(); ok {
					idxs = res.st.FIPsByExternalIP[ip]
				}
			} else {
				if ip, ok := f.Match.IPv4Src(); ok {
					idxs = res.st.FIPsByLogicalIP[ip]
				}
			}
			for _, idx := range idxs {
				if res.st.FIPs[idx].RouterDPKey == meta {
					return true
				}
			}
		}
		return false
	}
	if !hasCommitMatch(res.fipDnat, true) && !hasCommitMatch(res.fipSnat, false) {
		return
	}
	e.logMu.Lock()
	warned := e.fipOverrideCommitWarned
	if !warned && e.logger != nil {
		e.fipOverrideCommitWarned = true
	}
	e.logMu.Unlock()
	if !warned && e.logger != nil {
		e.logger.Printf("[warn] explicit --of.table.fip-dnat=%d / --of.table.fip-snat=%d matched commit-shaped NAT flows (lr_in_dnat/lr_out_snat) and 0 bare-nat flows — emitting zero FIP traffic series with up=1; remove the overrides to use 0/0 auto-detection or point them at the pre-NAT lr_in_unsnat/lr_out_undnat tables (13/46 on OVN 24.03, 13/49 on OVN 26.03)",
			e.cfg.TableFIPDnat, e.cfg.TableFIPSnat)
	}
}

// warnFIPDetectNoMatches warns (once per episode, see fipDetectRecovered)
// that the local bridge realizes no FIP-shaped flows: auto mode with no
// cached pair, a NON-EMPTY SB FIP inventory and zero matching flow shapes
// anywhere on the bridge (the empty-inventory case is a healthy no-FIP
// state with its own warn). This is a HEALTHY local state, not a
// degradation: the SB inventory is cluster-wide while the flow realization
// is local, so the FIP router may be realized on other nodes — the section
// stays up{kind="fip-router"}=1 with the traffic family absent, and the
// all-tables dump keeps re-running every scrape to notice flows appearing.
// The warn distinguishes this from the degraded ambiguous/collision
// outcomes; a later successful detection ends the episode (reset via
// fipDetectRecovered).
// warnFIPDetectReservedCollision warns (once per episode) that the
// fingerprint resolved to a table reserved by the ordinary scrape families.
// Unlike warnFIPDetectNoMatches, matching flows DO exist — they won in a
// reserved table — so the message names the collision, not a missing
// inventory match; the section is degraded (up=0).
// warnFIPDetectAmbiguous warns (once per episode) that matching flows
// exist but one table won BOTH roles (ingress == egress winner): a third
// distinct failure shape, not "no flows anywhere" and not a reserved
// collision; the section is degraded (up=0).
func (e *Exporter) warnFIPDetectReservedCollision(dnat, snat uint8) {
	e.logMu.Lock()
	warned := e.fipReservedWarned
	if !warned && e.logger != nil {
		e.fipReservedWarned = true
	}
	e.logMu.Unlock()
	if !warned && e.logger != nil {
		e.logger.Printf("[warn] fip table auto-detection resolved to a reserved table pair %d/%d (--of.table.phy-to-log/--of.table.log-to-phy or table 0/65 by default) — per-table series would collide with the ordinary scrape families; not emitting fip-router this scrape; check --of.table.phy-to-log/--of.table.log-to-phy or pin --of.table.fip-dnat/--of.table.fip-snat to the true non-colliding lr_in_unsnat/lr_out_undnat tables", dnat, snat)
	}
}

func (e *Exporter) warnFIPDetectNoMatches() {
	e.logMu.Lock()
	warned := e.fipNoMatchesWarned
	if !warned && e.logger != nil {
		e.fipNoMatchesWarned = true
	}
	e.logMu.Unlock()
	if !warned && e.logger != nil {
		e.logger.Printf("[warn] fip table auto-detection: no FIP flows realized on this chassis (SB inventory non-empty; the FIP router may be realized on other nodes); re-probing with backoff")
	}
}

func (e *Exporter) warnFIPDetectAmbiguous() {
	e.logMu.Lock()
	warned := e.fipAmbiguousWarned
	if !warned && e.logger != nil {
		e.fipAmbiguousWarned = true
	}
	e.logMu.Unlock()
	if !warned && e.logger != nil {
		e.logger.Printf("[warn] fip table auto-detection is ambiguous: flows matching the SB FIP inventory with a bare-nat ct action DO exist, but one table won both roles (ingress and egress resolved to the same table) — not emitting fip-router this scrape; check the router pipeline on the bridge or pin --of.table.fip-dnat/--of.table.fip-snat explicitly")
	}
}

// fipDetectRecovered is the recovery reset for the detection warn dedup
// flags (in the style of failingSources): a successful detection ends the
// episode — the flags are cleared, so if the condition later recurs
// (possibly with a different cause) the warn is logged again; only the
// within-episode dedup stays.
func (e *Exporter) fipDetectRecovered() {
	e.logMu.Lock()
	recovered := e.fipNoMatchesWarned || e.fipReservedWarned || e.fipAmbiguousWarned
	e.fipNoMatchesWarned = false
	e.fipReservedWarned = false
	e.fipAmbiguousWarned = false
	e.logMu.Unlock()
	if recovered && e.logger != nil {
		e.logger.Printf("[info] fip table auto-detection recovered (tables resolved)")
	}
}

// fipEmptyRecovered clears the empty-inventory warn dedup flag once the
// inventory is non-empty again on a healthy scrape (recovery reset, see
// fipDetectRecovered).
func (e *Exporter) fipEmptyRecovered() {
	e.logMu.Lock()
	recovered := e.fipEmptyWarned
	e.fipEmptyWarned = false
	e.logMu.Unlock()
	if recovered && e.logger != nil {
		e.logger.Printf("[info] per-FIP inventory recovered (non-empty)")
	}
}

// fipZeroLFRecovered clears the zero-Logical_Flow smoke-check warn flag once
// non-zero raw Logical_Flow rows arrive (or FIPs are present) on a healthy scrape.
func (e *Exporter) fipZeroLFRecovered(rawRows int) {
	e.logMu.Lock()
	recovered := e.fipZeroLFWarned
	e.fipZeroLFWarned = false
	e.logMu.Unlock()
	if recovered && e.logger != nil {
		e.logger.Printf("[info] SB Logical_Flow filter recovered (received %d raw rows)", rawRows)
	}
}
