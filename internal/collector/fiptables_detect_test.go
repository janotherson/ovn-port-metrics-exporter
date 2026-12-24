// SPDX-License-Identifier: Apache-2.0

package collector

import (
	"bytes"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/janotherson/ovn-port-metrics-exporter/internal/config"
	"github.com/janotherson/ovn-port-metrics-exporter/internal/ofclient"
	"github.com/janotherson/ovn-port-metrics-exporter/internal/state"
)

// --- fixtures -------------------------------------------------------------

func u64b(v uint64) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, v)
	return b
}

func ipb(ip string) []byte { return net.ParseIP(ip).To4() }

// detFlow builds a decoded FlowStat fixture: table, metadata, optional
// exact ip4.dst/ip4.src matches, and the ct NAT spec ("", "none" = no
// ct/nat at all; "bare" = ct(...,nat); "src"/"dst"/"srcdst" = address
// specs).
func detFlow(table uint8, meta uint64, dst, src, nat string) ofclient.FlowStat {
	m := ofclient.OXM{0x80000408: u64b(meta)}
	if dst != "" {
		m[0x80001804] = ipb(dst)
	}
	if src != "" {
		m[0x80001604] = ipb(src)
	}
	f := ofclient.FlowStat{TableID: table, Match: m}
	switch nat {
	case "", "none":
	case "bare":
		f.HasNAT = true
	case "src":
		f.HasNAT, f.NATSrc = true, true
	case "dst":
		f.HasNAT, f.NATDst = true, true
	case "srcdst":
		f.HasNAT, f.NATSrc, f.NATDst = true, true, true
	default:
		panic("unknown nat spec " + nat)
	}
	return f
}

// detCheck runs detectFIPTables and pins the outcome (wantOK: any success,
// regardless of the specific failure outcome when false).
func detCheck(t *testing.T, flows []ofclient.FlowStat, st *state.State, wantDnat, wantSnat uint8, wantOK bool) {
	t.Helper()
	dnat, snat, out := detectFIPTables(flows, st)
	ok := out == fipDetectOK
	if ok != wantOK || (ok && (dnat != wantDnat || snat != wantSnat)) {
		t.Fatalf("detectFIPTables = (%d, %d, %v), want (%d, %d, %v)", dnat, snat, ok, wantDnat, wantSnat, wantOK)
	}
}

// --- detection unit tests ---------------------------------------------------

// TestDetectFIPTables2403 pins the OVN 24.03 pipeline: unsnat 13 / dnat
// commit 16 / undnat 46 / snat commit 48 — the detection must pick the
// bare-nat tables (13/46), not the commit tables (16/48) at the same
// address matches.
func TestDetectFIPTables2403(t *testing.T) {
	flows := []ofclient.FlowStat{
		detFlow(13, 7, "203.0.113.7", "", "bare"),
		detFlow(13, 7, "203.0.113.7", "", "bare"), // second realization flow
		detFlow(16, 7, "203.0.113.7", "", "dst"),  // dnat commit: same match, nat(dst=)
		detFlow(46, 7, "", "10.0.0.5", "bare"),
		detFlow(48, 7, "", "10.0.0.5", "src"), // snat commit: same match, nat(src=)
		detFlow(65, 5, "", "", "none"),        // LS-side noise (table 65)
		detFlow(0, 5, "", "", "none"),         // table 0 noise
	}
	detCheck(t, flows, fipTestState(true), 13, 46, true)
}

// TestDetectFIPTables2603 pins the OVN 26.03 pipeline (OVN 26.03 layout):
// unsnat 13 / dnat commit 18 / undnat 49 / snat commit 51, with the
// 24.03-era numbers 16/48 now occupied by resubmit-only pass-through
// stages. Detection must pick 13/49 despite pass-through tables sitting at
// the legacy defaults (the 24.03-defaults-on-26.03 trap).
func TestDetectFIPTables2603(t *testing.T) {
	flows := []ofclient.FlowStat{
		detFlow(13, 7, "203.0.113.7", "", "bare"),
		detFlow(18, 7, "203.0.113.7", "", "dst"),
		detFlow(49, 7, "", "10.0.0.5", "bare"),
		detFlow(51, 7, "", "10.0.0.5", "src"),
		// Pass-through stages at the 24.03 FIP numbers: no address matches,
		// no ct/nat — must not win anything.
		detFlow(16, 7, "", "", "none"),
		detFlow(48, 7, "", "", "none"),
	}
	detCheck(t, flows, fipTestState(true), 13, 49, true)
}

// TestDetectFIPTablesMajorityWins pins the most-matching-flows rule (and
// the lowest-table tiebreak): a stray address match with a bare nat in an
// unrelated table must not outweigh the real pipeline table.
func TestDetectFIPTablesMajorityWins(t *testing.T) {
	flows := []ofclient.FlowStat{
		detFlow(20, 7, "203.0.113.7", "", "bare"), // stray
		detFlow(13, 7, "203.0.113.7", "", "bare"),
		detFlow(13, 7, "203.0.113.7", "", "bare"),
		detFlow(13, 7, "203.0.113.7", "", "bare"),
		detFlow(49, 7, "", "10.0.0.5", "bare"),
		detFlow(51, 7, "", "10.0.0.5", "src"),
	}
	detCheck(t, flows, fipTestState(true), 13, 49, true)

	// Exact tie: the lowest table number wins deterministically on both roles.
	detCheck(t, []ofclient.FlowStat{
		detFlow(20, 7, "203.0.113.7", "", "bare"),
		detFlow(13, 7, "203.0.113.7", "", "bare"),
		detFlow(50, 7, "", "10.0.0.5", "bare"),
		detFlow(46, 7, "", "10.0.0.5", "bare"),
	}, fipTestState(true), 13, 46, true)
	detCheck(t, []ofclient.FlowStat{
		detFlow(13, 7, "203.0.113.7", "", "bare"),
		detFlow(20, 7, "203.0.113.7", "", "bare"),
		detFlow(46, 7, "", "10.0.0.5", "bare"),
		detFlow(50, 7, "", "10.0.0.5", "bare"),
	}, fipTestState(true), 13, 46, true)
}

// TestDetectFIPTablesNotOK pins the failure modes: empty inventory
// (nothing to fingerprint), only-commit flows (no bare-nat shape),
// ambiguity (one table carries both roles), a role with zero candidates.
func TestDetectFIPTablesNotOK(t *testing.T) {
	empty := func() *state.State {
		st := fipTestState(true)
		st.FIPs = nil
		st.FIPsByLogicalIP = map[string][]int{}
		st.FIPsByExternalIP = map[string][]int{}
		return st
	}
	// Empty inventory.
	detCheck(t, []ofclient.FlowStat{detFlow(13, 7, "203.0.113.7", "", "bare")}, empty(), 0, 0, false)
	// Only commit flows (nat(src/dst=...)): the unsnat/undnat shapes never appear.
	detCheck(t, []ofclient.FlowStat{
		detFlow(16, 7, "203.0.113.7", "", "dst"),
		detFlow(48, 7, "", "10.0.0.5", "src"),
	}, fipTestState(true), 0, 0, false)
	// Ambiguous: one table carries both roles.
	detCheck(t, []ofclient.FlowStat{
		detFlow(20, 7, "203.0.113.7", "", "bare"),
		detFlow(20, 7, "", "10.0.0.5", "bare"),
	}, fipTestState(true), 0, 0, false)
	// No undnat candidates at all.
	detCheck(t, []ofclient.FlowStat{detFlow(13, 7, "203.0.113.7", "", "bare")}, fipTestState(true), 0, 0, false)

	// Pin the outcome codes so the warn routing stays accurate.
	if _, _, out := detectFIPTables(nil, empty()); out != fipDetectNoInventory {
		t.Errorf("empty inventory outcome = %v, want fipDetectNoInventory", out)
	}
	if _, _, out := detectFIPTables([]ofclient.FlowStat{
		detFlow(16, 7, "203.0.113.7", "", "dst"),
	}, fipTestState(true)); out != fipDetectNoMatches {
		t.Errorf("commit-only outcome = %v, want fipDetectNoMatches", out)
	}
	if _, _, out := detectFIPTables([]ofclient.FlowStat{
		detFlow(20, 7, "203.0.113.7", "", "bare"),
		detFlow(20, 7, "", "10.0.0.5", "bare"),
	}, fipTestState(true)); out != fipDetectAmbiguous {
		t.Errorf("one-table-both-roles outcome = %v, want fipDetectAmbiguous", out)
	}
}

// TestDetectFIPTablesIgnoresConjAndMetaless pins the flow filters:
// conjunction-auxiliary flows (port security) and metadata-less flows are
// never candidates even at a matching address with a bare nat.
func TestDetectFIPTablesIgnoresConjAndMetaless(t *testing.T) {
	// Excluded tables sit BELOW 13 (1 and 2) and get 2 votes each so they would
	// beat table 13 (1 vote) if either HasConjID or missing Metadata failed to exclude.
	flows := []ofclient.FlowStat{
		detFlow(13, 7, "203.0.113.7", "", "bare"),
		detFlow(1, 7, "203.0.113.7", "", "bare"), // conj: excluded
		detFlow(1, 7, "203.0.113.7", "", "bare"), // conj: excluded
		detFlow(2, 7, "203.0.113.7", "", "bare"), // metadata deleted below: excluded
		detFlow(2, 7, "203.0.113.7", "", "bare"), // metadata deleted below: excluded
		detFlow(49, 7, "", "10.0.0.5", "bare"),
	}
	flows[1].Match[0x00014A04] = []byte{0, 0, 0, 7}
	flows[2].Match[0x00014A04] = []byte{0, 0, 0, 7}
	delete(flows[3].Match, 0x80000408)
	delete(flows[4].Match, 0x80000408)
	detCheck(t, flows, fipTestState(true), 13, 49, true)
}

// TestCountFIPMatchedFlows pins the silent-vanish probe: only flows whose
// exact match hits the SB inventory AND carry the bare-nat shape count;
// conjunction flows, commit-shaped flows (nat(src/dst=...)) and
// metadata-less flows never do — the vanish probe and the detection
// (detectFIPTables) accept exactly the same flow shapes.
func TestCountFIPMatchedFlows(t *testing.T) {
	metaless := func(f ofclient.FlowStat) ofclient.FlowStat {
		delete(f.Match, 0x80000408)
		return f
	}
	dnat := []ofclient.FlowStat{
		detFlow(13, 7, "203.0.113.7", "", "bare"),           // matches
		detFlow(13, 7, "203.0.113.8", "", "bare"),           // unknown FIP
		detFlow(13, 7, "203.0.113.7", "", "bare"),           // matches (conj excluded below)
		detFlow(13, 7, "203.0.113.7", "", "dst"),            // commit shape: must NOT count
		metaless(detFlow(13, 7, "203.0.113.7", "", "bare")), // no metadata: NOT attributable
	}
	dnat[2].Match[0x00014A04] = []byte{0, 0, 0, 7}
	snat := []ofclient.FlowStat{
		detFlow(49, 7, "", "10.0.0.5", "bare"),           // matches
		detFlow(49, 7, "", "10.0.0.9", "bare"),           // unknown
		detFlow(49, 7, "", "", "none"),                   // no match constraint
		detFlow(49, 7, "", "10.0.0.5", "src"),            // commit shape: must NOT count
		detFlow(49, 7, "", "10.0.0.5", "srcdst"),         // address spec both ways: NOT the bare shape
		metaless(detFlow(49, 7, "", "10.0.0.5", "bare")), // no metadata: NOT attributable
	}
	// Ignore non-router datapath flows (dp 5 is a logical-switch) and flows
	// carrying an address belonging to a different router datapath (dp 9):
	// neither may vote in detectFIPTables or count in countFIPMatchedFlows.
	stOther := fipTestState(true)
	stOther.Datapaths[9] = &state.Datapath{TunnelKey: 9, Type: "logical-router", Name: "neutron-r2"}
	if dn, sn := countFIPMatchedFlows(dnat, snat, stOther); dn != 1 || sn != 1 {
		t.Fatalf("countFIPMatchedFlows = (%d, %d), want (1, 1)", dn, sn)
	}
	scopingFlows := []ofclient.FlowStat{
		detFlow(1, 5, "203.0.113.7", "", "bare"),  // switch dp 5: ignored
		detFlow(1, 5, "203.0.113.7", "", "bare"),  // extra vote so table 1 would win if not filtered
		detFlow(2, 9, "203.0.113.7", "", "bare"),  // other router dp 9 (owns no FIPs): ignored
		detFlow(2, 9, "", "10.0.0.5", "bare"),     // other router dp 9: ignored
		detFlow(13, 7, "203.0.113.7", "", "bare"), // router dp 7: valid
		detFlow(49, 7, "", "10.0.0.5", "bare"),    // router dp 7: valid
	}
	detCheck(t, scopingFlows, stOther, 13, 49, true)
	if dn, sn := countFIPMatchedFlows(scopingFlows[:4], scopingFlows[:4], stOther); dn != 0 || sn != 0 {
		t.Fatalf("switch/other-router flows counted in vanish probe: (%d, %d), want (0, 0)", dn, sn)
	}
}

// TestFIPVanishWrongShapeDoesNotKeepCache pins the silent-vanish trigger
// end-to-end: a renumbered wrong table holding only commit-shaped flows
// (same address matches, nat(src/dst=...) specs) must NOT keep the cached
// pair alive — after 3 consecutive "healthy" scrapes the cache is dropped
// so the next scrape re-detects.
func TestFIPVanishWrongShapeDoesNotKeepCache(t *testing.T) {
	e := New(&config.Config{Chassis: "ch", FIPEnabled: true}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	e.fip.detected = &[2]uint8{13, 49}
	res := &scrapeResult{
		st: fipTestState(true), fipROK: true, fipDnatT: 13, fipSnatT: 49,
		// Wrong shape: the commit tables' flows match the inventory
		// addresses but are not the bare ct(...,nat) translation.
		fipDnat: []ofclient.FlowStat{detFlow(13, 7, "203.0.113.7", "", "dst")},
		fipSnat: []ofclient.FlowStat{detFlow(49, 7, "", "10.0.0.5", "src")},
	}
	for i := 0; i < 3; i++ {
		e.fipNoteMatched(res)
	}
	if e.fip.detected != nil {
		t.Fatal("commit-shaped flows must not keep the cached pair alive (re-detection must trigger)")
	}
	if e.fip.prevPair == nil || (*e.fip.prevPair)[0] != 13 || (*e.fip.prevPair)[1] != 49 {
		t.Fatalf("fipPrevPair = %v, want the replaced pair (13, 49)", e.fip.prevPair)
	}
}

// TestFIPVanishGraceWindowNotEmitted pins the emission half of the shape
// discipline: during the 3-scrape vanish grace window a renumbered table
// carrying commit-shaped (nat(src/dst=...)) flows must not be emitted as
// FIP traffic — detector, vanish probe and emitter accept exactly the same
// shapes.
func TestFIPVanishGraceWindowNotEmitted(t *testing.T) {
	e := New(&config.Config{Chassis: "ch", FIPEnabled: true}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	st := fipTestState(true)
	res := &scrapeResult{
		st: st, fipROK: true, fipDnatT: 13, fipSnatT: 49,
		// Commit-shaped flows at the inventory addresses (the grace-window
		// hazard): matching addresses, wrong shape.
		fipDnat: []ofclient.FlowStat{detFlow(13, 7, "203.0.113.7", "", "dst")},
		fipSnat: []ofclient.FlowStat{detFlow(49, 7, "", "10.0.0.5", "src")},
	}
	ch := make(chan prometheus.Metric, 8)
	go func() {
		if n := e.emitFIPRouter(ch, res, "ch"); n != 0 {
			t.Errorf("emitFIPRouter = %d series for commit-shaped flows, want 0", n)
		}
		close(ch)
	}()
	if ms := collectNamed(t, ch); len(ms) != 0 {
		t.Fatalf("commit-shaped flows must not be emitted as FIP traffic, got %d metrics", len(ms))
	}
}

// TestFIPVanishResetsOnEmptyInventorySuppression pins the vanish-counter
// reset: two zero-match scrapes sit mid-count; the empty-inventory scrape
// (a healthy scrape with an empty inventory resets the counter instead of
// freezing it, so a recreated FIP inventory starts counting from 0 — a
// frozen 2 would drop the recreated epoch's cache after a single scrape.
func TestFIPVanishResetsOnEmptyInventorySuppression(t *testing.T) {
	e := New(&config.Config{Chassis: "ch", FIPEnabled: true}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	e.fip.detected = &[2]uint8{13, 49}
	st := fipTestState(true)
	stEmpty := fipTestState(true)
	stEmpty.FIPs = nil
	stEmpty.FIPsByLogicalIP = map[string][]int{}
	stEmpty.FIPsByExternalIP = map[string][]int{}

	zeroMatch := func(st *state.State) *scrapeResult {
		return &scrapeResult{st: st, fipROK: true, fipDnatT: 13, fipSnatT: 49}
	}
	e.fipNoteMatched(zeroMatch(st))
	e.fipNoteMatched(zeroMatch(st))
	if e.fip.vanish != 2 {
		t.Fatalf("fipVanish = %d, want 2 after two zero-match scrapes", e.fip.vanish)
	}

	// The FIPs disappear: the empty-inventory scrape resets the counter.
	e.fipNoteMatched(zeroMatch(stEmpty))
	if e.fip.vanish != 0 {
		t.Fatalf("fipVanish = %d after the empty-inventory scrape, want 0 (no frozen mid-count)", e.fip.vanish)
	}
	if e.fip.detected == nil {
		t.Fatal("the empty-inventory scrape must not drop the cached pair itself")
	}

	// FIPs recreated: one fresh zero-match scrape must NOT drop the pair.
	e.fipNoteMatched(zeroMatch(st))
	if e.fip.vanish != 1 || e.fip.detected == nil {
		t.Fatalf("recreated epoch must count from 0: vanish=%d detected=%v", e.fip.vanish, e.fip.detected)
	}
}

// --- exporter-level unit tests ----------------------------------------------

// TestFIPNoMatchesWarnsOnce pins the once-per-episode dedup of the
// no-local-FIP warn (same contract as TestWarnFIPInventoryEmpty).
func TestFIPNoMatchesWarnsOnce(t *testing.T) {
	var buf bytes.Buffer
	e := New(&config.Config{Chassis: "ch", FIPEnabled: true}, slog.New(slog.NewTextHandler(&buf, nil)))
	for i := 0; i < 3; i++ {
		e.warnFIPDetectNoMatches()
	}
	if got := strings.Count(buf.String(), "fip table auto-detection: no FIP flows realized on this chassis"); got != 1 {
		t.Fatalf("no-matches warn count = %d, want 1:\n%s", got, buf.String())
	}
	if !strings.Contains(buf.String(), "the FIP router may be realized on other nodes") {
		t.Errorf("warn must be honest about the local-vantage semantics, got:\n%s", buf.String())
	}
}

// TestFIPDetectAmbiguousWarn pins the warn split: the ambiguous outcome
// (matching flows exist but one table won BOTH roles) logs its own
// accurate warn — NOT the "no flows matching the inventory anywhere"
// text, which is factually wrong for this case — once per episode, and
// the dedup resets on a successful detection so a later recurrence warns
// again (recovery reset, same contract as failingSources).
func TestFIPDetectAmbiguousWarn(t *testing.T) {
	var buf bytes.Buffer
	e := New(&config.Config{Chassis: "ch", FIPEnabled: true}, slog.New(slog.NewTextHandler(&buf, nil)))
	st := fipTestState(true)
	ambiguous := []ofclient.FlowStat{
		detFlow(20, 7, "203.0.113.7", "", "bare"),
		detFlow(20, 7, "", "10.0.0.5", "bare"),
	}
	res := &scrapeResult{st: st, fipROK: true}
	for i := 0; i < 3; i++ {
		e.fipDetect(res, ambiguous)
	}
	if n := strings.Count(buf.String(), "fip table auto-detection is ambiguous"); n != 1 {
		t.Fatalf("ambiguous warn count = %d, want 1:\n%s", n, buf.String())
	}
	if strings.Contains(buf.String(), "no flows matching the SB FIP inventory") {
		t.Errorf("ambiguous case must not log the unavailable text:\n%s", buf.String())
	}
	if res.fipROK {
		t.Error("ambiguous detection must degrade fipROK")
	}

	// Recovery: successful detection clears the dedup flags...
	res = &scrapeResult{st: st, fipROK: true}
	e.fipDetect(res, []ofclient.FlowStat{
		detFlow(13, 7, "203.0.113.7", "", "bare"),
		detFlow(49, 7, "", "10.0.0.5", "bare"),
	})
	if !res.fipROK || res.fipDnatT != 13 || res.fipSnatT != 49 {
		t.Fatalf("recovery detection = ok=%v (%d,%d), want true (13,49)", res.fipROK, res.fipDnatT, res.fipSnatT)
	}
	if !strings.Contains(buf.String(), "fip table auto-detection recovered") {
		t.Errorf("recovery must be logged (info):\n%s", buf.String())
	}

	// ...so a recurrence logs the ambiguous warn again (episode dedup only).
	res = &scrapeResult{st: st, fipROK: true}
	e.fipDetect(res, ambiguous)
	if res.fipROK {
		t.Error("recurred ambiguity must degrade fipROK again")
	}
	if n := strings.Count(buf.String(), "fip table auto-detection is ambiguous"); n != 2 {
		t.Fatalf("ambiguous warn after recovery = %d, want 2 (re-warned on recurrence):\n%s", n, buf.String())
	}
}

// TestFIPNoMatchesWarnRecoveryReset pins the recovery reset of the
// once-per-episode dedup flag: a successful detection clears
// fipNoMatchesWarned so a later no-matches episode re-warns.
func TestFIPNoMatchesWarnRecoveryReset(t *testing.T) {
	var buf bytes.Buffer
	e := New(&config.Config{Chassis: "ch", FIPEnabled: true}, slog.New(slog.NewTextHandler(&buf, nil)))
	st := fipTestState(true)
	const wantWarn = "fip table auto-detection: no FIP flows realized on this chassis"
	res := &scrapeResult{st: st, fipROK: true}
	// Episode 1: no matches.
	e.fipDetect(res, []ofclient.FlowStat{
		detFlow(16, 7, "203.0.113.7", "", "dst"),
	})
	if n := strings.Count(buf.String(), wantWarn); n != 1 {
		t.Fatalf("no-matches warn count = %d, want 1:\n%s", n, buf.String())
	}
	// Recovery.
	res = &scrapeResult{st: st, fipROK: true}
	e.fipDetect(res, []ofclient.FlowStat{
		detFlow(13, 7, "203.0.113.7", "", "bare"),
		detFlow(49, 7, "", "10.0.0.5", "bare"),
	})
	// Episode 2: no matches again.
	res = &scrapeResult{st: st, fipROK: true}
	e.fipDetect(res, []ofclient.FlowStat{
		detFlow(16, 7, "203.0.113.7", "", "dst"),
	})
	if n := strings.Count(buf.String(), wantWarn); n != 2 {
		t.Fatalf("no-matches warn after recovery = %d, want 2 (re-warned on recurrence):\n%s", n, buf.String())
	}
}

// TestWarnFIPInventoryEmptyRecoveryReset pins the recovery reset of the
// empty-inventory warn: once the inventory is non-empty on a healthy
// scrape, a later empty episode warns again (and a degraded scrape in
// between does NOT reset the dedup).
func TestWarnFIPInventoryEmptyRecoveryReset(t *testing.T) {
	var buf bytes.Buffer
	e := New(&config.Config{Chassis: "ch", FIPEnabled: true}, slog.New(slog.NewTextHandler(&buf, nil)))
	stEmpty := fipTestState(true)
	stEmpty.FIPs = nil
	stEmpty.FIPsByLogicalIP = map[string][]int{}
	stEmpty.FIPsByExternalIP = map[string][]int{}

	emptyRes := func(rok bool) *scrapeResult { return &scrapeResult{st: stEmpty, fipROK: rok} }
	e.warnFIPInventoryEmpty(emptyRes(true))  // episode 1: warn
	e.warnFIPInventoryEmpty(emptyRes(true))  // deduped
	e.warnFIPInventoryEmpty(emptyRes(false)) // degraded scrape: no reset, no warn
	if n := strings.Count(buf.String(), "per-FIP inventory is empty"); n != 1 {
		t.Fatalf("empty-inventory warn count = %d, want 1:\n%s", n, buf.String())
	}

	// Recovery: healthy scrape with a non-empty inventory.
	e.warnFIPInventoryEmpty(&scrapeResult{st: fipTestState(true), fipROK: true})
	if !strings.Contains(buf.String(), "per-FIP inventory recovered") {
		t.Errorf("inventory recovery must be logged (info):\n%s", buf.String())
	}

	// Episode 2: empty again -> warns again.
	e.warnFIPInventoryEmpty(emptyRes(true))
	if n := strings.Count(buf.String(), "per-FIP inventory is empty"); n != 2 {
		t.Fatalf("empty-inventory warn after recovery = %d, want 2:\n%s", n, buf.String())
	}
}

// TestFIPVanishReDetectTrigger pins the 3-consecutive-zero-match trigger:
// the cached pair survives <3 zero-match healthy scrapes with a non-empty
// inventory, is dropped (with fipPrevPair remembering the old tables) on
// the third, and any matching scrape resets the counter; override mode and
// empty inventory never count.
func TestFIPVanishReDetectTrigger(t *testing.T) {
	e := New(&config.Config{Chassis: "ch", FIPEnabled: true}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	e.fip.detected = &[2]uint8{13, 49}
	st := fipTestState(true)

	emptyRes := func() *scrapeResult {
		return &scrapeResult{st: st, fipROK: true, fipDnatT: 13, fipSnatT: 49}
	}
	e.fipNoteMatched(emptyRes())
	e.fipNoteMatched(emptyRes())
	if e.fip.detected == nil {
		t.Fatal("cached pair dropped before 3 consecutive zero-match scrapes")
	}
	e.fipNoteMatched(emptyRes())
	if e.fip.detected != nil {
		t.Fatal("cached pair must be dropped on the 3rd consecutive zero-match scrape")
	}
	if e.fip.prevPair == nil || (*e.fip.prevPair)[0] != 13 || (*e.fip.prevPair)[1] != 49 {
		t.Fatalf("fipPrevPair = %v, want the replaced pair (13, 49)", e.fip.prevPair)
	}

	// A matching scrape (BOTH roles present) resets the counter; a scrape
	// missing either role (e.g. single-table OVN 24.03->26.03 upgrade 13/46->13/49)
	// increments fipVanish and triggers re-detection after 3 scrapes.
	e.fip.detected = &[2]uint8{13, 49}
	e.fip.vanish = 2
	matched := &scrapeResult{
		st: st, fipROK: true, fipDnatT: 13, fipSnatT: 49,
		fipDnat: []ofclient.FlowStat{detFlow(13, 7, "203.0.113.7", "", "bare")},
		fipSnat: []ofclient.FlowStat{detFlow(49, 7, "", "10.0.0.5", "bare")},
	}
	e.fipNoteMatched(matched)
	if e.fip.vanish != 0 || e.fip.detected == nil {
		t.Fatalf("matching scrape must reset the vanish counter (vanish=%d)", e.fip.vanish)
	}

	// Only dnat matches (egress table moved from 46 to 49): vanishes in 3 scrapes.
	e.fip.detected = &[2]uint8{13, 46}
	partial := &scrapeResult{
		st: st, fipROK: true, fipDnatT: 13, fipSnatT: 46,
		fipDnat: []ofclient.FlowStat{detFlow(13, 7, "203.0.113.7", "", "bare")},
	}
	for i := 0; i < 3; i++ {
		e.fipNoteMatched(partial)
	}
	if e.fip.detected != nil {
		t.Fatal("single-role vanish (unsnat matched, undnat missing) must drop the cached pair after 3 scrapes")
	}

	// Override mode: never counts.
	e2 := New(&config.Config{Chassis: "ch", FIPEnabled: true, TableFIPDnat: 13, TableFIPSnat: 49}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	e2.fip.detected = &[2]uint8{13, 49}
	for i := 0; i < 5; i++ {
		e2.fipNoteMatched(emptyRes())
	}
	if e2.fip.detected == nil {
		t.Fatal("override mode must never trigger re-detection")
	}

	// Empty inventory: never counts (that is warnFIPInventoryEmpty's subject).
	st0 := fipTestState(true)
	st0.FIPs = nil
	st0.FIPsByLogicalIP = map[string][]int{}
	st0.FIPsByExternalIP = map[string][]int{}
	e3 := New(&config.Config{Chassis: "ch", FIPEnabled: true}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	e3.fip.detected = &[2]uint8{13, 49}
	for i := 0; i < 5; i++ {
		e3.fipNoteMatched(&scrapeResult{st: st0, fipROK: true})
	}
	if e3.fip.detected == nil {
		t.Fatal("empty inventory must not trigger re-detection")
	}
}

// TestFIPDetectTransitionWarn pins the old->new WARN on re-detection and
// the first-detection info log.
func TestFIPDetectTransitionWarn(t *testing.T) {
	var buf bytes.Buffer
	e := New(&config.Config{Chassis: "ch", FIPEnabled: true}, slog.New(slog.NewTextHandler(&buf, nil)))
	st := fipTestState(true)
	flows := []ofclient.FlowStat{
		detFlow(14, 7, "203.0.113.7", "", "bare"),
		detFlow(50, 7, "", "10.0.0.5", "bare"),
	}
	res := &scrapeResult{st: st, fipROK: true}

	// First detection: info log, cache filled.
	e.fipDetect(res, flows)
	if res.fipDnatT != 14 || res.fipSnatT != 50 || len(res.fipDnat) != 1 {
		t.Fatalf("detection result = (%d, %d, %d flows)", res.fipDnatT, res.fipSnatT, len(res.fipDnat))
	}
	if strings.Contains(buf.String(), "fip tables changed") {
		t.Fatalf("first detection must not log a transition warn:\n%s", buf.String())
	}
	if !strings.Contains(buf.String(), "ingress(unsnat)=14 egress(undnat)=50") {
		t.Errorf("first detection must log the resolved tables (info):\n%s", buf.String())
	}

	// Re-detection to different tables: warn exactly once with old->new.
	e.fip.prevPair = &[2]uint8{13, 49}
	e.fipDetect(res, flows)
	if n := strings.Count(buf.String(), "fip tables changed: 13/49 -> 14/50"); n != 1 {
		t.Fatalf("transition warn count = %d, want 1:\n%s", n, buf.String())
	}
	if e.fip.prevPair != nil {
		t.Error("fipPrevPair must be consumed by the detection")
	}

	// Re-detection to the same tables: no duplicate warn.
	e.fip.prevPair = &[2]uint8{14, 50}
	e.fipDetect(res, flows)
	if n := strings.Count(buf.String(), "fip tables changed"); n != 1 {
		t.Fatalf("same-table re-detection must not warn again:\n%s", buf.String())
	}
}

// --- end-to-end scrape tests -----------------------------------------------

// fipOFServer is a mutable fake OpenFlow mgmt socket for the FIP
// detection scrape tests: it records every multipart FLOW request (table
// byte) and answers per-table dumps and the all-tables dump (table 0xff)
// from a swappable flow-entry set, so a test can move the FIP flows
// between tables mid-scrape-sequence (the silent-vanish scenario).
type fipOFServer struct {
	mu       sync.Mutex
	tables   map[uint8][]byte // per-table raw entries
	all      []byte           // raw entries served for the OFPTT_ALL dump
	reqs     []uint8          // recorded request table bytes (0xff included)
	allDumps int
}

func startFIPTestOF(t *testing.T, sock string) *fipOFServer {
	t.Helper()
	s := &fipOFServer{}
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
				for {
					msg, err := readOFMsg(c)
					if err != nil {
						return
					}
					switch msg[1] {
					case 0: // hello
						_, _ = c.Write([]byte{0x04, 0, 0, 8, 0, 0, 0, 0})
					case 18: // multipart request
						xid := binary.BigEndian.Uint32(msg[4:8])
						mt := binary.BigEndian.Uint16(msg[8:10])
						if mt != 1 { // only FLOW requests occur in these tests
							sendMultipart(c, xid, mt, nil, false)
							continue
						}
						tbl := msg[16]
						s.mu.Lock()
						s.reqs = append(s.reqs, tbl)
						if tbl == 0xff {
							s.allDumps++
						}
						body := s.all
						if tbl != 0xff {
							body = s.tables[tbl]
						}
						s.mu.Unlock()
						sendMultipart(c, xid, mt, body, false)
					}
				}
			}(conn)
		}
	}()
	return s
}

func (s *fipOFServer) setFlows(tables map[uint8][]byte, all []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tables, s.all = tables, all
}

func (s *fipOFServer) requests() []uint8 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]uint8(nil), s.reqs...)
}

func (s *fipOFServer) allDumpsCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.allDumps
}

// readOFMsg/sendMultipart are the local framing helpers (kept local to the
// test file: the collector package has no ofclient wire helpers).
func readOFMsg(c net.Conn) ([]byte, error) {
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

func sendMultipart(c net.Conn, xid uint32, mt uint16, body []byte, more bool) {
	rep := make([]byte, 16+len(body))
	rep[0] = 0x04
	rep[1] = 19
	binary.BigEndian.PutUint16(rep[2:4], uint16(len(rep)))
	binary.BigEndian.PutUint32(rep[4:8], xid)
	binary.BigEndian.PutUint16(rep[8:10], mt)
	if more {
		binary.BigEndian.PutUint16(rep[10:12], 1)
	}
	copy(rep[16:], body)
	_, _ = c.Write(rep)
}

// fipWireFlow is the wire form of detFlow for the e2e tests (raw
// ofp_flow_stats entry with table id, OXM match and the ct/nat action).
func fipWireFlow(table uint8, meta uint64, dst, src, nat string) []byte {
	var oxm []byte
	oxm = append(oxm, 0x80, 0x00, 0x04, 0x08)
	oxm = append(oxm, u64b(meta)...)
	if dst != "" {
		oxm = append(oxm, 0x80, 0x00, 0x18, 0x04)
		oxm = append(oxm, ipb(dst)...)
	}
	if src != "" {
		oxm = append(oxm, 0x80, 0x00, 0x16, 0x04)
		oxm = append(oxm, ipb(src)...)
	}
	var inst []byte
	switch nat {
	case "bare":
		inst = ctNatWire(0)
	case "src":
		inst = ctNatWire(0x1)
	case "dst":
		inst = ctNatWire(0x2)
	}
	matchLen := 4 + len(oxm)
	matchPadded := (matchLen + 7) &^ 7
	total := 48 + matchPadded + len(inst)
	e := make([]byte, total)
	binary.BigEndian.PutUint16(e[0:2], uint16(total))
	e[2] = table
	binary.BigEndian.PutUint64(e[32:40], 9)  // packets
	binary.BigEndian.PutUint64(e[40:48], 90) // bytes
	binary.BigEndian.PutUint16(e[48:50], 1)  // OFPMT_OXM
	binary.BigEndian.PutUint16(e[50:52], uint16(matchLen))
	copy(e[52:], oxm)
	copy(e[48+matchPadded:], inst)
	return e
}

// ctNatWire builds the apply-actions instruction with the NXAST_CT +
// nested NXAST_NAT actions (same encoding as the ofclient test helper).
func ctNatWire(natFlags uint16) []byte {
	const ctLen = 24 + 16
	inst := make([]byte, 8+ctLen)
	binary.BigEndian.PutUint16(inst[0:2], 4) // OFPIT_APPLY_ACTIONS
	binary.BigEndian.PutUint16(inst[2:4], uint16(len(inst)))
	ct := inst[8:]
	binary.BigEndian.PutUint16(ct[0:2], 0xffff)
	binary.BigEndian.PutUint16(ct[2:4], ctLen)
	binary.BigEndian.PutUint32(ct[4:8], 0x2320)
	binary.BigEndian.PutUint16(ct[8:10], 35) // NXAST_CT
	ct[18] = 0xff
	nat := ct[24:]
	binary.BigEndian.PutUint16(nat[0:2], 0xffff)
	binary.BigEndian.PutUint16(nat[2:4], 16)
	binary.BigEndian.PutUint32(nat[4:8], 0x2320)
	binary.BigEndian.PutUint16(nat[8:10], 36) // NXAST_NAT
	binary.BigEndian.PutUint16(nat[12:14], natFlags)
	return inst
}

// fipDetectFixture builds the flow entry set of one pipeline shape: the
// unsnat table (bare nat on the FIP external IP), the dnat commit table,
// the undnat table (bare nat on the logical IP) and the snat commit table.
func fipDetectFixture(unsnat, dnatC, undnat, snatC uint8) (map[uint8][]byte, []byte) {
	f13 := fipWireFlow(unsnat, 7, "203.0.113.7", "", "bare")
	f16 := fipWireFlow(dnatC, 7, "203.0.113.7", "", "dst")
	f46 := fipWireFlow(undnat, 7, "", "10.0.0.5", "bare")
	f48 := fipWireFlow(snatC, 7, "", "10.0.0.5", "src")
	tables := map[uint8][]byte{unsnat: f13, dnatC: f16, undnat: f46, snatC: f48}
	var all []byte
	all = append(all, f13...)
	all = append(all, f16...)
	all = append(all, f46...)
	all = append(all, f48...)
	return tables, all
}

// fipDetectSBRows builds the SB/OVS fake DB rows: one router datapath (dp
// key 7) with the FIP translation pair in Logical_Flow, plus the OVS
// system-id and ovn-remote wiring.
func fipDetectSBRows(sbSock string) (map[string][]map[string]any, map[string][]map[string]any) {
	sb := map[string][]map[string]any{
		"Datapath_Binding": {
			{"_uuid": []any{"uuid", "dpr"}, "tunnel_key": float64(7),
				"external_ids": []any{"map", []any{
					[]any{"logical-router", "lr-uuid"},
					[]any{"name", "neutron-r1"},
				}}},
		},
		"Logical_Flow": {
			{"_uuid": []any{"uuid", "lf1"}, "match": "ip && ip4.dst == 203.0.113.7",
				"actions": "ct_dnat(10.0.0.5);", "logical_datapath": []any{"uuid", "dpr"}},
			{"_uuid": []any{"uuid", "lf2"}, "match": "ip && ip4.src == 10.0.0.5",
				"actions": "ct_snat(203.0.113.7);", "logical_datapath": []any{"uuid", "dpr"}},
		},
		"Chassis": {{"_uuid": []any{"uuid", "ch-u"}, "name": "test-ch"}},
	}
	ovs := map[string][]map[string]any{
		"Open_vSwitch": {
			{"external_ids": []any{"map", []any{
				[]any{"system-id", "test-ch"},
				[]any{"ovn-remote", "unix:" + sbSock},
			}}},
		},
		"Bridge": {{"name": "br-test"}},
	}
	return sb, ovs
}

// fipDetectScrapeEnv wires the whole fake landscape (SB select server, OVS
// select server, OF mgmt socket) and an exporter with --traffic.fip in
// auto mode. withFIPs=false builds a FIP-free landscape: the SB
// Logical_Flow table carries no dnat+snat translation pairs (empty FIP
// inventory).
func fipDetectScrapeEnvRows(t *testing.T, withFIPs bool) (*Exporter, *fipOFServer, *bytes.Buffer) {
	t.Helper()
	// Short prefix: the unix socket paths must fit the 104-byte sockaddr
	// limit on darwin (t.TempDir() paths are too long).
	dir, err := os.MkdirTemp("", "fipdet")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sbRows, ovsRows := fipDetectSBRows(filepath.Join(dir, "sb.sock"))
	if !withFIPs {
		sbRows["Logical_Flow"] = nil
	}
	startFakeDBUnix(t, filepath.Join(dir, "sb.sock"), sbRows)
	startFakeDBUnix(t, filepath.Join(dir, "db.sock"), ovsRows)
	of := startFIPTestOF(t, filepath.Join(dir, "br-test.mgmt"))

	var buf bytes.Buffer
	cfg := &config.Config{
		Bridge:       "br-test",
		OvsRundir:    dir,
		FIPEnabled:   true,
		ScrapeBudget: time.Minute,
		CacheSBTTL:   time.Minute,
	}
	e := New(cfg, slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { e.loader.Close() })
	return e, of, &buf
}

func fipDetectScrapeEnv(t *testing.T) (*Exporter, *fipOFServer, *bytes.Buffer) {
	t.Helper()
	return fipDetectScrapeEnvRows(t, true)
}

// TestFIPAutoDetectScrapeLifecycle drives the full scrape loop against the
// fake landscape: first scrape detects 13/49 from one all-tables dump,
// later scrapes dump only the resolved tables, three zero-match scrapes
// trigger the silent-vanish re-detection, and the re-detection onto new
// tables (14/50) logs the old->new transition warn exactly once and
// resumes emission.
func TestFIPAutoDetectScrapeLifecycle(t *testing.T) {
	e, of, buf := fipDetectScrapeEnv(t)

	// Scrape 1 (26.03 pipeline): one all-tables dump, detection -> 13/49.
	tables, all := fipDetectFixture(13, 18, 49, 51)
	of.setFlows(tables, all)
	res := e.scrape(t.Context())
	if !res.fipROK || res.fipDnatT != 13 || res.fipSnatT != 49 {
		t.Fatalf("scrape 1: fipROK=%v tables=(%d,%d), want true (13,49)", res.fipROK, res.fipDnatT, res.fipSnatT)
	}
	if of.allDumpsCount() != 1 {
		t.Fatalf("scrape 1 must do exactly one all-tables dump, got %d", of.allDumpsCount())
	}
	if len(res.fipDnat) != 1 || len(res.fipSnat) != 1 {
		t.Fatalf("scrape 1 carved flows = %d/%d, want 1/1", len(res.fipDnat), len(res.fipSnat))
	}
	if !strings.Contains(buf.String(), "fip tables auto-detected: ingress(unsnat)=13 egress(undnat)=49") {
		t.Fatalf("scrape 1 must log the detection:\n%s", buf.String())
	}

	// Scrape 2: per-table dumps only (no all-tables dump in the common path).
	n := len(of.requests())
	res = e.scrape(t.Context())
	if res.fipDnatT != 13 || res.fipSnatT != 49 || !res.fipROK {
		t.Fatalf("scrape 2: cached pair must serve (%d,%d) healthy, got (%d,%d) ok=%v", 13, 49, res.fipDnatT, res.fipSnatT, res.fipROK)
	}
	for _, tbl := range of.requests()[n:] {
		if tbl == 0xff {
			t.Fatal("scrape 2 must not re-dump all tables")
		}
	}
	wantReqs := map[uint8]int{13: 1, 49: 1}
	got := of.requests()[n:]
	if len(got) != 2 {
		t.Fatalf("scrape 2 requests = %v, want two per-table dumps", got)
	}
	for _, tbl := range got {
		wantReqs[tbl]--
	}
	for _, c := range wantReqs {
		if c != 0 {
			t.Fatalf("scrape 2 requests = %v, want one dump each of 13 and 49", got)
		}
	}

	// Scrapes 3-5: the FIP flows vanish from the resolved tables (OVN
	// upgraded mid-flight). Three consecutive zero-match scrapes must
	// clear the cache and trigger re-detection.
	of.setFlows(map[uint8][]byte{18: fipWireFlow(18, 7, "203.0.113.7", "", "dst")},
		fipWireFlow(18, 7, "203.0.113.7", "", "dst"))
	for i := 0; i < 3; i++ {
		res = e.scrape(t.Context())
		if !res.fipROK {
			t.Fatalf("vanish scrape %d: section must stay healthy (no series, but up=1)", i)
		}
		if len(res.fipDnat)+len(res.fipSnat) != 0 {
			t.Fatalf("vanish scrape %d: no flows must match", i)
		}
	}
	if e.fip.detected != nil {
		t.Fatal("3 zero-match scrapes must have cleared the cached pair")
	}

	// Scrape 6: re-detection onto the new pipeline (14/50), transition
	// warn logged exactly once, emission resumes.
	tables, all = fipDetectFixture(14, 18, 50, 51)
	of.setFlows(tables, all)
	res = e.scrape(t.Context())
	if !res.fipROK || res.fipDnatT != 14 || res.fipSnatT != 50 || len(res.fipDnat) != 1 {
		t.Fatalf("scrape 6: re-detection = ok=%v (%d,%d) flows=%d, want true (14,50) with flows",
			res.fipROK, res.fipDnatT, res.fipSnatT, len(res.fipDnat))
	}
	if n := strings.Count(buf.String(), "fip tables changed: 13/49 -> 14/50"); n != 1 {
		t.Fatalf("transition warn count = %d, want 1:\n%s", n, buf.String())
	}
}

// TestFIPAutoDetectSingleTableUpgrade2403To2603 pins the real-world OVN
// 24.03 -> 26.03 upgrade shift (13/46 -> 13/49): lr_in_unsnat remains in
// table 13 while lr_out_undnat moves from 46 to 49. Even though table 13
// still matches ingress flows, 3 scrapes with zero egress matches must drop
// the cache, re-detect 13/49, and warn cleanly.
func TestFIPAutoDetectSingleTableUpgrade2403To2603(t *testing.T) {
	e, of, buf := fipDetectScrapeEnv(t)

	// Scrape 1 (OVN 24.03 pipeline): detects 13/46.
	tables, all := fipDetectFixture(13, 16, 46, 48)
	of.setFlows(tables, all)
	res := e.scrape(t.Context())
	if !res.fipROK || res.fipDnatT != 13 || res.fipSnatT != 46 {
		t.Fatalf("scrape 1: ok=%v (%d,%d), want true (13,46)", res.fipROK, res.fipDnatT, res.fipSnatT)
	}

	// Switch upgrades in place to OVN 26.03 (13/49): table 13 keeps matching,
	// table 46 becomes a pass-through (zero bare-nat undnat matches).
	tables, all = fipDetectFixture(13, 18, 49, 51)
	of.setFlows(tables, all)
	for i := 0; i < 3; i++ {
		res = e.scrape(t.Context())
		if !res.fipROK {
			t.Fatalf("upgrade vanish scrape %d: fipROK must stay true", i)
		}
		if len(res.fipSnat) != 0 {
			t.Fatalf("upgrade vanish scrape %d: old table 46 must have 0 flows, got %d", i, len(res.fipSnat))
		}
	}
	if e.fip.detected != nil {
		t.Fatal("single-table shift (13/46 -> 13/49) must drop cached pair after 3 scrapes")
	}

	// Next scrape re-detects 13/49 and resumes egress flow capture.
	res = e.scrape(t.Context())
	if !res.fipROK || res.fipDnatT != 13 || res.fipSnatT != 49 || len(res.fipDnat) != 1 || len(res.fipSnat) != 1 {
		t.Fatalf("re-detect after upgrade = ok=%v (%d,%d) flows=(%d,%d), want true (13,49) (1,1)",
			res.fipROK, res.fipDnatT, res.fipSnatT, len(res.fipDnat), len(res.fipSnat))
	}
	if n := strings.Count(buf.String(), "fip tables changed: 13/46 -> 13/49"); n != 1 {
		t.Fatalf("upgrade warn count = %d, want 1:\n%s", n, buf.String())
	}
}

// TestFIPNoMatchesHealthy pins the healthy no-local-FIP contract with
// backoff: a non-empty SB inventory with zero FIP-shaped flows realized on
// this chassis is NOT a degradation — up{section="fip"} stays 1, no fip
// traffic series exist, the warn fires once per episode, immediate scrapes
// skip OFPTT_ALL during probe backoff, and once the cooldown expires (or
// pipeline tables activate) detection succeeds and resumes emission.
func TestFIPNoMatchesHealthy(t *testing.T) {
	e, of, buf := fipDetectScrapeEnv(t)
	const wantWarn = "fip table auto-detection: no FIP flows realized on this chassis"

	// Only commit-shaped flows: nothing to fingerprint -> NoMatches.
	of.setFlows(map[uint8][]byte{18: fipWireFlow(18, 7, "203.0.113.7", "", "dst")},
		fipWireFlow(18, 7, "203.0.113.7", "", "dst"))

	scrapeCycle := func() *scrapeResult {
		res := e.scrape(t.Context())
		ch := make(chan prometheus.Metric, 256)
		go func() {
			e.emitScrape(ch, res)
			close(ch)
		}()
		collectNamed(t, ch)
		return res
	}

	for i := 0; i < 3; i++ {
		res := scrapeCycle()
		if !res.fipROK {
			t.Fatalf("NoMatches scrape %d: the section must stay healthy (up=1)", i)
		}
		if len(res.fipDnat)+len(res.fipSnat) != 0 {
			t.Fatalf("NoMatches scrape %d: no fip traffic flows expected", i)
		}
		if res.fipTablesResolved {
			t.Fatalf("NoMatches scrape %d: tables must stay unresolved", i)
		}
		wantAllDump := i == 0
		if res.fipAllDump != wantAllDump {
			t.Fatalf("NoMatches scrape %d: fipAllDump = %v, want %v (backoff after initial probe)",
				i, res.fipAllDump, wantAllDump)
		}
	}
	if got := strings.Count(buf.String(), wantWarn); got != 1 {
		t.Fatalf("no-matches warn count = %d, want 1 (once per episode):\n%s", got, buf.String())
	}
	if n := of.allDumpsCount(); n != 1 {
		t.Fatalf("all-tables dumps across 3 immediate scrapes = %d, want 1 (backed off)", n)
	}

	// Collect-level: up{section="fip"}=1, no fip traffic series, and
	// the emit path stays registry-clean across the backed-off episode.
	reg := prometheus.NewRegistry()
	if err := reg.Register(e); err != nil {
		t.Fatalf("register: %v", err)
	}
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather failed on a NoMatches scrape (duplicate series?): %v", err)
	}
	sawUp := false
	for _, mf := range mfs {
		if mf.GetName() == "ovn_fip_traffic_packets_total" || mf.GetName() == "ovn_fip_traffic_bytes_total" {
			t.Errorf("no fip traffic series may be emitted on a NoMatches scrape, got %s", mf.GetName())
		}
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
				sawUp = true
				if m.GetGauge().GetValue() != 1 {
					t.Errorf("up{section=\"fip\"} = %v, want 1 on a NoMatches scrape", m.GetGauge().GetValue())
				}
			}
		}
	}
	if !sawUp {
		t.Fatal("up{section=\"fip\"} must be emitted with value 1 on a NoMatches scrape")
	}

	// Recovery after backoff window expires: pipeline appears; no second warn, series resume.
	e.fip.nextProbe = time.Time{}
	tables, all := fipDetectFixture(13, 18, 49, 51)
	of.setFlows(tables, all)
	res := e.scrape(t.Context())
	if !res.fipROK || res.fipDnatT != 13 || res.fipSnatT != 49 {
		t.Fatalf("recovery scrape = ok=%v (%d,%d), want true (13,49)", res.fipROK, res.fipDnatT, res.fipSnatT)
	}
	if n := strings.Count(buf.String(), wantWarn); n != 1 {
		t.Fatalf("no-matches warn must stay once-per-episode after recovery:\n%s", buf.String())
	}
}

// TestFIPDetectBackoffAndTableStatsReset verifies exponential probe backoff,
// degraded-state up=0 retention during cooldown, OFPST_TABLE activation reset,
// and override-mode commit-table warning.
func TestFIPDetectBackoffAndTableStatsReset(t *testing.T) {
	e, of, buf := fipDetectScrapeEnv(t)
	st := fipTestState(true)

	// 1. Degraded detection (ambiguous) schedules degraded backoff: next scrape
	// skips OFPTT_ALL and keeps fipROK=false so up=0 does not flap to 1.
	amb := []byte{}
	amb = append(amb, fipWireFlow(20, 7, "203.0.113.7", "", "bare")...)
	amb = append(amb, fipWireFlow(20, 7, "", "10.0.0.5", "bare")...)
	of.setFlows(nil, amb)
	res := e.scrape(t.Context())
	if res.fipROK || !e.fip.probeDegraded || e.fip.nextProbe.IsZero() {
		t.Fatalf("scrape 1 ambiguous: fipROK=%v degraded=%v nextProbe=%v", res.fipROK, e.fip.probeDegraded, e.fip.nextProbe)
	}
	res = e.scrape(t.Context())
	if res.fipROK || res.fipAllDump {
		t.Fatalf("scrape 2 degraded backoff: fipROK=%v fipAllDump=%v, want false/false", res.fipROK, res.fipAllDump)
	}

	// 2. Table activation (0 -> >0 in OFPST_TABLE) clears backoff early.
	e.fipNoteTableStats([]ofclient.TableStat{{TableID: 13, ActiveCount: 0}})
	if e.fip.nextProbe.IsZero() {
		t.Fatal("zero active flows must not clear backoff")
	}
	e.fipNoteTableStats([]ofclient.TableStat{{TableID: 13, ActiveCount: 5}})
	if !e.fip.nextProbe.IsZero() || e.fip.probeFails != 0 {
		t.Fatalf("pipeline table activation must clear backoff (next=%v fails=%d)", e.fip.nextProbe, e.fip.probeFails)
	}

	// 3. Explicit override on commit tables logs an actionable WARN once per episode.
	e2 := New(&config.Config{Chassis: "ch", FIPEnabled: true, TableFIPDnat: 18, TableFIPSnat: 51}, slog.New(slog.NewTextHandler(buf, nil)))
	commitRes := &scrapeResult{
		st: st, fipROK: true, fipDnatT: 18, fipSnatT: 51,
		fipDnat: []ofclient.FlowStat{detFlow(18, 7, "203.0.113.7", "", "dst")},
		fipSnat: []ofclient.FlowStat{detFlow(51, 7, "", "10.0.0.5", "src")},
	}
	e2.checkOverrideCommitTables(commitRes)
	e2.checkOverrideCommitTables(commitRes)
	if n := strings.Count(buf.String(), "matched commit-shaped NAT flows"); n != 1 {
		t.Fatalf("override commit warn count = %d, want 1:\n%s", n, buf.String())
	}
}

// TestFIPColdStartEmptyInventoryHealthy pins the cold-start contract: a
// legitimately FIP-free landscape with --traffic.fip must NOT degrade the
// fip section. The first scrape runs one all-tables dump, detects
// the empty inventory (fipDetectNoInventory) and keeps the section healthy
// (up{section="fip"}=1 — it reflects OF/SB health only) with no fip
// traffic series (there are no FIPs); the once-per-episode
// empty-inventory warn fires. The following scrapes SUPPRESS the
// all-tables dump (re-detecting with zero FIPs is pointless — no dump
// retry storm, no fip phase series) until the inventory becomes non-empty
// again; NoMatches keeps the healthy dump-every-scrape cadence, while
// Ambiguous/collision keep the degraded dump-every-scrape cadence (up=0;
// pinned by TestFIPDetectAmbiguousWarn / TestFIPDetectReservedTableCollision).
func TestFIPColdStartEmptyInventoryHealthy(t *testing.T) {
	e, of, buf := fipDetectScrapeEnvRows(t, false)
	tables, all := fipDetectFixture(13, 18, 49, 51)
	of.setFlows(tables, all)

	// scrapeCycle runs one full Collect cycle (scrape + emit — the
	// empty-inventory warn lives on the emit path) and returns the result.
	scrapeCycle := func() *scrapeResult {
		res := e.scrape(t.Context())
		ch := make(chan prometheus.Metric, 256)
		go func() {
			e.emitScrape(ch, res)
			close(ch)
		}()
		collectNamed(t, ch)
		return res
	}

	// Scrape 1: one all-tables dump runs, detection -> healthy no-FIP.
	res := scrapeCycle()
	if !res.fipROK {
		t.Fatal("empty FIP inventory must keep the section healthy (up=1), not degrade it")
	}
	if len(res.fipDnat)+len(res.fipSnat) != 0 {
		t.Fatal("empty inventory must emit no fip traffic series")
	}
	if of.allDumpsCount() != 1 {
		t.Fatalf("scrape 1 must do exactly one all-tables dump, got %d", of.allDumpsCount())
	}
	if n := strings.Count(buf.String(), "per-FIP inventory is empty"); n != 1 {
		t.Fatalf("empty-inventory warn count = %d, want 1 (was unreachable on this path):\n%s", n, buf.String())
	}

	// Scrapes 2-3: the all-tables dump is suppressed; no fip dumps or
	// phase series at all, section stays healthy, warn stays deduped.
	for i := 2; i <= 3; i++ {
		n := len(of.requests())
		res = scrapeCycle()
		if !res.fipROK {
			t.Fatalf("suppressed scrape %d: section must stay healthy", i)
		}
		if res.fipAllDump || res.fipTablesResolved {
			t.Fatalf("suppressed scrape %d: no FIP dump ran (allDump=%v resolved=%v), so no tables are resolved", i, res.fipAllDump, res.fipTablesResolved)
		}
		if res.durFIPDnat != 0 || res.durFIPSnat != 0 {
			t.Fatalf("suppressed scrape %d: no fip dump phase ran, durations must be 0", i)
		}
		if got := of.requests()[n:]; len(got) != 0 {
			t.Fatalf("suppressed scrape %d must issue no FIP dumps, got %v", i, got)
		}
		if of.allDumpsCount() != 1 {
			t.Fatalf("suppressed scrape %d: all-tables dump retry storm (%d dumps), want 1", i, of.allDumpsCount())
		}
	}
	if n := strings.Count(buf.String(), "per-FIP inventory is empty"); n != 1 {
		t.Fatalf("empty-inventory warn must stay once per episode, got %d:\n%s", n, buf.String())
	}

	// The emit path must stay registry-clean across the episode (no
	// duplicate label sets anywhere — e.g. flows{table="0"} from an
	// unresolved pair would be rejected by the registry).
	reg := prometheus.NewRegistry()
	if err := reg.Register(e); err != nil {
		t.Fatalf("register: %v", err)
	}
	if _, err := reg.Gather(); err != nil {
		t.Fatalf("Gather failed on a suppressed no-FIP scrape (duplicate series?): %v", err)
	}

	// Re-arm: the suppression is lifted by a non-empty inventory (unit
	// level — fipNoteInventory; the e2e SB fixture is static).
	if !e.fip.noInv {
		t.Fatal("empty-inventory scrapes must set the fipNoInv suppression state")
	}
	e.fipNoteInventory(&scrapeResult{st: fipTestState(true)})
	if e.fip.noInv {
		t.Fatal("a non-empty inventory must re-arm detection (clear fipNoInv)")
	}
	e.fipNoteInventory(&scrapeResult{st: fipTestState(true)})
	empty := fipTestState(true)
	empty.FIPs = nil
	empty.FIPsByLogicalIP = map[string][]int{}
	empty.FIPsByExternalIP = map[string][]int{}
	e.fip.noInv = true
	e.fipNoteInventory(&scrapeResult{st: empty})
	if !e.fip.noInv {
		t.Fatal("an empty inventory must keep the suppression")
	}
	e.fipNoteInventory(&scrapeResult{})
	if !e.fip.noInv {
		t.Fatal("a scrape without SB state must keep the suppression")
	}

	// With the suppression cleared, a detection resolves normally and
	// clears the state (unit level — the env's SB inventory stays empty).
	e.fipDetect(&scrapeResult{st: fipTestState(true), fipROK: true}, []ofclient.FlowStat{
		detFlow(13, 7, "203.0.113.7", "", "bare"),
		detFlow(49, 7, "", "10.0.0.5", "bare"),
	})
	if e.fip.noInv {
		t.Fatal("a successful detection must clear the suppression state")
	}
}

// TestFIPOverrideSkipsDetection pins the explicit-flags contract: with
// both tables pinned the exporter never issues an all-tables dump
// (detection never runs) and dumps exactly the pinned tables.
func TestFIPOverrideSkipsDetection(t *testing.T) {
	e, of, _ := fipDetectScrapeEnv(t)
	e.cfg.TableFIPDnat, e.cfg.TableFIPSnat = 13, 46

	tables, all := fipDetectFixture(13, 18, 49, 51)
	of.setFlows(tables, all)
	res := e.scrape(t.Context())
	if !res.fipROK || res.fipDnatT != 13 || res.fipSnatT != 46 {
		t.Fatalf("override scrape = ok=%v (%d,%d), want true (13,46)", res.fipROK, res.fipDnatT, res.fipSnatT)
	}
	if of.allDumpsCount() != 0 {
		t.Fatalf("override mode must never dump all tables, got %d all-tables dumps", of.allDumpsCount())
	}
	got := of.requests()
	if len(got) != 2 || (got[0] != 13 || got[1] != 46) && (got[0] != 46 || got[1] != 13) {
		t.Fatalf("override requests = %v, want exactly {13, 46}", got)
	}
}

// TestFIPDetectReservedTableCollision pins the reserved-table rejection: a
// fingerprint resolving to --of.table.phy-to-log/--of.table.log-to-phy
// (defaults 0/65) is a detection failure with its own once-per-episode
// WARN — the per-table series would collide with the ordinary scrape
// families.
func TestFIPDetectReservedTableCollision(t *testing.T) {
	var buf bytes.Buffer
	e := New(&config.Config{Chassis: "ch", FIPEnabled: true}, slog.New(slog.NewTextHandler(&buf, nil)))
	st := fipTestState(true)
	// Votes land on the default reserved pair: unsnat votes table 0 (the
	// default phy-to-log), undnat votes table 65 (the default log-to-phy).
	flows := []ofclient.FlowStat{
		detFlow(0, 7, "203.0.113.7", "", "bare"),
		detFlow(65, 7, "", "10.0.0.5", "bare"),
	}
	res := &scrapeResult{st: st, fipROK: true}

	e.fipDetect(res, flows)
	if res.fipROK {
		t.Fatal("a 0/65 resolution must be rejected as a detection failure")
	}
	if e.fip.detected != nil {
		t.Error("a colliding pair must not enter the detection cache")
	}
	if !strings.Contains(buf.String(), "reserved table pair 0/65") {
		t.Errorf("collision warn missing: %s", buf.String())
	}

	// Second failing scrape: the WARN is deduped to once per episode.
	e.fipDetect(res, flows)
	if n := strings.Count(buf.String(), "reserved table pair 0/65"); n != 1 {
		t.Fatalf("collision warn count = %d, want 1:\n%s", n, buf.String())
	}

	// Non-default reserved tables are honored: log-to-phy=60 makes a 60
	// resolution a failure even though 60 is not 0/65.
	e2 := New(&config.Config{Chassis: "ch", FIPEnabled: true, TableLogToPhy: 60}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	flows2 := []ofclient.FlowStat{
		detFlow(13, 7, "203.0.113.7", "", "bare"),
		detFlow(60, 7, "", "10.0.0.5", "bare"),
	}
	res2 := &scrapeResult{st: st, fipROK: true}
	e2.fipDetect(res2, flows2)
	if res2.fipROK {
		t.Fatal("a resolution colliding with the configured log-to-phy must be rejected")
	}

	// Sanity: non-reserved tables still resolve with the custom config.
	e3 := New(&config.Config{Chassis: "ch", FIPEnabled: true, TableLogToPhy: 60}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	flows3 := []ofclient.FlowStat{
		detFlow(65, 7, "203.0.113.7", "", "bare"),
		detFlow(63, 7, "", "10.0.0.5", "bare"),
	}
	res3 := &scrapeResult{st: st, fipROK: true}
	e3.fipDetect(res3, flows3)
	if !res3.fipROK || res3.fipDnatT != 65 || res3.fipSnatT != 63 {
		t.Fatalf("65/63 with log-to-phy=60 must resolve: rok=%v pair=(%d,%d)", res3.fipROK, res3.fipDnatT, res3.fipSnatT)
	}
}

func detFlow6(table uint8, meta uint64, dst, src, nat string) ofclient.FlowStat {
	m := ofclient.OXM{0x80000408: u64b(meta)}
	if dst != "" {
		m[0x80003610] = net.ParseIP(dst).To16()
	}
	if src != "" {
		m[0x80003410] = net.ParseIP(src).To16()
	}
	f := ofclient.FlowStat{TableID: table, Match: m}
	switch nat {
	case "", "none":
	case "bare":
		f.HasNAT = true
	case "src":
		f.HasNAT, f.NATSrc = true, true
	case "dst":
		f.HasNAT, f.NATDst = true, true
	default:
		panic("unknown nat spec " + nat)
	}
	return f
}

func TestFIPAutoDetectAndVanishIPv6(t *testing.T) {
	e := New(&config.Config{Chassis: "ch", FIPEnabled: true}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer e.Close()
	st := fipIPv6TestState()

	flows := []ofclient.FlowStat{
		detFlow6(13, 7, "2001:db8::7", "", "bare"),
		detFlow6(18, 7, "2001:db8::7", "", "dst"),
		detFlow6(49, 7, "", "fd00::5", "bare"),
		detFlow6(51, 7, "", "fd00::5", "src"),
	}
	dnat, snat, out := detectFIPTables(flows, st)
	if out != fipDetectOK || dnat != 13 || snat != 49 {
		t.Fatalf("detectFIPTables IPv6 = (%d, %d, %v), want (13, 49, OK)", dnat, snat, out)
	}

	res := &scrapeResult{st: st, fipROK: true}
	e.fipDetect(res, flows)
	if e.fip.detected == nil || (*e.fip.detected)[0] != 13 || (*e.fip.detected)[1] != 49 {
		t.Fatalf("fip.detected = %v, want [13 49]", e.fip.detected)
	}

	// Vanish: 3 scrapes with only commit-shaped IPv6 flows drop the cache.
	vanished := &scrapeResult{
		st: st, fipROK: true, fipDnatT: 13, fipSnatT: 49,
		fipDnat: []ofclient.FlowStat{detFlow6(13, 7, "2001:db8::7", "", "dst")},
		fipSnat: []ofclient.FlowStat{detFlow6(49, 7, "", "fd00::5", "src")},
	}
	for i := 0; i < 3; i++ {
		e.fipNoteMatched(vanished)
	}
	if e.fip.detected != nil {
		t.Fatal("IPv6 commit-shaped flows must not keep cached pair alive")
	}
}
