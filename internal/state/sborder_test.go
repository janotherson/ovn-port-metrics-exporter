// SPDX-License-Identifier: Apache-2.0

package state

import (
	"sync"
	"sync/atomic"
	"testing"
)

// WARNING (package-var stub footgun): stubRand and setRanks mutate
// package-level state (randUint64) and loader-internal state respectively.
// This package's tests must NOT use t.Parallel: a parallel test would race
// on randUint64 and observe another test's stubbed sequence. If parallelism
// is ever added here, these helpers need rework (e.g. dependency injection
// of the random source into Loader).

// stubRand replaces the package-level random source with a deterministic
// sequence and restores it on cleanup. Returns a pointer to the call
// counter for diagnostics.
func stubRand(t *testing.T, seq []uint64) *atomic.Int64 {
	t.Helper()
	var calls atomic.Int64
	orig := randUint64
	randUint64 = func() uint64 {
		i := int(calls.Add(1) - 1)
		return seq[i%len(seq)]
	}
	t.Cleanup(func() { randUint64 = orig })
	return &calls
}

// setRanks presets the loader's random endpoint ranks (tests pin the
// shuffled order explicitly instead of relying on the stubbed source).
// See the WARNING above: not safe under t.Parallel.
func setRanks(t *testing.T, l *Loader, ranks map[string]uint64) {
	t.Helper()
	l.mu.Lock()
	l.epRank = ranks
	l.mu.Unlock()
}

// TestLoaderInitialEndpointRandomized pins the sticky-random startup
// behavior: with no last-good endpoint yet, the first candidate is the
// rank-shuffled winner, and the shuffle actually varies (both endpoints
// get picked across loaders with different random sequences). With the
// real random source the choice is merely validated (no panic, a list
// member wins).
func TestLoaderInitialEndpointRandomized(t *testing.T) {
	a := newFakeOVSDB(t).endpoint()
	b := newFakeOVSDB(t).endpoint()

	// Sequence alternates which endpoint draws the better (lower) rank:
	// loader 1 ranks a=0,b=1 (winner a), loader 2 ranks a=1,b=0 (winner b).
	stubRand(t, []uint64{0, 1, 1, 0})
	winners := map[string]int{}
	for i := 0; i < 4; i++ {
		l := NewLoader(0)
		st, err := l.LoadSB([]string{a, b}, nil)
		if err != nil {
			t.Fatalf("load %d: %v", i+1, err)
		}
		_ = st
		winners[l.sbEndpoint]++
		l.Close()
	}
	if winners[a] == 0 || winners[b] == 0 {
		t.Fatalf("initial choice did not vary across loaders: %v (a=%q b=%q)", winners, a, b)
	}

	// Real random source: a valid list member is chosen, no panic.
	l := NewLoader(0)
	defer l.Close()
	if _, err := l.LoadSB([]string{a, b}, nil); err != nil {
		t.Fatalf("random-mode load failed: %v", err)
	}
	if l.sbEndpoint != a && l.sbEndpoint != b {
		t.Fatalf("sbEndpoint = %q, want one of the advertised endpoints", l.sbEndpoint)
	}
}

// TestLoaderShuffleStickyAfterFirstSuccess pins the stickiness contract:
// the rank-shuffled first winner becomes last-good and keeps winning; on
// its failure the next endpoint by rank takes over; after recovery the
// original winner wins again (last-good semantics on top of the shuffle).
func TestLoaderShuffleStickyAfterFirstSuccess(t *testing.T) {
	flaky := newFakeOVSDB(t)
	good := newFakeOVSDB(t)

	l := NewLoader(0) // no cache: every load refreshes
	defer l.Close()
	// Rank flaky first, good second.
	setRanks(t, l, map[string]uint64{flaky.endpoint(): 0, good.endpoint(): 1})

	if _, err := l.LoadSB([]string{flaky.endpoint(), good.endpoint()}, nil); err != nil {
		t.Fatalf("first load: %v", err)
	}
	if l.sbEndpoint != flaky.endpoint() {
		t.Fatalf("first winner = %q, want the rank-first endpoint %q", l.sbEndpoint, flaky.endpoint())
	}

	// flaky starts failing: failover to the rank-next endpoint.
	flaky.opErr = "simulated SB failure"
	if _, err := l.LoadSB([]string{flaky.endpoint(), good.endpoint()}, nil); err != nil {
		t.Fatalf("failover load: %v", err)
	}
	if l.sbEndpoint != good.endpoint() {
		t.Fatalf("failover winner = %q, want %q", l.sbEndpoint, good.endpoint())
	}

	// flaky recovers (clear the injected failure and its failure cooldown):
	// last-good is now good and it is healthy — it keeps winning (existing
	// last-good semantics); flaky is back in the rotation at rank-first of
	// the tail and takes over as soon as good fails.
	flaky.opErr = ""
	l.mu.Lock()
	delete(l.cool, flaky.endpoint())
	l.mu.Unlock()
	if _, err := l.LoadSB([]string{flaky.endpoint(), good.endpoint()}, nil); err != nil {
		t.Fatalf("recovery load: %v", err)
	}
	if l.sbEndpoint != good.endpoint() {
		t.Fatalf("recovery winner = %q, want the healthy last-good %q", l.sbEndpoint, good.endpoint())
	}

	// good fails: flaky (rank-first of the tail, its fixed rank) wins again.
	good.opErr = "simulated SB failure"
	if _, err := l.LoadSB([]string{flaky.endpoint(), good.endpoint()}, nil); err != nil {
		t.Fatalf("good-failure load: %v", err)
	}
	if l.sbEndpoint != flaky.endpoint() {
		t.Fatalf("winner after good failure = %q, want the rank-first %q", l.sbEndpoint, flaky.endpoint())
	}
}

// TestLoaderTailOrderStableAcrossLoads pins that the tail order among
// non-last-good endpoints is decided once per process (fixed ranks) and is
// identical on every load — including after a failover and recovery — not
// re-shuffled per load.
func TestLoaderTailOrderStableAcrossLoads(t *testing.T) {
	l := NewLoader(0)
	defer l.Close()
	// Ranks: b first, then c, then a. b and c are named fakes so the test
	// can inject (and later clear) failures on them.
	a := newFakeOVSDB(t).endpoint()
	bFailing := newFakeOVSDB(t)
	cHealthy := newFakeOVSDB(t)
	c := cHealthy.endpoint()
	b := bFailing.endpoint()
	setRanks(t, l, map[string]uint64{a: 2, b: 0, c: 1})

	got := l.orderCandidates([]string{a, b, c}, "")
	if want := []string{b, c, a}; !equalStrings(got, want) {
		t.Fatalf("no last-good order = %v, want %v", got, want)
	}
	if got2 := l.orderCandidates([]string{a, b, c}, ""); !equalStrings(got, got2) {
		t.Fatalf("tail order not stable across loads: %v vs %v", got, got2)
	}
	// Last-good promotion keeps the tail in rank order.
	if got := l.orderCandidates([]string{a, b, c}, b); !equalStrings(got, []string{b, c, a}) {
		t.Fatalf("last-good=%s order = %v, want [b c a]", b, got)
	}
	if got := l.orderCandidates([]string{a, b, c}, c); !equalStrings(got, []string{c, b, a}) {
		t.Fatalf("last-good=%s order = %v, want [c b a]", c, got)
	}

	// End-to-end: with the ranks above every healthy load wins b; after b
	// fails the rank-next c wins; after recovery b wins again — the same
	// fixed rank order (b,c,a tail) throughout, verified via orderCandidates
	// after each state change.
	if _, err := l.LoadSB([]string{a, b, c}, nil); err != nil {
		t.Fatalf("first load: %v", err)
	}
	if l.sbEndpoint != b {
		t.Fatalf("first winner = %q, want %q", l.sbEndpoint, b)
	}
	if got := l.orderCandidates([]string{a, b, c}, b); !equalStrings(got, []string{b, c, a}) {
		t.Fatalf("tail order after first win = %v, want [b c a]", got)
	}

	// b fails: c (rank next) wins; the tail among the others stays b,a.
	bFailing.opErr = "simulated SB failure"
	if _, err := l.LoadSB([]string{a, b, c}, nil); err != nil {
		t.Fatalf("failover load: %v", err)
	}
	if l.sbEndpoint != c {
		t.Fatalf("failover winner = %q, want %q", l.sbEndpoint, c)
	}
	if got := l.orderCandidates([]string{a, b, c}, c); !equalStrings(got, []string{c, b, a}) {
		t.Fatalf("tail order after failover = %v, want [c b a]", got)
	}

	// b recovers: last-good is now c and it is healthy — c keeps winning;
	// b is back at rank-first of the tail.
	bFailing.opErr = ""
	l.mu.Lock()
	delete(l.cool, b)
	l.mu.Unlock()
	if _, err := l.LoadSB([]string{a, b, c}, nil); err != nil {
		t.Fatalf("recovery load: %v", err)
	}
	if l.sbEndpoint != c {
		t.Fatalf("recovery winner = %q, want the healthy last-good %q", l.sbEndpoint, c)
	}
	if got := l.orderCandidates([]string{a, b, c}, c); !equalStrings(got, []string{c, b, a}) {
		t.Fatalf("tail order after recovery = %v, want [c b a]", got)
	}

	// c fails: b (rank-first of the fixed tail) wins again.
	cHealthy.opErr = "simulated SB failure"
	if _, err := l.LoadSB([]string{a, b, c}, nil); err != nil {
		t.Fatalf("c-failure load: %v", err)
	}
	if l.sbEndpoint != b {
		t.Fatalf("winner after c failure = %q, want the rank-first %q", l.sbEndpoint, b)
	}
}

// TestAdvertisedOrderEscapeHatch pins the escape hatch: with
// EndpointOrderAdvertised the candidate order is exactly the advertised
// order (pre-randomization behavior) — first = endpoints[0] on the initial
// choice, last-good still promoted first afterwards.
func TestAdvertisedOrderEscapeHatch(t *testing.T) {
	l := NewLoader(0)
	defer l.Close()
	l.EndpointOrder = EndpointOrderAdvertised

	if got := l.orderCandidates([]string{"x", "y", "z"}, ""); !equalStrings(got, []string{"x", "y", "z"}) {
		t.Fatalf("advertised order = %v, want [x y z]", got)
	}
	if got := l.orderCandidates([]string{"x", "y", "z"}, "y"); !equalStrings(got, []string{"y", "x", "z"}) {
		t.Fatalf("advertised order with last-good = %v, want [y x z]", got)
	}
	l.mu.Lock()
	if len(l.epRank) != 0 {
		t.Fatalf("advertised mode must not assign ranks, got %v", l.epRank)
	}
	l.mu.Unlock()

	// End-to-end: the first list entry is actually attempted first.
	dead, deadAccepts := countingDeadSocket(t)
	good := newFakeOVSDB(t).endpoint()
	if _, err := l.LoadSB([]string{dead, good}, nil); err != nil {
		t.Fatalf("load: %v", err)
	}
	if deadAccepts() == 0 {
		t.Fatal("advertised mode did not try the first list entry first")
	}
	if l.sbEndpoint != good {
		t.Fatalf("winner = %q, want the failover target %q", l.sbEndpoint, good)
	}
}

// TestLoaderLateEndpointGetsRank pins that an endpoint added to the
// advertised list mid-life is ranked lazily (randomly, no panic), joins the
// ordering, and keeps its rank stable on subsequent loads; already-ranked
// endpoints keep their relative order.
func TestLoaderLateEndpointGetsRank(t *testing.T) {
	a := newFakeOVSDB(t).endpoint()
	b := newFakeOVSDB(t).endpoint()
	c := newFakeOVSDB(t).endpoint()

	l := NewLoader(0)
	defer l.Close()
	setRanks(t, l, map[string]uint64{a: 0, b: 1})

	if got := l.orderCandidates([]string{a, b}, ""); !equalStrings(got, []string{a, b}) {
		t.Fatalf("preset ranks order = %v, want [a b]", got)
	}

	// c appears later: ranked lazily, all three present, a/b relative order
	// preserved, stable across calls.
	got1 := l.orderCandidates([]string{a, b, c}, "")
	got2 := l.orderCandidates([]string{a, b, c}, "")
	if len(got1) != 3 || got1[0] != a || got1[1] != b {
		t.Fatalf("late-endpoint order = %v, want a,b first in rank order", got1)
	}
	if got1[2] != c {
		t.Fatalf("late endpoint %s missing from %v", c, got1)
	}
	if !equalStrings(got1, got2) {
		t.Fatalf("late endpoint rank not stable: %v vs %v", got1, got2)
	}

	// End-to-end with the real random source: a load over the extended
	// list succeeds (the late endpoint participates in ordering).
	if _, err := l.LoadSB([]string{a, b, c}, nil); err != nil {
		t.Fatalf("load over extended list: %v", err)
	}
}

// TestConstantDrawTieBreakPinned pins the Fix-1 design decision: ranks are
// uniform uint64 with NO collision retry. When the stubbed source returns
// the same value for every endpoint (a forced collision), both endpoints
// hold equal ranks and the stable sort resolves the tie by the advertised
// relative order — deterministic, no panic, no infinite walk.
func TestConstantDrawTieBreakPinned(t *testing.T) {
	a := newFakeOVSDB(t).endpoint()
	b := newFakeOVSDB(t).endpoint()

	calls := stubRand(t, []uint64{42}) // same value on every draw

	l := NewLoader(0)
	defer l.Close()

	got := l.orderCandidates([]string{a, b}, "")
	if !equalStrings(got, []string{a, b}) {
		t.Fatalf("tie-break order = %v, want advertised order [a b]", got)
	}
	l.mu.Lock()
	if len(l.epRank) != 2 || l.epRank[a] != 42 || l.epRank[b] != 42 {
		t.Fatalf("epRank after constant draws = %v, want both 42", l.epRank)
	}
	l.mu.Unlock()
	if got2 := l.orderCandidates([]string{a, b}, ""); !equalStrings(got, got2) {
		t.Fatalf("tie-break not deterministic: %v vs %v", got, got2)
	}

	// End-to-end: equal ranks, load succeeds, first advertised wins.
	if _, err := l.LoadSB([]string{a, b}, nil); err != nil {
		t.Fatalf("load: %v", err)
	}
	if l.sbEndpoint != a {
		t.Fatalf("winner = %q, want advertised-first %q", l.sbEndpoint, a)
	}
	if n := calls.Load(); n != 2 {
		t.Fatalf("rank draws = %d, want exactly 2 (one per endpoint, no retry)", n)
	}
}

// TestLastGoodEndpointRemovedFromList pins the orphaned-last-good path:
// the previous winner disappears from the advertised list — the load
// succeeds via the remaining endpoints, the orphan is never prepended to
// the candidate order, and its stale epRank entry is evicted by
// pruneRetired (a re-advertised endpoint would draw a fresh rank).
func TestLastGoodEndpointRemovedFromList(t *testing.T) {
	a := newFakeOVSDB(t).endpoint()
	b := newFakeOVSDB(t).endpoint()

	l := NewLoader(0)
	defer l.Close()
	// Rank b first: initial winner is b.
	setRanks(t, l, map[string]uint64{a: 1, b: 0})

	if _, err := l.LoadSB([]string{a, b}, nil); err != nil {
		t.Fatalf("first load: %v", err)
	}
	if l.sbEndpoint != b {
		t.Fatalf("first winner = %q, want rank-first %q", l.sbEndpoint, b)
	}

	// b disappears from ovn-remote: load over [a] alone.
	st, err := l.LoadSB([]string{a}, nil)
	if err != nil {
		t.Fatalf("load after orphaning: %v", err)
	}
	if st == nil {
		t.Fatal("load after orphaning returned nil state")
	}
	if l.sbEndpoint != a {
		t.Fatalf("winner after orphaning = %q, want remaining endpoint %q", l.sbEndpoint, a)
	}
	// orderCandidates does not prepend the orphaned endpoint.
	if got := l.orderCandidates([]string{a}, b); !equalStrings(got, []string{a}) {
		t.Fatalf("order with orphaned last-good = %v, want [a]", got)
	}
	// The stale epRank entry for the retired SB endpoint was evicted by
	// pruneRetired (b is gone from the SB list and there are no NB
	// endpoints); b would draw a fresh rank if ever re-advertised.
	l.mu.Lock()
	_, bStillRanked := l.epRank[b]
	l.mu.Unlock()
	if bStillRanked {
		t.Fatal("stale epRank entry for removed endpoint was not evicted")
	}
}

// TestSingleEndpointNoReshuffle pins the single-endpoint degenerate case:
// exactly one rank draw for the only endpoint, ordering is [ep] on every
// call, and end-to-end behavior matches advertised mode (the single
// candidate is always tried first and wins).
func TestSingleEndpointNoReshuffle(t *testing.T) {
	ep := newFakeOVSDB(t).endpoint()

	calls := stubRand(t, []uint64{7})
	l := NewLoader(0)
	defer l.Close()

	got1 := l.orderCandidates([]string{ep}, "")
	if n := calls.Load(); n != 1 {
		t.Fatalf("rank draws after first call = %d, want exactly 1", n)
	}
	got2 := l.orderCandidates([]string{ep}, "")
	if !equalStrings(got1, []string{ep}) || !equalStrings(got2, []string{ep}) {
		t.Fatalf("single-endpoint order = %v / %v, want [ep] both times", got1, got2)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("rank draws after second call = %d, want still 1 (sticky ranks)", n)
	}

	// Advertised mode: identical order for the same list.
	adv := NewLoader(0)
	defer adv.Close()
	adv.EndpointOrder = EndpointOrderAdvertised
	if advGot := adv.orderCandidates([]string{ep}, ""); !equalStrings(advGot, []string{ep}) {
		t.Fatalf("advertised single-endpoint order = %v, want [ep]", advGot)
	}

	// End-to-end: zero-or-one-draw path loads fine.
	if _, err := l.LoadSB([]string{ep}, nil); err != nil {
		t.Fatalf("single-endpoint load: %v", err)
	}
	if l.sbEndpoint != ep {
		t.Fatalf("winner = %q, want %q", l.sbEndpoint, ep)
	}
}

// TestDuplicateEndpointString pins the CURRENT behavior for a duplicated
// endpoint in ovn-remote ("tcp:a:1,tcp:a:1"): the string appears twice in
// the candidate list (no dedup), the rank map keeps a single entry keyed by
// the string (no corruption), and the load succeeds without panic.
func TestDuplicateEndpointString(t *testing.T) {
	f := newFakeOVSDB(t)
	ep := f.endpoint()

	l := NewLoader(0)
	defer l.Close()

	got := l.orderCandidates([]string{ep, ep}, "")
	if !equalStrings(got, []string{ep, ep}) {
		t.Fatalf("duplicate-endpoint order = %v, want [ep ep] (no dedup)", got)
	}
	l.mu.Lock()
	if len(l.epRank) != 1 {
		t.Fatalf("epRank after duplicate list = %v, want exactly 1 entry", l.epRank)
	}
	l.mu.Unlock()

	st, err := l.LoadSB([]string{ep, ep}, nil)
	if err != nil {
		t.Fatalf("load with duplicate endpoints: %v", err)
	}
	if st == nil {
		t.Fatal("load with duplicate endpoints returned nil state")
	}
	if l.sbEndpoint != ep {
		t.Fatalf("winner = %q, want %q", l.sbEndpoint, ep)
	}
}

// TestNBRandomOrderE2E pins that NB endpoints are ordered by the same
// per-process random ranks: with the working NB endpoint ranked first, the
// dead NB endpoint is never even contacted (it would be first in advertised
// order); the load succeeds via the rank-first NB endpoint.
func TestNBRandomOrderE2E(t *testing.T) {
	sb := newFakeOVSDB(t)
	nbWorking := newFakeOVSDB(t)
	nbDead, deadAccepts := countingDeadSocket(t)

	l := NewLoader(0)
	defer l.Close()
	// Working NB endpoint ranks first, dead one second.
	setRanks(t, l, map[string]uint64{nbWorking.endpoint(): 0, nbDead: 1})

	st, err := l.LoadSB([]string{sb.endpoint()}, []string{nbDead, nbWorking.endpoint()})
	if err != nil {
		t.Fatalf("load with NB list: %v", err)
	}
	if st == nil {
		t.Fatal("load with NB list returned nil state")
	}
	if deadAccepts() != 0 {
		t.Fatalf("dead NB endpoint was contacted %d time(s); rank order not applied to NB list", deadAccepts())
	}
	l.mu.Lock()
	_, nbDeadRanked := l.epRank[nbDead]
	l.mu.Unlock()
	if !nbDeadRanked {
		t.Fatal("NB endpoint missing from epRank")
	}
}

// TestEndpointOrderZeroValueIsRandom pins that the zero value of
// EndpointOrder ("") behaves as random mode: ranks are assigned on first
// load and epRank is populated.
func TestEndpointOrderZeroValueIsRandom(t *testing.T) {
	a := newFakeOVSDB(t).endpoint()
	b := newFakeOVSDB(t).endpoint()

	l := NewLoader(0)
	defer l.Close()
	if l.EndpointOrder != "" {
		t.Fatalf("fresh loader EndpointOrder = %q, want zero value \"\"", l.EndpointOrder)
	}

	if _, err := l.LoadSB([]string{a, b}, nil); err != nil {
		t.Fatalf("load with zero-value EndpointOrder: %v", err)
	}
	l.mu.Lock()
	populated := len(l.epRank) == 2
	_, aRanked := l.epRank[a]
	_, bRanked := l.epRank[b]
	l.mu.Unlock()
	if !populated || !aRanked || !bRanked {
		t.Fatalf("epRank not populated after first load (zero-value order): %v", l.epRank)
	}
}

// TestDistributionSanity pins the uniform draw loosely: with the real
// random source, across many fresh loaders with two endpoints both
// endpoints must win a substantial share of initial choices (expected
// ~50/50; the 60/300 bound is far below chance and cannot flake).
func TestDistributionSanity(t *testing.T) {
	a := newFakeOVSDB(t).endpoint()
	b := newFakeOVSDB(t).endpoint()

	const total = 300
	winners := map[string]int{}
	for i := 0; i < total; i++ {
		l := NewLoader(0)
		if _, err := l.LoadSB([]string{a, b}, nil); err != nil {
			t.Fatalf("load %d: %v", i+1, err)
		}
		winners[l.sbEndpoint]++
		l.Close()
	}
	if winners[a] < 60 || winners[b] < 60 {
		t.Fatalf("distribution not sane over %d loaders: a=%d b=%d (want each >= 60)", total, winners[a], winners[b])
	}
}

// TestConcurrentFirstLoadRace pins race-freedom of the first load: two
// goroutines hit LoadSB and SBEndpoint concurrently on a fresh loader
// (lazy rank init, client map, last-good assignment under l.mu). Run with
// -race; kept in the default suite so CI exercises it every run.
func TestConcurrentFirstLoadRace(t *testing.T) {
	a := newFakeOVSDB(t).endpoint()
	b := newFakeOVSDB(t).endpoint()

	l := NewLoader(0)
	defer l.Close()

	var wg sync.WaitGroup
	loadErrs := make([]error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			_, loadErrs[i] = l.LoadSB([]string{a, b}, nil)
		}(i)
		go func() {
			defer wg.Done()
			_ = l.SBEndpoint()
		}()
	}
	wg.Wait()
	for i, err := range loadErrs {
		if err != nil {
			t.Fatalf("concurrent load %d: %v", i+1, err)
		}
	}
	if l.sbEndpoint != a && l.sbEndpoint != b {
		t.Fatalf("winner after concurrent loads = %q, want a list member", l.sbEndpoint)
	}
}

func equalStrings(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}
