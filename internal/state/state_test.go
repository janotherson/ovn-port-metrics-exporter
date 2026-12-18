// SPDX-License-Identifier: Apache-2.0

package state

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/janotherson/ovn-port-metrics-exporter/internal/ovsdbclient"
)

// fakeOVSDB emulates a minimal OVSDB server: it answers every transact
// request with an empty-rows result per requested op. Dead sockets answer
// by closing the connection immediately. Optional fixtures extend it for
// specific tests: per-table rows, an injected OVSDB op error, and a
// get_schema version answer.
type fakeOVSDB struct {
	sock string
	ln   net.Listener

	// rows keyed by OVSDB table name; served to matching transact ops.
	rows map[string][]map[string]any
	// opErr, when set, is injected into every op result (client-side error).
	opErr string
	// schemaVersion is answered to get_schema requests ("" = empty schema).
	schemaVersion string
	// delay, when set, is slept before every response (slow-server cases:
	// scrape budget expiry mid-pipeline).
	delay time.Duration

	mu       sync.Mutex
	lastOps  []map[string]any // transact ops of the most recent request
	reqCount int64
}

func newFakeOVSDB(t *testing.T) *fakeOVSDB {
	t.Helper()
	// A short temp dir: macOS unix socket paths are capped at 104 bytes,
	// which t.TempDir() paths exceed for longer test names.
	dir, err := os.MkdirTemp("", "ovnsb")
	if err != nil {
		t.Fatalf("tempdir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "db.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	f := &fakeOVSDB{sock: sock, ln: ln}
	go f.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return f
}

// lastTransactOps returns the ops of the most recent transact request.
func (f *fakeOVSDB) lastTransactOps() []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]map[string]any, len(f.lastOps))
	copy(out, f.lastOps)
	return out
}

func (f *fakeOVSDB) reqs() int {
	return int(atomic.LoadInt64(&f.reqCount))
}

func (f *fakeOVSDB) endpoint() string { return "unix:" + f.sock }

func (f *fakeOVSDB) serve() {
	for {
		conn, err := f.ln.Accept()
		if err != nil {
			return
		}
		go f.handle(conn)
	}
}

func (f *fakeOVSDB) handle(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	dec := json.NewDecoder(bufio.NewReader(conn))
	for {
		var req struct {
			Method string `json:"method"`
			Params []any  `json:"params"`
			ID     int    `json:"id"`
		}
		if err := dec.Decode(&req); err != nil {
			return
		}
		if !f.respond(conn, req.Method, req.Params, req.ID) {
			return
		}
	}
}

func (f *fakeOVSDB) respond(conn net.Conn, method string, params []any, id int) bool {
	f.mu.Lock()
	delay := f.delay
	schemaVersion := f.schemaVersion
	rowsMap := f.rows
	opErr := f.opErr
	f.mu.Unlock()

	if delay > 0 {
		time.Sleep(delay)
	}
	respond := func(result any) bool {
		resp, _ := json.Marshal(map[string]any{"result": result, "error": "", "id": id})
		_, err := conn.Write(resp)
		return err == nil
	}
	if method == "get_schema" {
		schema := map[string]any{}
		if schemaVersion != "" {
			schema["version"] = schemaVersion
		}
		return respond(schema)
	}
	// Transact: one result per op, rows looked up by the op's table name.
	atomic.AddInt64(&f.reqCount, 1)
	f.mu.Lock()
	f.lastOps = nil
	for _, p := range params[1:] {
		if op, ok := p.(map[string]any); ok {
			f.lastOps = append(f.lastOps, op)
		}
	}
	rowsMap = f.rows
	opErr = f.opErr
	f.mu.Unlock()
	results := make([]map[string]any, len(params)-1)
	for i := range results {
		res := map[string]any{"rows": []any{}}
		if rowsMap != nil {
			if op, ok := params[1+i].(map[string]any); ok {
				if table, ok := op["table"].(string); ok {
					if rows := rowsMap[table]; len(rows) > 0 {
						res["rows"] = rows
					}
				}
			}
		}
		if opErr != "" {
			res["error"] = opErr
		}
		results[i] = res
	}
	return respond(results)
}

func deadSocket(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "ovndead")
	if err != nil {
		t.Fatalf("tempdir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "dead.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close() // drop without answering -> client-side error
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return "unix:" + sock
}

// countingDeadSocket is deadSocket that counts accepted connections: a
// failed load attempt against a dead endpoint dials twice (one reconnect
// retry inside Client.call), so tests assert deltas, not absolute counts.
func countingDeadSocket(t *testing.T) (endpoint string, accepts func() int) {
	t.Helper()
	dir, err := os.MkdirTemp("", "ovndead")
	if err != nil {
		t.Fatalf("tempdir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "dead.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var count int64
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			atomic.AddInt64(&count, 1)
			_ = conn.Close() // drop without answering -> client-side error
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return "unix:" + sock, func() int { return int(atomic.LoadInt64(&count)) }
}

// TestLoadSBContextBudgetExpiry pins the scrape-budget contract of the SB
// load path: a budget that expires while the SB select is in flight
// surfaces as a "scrape budget exceeded" error wrapping the ctx error, and
// it does so promptly (no riding out the full 30s select deadline). A
// pre-canceled context fails before any endpoint is dialed.
func TestLoadSBContextBudgetExpiry(t *testing.T) {
	f := newFakeOVSDB(t)
	f.delay = 500 * time.Millisecond

	// Mid-flight expiry: the deadline fires while the fake server sleeps.
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	l := NewLoader(0)
	defer l.Close()
	start := time.Now()
	_, err := l.LoadSBContext(ctx, []string{f.endpoint()}, nil)
	if err == nil {
		t.Fatal("expected budget-exceeded error from the delayed SB select")
	}
	if !strings.Contains(err.Error(), "scrape budget exceeded") ||
		!strings.Contains(err.Error(), "context deadline exceeded") {
		t.Fatalf("error %q should wrap the ctx error as budget exceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("budget expiry took %v; the select was not aborted", elapsed)
	}

	// Pre-canceled context: rejected before the endpoint is dialed.
	canceled, cancel2 := context.WithCancel(context.Background())
	cancel2()
	if _, err := LoadSBContext(canceled, []string{f.endpoint()}, nil); err == nil ||
		!strings.Contains(err.Error(), "scrape budget exceeded") {
		t.Fatalf("pre-canceled ctx: got %v, want budget-exceeded error", err)
	}
}

func TestParseEndpoints(t *testing.T) {
	cases := map[string][]string{
		"tcp:10.0.0.1:6641":                   {"tcp:10.0.0.1:6641"},
		"tcp:10.0.0.1:6641,tcp:10.0.0.2:6641": {"tcp:10.0.0.1:6641", "tcp:10.0.0.2:6641"},
		" ssl:host:6641 , ssl:host2:6641 ":    {"ssl:host:6641", "ssl:host2:6641"},
		"":                                    nil,
	}
	for in, want := range cases {
		got := ParseEndpoints(in)
		if len(got) != len(want) {
			t.Fatalf("ParseEndpoints(%q) = %v, want %v", in, got, want)
		}
		for i := range got {
			if got[i] != want[i] {
				t.Errorf("ParseEndpoints(%q)[%d] = %q, want %q", in, i, got[i], want[i])
			}
		}
	}
	if got := (&State{OvnRemote: "tcp:a:1,tcp:b:2"}).SBEndpoints(); len(got) != 2 {
		t.Errorf("SBEndpoints = %v, want 2 entries", got)
	}
}

func TestLoadSBFailover(t *testing.T) {
	good := newFakeOVSDB(t).endpoint()
	dead := deadSocket(t)

	// Dead endpoint first, good second: LoadSB must succeed via failover.
	st, err := LoadSB([]string{dead, good}, nil)
	if err != nil {
		t.Fatalf("failover load failed: %v", err)
	}
	if st == nil || st.Datapaths == nil {
		t.Fatal("empty state returned")
	}

	// All endpoints dead: error mentions every endpoint.
	if _, err := LoadSB([]string{dead, dead}, nil); err == nil {
		t.Fatal("expected error when all endpoints fail")
	}
}

// sbExtIDs builds an OVSDB map<string,string> value from key/value pairs.
func sbExtIDs(pairs ...string) []any {
	arr := []any{}
	for i := 0; i+1 < len(pairs); i += 2 {
		arr = append(arr, []any{pairs[i], pairs[i+1]})
	}
	return []any{"map", arr}
}

// TestLoadSBDatapathTypeFromExternalIDs pins the pre-26.03 SB contract:
// the request must not reference the Datapath_Binding "type" column (it
// exists only since SB schema 21.8.0 / OVN 26.03), and the datapath kind
// must be inferred from the external_ids logical-router/logical-switch
// markers northd has always written.
func TestLoadSBDatapathTypeFromExternalIDs(t *testing.T) {
	f := newFakeOVSDB(t)
	f.rows = map[string][]map[string]any{
		"Datapath_Binding": {
			{"_uuid": []any{"uuid", "dp-r"}, "tunnel_key": float64(5),
				"external_ids": sbExtIDs("logical-router", "lr-uuid-1", "name", "r1", "name2", "neutron-r1")},
			{"_uuid": []any{"uuid", "dp-s"}, "tunnel_key": float64(6),
				"external_ids": sbExtIDs("logical-switch", "ls-uuid-1", "name", "sw1", "name2", "neutron-sw1")},
			// No kind marker: type must resolve to empty, not a phantom.
			{"_uuid": []any{"uuid", "dp-x"}, "tunnel_key": float64(7),
				"external_ids": sbExtIDs("name", "mystery")},
		},
	}
	st, err := LoadSB([]string{f.endpoint()}, nil)
	if err != nil {
		t.Fatalf("load failed: %v", err)
	}
	if dp := st.Datapaths[5]; dp == nil || dp.Type != "logical-router" || dp.Name != "r1" || dp.Name2 != "neutron-r1" {
		t.Fatalf("router datapath = %+v, want type logical-router", dp)
	}
	if dp := st.Datapaths[6]; dp == nil || dp.Type != "logical-switch" {
		t.Fatalf("switch datapath = %+v, want type logical-switch", dp)
	}
	if dp := st.Datapaths[7]; dp == nil || dp.Type != "" {
		t.Fatalf("unmarked datapath = %+v, want empty type", dp)
	}

	// The wire contract: no "type" column in the datapath select.
	var dpCols []any
	for _, op := range f.lastTransactOps() {
		if table, _ := op["table"].(string); table == "Datapath_Binding" {
			if cols, ok := op["columns"].([]any); ok {
				dpCols = cols
			}
		}
	}
	if dpCols == nil {
		t.Fatal("no Datapath_Binding select observed")
	}
	for _, c := range dpCols {
		if s, _ := c.(string); s == "type" {
			t.Fatalf("Datapath_Binding select requested the 26.03-only column 'type': %v", dpCols)
		}
	}
}

// TestLoadSBErrorIncludesSchemaVersion: when the SB select fails, the error
// must carry the server's schema version so an unsupported OVN is visible
// in logs and scrape_errors_total without further digging.
func TestLoadSBErrorIncludesSchemaVersion(t *testing.T) {
	f := newFakeOVSDB(t)
	f.opErr = "no column ovn_fake_test_column in OVN_Southbound schema"
	f.schemaVersion = "20.33.0"
	_, err := LoadSB([]string{f.endpoint()}, nil)
	if err == nil {
		t.Fatal("expected error from failing SB select")
	}
	if !strings.Contains(err.Error(), "20.33.0") {
		t.Fatalf("error %q does not mention the SB schema version", err)
	}
}

func TestLoaderCache(t *testing.T) {
	good := newFakeOVSDB(t).endpoint()

	// Cache disabled: fresh load every time, no hits.
	l0 := NewLoader(0)
	defer l0.Close()
	if _, err := l0.LoadSB([]string{good}, nil); err != nil {
		t.Fatalf("load failed: %v", err)
	}
	if l0.SBHits() != 0 || l0.SBMisses() != 1 {
		t.Fatalf("disabled cache: hits=%d misses=%d, want 0/1", l0.SBHits(), l0.SBMisses())
	}

	// Cache enabled: first load is a miss, second within TTL is a hit.
	l := NewLoader(time.Minute)
	defer l.Close()
	if _, err := l.LoadSB([]string{good}, nil); err != nil {
		t.Fatalf("load failed: %v", err)
	}
	if l.SBHits() != 0 || l.SBMisses() != 1 {
		t.Fatalf("first load: hits=%d misses=%d, want 0/1", l.SBHits(), l.SBMisses())
	}
	st, err := l.LoadSB([]string{good}, nil)
	if err != nil {
		t.Fatalf("cached load failed: %v", err)
	}
	if l.SBHits() != 1 || l.SBMisses() != 1 {
		t.Fatalf("second load: hits=%d misses=%d, want 1/1", l.SBHits(), l.SBMisses())
	}

	// Endpoint disappears from the advertised list: stale snapshot must not
	// be served.
	if _, err := l.LoadSB([]string{deadSocket(t)}, nil); err == nil {
		t.Fatal("expected error when cached endpoint is no longer advertised")
	}
	_ = st
}

// TestLoaderStaleServeOnTotalFailure pins the total-failure contract at the
// tail of Loader.LoadSB: when every endpoint refresh fails but the cached
// snapshot belongs to an endpoint still in the advertised list, the STALE
// snapshot is served with a nil error (a cache hit), and sbAt is
// deliberately NOT refreshed — SBAge keeps growing, which is what makes
// stale enrichment visible via ovn_port_metrics_sb_age_seconds even while
// scrapes keep succeeding.
func TestLoaderStaleServeOnTotalFailure(t *testing.T) {
	f := newFakeOVSDB(t)
	l := NewLoader(20 * time.Millisecond) // short TTL so it expires fast
	defer l.Close()

	st, err := l.LoadSB([]string{f.endpoint()}, nil)
	if err != nil {
		t.Fatalf("first load: %v", err)
	}
	if l.SBMisses() != 1 {
		t.Fatalf("first load: misses = %d, want 1", l.SBMisses())
	}

	// Expire the TTL, then make the SB endpoint unreachable: closing the
	// loader kills its persistent clients (state.LoadSB uses them), and
	// closing the fake's listener makes the fresh dial fail.
	time.Sleep(30 * time.Millisecond)
	l.Close()
	_ = f.ln.Close()

	ageBefore := l.SBAge()
	t0 := time.Now()
	st2, err := l.LoadSB([]string{f.endpoint()}, nil)
	elapsed := time.Since(t0)
	if err != nil {
		t.Fatalf("stale serve on total refresh failure must return nil error, got %v", err)
	}
	if st2 != st {
		t.Fatal("stale serve must return the cached snapshot")
	}
	if l.SBHits() != 1 {
		t.Fatalf("stale serve must count as a cache hit, hits = %d", l.SBHits())
	}
	// The stale serve must not reset the load timestamp: the age after the
	// call is at least age before + the time the failed refresh took.
	if ageAfter := l.SBAge(); ageAfter < ageBefore+elapsed {
		t.Fatalf("SBAge was reset by the stale serve: before=%v after=%v elapsed=%v",
			ageBefore, ageAfter, elapsed)
	}
}

func TestLoaderFailover(t *testing.T) {
	dead := deadSocket(t)
	good := newFakeOVSDB(t).endpoint()

	// First call: dead endpoint tried first (it is first in the list and
	// last-good is empty), failover to good. Advertised order pins the
	// setup deterministically (random mode is covered by sborder_test.go).
	l := NewLoader(time.Minute)
	defer l.Close()
	l.EndpointOrder = EndpointOrderAdvertised
	st, err := l.LoadSB([]string{dead, good}, nil)
	if err != nil {
		t.Fatalf("failover load failed: %v", err)
	}

	// Second call within TTL: served from cache (winning endpoint still
	// advertised, even though a dead endpoint precedes it in the list).
	if st2, err := l.LoadSB([]string{dead, good}, nil); err != nil || st2 != st {
		t.Fatalf("expected cached snapshot after failover, got %v, %v", st2, err)
	}
	if l.SBHits() != 1 {
		t.Fatalf("hits = %d, want 1", l.SBHits())
	}
}

// TestLoaderEndpointCooldown pins the failure-cooldown contract: after a
// failed attempt the dead endpoint is not retried first on the next
// refresh (orderCandidates keeps it first otherwise, paying the full
// dial/deadline penalty every refresh); the last-good-first logic stays
// intact among healthy endpoints; the cooldown expires silently and the
// endpoint is attempted again; a failed attempt that is the only candidate
// still runs (all-cooling fallback).
func TestLoaderEndpointCooldown(t *testing.T) {
	dead, deadAccepts := countingDeadSocket(t)
	good := newFakeOVSDB(t).endpoint()

	l := NewLoader(20 * time.Millisecond) // short TTL so refreshes happen
	// Advertised order: the scenario depends on the dead endpoint being
	// tried first (random mode ordering is covered by sborder_test.go).
	l.EndpointOrder = EndpointOrderAdvertised
	defer l.Close()

	// First refresh: dead tried first (first in list, no last-good),
	// failover to good. The failed attempt puts dead on cooldown.
	if _, err := l.LoadSB([]string{dead, good}, nil); err != nil {
		t.Fatalf("first load: %v", err)
	}
	first := deadAccepts()
	if first == 0 {
		t.Fatal("dead endpoint was never attempted")
	}
	l.mu.Lock()
	if _, cooling := l.cool[dead]; !cooling {
		l.mu.Unlock()
		t.Fatal("failed endpoint was not put on cooldown")
	}
	l.mu.Unlock()

	// Second refresh (TTL expired): dead is cooling down, so it must not
	// be attempted at all — good (still advertised, healthy) serves.
	time.Sleep(30 * time.Millisecond)
	if _, err := l.LoadSB([]string{dead, good}, nil); err != nil {
		t.Fatalf("second load: %v", err)
	}
	if got := deadAccepts(); got != first {
		t.Fatalf("cooling endpoint was attempted again: %d accepts, want %d", got, first)
	}

	// Cooldown expiry (poked to the past; real expiry is silent the same
	// way): the dead endpoint is a candidate again. Loaded alone (the
	// healthy endpoint is not in the list), it must actually be attempted.
	l.mu.Lock()
	for ep := range l.cool {
		l.cool[ep] = time.Now().Add(-time.Second)
	}
	l.mu.Unlock()
	time.Sleep(30 * time.Millisecond) // re-expire the TTL
	before := deadAccepts()
	if _, err := l.LoadSB([]string{dead}, nil); err == nil {
		t.Fatal("expected error loading from the expired-cooldown dead endpoint")
	}
	if got := deadAccepts(); got <= before {
		t.Fatalf("expired cooldown did not re-admit the endpoint: %d accepts, want > %d", got, before)
	}

	// All-cooling fallback: the same single dead endpoint (no alternative)
	// must still be attempted while cooling, instead of failing by policy.
	l.mu.Lock()
	l.cool[dead] = time.Now().Add(time.Minute)
	l.mu.Unlock()
	time.Sleep(30 * time.Millisecond) // re-expire the TTL
	before = deadAccepts()
	if _, err := l.LoadSB([]string{dead}, nil); err == nil {
		t.Fatal("expected error loading from the single dead endpoint")
	}
	if got := deadAccepts(); got <= before {
		t.Fatal("all-cooling fallback did not attempt the only endpoint")
	}
}

// TestLoaderCooldownKeepsLastGoodFirst pins that the cooldown does not
// disturb the last-good-first order among healthy endpoints: the last
// good endpoint wins even when a failing endpoint earlier in the list has
// already served as last-good and is cooling.
func TestLoaderCooldownKeepsLastGoodFirst(t *testing.T) {
	flaky := newFakeOVSDB(t)
	good := newFakeOVSDB(t)

	l := NewLoader(0) // no cache: every LoadSB refreshes
	// Advertised order: the scenario depends on flaky (first in the list)
	// winning the first load (random mode ordering is covered by
	// sborder_test.go).
	l.EndpointOrder = EndpointOrderAdvertised
	defer l.Close()

	// flaky serves first, then starts failing every op (its persistent
	// connection stays up — the loader reuses it — but the select fails,
	// like an SB that answers with errors under load).
	_, err := l.LoadSB([]string{flaky.endpoint(), good.endpoint()}, nil)
	if err != nil {
		t.Fatalf("first load: %v", err)
	}
	if l.sbEndpoint != flaky.endpoint() {
		t.Fatalf("sbEndpoint = %q, want the first endpoint", l.sbEndpoint)
	}
	flaky.mu.Lock()
	flaky.opErr = "simulated SB failure"
	flaky.mu.Unlock()

	// Refresh: flaky is last-good AND now failing -> attempted once
	// (fails), put on cooldown, good wins. The next refresh skips the
	// cooling flaky entirely and serves from good directly.
	for i := 0; i < 2; i++ {
		if _, err := l.LoadSB([]string{flaky.endpoint(), good.endpoint()}, nil); err != nil {
			t.Fatalf("load %d: %v", i+2, err)
		}
		if l.sbEndpoint != good.endpoint() {
			t.Fatalf("load %d served from %q, want the healthy endpoint", i+2, l.sbEndpoint)
		}
	}
}

func TestLoadOVSReplacesMaps(t *testing.T) {
	st := &State{
		IfByOfPort: map[int64]string{999: "stale"},
		ChassisID:  "old",
	}
	// Failing OVS DB leaves state untouched (no partial writes).
	if err := st.LoadOVS(context.Background(), "br-int", filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("expected dial error for missing socket")
	}
	if st.ChassisID != "old" || st.IfByOfPort[999] != "stale" {
		t.Fatal("failed LoadOVS must not touch state")
	}
}

// TestCloneBeforeOVSWrite guards the Loader.LoadSB contract: a cached
// snapshot is shared between concurrent scrapes and must never be mutated.
// The scrape path clones the snapshot before MergeOVS fills the OVS part;
// run with -race to verify readers of the original never race the writer.
func TestCloneBeforeOVSWrite(t *testing.T) {
	st := &State{
		Datapaths:  map[uint64]*Datapath{7: {TunnelKey: 7, Type: "logical-switch"}},
		PortByKey:  map[DPPortKey]*Port{{DPKey: 7, PortKey: 1}: {LogicalPort: "vm1"}},
		IfByOfPort: map[int64]string{},
	}
	ovs := &State{ChassisID: "host-1", IfByOfPort: map[int64]string{5: "vm1"}}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	// concurrent reader of the shared snapshot (untracked; exits via stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
				_ = st.Chassis()
				_ = st.IfByOfPort
			}
		}
	}()
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 500; j++ {
				c := st.Clone()
				c.MergeOVS(ovs)
				_ = c.Chassis()
				_ = c.IfByOfPort[5]
			}
		}()
	}
	wg.Wait()
	close(stop)
}

// TestCoolEndpointAttribution pins which failures may put an endpoint on
// cooldown: real SB-stage failures must; ctx-caused failures (scrape budget
// exhausted, request aborted — the endpoint may be perfectly healthy) and
// non-SB-stage failures (an NB outage inside loadSB) must not.
func TestCoolEndpointAttribution(t *testing.T) {
	l := NewLoader(time.Minute)

	cool := func(ep string) bool {
		l.mu.Lock()
		defer l.mu.Unlock()
		_, ok := l.cool[ep]
		return ok
	}

	// Real SB-stage failure: cooled.
	l.coolEndpoint("tcp:sb-real:6641", &stageError{stage: "sb", err: errors.New("connection refused")})
	if !cool("tcp:sb-real:6641") {
		t.Fatal("SB-stage failure must cool the endpoint")
	}
	// Plain error (no stage wrapper, e.g. from other callers): cooled.
	l.coolEndpoint("tcp:sb-plain:6641", errors.New("dial tcp: i/o timeout"))
	if !cool("tcp:sb-plain:6641") {
		t.Fatal("untyped transport failure must cool the endpoint")
	}
	// NB-stage failure: the SB endpoint answered fine — must NOT cool.
	l.coolEndpoint("tcp:sb-nbdown:6641", &stageError{stage: "nb", err: errors.New("connection refused")})
	if cool("tcp:sb-nbdown:6641") {
		t.Fatal("NB-stage failure must not cool the SB endpoint")
	}
	// Ctx-caused failures (wrapped, as callContext/tryEndpoints produce
	// them): must NOT cool.
	l.coolEndpoint("tcp:sb-ctx1:6641", fmt.Errorf("scrape budget exceeded: %w", context.Canceled))
	l.coolEndpoint("tcp:sb-ctx2:6641", fmt.Errorf("tcp:sb-ctx2:6641: %w", context.DeadlineExceeded))
	for _, ep := range []string{"tcp:sb-ctx1:6641", "tcp:sb-ctx2:6641"} {
		if cool(ep) {
			t.Fatalf("ctx-caused failure must not cool %s", ep)
		}
	}
}

func TestLoaderFailoverOnHungPrimaryWithinBudget(t *testing.T) {
	hung := newFakeOVSDB(t)
	hung.delay = 2 * time.Second
	healthy := newFakeOVSDB(t)

	l := NewLoader(0)
	l.EndpointOrder = EndpointOrderAdvertised
	defer l.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	_, err := l.LoadSBContext(ctx, []string{hung.endpoint(), healthy.endpoint()}, nil)
	if err != nil {
		t.Fatalf("expected failover to healthy endpoint within budget, got: %v", err)
	}
	if got := l.SBEndpoint(); got != healthy.endpoint() {
		t.Fatalf("SBEndpoint = %q, want healthy %q", got, healthy.endpoint())
	}
	l.mu.Lock()
	_, cooled := l.cool[hung.endpoint()]
	l.mu.Unlock()
	if !cooled {
		t.Fatal("hung primary endpoint must be placed on cooldown after slice timeout")
	}
}

func TestLoaderStaleServeBackoff(t *testing.T) {
	f := newFakeOVSDB(t)
	l := NewLoader(150 * time.Millisecond)
	defer l.Close()

	st1, err := l.LoadSB([]string{f.endpoint()}, nil)
	if err != nil {
		t.Fatalf("initial load: %v", err)
	}
	time.Sleep(180 * time.Millisecond) // expire TTL

	// Trigger a total refresh failure -> serves stale and arms backoff (>=75ms).
	f.mu.Lock()
	f.opErr = "simulated outage"
	f.mu.Unlock()
	reqsBefore := f.reqs()
	st2, err := l.LoadSB([]string{f.endpoint()}, nil)
	if err != nil || st2 != st1 {
		t.Fatalf("first stale serve = %v, %v", st2, err)
	}
	reqsAfterFail := f.reqs()
	if reqsAfterFail <= reqsBefore {
		t.Fatalf("expected failed refresh attempt to hit server (%d -> %d)", reqsBefore, reqsAfterFail)
	}

	// Immediately calling LoadSB again must serve stale from backoff without
	// hitting the server again.
	st3, err := l.LoadSB([]string{f.endpoint()}, nil)
	if err != nil || st3 != st1 {
		t.Fatalf("backoff stale serve = %v, %v", st3, err)
	}
	if f.reqs() != reqsAfterFail {
		t.Fatalf("stale backoff did not suppress server hit: %d -> %d", reqsAfterFail, f.reqs())
	}
}

func TestRouterPortOptionsPeerAndIsLocalPortGuards(t *testing.T) {
	// 1. options:peer resolves vanilla-OVN join LSP -> LRP without NB or lrp- prefix.
	lsp := &Port{UUID: "u-lsp", LogicalPort: "sw-to-r1", Type: "patch", TunnelKey: 2, DPKey: 5,
		Options: map[string]string{"peer": "r1-to-sw"}}
	lrp := &Port{UUID: "u-lrp", LogicalPort: "r1-to-sw", Type: "patch", TunnelKey: 1, DPKey: 7}
	st := &State{
		Datapaths: map[uint64]*Datapath{
			5: {TunnelKey: 5, Type: "logical-switch", Name2: "net1"},
			7: {TunnelKey: 7, Type: "logical-router", Name2: "r1"},
		},
		PortByKey:  map[DPPortKey]*Port{{DPKey: 5, PortKey: 2}: lsp, {DPKey: 7, PortKey: 1}: lrp},
		PortByName: map[string]*Port{"sw-to-r1": lsp, "r1-to-sw": lrp},
	}
	_, _, dir, router, rPort, ok := st.RouterPort(5, 2)
	if !ok || dir != "ingress" || router != "r1" || rPort != "r1-to-sw" {
		t.Fatalf("RouterPort(options:peer) = ok=%v dir=%q router=%q port=%q", ok, dir, router, rPort)
	}

	// 2. IsLocalPort must not double-claim a port already bound to another chassis.
	st.ChassisID = "ch1"
	st.ChassisNameByUUID = map[string]string{"c1": "ch1", "c2": "ch2"}
	boundOther := &Port{Chassis: "c2", Options: map[string]string{"requested-chassis": "ch1"}}
	if st.IsLocalPort(boundOther) {
		t.Fatal("IsLocalPort must be false when Chassis points to another host")
	}
	unboundReq := &Port{Chassis: "", Options: map[string]string{"requested-chassis": "ch1"}}
	if !st.IsLocalPort(unboundReq) {
		t.Fatal("IsLocalPort must match requested-chassis when Chassis is empty")
	}

	// 3. buildSBState ignores empty Chassis _uuid so unbound ports cannot match.
	f := newFakeOVSDB(t)
	f.rows = map[string][]map[string]any{
		"Chassis": {
			{"name": "ch1"}, // missing _uuid
			{"_uuid": []any{"uuid", "c2"}, "name": "ch2"},
		},
	}
	sb, err := LoadSB([]string{f.endpoint()}, nil)
	if err != nil {
		t.Fatalf("LoadSB: %v", err)
	}
	sb.ChassisID = "ch1"
	if _, hasEmpty := sb.ChassisNameByUUID[""]; hasEmpty {
		t.Fatal("empty Chassis _uuid must not be indexed")
	}
	if sb.IsLocalPort(&Port{Chassis: ""}) {
		t.Fatal("unbound port matched chassis via empty _uuid")
	}
}

// TestLoaderPrunesRetiredEndpointClients pins the retired-endpoint pruning:
// after a successful refresh whose advertised list no longer contains an
// endpoint, that endpoint's persistent client (created by its failed load
// attempt) is closed and removed, and its cooldown entry is evicted —
// without touching the still-advertised endpoints. A failed refresh must
// NOT prune (conservative: the live endpoint list is unknown then).
func TestLoaderPrunesRetiredEndpointClients(t *testing.T) {
	dead, _ := countingDeadSocket(t)
	good := newFakeOVSDB(t).endpoint()

	l := NewLoader(0) // no cache: every LoadSB refreshes
	l.EndpointOrder = EndpointOrderAdvertised
	defer l.Close()

	// First refresh: dead tried first, fails (its persistent client is
	// created and put on cooldown), failover to good.
	if _, err := l.LoadSB([]string{dead, good}, nil); err != nil {
		t.Fatalf("first load: %v", err)
	}
	l.mu.Lock()
	deadCli := l.replicas[dead]
	goodCli := l.replicas[good]
	if deadCli == nil || goodCli == nil {
		l.mu.Unlock()
		t.Fatalf("missing persistent clients: dead=%v good=%v", deadCli, goodCli)
	}
	if _, cooling := l.cool[dead]; !cooling {
		l.mu.Unlock()
		t.Fatal("dead endpoint not on cooldown after failed attempt")
	}
	l.cool["tcp:ghost:6641"] = time.Now().Add(time.Minute)
	l.mu.Unlock()

	// Second refresh: dead is no longer advertised (dropped from
	// ovn-remote). The success path must prune it.
	if _, err := l.LoadSB([]string{good}, nil); err != nil {
		t.Fatalf("second load: %v", err)
	}
	l.mu.Lock()
	_, deadKept := l.replicas[dead]
	_, goodKept := l.replicas[good]
	_, deadCool := l.cool[dead]
	_, ghostCool := l.cool["tcp:ghost:6641"]
	l.mu.Unlock()
	if deadKept {
		t.Fatal("retired endpoint client was not pruned from l.replicas")
	}
	if !goodKept {
		t.Fatal("active endpoint client was pruned")
	}
	if deadCool {
		t.Fatal("retired endpoint cooldown entry was not evicted")
	}
	if ghostCool {
		t.Fatal("retired ghost cooldown entry was not evicted")
	}

	// The pruned client is actually closed (permanently failed), while the
	// still-advertised endpoint's client keeps working.
	if _, err := deadCli.SelectMultiContext(context.Background(), "OVN_Southbound", map[string]map[string]any{
		"ch": {"op": "select", "where": []any{}, "table": "Chassis", "columns": []string{"name"}},
	}); err == nil || !strings.Contains(err.Error(), "client closed") {
		t.Fatalf("pruned client error = %v, want client closed", err)
	}
	if _, err := goodCli.SelectMultiContext(context.Background(), "OVN_Southbound", map[string]map[string]any{
		"ch": {"op": "select", "where": []any{}, "table": "Chassis", "columns": []string{"name"}},
	}); err != nil {
		t.Fatalf("active client broken after pruning: %v", err)
	}

	// A total refresh failure serves stale and must not prune: re-add a
	// stale replica entry, fail the server, refresh against an advertised
	// list containing it — the entry must survive.
	l.mu.Lock()
	l.replicas[dead] = ovsdbclient.NewClient(dead)
	l.mu.Unlock()
	goodF := newFakeOVSDB(t)
	goodF.mu.Lock()
	goodF.opErr = "simulated outage"
	goodF.mu.Unlock()
	if _, err := l.LoadSB([]string{dead, goodF.endpoint()}, nil); err == nil {
		t.Fatal("expected total refresh failure")
	}
	l.mu.Lock()
	_, deadKept = l.replicas[dead]
	l.mu.Unlock()
	if !deadKept {
		t.Fatal("failed refresh pruned endpoints without knowing the live list")
	}
}

// TestLoaderHealthyReplicaOverridesStaleBackoff pins that an expired TTL
// during total-outage backoff (nextRetryAt in the future) checks the healthy
// monitor fast path BEFORE falling back to stale cache, so a recovered
// monitor takes effect immediately without waiting up to 5 minutes.
func TestLoaderHealthyReplicaOverridesStaleBackoff(t *testing.T) {
	shrinkDefaultLadder(t)

	f := newFakeMon(t)
	f.setRows("Datapath_Binding", []map[string]any{
		{"_uuid": []any{"uuid", "dp-1"}, "tunnel_key": float64(5), "external_ids": extMap("name", "r1", "logical-router", "")},
	})
	l := NewLoader(50 * time.Millisecond)
	l.MonitorEnabled = true
	defer l.Close()

	// Seed via select so replica starts, then wait until replica is healthy.
	stOld, err := l.LoadSB([]string{f.endpoint()}, nil)
	if err != nil {
		t.Fatalf("initial LoadSB: %v", err)
	}
	waitFor(t, "replica healthy", func() bool { return l.ReplicaHealthy() })

	// Update the replica with a new datapath and simulate an expired TTL +
	// active outage backoff window on the Loader.
	r := l.currentReplica()
	r.apply(ovsdbclient.MonitorChanges{
		"Datapath_Binding": {
			"dp-new": {"_uuid": []any{"uuid", "dp-new"}, "tunnel_key": float64(42), "external_ids": extMap("name", "r-new", "logical-router", "")},
		},
	}, true)
	l.mu.Lock()
	l.sb = stOld
	l.sbAt = time.Now().Add(-time.Hour)
	l.nextRetryAt = time.Now().Add(5 * time.Minute)
	l.refreshFails = 5
	l.mu.Unlock()

	stGot, err := l.LoadSB([]string{f.endpoint()}, nil)
	if err != nil {
		t.Fatalf("LoadSB during backoff with healthy replica: %v", err)
	}
	if stGot.Datapaths[42] == nil {
		t.Fatalf("expected fresh snapshot from recovered replica (dp 42), got %+v", stGot.Datapaths)
	}
	l.mu.Lock()
	cleared := l.nextRetryAt.IsZero() && l.refreshFails == 0
	l.mu.Unlock()
	if !cleared {
		t.Fatal("healthy replica override must clear nextRetryAt and refreshFails")
	}
}
