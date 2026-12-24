// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/janotherson/ovn-port-metrics-exporter/internal/ovsdbclient"
)

// fakeMon is an OVSDB fake that serves monitor: initial dump from rows,
// echo probes, and scripted pushes of delta batches.
type fakeMon struct {
	sock string
	ln   net.Listener

	mu       sync.Mutex
	writeMu  sync.Mutex
	rows     map[string][]map[string]any
	conn     net.Conn
	hasMon   bool
	cond     *sync.Cond
	monitors int
	selects  int
	broken   bool // close the monitor connection on purpose
	// monTables records the tables of the most recent monitor request.
	monTables map[string]bool
	monMethod string
	monReqs   map[string]json.RawMessage
	monSince  []string
	// resumeDelta, when non-nil and the client supplies a non-zero since UUID,
	// makes monitor_cond_since reply with found=true and this delta instead of
	// resending the full initial dump.
	resumeDelta map[string]any
}

func newFakeMon(t *testing.T) *fakeMon {
	t.Helper()
	dir, err := os.MkdirTemp("", "ovnmon")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "db.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeMon{sock: sock, ln: ln, rows: map[string][]map[string]any{}}
	f.cond = sync.NewCond(&f.mu)
	go f.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return f
}

func (f *fakeMon) endpoint() string { return "unix:" + f.sock }

func (f *fakeMon) selectCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.selects
}

// monitoredTables returns the tables of the most recent monitor request
// (nil before the first subscribe).
func (f *fakeMon) monitoredTables() map[string]bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.monTables
}

func (f *fakeMon) setRows(table string, rows []map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rows[table] = rows
}

func (f *fakeMon) push(table string, byUUID map[string]any) {
	f.mu.Lock()
	for !f.hasMon {
		f.cond.Wait()
	}
	conn := f.conn
	f.mu.Unlock()
	if conn == nil {
		return
	}
	payload := map[string]any{table: byUUID}
	b, _ := json.Marshal(map[string]any{"method": "update", "params": []any{"s", payload}, "id": nil})
	f.writeMu.Lock()
	_, _ = conn.Write(b)
	f.writeMu.Unlock()
}

func (f *fakeMon) breakConn() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.broken = true
	if f.conn != nil {
		_ = f.conn.Close()
	}
}

func (f *fakeMon) unbreak() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.broken = false
}

func (f *fakeMon) serve() {
	for {
		conn, err := f.ln.Accept()
		if err != nil {
			return
		}
		go f.handle(conn)
	}
}

func (f *fakeMon) handle(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	// A deliberately broken fake refuses all further connections, so a
	// replica stuck in its backoff loop stays observably dead.
	f.mu.Lock()
	broken := f.broken
	f.mu.Unlock()
	if broken {
		return
	}
	dec := json.NewDecoder(conn)
	for {
		var req struct {
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
			ID     json.RawMessage   `json:"id"`
		}
		if err := dec.Decode(&req); err != nil {
			return
		}
		switch req.Method {
		case "echo":
			resp, _ := json.Marshal(map[string]any{"result": []any{}, "error": "", "id": req.ID})
			f.writeMu.Lock()
			_, _ = conn.Write(resp)
			f.writeMu.Unlock()
		case "monitor", "monitor_cond", "monitor_cond_since":
			var dupCol, dupTable string
			if len(req.Params) > 2 {
				var reqs map[string]json.RawMessage
				if err := json.Unmarshal(req.Params[2], &reqs); err == nil {
					for table, raw := range reqs {
						var entries []struct {
							Columns []string `json:"columns"`
						}
						if err := json.Unmarshal(raw, &entries); err != nil {
							var single struct {
								Columns []string `json:"columns"`
							}
							if err := json.Unmarshal(raw, &single); err == nil {
								entries = append(entries, single)
							}
						}
						seen := map[string]bool{}
						for _, e := range entries {
							for _, col := range e.Columns {
								if seen[col] {
									dupCol = col
									dupTable = table
									break
								}
								seen[col] = true
							}
							if dupCol != "" {
								break
							}
						}
						if dupCol != "" {
							break
						}
					}
				}
			}
			if dupCol != "" {
				errObj := map[string]any{
					"error":   "syntax error",
					"details": fmt.Sprintf("column %s mentioned more than once on %s", dupCol, dupTable),
				}
				resp, _ := json.Marshal(map[string]any{"result": nil, "error": errObj, "id": req.ID})
				f.writeMu.Lock()
				_, werr := conn.Write(resp)
				f.writeMu.Unlock()
				if werr != nil {
					return
				}
				continue
			}
			f.mu.Lock()
			f.monitors++
			f.conn = conn
			f.hasMon = true
			f.monMethod = req.Method
			// The client's monitor params are [database, id, requests(, last_txn_id)];
			// record the requested tables and raw per-table requests.
			if len(req.Params) > 2 {
				var reqs map[string]json.RawMessage
				if err := json.Unmarshal(req.Params[2], &reqs); err == nil {
					f.monTables = map[string]bool{}
					f.monReqs = reqs
					for table := range reqs {
						f.monTables[table] = true
					}
				}
			}
			var since string
			if req.Method == "monitor_cond_since" && len(req.Params) > 3 {
				_ = json.Unmarshal(req.Params[3], &since)
				f.monSince = append(f.monSince, since)
			}
			f.cond.Broadcast()
			var result any
			if req.Method == "monitor_cond_since" && since != "" && since != ovsdbclient.ZeroUUID && f.resumeDelta != nil {
				result = []any{true, "22222222-2222-2222-2222-222222222222", f.resumeDelta}
			} else {
				initial := map[string]any{}
				for table, rows := range f.rows {
					byUUID := map[string]any{}
					for _, row := range rows {
						if u, ok := rowUUID(row); ok {
							byUUID[u] = row
						}
					}
					initial[table] = byUUID
				}
				if req.Method == "monitor_cond_since" {
					result = []any{false, "11111111-1111-1111-1111-111111111111", initial}
				} else {
					result = initial
				}
			}
			f.mu.Unlock()
			resp, _ := json.Marshal(map[string]any{"result": result, "error": "", "id": req.ID})
			f.writeMu.Lock()
			_, werr := conn.Write(resp)
			f.writeMu.Unlock()
			if werr != nil {
				return
			}
		case "transact", "":
			// Select fallback path: one rows-result per op.
			var ops []struct {
				Table string `json:"table"`
			}
			for _, raw := range req.Params[1:] {
				var op struct {
					Table string `json:"table"`
				}
				if err := json.Unmarshal(raw, &op); err != nil {
					continue
				}
				ops = append(ops, op)
			}
			params := ops
			f.mu.Lock()
			f.selects++
			results := make([]any, len(params))
			for i, p := range params {
				rows := []any{}
				for _, r := range f.rows[p.Table] {
					rows = append(rows, r)
				}
				results[i] = map[string]any{"rows": rows, "error": ""}
			}
			f.mu.Unlock()
			resp, _ := json.Marshal(map[string]any{"result": results, "error": "", "id": req.ID})
			f.writeMu.Lock()
			_, _ = conn.Write(resp)
			f.writeMu.Unlock()
		}
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	// Generous enough for the initial full-jitter subscribe delay of the
	// replica run loop. Tests that wait on a replica must shrink the
	// ladder scale first (fastLadder/shrinkDefaultLadder): with the
	// production 1-minute wait scale this budget would not be enough.
	for i := 0; i < 500; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

// fastLadder shrinks the replica's ladder time unit so tests exercise the
// resubscribe schedule without sleeping for minutes: windows become
// 1ms, 3ms, 6ms … capped at 30ms.
func fastLadder(r *sbReplica) {
	r.ladderScale = time.Millisecond
}

// shrinkDefaultLadder shrinks the fleet-wide ladder default used by replicas
// the Loader creates (restore via t.Cleanup).
func shrinkDefaultLadder(t *testing.T) {
	t.Helper()
	old := defaultLadderScale
	defaultLadderScale = time.Millisecond
	t.Cleanup(func() { defaultLadderScale = old })
}

func TestReplicaInitialSnapshotAndDelta(t *testing.T) {
	f := newFakeMon(t)
	f.setRows("Datapath_Binding", []map[string]any{
		{"_uuid": []any{"uuid", "dp-1"}, "tunnel_key": float64(5), "external_ids": map[string]any{"name": "r1", "logical-router": ""}},
	})
	f.setRows("Port_Binding", []map[string]any{
		{"_uuid": []any{"uuid", "p-1"}, "tunnel_key": float64(2), "logical_port": "lrp-x", "datapath": []any{"uuid", "dp-1"}},
	})

	r := newSBReplica(f.endpoint(), true)
	fastLadder(r)
	defer r.Close()
	go r.run(nil)

	waitFor(t, "initial monitor", func() bool {
		_, ok := r.Snapshot()
		return ok
	})
	st, ok := r.Snapshot()
	if !ok || len(st.Datapaths) != 1 || len(st.PortByKey) != 1 {
		t.Fatalf("initial snapshot: %+v ok=%v", st, ok)
	}

	// Delta: a second port appears on the same datapath.
	f.push("Port_Binding", map[string]any{
		"p-2": map[string]any{"_uuid": []any{"uuid", "p-2"}, "tunnel_key": float64(3), "logical_port": "lrp-y", "datapath": []any{"uuid", "dp-1"}},
	})
	waitFor(t, "delta applied", func() bool {
		st, ok := r.Snapshot()
		return ok && len(st.PortByKey) == 2
	})

	// Delta: port deleted.
	f.push("Port_Binding", map[string]any{"p-1": nil})
	waitFor(t, "delete applied", func() bool {
		st, ok := r.Snapshot()
		return ok && len(st.PortByKey) == 1
	})
}

func TestReplicaFallsBackAfterConnectionLoss(t *testing.T) {
	f := newFakeMon(t)
	f.setRows("Chassis", []map[string]any{{"_uuid": []any{"uuid", "c-1"}, "name": "ch"}})

	r := newSBReplica(f.endpoint(), true)
	fastLadder(r)
	defer r.Close()
	go r.run(nil)

	waitFor(t, "initial monitor", func() bool {
		_, ok := r.Snapshot()
		return ok
	})

	f.breakConn()
	waitFor(t, "replica marked dead", func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return !r.alive
	})
	if _, ok := r.Snapshot(); ok {
		t.Fatal("snapshot must be unavailable after connection loss")
	}
}

func TestLoaderUsesReplica(t *testing.T) {
	f := newFakeMon(t)
	f.setRows("Datapath_Binding", []map[string]any{
		{"_uuid": []any{"uuid", "dp-1"}, "tunnel_key": float64(7), "external_ids": map[string]any{"name": "r1", "logical-router": ""}},
	})

	l := NewLoaderWithLogger(time.Second, nil)
	l.MonitorEnabled = true
	shrinkDefaultLadder(t)
	defer l.Close()

	// First call: no replica yet -> select path; also starts the replica
	// for the winning endpoint.
	st, err := l.LoadSB([]string{f.endpoint()}, nil)
	if err != nil {
		t.Fatalf("first load: %v", err)
	}
	if len(st.Datapaths) != 1 {
		t.Fatalf("first load datapaths: %+v", st.Datapaths)
	}
	l.ensureReplica(f.endpoint())

	waitFor(t, "replica snapshot", func() bool {
		r := l.currentReplica()
		if r == nil {
			return false
		}
		_, ok := r.Snapshot()
		return ok
	})

	hitsBefore := l.SBHits()
	st2, err := l.LoadSB([]string{f.endpoint()}, nil)
	if err != nil {
		t.Fatalf("second load: %v", err)
	}
	if len(st2.Datapaths) != 1 || st2.Datapaths[7].TunnelKey != 7 {
		t.Fatalf("replica snapshot datapaths: %+v", st2.Datapaths)
	}
	if l.SBHits() == hitsBefore {
		t.Fatal("second load did not count as a cache hit")
	}
}

// TestReplicaDeltaBeforeInitialNotSeeded is the regression test for the
// RFC 7047 §4.1.5 mix-up: an incremental delta arriving before the monitor
// method result (the initial dump) must NOT mark the replica seeded — it
// would otherwise serve a near-empty SB state.
func TestReplicaDeltaBeforeInitialNotSeeded(t *testing.T) {
	r := newSBReplica("unix:/nonexistent", true)
	r.setAlive()

	r.apply(ovsdbclient.MonitorChanges{
		"Port_Binding": {"p-9": map[string]any{"_uuid": []any{"uuid", "p-9"}, "tunnel_key": float64(9)}},
	}, false)
	r.mu.Lock()
	seeded := r.seeded
	r.mu.Unlock()
	if seeded {
		t.Fatal("incremental delta before the initial dump must not seed the replica")
	}
	if _, ok := r.Snapshot(); ok {
		t.Fatal("snapshot must be unavailable before the initial dump")
	}

	r.apply(ovsdbclient.MonitorChanges{
		"Port_Binding": {"p-1": map[string]any{"_uuid": []any{"uuid", "p-1"}, "tunnel_key": float64(1)}},
	}, true)
	st, ok := r.Snapshot()
	if !ok {
		t.Fatal("initial dump must seed the replica")
	}
	if len(st.PortByKey) != 1 {
		t.Fatalf("initial dump must replace (not merge) pre-seed deltas: %+v", st.PortByKey)
	}
}

// TestLoaderNoReplicaWithNBEndpoints pins the monitor gating in
// Loader.LoadSB: with NB endpoints configured the select path always runs
// (the NB router-port map is only built there), so no replica is started
// even when the monitor is enabled — it would otherwise hold a connection
// and a full dump nobody reads. ReplicaHealthy reports false ("monitor
// disabled or fell back"), which is the correct healthy-metric semantics.
func TestLoaderNoReplicaWithNBEndpoints(t *testing.T) {
	sb := newFakeOVSDB(t)
	nb := newFakeOVSDB(t)
	nb.rows = map[string][]map[string]any{
		"Logical_Switch_Port": {
			{"name": "lsp-1", "type": "router", "options": sbExtIDs("router-port", "lrp-1")},
		},
	}

	l := NewLoaderWithLogger(time.Minute, nil)
	l.MonitorEnabled = true
	shrinkDefaultLadder(t)
	defer l.Close()

	st, err := l.LoadSB([]string{sb.endpoint()}, []string{nb.endpoint()})
	if err != nil {
		t.Fatalf("load with NB endpoints: %v", err)
	}
	if st.lspRouterPort["lsp-1"] != "lrp-1" {
		t.Fatalf("NB router-port map not built: %+v", st.lspRouterPort)
	}
	if r := l.currentReplica(); r != nil {
		t.Fatal("no replica must be started when NB endpoints are configured")
	}
	if l.ReplicaHealthy() {
		t.Fatal("ReplicaHealthy must be false when NB endpoints are configured")
	}
}

// TestReplicaCloseDuringBackoffTerminates: Close() while the run loop
// sleeps in a long jittered ladder wait must end the goroutine promptly
// (the waits select on stopCh), not wait out the full window.
func TestReplicaCloseDuringBackoffTerminates(t *testing.T) {
	f := newFakeMon(t)
	r := newSBReplica(f.endpoint(), true)
	r.ladderScale = time.Hour
	go r.run(nil)

	// Give the run loop time to reach its first (up to 1h) wait.
	time.Sleep(100 * time.Millisecond)
	r.Close()
	select {
	case <-r.done:
	case <-time.After(2 * time.Second):
		t.Fatal("run goroutine did not exit after Close during a ladder wait")
	}
}

// rowUUID extracts the string uuid from an ovsdb uuid union value.
func rowUUID(row map[string]any) (string, bool) {
	v, ok := row["_uuid"].([]any)
	if !ok || len(v) != 2 {
		return "", false
	}
	s, ok := v[1].(string)
	return s, ok
}

// TestReplicaResubscribesAfterBackoff exercises the ladder resubscribe
// loop: after the monitor connection is dropped, the replica must
// subscribe again (after its jittered ladder wait) and serve a fresh
// snapshot.
func TestReplicaResubscribesAfterBackoff(t *testing.T) {
	f := newFakeMon(t)
	f.setRows("Datapath_Binding", []map[string]any{
		{"_uuid": []any{"uuid", "dp-1"}, "tunnel_key": float64(5), "external_ids": map[string]any{"name": "r1", "logical-router": ""}},
	})

	r := newSBReplica(f.endpoint(), true)
	fastLadder(r)
	defer r.Close()
	go r.run(nil)

	waitFor(t, "initial monitor", func() bool {
		_, ok := r.Snapshot()
		return ok
	})
	f.mu.Lock()
	first := f.monitors
	f.mu.Unlock()

	f.breakConn()
	// Let the fake accept connections again: the replica must resubscribe
	// (after its jittered backoff sleep) and pick up the new dump.
	f.mu.Lock()
	f.broken = false
	f.mu.Unlock()
	f.setRows("Datapath_Binding", []map[string]any{
		{"_uuid": []any{"uuid", "dp-2"}, "tunnel_key": float64(6), "external_ids": map[string]any{"name": "r2", "logical-router": ""}},
	})
	waitFor(t, "resubscribe with fresh dump", func() bool {
		st, ok := r.Snapshot()
		return ok && st.Datapaths[6] != nil
	})
	f.mu.Lock()
	if f.monitors <= first {
		t.Fatalf("monitor count did not grow after connection loss: %d -> %d", first, f.monitors)
	}
	f.mu.Unlock()
}

// TestLadderWindow pins the triangular-ladder schedule: consecutive failed
// subscribes wait 1, 3, 6, 10, 15, 21, 28 minutes, hitting the 30-minute
// ceiling on the 8th failure and staying there. The scale multiplies the
// whole sequence (tests shrink it to milliseconds).
func TestLadderWindow(t *testing.T) {
	want := []time.Duration{1, 3, 6, 10, 15, 21, 28, 30, 30, 30}
	for fails, w := range want {
		got := ladderWindow(fails, time.Minute)
		if got != w*time.Minute {
			t.Fatalf("ladderWindow(%d, 1m) = %v, want %v", fails, got, w*time.Minute)
		}
	}
	if got := ladderWindow(0, time.Millisecond); got != time.Millisecond {
		t.Fatalf("ladderWindow respects the scale: got %v", got)
	}
}

// TestFullJitterBounds pins the full-jitter contract: every delay is drawn
// from [0, d) and never negative.
func TestFullJitterBounds(t *testing.T) {
	d := 100 * time.Millisecond
	for i := 0; i < 1000; i++ {
		got := fullJitter(d)
		if got < 0 || got >= d {
			t.Fatalf("fullJitter(%v) = %v, want [0, %v)", d, got, d)
		}
	}
	if fullJitter(0) != 0 || fullJitter(-time.Second) != 0 {
		t.Fatal("fullJitter must return 0 for non-positive delays")
	}
}

// TestLoaderSBAgeAndReplicaHealth covers the new Loader accessors: SBAge is
// zero before the first load and positive afterwards; ReplicaHealthy is
// false while the monitor is disabled or unseeded, true once the replica
// serves, and false again after a connection loss.
func TestLoaderSBAgeAndReplicaHealth(t *testing.T) {
	f := newFakeMon(t)
	f.setRows("Chassis", []map[string]any{{"_uuid": []any{"uuid", "c-1"}, "name": "ch"}})

	l := NewLoaderWithLogger(time.Second, nil)
	l.MonitorEnabled = true
	shrinkDefaultLadder(t)
	defer l.Close()

	if l.ReplicaHealthy() {
		t.Fatal("replica must be unhealthy before the first load")
	}
	if age := l.SBAge(); age != 0 {
		t.Fatalf("SBAge before the first load = %v, want 0", age)
	}
	if _, err := l.LoadSB([]string{f.endpoint()}, nil); err != nil {
		t.Fatalf("load: %v", err)
	}
	if age := l.SBAge(); age <= 0 || age > time.Minute {
		t.Fatalf("SBAge after load = %v, want (0, 1m]", age)
	}
	waitFor(t, "healthy replica", func() bool { return l.ReplicaHealthy() })

	f.breakConn()
	waitFor(t, "replica marked unhealthy", func() bool { return !l.ReplicaHealthy() })
	if _, ok := l.currentReplica().Snapshot(); ok {
		t.Fatal("snapshot must be unavailable after connection loss")
	}

	// Monitor disabled: no replica is ever started, health stays false.
	f2 := newFakeMon(t)
	f2.setRows("Chassis", []map[string]any{{"_uuid": []any{"uuid", "c-1"}, "name": "ch"}})
	l2 := NewLoaderWithLogger(time.Second, nil)
	defer l2.Close()
	if _, err := l2.LoadSB([]string{f2.endpoint()}, nil); err != nil {
		t.Fatalf("load without monitor: %v", err)
	}
	if l2.ReplicaHealthy() {
		t.Fatal("ReplicaHealthy must be false when the monitor is disabled")
	}
}

// TestReplicaApplyNormalizesMonitorBatches pins the monitor→select row
// normalization: monitor batches key rows by UUID without a _uuid column,
// v1 modify notifications carry per-column old/new pairs, and deletes
// arrive as empty rows. buildSBStateWithCMS consumes select-format rows, so the
// replica must normalize before storing; otherwise the snapshot silently
// resolves zero ports while looking healthy.
func TestReplicaApplyNormalizesMonitorBatches(t *testing.T) {
	r := newSBReplica("tcp:test:6641", true)
	r.setAlive()

	// Initial dump: uuid-keyed rows, no _uuid column.
	r.apply(ovsdbclient.MonitorChanges{
		"Port_Binding": {
			"p1": {"tunnel_key": float64(5), "logical_port": "vm1", "chassis": []any{"uuid", "c1"}},
		},
	}, true)

	snap, ok := r.Snapshot()
	if !ok {
		t.Fatal("seeded replica must serve a snapshot")
	}
	p := snap.PortByUUID["p1"]
	if p == nil {
		t.Fatal("initial row lost: uuid key not normalized into _uuid")
	}

	// Modify batch: only the changed column, wrapped in old/new.
	r.apply(ovsdbclient.MonitorChanges{
		"Port_Binding": {
			"p1": {"chassis": map[string]any{"old": []any{"uuid", "c1"}, "new": []any{"uuid", "c2"}}},
		},
	}, false)

	snap, ok = r.Snapshot()
	if !ok {
		t.Fatal("replica must stay servable after modify")
	}
	p2 := snap.PortByUUID["p1"]
	if p2 == nil {
		t.Fatal("modified row lost from the snapshot")
	}
	if p2.Chassis != "c2" {
		t.Fatalf("chassis after modify: %q, want c2", p2.Chassis)
	}

	// Delete batch: empty row removes the stored row.
	r.apply(ovsdbclient.MonitorChanges{"Port_Binding": {"p1": {}}}, false)
	snap, _ = r.Snapshot()
	if snap != nil {
		if p := snap.PortByUUID["p1"]; p != nil {
			t.Fatal("deleted row survived in the snapshot")
		}
	}
}

func TestReplicaDoubleCloseSafe(t *testing.T) {
	r := newSBReplica("unix:/nonexistent", true)
	r.ladderScale = time.Hour
	go r.run(nil)
	time.Sleep(20 * time.Millisecond)
	r.Close()
	r.Close()
	select {
	case <-r.done:
	case <-time.After(time.Second):
		t.Fatal("replica run did not exit after double Close")
	}
}

func TestReplicaFiltersNonFIPLogicalFlows(t *testing.T) {
	r := newSBReplica("tcp:test:6641", true)
	r.setAlive()

	// Initial dump: 2 FIP rows + 5 unrelated noise LF rows.
	r.apply(ovsdbclient.MonitorChanges{
		"Datapath_Binding": {
			"dpr": {"tunnel_key": float64(7), "external_ids": extMap("logical-router", "lr-1", "name", "r1")},
		},
		lfTable: {
			"dnat": {"match": "ip && ip4.dst == 203.0.113.7", "actions": "ct_dnat(10.0.0.5);", "logical_datapath": []any{"uuid", "dpr"}},
			"snat": {"match": "ip && ip4.src == 10.0.0.5", "actions": "eth.src = fa:16:3e:00:00:01; ct_snat(203.0.113.7);", "logical_datapath": []any{"uuid", "dpr"}},
			"acl1": {"match": "ip4.dst == 10.0.0.0/24", "actions": "next;", "logical_datapath": []any{"uuid", "dpr"}},
			"acl2": {"match": "arp", "actions": "ct_lb;", "logical_datapath": []any{"uuid", "dpr"}},
			"lb1":  {"match": "ip4.dst == 203.0.113.7", "actions": "ct_dnat(10.0.0.5,10.0.0.6);", "logical_datapath": []any{"uuid", "dpr"}},
			"hp1":  {"match": "ip4.dst == 10.0.0.5", "actions": "ct_dnat;", "logical_datapath": []any{"uuid", "dpr"}},
			"sub1": {"match": "ip4.src == 10.0.0.0/24", "actions": "ct_snat(203.0.113.1);", "logical_datapath": []any{"uuid", "dpr"}},
		},
	}, true)

	snap, ok := r.Snapshot()
	if !ok || len(snap.FIPs) != 1 {
		t.Fatalf("initial snapshot FIPs = %+v (ok=%v), want 1", snap, ok)
	}
	r.mu.Lock()
	lfStored := len(r.rows[lfTable])
	r.mu.Unlock()
	if lfStored != 2 {
		t.Fatalf("stored LF rows = %d, want 2 (noise filtered)", lfStored)
	}

	// Unrelated non-FIP LF delta must neither store rows nor invalidate r.built.
	r.apply(ovsdbclient.MonitorChanges{
		lfTable: {
			"noise-new": {"match": "ip4.dst == 192.0.2.1", "actions": "drop;", "logical_datapath": []any{"uuid", "dpr"}},
		},
	}, false)
	snap2, ok := r.Snapshot()
	if !ok || snap2 != snap {
		t.Fatalf("unrelated LF delta invalidated cached snapshot pointer (%p vs %p)", snap2, snap)
	}

	// Modify existing FIP row into a non-FIP row: removes it and invalidates snapshot.
	r.apply(ovsdbclient.MonitorChanges{
		lfTable: {
			"dnat": {"new": map[string]any{"match": "ip4.dst == 203.0.113.7", "actions": "drop;", "logical_datapath": []any{"uuid", "dpr"}}},
		},
	}, false)
	snap3, ok := r.Snapshot()
	if !ok || len(snap3.FIPs) != 0 {
		t.Fatalf("after removing FIP dnat row: FIPs = %+v (ok=%v), want 0", snap3.FIPs, ok)
	}
	r.mu.Lock()
	lfStoredAfter := len(r.rows[lfTable])
	r.mu.Unlock()
	if lfStoredAfter != 1 {
		t.Fatalf("stored LF rows after modify-to-non-FIP = %d, want 1", lfStoredAfter)
	}
}

func TestReplicaSnapshotUnlockedConcurrentApply(t *testing.T) {
	r := newSBReplica("tcp:test:6641", true)
	r.setAlive()
	r.apply(ovsdbclient.MonitorChanges{
		"Datapath_Binding": {
			"dpr": {"tunnel_key": float64(7), "external_ids": extMap("logical-router", "lr-1", "name", "r1")},
		},
		"Port_Binding": {
			"p1": {"tunnel_key": float64(2), "logical_port": "vm1", "datapath": []any{"uuid", "dpr"}},
		},
	}, true)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			_, _ = r.Snapshot()
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			lp := "vm1"
			if i == 99 {
				lp = "vm-final"
			}
			r.apply(ovsdbclient.MonitorChanges{
				"Port_Binding": {
					"p1": {"logical_port": map[string]any{"old": "vm1", "new": lp}},
				},
			}, false)
		}
	}()
	wg.Wait()

	snap, ok := r.Snapshot()
	if !ok {
		t.Fatal("final snapshot not healthy")
	}
	if p := snap.PortByUUID["p1"]; p == nil || p.LogicalPort != "vm-final" {
		t.Fatalf("final port = %+v, want LogicalPort=vm-final", p)
	}
}

// TestReplicaSnapshotFalseOnMidBuildReset pins the Snapshot gen check: a
// replica reset (Close/setAlive) while a build is in flight must report the
// snapshot unavailable — returning the stale state as ok would let a
// concurrent scrape publish the OLD endpoint's data under the current one.
func TestReplicaSnapshotFalseOnMidBuildReset(t *testing.T) {
	f := newFakeMon(t)
	f.setRows("Datapath_Binding", []map[string]any{
		{"_uuid": []any{"uuid", "dp-1"}, "tunnel_key": float64(5), "external_ids": extMap("name", "r1", "logical-router", "")},
	})
	r := newSBReplica(f.endpoint(), true)
	fastLadder(r)
	defer r.Close()
	go r.run(nil)

	waitFor(t, "initial monitor", func() bool {
		_, ok := r.Snapshot()
		return ok
	})
	// Force the next Snapshot onto the build path (drop the cached state).
	r.mu.Lock()
	r.built = nil
	r.mu.Unlock()

	// Close the replica inside Snapshot's unlocked build window: the
	// re-lock gen check must then fail and the snapshot be reported
	// unavailable.
	prevHook := buildHook
	buildHook = func(rr *sbReplica) {
		if rr == r {
			r.Close()
		}
	}
	defer func() { buildHook = prevHook }()

	st, ok := r.Snapshot()
	if ok {
		t.Fatalf("Snapshot after mid-build reset must be unavailable, got ok=true state=%+v", st)
	}
}

func TestReplicaInitialApplyAfterCloseDoesNotResurrect(t *testing.T) {
	r := newSBReplica("tcp:test:6641", true)
	r.setAlive()
	r.Close()

	// An initial batch arriving past Close must not mark the closed replica
	// seeded or repopulate r.rows.
	r.apply(ovsdbclient.MonitorChanges{
		"Datapath_Binding": {
			"dpr": {"tunnel_key": float64(7), "external_ids": extMap("logical-router", "lr-1", "name", "r1")},
		},
	}, true)
	r.mu.Lock()
	seeded := r.seeded
	rowsLen := len(r.rows)
	r.mu.Unlock()
	if seeded || rowsLen != 0 {
		t.Fatalf("closed replica resurrected on initial apply: seeded=%v rows=%d", seeded, rowsLen)
	}
	if _, ok := r.Snapshot(); ok {
		t.Fatal("Snapshot must remain false after Close + late initial apply")
	}
}

func TestReplicaApplyUpdate2AndUpdate3Envelopes(t *testing.T) {
	r := newSBReplica("tcp:test:6641", true)
	r.setAlive()

	// Initial dump using update2/3 "initial" envelope.
	r.apply(ovsdbclient.MonitorChanges{
		"Datapath_Binding": {
			"dpr": {"initial": map[string]any{"tunnel_key": float64(7), "external_ids": extMap("logical-router", "lr-1", "name", "r1")}},
		},
		"Port_Binding": {
			"p1": {"initial": map[string]any{"tunnel_key": float64(2), "logical_port": "vm1", "datapath": []any{"uuid", "dpr"}, "chassis": []any{"uuid", "c1"}}},
		},
		lfTable: {
			"fip-1": {"initial": map[string]any{"match": "ip && ip4.dst == 203.0.113.7", "actions": "ct_dnat(10.0.0.5);", "logical_datapath": []any{"uuid", "dpr"}}},
		},
	}, true)

	snap, ok := r.Snapshot()
	if !ok || snap.PortByUUID["p1"] == nil || snap.PortByUUID["p1"].LogicalPort != "vm1" || snap.PortByUUID["p1"].Chassis != "c1" {
		t.Fatalf("update2 initial snapshot = %+v (ok=%v)", snap, ok)
	}

	// Incremental "insert" + "modify" (partial: chassis migrates c1 -> c2 via
	// OVSDB symmetric difference [c1, c2]; logical_port must survive).
	r.apply(ovsdbclient.MonitorChanges{
		"Port_Binding": {
			"p1": {"modify": map[string]any{"chassis": []any{"set", []any{[]any{"uuid", "c1"}, []any{"uuid", "c2"}}}}},
			"p2": {"insert": map[string]any{"tunnel_key": float64(3), "logical_port": "vm2", "datapath": []any{"uuid", "dpr"}}},
		},
	}, false)

	snap, ok = r.Snapshot()
	if !ok || snap.PortByUUID["p1"] == nil || snap.PortByUUID["p1"].Chassis != "c2" || snap.PortByUUID["p1"].LogicalPort != "vm1" {
		t.Fatalf("update2 modify corrupted row: %+v", snap.PortByUUID["p1"])
	}
	if snap.PortByUUID["p2"] == nil || snap.PortByUUID["p2"].LogicalPort != "vm2" {
		t.Fatalf("update2 insert missed p2: %+v", snap.PortByUUID)
	}

	// Incremental "modify" turning LF row non-FIP and "delete": null on Port_Binding.
	r.apply(ovsdbclient.MonitorChanges{
		"Port_Binding": {
			"p2": {"delete": nil},
		},
		lfTable: {
			"fip-1": {"modify": map[string]any{"actions": "drop;"}},
		},
	}, false)

	snap, ok = r.Snapshot()
	if !ok {
		t.Fatal("snapshot unavailable after update2 delete/modify")
	}
	if snap.PortByUUID["p2"] != nil {
		t.Fatalf("update2 delete left p2 in snapshot: %+v", snap.PortByUUID["p2"])
	}
	if len(snap.FIPs) != 0 {
		t.Fatalf("update2 LF modify-to-non-FIP left FIPs: %+v", snap.FIPs)
	}
}

func TestReplicaMonitorCondSinceResumesWithDelta(t *testing.T) {
	f := newFakeMon(t)
	f.setRows("Datapath_Binding", []map[string]any{
		{"_uuid": []any{"uuid", "dp-1"}, "tunnel_key": float64(7), "external_ids": extMap("logical-router", "lr-1", "name", "r1")},
	})
	// On reconnect with non-zero since UUID, server answers found=true with
	// only an incremental insert of dp-2 (must retain dp-1 without full dump).
	f.resumeDelta = map[string]any{
		"Datapath_Binding": map[string]any{
			"dp-2": map[string]any{
				"insert": map[string]any{
					"tunnel_key":   float64(8),
					"external_ids": extMap("logical-switch", "ls-1", "name", "sw1"),
				},
			},
		},
	}

	r := newSBReplica(f.endpoint(), false)
	fastLadder(r)
	defer r.Close()
	go r.run(nil)

	waitFor(t, "initial seed", func() bool {
		st, ok := r.Snapshot()
		return ok && st.Datapaths[7] != nil
	})

	// Drop the connection (without setting f.broken) so the replica reconnects
	// to the same server and resumes from lastTxnID=1111...
	f.mu.Lock()
	conn := f.conn
	f.mu.Unlock()
	_ = conn.Close()

	waitFor(t, "resumed delta applied", func() bool {
		st, ok := r.Snapshot()
		return ok && st.Datapaths[7] != nil && st.Datapaths[8] != nil
	})

	f.mu.Lock()
	since := append([]string(nil), f.monSince...)
	f.mu.Unlock()
	if len(since) < 2 || since[0] != ovsdbclient.ZeroUUID || since[1] != "11111111-1111-1111-1111-111111111111" {
		t.Fatalf("monSince = %v, want [%s, 1111...]", since, ovsdbclient.ZeroUUID)
	}
}

func TestLoaderMonitorOnlyZeroSelectsOnStartAndReconnect(t *testing.T) {
	shrinkDefaultLadder(t)
	f := newFakeMon(t)
	f.setRows("Datapath_Binding", []map[string]any{
		{"_uuid": []any{"uuid", "dp-1"}, "tunnel_key": float64(7), "external_ids": extMap("logical-router", "lr-1", "name", "r1")},
	})

	l := NewLoaderWithLogger(5*time.Millisecond, nil)
	l.MonitorEnabled = true
	l.SelectFallback = false
	defer l.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// Cold start: replica starts directly and WaitSeeded returns the initial
	// dump without issuing any SelectMulti (transact).
	st, err := l.LoadSBContext(ctx, []string{f.endpoint()}, nil)
	if err != nil {
		t.Fatalf("cold-start LoadSBContext: %v", err)
	}
	if st.Datapaths[7] == nil {
		t.Fatalf("expected dp 7 in cold-start snapshot, got %+v", st.Datapaths)
	}
	if got := f.selectCount(); got != 0 {
		t.Fatalf("selectCount after cold start = %d, want 0", got)
	}

	// Simulate relay outage (TTL expires while replica is disconnected):
	// Loader must serve the stale cached snapshot with ZERO selects.
	f.breakConn()
	waitFor(t, "replica unhealthy after drop", func() bool { return !l.ReplicaHealthy() })
	time.Sleep(20 * time.Millisecond) // well past SBTTL=5ms

	st2, err := l.LoadSBContext(ctx, []string{f.endpoint()}, nil)
	if err != nil {
		t.Fatalf("LoadSBContext during outage: %v", err)
	}
	if st2.Datapaths[7] == nil {
		t.Fatalf("expected stale dp 7 during outage, got %+v", st2.Datapaths)
	}
	if got := f.selectCount(); got != 0 {
		t.Fatalf("selectCount during outage = %d, want 0", got)
	}

	// Restore relay and verify replica reconnects and serves updates.
	f.unbreak()
	waitFor(t, "replica healthy after unbreak", func() bool { return l.ReplicaHealthy() })
	if got := f.selectCount(); got != 0 {
		t.Fatalf("selectCount after recovery = %d, want 0", got)
	}
}

func TestReplicaFailoverAcrossEndpoints(t *testing.T) {
	shrinkDefaultLadder(t)
	dead := newFakeMon(t)
	dead.breakConn()

	healthy := newFakeMon(t)
	healthy.setRows("Datapath_Binding", []map[string]any{
		{"_uuid": []any{"uuid", "dp-2"}, "tunnel_key": float64(42), "external_ids": extMap("logical-switch", "ls-2", "name", "sw42")},
	})

	l := NewLoaderWithLogger(time.Second, nil)
	l.MonitorEnabled = true
	l.SelectFallback = false
	l.EndpointOrder = EndpointOrderAdvertised
	defer l.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// ep1 (dead) fails before seeding; sbReplica rotates immediately to ep2
	// (healthy) and seeds with zero SelectMulti queries.
	st, err := l.LoadSBContext(ctx, []string{dead.endpoint(), healthy.endpoint()}, nil)
	if err != nil {
		t.Fatalf("LoadSBContext failover: %v", err)
	}
	if st.Datapaths[42] == nil {
		t.Fatalf("expected dp 42 from healthy failover endpoint, got %+v", st.Datapaths)
	}
	if got := l.SBEndpoint(); got != healthy.endpoint() {
		t.Fatalf("SBEndpoint = %q, want %q", got, healthy.endpoint())
	}
	if dead.selectCount() != 0 || healthy.selectCount() != 0 {
		t.Fatalf("select counts = (%d, %d), want (0, 0)", dead.selectCount(), healthy.selectCount())
	}
}

func TestReplicaUpdate2ModifyDiffSemantics(t *testing.T) {
	r := newSBReplica("tcp:127.0.0.1:6642", true)
	r.setAlive()
	defer r.Close()

	r.applyCond(ovsdbclient.MonitorChanges{
		"Chassis": {
			"c1": {"initial": map[string]any{
				"name":   "hv-1",
				"encaps": []any{"set", []any{[]any{"uuid", "e0"}, []any{"uuid", "e1"}}},
			}},
		},
		"Encap": {
			"e0": {"initial": map[string]any{"ip": "192.0.2.10"}},
			"e1": {"initial": map[string]any{"ip": "192.0.2.11"}},
			"e2": {"initial": map[string]any{"ip": "192.0.2.12"}},
		},
		"Datapath_Binding": {
			"dpr": {"initial": map[string]any{
				"tunnel_key":   float64(7),
				"external_ids": extMap("logical-router", "lr-1", "name", "r-old", "dropme", "bye"),
			}},
		},
		"Port_Binding": {
			"p1": {"initial": map[string]any{
				"tunnel_key":   float64(2),
				"logical_port": "vm1",
				"datapath":     []any{"uuid", "dpr"},
				"chassis":      []any{"set", []any{}},
				"external_ids": extMap("neutron:cidrs", "10.0.0.5/24", "oldk", "oldv"),
				"options":      extMap("requested-chassis", "hv-1", "stale-opt", "x"),
				"mac":          []any{"set", []any{"fa:16:3e:00:00:01 10.0.0.5", "fa:16:3e:00:00:01 10.0.0.6"}},
			}},
		},
		lfTable: {
			"fip-dnat": {"initial": map[string]any{
				"match":            "ip4.dst == 203.0.113.7",
				"actions":          "ct_dnat(10.0.0.5);",
				"logical_datapath": []any{"uuid", "dpr"},
			}},
			"fip-snat": {"initial": map[string]any{
				"match":            "ip4.src == 10.0.0.5",
				"actions":          "ct_snat(203.0.113.7);",
				"logical_datapath": []any{"uuid", "dpr"},
			}},
		},
	}, true, "11111111-1111-1111-1111-111111111111")

	// 1. Bind p1 to c1 ([] -> c1), update/add/delete map keys, swap encaps/mac sets.
	r.applyCond(ovsdbclient.MonitorChanges{
		"Datapath_Binding": {
			"dpr": {"modify": map[string]any{
				"external_ids": extMap("name", "r-new", "k2", "v2", "dropme", "bye"),
			}},
		},
		"Chassis": {
			"c1": {"modify": map[string]any{
				"encaps": []any{"set", []any{[]any{"uuid", "e1"}, []any{"uuid", "e2"}}},
			}},
		},
		"Port_Binding": {
			"p1": {"modify": map[string]any{
				"chassis":      []any{"uuid", "c1"},
				"external_ids": extMap("neutron:port_fip", "203.0.113.7", "oldk", "oldv"),
				"options":      extMap("peer", "lrp-1", "stale-opt", "x"),
				"mac":          []any{"set", []any{"fa:16:3e:00:00:01 10.0.0.6", "fa:16:3e:00:00:01 10.0.0.7"}},
			}},
		},
	}, false, "22222222-2222-2222-2222-222222222222")

	snap, ok := r.Snapshot()
	if !ok {
		t.Fatal("snapshot unavailable after modify diff batch 1")
	}
	dp := snap.Datapaths[7]
	if dp == nil || dp.Type != "logical-router" || dp.Name != "r-new" {
		t.Fatalf("datapath corrupted after external_ids diff: %+v", dp)
	}
	p := snap.PortByUUID["p1"]
	if p == nil || p.Chassis != "c1" {
		t.Fatalf("port chassis bind failed: %+v", p)
	}
	if p.ExternalIDs["neutron:cidrs"] != "10.0.0.5/24" || p.ExternalIDs["neutron:port_fip"] != "203.0.113.7" || p.ExternalIDs["oldk"] != "" {
		t.Fatalf("Port_Binding.external_ids diff = %+v", p.ExternalIDs)
	}
	if p.Options["requested-chassis"] != "hv-1" || p.Options["peer"] != "lrp-1" || p.Options["stale-opt"] != "" {
		t.Fatalf("Port_Binding.options diff = %+v", p.Options)
	}
	wantAddrs := []string{"10.0.0.5", "10.0.0.7"}
	if len(p.Addresses) != len(wantAddrs) || p.Addresses[0] != wantAddrs[0] || p.Addresses[1] != wantAddrs[1] {
		t.Fatalf("Port_Binding.mac diff Addresses = %v, want %v", p.Addresses, wantAddrs)
	}
	if snap.ChassisByEncapIP["192.0.2.10"] != "hv-1" || snap.ChassisByEncapIP["192.0.2.12"] != "hv-1" || snap.ChassisByEncapIP["192.0.2.11"] != "" {
		t.Fatalf("Chassis.encaps diff ChassisByEncapIP = %+v", snap.ChassisByEncapIP)
	}
	if len(snap.FIPs) != 1 {
		t.Fatalf("expected 1 FIP before unbind, got %+v", snap.FIPs)
	}

	// 2. Live migration c1 -> c2 ([c1, c2]) followed by unbind (c2), plus LF logical_datapath unbind.
	r.applyCond(ovsdbclient.MonitorChanges{
		"Port_Binding": {
			"p1": {"modify": map[string]any{"chassis": []any{"set", []any{[]any{"uuid", "c1"}, []any{"uuid", "c2"}}}}},
		},
	}, false, "33333333-3333-3333-3333-333333333333")
	snap, ok = r.Snapshot()
	if !ok || snap.PortByUUID["p1"].Chassis != "c2" {
		t.Fatalf("chassis migration c1->c2 got %q, want c2", snap.PortByUUID["p1"].Chassis)
	}

	r.applyCond(ovsdbclient.MonitorChanges{
		"Port_Binding": {
			"p1": {"modify": map[string]any{"chassis": []any{"uuid", "c2"}}},
		},
		lfTable: {
			"fip-dnat": {"modify": map[string]any{"logical_datapath": []any{"uuid", "dpr"}}},
		},
	}, false, "44444444-4444-4444-4444-444444444444")
	snap, ok = r.Snapshot()
	if !ok || snap.PortByUUID["p1"].Chassis != "" {
		t.Fatalf("chassis unbind got %q, want empty", snap.PortByUUID["p1"].Chassis)
	}
	if len(snap.FIPs) != 0 {
		t.Fatalf("expected 0 FIPs after logical_datapath unbind diff, got %+v", snap.FIPs)
	}
}

func TestReplicaSetEndpointsSwitchesImmediately(t *testing.T) {
	ep1 := newFakeMon(t)
	ep1.setRows("Datapath_Binding", []map[string]any{
		{"_uuid": []any{"uuid", "dp-1"}, "tunnel_key": float64(1), "external_ids": extMap("logical-switch", "ls-1", "name", "sw1")},
	})
	ep2 := newFakeMon(t)
	ep2.setRows("Datapath_Binding", []map[string]any{
		{"_uuid": []any{"uuid", "dp-2"}, "tunnel_key": float64(2), "external_ids": extMap("logical-switch", "ls-2", "name", "sw2")},
	})

	r := newSBReplicaEndpoints([]string{ep1.endpoint(), ep2.endpoint()}, false, false, true)
	// Intentionally huge ladderScale: any backoff sleep would time out waitFor (<2s).
	r.ladderScale = 10 * time.Second
	defer r.Close()
	go r.run(nil)

	waitFor(t, "initial seed on ep1", func() bool {
		st, ok := r.Snapshot()
		return ok && st.Datapaths[1] != nil
	})

	// Drop ep1 from advertised endpoints: replica must switch to ep2 immediately.
	r.setEndpoints([]string{ep2.endpoint()})

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if r.Endpoint() == ep2.endpoint() {
			if st, ok := r.Snapshot(); ok && st.Datapaths[2] != nil {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("setEndpoints did not switch and seed on ep2 in time (ep=%q healthy=%v)", r.Endpoint(), r.healthy())
}

func TestReplicaInitialClearsStaleLastTxnIDOnFallback(t *testing.T) {
	r := newSBReplica("tcp:127.0.0.1:6642", false)
	r.setAlive()
	defer r.Close()

	// Seed via monitor_cond_since with a txn ID.
	r.applyCond(ovsdbclient.MonitorChanges{
		"Datapath_Binding": {
			"dp-1": {"initial": map[string]any{"tunnel_key": float64(1), "external_ids": extMap("logical-switch", "ls-1", "name", "sw1")}},
		},
	}, true, "11111111-1111-1111-1111-111111111111")

	r.mu.Lock()
	if r.lastTxnID == "" {
		r.mu.Unlock()
		t.Fatal("expected lastTxnID to be recorded after monitor_cond_since seed")
	}
	r.mu.Unlock()

	// Fallback initial dump from monitor_cond / v1 monitor arrives with empty txnID.
	r.applyCond(ovsdbclient.MonitorChanges{
		"Datapath_Binding": {
			"dp-2": {"new": map[string]any{"tunnel_key": float64(2), "external_ids": extMap("logical-switch", "ls-2", "name", "sw2")}},
		},
	}, true, "")

	r.mu.Lock()
	gotTxn := r.lastTxnID
	r.mu.Unlock()
	if gotTxn != "" {
		t.Fatalf("lastTxnID after fallback initial dump = %q, want empty", gotTxn)
	}
}

func TestLoaderCacheFreshRespectsNBEndpoints(t *testing.T) {
	l := NewLoaderWithLogger(5*time.Millisecond, nil)
	l.MonitorEnabled = true
	l.SelectFallback = false
	defer l.Close()

	sbEp := "unix:/tmp/sb.sock"
	l.mu.Lock()
	l.sb = &State{}
	l.sbEndpoint = sbEp
	l.sbAt = time.Now().Add(-time.Hour) // TTL expired
	l.mu.Unlock()

	if !l.CacheFresh([]string{sbEp}, nil) {
		t.Fatal("CacheFresh(sb, nil) = false, want true in monitor-only mode")
	}
	if l.CacheFresh([]string{sbEp}, []string{"unix:/tmp/nb.sock"}) {
		t.Fatal("CacheFresh(sb, nb) = true after TTL expiry, want false when NB forces selects")
	}
}

func TestSBMonitorRequestsNoV1Fallback(t *testing.T) {
	reqsFIP := sbMonitorRequests(true, false, false)
	if len(reqsFIP[lfTable]) != 1 || !reqsFIP[lfTable][0].NoV1Fallback {
		t.Fatalf("sbMonitorRequests(true, false, false)[%s] = %+v, want NoV1Fallback=true", lfTable, reqsFIP[lfTable])
	}

	reqsOmit := sbMonitorRequests(false, true, false)
	if len(reqsOmit["Port_Binding"]) != 1 || !reqsOmit["Port_Binding"][0].NoV1Fallback {
		t.Fatalf("sbMonitorRequests(false, true, false)[Port_Binding] = %+v, want NoV1Fallback=true", reqsOmit["Port_Binding"])
	}

	reqsMAC := sbMonitorRequests(false, false, true)
	if len(reqsMAC["Port_Binding"]) != 1 || !slices.Contains(reqsMAC["Port_Binding"][0].Columns, "mac") {
		t.Fatalf("sbMonitorRequests(false, false, true)[Port_Binding] = %+v, want mac column included", reqsMAC["Port_Binding"])
	}
	if reqsMAC["Port_Binding"][0].NoV1Fallback {
		t.Fatalf("sbMonitorRequests(false, false, true)[Port_Binding] unexpectedly set NoV1Fallback=true")
	}

	reqsPlain := sbMonitorRequests(false, false, false)
	for table, list := range reqsPlain {
		for _, entry := range list {
			if entry.NoV1Fallback {
				t.Fatalf("sbMonitorRequests(false, false, false)[%s] unexpectedly set NoV1Fallback=true", table)
			}
		}
	}
}

func TestReplicaRawLFRowsSmokeCheck(t *testing.T) {
	r := newSBReplica("tcp:127.0.0.1:6642", true)
	r.setAlive()
	defer r.Close()

	// 1. Initial dump with 1 logical router and 2 default non-FIP LF rows:
	// Phase 1 drops non-FIP rows from r.rows[Logical_Flow], but RawLFRows keeps
	// the pre-filter count (2).
	r.applyCond(ovsdbclient.MonitorChanges{
		"Datapath_Binding": {
			"dpr": {"initial": map[string]any{"tunnel_key": float64(7), "external_ids": extMap("logical-router", "lr-1", "name", "r1")}},
		},
		lfTable: {
			"def-dnat": {"initial": map[string]any{"match": "1", "actions": "next;", "logical_datapath": []any{"uuid", "dpr"}}},
			"def-snat": {"initial": map[string]any{"match": "1", "actions": "next;", "logical_datapath": []any{"uuid", "dpr"}}},
		},
	}, true, "11111111-1111-1111-1111-111111111111")

	snap1, ok := r.Snapshot()
	if !ok {
		t.Fatal("Snapshot after initial dump returned false")
	}
	if snap1.RawLFRows != 2 || len(snap1.FIPs) != 0 {
		t.Fatalf("initial snapshot RawLFRows=%d FIPs=%d, want 2 and 0", snap1.RawLFRows, len(snap1.FIPs))
	}
	r.mu.Lock()
	storedLF := len(r.rows[lfTable])
	r.mu.Unlock()
	if storedLF != 0 {
		t.Fatalf("stored candidate LF rows = %d, want 0", storedLF)
	}

	// 2. Delete both non-FIP rows: 2 -> 0 transition must invalidate r.built
	// so the zero-row smoke-check sees RawLFRows == 0 immediately.
	r.applyCond(ovsdbclient.MonitorChanges{
		lfTable: {
			"def-dnat": {"delete": nil},
			"def-snat": {"delete": nil},
		},
	}, false, "22222222-2222-2222-2222-222222222222")

	snap2, ok := r.Snapshot()
	if !ok || snap2 == snap1 {
		t.Fatalf("2 -> 0 LF transition did not invalidate cached snapshot (%p vs %p, ok=%v)", snap2, snap1, ok)
	}
	if snap2.RawLFRows != 0 {
		t.Fatalf("after deleting all LF rows RawLFRows = %d, want 0", snap2.RawLFRows)
	}

	// 3. Insert 1 non-FIP LF row: 0 -> 1 transition must invalidate r.built.
	r.applyCond(ovsdbclient.MonitorChanges{
		lfTable: {
			"def-dnat": {"insert": map[string]any{"match": "1", "actions": "next;", "logical_datapath": []any{"uuid", "dpr"}}},
		},
	}, false, "33333333-3333-3333-3333-333333333333")

	snap3, ok := r.Snapshot()
	if !ok || snap3 == snap2 {
		t.Fatalf("0 -> 1 LF transition did not invalidate cached snapshot (%p vs %p, ok=%v)", snap3, snap2, ok)
	}
	if snap3.RawLFRows != 1 {
		t.Fatalf("after inserting 1 LF row RawLFRows = %d, want 1", snap3.RawLFRows)
	}

	// 4. Reconnect resume via monitor_cond_since found=true with empty delta
	// preserves lfRawUUIDs across setAliveLocked -> RawLFRows stays 1.
	r.mu.Lock()
	r.alive = false
	r.seeded = false
	r.seededCh = make(chan struct{})
	r.built = nil
	r.mu.Unlock()
	r.setAlive()
	r.applyCond(ovsdbclient.MonitorChanges{}, false, "44444444-4444-4444-4444-444444444444")

	snap4, ok := r.Snapshot()
	if !ok || snap4.RawLFRows != 1 {
		t.Fatalf("after monitor_cond_since resume ok=%v RawLFRows=%d, want true and 1", ok, snap4.RawLFRows)
	}
}

func assertStatesEquivalent(t *testing.T, got, want *State) {
	t.Helper()
	if got.SkippedRows != want.SkippedRows {
		t.Fatalf("SkippedRows = %d, want %d", got.SkippedRows, want.SkippedRows)
	}
	if got.RawLFRows != want.RawLFRows {
		t.Fatalf("RawLFRows = %d, want %d", got.RawLFRows, want.RawLFRows)
	}
	if !reflect.DeepEqual(got.Datapaths, want.Datapaths) {
		t.Fatalf("Datapaths mismatch:\ngot:  %+v\nwant: %+v", got.Datapaths, want.Datapaths)
	}
	if !reflect.DeepEqual(got.PortByUUID, want.PortByUUID) {
		t.Fatalf("PortByUUID mismatch:\ngot:  %+v\nwant: %+v", got.PortByUUID, want.PortByUUID)
	}
	if !reflect.DeepEqual(got.PortByKey, want.PortByKey) {
		t.Fatalf("PortByKey mismatch:\ngot:  %+v\nwant: %+v", got.PortByKey, want.PortByKey)
	}
	if !reflect.DeepEqual(got.PortByName, want.PortByName) {
		t.Fatalf("PortByName mismatch:\ngot:  %+v\nwant: %+v", got.PortByName, want.PortByName)
	}
	if !reflect.DeepEqual(got.ChassisNameByUUID, want.ChassisNameByUUID) {
		t.Fatalf("ChassisNameByUUID mismatch:\ngot:  %+v\nwant: %+v", got.ChassisNameByUUID, want.ChassisNameByUUID)
	}
	if !reflect.DeepEqual(got.ChassisByEncapIP, want.ChassisByEncapIP) {
		t.Fatalf("ChassisByEncapIP mismatch:\ngot:  %+v\nwant: %+v", got.ChassisByEncapIP, want.ChassisByEncapIP)
	}
	if !reflect.DeepEqual(got.FIPs, want.FIPs) {
		t.Fatalf("FIPs mismatch:\ngot:  %+v\nwant: %+v", got.FIPs, want.FIPs)
	}
	if !reflect.DeepEqual(got.PortsByIP, want.PortsByIP) {
		t.Fatalf("PortsByIP mismatch:\ngot:  %+v\nwant: %+v", got.PortsByIP, want.PortsByIP)
	}
}

func snapshotFromRawRows(t *testing.T, r *sbReplica) *State {
	t.Helper()
	r.mu.Lock()
	res := make(map[string][]ovsdbclient.Row, len(r.rows))
	for table, rows := range r.rows {
		out := make([]ovsdbclient.Row, 0, len(rows))
		for _, row := range rows {
			out = append(out, row)
		}
		res[table] = out
	}
	rawLF := len(r.lfRawUUIDs)
	cms := r.cms
	r.mu.Unlock()
	st, err := buildSBStateWithCMS(res, cms)
	if err != nil {
		t.Fatalf("buildSBStateWithCMS: %v", err)
	}
	st.RawLFRows = rawLF
	return st
}

func TestSBReplicaParsedCacheEquivalence(t *testing.T) {
	r := newSBReplica("tcp:127.0.0.1:6642", true)
	r.setAlive()
	defer r.Close()

	// Initial dump with valid rows, skipped rows (bad tunnel_key), and FIP + default LF rows.
	r.applyCond(ovsdbclient.MonitorChanges{
		"Chassis": {
			"ch1": {"initial": map[string]any{"name": "node-1", "encaps": []any{"uuid", "en1"}}},
		},
		"Encap": {
			"en1": {"initial": map[string]any{"ip": "10.10.0.1"}},
		},
		"Datapath_Binding": {
			"dpr":    {"initial": map[string]any{"tunnel_key": float64(1), "external_ids": extMap("logical-router", "lr-1", "name", "r1")}},
			"dps":    {"initial": map[string]any{"tunnel_key": float64(2), "external_ids": extMap("logical-switch", "ls-1", "name", "s1")}},
			"dp-bad": {"initial": map[string]any{"tunnel_key": float64(0), "external_ids": extMap("logical-switch", "bad", "name", "bad")}},
		},
		"Port_Binding": {
			"pb1": {"initial": map[string]any{
				"tunnel_key": float64(10), "logical_port": "vm1", "type": "",
				"datapath": []any{"uuid", "dps"}, "chassis": []any{"uuid", "ch1"},
				"mac": setVal("fa:16:3e:00:00:01 10.0.0.10"), "external_ids": extMap("k", "v1"), "options": extMap(),
			}},
			"pb-bad": {"initial": map[string]any{
				"tunnel_key": float64(0), "logical_port": "bad-port", "type": "",
				"datapath": []any{"uuid", "dps"},
			}},
		},
		lfTable: {
			"lf-dnat": {"initial": map[string]any{"logical_datapath": []any{"uuid", "dpr"}, "match": `ip4.dst == 203.0.113.10`, "actions": `ct_dnat(10.0.0.10);`}},
			"lf-snat": {"initial": map[string]any{"logical_datapath": []any{"uuid", "dpr"}, "match": `ip4.src == 10.0.0.10`, "actions": `ct_snat(203.0.113.10);`}},
			"lf-def":  {"initial": map[string]any{"logical_datapath": []any{"uuid", "dpr"}, "match": `1`, "actions": `next;`}},
		},
	}, true, "11111111-1111-1111-1111-111111111111")

	got, ok := r.Snapshot()
	if !ok {
		t.Fatal("initial Snapshot failed")
	}
	assertStatesEquivalent(t, got, snapshotFromRawRows(t, r))

	// Modify via update2 diff (external_ids + mac + encap IP) and insert pb2.
	r.applyCond(ovsdbclient.MonitorChanges{
		"Encap": {
			"en1": {"modify": map[string]any{"ip": "10.10.0.9"}},
		},
		"Port_Binding": {
			"pb1": {"modify": map[string]any{
				"external_ids": extMap("k", "v1", "k2", "v2"),
				"mac":          setVal("fa:16:3e:00:00:01 10.0.0.10", "fa:16:3e:00:00:01 10.0.0.11"),
			}},
			"pb2": {"insert": map[string]any{
				"tunnel_key": float64(11), "logical_port": "vm2", "type": "",
				"datapath": []any{"uuid", "dps"}, "chassis": []any{"uuid", "ch1"},
				"mac": setVal("fa:16:3e:00:00:02 10.0.0.20"), "external_ids": extMap(), "options": extMap(),
			}},
			"pb-bad": {"modify": map[string]any{"tunnel_key": float64(99)}},
		},
	}, false, "22222222-2222-2222-2222-222222222222")

	got, ok = r.Snapshot()
	if !ok {
		t.Fatal("after modify Snapshot failed")
	}
	assertStatesEquivalent(t, got, snapshotFromRawRows(t, r))

	// Delete skipped DP and FIP snat half.
	r.applyCond(ovsdbclient.MonitorChanges{
		"Datapath_Binding": {
			"dp-bad": {"delete": nil},
		},
		lfTable: {
			"lf-snat": {"delete": nil},
		},
	}, false, "33333333-3333-3333-3333-333333333333")

	got, ok = r.Snapshot()
	if !ok {
		t.Fatal("after delete Snapshot failed")
	}
	assertStatesEquivalent(t, got, snapshotFromRawRows(t, r))
}

func TestSBReplicaParsedCacheOutOfOrderDP(t *testing.T) {
	r := newSBReplica("tcp:127.0.0.1:6642", false)
	r.setAlive()
	defer r.Close()

	// Port_Binding arrives before its Datapath_Binding.
	r.applyCond(ovsdbclient.MonitorChanges{
		"Port_Binding": {
			"pb1": {"initial": map[string]any{
				"tunnel_key": float64(7), "logical_port": "vm1", "type": "",
				"datapath": []any{"uuid", "dp1"}, "external_ids": extMap(), "options": extMap(),
			}},
		},
	}, true, "11111111-1111-1111-1111-111111111111")

	snap1, ok := r.Snapshot()
	if !ok {
		t.Fatal("snap1 failed")
	}
	p1 := snap1.PortByUUID["pb1"]
	if p1 == nil || p1.DPKey != 0 {
		t.Fatalf("snap1 pb1 DPKey = %+v, want 0", p1)
	}

	// Datapath_Binding arrives with tunnel_key=42.
	r.applyCond(ovsdbclient.MonitorChanges{
		"Datapath_Binding": {
			"dp1": {"insert": map[string]any{
				"tunnel_key": float64(42), "external_ids": extMap("logical-switch", "ls-1", "name", "s1"),
			}},
		},
	}, false, "22222222-2222-2222-2222-222222222222")

	snap2, ok := r.Snapshot()
	if !ok {
		t.Fatal("snap2 failed")
	}
	p2 := snap2.PortByUUID["pb1"]
	if p2 == nil || p2.DPKey != 42 || snap2.PortByKey[DPPortKey{DPKey: 42, PortKey: 7}] != p2 {
		t.Fatalf("snap2 pb1 = %+v, want DPKey=42 indexed in PortByKey", p2)
	}
	if len(snap2.PortByDP[42]) != 1 || snap2.PortByDP[42][0] != p2 {
		t.Fatalf("snap2 PortByDP[42] = %+v, want [p2]", snap2.PortByDP[42])
	}
	// Earlier snapshot's *Port must NOT have been mutated.
	if p1.DPKey != 0 {
		t.Fatalf("snap1 pb1 was mutated in place: DPKey=%d, want 0", p1.DPKey)
	}

	// Datapath_Binding changes tunnel_key to 99.
	r.applyCond(ovsdbclient.MonitorChanges{
		"Datapath_Binding": {
			"dp1": {"modify": map[string]any{"tunnel_key": float64(99)}},
		},
	}, false, "33333333-3333-3333-3333-333333333333")

	snap3, ok := r.Snapshot()
	if !ok {
		t.Fatal("snap3 failed")
	}
	p3 := snap3.PortByUUID["pb1"]
	if p3 == nil || p3.DPKey != 99 || snap3.PortByKey[DPPortKey{DPKey: 99, PortKey: 7}] != p3 {
		t.Fatalf("snap3 pb1 = %+v, want DPKey=99", p3)
	}
	if p1.DPKey != 0 || p2.DPKey != 42 {
		t.Fatalf("earlier snapshots mutated: p1.DPKey=%d p2.DPKey=%d, want 0 and 42", p1.DPKey, p2.DPKey)
	}
}

func TestSBReplicaParsedCacheImmutabilityRace(t *testing.T) {
	r := newSBReplica("tcp:127.0.0.1:6642", false)
	r.setAlive()
	defer r.Close()

	r.applyCond(ovsdbclient.MonitorChanges{
		"Datapath_Binding": {
			"dp1": {"initial": map[string]any{
				"tunnel_key": float64(1), "external_ids": extMap("logical-switch", "ls-1", "name", "sw-0"),
			}},
		},
		"Port_Binding": {
			"pb1": {"initial": map[string]any{
				"tunnel_key": float64(1), "logical_port": "vm1", "type": "",
				"datapath": []any{"uuid", "dp1"}, "external_ids": extMap("tag", "v0"), "options": extMap(),
			}},
		},
	}, true, "11111111-1111-1111-1111-111111111111")

	baseline, ok := r.Snapshot()
	if !ok {
		t.Fatal("baseline Snapshot failed")
	}
	baseDP := baseline.Datapaths[1]
	basePort := baseline.PortByUUID["pb1"]
	baseDPName := baseDP.Name
	baseDPKey := basePort.DPKey
	baseTag := basePort.ExternalIDs["tag"]

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 1; i <= 200; i++ {
			r.applyCond(ovsdbclient.MonitorChanges{
				"Datapath_Binding": {
					"dp1": {"new": map[string]any{
						"tunnel_key": float64(i), "external_ids": extMap("logical-switch", "ls-1", "name", fmt.Sprintf("sw-%d", i)),
					}},
				},
				"Port_Binding": {
					"pb1": {"new": map[string]any{
						"tunnel_key": float64(1), "logical_port": "vm1", "type": "",
						"datapath": []any{"uuid", "dp1"}, "external_ids": extMap("tag", fmt.Sprintf("v%d", i)), "options": extMap(),
					}},
				},
			}, false, fmt.Sprintf("00000000-0000-0000-0000-%012d", i))
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			if st, ok := r.Snapshot(); ok {
				for _, p := range st.PortByUUID {
					_ = p.DPKey
					_ = p.ExternalIDs["tag"]
				}
				for _, dp := range st.Datapaths {
					_ = dp.Name
				}
			}
		}
	}()
	wg.Wait()

	if baseDP.Name != baseDPName || basePort.DPKey != baseDPKey || basePort.ExternalIDs["tag"] != baseTag {
		t.Fatalf("baseline snapshot mutated: dp.Name=%q p.DPKey=%d p.tag=%q",
			baseDP.Name, basePort.DPKey, basePort.ExternalIDs["tag"])
	}
}

func BenchmarkSBReplicaSnapshot(b *testing.B) {
	r := newSBReplica("tcp:127.0.0.1:6642", true)
	r.setAlive()
	defer r.Close()

	dpRows := map[string]ovsdbclient.Row{
		"dpr": {"initial": map[string]any{"tunnel_key": float64(1), "external_ids": extMap("logical-router", "lr-1", "name", "r1")}},
		"dps": {"initial": map[string]any{"tunnel_key": float64(2), "external_ids": extMap("logical-switch", "ls-1", "name", "s1")}},
	}
	pbRows := make(map[string]ovsdbclient.Row, 2000)
	for i := 1; i <= 2000; i++ {
		pbRows[fmt.Sprintf("pb-%d", i)] = ovsdbclient.Row{
			"initial": map[string]any{
				"tunnel_key":   float64(i),
				"logical_port": fmt.Sprintf("vm-%d", i),
				"type":         "",
				"datapath":     []any{"uuid", "dps"},
				"mac":          setVal(fmt.Sprintf("fa:16:3e:00:%02x:%02x 10.0.%d.%d", (i>>8)&0xff, i&0xff, (i>>8)&0xff, i&0xff)),
				"external_ids": extMap("neutron:device_id", fmt.Sprintf("dev-%d", i)),
				"options":      extMap(),
			},
		}
	}
	lfRows := make(map[string]ovsdbclient.Row, 400)
	for i := 1; i <= 200; i++ {
		ip := fmt.Sprintf("10.0.%d.%d", (i>>8)&0xff, i&0xff)
		fip := fmt.Sprintf("203.0.113.%d", i%250+1)
		lfRows[fmt.Sprintf("dnat-%d", i)] = ovsdbclient.Row{"initial": map[string]any{
			"logical_datapath": []any{"uuid", "dpr"},
			"match":            fmt.Sprintf(`ip4.dst == %s && inport == "lrp-ext"`, fip),
			"actions":          fmt.Sprintf(`ct_dnat(%s);`, ip),
		}}
		lfRows[fmt.Sprintf("snat-%d", i)] = ovsdbclient.Row{"initial": map[string]any{
			"logical_datapath": []any{"uuid", "dpr"},
			"match":            fmt.Sprintf(`ip4.src == %s && outport == "lrp-ext"`, ip),
			"actions":          fmt.Sprintf(`eth.src = fa:16:3e:00:00:01; ct_snat(%s);`, fip),
		}}
	}
	r.applyCond(ovsdbclient.MonitorChanges{
		"Datapath_Binding": dpRows,
		"Port_Binding":     pbRows,
		lfTable:            lfRows,
	}, true, "00000000-0000-0000-0000-000000000001")

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r.applyCond(ovsdbclient.MonitorChanges{
			"Port_Binding": {
				"pb-1": {"new": map[string]any{
					"tunnel_key":   float64(1),
					"logical_port": "vm-1",
					"type":         "",
					"datapath":     []any{"uuid", "dps"},
					"mac":          setVal("fa:16:3e:00:00:01 10.0.0.1"),
					"external_ids": extMap("neutron:device_id", fmt.Sprintf("dev-%d", i)),
					"options":      extMap(),
				}},
			},
		}, false, fmt.Sprintf("00000000-0000-0000-0000-%012d", i+2))
		if _, ok := r.Snapshot(); !ok {
			b.Fatal("Snapshot returned false")
		}
	}
}

func TestSBReplicaSnapshotIncrementalGenVsEpochReset(t *testing.T) {
	r := newSBReplica("tcp:127.0.0.1:6642", true)
	r.setAlive()
	defer r.Close()

	r.applyCond(ovsdbclient.MonitorChanges{
		"Datapath_Binding": {
			"dp1": {"initial": map[string]any{
				"tunnel_key": float64(1), "external_ids": extMap("logical-switch", "ls-1", "name", "s1"),
			}},
		},
		"Port_Binding": {
			"pb1": {"initial": map[string]any{
				"tunnel_key": float64(1), "logical_port": "vm1", "type": "",
				"datapath": []any{"uuid", "dp1"}, "external_ids": extMap(), "options": extMap(),
			}},
		},
	}, true, "11111111-1111-1111-1111-111111111111")

	prevHook := buildHook
	t.Cleanup(func() { buildHook = prevHook })

	// Incremental update during unlocked build returns valid snapshot without caching stale r.built.
	buildHook = func(rep *sbReplica) {
		rep.applyCond(ovsdbclient.MonitorChanges{
			"Port_Binding": {
				"pb2": {"insert": map[string]any{
					"tunnel_key": float64(2), "logical_port": "vm2", "type": "",
					"datapath": []any{"uuid", "dp1"}, "external_ids": extMap(), "options": extMap(),
				}},
			},
		}, false, "22222222-2222-2222-2222-222222222222")
	}
	st, ok := r.Snapshot()
	if !ok || st == nil {
		t.Fatal("expected valid snapshot when incremental update raced unlocked build")
	}
	if len(st.PortByUUID) != 1 {
		t.Fatalf("expected consistent pre-delta snapshot with 1 port, got %d", len(st.PortByUUID))
	}
	r.mu.Lock()
	built := r.built
	r.mu.Unlock()
	if built != nil {
		t.Fatal("stale snapshot must not be cached into r.built when gen bumped mid-build")
	}

	// Next snapshot observes the incremental update and caches it.
	buildHook = nil
	st2, ok := r.Snapshot()
	if !ok || len(st2.PortByUUID) != 2 {
		t.Fatalf("expected updated snapshot with 2 ports, got ok=%v n=%d", ok, len(st2.PortByUUID))
	}

	// Non-candidate Logical_Flow zero <-> non-zero transition updates RawLFRows
	// without mutating prior snapshots, while non-zero -> non-zero churn keeps
	// the cached snapshot pointer intact (verified in TestReplicaFiltersNonFIPLogicalFlows).
	r.applyCond(ovsdbclient.MonitorChanges{
		lfTable: {
			"lf-noncand-1": {"insert": map[string]any{
				"logical_datapath": []any{"uuid", "dp1"},
				"match":            "1",
				"actions":          "next;",
			}},
		},
	}, false, "33333333-3333-3333-3333-333333333333")
	st3, ok := r.Snapshot()
	if !ok || st3.RawLFRows != 1 {
		t.Fatalf("expected RawLFRows=1 after non-candidate LF insert, got ok=%v raw=%d", ok, st3.RawLFRows)
	}
	if st2.RawLFRows != 0 {
		t.Fatalf("prior published snapshot RawLFRows mutated: got %d, want 0", st2.RawLFRows)
	}
	r.applyCond(ovsdbclient.MonitorChanges{
		lfTable: {
			"lf-noncand-2": {"insert": map[string]any{
				"logical_datapath": []any{"uuid", "dp1"},
				"match":            "1",
				"actions":          "next;",
			}},
		},
	}, false, "44444444-4444-4444-4444-444444444444")
	st4, ok := r.Snapshot()
	if !ok || st4 != st3 {
		t.Fatalf("expected non-zero -> non-zero non-candidate LF churn to reuse cached snapshot (%p vs %p)", st4, st3)
	}

	// Force rebuild by clearing r.built, then trigger an epoch reset inside buildHook -> must return (nil, false).
	r.mu.Lock()
	r.built = nil
	r.mu.Unlock()
	buildHook = func(rep *sbReplica) {
		rep.setAlive()
	}
	if stReset, ok := r.Snapshot(); ok || stReset != nil {
		t.Fatalf("expected (nil, false) when epoch reset mid-build, got ok=%v st=%v", ok, stReset)
	}
}
