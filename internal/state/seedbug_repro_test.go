// SPDX-License-Identifier: Apache-2.0

package state

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/janotherson/ovn-port-metrics-exporter/internal/ovsdbclient"
)

// fakeV1 is an OVSDB fake that speaks the REAL RFC 7047 v1 "monitor" wire
// shape used by ovsdb-server (ovsdb/monitor.c: ovsdb_monitor_compose_row_update):
// every row in the initial dump reply and in "update" notifications is a
// <row-update> object — {"new": <row>} for initial/insert/modify (modify
// carries the full new image), {"old": <row>} for delete — not a bare row.
// The existing fakes (fakeRPC, fakeMon) emit bare rows, so they never
// exercise this shape. Transact answers with select-format rows.
type fakeV1 struct {
	sock string
	ln   net.Listener

	mu        sync.Mutex
	writeMu   sync.Mutex
	rows      map[string][]map[string]any
	conn      net.Conn
	hasMon    bool
	cond      *sync.Cond
	condCalls int
	monCalls  int
}

func newFakeV1(t *testing.T) *fakeV1 {
	t.Helper()
	dir, err := os.MkdirTemp("", "ovnv1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "db.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeV1{sock: sock, ln: ln, rows: map[string][]map[string]any{}}
	f.cond = sync.NewCond(&f.mu)
	go f.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return f
}

func (f *fakeV1) endpoint() string { return "unix:" + f.sock }

func (f *fakeV1) counts() (cond, v1 int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.condCalls, f.monCalls
}

func (f *fakeV1) setRows(table string, rows []map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rows[table] = rows
}

// pushV1 sends a real v1 "update" notification: byUUID maps uuid -> row-update.
func (f *fakeV1) pushV1(table string, byUUID map[string]any) {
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

func (f *fakeV1) serve() {
	for {
		conn, err := f.ln.Accept()
		if err != nil {
			return
		}
		go f.handle(conn)
	}
}

func (f *fakeV1) handle(conn net.Conn) {
	defer func() { _ = conn.Close() }()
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
		case "monitor_cond_since", "monitor_cond":
			f.mu.Lock()
			f.condCalls++
			f.mu.Unlock()
			resp, _ := json.Marshal(map[string]any{"result": nil, "error": "unknown method", "id": req.ID})
			_, _ = conn.Write(resp)
		case "monitor":
			f.mu.Lock()
			f.monCalls++
			f.conn = conn
			f.hasMon = true
			f.cond.Broadcast()
			initial := map[string]any{}
			for table, rows := range f.rows {
				byUUID := map[string]any{}
				for _, row := range rows {
					if u, ok := rowUUID(row); ok {
						// Real v1: the row is wrapped in a <row-update>
						// object; initial updates carry only "new".
						byUUID[u] = map[string]any{"new": row}
					}
				}
				initial[table] = byUUID
			}
			f.mu.Unlock()
			resp, _ := json.Marshal(map[string]any{"result": initial, "error": "", "id": req.ID})
			f.writeMu.Lock()
			_, werr := conn.Write(resp)
			f.writeMu.Unlock()
			if werr != nil {
				return
			}
		case "transact", "":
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
			f.mu.Lock()
			results := make([]any, len(ops))
			for i, p := range ops {
				rows := []any{}
				for _, r := range f.rows[p.Table] {
					rows = append(rows, r)
				}
				results[i] = map[string]any{"rows": rows, "error": ""}
			}
			f.mu.Unlock()
			resp, _ := json.Marshal(map[string]any{"result": results, "error": "", "id": req.ID})
			f.writeMu.Lock()
			_, werr := conn.Write(resp)
			f.writeMu.Unlock()
			if werr != nil {
				return
			}
		}
	}
}

// TestReproV1MonitorRowUpdateShape pins the defect behind the live empty-SB
// symptom on a compute node/a gateway node (an earlier lab build): real ovsdb-server delivers
// monitor rows as RFC 7047 v1 <row-update> objects ({"new": <row>}), the
// replica stores them verbatim, and buildSBStateWithCMS then finds no columns —
// yielding a healthy, seeded replica that serves an EMPTY SB state forever,
// poisoning the TTL cache via the monitor fast path.
func TestReproV1MonitorRowUpdateShape(t *testing.T) {
	f := newFakeV1(t)
	f.setRows("Datapath_Binding", []map[string]any{
		{"_uuid": []any{"uuid", "dp-1"}, "tunnel_key": float64(5), "external_ids": map[string]any{"name": "r1", "logical-router": ""}},
	})
	f.setRows("Port_Binding", []map[string]any{
		{"_uuid": []any{"uuid", "p-1"}, "tunnel_key": float64(2), "logical_port": "vm1", "datapath": []any{"uuid", "dp-1"}},
	})

	// Phase 1: replica level — seeded replica must serve the dump's rows.
	// Use fipEnabled=false here because fipEnabled=true enables Logical_Flow
	// Where filtering with NoV1Fallback=true (refusing v1 servers cleanly).
	r := newSBReplica(f.endpoint(), false)
	fastLadder(r)
	defer r.Close()
	go r.run(nil)

	waitFor(t, "replica seeded", func() bool {
		_, ok := r.Snapshot()
		return ok
	})
	st, ok := r.Snapshot()
	if !ok {
		t.Fatal("seeded replica must serve a snapshot")
	}
	if len(st.Datapaths) != 1 || len(st.PortByUUID) != 1 {
		t.Fatalf("v1 initial dump lost: %d datapaths, %d ports (rows stored as raw <row-update> objects)", len(st.Datapaths), len(st.PortByUUID))
	}

	// A real v1 modify notification must replace the row wholesale (any
	// column omitted from "new" must not linger from the prior image).
	f.pushV1("Port_Binding", map[string]any{
		"p-1": map[string]any{
			"old": map[string]any{"tunnel_key": float64(2)},
			"new": map[string]any{"_uuid": []any{"uuid", "p-1"}, "tunnel_key": float64(3), "logical_port": "vm1", "datapath": []any{"uuid", "dp-1"}, "type": "patch"},
		},
	})
	waitFor(t, "v1 modify applied", func() bool {
		st, ok := r.Snapshot()
		return ok && st.PortByUUID["p-1"] != nil && st.PortByUUID["p-1"].TunnelKey == 3 && st.PortByUUID["p-1"].Type == "patch"
	})
	f.pushV1("Port_Binding", map[string]any{
		"p-1": map[string]any{
			"old": map[string]any{"type": "patch"},
			"new": map[string]any{"_uuid": []any{"uuid", "p-1"}, "tunnel_key": float64(4), "logical_port": "vm1", "datapath": []any{"uuid", "dp-1"}},
		},
	})
	waitFor(t, "v1 modify clears omitted column", func() bool {
		st, ok := r.Snapshot()
		return ok && st.PortByUUID["p-1"] != nil && st.PortByUUID["p-1"].TunnelKey == 4 && st.PortByUUID["p-1"].Type == ""
	})
	// A real v1 delete notification ({"old": <row>} without "new") removes the row.
	f.pushV1("Port_Binding", map[string]any{
		"p-1": map[string]any{
			"old": map[string]any{"_uuid": []any{"uuid", "p-1"}, "tunnel_key": float64(4)},
		},
	})
	waitFor(t, "v1 delete removes row", func() bool {
		st, ok := r.Snapshot()
		return ok && st.PortByUUID["p-1"] == nil
	})

	// Phase 2: loader level — the monitor fast path must not serve (and
	// cache-poison) an empty snapshot over the select-loaded one.
	l := NewLoaderWithLogger(30*time.Millisecond, nil)
	l.MonitorEnabled = true
	shrinkDefaultLadder(t)
	defer l.Close()

	st1, err := l.LoadSB([]string{f.endpoint()}, nil)
	if err != nil {
		t.Fatalf("first load (select path): %v", err)
	}
	if len(st1.Datapaths) != 1 {
		t.Fatalf("first load datapaths: %+v", st1.Datapaths)
	}
	waitFor(t, "replica healthy", func() bool { return l.ReplicaHealthy() })

	time.Sleep(100 * time.Millisecond) // expire the 30ms TTL
	st2, err := l.LoadSB([]string{f.endpoint()}, nil)
	if err != nil {
		t.Fatalf("second load: %v", err)
	}
	if len(st2.Datapaths) != 1 || st2.Datapaths[5] == nil {
		t.Fatalf("monitor fast path served an empty/poisoned snapshot: %d datapaths", len(st2.Datapaths))
	}

	// A third load is served from the TTL cache: it must not be the
	// poisoned empty state either.
	st3, err := l.LoadSB([]string{f.endpoint()}, nil)
	if err != nil {
		t.Fatalf("third load: %v", err)
	}
	if len(st3.Datapaths) != 1 {
		t.Fatalf("TTL cache poisoned with empty state: %d datapaths", len(st3.Datapaths))
	}
}

// TestLoaderEmptyReplicaGuardFallsBackToSelects pins the fast-path guard
// directly: a seeded replica serving an EMPTY snapshot (e.g. a future
// seeding regression) must not be served — and must not warm the TTL cache
// — while a previous non-empty snapshot exists; the select path answers
// instead, and a recovered non-empty replica is served again.
func TestLoaderEmptyReplicaGuardFallsBackToSelects(t *testing.T) {
	f := newFakeV1(t)
	f.setRows("Datapath_Binding", []map[string]any{
		{"_uuid": []any{"uuid", "dp-1"}, "tunnel_key": float64(5), "external_ids": map[string]any{"name": "r1", "logical-router": ""}},
	})
	f.setRows("Port_Binding", []map[string]any{
		{"_uuid": []any{"uuid", "p-1"}, "tunnel_key": float64(2), "logical_port": "vm1", "datapath": []any{"uuid", "dp-1"}},
	})

	l := NewLoaderWithLogger(30*time.Millisecond, nil)
	l.MonitorEnabled = true
	shrinkDefaultLadder(t)
	defer l.Close()

	st1, err := l.LoadSB([]string{f.endpoint()}, nil)
	if err != nil {
		t.Fatalf("select load: %v", err)
	}
	if len(st1.Datapaths) != 1 {
		t.Fatalf("select load datapaths: %+v", st1.Datapaths)
	}
	waitFor(t, "replica healthy", func() bool { return l.ReplicaHealthy() })

	// Poison the replica: authoritative empty initial batch on a healthy
	// connection (the pre-fix failure mode, simulated directly).
	r := l.currentReplica()
	if r == nil {
		t.Fatal("expected a running replica after the select load")
	}
	r.apply(ovsdbclient.MonitorChanges{}, true)
	if st, ok := r.Snapshot(); !ok || len(st.Datapaths) != 0 {
		t.Fatalf("expected a seeded empty replica, got ok=%v st=%+v", ok, st)
	}

	time.Sleep(100 * time.Millisecond) // expire the 30ms TTL
	st2, err := l.LoadSB([]string{f.endpoint()}, nil)
	if err != nil {
		t.Fatalf("load with poisoned replica: %v", err)
	}
	if len(st2.Datapaths) != 1 {
		t.Fatalf("empty replica snapshot was served over real data: %d datapaths", len(st2.Datapaths))
	}

	// And the cache must not have been warmed by the empty snapshot: a
	// TTL-fresh hit still returns real data.
	st3, err := l.LoadSB([]string{f.endpoint()}, nil)
	if err != nil {
		t.Fatalf("cached load: %v", err)
	}
	if len(st3.Datapaths) != 1 {
		t.Fatalf("cache warmed from the empty replica snapshot: %d datapaths", len(st3.Datapaths))
	}

	// Recovery: once the replica serves non-empty data again, the fast
	// path resumes without issuing another select load (assert distinct
	// dp-2 / tunnel_key 6 after TTL expiry and unchanged SBMisses).
	missesBefore := l.SBMisses()
	r.apply(ovsdbclient.MonitorChanges{"Datapath_Binding": {
		"dp-2": {"_uuid": []any{"uuid", "dp-2"}, "tunnel_key": float64(6), "external_ids": map[string]any{"name": "r2", "logical-router": ""}},
	}}, true)
	time.Sleep(50 * time.Millisecond) // expire st2's 30ms TTL so LoadSB checks the replica
	waitFor(t, "fast path serves recovered replica", func() bool {
		st, err := l.LoadSB([]string{f.endpoint()}, nil)
		return err == nil && st.Datapaths[6] != nil
	})
	if got := l.SBMisses(); got != missesBefore {
		t.Fatalf("SBMisses grew %d -> %d on replica recovery (select ran instead of fast path)", missesBefore, got)
	}
}

// TestReplicaNoV1FallbackWhenFIPEnabled verifies that when server-side Where
// filtering is active (fipEnabled or omitVIFs), sbReplica refuses to fall back
// to legacy v1 monitor (which ignores Where and would pull the unfiltered
// Logical_Flow or VIF tables).
func TestReplicaNoV1FallbackWhenFIPEnabled(t *testing.T) {
	for _, tc := range []struct {
		name       string
		fipEnabled bool
		omitVIFs   bool
	}{
		{name: "fip_enabled", fipEnabled: true, omitVIFs: false},
		{name: "omit_vifs", fipEnabled: false, omitVIFs: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeV1(t)
			r := newSBReplicaEndpoints([]string{f.endpoint()}, tc.fipEnabled, tc.omitVIFs, true)
			fastLadder(r)
			defer r.Close()
			go r.run(nil)

			waitFor(t, "monitor_cond_since and monitor_cond attempted", func() bool {
				cond, _ := f.counts()
				return cond >= 2
			})
			_, v1 := f.counts()
			if v1 != 0 {
				t.Fatalf("v1 monitor calls = %d, want 0 when NoV1Fallback is set", v1)
			}
			if r.healthy() {
				t.Fatal("replica must remain unhealthy when v1 fallback is disabled")
			}
		})
	}
}
