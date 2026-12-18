// SPDX-License-Identifier: Apache-2.0

package ovsdbclient

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeRPC is a minimal OVSDB JSON-RPC server over a unix socket: it answers
// transact ops from rows, handles get_schema, and supports monitor with
// scripted updates. Echo requests are asserted (the client must answer them
// on a persistent connection or the server would drop it).
type fakeRPC struct {
	sock string
	ln   net.Listener

	mu        sync.Mutex
	rows      map[string][][]map[string]any // table -> per-select rows
	echoGot   int
	monitors  int
	conn      net.Conn   // most recent connection (for update pushes)
	cond      *sync.Cond // signaled when a monitor connection appears
	hasMon    bool
	closeConn int // close the connection after N requests (reconnect test)

	// monitorDelay, when set, delays the monitor reply by that long
	// (modelled: the fake's single-threaded handle loop is busy "composing"
	// and sends nothing during the window) while the delayed reply is
	// written by a separate goroutine so other requests could be served.
	monitorDelay time.Duration
	writeMu      sync.Mutex // serializes writes from handle + delayed replies
}

func newFakeRPC(t *testing.T) *fakeRPC {
	t.Helper()
	dir, err := os.MkdirTemp("", "ovsrpc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "db.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeRPC{sock: sock, ln: ln, rows: map[string][][]map[string]any{}}
	f.cond = sync.NewCond(&f.mu)
	go f.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return f
}

func (f *fakeRPC) endpoint() string { return "unix:" + f.sock }

func (f *fakeRPC) setRows(table string, rows []map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rows[table] = [][]map[string]any{rows}
}

func (f *fakeRPC) pushUpdate(payload map[string]any) {
	f.mu.Lock()
	for !f.hasMon {
		f.cond.Wait()
	}
	conn := f.conn
	f.mu.Unlock()
	if conn == nil {
		return
	}
	b, _ := json.Marshal(map[string]any{"method": "update", "params": []any{"s", payload}, "id": nil})
	f.writeMu.Lock()
	_, _ = conn.Write(b)
	f.writeMu.Unlock()
}

func (f *fakeRPC) closeServerConn() {
	f.mu.Lock()
	conn := f.conn
	f.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}

// pushRaw writes a raw JSON frame to the monitor connection: it lets tests
// inject protocol violations the row-shaped pushUpdate cannot express.
func (f *fakeRPC) pushRaw(frame []byte) {
	f.mu.Lock()
	for !f.hasMon {
		f.cond.Wait()
	}
	conn := f.conn
	f.mu.Unlock()
	if conn == nil {
		return
	}
	f.writeMu.Lock()
	_, _ = conn.Write(frame)
	f.writeMu.Unlock()
}

func (f *fakeRPC) counts() (echo, monitors int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.echoGot, f.monitors
}

func (f *fakeRPC) serve() {
	for {
		conn, err := f.ln.Accept()
		if err != nil {
			return
		}
		go f.handle(conn)
	}
}

func (f *fakeRPC) handle(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	dec := json.NewDecoder(bufio.NewReader(conn))
	served := 0
	f.mu.Lock()
	f.conn = conn
	f.cond.Broadcast()
	f.mu.Unlock()
	for {
		var req struct {
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
			ID     json.RawMessage   `json:"id"`
		}
		if err := dec.Decode(&req); err != nil {
			return
		}
		f.mu.Lock()
		served++
		if f.closeConn > 0 && served > f.closeConn {
			f.mu.Unlock()
			return // drop without answering
		}
		if req.Method == "" && string(req.ID) == "77" {
			// The client's reply to our echo probe.
			f.echoGot++
			f.mu.Unlock()
			continue
		}
		switch req.Method {
		case "echo":
			f.echoGot++
			f.mu.Unlock()
			resp, _ := json.Marshal(map[string]any{"result": []any{}, "error": "", "id": req.ID})
			f.writeMu.Lock()
			_, err := conn.Write(resp)
			f.writeMu.Unlock()
			if err != nil {
				return
			}
			continue
		case "monitor":
			f.monitors++
			f.hasMon = true
			f.cond.Broadcast()
			initial := map[string]any{}
			for table, hist := range f.rows {
				if len(hist) == 0 {
					continue
				}
				byUUID := map[string]any{}
				for _, row := range hist[len(hist)-1] {
					if u, ok := rowUUID(row); ok {
						byUUID[u] = row
					}
				}
				initial[table] = byUUID
			}
			f.mu.Unlock()
			// RFC 7047 §4.1.5: the monitor method's RESULT is the initial
			// full <table-updates>. Real ovsdb-server never replays it as
			// an update notification.
			resp, _ := json.Marshal(map[string]any{"result": initial, "error": "", "id": req.ID})
			write := func() {
				f.writeMu.Lock()
				defer f.writeMu.Unlock()
				if _, err := conn.Write(resp); err != nil {
					return
				}
				// Probe the client's echo responder: a persistent connection
				// is dropped by real servers when echoes go unanswered.
				echo, _ := json.Marshal(map[string]any{"method": "echo", "params": []any{}, "id": 77})
				_, _ = conn.Write(echo)
			}
			if f.monitorDelay > 0 {
				// Compose slowly: nothing is written during the window
				// (the handle loop cannot answer further requests on this
				// conn while it waits for the reply) — a silent compose,
				// the worst case the initial-dump deadline must cover.
				go func() {
					time.Sleep(f.monitorDelay)
					write()
				}()
				continue
			}
			write()
			continue
		}

		// transact
		results := []any{}
		for i, p := range req.Params {
			if i == 0 {
				continue // database name
			}
			var op struct {
				Table string `json:"table"`
			}
			_ = json.Unmarshal(p, &op)
			hist := f.rows[op.Table]
			var rows []map[string]any
			if len(hist) > 0 {
				rows = hist[len(hist)-1]
			}
			results = append(results, map[string]any{"rows": rows, "error": ""})
		}
		f.mu.Unlock()
		resp, _ := json.Marshal(map[string]any{"result": results, "error": "", "id": req.ID})
		f.writeMu.Lock()
		_, err := conn.Write(resp)
		f.writeMu.Unlock()
		if err != nil {
			return
		}
	}
}

func TestClientSelectMultiReconnects(t *testing.T) {
	f := newFakeRPC(t)
	f.setRows("Datapath_Binding", []map[string]any{
		{"_uuid": []any{"uuid", "dp-1"}, "tunnel_key": float64(5), "external_ids": map[string]any{"name": "r1"}},
	})
	f.closeConn = 1 // drop the connection after the first request

	c := NewClient(f.endpoint())
	defer c.Close()
	for i := 0; i < 3; i++ {
		res, err := c.SelectMulti("OVN_Southbound", map[string]map[string]any{
			"dp": {"op": "select", "where": []any{}, "table": "Datapath_Binding", "columns": []string{"_uuid", "tunnel_key"}},
		})
		if err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
		if len(res["dp"]) != 1 {
			t.Fatalf("call %d: rows %+v", i, res["dp"])
		}
	}
}

func TestClientMonitorInitialAndDelta(t *testing.T) {
	f := newFakeRPC(t)
	f.setRows("Datapath_Binding", []map[string]any{
		{"_uuid": []any{"uuid", "dp-1"}, "tunnel_key": float64(5)},
	})

	c := NewClient(f.endpoint())
	defer c.Close()

	got := make(chan MonitorChanges, 8)
	done := make(chan error, 1)
	go func() {
		done <- c.Monitor("OVN_Southbound", map[string][]string{
			"Datapath_Binding": {"_uuid", "tunnel_key"},
		}, func(ch MonitorChanges, initial bool) { got <- ch })
	}()

	select {
	case ch := <-got:
		rows := ch["Datapath_Binding"]
		if len(rows) != 1 {
			t.Fatalf("initial: %d rows, want 1", len(rows))
		}
		if _, ok := AsInt(rows["dp-1"]["tunnel_key"]); !ok {
			t.Fatalf("initial tunnel_key: %+v", rows["dp-1"])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no initial update")
	}

	// Push a delta: modify dp-1, delete nothing else.
	f.pushUpdate(map[string]any{
		"Datapath_Binding": map[string]any{
			"dp-1": map[string]any{"_uuid": []any{"uuid", "dp-1"}, "tunnel_key": float64(6)},
		},
	})
	select {
	case ch := <-got:
		row := ch["Datapath_Binding"]["dp-1"]
		if v, ok := AsInt(row["tunnel_key"]); !ok || v != 6 {
			t.Fatalf("delta tunnel_key: %+v", row)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no delta update")
	}

	// The client must keep the connection alive by answering echoes.
	// Poll instead of checking once: the fake's handler goroutine may not
	// have drained the client's reply off the socket yet, and on a slow
	// or loaded runner the unsynchronized check raced the handler.
	answered := false
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if echo, _ := f.counts(); echo > 0 {
			answered = true
			break
		}
	}
	if !answered {
		t.Fatal("server echo went unanswered")
	}

	// A transact still works over the monitored connection.
	res, err := c.SelectMulti("OVN_Southbound", map[string]map[string]any{
		"dp": {"op": "select", "where": []any{}, "table": "Datapath_Binding", "columns": []string{"tunnel_key"}},
	})
	if err != nil {
		t.Fatalf("transact after monitor: %v", err)
	}
	if len(res["dp"]) != 1 {
		t.Fatalf("transact rows: %+v", res["dp"])
	}

	c.Close()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "monitor connection lost") {
			t.Fatalf("Monitor exit after Close = %v, want monitor connection lost", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Monitor did not return after Close")
	}
}

// TestClientMonitorTeardownCarriesCause pins the root-cause contract of the
// monitor teardown: after the initial dump the returned error must carry the
// captured teardown cause, not just the generic "monitor connection lost"
// prefix — the caller's warn log is the only place the teardown reason
// (protocol violation, overflow, EOF) stays visible. The fake server sends
// an update notification with too few params, which the client must treat
// as a protocol violation that ends the monitor.
func TestClientMonitorTeardownCarriesCause(t *testing.T) {
	f := newFakeRPC(t)
	c := NewClient(f.endpoint())
	defer c.Close()

	initialReady := make(chan struct{}, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- c.Monitor("OVN_Southbound", map[string][]string{"Chassis": {"name"}},
			func(ch MonitorChanges, initial bool) {
				if initial {
					select {
					case initialReady <- struct{}{}:
					default:
					}
				}
			})
	}()
	select {
	case <-initialReady:
	case err := <-errCh:
		t.Fatalf("Monitor failed before initial dump: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for initial monitor dump")
	}

	f.pushRaw([]byte(`{"method":"update","params":["s"],"id":null}`))
	select {
	case err := <-errCh:
		if err == nil || !strings.Contains(err.Error(), "monitor connection lost") {
			t.Fatalf("Monitor error = %v, want monitor connection lost", err)
		}
		if !strings.Contains(err.Error(), "malformed update notification") {
			t.Fatalf("Monitor error = %v, want the captured cause (malformed update notification)", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Monitor did not return after the protocol violation")
	}
}

func TestClientMonitorRecoversAfterServerRestart(t *testing.T) {
	// Monitor runs against a server that closes the connection mid-stream;
	// Monitor must return an error (the replica resubscribes after that).
	f := newFakeRPC(t)
	c := NewClient(f.endpoint())
	defer c.Close()

	initialReady := make(chan struct{}, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- c.Monitor("OVN_Southbound", map[string][]string{
			"Chassis": {"name"},
		}, func(ch MonitorChanges, initial bool) {
			if initial {
				select {
				case initialReady <- struct{}{}:
				default:
				}
			}
		})
	}()
	select {
	case <-initialReady:
	case err := <-errCh:
		t.Fatalf("Monitor failed before initial dump: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for initial monitor dump")
	}
	// Simulate a server-side restart: close the server's accepted socket while
	// the listener keeps accepting new connections.
	f.closeServerConn()
	select {
	case err := <-errCh:
		if err == nil || !strings.Contains(err.Error(), "monitor connection lost") {
			t.Fatalf("Monitor error = %v, want monitor connection lost", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Monitor did not return after server-side connection loss")
	}
}

func TestClientReadLoopCloseNoPanic(t *testing.T) {
	// Hammer concurrent update notifications against Close() to verify
	// readLoop never panics with send-on-closed-channel.
	for iter := 0; iter < 20; iter++ {
		f := newFakeRPC(t)
		c := NewClient(f.endpoint())
		ready := make(chan struct{}, 1)
		done := make(chan error, 1)
		go func() {
			done <- c.Monitor("OVN_Southbound", map[string][]string{"Chassis": {"name"}},
				func(ch MonitorChanges, initial bool) {
					if initial {
						select {
						case ready <- struct{}{}:
						default:
						}
					}
				})
		}()
		select {
		case <-ready:
		case err := <-done:
			t.Fatalf("iter %d: monitor failed early: %v", iter, err)
		case <-time.After(2 * time.Second):
			t.Fatalf("iter %d: timeout waiting for monitor", iter)
		}
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				f.pushUpdate(map[string]any{
					"Chassis": map[string]any{
						"c-1": map[string]any{"_uuid": []any{"uuid", "c-1"}, "name": "h1"},
					},
				})
			}
		}()
		c.Close()
		wg.Wait()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("iter %d: monitor did not exit after Close", iter)
		}
	}
}

func TestClientMonitorFailsAfterClose(t *testing.T) {
	// Close() is permanent: Monitor must not redial a closed client.
	f := newFakeRPC(t)
	c := NewClient(f.endpoint())
	c.Close()
	err := c.Monitor("OVN_Southbound", map[string][]string{"Chassis": {"name"}},
		func(ch MonitorChanges, initial bool) {})
	if err == nil {
		t.Fatal("Monitor on a closed client must fail")
	}
	if _, monitors := f.counts(); monitors != 0 {
		t.Fatalf("closed client dialled the server: %d monitor requests", monitors)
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

func TestUnmarshalOpsStreaming(t *testing.T) {
	// Streaming decode of the transact result must behave like the old
	// two-pass json.Unmarshal into []json.RawMessage.
	tests := []struct {
		name    string
		keys    []string
		resp    string
		want    map[string][]Row
		wantErr string
	}{
		{
			name: "multi-op reply",
			keys: []string{"sb", "lr"},
			resp: `[{"rows":[{"_uuid":["uuid","a"]}],"error":""},{"rows":[{"_uuid":["uuid","b"]},{"_uuid":["uuid","c"]}],"error":""}]`,
			want: map[string][]Row{
				"sb": {{"_uuid": []any{"uuid", "a"}}},
				"lr": {{"_uuid": []any{"uuid", "b"}}, {"_uuid": []any{"uuid", "c"}}},
			},
		},
		{
			name: "empty results array",
			keys: []string{},
			resp: `[]`,
			want: map[string][]Row{},
		},
		{
			name:    "malformed json",
			keys:    []string{"sb"},
			resp:    `[{"rows":`,
			wantErr: "unexpected EOF",
		},
		{
			name:    "trailing garbage",
			keys:    []string{"sb"},
			resp:    `[{"rows":[],"error":""}] oops`,
			wantErr: "invalid character",
		},
		{
			name: "single-op reply",
			keys: []string{"only"},
			resp: `[{"rows":[],"error":""}]`,
			want: map[string][]Row{"only": {}},
		},
		{
			// Real ovsdb-server frames may end with a newline; the streaming
			// decoder must treat trailing whitespace as EOF, not garbage.
			name: "trailing newline",
			keys: []string{"only"},
			resp: "[{\"rows\":[],\"error\":\"\"}]\n",
			want: map[string][]Row{"only": {}},
		},
		{
			name:    "op-level error",
			keys:    []string{"sb"},
			resp:    `[{"rows":[],"error":"constraint violation"}]`,
			wantErr: "ovsdb op sb: constraint violation",
		},
		{
			name:    "result count mismatch",
			keys:    []string{"a", "b"},
			resp:    `[{"rows":[],"error":""}]`,
			wantErr: "got 1 results, want 2",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := unmarshalOps(tt.keys, json.RawMessage(tt.resp))
			if tt.wantErr != "" {
				if err == nil {
					t.Fatalf("unmarshalOps: nil error, want %q (got %+v)", tt.wantErr, got)
				}
				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("unmarshalOps error: %v, want containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unmarshalOps: %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("unmarshalOps: got %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestSanitizeString(t *testing.T) {
	// Valid strings pass through untouched (fast path); invalid UTF-8 is
	// replaced with U+FFFD exactly like strings.ToValidUTF8 did.
	cases := []struct{ in, want string }{
		{"", ""},
		{"plain", "plain"},
		{"héllo → 世界", "héllo → 世界"},
		{"bad\xff", "bad\uFFFD"},
		{"\xc3\x28", "\uFFFD("},
		{"ok\xc3\xa9", "oké"},
	}
	for _, c := range cases {
		if got := sanitizeString(c.in); got != c.want {
			t.Fatalf("sanitizeString(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// silentOVSDB is a fake server that accepts connections, reads one request
// and never answers: it models a wedged ovsdb-server for budget-expiry
// tests.
type silentOVSDB struct {
	ln net.Listener
}

func newSilentOVSDB(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "ovssilent")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "db.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	s := &silentOVSDB{ln: ln}
	go s.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return "unix:" + sock
}

func (s *silentOVSDB) serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer func() { _ = conn.Close() }()
			// Consume (and discard) requests, answer nothing.
			dec := json.NewDecoder(bufio.NewReader(conn))
			for {
				var req struct {
					Method string            `json:"method"`
					Params []json.RawMessage `json:"params"`
					ID     json.RawMessage   `json:"id"`
				}
				if err := dec.Decode(&req); err != nil {
					return
				}
			}
		}()
	}
}

// TestClientCallContextCancels pins the scrape-budget contract of the
// persistent client: a ctx that expires while the reply is pending aborts
// the wait promptly with a "scrape budget exceeded" error wrapping the ctx
// error, and the cleanup drops the pending entry (a late reply cannot be
// routed to a dead call). A pre-canceled context fails before dialing.
func TestClientCallContextCancels(t *testing.T) {
	ep := newSilentOVSDB(t)
	c := NewClient(ep)
	defer c.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := c.SelectMultiContext(ctx, "OVN_Southbound", map[string]map[string]any{
		"dp": {"op": "select", "where": []any{}, "table": "Datapath_Binding", "columns": []string{"_uuid"}},
	})
	if err == nil {
		t.Fatal("expected budget-exceeded error from the silent server")
	}
	if !strings.Contains(err.Error(), "scrape budget exceeded") ||
		!strings.Contains(err.Error(), "context deadline exceeded") {
		t.Fatalf("error %q should wrap the ctx error as budget exceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("budget expiry took %v; ctx.Done was not selected", elapsed)
	}

	// Pre-canceled context: rejected before any dial. An unsupported
	// endpoint scheme would surface as "unsupported OVSDB endpoint" if the
	// ctx were not checked first.
	canceled, cancel2 := context.WithCancel(context.Background())
	cancel2()
	_, err = NewClient("ssl:never-dialed:6641").SelectMultiContext(canceled, "OVN_Southbound", nil)
	if err == nil || !strings.Contains(err.Error(), "scrape budget exceeded") {
		t.Fatalf("pre-canceled ctx: got %v, want budget-exceeded error", err)
	}
}

// TestOneShotSelectMultiContextDeadline pins the one-shot path's budget
// handling: a pre-canceled context fails before dialing (the unsupported
// scheme is never even reached), proving the ctx check precedes the dial.
func TestOneShotSelectMultiContextDeadline(t *testing.T) {
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := SelectMultiContext(canceled, "ssl:never-dialed:6641", "OVN_Southbound", nil)
	if err == nil || !strings.Contains(err.Error(), "scrape budget exceeded") {
		t.Fatalf("pre-canceled ctx: got %v, want budget-exceeded error", err)
	}
}

// shrinkMonitorTimeouts rescales the monitor timeouts to a test-scale so a
// slow-compose scenario finishes in milliseconds. The scale is one
// atomically-swapped struct, so live reader goroutines never race the
// rescale; Cleanup restores the production values.
func shrinkMonitorTimeouts(t *testing.T) {
	t.Helper()
	t.Cleanup(resetTimeoutScale)
	timeoutScaleP.Store(&timeoutScale{
		readIdle:    100 * time.Millisecond,
		monitorIdle: 100 * time.Millisecond,
		monitorInit: 5 * time.Second,
		monitorEcho: 20 * time.Millisecond,
	})
}

// TestMonitorInitialDumpSurvivesSilentCompose pins the storm-hardening
// deadline contract: while the monitor's initial-dump reply is outstanding,
// the reader deadline is the generous monitorInit, NOT the short
// monitorIdleTimeout. The worst case the 5-minute bound exists for is a
// silent compose: ovsdb-server builds the whole ~35MB dump inside one event
// loop iteration and cannot interleave any frame, so a short deadline tears
// the connection down mid-compose and re-requests the dump — feeding the
// relay-restart storm. (The readLoop's arm-per-iteration on received frames
// with dumpPending set is defense in depth, untestable here.)
func TestMonitorInitialDumpSurvivesSilentCompose(t *testing.T) {
	shrinkMonitorTimeouts(t)
	f := newFakeRPC(t)
	f.setRows("Datapath_Binding", []map[string]any{
		{"_uuid": []any{"uuid", "dp-1"}, "tunnel_key": float64(5)},
	})
	// The dump "composes" silently for 500ms — 5x the (shrunk) idle
	// timeout. Without the dump-pending arm the reader deadline expires
	// mid-compose and the connection dies before the reply.
	f.monitorDelay = 500 * time.Millisecond

	c := NewClient(f.endpoint())
	defer c.Close()

	gotInitial := make(chan MonitorChanges, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- c.Monitor("OVN_Southbound", map[string][]string{"Datapath_Binding": {"_uuid"}},
			func(mc MonitorChanges, initial bool) {
				if initial {
					gotInitial <- mc
				}
			})
	}()

	select {
	case mc := <-gotInitial:
		if len(mc["Datapath_Binding"]) != 1 {
			t.Fatalf("initial dump rows: %v", mc["Datapath_Binding"])
		}
	case err := <-errCh:
		t.Fatalf("monitor failed during slow compose (deadline shrank back to idle): %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("timeout waiting for the initial dump")
	}
}

func TestDialContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := dialContext(ctx, "tcp:127.0.0.1:1")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("dialContext with canceled ctx = %v, want context.Canceled", err)
	}
	_, err = SchemaVersionContext(ctx, "tcp:127.0.0.1:1", "OVN_Southbound")
	if err == nil || !strings.Contains(err.Error(), "scrape budget exceeded") {
		t.Fatalf("SchemaVersionContext canceled ctx = %v, want scrape budget exceeded", err)
	}
}

func TestClientConcurrentEchoAndSelectMultiWrites(t *testing.T) {
	shrinkMonitorTimeouts(t)
	f := newFakeRPC(t)
	f.setRows("Datapath_Binding", []map[string]any{
		{"_uuid": []any{"uuid", "dp-1"}, "tunnel_key": float64(5)},
	})
	c := NewClient(f.endpoint())
	defer c.Close()

	ready := make(chan struct{}, 1)
	monErr := make(chan error, 1)
	go func() {
		monErr <- c.Monitor("OVN_Southbound", map[string][]string{"Datapath_Binding": {"_uuid"}},
			func(_ MonitorChanges, initial bool) {
				if initial {
					select {
					case ready <- struct{}{}:
					default:
					}
				}
			})
	}()
	select {
	case <-ready:
	case err := <-monErr:
		t.Fatalf("monitor failed early: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for monitor")
	}

	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 15; i++ {
				res, err := c.SelectMulti("OVN_Southbound", map[string]map[string]any{
					"dp": {"op": "select", "where": []any{}, "table": "Datapath_Binding", "columns": []string{"_uuid"}},
				})
				if err != nil {
					t.Errorf("SelectMulti: %v", err)
					return
				}
				if len(res["dp"]) != 1 {
					t.Errorf("SelectMulti rows = %d, want 1", len(res["dp"]))
					return
				}
			}
		}()
	}
	wg.Wait()
	c.Close()
	select {
	case err := <-monErr:
		if err == nil || !strings.Contains(err.Error(), "monitor connection lost") {
			t.Fatalf("Monitor exit = %v, want monitor connection lost", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Monitor did not return after Close")
	}
}

type writeFailConn struct {
	net.Conn
	closeOnce sync.Once
	closed    chan struct{}
}

func (w *writeFailConn) Read(b []byte) (int, error) {
	<-w.closed
	return 0, io.EOF
}
func (w *writeFailConn) Write(b []byte) (int, error) {
	return 0, errors.New("injected write failure")
}
func (w *writeFailConn) Close() error {
	w.closeOnce.Do(func() { close(w.closed) })
	return nil
}
func (w *writeFailConn) SetDeadline(t time.Time) error      { return nil }
func (w *writeFailConn) SetReadDeadline(t time.Time) error  { return nil }
func (w *writeFailConn) SetWriteDeadline(t time.Time) error { return nil }

func TestClientMonitorWriteFailureFailsConn(t *testing.T) {
	c := NewClient("unix:/unused")
	defer c.Close()
	wc := &writeFailConn{closed: make(chan struct{})}
	c.mu.Lock()
	c.conn = wc
	go c.readLoop(wc)
	c.mu.Unlock()

	err := c.Monitor("OVN_Southbound", map[string][]string{"Chassis": {"name"}}, func(MonitorChanges, bool) {})
	if err == nil || !strings.Contains(err.Error(), "send monitor") {
		t.Fatalf("Monitor error = %v, want send monitor", err)
	}
	c.mu.Lock()
	leftover := c.conn
	c.mu.Unlock()
	if leftover != nil {
		t.Fatal("Monitor write failure must tear down broken c.conn")
	}
	select {
	case <-wc.closed:
	case <-time.After(time.Second):
		t.Fatal("Monitor write failure did not close conn")
	}
}

func TestRPCErrorObjectOpDetailsAndEchoParams(t *testing.T) {
	dir, err := os.MkdirTemp("", "ovsproto")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "db.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var accepts int
	var mu sync.Mutex
	var echoGot []any
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			accepts++
			mu.Unlock()
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				dec := json.NewDecoder(bufio.NewReader(conn))
				reqNum := 0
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
					case "":
						if string(req.ID) == "88" {
							continue
						}
					case "transact":
						reqNum++
						switch reqNum {
						case 1:
							// Top-level RFC 7047 error object (must not tear down conn).
							b, _ := json.Marshal(map[string]any{
								"result": nil,
								"error":  map[string]any{"error": "syntax error", "details": "bad column"},
								"id":     req.ID,
							})
							_, _ = conn.Write(b)
						case 2:
							// Op-level error with details.
							b, _ := json.Marshal(map[string]any{
								"result": []any{map[string]any{"error": "constraint violation", "details": "dup key"}},
								"error":  nil,
								"id":     req.ID,
							})
							_, _ = conn.Write(b)
						case 3:
							// Send an echo with non-empty params first, verify echoed back, then reply.
							eb, _ := json.Marshal(map[string]any{
								"method": "echo",
								"params": []any{"ping", float64(42)},
								"id":     99,
							})
							_, _ = conn.Write(eb)
							var er struct {
								Result []any           `json:"result"`
								ID     json.RawMessage `json:"id"`
							}
							if err := dec.Decode(&er); err != nil || string(er.ID) != "99" {
								return
							}
							mu.Lock()
							echoGot = er.Result
							mu.Unlock()
							b, _ := json.Marshal(map[string]any{
								"result": []any{map[string]any{"rows": []any{}}},
								"error":  nil,
								"id":     req.ID,
							})
							_, _ = conn.Write(b)
						}
					case "monitor":
						b, _ := json.Marshal(map[string]any{"result": map[string]any{}, "error": nil, "id": req.ID})
						_, _ = conn.Write(b)
						ub, _ := json.Marshal(map[string]any{
							"method": "update3",
							"params": []any{"mon", "00000000-0000-0000-0000-000000000000", map[string]any{
								"Chassis": map[string]any{
									"c-1": map[string]any{"new": map[string]any{"name": "ch1"}},
								},
							}},
							"id": nil,
						})
						_, _ = conn.Write(ub)
					}
				}
			}(conn)
		}
	}()

	ep := "unix:" + sock
	c := NewClient(ep)
	defer c.Close()
	ops := map[string]map[string]any{
		"dp": {"op": "select", "where": []any{}, "table": "Datapath_Binding", "columns": []string{"_uuid"}},
	}

	// 1. Top-level error object preserves error+details and keeps connection open.
	_, err = c.SelectMulti("OVN_Southbound", ops)
	if err == nil || !strings.Contains(err.Error(), "syntax error: bad column") {
		t.Fatalf("req 1 error = %v, want syntax error: bad column", err)
	}
	// 2. Op-level error preserves details.
	_, err = c.SelectMulti("OVN_Southbound", ops)
	if err == nil || !strings.Contains(err.Error(), "constraint violation (dup key)") {
		t.Fatalf("req 2 error = %v, want constraint violation (dup key)", err)
	}
	// 3. Echo params preserved and connection was never re-dialed across 1..3.
	if _, err = c.SelectMulti("OVN_Southbound", ops); err != nil {
		t.Fatalf("req 3 error = %v", err)
	}
	mu.Lock()
	gotAccepts := accepts
	gotEcho := echoGot
	mu.Unlock()
	if gotAccepts != 1 {
		t.Fatalf("accepts = %d, want 1 (application errors must not drop persistent conn)", gotAccepts)
	}
	if len(gotEcho) != 2 || gotEcho[0] != "ping" || gotEcho[1] != float64(42) {
		t.Fatalf("echo params = %#v, want [ping 42]", gotEcho)
	}

	// 4. update3 decodes params[2].
	gotU3 := make(chan MonitorChanges, 2)
	monErr := make(chan error, 1)
	go func() {
		monErr <- c.Monitor("OVN_Southbound", map[string][]string{"Chassis": {"name"}},
			func(mc MonitorChanges, initial bool) {
				if !initial {
					gotU3 <- mc
				}
			})
	}()
	select {
	case mc := <-gotU3:
		if len(mc["Chassis"]["c-1"]) == 0 {
			t.Fatalf("update3 parsed empty row: %+v", mc)
		}
	case err := <-monErr:
		t.Fatalf("monitor failed early: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for update3 notification")
	}

	// 5. One-shot SelectMultiContext answers echo with params and decodes error objects.
	res, err := SelectMultiContext(context.Background(), ep, "OVN_Southbound", ops)
	// First request on the new conn hits reqNum=1 (error object), testing one-shot too.
	if err == nil || !strings.Contains(err.Error(), "syntax error: bad column") {
		t.Fatalf("one-shot error = %v (res=%v), want syntax error: bad column", err, res)
	}

	c.Close()
	select {
	case err := <-monErr:
		if err == nil || !strings.Contains(err.Error(), "monitor connection lost") {
			t.Fatalf("Monitor exit = %v, want monitor connection lost", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Monitor did not return after Close")
	}
}

func TestAsUUIDSingleElementSet(t *testing.T) {
	if got := AsUUID([]any{"set", []any{[]any{"uuid", "u-123"}}}); got != "u-123" {
		t.Fatalf("AsUUID single-element set = %q, want u-123", got)
	}
	if got := AsUUID([]any{"set", []any{}}); got != "" {
		t.Fatalf("AsUUID empty set = %q, want empty", got)
	}
}

func TestAsIntMap(t *testing.T) {
	if got := AsIntMap(nil); len(got) != 0 {
		t.Fatalf("AsIntMap(nil) = %+v, want empty", got)
	}
	if got := AsIntMap("not-a-map"); len(got) != 0 {
		t.Fatalf("AsIntMap(string) = %+v, want empty", got)
	}
	in := []any{"map", []any{
		[]any{"rx_bytes", float64(12345)},
		[]any{"tx_packets", float64(7)},
		[]any{"neg", float64(-5)},
		[]any{"non_num", "abc"},
		[]any{"bad\xffkey", float64(9)},
	}}
	want := map[string]uint64{
		"rx_bytes":     12345,
		"tx_packets":   7,
		"bad\uFFFDkey": 9,
	}
	if got := AsIntMap(in); !reflect.DeepEqual(got, want) {
		t.Fatalf("AsIntMap = %+v, want %+v", got, want)
	}
}

func TestOneShotContextCancelUnblocksAndWrapsErr(t *testing.T) {
	ep := newSilentOVSDB(t)
	ops := map[string]map[string]any{
		"dp": {"op": "select", "where": []any{}, "table": "Datapath_Binding", "columns": []string{"_uuid"}},
	}

	// 1. Mid-flight cancel on SelectMultiContext must unblock immediately and wrap context.Canceled.
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(80*time.Millisecond, cancel)
	start := time.Now()
	_, err := SelectMultiContext(ctx, ep, "OVN_Southbound", ops)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("SelectMultiContext canceled err = %v, want wrapping context.Canceled", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("SelectMultiContext cancel took %v; conn was not closed on ctx cancel", elapsed)
	}

	// 2. Short deadline on SelectMultiContext must wrap context.DeadlineExceeded.
	dlCtx, dlCancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer dlCancel()
	_, err = SelectMultiContext(dlCtx, ep, "OVN_Southbound", ops)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("SelectMultiContext deadline err = %v, want wrapping context.DeadlineExceeded", err)
	}

	// 3. Mid-flight cancel on SchemaVersionContext must unblock immediately and wrap context.Canceled.
	svCtx, svCancel := context.WithCancel(context.Background())
	time.AfterFunc(80*time.Millisecond, svCancel)
	start = time.Now()
	_, err = SchemaVersionContext(svCtx, ep, "OVN_Southbound")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("SchemaVersionContext canceled err = %v, want wrapping context.Canceled", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("SchemaVersionContext cancel took %v", elapsed)
	}
}

func TestClientMonitorCondSinceInitialDeltaAndUpdate3(t *testing.T) {
	dir, err := os.MkdirTemp("", "ovscond")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "db.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var (
		mu       sync.Mutex
		gotSince []string
		gotReqs  []json.RawMessage
	)
	go func() {
		call := 0
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				dec := json.NewDecoder(bufio.NewReader(conn))
				for {
					var req struct {
						Method string            `json:"method"`
						Params []json.RawMessage `json:"params"`
						ID     json.RawMessage   `json:"id"`
					}
					if err := dec.Decode(&req); err != nil {
						return
					}
					if req.Method != "monitor_cond_since" {
						continue
					}
					var since string
					_ = json.Unmarshal(req.Params[3], &since)
					mu.Lock()
					call++
					n := call
					gotSince = append(gotSince, since)
					gotReqs = append(gotReqs, req.Params[2])
					mu.Unlock()
					if n == 1 {
						// First subscribe: found=false -> full initial dump + update3 notification.
						reply, _ := json.Marshal(map[string]any{
							"result": []any{false, "11111111-1111-1111-1111-111111111111", map[string]any{
								"Logical_Flow": map[string]any{
									"lf-1": map[string]any{"initial": map[string]any{"match": "ip4.dst == 203.0.113.7", "actions": "ct_dnat(10.0.0.5);"}},
								},
							}},
							"error": nil,
							"id":    req.ID,
						})
						_, _ = conn.Write(reply)
						upd, _ := json.Marshal(map[string]any{
							"method": "update3",
							"params": []any{"1", "22222222-2222-2222-2222-222222222222", map[string]any{
								"Logical_Flow": map[string]any{
									"lf-2": map[string]any{"insert": map[string]any{"match": "ip4.src == 10.0.0.5", "actions": "ct_snat(203.0.113.7);"}},
								},
							}},
							"id": nil,
						})
						_, _ = conn.Write(upd)
					} else {
						// Reconnect with known txnID: found=true -> delta only (initial=false).
						reply, _ := json.Marshal(map[string]any{
							"result": []any{true, "33333333-3333-3333-3333-333333333333", map[string]any{
								"Logical_Flow": map[string]any{
									"lf-2": map[string]any{"delete": nil},
								},
							}},
							"error": nil,
							"id":    req.ID,
						})
						_, _ = conn.Write(reply)
					}
				}
			}(conn)
		}
	}()

	reqs := map[string][]MonitorTableRequest{
		"Logical_Flow": {
			{
				Columns: []string{"match", "actions", "logical_datapath"},
				Where: []any{
					[]any{"external_ids", "includes", []any{"map", []any{[]any{"stage-name", "lr_in_dnat"}}}},
					[]any{"external_ids", "includes", []any{"map", []any{[]any{"stage-name", "lr_out_snat"}}}},
				},
			},
		},
	}

	type ev struct {
		changes MonitorChanges
		initial bool
		txnID   string
	}
	// Session 1: initial dump (found=false -> initial=true) + update3 delta.
	c1 := NewClient("unix:" + sock)
	evs1 := make(chan ev, 4)
	err1 := make(chan error, 1)
	go func() {
		err1 <- c1.MonitorCond("OVN_Southbound", reqs, "", func(ch MonitorChanges, initial bool, txnID string) {
			evs1 <- ev{ch, initial, txnID}
		})
	}()
	e1 := <-evs1
	if !e1.initial || e1.txnID != "11111111-1111-1111-1111-111111111111" || len(e1.changes["Logical_Flow"]) != 1 {
		t.Fatalf("first event = %+v, want initial=true txn=1111...", e1)
	}
	e2 := <-evs1
	if e2.initial || e2.txnID != "22222222-2222-2222-2222-222222222222" || e2.changes["Logical_Flow"]["lf-2"] == nil {
		t.Fatalf("second event = %+v, want initial=false txn=2222...", e2)
	}
	c1.Close()
	<-err1

	// Session 2: reconnect with txnID=2222... -> server answers found=true -> initial=false.
	c2 := NewClient("unix:" + sock)
	evs2 := make(chan ev, 4)
	err2 := make(chan error, 1)
	go func() {
		err2 <- c2.MonitorCond("OVN_Southbound", reqs, e2.txnID, func(ch MonitorChanges, initial bool, txnID string) {
			evs2 <- ev{ch, initial, txnID}
		})
	}()
	e3 := <-evs2
	if e3.initial || e3.txnID != "33333333-3333-3333-3333-333333333333" || e3.changes["Logical_Flow"]["lf-2"] == nil {
		t.Fatalf("resumed event = %+v, want initial=false txn=3333...", e3)
	}
	c2.Close()
	<-err2

	mu.Lock()
	defer mu.Unlock()
	if len(gotSince) != 2 || gotSince[0] != ZeroUUID || gotSince[1] != "22222222-2222-2222-2222-222222222222" {
		t.Fatalf("since params = %v, want [%s, 2222...]", gotSince, ZeroUUID)
	}
	var decoded map[string][]map[string]any
	if err := json.Unmarshal(gotReqs[0], &decoded); err != nil || len(decoded["Logical_Flow"]) != 1 {
		t.Fatalf("monitor_cond_since requests = %s (err=%v), want 1 Logical_Flow entry", gotReqs[0], err)
	}
	if where, _ := decoded["Logical_Flow"][0]["where"].([]any); len(where) != 2 {
		t.Fatalf("Logical_Flow where = %v, want 2 OR clauses", decoded["Logical_Flow"][0]["where"])
	}
}

func TestClientMonitorCondFallbackOrder(t *testing.T) {
	dir, err := os.MkdirTemp("", "ovscondfb")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "db.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var (
		mu      sync.Mutex
		methods []string
	)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		dec := json.NewDecoder(bufio.NewReader(conn))
		for {
			var req struct {
				Method string          `json:"method"`
				ID     json.RawMessage `json:"id"`
			}
			if err := dec.Decode(&req); err != nil {
				return
			}
			mu.Lock()
			methods = append(methods, req.Method)
			mu.Unlock()
			switch req.Method {
			case "monitor_cond_since", "monitor_cond":
				b, _ := json.Marshal(map[string]any{"result": nil, "error": "unknown method", "id": req.ID})
				_, _ = conn.Write(b)
			case "monitor":
				b, _ := json.Marshal(map[string]any{
					"result": map[string]any{"Chassis": map[string]any{"c1": map[string]any{"new": map[string]any{"name": "ch1"}}}},
					"error":  nil,
					"id":     req.ID,
				})
				_, _ = conn.Write(b)
			}
		}
	}()

	c := NewClient("unix:" + sock)
	got := make(chan bool, 1)
	done := make(chan error, 1)
	go func() {
		done <- c.MonitorCond("OVN_Southbound", map[string][]MonitorTableRequest{
			"Chassis": {{Columns: []string{"name"}}},
		}, "", func(ch MonitorChanges, initial bool, txnID string) {
			if initial && len(ch["Chassis"]) == 1 && txnID == "" {
				got <- true
			}
		})
	}()
	select {
	case <-got:
	case err := <-done:
		t.Fatalf("MonitorCond failed early: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for v1 fallback")
	}
	c.Close()
	<-done

	mu.Lock()
	defer mu.Unlock()
	want := []string{"monitor_cond_since", "monitor_cond", "monitor"}
	if !reflect.DeepEqual(methods, want) {
		t.Fatalf("method fallback sequence = %v, want %v", methods, want)
	}
}

func TestClientMonitorCondSinceEmptyReplyTxnIDError(t *testing.T) {
	dir, err := os.MkdirTemp("", "ovscondempty")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "db.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		dec := json.NewDecoder(bufio.NewReader(conn))
		var req struct {
			ID json.RawMessage `json:"id"`
		}
		if err := dec.Decode(&req); err != nil {
			return
		}
		b, _ := json.Marshal(map[string]any{
			"result": []any{true, "", map[string]any{}},
			"error":  nil,
			"id":     req.ID,
		})
		_, _ = conn.Write(b)
	}()

	c := NewClient("unix:" + sock)
	defer c.Close()
	err = c.MonitorCond("OVN_Southbound", map[string][]MonitorTableRequest{
		"Chassis": {{Columns: []string{"name"}}},
	}, "11111111-1111-1111-1111-111111111111", func(MonitorChanges, bool, string) {})
	if err == nil || !strings.Contains(err.Error(), "empty last_id") {
		t.Fatalf("MonitorCond error = %v, want empty last_id error", err)
	}
}

func TestClientMonitorCondSinceMalformedTupleError(t *testing.T) {
	dir, err := os.MkdirTemp("", "ovscondbadtuple")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "db.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		dec := json.NewDecoder(bufio.NewReader(conn))
		var req struct {
			ID json.RawMessage `json:"id"`
		}
		if err := dec.Decode(&req); err != nil {
			return
		}
		b, _ := json.Marshal(map[string]any{
			"result": []any{true, "11111111-1111-1111-1111-111111111111"},
			"error":  nil,
			"id":     req.ID,
		})
		_, _ = conn.Write(b)
	}()

	c := NewClient("unix:" + sock)
	defer c.Close()
	err = c.MonitorCond("OVN_Southbound", map[string][]MonitorTableRequest{
		"Chassis": {{Columns: []string{"name"}}},
	}, "", func(MonitorChanges, bool, string) {})
	if err == nil || !strings.Contains(err.Error(), "expected 3-element tuple") || strings.Contains(err.Error(), "%!w(<nil>)") {
		t.Fatalf("MonitorCond error = %v, want clean tuple-length error", err)
	}
}

func TestClientMonitorCondRejectsDuplicateColumns(t *testing.T) {
	c := NewClient("unix:/nonexistent.sock")
	defer c.Close()
	err := c.MonitorCond("OVN_Southbound", map[string][]MonitorTableRequest{
		"Logical_Flow": {
			{Columns: []string{"match", "actions"}},
			{Columns: []string{"match", "logical_datapath"}},
		},
	}, "", func(MonitorChanges, bool, string) {})
	if err == nil || !strings.Contains(err.Error(), "mentioned more than once") {
		t.Fatalf("MonitorCond duplicate-column error = %v, want 'mentioned more than once'", err)
	}
}

func TestClientMonitorCondNoV1Fallback(t *testing.T) {
	dir, err := os.MkdirTemp("", "ovsnov1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "db.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var (
		mu      sync.Mutex
		methods []string
	)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		dec := json.NewDecoder(bufio.NewReader(conn))
		for {
			var req struct {
				Method string          `json:"method"`
				ID     json.RawMessage `json:"id"`
			}
			if err := dec.Decode(&req); err != nil {
				return
			}
			mu.Lock()
			methods = append(methods, req.Method)
			mu.Unlock()
			b, _ := json.Marshal(map[string]any{"result": nil, "error": "unknown method", "id": req.ID})
			_, _ = conn.Write(b)
		}
	}()

	c := NewClient("unix:" + sock)
	defer c.Close()
	err = c.MonitorCond("OVN_Southbound", map[string][]MonitorTableRequest{
		"Logical_Flow": {{
			Columns:      []string{"match", "actions", "logical_datapath"},
			Where:        []any{[]any{"external_ids", "includes", []any{"map", []any{[]any{"stage-name", "lr_in_dnat"}}}}},
			NoV1Fallback: true,
		}},
	}, "", func(MonitorChanges, bool, string) {})
	if err == nil || !strings.Contains(err.Error(), "v1 monitor fallback disabled") {
		t.Fatalf("MonitorCond error = %v, want 'v1 monitor fallback disabled'", err)
	}

	mu.Lock()
	defer mu.Unlock()
	want := []string{"monitor_cond_since", "monitor_cond"}
	if !reflect.DeepEqual(methods, want) {
		t.Fatalf("methods tried = %v, want %v (must never fall back to v1 monitor)", methods, want)
	}
}
