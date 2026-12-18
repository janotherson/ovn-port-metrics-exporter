// SPDX-License-Identifier: Apache-2.0

package ovsdbclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ClientOptions configures optional TLS and logging behavior for a Client.
type ClientOptions struct {
	TLSConfig *tls.Config
	Logger    *slog.Logger
}

// Client is a persistent JSON-RPC connection to one OVSDB endpoint.
//
// The one-shot SelectMulti dials, handshakes and closes per call — fine for
// the local unix socket, wasteful for the SB over TCP/WAN (dial + RTT per
// cache miss). A Client keeps the connection open across calls, answers
// server echo requests, retries a failed call once on a fresh connection,
// and can carry an RFC 7047 monitor subscription for incremental updates.
//
// A Client is safe for concurrent use. One Client serves at most one
// Monitor; plain calls and the monitor share the connection.
type Client struct {
	endpoint string
	tlsCfg   *tls.Config
	logger   *slog.Logger
	ctx      context.Context
	cancel   context.CancelFunc

	writeMu sync.Mutex // serializes frame writes (transact, monitor, echoes)

	mu           sync.Mutex
	conn         net.Conn
	readDeadline time.Time
	nextID       uint64
	pending      map[string]chan pendingReply
	updates      chan monitorBatch // monitor subscriber channel; nil otherwise
	// monDumpPending marks the window between sending the monitor request
	// and receiving its initial-dump reply: while set, readLoop arms the
	// generous monitorInit instead of monitorIdle, so echo replies arriving
	// mid-compose (real servers keep answering echoes while composing) cannot
	// shrink the deadline back and tear down a dump the server is still building.
	monDumpPending bool
	closed         bool
	// monitorCause records the teardown cause captured by the teardown
	// that ended the monitor (closed c.updates): EOF, decode/write
	// failure, subscriber overflow — see failConn. Set under mu right
	// before the channel close, read by Monitor after observing it, and
	// cleared at subscribe time: a later teardown (e.g. Close on the
	// already-dead connection) cannot overwrite the first reported cause.
	monitorCause error
}

// MonitorTableRequest describes one monitor-cond-request entry for a table
// (ovsdb-server(7) monitor_cond / monitor_cond_since). Multiple entries in
// Where are OR-combined (disjunction) by ovsdb-server, and ovsdb-server
// (ovsdb/monitor.c) forbids repeating the same column across multiple entries
// for the same table.
// When NoV1Fallback is true on any entry, MonitorCond refuses to fall back
// to RFC 7047 v1 monitor (which ignores Where and would pull the entire
// unfiltered table from a legacy server).
type MonitorTableRequest struct {
	Columns      []string
	Where        []any
	NoV1Fallback bool
}

// ZeroUUID is the RFC 7047 / OVSDB all-zero transaction UUID used on the
// initial monitor_cond_since subscription when no prior txn ID is known.
const ZeroUUID = "00000000-0000-0000-0000-000000000000"

type monitorBatch struct {
	changes MonitorChanges
	txnID   string
}

// pendingReply routes a reply to a waiting call: exactly one of frame/terr.
type pendingReply struct {
	frame rpcFrame
	terr  error // transport failure (connection dropped / reader died)
}

type rpcFrame struct {
	Method string          `json:"method"`
	ID     json.RawMessage `json:"id"`
	Params json.RawMessage `json:"params"`
	Result json.RawMessage `json:"result"`
	Error  json.RawMessage `json:"error"`
}

// MonitorChanges is one RFC 7047 update notification payload:
// table name -> row UUID -> new row (nil = row deleted).
type MonitorChanges map[string]map[string]Row

// NewClient returns a client for "unix:<path>", "tcp:<host>:<port>", or
// "ssl:<host>:<port>". The connection is established lazily on first use and
// re-established after failures.
func NewClient(endpoint string) *Client {
	return NewClientWithOptions(endpoint, ClientOptions{})
}

// NewClientWithTLS returns a client configured with tlsCfg for ssl: endpoints.
func NewClientWithTLS(endpoint string, tlsCfg *tls.Config) *Client {
	return NewClientWithOptions(endpoint, ClientOptions{TLSConfig: tlsCfg})
}

// NewClientWithOptions returns a client configured with opts. A non-nil
// opts.TLSConfig is cloned so subsequent caller mutations cannot race dials.
func NewClientWithOptions(endpoint string, opts ClientOptions) *Client {
	var tlsCfg *tls.Config
	if opts.TLSConfig != nil {
		tlsCfg = opts.TLSConfig.Clone()
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Client{
		endpoint: endpoint,
		tlsCfg:   tlsCfg,
		logger:   opts.Logger,
		ctx:      ctx,
		cancel:   cancel,
		pending:  map[string]chan pendingReply{},
	}
}

func (c *Client) log() *slog.Logger {
	if c.logger != nil {
		return c.logger
	}
	return slog.Default()
}

// Close drops the connection, fails pending calls and ends the monitor loop;
// the client is closed permanently: every later call (and Monitor) fails
// instead of redialling.
func (c *Client) Close() {
	if c.cancel != nil {
		c.cancel()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	c.teardownLocked(fmt.Errorf("client closed"))
}

// teardownLocked closes the current connection, fails all pending calls and
// ends the monitor loop. Caller holds c.mu.
func (c *Client) teardownLocked(cause error) {
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
	}
	c.readDeadline = time.Time{}
	for id, ch := range c.pending {
		ch <- pendingReply{terr: cause}
		delete(c.pending, id)
	}
	if c.updates != nil {
		// Capture the cause BEFORE closing the channel: Monitor reads it
		// right after observing the close, and monitorCause is set only
		// here (once per subscription) — a second no-op teardown before
		// Monitor reads must not overwrite the first cause.
		c.monitorCause = cause
		close(c.updates)
		c.updates = nil
	}
	c.monDumpPending = false
}

func (c *Client) ensureConn(ctx context.Context) (net.Conn, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, fmt.Errorf("client closed")
	}
	if c.conn != nil {
		conn := c.conn
		c.mu.Unlock()
		return conn, nil
	}
	c.mu.Unlock()

	conn, err := dialContextWithTLS(ctx, c.endpoint, c.tlsCfg)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = conn.Close()
		return nil, fmt.Errorf("client closed")
	}
	if c.conn != nil {
		existing := c.conn
		c.mu.Unlock()
		_ = conn.Close()
		return existing, nil
	}
	c.conn = conn
	c.readDeadline = time.Time{}
	// nextID is deliberately never reset: a reconnect must not re-issue ids
	// that are still registered in c.pending, or a late reply would be
	// routed to the wrong caller.
	go c.readLoop(conn)
	c.mu.Unlock()
	return conn, nil
}

// writeFrame serializes frame writes on conn so concurrent transact, monitor
// echo probes, and readLoop echo replies cannot interleave on the wire.
// Never acquires c.mu so blocked writes bounded by writeTimeout never stall
// failConn or pending waiters.
func (c *Client) writeFrame(conn net.Conn, payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	_, err := conn.Write(payload)
	return err
}

// extendReadDeadlineLocked raises conn's read deadline to d when d exceeds
// the active deadline, preventing short calls from shrinking a monitor's
// monitorIdle/monitorInit window. Caller holds c.mu.
func (c *Client) extendReadDeadlineLocked(conn net.Conn, d time.Time) {
	if c.conn == conn && d.After(c.readDeadline) {
		c.readDeadline = d
		_ = conn.SetReadDeadline(d)
	}
}

// writeTimeout bounds every frame write on the connection. Without it a
// stalled/black-holed peer (TCP zero window, dead firewall) blocks the
// writer for the OS retransmit window — and if that writer holds c.mu (or
// is the readLoop itself), it also blocks failConn and every pending call.
const writeTimeout = 10 * time.Second

// timeoutScale holds the reader/monitor deadline scale (see the field docs).
// A single atomically-swapped struct: tests rescale it as a unit without
// racing the reader goroutines that consult it.
type timeoutScale struct {
	// readIdle is how long the reader tolerates silence from the server
	// before declaring the connection wedged (no TCP close, no frames: a
	// frozen ovsdb-server would otherwise serve stale monitor data
	// forever). Long calls extend the deadline for the duration of their
	// reply wait (see call and Monitor); any frame received resets it.
	readIdle time.Duration
	// monitorIdle is the reader deadline while a monitor subscription is
	// active on the connection. A healthy monitor can legitimately stay
	// silent far longer than readIdle: a quiet changelog (and a slow
	// initial dump while the server computes it) must not look like a dead
	// peer. The client's own echo probes (monitorEcho) keep the deadline
	// re-armed and double as active liveness detection.
	monitorIdle time.Duration
	// monitorInit bounds the wait for the monitor's initial full dump. It
	// must cover the WORST legitimate compose time, because tearing the
	// connection down mid-compose wastes the server's work entirely: the
	// dump is recomputed from scratch on the next subscribe. On large-scale
	// SB deployments (tens of thousands of Port_Binding rows, tens of MB of
	// JSON) with N clients subscribing simultaneously after a relay restart
	// the server serializes the composes at seconds of CPU each, so the tail
	// client can legitimately wait minutes. A premature teardown under load
	// is exactly what turns a relay restart into a connect/reset storm —
	// hence the generous bound. While the dump reply is outstanding
	// (monDumpPending) readLoop keeps arming this deadline even for frames
	// received mid-compose; after the dump arrives the deadline drops back
	// to monitorIdle (echo probes keep it re-armed).
	monitorInit time.Duration
	// monitorEcho is how often an active monitor sends an echo request.
	// The replies re-arm the reader deadline and prove the connection is
	// alive in both directions.
	monitorEcho time.Duration
}

var timeoutScaleP atomic.Pointer[timeoutScale]

func timeouts() *timeoutScale { return timeoutScaleP.Load() }

func init() { resetTimeoutScale() }

func resetTimeoutScale() {
	timeoutScaleP.Store(&timeoutScale{
		readIdle:    15 * time.Second,
		monitorIdle: 75 * time.Second,
		monitorInit: 5 * time.Minute,
		monitorEcho: 10 * time.Second,
	})
}

// resettableLimitReader bounds each decoded JSON-RPC frame in readLoop to
// maxOVSDBFrameBytes while allowing arbitrarily many frames over one connection.
type resettableLimitReader struct {
	r io.Reader
	n int64
}

func (l *resettableLimitReader) Read(p []byte) (int, error) {
	if l.n <= 0 {
		return 0, fmt.Errorf("ovsdb frame exceeds %d bytes", maxOVSDBFrameBytes)
	}
	if int64(len(p)) > l.n {
		p = p[:l.n]
	}
	n, err := l.r.Read(p)
	l.n -= int64(n)
	return n, err
}

// readLoop routes incoming frames until the connection breaks: echo requests
// are answered inline, "update" notifications go to the monitor subscriber,
// replies are matched to pending callers by id. A reader whose connection
// was already replaced (reconnect) exits silently.
func (c *Client) readLoop(conn net.Conn) {
	lr := &resettableLimitReader{r: conn, n: maxOVSDBFrameBytes}
	dec := json.NewDecoder(lr)
	for {
		// A monitor subscription may legitimately stay silent (quiet
		// changelog, server busy computing the initial dump): give it the
		// lenient deadline; call traffic gets the tight one. While the
		// initial-dump reply is outstanding the deadline is the generous
		// monitorInit even for frames received mid-compose: real
		// ovsdb-servers keep answering echoes while composing the dump,
		// and re-arming the short idle timeout here would tear down a
		// multi-minute compose anyway (the storm-hardening bug).
		// The state read and the arm happen under c.mu: otherwise an
		// iteration that read monitoring=false could be preempted while
		// Monitor registers and arms monitorInit, then resume and land
		// the tight 15s arm AFTER the 5-min one — killing a fresh conn's
		// silent compose (the exact tail this hardening targets).
		c.mu.Lock()
		if c.conn != conn {
			c.mu.Unlock()
			return
		}
		idle := timeouts().readIdle
		monitoring := c.updates != nil
		dumpPending := c.monDumpPending
		if monitoring {
			idle = timeouts().monitorIdle
			if dumpPending {
				idle = timeouts().monitorInit
			}
		}
		d := time.Now().Add(idle)
		if !dumpPending && len(c.pending) > 0 && c.readDeadline.After(d) {
			d = c.readDeadline
		}
		c.readDeadline = d
		_ = conn.SetReadDeadline(d)
		c.mu.Unlock()
		lr.n = maxOVSDBFrameBytes
		var f rpcFrame
		if err := dec.Decode(&f); err != nil {
			c.failConn(conn, err)
			return
		}
		switch f.Method {
		case "echo":
			// Map-based marshal: a request/reply must not carry zero-value
			// "error"/"result" members — ovsdb jsonrpc classifies any frame
			// with an error member as an error reply and drops the
			// connection as a protocol violation.
			reply, _ := json.Marshal(map[string]any{"result": echoReplyParams(f.Params), "id": f.ID})
			if werr := c.writeFrame(conn, reply); werr != nil {
				c.failConn(conn, werr)
				return
			}
		case "update", "update2", "update3":
			var params []json.RawMessage
			idx := 1
			if f.Method == "update3" {
				idx = 2
			}
			if err := json.Unmarshal(f.Params, &params); err != nil || len(params) <= idx {
				c.log().Warn("ovsdb malformed update notification, resyncing", "endpoint", c.endpoint)
				c.failConn(conn, fmt.Errorf("malformed update notification"))
				return
			}
			var changes MonitorChanges
			if err := json.Unmarshal(params[idx], &changes); err != nil {
				// A batch we cannot decode must NOT be silently dropped:
				// the connection would stay healthy while the replica
				// freezes on stale data (no overflow, no teardown, no
				// resync). Treat it as a protocol violation like the
				// overflow case: the resubscribe re-sends the full dump.
				c.log().Warn("ovsdb undecodable update batch, resyncing", "endpoint", c.endpoint, "err", err)
				c.failConn(conn, fmt.Errorf("undecodable update batch: %w", err))
				return
			}
			var txnID string
			if f.Method == "update3" {
				if err := json.Unmarshal(params[1], &txnID); err != nil {
					c.log().Warn("ovsdb undecodable update3 txn id, resyncing", "endpoint", c.endpoint, "err", err)
					c.failConn(conn, fmt.Errorf("undecodable update3 txn id: %w", err))
					return
				}
			}
			overflow := false
			c.mu.Lock()
			if c.conn == conn && c.updates != nil {
				select {
				case c.updates <- monitorBatch{changes: changes, txnID: txnID}:
				default:
					overflow = true
				}
			}
			c.mu.Unlock()
			if overflow {
				// A slow consumer must not block the reader, and a
				// dropped batch silently corrupts the replica: tear the
				// connection down instead. The monitor ends, the
				// replica falls back to selects, and the resubscribe
				// re-sends the full dump (initial=true) as a resync.
				c.failConn(conn, fmt.Errorf("monitor subscriber overflow"))
				return
			}
		case "":
			c.mu.Lock()
			ch, ok := c.pending[string(f.ID)]
			if ok {
				delete(c.pending, string(f.ID))
			}
			c.mu.Unlock()
			if ok {
				ch <- pendingReply{frame: f}
			}
		default:
			// Server request we do not speak: ignore.
		}
	}
}

// failConn tears down conn only if it is still the current connection: a
// reader for an already-replaced connection must not poison the new one (its
// pending calls and monitor are healthy). When it is current, pending calls
// are failed and the monitor loop is ended.
func (c *Client) failConn(conn net.Conn, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != conn {
		return
	}
	c.teardownLocked(err)
}

// callContext performs one JSON-RPC round trip with one reconnect retry.
// Pass context.Background() when no budget applies; a done ctx aborts the
// wait via the same cleanup path as a timeout — the pending entry is deleted
// and the connection is torn down, so a late reply is dropped as unmatched —
// and the ctx error is wrapped so callers can classify it. A done context is
// not retried: there is no budget left for a reconnect.
func (c *Client) callContext(ctx context.Context, method string, params []any, timeout time.Duration) (json.RawMessage, error) {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("scrape budget exceeded: %w", err)
		}
		conn, err := c.ensureConn(ctx)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, fmt.Errorf("scrape budget exceeded: %w", ctxErr)
			}
			lastErr = fmt.Errorf("dial %s: %w", c.endpoint, err)
			continue
		}
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return nil, fmt.Errorf("client closed")
		}
		if c.conn != conn {
			c.mu.Unlock()
			lastErr = fmt.Errorf("%s: connection closed before send", c.endpoint)
			continue
		}
		c.nextID++
		id := fmt.Sprint(c.nextID)
		payload := mustMarshal(map[string]any{"method": method, "params": params, "id": c.nextID})
		// Register BEFORE writing: the reply may arrive before the write
		// call returns, and the reader would drop it as unmatched.
		ch := make(chan pendingReply, 1)
		c.pending[id] = ch
		c.extendReadDeadlineLocked(conn, time.Now().Add(timeout+timeouts().readIdle))
		c.mu.Unlock()

		werr := c.writeFrame(conn, payload)
		if werr != nil {
			// The conn is dead for every other waiter too (the monitor's
			// pending entry included): go through failConn so they are all
			// failed now instead of hanging, and so a pending monitor
			// subscription is torn down with the conn (leaving it set
			// would wrongly arm the 5-min dump deadline on the next
			// redial's readLoop).
			c.failConn(conn, fmt.Errorf("write failed: %w", werr))
			c.mu.Lock()
			delete(c.pending, id)
			c.mu.Unlock()
			lastErr = werr
			continue
		}

		select {
		case pr := <-ch:
			if pr.terr != nil {
				// Transport failure: reconnect and retry once.
				lastErr = fmt.Errorf("%s: %w", c.endpoint, pr.terr)
				break
			}
			if msg := formatRPCError(pr.frame.Error); msg != "" {
				// An application-level ovsdb error is not a transport
				// failure: no reconnect, no retry.
				return nil, fmt.Errorf("ovsdb error: %s", msg)
			}
			return pr.frame.Result, nil
		case <-ctx.Done():
			// select is pseudo-random when both cases are ready: a reply
			// that raced with the ctx expiry must be honored instead of
			// tearing down a healthy conn for every other waiter.
			select {
			case pr := <-ch:
				if pr.terr != nil {
					lastErr = fmt.Errorf("%s: %w", c.endpoint, pr.terr)
					break
				}
				if msg := formatRPCError(pr.frame.Error); msg != "" {
					return nil, fmt.Errorf("ovsdb error: %s", msg)
				}
				return pr.frame.Result, nil
			default:
				// Scrape budget / request cancellation: same cleanup as the
				// timeout path. When this conn is still the current one, go
				// through failConn: the conn is dead for every waiter on it,
				// and they must be failed now instead of hanging until their
				// own timeouts.
				c.abandonCall(conn, id, ctx.Err())
				return nil, fmt.Errorf("scrape budget exceeded: %w", ctx.Err())
			}
		case <-time.After(timeout):
			c.abandonCall(conn, id, fmt.Errorf("timeout after %s", timeout))
			return nil, fmt.Errorf("timeout after %s", timeout)
		}
	}
	return nil, lastErr
}

// abandonCall removes one pending call and, when conn is still the current
// connection, tears it down via failConn so every other pending waiter
// fails immediately (with their one reconnect retry) instead of hanging on
// a conn this caller just closed.
func (c *Client) abandonCall(conn net.Conn, id string, cause error) {
	c.mu.Lock()
	delete(c.pending, id)
	mine := c.conn == conn
	c.mu.Unlock()
	if mine {
		c.failConn(conn, cause)
	}
}

func mustMarshal(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		// All inputs are JSON-decoded values or plain strings: unreachable.
		panic(err)
	}
	return b
}

// SelectMultiContext performs several SELECT ops against the database in
// one transaction over the persistent connection (one reconnect retry),
// bounded by ctx (the scrape budget): the wait for the reply aborts when
// ctx is done.
func (c *Client) SelectMultiContext(ctx context.Context, database string, ops map[string]map[string]any) (map[string][]Row, error) {
	keys := make([]string, 0, len(ops))
	params := []any{database}
	for k, op := range ops {
		keys = append(keys, k)
		params = append(params, op)
	}
	resp, err := c.callContext(ctx, "transact", params, 30*time.Second)
	if err != nil {
		return nil, err
	}
	return unmarshalOps(keys, resp)
}

// opResult is one element of a transact reply.
type opResult struct {
	Rows    []Row  `json:"rows"`
	Err     string `json:"error"`
	Details string `json:"details"`
}

func unmarshalOps(keys []string, resp json.RawMessage) (map[string][]Row, error) {
	// Stream the ops array token-by-token instead of json.Unmarshal'ing the
	// whole reply into []json.RawMessage: a large initial dump can be tens
	// of MB, and the RawMessage pass re-allocates and memcpy's all of it
	// before any row is decoded. Semantics match the old two-pass decode: a
	// malformed element surfaces as a bare decode error, the result-count
	// check runs before any op-error is reported.
	dec := json.NewDecoder(bytes.NewReader(resp))
	if tok, err := dec.Token(); err != nil {
		return nil, err
	} else if d, ok := tok.(json.Delim); !ok || d != '[' {
		return nil, fmt.Errorf("ovsdb: unexpected transact result: %v", tok)
	}
	ops := make([]opResult, 0, len(keys))
	for dec.More() {
		var opres opResult
		if err := dec.Decode(&opres); err != nil {
			return nil, err
		}
		ops = append(ops, opres)
	}
	if _, err := dec.Token(); err != nil { // consume the closing ']'
		return nil, err
	}
	// json.Unmarshal rejected trailing garbage after the top-level value;
	// hold that line: the next token must be clean EOF.
	if tok, err := dec.Token(); err == nil {
		return nil, fmt.Errorf("ovsdb: trailing data after transact result: %v", tok)
	} else if err != io.EOF {
		return nil, err
	}
	if len(ops) != len(keys) {
		return nil, fmt.Errorf("ovsdb: got %d results, want %d", len(ops), len(keys))
	}
	out := make(map[string][]Row, len(keys))
	for i, k := range keys {
		if ops[i].Err != "" {
			if ops[i].Details != "" {
				return nil, fmt.Errorf("ovsdb op %s: %s (%s)", k, ops[i].Err, ops[i].Details)
			}
			return nil, fmt.Errorf("ovsdb op %s: %s", k, ops[i].Err)
		}
		out[k] = ops[i].Rows
	}
	return out, nil
}

// Monitor subscribes to incremental changes of the given tables
// (RFC 7047 monitor: initial dump + update notifications) and invokes
// onUpdate for every batch. Per RFC 7047 §4.1.5 the monitor method's RESULT
// is the initial full <table-updates>; it is delivered as the first batch
// with initial=true BEFORE any update notification. Update notifications are
// delivered with initial=false. It blocks until the connection fails, then
// returns the error; the caller decides whether to resubscribe.
// Only one Monitor per Client is supported.
func (c *Client) Monitor(database string, tables map[string][]string, onUpdate func(MonitorChanges, bool)) error {
	reqs := make(map[string][]MonitorTableRequest, len(tables))
	for table, cols := range tables {
		reqs[table] = []MonitorTableRequest{{Columns: cols}}
	}
	_, err := c.monitorWithMethod("monitor", database, reqs, "", func(ch MonitorChanges, initial bool, _ string) {
		onUpdate(ch, initial)
	})
	return err
}

// MonitorCond subscribes to incremental changes with server-side where
// conditions (ovsdb-server(7) monitor_cond_since -> monitor_cond -> monitor
// fallback when a server does not implement the newer method, unless any
// table request sets NoV1Fallback).
//
// When monitor_cond_since succeeds with found=true (server resumed from
// lastTxnID without a full initial dump), the first callback runs with
// initial=false; otherwise initial=true delivers the authoritative full dump.
// txnID carries the server's latest transaction UUID when available (empty for
// monitor_cond and v1 monitor).
func (c *Client) MonitorCond(database string, requests map[string][]MonitorTableRequest, lastTxnID string, onUpdate func(changes MonitorChanges, initial bool, txnID string)) error {
	if err := validateCondMonitorRequests(requests); err != nil {
		return err
	}
	methods := []string{"monitor_cond_since", "monitor_cond", "monitor"}
	noV1 := hasNoV1Fallback(requests)
	if noV1 {
		methods = []string{"monitor_cond_since", "monitor_cond"}
	}
	for _, method := range methods {
		unknown, err := c.monitorWithMethod(method, database, requests, lastTxnID, onUpdate)
		if !unknown {
			return err
		}
	}
	if noV1 {
		return fmt.Errorf("ovsdb: server rejected monitor_cond_since and monitor_cond on %s (v1 monitor fallback disabled because server-side where filtering is required)", c.endpoint)
	}
	return fmt.Errorf("ovsdb: server rejected monitor_cond_since, monitor_cond, and monitor on %s", c.endpoint)
}

func hasNoV1Fallback(requests map[string][]MonitorTableRequest) bool {
	for _, list := range requests {
		for _, r := range list {
			if r.NoV1Fallback {
				return true
			}
		}
	}
	return false
}

func validateCondMonitorRequests(requests map[string][]MonitorTableRequest) error {
	tables := make([]string, 0, len(requests))
	for t := range requests {
		tables = append(tables, t)
	}
	sort.Strings(tables)
	for _, table := range tables {
		seen := map[string]bool{}
		for _, entry := range requests[table] {
			for _, col := range entry.Columns {
				if seen[col] {
					return fmt.Errorf("ovsdb monitor %s: column %s mentioned more than once", table, col)
				}
				seen[col] = true
			}
		}
	}
	return nil
}

func buildCondMonitorRequests(requests map[string][]MonitorTableRequest) map[string][]map[string]any {
	sel := map[string]bool{"initial": true, "insert": true, "modify": true, "delete": true}
	out := make(map[string][]map[string]any, len(requests))
	for table, list := range requests {
		arr := make([]map[string]any, 0, len(list))
		for _, r := range list {
			entry := map[string]any{
				"columns": r.Columns,
				"select":  sel,
			}
			if len(r.Where) > 0 {
				entry["where"] = r.Where
			}
			arr = append(arr, entry)
		}
		out[table] = arr
	}
	return out
}

func buildV1MonitorRequests(requests map[string][]MonitorTableRequest) map[string]any {
	sel := map[string]bool{"initial": true, "insert": true, "modify": true, "delete": true}
	out := make(map[string]any, len(requests))
	for table, list := range requests {
		seen := map[string]bool{}
		var cols []string
		for _, r := range list {
			for _, col := range r.Columns {
				if !seen[col] {
					seen[col] = true
					cols = append(cols, col)
				}
			}
		}
		out[table] = map[string]any{
			"columns": cols,
			"select":  sel,
		}
	}
	return out
}

func isUnknownMethodErr(msg string) bool {
	return strings.Contains(strings.ToLower(msg), "unknown method")
}

func (c *Client) monitorWithMethod(method, database string, requests map[string][]MonitorTableRequest, lastTxnID string, onUpdate func(MonitorChanges, bool, string)) (bool, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return false, fmt.Errorf("client closed")
	}
	if c.updates != nil {
		c.mu.Unlock()
		return false, fmt.Errorf("monitor already active on %s", c.endpoint)
	}
	c.mu.Unlock()

	var (
		conn    net.Conn
		ch      chan monitorBatch
		monID   uint64
		payload []byte
		wait    chan pendingReply
	)
	dialCtx := c.ctx
	if dialCtx == nil {
		dialCtx = context.Background()
	}
	for attempt := 0; attempt < 2; attempt++ {
		var err error
		conn, err = c.ensureConn(dialCtx)
		if err != nil {
			return false, fmt.Errorf("dial %s: %w", c.endpoint, err)
		}
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return false, fmt.Errorf("client closed")
		}
		if c.updates != nil {
			c.mu.Unlock()
			return false, fmt.Errorf("monitor already active on %s", c.endpoint)
		}
		if c.conn != conn {
			c.mu.Unlock()
			continue
		}
		ch = make(chan monitorBatch, 256)
		c.updates = ch
		// Fresh subscription: drop any cause captured by a previous one so
		// this monitor reports only its own teardown.
		c.monitorCause = nil
		c.monDumpPending = true
		c.nextID++
		monID = c.nextID
		var params []any
		switch method {
		case "monitor_cond_since":
			since := lastTxnID
			if since == "" {
				since = ZeroUUID
			}
			params = []any{database, fmt.Sprint(monID), buildCondMonitorRequests(requests), since}
		case "monitor_cond":
			params = []any{database, fmt.Sprint(monID), buildCondMonitorRequests(requests)}
		default:
			params = []any{database, fmt.Sprint(monID), buildV1MonitorRequests(requests)}
		}
		payload = mustMarshal(map[string]any{
			"method": method,
			"params": params,
			"id":     monID,
		})
		// Register BEFORE writing (see call()).
		wait = make(chan pendingReply, 1)
		c.pending[fmt.Sprint(monID)] = wait
		c.extendReadDeadlineLocked(conn, time.Now().Add(timeouts().monitorInit))
		c.mu.Unlock()
		break
	}
	if wait == nil {
		return false, fmt.Errorf("%s: connection closed before monitor subscribe", c.endpoint)
	}

	// The reply wait and the reader deadline share monitorInit:
	// the server may legitimately take minutes to compose a large initial
	// dump (tens of thousands of Port_Binding rows, tens of MB of JSON), and
	// a short wait would tear down and discard a dump the server was still
	// building — wasted work that the next subscribe re-requests, feeding
	// the relay-restart storm (see the field's doc). The pre-write arm here is load-bearing on a fresh conn:
	// readLoop starts before c.updates/monDumpPending are set and its first
	// arm is the tight 15s readIdle — without this override a >15s
	// dump compose would kill the conn before the caller's timer. After
	// registration readLoop keeps arming monitorInit until the
	// reply is routed (monDumpPending).
	if err := c.writeFrame(conn, payload); err != nil {
		c.failConn(conn, fmt.Errorf("send monitor: %w", err))
		c.mu.Lock()
		delete(c.pending, fmt.Sprint(monID))
		if c.updates == ch {
			c.updates = nil
			c.monDumpPending = false
		}
		c.mu.Unlock()
		return false, fmt.Errorf("send monitor: %w", err)
	}

	initWait := timeouts().monitorInit
	var pr pendingReply
	clearPendingDump := func() {
		c.mu.Lock()
		if c.updates == ch {
			c.monDumpPending = false
		}
		if c.conn == conn {
			d := time.Now().Add(timeouts().monitorIdle)
			c.readDeadline = d
			_ = conn.SetReadDeadline(d)
		}
		c.mu.Unlock()
	}
	select {
	case pr = <-wait:
		clearPendingDump()
		if pr.terr != nil {
			c.mu.Lock()
			if c.updates == ch {
				c.updates = nil
			}
			c.mu.Unlock()
			return false, fmt.Errorf("%s: %w", c.endpoint, pr.terr)
		}
		if msg := formatRPCError(pr.frame.Error); msg != "" {
			c.mu.Lock()
			if c.updates == ch {
				c.updates = nil
			}
			c.mu.Unlock()
			return isUnknownMethodErr(msg), fmt.Errorf("ovsdb error: %s", msg)
		}
	case <-time.After(initWait):
		// select is pseudo-random when both cases are ready: a dump reply
		// that raced with the timer must be honored instead of tearing
		// down the conn and discarding a dump the server already built
		// (the wasted-compose-work the storm hardening exists to prevent).
		select {
		case pr = <-wait:
			clearPendingDump()
			if pr.terr != nil {
				c.mu.Lock()
				if c.updates == ch {
					c.updates = nil
				}
				c.mu.Unlock()
				return false, fmt.Errorf("%s: %w", c.endpoint, pr.terr)
			}
			if msg := formatRPCError(pr.frame.Error); msg != "" {
				c.mu.Lock()
				if c.updates == ch {
					c.updates = nil
				}
				c.mu.Unlock()
				return isUnknownMethodErr(msg), fmt.Errorf("ovsdb error: %s", msg)
			}
		default:
			// Clear the subscription slot unconditionally (the resubscribe
			// must not hit "monitor already active" even if the conn was
			// already replaced), then fail the conn via abandonCall: that
			// also closes the updates channel and fails concurrent pending
			// calls.
			c.mu.Lock()
			if c.updates == ch {
				c.updates = nil
				c.monDumpPending = false
			}
			c.mu.Unlock()
			c.abandonCall(conn, fmt.Sprint(monID), fmt.Errorf("monitor timeout"))
			return false, fmt.Errorf("monitor timeout on %s", c.endpoint)
		}
	}

	// Deliver the monitor method result first so a subscriber never sees an
	// incremental notification before its base state.
	var (
		initialChanges MonitorChanges
		isInitial      = true
		replyTxnID     string
	)
	if method == "monitor_cond_since" {
		var tuple []json.RawMessage
		if err := json.Unmarshal(pr.frame.Result, &tuple); err != nil {
			c.mu.Lock()
			if c.updates == ch {
				c.updates = nil
			}
			c.mu.Unlock()
			c.failConn(conn, fmt.Errorf("monitor_cond_since result: %w", err))
			return false, fmt.Errorf("monitor_cond_since result: %w", err)
		}
		if len(tuple) != 3 {
			c.mu.Lock()
			if c.updates == ch {
				c.updates = nil
			}
			c.mu.Unlock()
			err := fmt.Errorf("monitor_cond_since result: expected 3-element tuple, got %d", len(tuple))
			c.failConn(conn, err)
			return false, err
		}
		var found bool
		if err := json.Unmarshal(tuple[0], &found); err != nil {
			c.mu.Lock()
			if c.updates == ch {
				c.updates = nil
			}
			c.mu.Unlock()
			c.failConn(conn, fmt.Errorf("monitor_cond_since found: %w", err))
			return false, fmt.Errorf("monitor_cond_since found: %w", err)
		}
		if err := json.Unmarshal(tuple[1], &replyTxnID); err != nil {
			c.mu.Lock()
			if c.updates == ch {
				c.updates = nil
			}
			c.mu.Unlock()
			c.failConn(conn, fmt.Errorf("monitor_cond_since last_id: %w", err))
			return false, fmt.Errorf("monitor_cond_since last_id: %w", err)
		}
		if err := json.Unmarshal(tuple[2], &initialChanges); err != nil {
			c.mu.Lock()
			if c.updates == ch {
				c.updates = nil
			}
			c.mu.Unlock()
			c.failConn(conn, fmt.Errorf("monitor_cond_since dump: %w", err))
			return false, fmt.Errorf("monitor_cond_since dump: %w", err)
		}
		if found && lastTxnID != "" && lastTxnID != ZeroUUID {
			if replyTxnID == "" {
				c.mu.Lock()
				if c.updates == ch {
					c.updates = nil
				}
				c.mu.Unlock()
				err := fmt.Errorf("monitor_cond_since result: found=true with empty last_id")
				c.failConn(conn, err)
				return false, err
			}
			isInitial = false
		}
	} else {
		if err := json.Unmarshal(pr.frame.Result, &initialChanges); err != nil {
			c.mu.Lock()
			if c.updates == ch {
				c.updates = nil
			}
			c.mu.Unlock()
			// Tear the conn down: the server-side monitor would otherwise stay
			// active and the resubscribe on the reused conn would register a
			// second one (readLoop does not match update params[0] to the
			// monitor id). Full resync semantics, same as a malformed batch.
			c.failConn(conn, fmt.Errorf("monitor initial dump: %w", err))
			return false, fmt.Errorf("monitor initial dump: %w", err)
		}
	}
	onUpdate(initialChanges, isInitial, replyTxnID)

	// Serve updates until the connection breaks (failConn closes ch).
	// Echo probes keep traffic flowing both ways: they re-arm the reader
	// deadline, detect a silently dead peer, and hold open NAT/firewall
	// state on long quiet stretches.
	tick := time.NewTicker(timeouts().monitorEcho)
	defer tick.Stop()
	for {
		select {
		case batch, ok := <-ch:
			if !ok {
				// The channel was closed by teardownLocked, which captured
				// the teardown cause in monitorCause (EOF, decode failure,
				// write failure, subscriber overflow) at close time —
				// surface it instead of a generic "connection lost" so the
				// caller's warn log carries the root cause. Reading the
				// captured field (not a mutable "last teardown" one) keeps
				// a later teardown from overwriting the first cause.
				c.mu.Lock()
				cause := c.monitorCause
				c.mu.Unlock()
				if cause != nil {
					return false, fmt.Errorf("monitor connection lost: %s: %w", c.endpoint, cause)
				}
				return false, fmt.Errorf("monitor connection lost: %s", c.endpoint)
			}
			onUpdate(batch.changes, false, batch.txnID)
		case <-tick.C:
			c.mu.Lock()
			c.nextID++
			// Map-based marshal (see the echo reply above): the probe is a
			// request and must not carry result/error members.
			probe, _ := json.Marshal(map[string]any{"method": "echo", "params": []any{}, "id": c.nextID})
			c.mu.Unlock()
			if werr := c.writeFrame(conn, probe); werr != nil {
				c.failConn(conn, werr)
				return false, fmt.Errorf("monitor echo probe: %w", werr)
			}
		}
	}
}

// sharedClients is the package-level registry of persistent clients, keyed
// by endpoint. The local OVS unix socket is the main user: a fresh dial per
// scrape costs an extra round trip for zero benefit.
//
// Process-lifetime singleton by design: clients handed out here are shared
// by every caller of the endpoint and are never removed or recreated, so a
// caller that cycles connections must NOT Close a Shared() client — Close
// would permanently fail it for every other holder (a closed client never
// redials) while the registry keeps serving the same dead instance.
var sharedClients sync.Map // endpoint -> *Client

// Shared returns the persistent client for the endpoint, creating it on
// first use.
func Shared(endpoint string) *Client {
	if v, ok := sharedClients.Load(endpoint); ok {
		return v.(*Client)
	}
	c := NewClient(endpoint)
	actual, _ := sharedClients.LoadOrStore(endpoint, c)
	return actual.(*Client)
}
