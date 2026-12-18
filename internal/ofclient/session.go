// SPDX-License-Identifier: Apache-2.0

package ofclient

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"time"
)

// Session multiplexes concurrent multipart requests over ONE OpenFlow
// connection to a bridge management socket.
//
// The one-shot Dump* functions open a fresh connection per request (dial +
// OFP hello each); a scrape that needs several dumps pays that five times
// over and runs the dumps strictly sequentially. A Session opens one
// connection, exchanges hello once, and serves any number of concurrent
// requests: the single reader goroutine demultiplexes replies by transaction
// id, answers switch echo requests, and wakes the matching caller.
//
// A Session is safe for concurrent use and is intentionally short-lived:
// open one per scrape, Close it at the end (the read-idle deadline bounds a
// wedged switch; a dump whose reply chain exceeds perRequestTimeout is
// failed alone without tearing down the dumps still in flight).

// perRequestTimeout bounds ONE dump's total wait for its reply chain
// (per-dump, not per-piece): the deadline is captured when the request is
// sent and covers the whole REPLY_MORE chain, so a slow but steady stream
// of pieces still fails once the total wait is exhausted. Abandoning a
// request on timeout is safe — do() deletes its waiter on return, so
// readLoop drops late replies as unmatched; the unbounded waiter queue
// means the drop can never overflow anything or wedge the reader.
// Var only so tests can shorten it.
var perRequestTimeout = 30 * time.Second

// writeTimeout bounds a single frame write: OF frames are small, so a
// healthy switch drains them immediately, and a switch that stops reading
// its management socket must not wedge do() or readLoop under writeMu
// forever.
const writeTimeout = 10 * time.Second

// readIdleTimeout is how long readLoop tolerates silence from the switch
// before declaring the connection wedged (same semantics as
// ovsdbclient.readIdleTimeout: no TCP close, no frames — a frozen
// ovs-vswitchd would otherwise serve stale data until the scrape gives up).
// Only frames the session actually consumes reset it (replies routed to a
// live waiter, echo handling): late/unmatched leftovers from abandoned
// dumps must not keep a dead-for-new-work connection alive. Var only so
// tests can shorten it.
var readIdleTimeout = 30 * time.Second

type Session struct {
	conn    net.Conn
	writeMu sync.Mutex // serializes frame writes (requests, echo replies)

	mu      sync.Mutex
	waiters map[uint32]*waiter
	nextXID uint32
	dead    error // first connection-level error, set under mu
}

// waiter receives the replies routed to one in-flight dump xid. push never
// blocks and never fails: readLoop must not be able to wedge or tear down
// the session because one consumer is momentarily slower than the switch.
// A gw-scale multipart chain produces hundreds of pieces; the former
// cap-64 buffered channel overflowed on exactly that (consumer stalled by
// a parallel SB re-select, parse spike or GC) and failAll then killed
// every concurrent dump on the session. The queue is unbounded, but bounded
// in practice by the dump's own reply volume within perRequestTimeout.
// maxWaiterBytes caps one waiter's buffered OpenFlow reply chain so a stalled
// consumer or runaway switch cannot OOM the process. Var so tests can lower it.
var maxWaiterBytes = 256 << 20

type waiter struct {
	mu     sync.Mutex
	queue  []ofReply
	head   int // next unread index in queue
	bytes  int
	capped bool
	notify chan struct{} // cap 1, level-triggered "queue non-empty"
}

func newWaiter() *waiter {
	return &waiter{notify: make(chan struct{}, 1)}
}

// push appends a reply and wakes the consumer. Error replies queue like
// data replies; once a waiter is capped (maxWaiterBytes exceeded) every
// further push is dropped, error replies included — the queued synthetic
// cap error is what the consumer then sees.
func (w *waiter) push(r ofReply) {
	w.mu.Lock()
	if w.capped {
		w.mu.Unlock()
		return
	}
	if r.err == nil && maxWaiterBytes > 0 && w.bytes+len(r.msg) > maxWaiterBytes {
		w.capped = true
		clear(w.queue)
		w.queue = []ofReply{{err: fmt.Errorf("openflow reply queue exceeded %d bytes", maxWaiterBytes)}}
		w.head = 0
		w.bytes = 0
		w.mu.Unlock()
		select {
		case w.notify <- struct{}{}:
		default:
		}
		return
	}
	w.bytes += len(r.msg)
	w.queue = append(w.queue, r)
	w.mu.Unlock()
	// One pending wake-up is enough: the consumer drains the whole queue
	// and only waits again once it observed it empty, so a coalesced
	// notify can never strand a queued reply behind a consumed signal.
	select {
	case w.notify <- struct{}{}:
	default:
	}
}

// pop returns the next queued reply (FIFO), or ok=false when empty.
func (w *waiter) pop() (ofReply, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.head >= len(w.queue) {
		return ofReply{}, false
	}
	r := w.queue[w.head]
	w.queue[w.head] = ofReply{}
	if w.bytes >= len(r.msg) {
		w.bytes -= len(r.msg)
	} else {
		w.bytes = 0
	}
	w.head++
	if w.head == len(w.queue) {
		// Drained: reset in place (or release oversized backing array)
		// instead of retaining popped 64KB buffers across chain restarts.
		if cap(w.queue) > 1024 {
			w.queue = nil
		} else {
			w.queue = w.queue[:0]
		}
		w.head = 0
	} else if w.head >= 256 && w.head >= len(w.queue)/2 {
		n := copy(w.queue, w.queue[w.head:])
		clear(w.queue[n:])
		w.queue = w.queue[:n]
		w.head = 0
	}
	return r, true
}

// ofReply carries one routed OpenFlow message (or a connection error) to the
// goroutine that owns the request xid.
type ofReply struct {
	msg []byte
	err error
}

// OpenSession dials the management socket and completes the OFP hello
// exchange. The dial is bounded by a 5s timeout; afterwards the connection
// is guarded by the per-request timeouts of do() and readLoop's idle
// deadline instead of a single session-wide deadline.
// OpenSessionContext dials the ovsdb mgmt socket and opens a session with
// the dial bounded by ctx: a wedged ovs-vswitchd can no longer consume the
// scrape budget in the 5s dial before any phase timer starts.
func OpenSessionContext(ctx context.Context, sockPath string) (*Session, error) {
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", sockPath)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", sockPath, err)
	}
	s := &Session{conn: conn, waiters: map[uint32]*waiter{}, nextXID: 1}
	if err := s.handshake(ctx); err != nil {
		_ = conn.Close()
		return nil, err
	}
	go s.readLoop()
	return s, nil
}

// Close shuts the connection down; in-flight requests fail with the
// connection error.
func (s *Session) Close() {
	_ = s.conn.Close()
}

func clampDeadline(ctx context.Context, d time.Duration) time.Time {
	dl := time.Now().Add(d)
	if cd, ok := ctx.Deadline(); ok && cd.Before(dl) {
		dl = cd
	}
	return dl
}

func (s *Session) handshake(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("scrape budget exceeded: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { _ = s.conn.Close() })
	defer stop()

	// One-way hello; the switch reply is drained inline (the reader
	// goroutine is not armed yet). Leave ctx expiration to context.AfterFunc
	// above: clamping socket deadlines to the identical ctx.Deadline() would
	// race the context timer and can surface a raw i/o timeout before ctx.Err()
	// is populated.
	hello := make([]byte, 8)
	hello[0] = ofpVersion13
	hello[1] = ofptHello
	binary.BigEndian.PutUint16(hello[2:4], 8)
	binary.BigEndian.PutUint32(hello[4:8], 0)
	if err := s.conn.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("scrape budget exceeded: %w", ctxErr)
		}
		return fmt.Errorf("write deadline: %w", err)
	}
	if _, err := s.conn.Write(hello); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("scrape budget exceeded: %w", ctxErr)
		}
		return fmt.Errorf("send hello: %w", err)
	}
	// The reader goroutine is not armed yet, so arm the initial read
	// deadline here; readLoop re-arms it after every frame.
	if err := s.conn.SetReadDeadline(time.Now().Add(readIdleTimeout)); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("scrape budget exceeded: %w", ctxErr)
		}
		return fmt.Errorf("read deadline: %w", err)
	}
	for {
		msg, err := readMessage(s.conn)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return fmt.Errorf("scrape budget exceeded: %w", ctxErr)
			}
			return fmt.Errorf("hello reply: %w", err)
		}
		switch msg[1] {
		case ofptHello:
			if err := checkHelloVersion(msg); err != nil {
				return err
			}
			_ = stop()
			if ctxErr := ctx.Err(); ctxErr != nil {
				return fmt.Errorf("scrape budget exceeded: %w", ctxErr)
			}
			_ = s.conn.SetReadDeadline(time.Now().Add(readIdleTimeout))
			return nil
		case ofptError:
			if len(msg) < 12 {
				return fmt.Errorf("short ofp_error message: %d bytes", len(msg))
			}
			return fmt.Errorf("unsupported OF version: switch returned error: type=%d code=%d",
				binary.BigEndian.Uint16(msg[8:10]), binary.BigEndian.Uint16(msg[10:12]))
		case ofptEchoRequest:
			_ = s.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
			if err := echoReply(s.conn, msg); err != nil {
				if ctxErr := ctx.Err(); ctxErr != nil {
					return fmt.Errorf("scrape budget exceeded: %w", ctxErr)
				}
				return fmt.Errorf("echo reply: %w", err)
			}
		}
	}
}

// checkHelloVersion verifies that the switch's OFPT_HELLO can speak
// OpenFlow 1.3 (0x04). Real OVS sends a proactive hello announcing its
// highest supported version (e.g. 0x06 / OpenFlow 1.5 on OVS 3.7 with
// protocols=[]); because our requests carry version 0x04, OVS negotiates
// 1.3 per-message. Reject only switches that demonstrably cannot do 1.3:
// a header version below 0x04, or an OFPHET_VERSIONBITMAP element that
// omits bit 4 (1 << 0x04).
func checkHelloVersion(msg []byte) error {
	if msg[0] < ofpVersion13 {
		return fmt.Errorf("unsupported OF version: 0x%02x (need at least 0x%02x)", msg[0], ofpVersion13)
	}
	var (
		hasBitmap        bool
		bitmapSupports13 bool
	)
	for off := 8; off+4 <= len(msg); {
		elemType := binary.BigEndian.Uint16(msg[off : off+2])
		elemLen := int(binary.BigEndian.Uint16(msg[off+2 : off+4]))
		if elemLen < 4 || off+elemLen > len(msg) {
			return fmt.Errorf("malformed hello element: type=%d len=%d at offset=%d of %d", elemType, elemLen, off, len(msg))
		}
		if elemType == ofphetVersionBitmap {
			hasBitmap = true
			// Version 0x04 lives in bitmap word 0 at bit 4 (1 << 0x04 = 0x10).
			if elemLen >= 8 {
				word0 := binary.BigEndian.Uint32(msg[off+4 : off+8])
				if word0&(1<<ofpVersion13) != 0 {
					bitmapSupports13 = true
				}
			}
		}
		// Hello elements are padded to 8-byte boundaries (OpenFlow 1.3+ §7.5.1).
		off += (elemLen + 7) &^ 7
	}
	if hasBitmap && !bitmapSupports13 {
		return fmt.Errorf("unsupported OF version: 0x%02x version bitmap omits 0x%02x", msg[0], ofpVersion13)
	}
	return nil
}

// readLoop demultiplexes incoming frames until the connection breaks. Echo
// requests are answered inline; every other message is routed to the waiter
// of its xid (unmatched messages are dropped, as in the one-shot path).
func (s *Session) readLoop() {
	for {
		msg, err := readMessage(s.conn)
		if err != nil {
			// Includes read-idle expiry: a switch that stops sending
			// entirely is wedged, and the scrape must not hang on it.
			s.failAll(err)
			return
		}
		// The idle deadline is re-armed only for frames the session
		// actually consumes (below): a dribble of unmatched pieces from
		// a timed-out dump must not keep a dead-for-new-work
		// connection alive.
		switch msg[1] {
		case ofptEchoRequest:
			_ = s.conn.SetReadDeadline(time.Now().Add(readIdleTimeout))
			// Serialize with request writes (writeMu); the reader holds
			// no other lock while replying to echoes.
			s.writeMu.Lock()
			// Concurrent SetWriteDeadline from readLoop and do() is safe
			// on net.Conn: last-set-wins per write is fine because each
			// write completes or fails within its own window.
			_ = s.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
			err := echoReply(s.conn, msg)
			s.writeMu.Unlock()
			if err != nil {
				s.failAll(err)
				return
			}
		case ofptHello:
			// Late/duplicate hello reply: ignore (does not re-arm the
			// idle deadline — it is not consumed).
		default:
			if len(msg) < 8 {
				s.failAll(fmt.Errorf("short openflow message: %d bytes", len(msg)))
				return
			}
			xid := binary.BigEndian.Uint32(msg[4:8])
			s.mu.Lock()
			w, ok := s.waiters[xid]
			s.mu.Unlock()
			if ok {
				_ = s.conn.SetReadDeadline(time.Now().Add(readIdleTimeout))
				// Unbounded push: the reader must never block on a slow
				// consumer (head-of-line blocking would stall echo
				// handling and every other xid) and must never fail the
				// session because one waiter lagged — the former
				// cap-64 channel did both under gw-scale reply bursts.
				w.push(ofReply{msg: msg})
			}
			// Unrelated xid (late pieces of an abandoned dump): drop
			// (same semantics as the one-shot path).
			// No idle re-arm: an unmatched frame is not consumed.
		}
	}
}

func (s *Session) failAll(err error) {
	s.mu.Lock()
	if s.dead == nil {
		s.dead = err
	}
	waiters := make([]*waiter, 0, len(s.waiters))
	for xid, w := range s.waiters {
		waiters = append(waiters, w)
		delete(s.waiters, xid)
	}
	s.mu.Unlock()
	// Delivery happens outside the lock and always succeeds: an
	// unbounded queue cannot be full, so failing the connection can
	// never wedge on a lagging or abandoned consumer.
	for _, w := range waiters {
		w.push(ofReply{err: err})
	}
}

// doContext sends one multipart request and consumes its reply chain. It is
// safe to call from multiple goroutines concurrently. Pass
// context.Background() when no budget applies.
func (s *Session) doContext(ctx context.Context, mpType uint16, reqBody []byte, parse func(body []byte) error) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("of dump: scrape budget exceeded: %w", err)
	}
	s.mu.Lock()
	if s.dead != nil {
		err := s.dead
		s.mu.Unlock()
		return err
	}
	xid := s.nextXID
	s.nextXID++
	w := newWaiter()
	s.waiters[xid] = w
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.waiters, xid)
		s.mu.Unlock()
	}()

	// ofp_header(8) + ofp_multipart_request(8) + body; flags = 0
	// (OFPMPF_REQ_MORE must not be set on single-message requests: OVS
	// answers OFPBRC_MULTIPART_REQUEST_TIMEOUT, see ofp-msgs.c).
	req := make([]byte, 16+len(reqBody))
	req[0] = ofpVersion13
	req[1] = ofptMultipartRequest
	binary.BigEndian.PutUint16(req[2:4], uint16(len(req)))
	binary.BigEndian.PutUint32(req[4:8], xid)
	binary.BigEndian.PutUint16(req[8:10], mpType)
	copy(req[16:], reqBody)

	s.writeMu.Lock()
	// Concurrent SetWriteDeadline from do() and readLoop is safe on
	// net.Conn: last-set-wins per write is fine because each write
	// completes or fails within its own window.
	_ = s.conn.SetWriteDeadline(clampDeadline(ctx, writeTimeout))
	_, err := s.conn.Write(req)
	s.writeMu.Unlock()
	if err != nil {
		werr := fmt.Errorf("send multipart request type %d: %w", mpType, err)
		_ = s.conn.Close()
		s.failAll(werr)
		return werr
	}
	// Extend the read-idle window for the newly sent request (bounded by the
	// switch's silence timeout, not starved by prior idle time on the socket).
	_ = s.conn.SetReadDeadline(time.Now().Add(readIdleTimeout))

	// Per-dump deadline: ONE accumulated budget for the whole reply
	// chain, not a fresh timeout per piece (a 65-piece chain dribbling
	// one piece every 20s must still fail). The deadline and the scrape
	// budget are re-checked on every drained piece too: a switch that
	// streams MORE-flagged pieces back-to-back keeps the queue non-empty
	// and would otherwise skip the timer branch indefinitely.
	deadline := time.Now().Add(perRequestTimeout)
	for {
		// Drain the queue first (a notify may be coalesced for several
		// pushes); wait only once it is observed empty.
		r, ok := w.pop()
		if !ok {
			// Timer per iteration holds only the REMAINING budget; the
			// receive path avoids a stray firing timer (timer churn).
			timer := time.NewTimer(time.Until(deadline))
			select {
			case <-w.notify:
				timer.Stop()
				continue
			case <-ctx.Done():
				timer.Stop()
				// Scrape budget / request cancellation: fail this dump
				// alone (same reasoning as the timeout case below).
				return fmt.Errorf("of dump xid %d: scrape budget exceeded: %w", xid, ctx.Err())
			case <-timer.C:
				// Fail this dump alone; do NOT tear the connection down
				// — other dumps may be in flight and healthy. The
				// waiter is deleted on return, so late reply pieces are
				// dropped as unmatched and can never wedge the session.
				return fmt.Errorf("of dump xid %d: request timeout", xid)
			}
		}
		if r.err != nil {
			return r.err
		}
		// Backlog-drain guards (mirror the empty-queue wait above): a
		// never-empty queue must not bypass the per-dump deadline or the
		// scrape budget.
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("of dump xid %d: scrape budget exceeded: %w", xid, err)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("of dump xid %d: request timeout", xid)
		}
		msg := r.msg
		switch msg[1] {
		case ofptError:
			if len(msg) < 12 {
				return fmt.Errorf("short ofp_error message: %d bytes", len(msg))
			}
			return fmt.Errorf("switch returned error: type=%d code=%d",
				binary.BigEndian.Uint16(msg[8:10]), binary.BigEndian.Uint16(msg[10:12]))
		case ofptMultipartReply:
			if len(msg) < 16 {
				return fmt.Errorf("short multipart reply: %d bytes", len(msg))
			}
			if mt := binary.BigEndian.Uint16(msg[8:10]); mt != mpType {
				continue
			}
			if err := parse(msg); err != nil {
				return err
			}
			if binary.BigEndian.Uint16(msg[10:12])&ofpmpfReplyMore == 0 {
				return nil
			}
		default:
			continue
		}
	}
}

// DumpFlowsContext dumps one flow table's stats over the shared connection,
// bounded by ctx (the scrape budget): the dump aborts when ctx is done.
func (s *Session) DumpFlowsContext(ctx context.Context, table uint8) ([]FlowStat, error) {
	var stats []FlowStat
	err := s.doContext(ctx, ofpmpFlow, flowStatsRequestBody(table), func(b []byte) error {
		entries, err := parseFlowStatsReply(b)
		if err != nil {
			return err
		}
		stats = append(stats, entries...)
		return nil
	})
	return stats, err
}

// DumpAllFlowsFilteredContext streams an OFPTT_ALL flow dump and retains
// only entries for which keep returns true (matching entries have their OXM
// byte slices cloned out of the 64 KiB network reply buffer so non-matching
// flows and full reply buffers are released as each piece is decoded).
// counts records the total decoded flow count per table_id across all flows
// (kept and filtered alike). Passing nil keep retains all entries (with cloned
// OXM slices).
func (s *Session) DumpAllFlowsFilteredContext(ctx context.Context, keep func(*FlowStat) bool) ([]FlowStat, map[uint8]int, error) {
	var stats []FlowStat
	counts := map[uint8]int{}
	err := s.doContext(ctx, ofpmpFlow, flowStatsRequestBody(ofpttAll), func(b []byte) error {
		entries, err := parseFlowStatsReply(b)
		if err != nil {
			return err
		}
		for i := range entries {
			e := &entries[i]
			counts[e.TableID]++
			if keep == nil || keep(e) {
				e.Match = cloneOXM(e.Match)
				stats = append(stats, *e)
			}
		}
		return nil
	})
	return stats, counts, err
}

// DumpAllFlowsContext dumps the flow stats of EVERY table of the bridge in
// ONE multipart exchange (OFPMP_FLOW with table_id = OFPTT_ALL), instead of
// one exchange per table; reply entries carry their real source table id in
// FlowStat.TableID. Used by the FIP table auto-detection (a detection pass
// must see all tables at once to pick the unsnat/undnat tables); the
// per-table DumpFlows path stays the steady-state scrape path. The dump
// aborts when ctx is done.
func (s *Session) DumpAllFlowsContext(ctx context.Context) ([]FlowStat, error) {
	var stats []FlowStat
	err := s.doContext(ctx, ofpmpFlow, flowStatsRequestBody(ofpttAll), func(b []byte) error {
		entries, err := parseFlowStatsReply(b)
		if err != nil {
			return err
		}
		stats = append(stats, entries...)
		return nil
	})
	return stats, err
}

// DumpAggregateStatsContext fetches the aggregate over the shared
// connection, bounded by ctx (the scrape budget). table = OFPTT_ALL (0xff)
// aggregates across every table; leaving it 0 would silently cover only
// table 0.
func (s *Session) DumpAggregateStatsContext(ctx context.Context) (AggregateStat, error) {
	var agg AggregateStat
	err := s.doContext(ctx, ofpmpAggregate, flowStatsRequestBody(ofpttAll), func(msg []byte) error {
		return parseAggregateStatsReply(msg, &agg)
	})
	return agg, err
}

// DumpPortStatsContext fetches per-port counters over the shared
// connection, bounded by ctx (the scrape budget).
func (s *Session) DumpPortStatsContext(ctx context.Context) ([]PortStat, error) {
	// ofp_port_stats_request: port_no(4) + pad(4). OFPP_ANY: all ports.
	// A nil body would be rejected by OVS with OFPBRC_BAD_LEN.
	body := make([]byte, 8)
	binary.BigEndian.PutUint32(body[0:4], ofppAny)

	var out []PortStat
	err := s.doContext(ctx, ofpmpPort, body, func(b []byte) error {
		entries, err := parsePortStatsReply(b)
		if err != nil {
			return err
		}
		out = append(out, entries...)
		return nil
	})
	return out, err
}

// DumpTableStatsContext fetches per-table occupancy over the shared
// connection, bounded by ctx (the scrape budget).
func (s *Session) DumpTableStatsContext(ctx context.Context) ([]TableStat, error) {
	var out []TableStat
	err := s.doContext(ctx, ofpmpTable, nil, func(b []byte) error {
		entries, err := parseTableStatsReply(b)
		if err != nil {
			return err
		}
		out = append(out, entries...)
		return nil
	})
	return out, err
}

// flowStatsRequestBody builds the ofp_flow_stats_request body (the
// ofp_aggregate_stats_request has the identical layout):
// ofp_flow_stats_request(32) + empty ofp_match(8) = 40 bytes.
func flowStatsRequestBody(table uint8) []byte {
	body := make([]byte, 40)
	body[0] = table
	binary.BigEndian.PutUint32(body[4:8], ofppAny)  // out_port
	binary.BigEndian.PutUint32(body[8:12], ofppAny) // out_group
	// cookie(16:24) / cookie_mask(24:32) zero
	// match at 32: type=OXM. Empty match length is 4 (nx_pull_raw treats
	// match_len-4 bytes as OXM entries; 8 would parse 4 zero bytes as an
	// unknown field -> OFPBMC_BAD_FIELD). The match block is 8-aligned by
	// 4 bytes of padding.
	binary.BigEndian.PutUint16(body[32:34], ofpmtOXM)
	binary.BigEndian.PutUint16(body[34:36], 4)
	return body
}
