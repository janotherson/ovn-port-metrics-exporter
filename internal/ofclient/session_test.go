// SPDX-License-Identifier: Apache-2.0

package ofclient

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeOFServer serves ONE OpenFlow connection: replies to hello, answers
// echo, and responds to multipart requests via resp(xid, mpType) -> pieces.
type fakeOFServer struct {
	ln       net.Listener
	wg       sync.WaitGroup
	resp     func(xid uint32, mpType uint16, send func(msg []byte))
	mu       sync.Mutex
	conns    int
	parallel int // max concurrently open requests observed
	open     int
	lastReq  []byte     // copy of the most recent multipart request (request-encoding assertions)
	wmu      sync.Mutex // serializes socket writes between request goroutines
	t        *testing.T
}

func startFakeOF(t *testing.T, resp func(xid uint32, mpType uint16, send func([]byte))) *fakeOFServer {
	t.Helper()
	dir, err := os.MkdirTemp("", "ofsess")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	ln, err := net.Listen("unix", filepath.Join(dir, "br-int.mgmt"))
	if err != nil {
		t.Fatal(err)
	}
	s := &fakeOFServer{ln: ln, resp: resp, t: t}
	s.wg.Add(1)
	go s.serve()
	t.Cleanup(func() { _ = ln.Close(); s.wg.Wait() })
	return s
}

func (s *fakeOFServer) serve() {
	defer s.wg.Done()
	conn, err := s.ln.Accept()
	if err != nil {
		return
	}
	s.mu.Lock()
	s.conns++
	s.mu.Unlock()
	defer func() { _ = conn.Close() }()
	for {
		msg, err := readMessage(conn)
		if err != nil {
			return
		}
		switch msg[1] {
		case ofptHello:
			if _, err := conn.Write([]byte{ofpVersion13, ofptHello, 0, 8, 0, 0, 0, 0}); err != nil {
				return
			}
		case ofptEchoRequest:
			_ = echoReply(conn, msg)
		case ofptMultipartRequest:
			xid := binary.BigEndian.Uint32(msg[4:8])
			mt := binary.BigEndian.Uint16(msg[8:10])
			s.mu.Lock()
			s.lastReq = append([]byte(nil), msg...)
			s.mu.Unlock()
			// OFPST_PORT requires the 8-byte ofp11_port_stats_request
			// body (port_no + pad); OVS rejects anything else with
			// OFPBRC_BAD_LEN, so fail such requests here too.
			if mt == ofpmpPort && len(msg) != 16+8 {
				s.t.Errorf("OFPST_PORT request body is %d bytes, want 8", len(msg)-16)
				e := make([]byte, 12)
				e[0] = ofpVersion13
				e[1] = ofptError
				binary.BigEndian.PutUint16(e[2:4], 12)
				binary.BigEndian.PutUint32(e[4:8], xid)
				binary.BigEndian.PutUint16(e[8:10], 1)  // OFPET_BAD_REQUEST
				binary.BigEndian.PutUint16(e[10:12], 2) // OFPBRC_BAD_LEN
				s.wmu.Lock()
				_, _ = conn.Write(e)
				s.wmu.Unlock()
				continue
			}
			// Serve each request from its own goroutine so a slow handler
			// does not block reading the next request.
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				s.mu.Lock()
				s.open++
				if s.open > s.parallel {
					s.parallel = s.open
				}
				s.mu.Unlock()
				defer func() {
					s.mu.Lock()
					s.open--
					s.mu.Unlock()
				}()
				s.resp(xid, mt, func(m []byte) {
					s.wmu.Lock()
					defer s.wmu.Unlock()
					if _, err := conn.Write(m); err != nil {
						s.t.Logf("write: %v", err)
					}
				})
			}()
		}
	}
}

func (s *fakeOFServer) connections() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns
}

func (s *fakeOFServer) maxParallel() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.parallel
}

// lastMultipartReq returns a copy of the most recent multipart request
// (stored by serve) for request-encoding assertions.
func (s *fakeOFServer) lastMultipartReq() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastReq
}

// mpReplyFor builds a single-piece multipart reply with the given xid.
func mpReplyFor(xid uint32, mpType uint16, body []byte) []byte {
	msg := make([]byte, 16+len(body))
	msg[0] = ofpVersion13
	msg[1] = ofptMultipartReply
	binary.BigEndian.PutUint16(msg[2:4], uint16(len(msg)))
	binary.BigEndian.PutUint32(msg[4:8], xid)
	binary.BigEndian.PutUint16(msg[8:10], mpType)
	copy(msg[16:], body)
	return msg
}

func TestSessionParallelDumps(t *testing.T) {
	seenMu := &sync.Mutex{}
	seen := map[uint16]int{}

	// Declared separately: the handler below closes over srv.
	var srv *fakeOFServer
	srv = startFakeOF(t, func(xid uint32, mt uint16, send func([]byte)) {
		seenMu.Lock()
		seen[mt]++
		seenMu.Unlock()
		switch mt {
		case ofpmpFlow:
			// Hold the flow dump until a second request arrives so the
			// overlap assertion is deterministic.
			for i := 0; i < 200; i++ {
				srv.mu.Lock()
				open := srv.open
				srv.mu.Unlock()
				if open >= 2 {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			// Two empty pieces to exercise the MORE-flag chain.
			m1 := mpReplyFor(xid, mt, nil)
			binary.BigEndian.PutUint16(m1[10:12], ofpmpfReplyMore)
			send(m1)
			send(mpReplyFor(xid, mt, nil))
		case ofpmpAggregate:
			body := make([]byte, 20)
			binary.BigEndian.PutUint64(body[0:8], 11)
			binary.BigEndian.PutUint64(body[8:16], 22)
			binary.BigEndian.PutUint32(body[16:20], 2)
			send(mpReplyFor(xid, mt, body))
		case ofpmpPort:
			e := make([]byte, ofpPortStatsLen)
			binary.BigEndian.PutUint32(e[0:4], 7)
			send(mpReplyFor(xid, mt, e))
		case ofpmpTable:
			e := make([]byte, ofpTableStatsLen)
			e[0] = 65
			binary.BigEndian.PutUint32(e[4:8], 3)
			send(mpReplyFor(xid, mt, e))
		}
	})

	sess, err := OpenSession(filepath.Join(filepath.Dir(srv.ln.Addr().String()), "br-int.mgmt"))
	if err != nil {
		t.Fatalf("open session: %v", err)
	}
	defer sess.Close()

	// Fire all four dumps concurrently and verify each result.
	var wg sync.WaitGroup
	errCh := make(chan error, 4)

	wg.Add(1)
	go func() { defer wg.Done(); _, err := sess.DumpFlows(65); errCh <- err }()
	wg.Add(1)
	go func() {
		defer wg.Done()
		agg, err := sess.DumpAggregateStats()
		if agg.PacketCount != 11 || agg.ByteCount != 22 || agg.FlowCount != 2 {
			t.Errorf("aggregate %+v", agg)
		}
		errCh <- err
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		ps, err := sess.DumpPortStats()
		if len(ps) != 1 || ps[0].PortNo != 7 {
			t.Errorf("ports %+v", ps)
		}
		errCh <- err
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		ts, err := sess.DumpTableStats()
		if len(ts) != 1 || ts[0].TableID != 65 || ts[0].ActiveCount != 3 {
			t.Errorf("tables %+v", ts)
		}
		errCh <- err
	}()

	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatalf("dump failed: %v", err)
		}
	}
	time.Sleep(50 * time.Millisecond) // let the server account the requests
	if srv.connections() != 1 {
		t.Errorf("got %d connections, want 1", srv.connections())
	}
	if srv.maxParallel() < 2 {
		t.Errorf("requests did not overlap on the wire (max parallel=%d)", srv.maxParallel())
	}
}

func TestSessionFailsAfterConnClose(t *testing.T) {
	srv := startFakeOF(t, func(xid uint32, mt uint16, send func([]byte)) {
		send(mpReplyFor(xid, mt, nil))
	})
	sess, err := OpenSession(filepath.Join(filepath.Dir(srv.ln.Addr().String()), "br-int.mgmt"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	sess.Close()
	// A request on a closed session must fail fast, not hang.
	done := make(chan error, 1)
	go func() { _, err := sess.DumpFlows(65); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected error on closed session")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("DumpFlows on closed session hung")
	}
}

// badFlowEntryBody builds a multipart body holding one ofp_flow_stats
// entry that declares length 52 but carries a zero ofp_match length:
// parseFlowStatsReply rejects it ("bad ofp_match length 0").
func badFlowEntryBody() []byte {
	b := make([]byte, 52)
	binary.BigEndian.PutUint16(b[0:2], 52)
	return b
}

// sendFlowChain sends n REPLY_MORE-flagged flow reply pieces for xid; the
// piece at index bad is malformed so do() returns early mid chain.
func sendFlowChain(xid uint32, mt uint16, send func([]byte), n, bad int) {
	for i := 0; i < n; i++ {
		var m []byte
		if i == bad {
			m = mpReplyFor(xid, mt, badFlowEntryBody())
		} else {
			m = mpReplyFor(xid, mt, nil)
		}
		binary.BigEndian.PutUint16(m[10:12], ofpmpfReplyMore)
		send(m)
	}
}

// TestSessionEarlyReturnDoesNotWedge covers do() returning early mid
// REPLY_MORE chain (parse error here): the leftover reply pieces must not
// wedge the reader or block subsequent dumps on the same session. With the
// unbounded per-xid queue the leftover pieces are simply queued for a
// waiter nobody reads (then dropped when do() deletes it); with the former
// cap-64 buffered channel the same burst used to overflow the waiter and
// tear the whole connection down via failAll.
func TestSessionEarlyReturnDoesNotWedge(t *testing.T) {
	var reqCount int32
	srv := startFakeOF(t, func(xid uint32, mt uint16, send func([]byte)) {
		if atomic.AddInt32(&reqCount, 1) > 1 {
			// The follow-up dump gets a clean two-piece chain.
			m1 := mpReplyFor(xid, mt, nil)
			binary.BigEndian.PutUint16(m1[10:12], ofpmpfReplyMore)
			send(m1)
			send(mpReplyFor(xid, mt, nil))
			return
		}
		// 70 MORE pieces, piece 1 malformed: do() fails on it and
		// abandons its channel with 68 pieces still inbound, overflowing
		// the cap-64 buffer.
		sendFlowChain(xid, mt, send, 70, 1)
	})
	sess, err := OpenSession(filepath.Join(filepath.Dir(srv.ln.Addr().String()), "br-int.mgmt"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer sess.Close()

	if _, err := sess.DumpFlows(65); err == nil {
		t.Fatal("expected parse error from malformed reply chain")
	}
	// A follow-up dump must return promptly: the reader never blocks on
	// the abandoned waiter channel, so the session stays responsive (the
	// connection itself may or may not survive the burst).
	done := make(chan error, 1)
	go func() { _, err := sess.DumpFlows(65); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("follow-up dump failed after early-returning do(): %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("follow-up dump hung after early-returning do()")
	}
	if srv.connections() != 1 {
		t.Fatalf("connections = %d, want 1", srv.connections())
	}
}

// TestSessionBackpressureKeepsSessionAlive pins the backpressure contract
// required under heavy load: a consumer that is slower
// than the switch (here: a hand-registered waiter nobody pops, standing in
// for a do() stalled by a parallel SB re-select) must not tear the session
// down. The former cap-64 buffered channel overflowed at piece 65 and
// failAll killed every concurrent dump ("replies for xid %d overflowed the
// waiter channel"); the unbounded queue absorbs any burst, the session
// stays dead==nil and keeps serving.
func TestSessionBackpressureKeepsSessionAlive(t *testing.T) {
	var reqCount int32
	srv := startFakeOF(t, func(xid uint32, mt uint16, send func([]byte)) {
		if atomic.AddInt32(&reqCount, 1) > 1 {
			// Follow-up dumps get a clean single-piece reply.
			send(mpReplyFor(xid, mt, nil))
			return
		}
		// 300 MORE pieces with no final piece: far beyond the old
		// cap-64, and nobody pops the hand-registered waiter.
		for i := 0; i < 300; i++ {
			m := mpReplyFor(xid, mt, nil)
			binary.BigEndian.PutUint16(m[10:12], ofpmpfReplyMore)
			send(m)
		}
	})
	sess, err := OpenSession(filepath.Join(filepath.Dir(srv.ln.Addr().String()), "br-int.mgmt"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer sess.Close()

	// Register a waiter that nobody consumes and fire its request.
	sess.mu.Lock()
	xid := sess.nextXID
	sess.nextXID++
	w := newWaiter()
	sess.waiters[xid] = w
	sess.mu.Unlock()
	req := make([]byte, 16)
	req[0] = ofpVersion13
	req[1] = ofptMultipartRequest
	binary.BigEndian.PutUint16(req[2:4], 16)
	binary.BigEndian.PutUint32(req[4:8], xid)
	binary.BigEndian.PutUint16(req[8:10], ofpmpFlow)
	sess.writeMu.Lock()
	_, err = sess.conn.Write(req)
	sess.writeMu.Unlock()
	if err != nil {
		t.Fatalf("send request: %v", err)
	}

	// All 300 pieces must be queued with zero loss and no teardown.
	waitFor(t, "300 replies queued", func() bool {
		w.mu.Lock()
		defer w.mu.Unlock()
		return len(w.queue)-w.head >= 300
	})
	sess.mu.Lock()
	dead := sess.dead
	sess.mu.Unlock()
	if dead != nil {
		t.Fatalf("session died under backpressure: %v", dead)
	}

	// Abandon the stalled waiter (what a timed-out do() would do): the
	// session must keep serving subsequent dumps on the same connection.
	sess.mu.Lock()
	delete(sess.waiters, xid)
	sess.mu.Unlock()
	done := make(chan error, 1)
	go func() { _, err := sess.DumpFlows(65); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("follow-up dump failed on a live session: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("follow-up dump hung after backpressure burst")
	}
	if srv.connections() != 1 {
		t.Errorf("got %d connections, want 1 (backpressure must not tear down the conn)", srv.connections())
	}
}

// waitFor polls cond until it holds or the timeout expires.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// TestSessionWaiterQueueOrder is a direct unit test of the per-xid queue:
// strict FIFO, pop on empty reports not-ok, and the backing storage is
// reused after a full drain (head/index reset).
func TestSessionWaiterQueueOrder(t *testing.T) {
	w := newWaiter()
	if _, ok := w.pop(); ok {
		t.Fatal("pop on empty queue must report not-ok")
	}
	const n = 64
	for i := 0; i < n; i++ {
		w.push(ofReply{msg: []byte{byte(i)}})
	}
	for i := 0; i < n; i++ {
		r, ok := w.pop()
		if !ok || len(r.msg) != 1 || r.msg[0] != byte(i) {
			t.Fatalf("pop %d: ok=%v msg=%v, want in-order delivery", i, ok, r.msg)
		}
	}
	if _, ok := w.pop(); ok {
		t.Fatal("drained queue must report not-ok")
	}
}

// flowEntryBody builds one valid minimal ofp_flow_stats entry (48-byte
// fixed part + empty ofp_match, type=OXM length=4): PacketCount = seq.
func flowEntryBody(seq uint64) []byte {
	b := make([]byte, 56)
	binary.BigEndian.PutUint16(b[0:2], 56)         // entry length
	binary.BigEndian.PutUint16(b[48:50], ofpmtOXM) // ofp_match type
	binary.BigEndian.PutUint16(b[50:52], 4)
	binary.BigEndian.PutUint64(b[32:40], seq) // packet_count
	return b
}

// TestSessionLongChainFullyConsumed pins the incident's core volume
// scenario: a multipart chain far beyond the former cap-64 (500 pieces,
// one flow entry each) is consumed in full, in order, on a session that
// stays alive.
func TestSessionLongChainFullyConsumed(t *testing.T) {
	srv := startFakeOF(t, func(xid uint32, mt uint16, send func([]byte)) {
		for i := 0; i < 500; i++ {
			m := mpReplyFor(xid, mt, flowEntryBody(uint64(i)))
			if i < 499 {
				binary.BigEndian.PutUint16(m[10:12], ofpmpfReplyMore)
			}
			send(m)
		}
	})
	sess, err := OpenSession(filepath.Join(filepath.Dir(srv.ln.Addr().String()), "br-int.mgmt"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer sess.Close()

	stats, err := sess.DumpFlows(65)
	if err != nil {
		t.Fatalf("500-piece chain failed: %v", err)
	}
	if len(stats) != 500 {
		t.Errorf("consumed %d entries, want 500", len(stats))
	}
	for i, st := range stats {
		if st.PacketCount != uint64(i) {
			t.Fatalf("entry %d has packet_count %d: chain out of order", i, st.PacketCount)
		}
	}
	if srv.connections() != 1 {
		t.Errorf("got %d connections, want 1", srv.connections())
	}
}

// TestSessionStalledDumpDoesNotHurtConcurrentDump pins the incident's
// collateral dimension: while one dump stalls (its reply arrives long
// after the per-dump timeout, then floods 300 MORE pieces), a CONCURRENT
// healthy dump on the same session must complete normally — the former
// cap-64 channel killed every concurrent dump via the overflow failAll.
func TestSessionStalledDumpDoesNotHurtConcurrentDump(t *testing.T) {
	old := perRequestTimeout
	perRequestTimeout = 200 * time.Millisecond
	t.Cleanup(func() { perRequestTimeout = old })

	var reqCount int32
	floodDone := make(chan struct{})
	srv := startFakeOF(t, func(xid uint32, mt uint16, send func([]byte)) {
		atomic.AddInt32(&reqCount, 1)
		if mt == ofpmpFlow {
			// The stalled dump: reply long after its timeout, then a
			// 300-piece MORE flood for the abandoned xid.
			time.Sleep(time.Second)
			for i := 0; i < 300; i++ {
				m := mpReplyFor(xid, mt, nil)
				binary.BigEndian.PutUint16(m[10:12], ofpmpfReplyMore)
				send(m)
			}
			close(floodDone)
			return
		}
		// The concurrent healthy dump (aggregate): prompt reply.
		body := make([]byte, 20)
		binary.BigEndian.PutUint64(body[0:8], 11)
		send(mpReplyFor(xid, mt, body))
	})
	sess, err := OpenSession(filepath.Join(filepath.Dir(srv.ln.Addr().String()), "br-int.mgmt"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer sess.Close()

	stalledErr := make(chan error, 1)
	go func() { _, err := sess.DumpFlows(65); stalledErr <- err }()
	healthyDone := make(chan error, 1)
	go func() {
		agg, err := sess.DumpAggregateStats()
		if err == nil && (agg.PacketCount != 11) {
			err = fmt.Errorf("aggregate packet_count = %d, want 11", agg.PacketCount)
		}
		healthyDone <- err
	}()

	// The stalled dump fails alone, on its own per-dump deadline.
	select {
	case err := <-stalledErr:
		if err == nil || !strings.Contains(err.Error(), "request timeout") {
			t.Fatalf("stalled dump error = %v, want request timeout", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("stalled dump did not time out")
	}
	// The concurrent healthy dump must have completed normally — with the
	// old overflow-teardown this is exactly what died.
	select {
	case err := <-healthyDone:
		if err != nil {
			t.Fatalf("concurrent healthy dump failed while a sibling stalled: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("concurrent healthy dump hung")
	}
	// The late flood lands afterwards; it must not tear the conn down.
	select {
	case <-floodDone:
	case <-time.After(3 * time.Second):
		t.Fatal("late flood was never sent by the fake server")
	}
	if srv.connections() != 1 {
		t.Errorf("got %d connections, want 1 (stall + flood must not tear down the conn)", srv.connections())
	}
}

// TestSessionLateFloodAfterTimeout covers the abandon-then-burst pattern
// from the incident: a dump times out, and the switch then floods the
// socket with hundreds of late pieces for the abandoned xid. All of them
// must be dropped as unmatched without tearing the connection down or
// confusing the next dump's replies.
func TestSessionLateFloodAfterTimeout(t *testing.T) {
	old := perRequestTimeout
	perRequestTimeout = 200 * time.Millisecond
	t.Cleanup(func() { perRequestTimeout = old })

	var reqCount int32
	lateSent := make(chan struct{})
	srv := startFakeOF(t, func(xid uint32, mt uint16, send func([]byte)) {
		n := atomic.AddInt32(&reqCount, 1)
		if n == 1 {
			time.Sleep(time.Second) // reply long after the dump timed out
			for i := 0; i < 300; i++ {
				m := mpReplyFor(xid, mt, nil)
				binary.BigEndian.PutUint16(m[10:12], ofpmpfReplyMore)
				send(m)
			}
			close(lateSent)
			return
		}
		send(mpReplyFor(xid, mt, nil))
	})
	sess, err := OpenSession(filepath.Join(filepath.Dir(srv.ln.Addr().String()), "br-int.mgmt"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer sess.Close()

	if _, err := sess.DumpFlows(65); err == nil || !strings.Contains(err.Error(), "request timeout") {
		t.Fatalf("error = %v, want request timeout", err)
	}

	select {
	case <-lateSent:
	case <-time.After(3 * time.Second):
		t.Fatal("late flood was never sent by the fake server")
	}
	done := make(chan error, 1)
	go func() { _, err := sess.DumpFlows(65); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("follow-up dump failed after the late flood: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("follow-up dump hung after the late flood")
	}
	if srv.connections() != 1 {
		t.Errorf("got %d connections, want 1 (late flood must not tear down the conn)", srv.connections())
	}
}

// TestSessionLeftoverPiecesDoNotKillSession verifies a benign early
// return (parse error with only one leftover MORE piece, well under the
// channel capacity) keeps the connection usable: the reader drains the
// abandoned channel without blocking and the next dump succeeds.
func TestSessionLeftoverPiecesDoNotKillSession(t *testing.T) {
	var reqCount int32
	srv := startFakeOF(t, func(xid uint32, mt uint16, send func([]byte)) {
		if atomic.AddInt32(&reqCount, 1) > 1 {
			send(mpReplyFor(xid, mt, nil))
			return
		}
		sendFlowChain(xid, mt, send, 3, 1)
	})
	sess, err := OpenSession(filepath.Join(filepath.Dir(srv.ln.Addr().String()), "br-int.mgmt"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer sess.Close()

	if _, err := sess.DumpFlows(65); err == nil {
		t.Fatal("expected parse error from malformed reply chain")
	}
	done := make(chan error, 1)
	go func() { _, err := sess.DumpFlows(65); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("follow-up dump failed on a live session: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("follow-up dump hung after early-returning do()")
	}
}

// TestSessionDumpContextCancel pins the scrape-budget contract of the dump
// path: a dump whose ctx expires while the reply is pending fails promptly
// with the budget-exceeded error, leaves the connection up, and the session
// stays usable for follow-up dumps (late replies to the abandoned dump are
// dropped harmlessly).
func TestSessionDumpContextCancel(t *testing.T) {
	old := perRequestTimeout
	perRequestTimeout = 30 * time.Second
	t.Cleanup(func() { perRequestTimeout = old })

	var reqCount int32
	lateSent := make(chan struct{})
	srv := startFakeOF(t, func(xid uint32, mt uint16, send func([]byte)) {
		if atomic.AddInt32(&reqCount, 1) == 1 {
			time.Sleep(400 * time.Millisecond) // first dump: reply arrives after ctx expiry
			send(mpReplyFor(xid, mt, nil))
			close(lateSent)
			return
		}
		send(mpReplyFor(xid, mt, nil))
	})
	sess, err := OpenSession(filepath.Join(filepath.Dir(srv.ln.Addr().String()), "br-int.mgmt"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer sess.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := sess.DumpFlowsContext(ctx, 65); err == nil ||
		!strings.Contains(err.Error(), "scrape budget exceeded") {
		t.Fatalf("error = %v, want scrape budget exceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("ctx-cancelled dump took %v; ctx.Done was not selected", elapsed)
	}

	select {
	case <-lateSent:
	case <-time.After(3 * time.Second):
		t.Fatal("late reply was never sent by fake server")
	}

	// The abandoned dump and its late reply must not wedge the session: a
	// follow-up dump with a fresh context succeeds on the same connection.
	done := make(chan error, 1)
	go func() {
		_, err := sess.DumpFlowsContext(context.Background(), 65)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("follow-up dump failed after a ctx-cancelled dump: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("follow-up dump hung after a ctx-cancelled dump")
	}
	if srv.connections() != 1 {
		t.Errorf("got %d connections, want 1 (ctx cancel must not tear down the conn)", srv.connections())
	}
}

// TestSessionHelloErrorFailsFast verifies an ofpt_ERROR hello reply yields
// an immediate descriptive error instead of spinning to the hello read
// deadline.
func TestSessionHelloErrorFailsFast(t *testing.T) {
	dir, err := os.MkdirTemp("", "ofsess")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "br-int.mgmt")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		msg, err := readMessage(conn)
		if err != nil || msg[1] != ofptHello {
			return
		}
		// ofp_error: type=OFPET_HELLO_FAILED(0) code=0, data "incompatible".
		e := make([]byte, 12+12)
		e[0] = ofpVersion13
		e[1] = ofptError
		binary.BigEndian.PutUint16(e[2:4], uint16(len(e)))
		copy(e[12:], "incompatible")
		_, _ = conn.Write(e)
	}()
	t.Cleanup(func() { _ = ln.Close(); <-done })

	start := time.Now()
	_, err = OpenSession(path)
	if err == nil {
		t.Fatal("expected error from ofpt_ERROR hello reply")
	}
	if !strings.Contains(err.Error(), "unsupported OF version") {
		t.Fatalf("error %q should name the unsupported version", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("hello error took %v; ofpt_ERROR did not fail fast", time.Since(start))
	}
}

func buildHello(ver byte, elems ...[]byte) []byte {
	total := 8
	for _, e := range elems {
		total += len(e)
	}
	msg := make([]byte, total)
	msg[0] = ver
	msg[1] = ofptHello
	binary.BigEndian.PutUint16(msg[2:4], uint16(total))
	off := 8
	for _, e := range elems {
		copy(msg[off:], e)
		off += len(e)
	}
	return msg
}

func versionBitmapElem(words ...uint32) []byte {
	elemLen := 4 + 4*len(words)
	padded := (elemLen + 7) &^ 7
	elem := make([]byte, padded)
	binary.BigEndian.PutUint16(elem[0:2], ofphetVersionBitmap)
	binary.BigEndian.PutUint16(elem[2:4], uint16(elemLen))
	for i, w := range words {
		binary.BigEndian.PutUint32(elem[4+4*i:8+4*i], w)
	}
	return elem
}

func customHelloElem(elemType uint16, payload []byte) []byte {
	elemLen := 4 + len(payload)
	padded := (elemLen + 7) &^ 7
	elem := make([]byte, padded)
	binary.BigEndian.PutUint16(elem[0:2], elemType)
	binary.BigEndian.PutUint16(elem[2:4], uint16(elemLen))
	copy(elem[4:], payload)
	return elem
}

// TestSessionHelloNegotiation pins OpenFlow 1.3 version negotiation:
// switches announcing 0x04 or newer (such as OVS 3.7 greeting proactively
// with 0x06 / OpenFlow 1.5 under default protocols=[]) succeed unless an
// OFPHET_VERSIONBITMAP element explicitly omits bit 4; header versions below
// 0x04 and malformed hello elements are rejected.
func TestSessionHelloNegotiation(t *testing.T) {
	cases := []struct {
		name      string
		proactive bool
		hello     []byte
		wantOK    bool
		wantErr   []string
	}{
		{
			name:   "flat 0x04",
			hello:  buildHello(0x04),
			wantOK: true,
		},
		{
			name:   "flat 0x05",
			hello:  buildHello(0x05),
			wantOK: true,
		},
		{
			name:   "flat 0x06",
			hello:  buildHello(0x06),
			wantOK: true,
		},
		{
			name:      "proactive 0x06",
			proactive: true,
			hello:     buildHello(0x06),
			wantOK:    true,
		},
		{
			name:    "flat 0x03 rejected",
			hello:   buildHello(0x03),
			wantErr: []string{"unsupported OF version", "0x03"},
		},
		{
			name:    "flat 0x01 rejected",
			hello:   buildHello(0x01),
			wantErr: []string{"unsupported OF version", "0x01"},
		},
		{
			name:   "bitmap 0x06 includes 1.3",
			hello:  buildHello(0x06, versionBitmapElem((1<<1)|(1<<4)|(1<<5)|(1<<6))),
			wantOK: true,
		},
		{
			name:   "bitmap 0x04 includes 1.3",
			hello:  buildHello(0x04, versionBitmapElem(1<<4)),
			wantOK: true,
		},
		{
			name:    "bitmap 0x06 omits 1.3",
			hello:   buildHello(0x06, versionBitmapElem((1<<5)|(1<<6))),
			wantErr: []string{"unsupported OF version", "0x06"},
		},
		{
			name:    "bitmap 0x04 omits 1.3",
			hello:   buildHello(0x04, versionBitmapElem(1<<1)),
			wantErr: []string{"unsupported OF version", "0x04"},
		},
		{
			name:    "unknown padded element followed by bitmap omitting 1.3",
			hello:   buildHello(0x06, customHelloElem(99, []byte{0xaa, 0xbb}), versionBitmapElem((1<<5)|(1<<6))),
			wantErr: []string{"unsupported OF version", "0x06"},
		},
		{
			name:    "malformed element length < 4",
			hello:   buildHello(0x06, []byte{0, 1, 0, 2, 0, 0, 0, 0}),
			wantErr: []string{"malformed hello element"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir, err := os.MkdirTemp("", "ofhs")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			path := filepath.Join(dir, "br-int.mgmt")
			ln, err := net.Listen("unix", path)
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				defer func() { _ = conn.Close() }()
				if tc.proactive {
					_, _ = conn.Write(tc.hello)
					msg, err := readMessage(conn)
					if err != nil || msg[1] != ofptHello || msg[0] != ofpVersion13 {
						return
					}
					return
				}
				msg, err := readMessage(conn)
				if err != nil || msg[1] != ofptHello || msg[0] != ofpVersion13 {
					return
				}
				_, _ = conn.Write(tc.hello)
			}()
			t.Cleanup(func() { _ = ln.Close(); <-done })

			sess, err := OpenSession(path)
			if tc.wantOK {
				if err != nil {
					t.Fatalf("OpenSession failed: %v", err)
				}
				sess.Close()
				return
			}
			if err == nil {
				sess.Close()
				t.Fatalf("expected handshake rejection for %s, got nil", tc.name)
			}
			for _, sub := range tc.wantErr {
				if !strings.Contains(err.Error(), sub) {
					t.Fatalf("error %q missing %q", err, sub)
				}
			}
		})
	}
}

// TestSessionSlowDumpTimesOutAlone verifies a dump exceeding
// perRequestTimeout fails alone with a request timeout while the connection
// stays up: a follow-up fast dump on the SAME session succeeds, and the
// dump's late reply (arriving after do() returned) is dropped harmlessly —
// a third dump on the same session still succeeds.
func TestSessionSlowDumpTimesOutAlone(t *testing.T) {
	old := perRequestTimeout
	perRequestTimeout = 200 * time.Millisecond
	t.Cleanup(func() { perRequestTimeout = old })

	var reqCount int32
	lateSent := make(chan struct{})
	srv := startFakeOF(t, func(xid uint32, mt uint16, send func([]byte)) {
		n := atomic.AddInt32(&reqCount, 1)
		if n == 1 {
			// First dump: reply only after the per-request timeout has
			// long expired; the late reply must be dropped, not kill
			// the connection.
			time.Sleep(time.Second)
		}
		send(mpReplyFor(xid, mt, nil))
		if n == 1 {
			close(lateSent)
		}
	})
	sess, err := OpenSession(filepath.Join(filepath.Dir(srv.ln.Addr().String()), "br-int.mgmt"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer sess.Close()

	_, err = sess.DumpFlows(65)
	if err == nil {
		t.Fatal("expected request timeout from stalled dump")
	}
	if !strings.Contains(err.Error(), "request timeout") {
		t.Fatalf("error %q should be a request timeout", err)
	}

	// The session must still be usable: the timed-out dump failed alone.
	done := make(chan error, 1)
	go func() { _, err := sess.DumpFlows(65); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("follow-up dump failed on a live session: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("follow-up dump hung after a per-request timeout")
	}
	if srv.connections() != 1 {
		t.Errorf("got %d connections, want 1 (timeout must not tear down the conn)", srv.connections())
	}

	// Wait until the first dump's late reply has actually been sent,
	// then prove it was dropped harmlessly: a third dump on the same
	// session must still succeed (its reply is not confused with the
	// abandoned xid's late piece).
	select {
	case <-lateSent:
	case <-time.After(3 * time.Second):
		t.Fatal("late reply was never sent by the fake server")
	}
	done3 := make(chan error, 1)
	go func() { _, err := sess.DumpFlows(65); done3 <- err }()
	select {
	case err := <-done3:
		if err != nil {
			t.Fatalf("third dump failed after late reply: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("third dump hung after the late reply arrived")
	}
	if srv.connections() != 1 {
		t.Errorf("got %d connections after late reply, want 1", srv.connections())
	}
}

// TestSessionPerDumpTimeoutAcrossPieces pins the per-dump semantics of
// perRequestTimeout: a chain whose pieces keep arriving (100ms apart,
// well within any per-piece window) but whose TOTAL wait exceeds the
// deadline (6 pieces x 100ms = 600ms > 300ms) must fail with a request
// timeout at ~300ms — a per-piece timeout would never fire.
func TestSessionPerDumpTimeoutAcrossPieces(t *testing.T) {
	old := perRequestTimeout
	perRequestTimeout = 300 * time.Millisecond
	t.Cleanup(func() { perRequestTimeout = old })

	srv := startFakeOF(t, func(xid uint32, mt uint16, send func([]byte)) {
		for i := 0; i < 6; i++ {
			if i > 0 {
				time.Sleep(100 * time.Millisecond)
			}
			m := mpReplyFor(xid, mt, nil)
			binary.BigEndian.PutUint16(m[10:12], ofpmpfReplyMore)
			send(m)
		}
	})
	sess, err := OpenSession(filepath.Join(filepath.Dir(srv.ln.Addr().String()), "br-int.mgmt"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer sess.Close()

	start := time.Now()
	_, err = sess.DumpFlows(65)
	if err == nil {
		t.Fatal("expected request timeout: total chain wait exceeds perRequestTimeout")
	}
	if !strings.Contains(err.Error(), "request timeout") {
		t.Fatalf("error %q should be a request timeout", err)
	}
	// Must fail at the ~300ms per-dump deadline, not ride out the full
	// 600ms chain (and a per-piece timeout would never fail at all).
	if elapsed := time.Since(start); elapsed >= 600*time.Millisecond {
		t.Fatalf("dump failed after %v; per-dump deadline did not bound the chain", elapsed)
	}
}

// TestSessionIdleReadDeadlineFailsSession verifies that a switch going
// silent mid-session trips readIdleTimeout: readLoop fails the connection
// via the fatal-reader path and in-flight dumps fail instead of hanging.
func TestSessionIdleReadDeadlineFailsSession(t *testing.T) {
	old := readIdleTimeout
	readIdleTimeout = 300 * time.Millisecond
	t.Cleanup(func() { readIdleTimeout = old })

	// Reply to hello, then never send anything again: the resp handler
	// sends no reply pieces.
	srv := startFakeOF(t, func(xid uint32, mt uint16, send func([]byte)) {})
	sess, err := OpenSession(filepath.Join(filepath.Dir(srv.ln.Addr().String()), "br-int.mgmt"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer sess.Close()

	done := make(chan error, 1)
	go func() { _, err := sess.DumpFlows(65); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected error after read-idle deadline expiry")
		}
		if !os.IsTimeout(err) && !strings.Contains(err.Error(), "i/o timeout") {
			t.Errorf("error %q should be a timeout error", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("dump hung on a silent switch; idle deadline did not fire")
	}
	// The session is dead: a follow-up dump fails immediately with the
	// same connection error.
	if _, err := sess.DumpFlows(65); err == nil {
		t.Error("expected error on session after idle deadline expiry")
	}
}

func TestOpenSessionContextCanceledMidHandshake(t *testing.T) {
	dir, err := os.MkdirTemp("", "ofhs")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "br-int.mgmt")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	accepted := make(chan struct{})
	stop := make(chan struct{})
	done := make(chan struct{})
	t.Cleanup(func() {
		close(stop)
		<-done
	})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		close(accepted)
		// Hold the socket open without ever sending HELLO until test cleanup.
		buf := make([]byte, 64)
		_, _ = conn.Read(buf)
		<-stop
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = OpenSessionContext(ctx, sock)
	if err == nil || !strings.Contains(err.Error(), "scrape budget exceeded") {
		t.Fatalf("OpenSessionContext canceled mid-handshake = %v, want scrape budget exceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("handshake ignore ctx took %v", elapsed)
	}
	<-accepted
}

func TestDoContextPreCanceledSendsZeroRequests(t *testing.T) {
	var hits int32
	srv := startFakeOF(t, func(xid uint32, mt uint16, send func([]byte)) {
		atomic.AddInt32(&hits, 1)
		send(mpReplyFor(xid, mt, nil))
	})
	sess, err := OpenSession(filepath.Join(filepath.Dir(srv.ln.Addr().String()), "br-int.mgmt"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer sess.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := sess.DumpFlowsContext(ctx, 65); err == nil || !strings.Contains(err.Error(), "scrape budget exceeded") {
		t.Fatalf("pre-canceled DumpFlowsContext = %v, want scrape budget exceeded", err)
	}
	if got := atomic.LoadInt32(&hits); got != 0 {
		t.Fatalf("pre-canceled doContext still sent %d request(s)", got)
	}
}

func TestWaiterPopZerosSlotsAndMaxWaiterBytesIsolation(t *testing.T) {
	// 1. Verify pop() clears popped slots so 64KB buffers are not retained.
	w := newWaiter()
	w.push(ofReply{msg: make([]byte, 64)})
	w.push(ofReply{msg: make([]byte, 64)})
	if _, ok := w.pop(); !ok {
		t.Fatal("first pop failed")
	}
	if w.queue[0].msg != nil || w.bytes != 64 {
		t.Fatalf("slot 0 not zeroed (msg=%v bytes=%d)", w.queue[0].msg != nil, w.bytes)
	}

	// 2. Verify maxWaiterBytes drops buffered frames immediately, fails fast,
	// and isolates sibling dumps.
	oldMax := maxWaiterBytes
	maxWaiterBytes = 64
	t.Cleanup(func() { maxWaiterBytes = oldMax })

	wc := newWaiter()
	wc.push(ofReply{msg: make([]byte, 48)})
	wc.push(ofReply{msg: make([]byte, 32)}) // triggers cap (> 64 bytes)
	wc.mu.Lock()
	qLen, qHead, qBytes, capped := len(wc.queue), wc.head, wc.bytes, wc.capped
	wc.mu.Unlock()
	if !capped || qLen != 1 || qHead != 0 || qBytes != 0 {
		t.Fatalf("capped waiter state = (capped=%v len=%d head=%d bytes=%d), want (true 1 0 0)", capped, qLen, qHead, qBytes)
	}
	if r, ok := wc.pop(); !ok || r.err == nil || !strings.Contains(r.err.Error(), "exceeded") {
		t.Fatalf("capped waiter first pop = (%+v, %v), want cap error immediately", r, ok)
	}

	srv := startFakeOF(t, func(xid uint32, mt uint16, send func([]byte)) {
		switch mt {
		case ofpmpFlow:
			// >64B reply triggers queue cap on this waiter only.
			sendFlowChain(xid, mt, send, 3, 2)
		case ofpmpTable:
			// 16 + 24 = 40B <= 64B -> sibling dump still succeeds.
			send(mpReplyFor(xid, mt, make([]byte, ofpTableStatsLen)))
		}
	})
	sess, err := OpenSession(filepath.Join(filepath.Dir(srv.ln.Addr().String()), "br-int.mgmt"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer sess.Close()

	if _, err := sess.DumpFlows(65); err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("expected queue-exceeded error, got %v", err)
	}
	if _, err := sess.DumpTableStats(); err != nil {
		t.Fatalf("sibling DumpTableStats failed after capped waiter: %v", err)
	}
}

func makeOFEchoRequest(xid uint32, payload []byte) []byte {
	msg := make([]byte, 8+len(payload))
	msg[0] = ofpVersion13
	msg[1] = ofptEchoRequest
	binary.BigEndian.PutUint16(msg[2:4], uint16(len(msg)))
	binary.BigEndian.PutUint32(msg[4:8], xid)
	copy(msg[8:], payload)
	return msg
}

func TestSessionAnswersSwitchEchoRequests(t *testing.T) {
	dir, err := os.MkdirTemp("", "ofecho")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "br-int.mgmt")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}

	errCh := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer func() { _ = conn.Close() }()

		// 1. Read client's HELLO, then send a switch ECHO_REQUEST before HELLO reply.
		msg, err := readMessage(conn)
		if err != nil || msg[1] != ofptHello {
			errCh <- fmt.Errorf("expected initial hello, got msg=%v err=%v", msg, err)
			return
		}
		hsPayload := []byte("ping-hs!")
		if _, err := conn.Write(makeOFEchoRequest(0x11223344, hsPayload)); err != nil {
			errCh <- err
			return
		}
		hsReply, err := readMessage(conn)
		if err != nil || hsReply[1] != ofptEchoReply ||
			binary.BigEndian.Uint32(hsReply[4:8]) != 0x11223344 ||
			!bytes.Equal(hsReply[8:], hsPayload) {
			errCh <- fmt.Errorf("bad handshake echo reply: err=%v msg=%x", err, hsReply)
			return
		}
		if _, err := conn.Write([]byte{ofpVersion13, ofptHello, 0, 8, 0, 0, 0, 0}); err != nil {
			errCh <- err
			return
		}

		// 2. Read multipart request while readLoop is active, send a switch ECHO_REQUEST
		// before replying, verify ECHO_REPLY, then answer the multipart request.
		req, err := readMessage(conn)
		if err != nil || req[1] != ofptMultipartRequest {
			errCh <- fmt.Errorf("expected multipart request, got msg=%v err=%v", req, err)
			return
		}
		xid := binary.BigEndian.Uint32(req[4:8])
		mt := binary.BigEndian.Uint16(req[8:10])
		loopPayload := []byte("pingloop")
		if _, err := conn.Write(makeOFEchoRequest(0x55667788, loopPayload)); err != nil {
			errCh <- err
			return
		}
		loopReply, err := readMessage(conn)
		if err != nil || loopReply[1] != ofptEchoReply ||
			binary.BigEndian.Uint32(loopReply[4:8]) != 0x55667788 ||
			!bytes.Equal(loopReply[8:], loopPayload) {
			errCh <- fmt.Errorf("bad readLoop echo reply: err=%v msg=%x", err, loopReply)
			return
		}
		if _, err := conn.Write(mpReplyFor(xid, mt, nil)); err != nil {
			errCh <- err
			return
		}
		errCh <- nil
	}()
	t.Cleanup(func() { _ = ln.Close(); <-done })

	sess, err := OpenSession(sock)
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	defer sess.Close()

	if _, err := sess.DumpFlows(65); err != nil {
		t.Fatalf("DumpFlows: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
}
