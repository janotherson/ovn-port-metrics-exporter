// SPDX-License-Identifier: Apache-2.0

package ofclient

import (
	"encoding/binary"
	"testing"
)

// mpReply builds a multipart reply message: ofp_header(8) +
// ofp_multipart_reply(8) + body.
func mpReply(mpType uint16, body []byte) []byte {
	msg := make([]byte, 16+len(body))
	msg[0] = ofpVersion13
	msg[1] = ofptMultipartReply
	binary.BigEndian.PutUint16(msg[2:4], uint16(len(msg)))
	binary.BigEndian.PutUint32(msg[4:8], 42)
	binary.BigEndian.PutUint16(msg[8:10], mpType)
	copy(msg[16:], body)
	return msg
}

func TestParsePortStatsReply(t *testing.T) {
	entry := make([]byte, ofpPortStatsLen)
	binary.BigEndian.PutUint32(entry[0:4], 5) // port_no
	put := func(off int, v uint64) { binary.BigEndian.PutUint64(entry[off:off+8], v) }
	put(8, 100)                                     // rx_packets
	put(16, 200)                                    // tx_packets
	put(24, 300)                                    // rx_bytes
	put(32, 400)                                    // tx_bytes
	put(40, 1)                                      // rx_dropped
	put(48, 2)                                      // tx_dropped
	put(56, 3)                                      // rx_errors
	put(64, 4)                                      // tx_errors
	binary.BigEndian.PutUint32(entry[104:108], 777) // duration_sec

	entries, err := parsePortStatsReply(mpReply(ofpmpPort, entry))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("got %d entries, want 1", len(entries))
	}
	p := entries[0]
	if p.PortNo != 5 || p.RxPackets != 100 || p.TxPackets != 200 ||
		p.RxBytes != 300 || p.TxBytes != 400 || p.RxDropped != 1 ||
		p.TxDropped != 2 || p.RxErrors != 3 || p.TxErrors != 4 {
		t.Fatalf("decoded %+v", p)
	}
}

func TestParsePortStatsReplyRejectsTruncatedTail(t *testing.T) {
	// A whole entry plus a partial tail: the tail indicates framing loss
	// and must fail the dump instead of being silently dropped.
	body := make([]byte, ofpPortStatsLen+7)
	if _, err := parsePortStatsReply(mpReply(ofpmpPort, body)); err == nil {
		t.Fatal("trailing partial entry must fail the parse")
	}
}

func TestParseAggregateReply(t *testing.T) {
	body := make([]byte, 24)
	binary.BigEndian.PutUint64(body[0:8], 12345)
	binary.BigEndian.PutUint64(body[8:16], 987654321)
	binary.BigEndian.PutUint32(body[16:20], 400123)

	var agg AggregateStat
	if err := parseAggregateStatsReply(mpReply(ofpmpAggregate, body), &agg); err != nil {
		t.Fatalf("parseAggregateStatsReply(40B): %v", err)
	}
	if agg.PacketCount != 12345 || agg.ByteCount != 987654321 || agg.FlowCount != 400123 {
		t.Fatalf("decoded %+v", agg)
	}
	var agg36 AggregateStat
	if err := parseAggregateStatsReply(mpReply(ofpmpAggregate, body[:20]), &agg36); err != nil {
		t.Fatalf("parseAggregateStatsReply(36B): %v", err)
	}
	if err := parseAggregateStatsReply(make([]byte, 35), &agg); err == nil {
		t.Fatal("expected error for <36 byte aggregate stats reply")
	}
}

func TestParseTableStatsReply(t *testing.T) {
	entry := func(id uint8, active uint32, lookups, matched uint64) []byte {
		e := make([]byte, ofpTableStatsLen)
		e[0] = id
		binary.BigEndian.PutUint32(e[4:8], active)
		binary.BigEndian.PutUint64(e[8:16], lookups)
		binary.BigEndian.PutUint64(e[16:24], matched)
		return e
	}
	body := append(entry(0, 22, 1000, 900), entry(65, 1690, 5000, 4800)...)
	entries, err := parseTableStatsReply(mpReply(ofpmpTable, body))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("got %d entries, want 2", len(entries))
	}
	if entries[0].TableID != 0 || entries[0].ActiveCount != 22 ||
		entries[0].LookupCount != 1000 || entries[0].MatchedCount != 900 {
		t.Fatalf("entry 0: %+v", entries[0])
	}
	if entries[1].TableID != 65 || entries[1].ActiveCount != 1690 ||
		entries[1].LookupCount != 5000 || entries[1].MatchedCount != 4800 {
		t.Fatalf("entry 1: %+v", entries[1])
	}
}

func TestParseTableStatsReplyRejectsTruncatedTail(t *testing.T) {
	// Two whole entries plus a partial tail: must fail the parse instead
	// of silently dropping the remainder.
	body := make([]byte, 2*ofpTableStatsLen+5)
	if _, err := parseTableStatsReply(mpReply(ofpmpTable, body)); err == nil {
		t.Fatal("trailing partial entry must fail the parse")
	}
}

func TestParseFlowStatsReplyRejectsTruncatedTail(t *testing.T) {
	// One minimal flow entry (56 bytes: fixed 48 + empty ofp_match padded
	// to 8) plus a 7-byte tail: must fail the parse instead of silently
	// dropping the remainder.
	entry := make([]byte, 56)
	binary.BigEndian.PutUint16(entry[0:2], 56) // entry length
	binary.BigEndian.PutUint16(entry[48:50], ofpmtOXM)
	binary.BigEndian.PutUint16(entry[50:52], 4) // empty match
	msg := mpReply(ofpmpFlow, entry)
	if _, err := parseFlowStatsReply(msg); err != nil {
		t.Fatalf("clean entry must parse: %v", err)
	}
	msg = append(msg, make([]byte, 7)...)
	if _, err := parseFlowStatsReply(msg); err == nil {
		t.Fatal("trailing partial entry must fail the parse")
	}
}

func TestParseFlowStatsRejectsShortEntries(t *testing.T) {
	// Entry lengths 48..55 are shorter than the mandatory 48B header + 8B
	// padded ofp_match and must return an error without panicking.
	for _, entryLen := range []uint16{48, 50, 51, 55} {
		body := make([]byte, 56)
		binary.BigEndian.PutUint16(body[0:2], entryLen)
		if _, err := parseFlowStatsReply(mpReply(ofpmpFlow, body)); err == nil {
			t.Fatalf("entry length %d must fail parseFlowStatsReply", entryLen)
		}
		exact := make([]byte, entryLen)
		binary.BigEndian.PutUint16(exact[0:2], entryLen)
		if _, err := parseFlowStatsReply(mpReply(ofpmpFlow, exact)); err == nil {
			t.Fatalf("exact short entry length %d must fail parseFlowStatsReply", entryLen)
		}
	}
	// Short <16 byte messages must fail cleanly across all parsers.
	if _, err := parseFlowStatsReply(make([]byte, 12)); err == nil {
		t.Fatal("short flow stats reply must fail")
	}
	if _, err := parseTableStatsReply(make([]byte, 12)); err == nil {
		t.Fatal("short table stats reply must fail")
	}
	if _, err := parsePortStatsReply(make([]byte, 12)); err == nil {
		t.Fatal("short port stats reply must fail")
	}
}

func TestOXMHasVLANMaskedAndNXM(t *testing.T) {
	for _, hdr := range []uint32{oxmVLANVid, oxmVLANVidW, nxmVLANTCI, nxmVLANTCIW} {
		m := OXM{hdr: {0x10, 0x00}}
		if !m.HasVLAN() {
			t.Fatalf("HasVLAN() = false for header %#x", hdr)
		}
	}
	if (OXM{}).HasVLAN() {
		t.Fatal("empty OXM must report HasVLAN() == false")
	}
}

func TestParseAggregateReplyRejectsBadBodyLengths(t *testing.T) {
	// ofp_aggregate_stats_reply is a single fixed-size entry (20 payload,
	// 24 padded): trailing bytes after it, a partial entry, or a 21-23
	// byte body are framing loss and must fail the parse.
	for _, bodyLen := range []int{0, 8, 21, 23, 28, 32} {
		if err := parseAggregateStatsReply(mpReply(ofpmpAggregate, make([]byte, bodyLen)), &AggregateStat{}); err == nil {
			t.Fatalf("aggregate body of %d bytes must fail the parse", bodyLen)
		}
	}
}
