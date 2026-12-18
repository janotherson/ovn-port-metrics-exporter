// Bridge-level OpenFlow statistics: per-port counters (OFPST_PORT) and
// aggregate totals (OFPST_AGGREGATE). Both are cheap fixed-size multipart
// exchanges, independent of the flow-table size.
//
// SPDX-License-Identifier: Apache-2.0
package ofclient

import (
	"encoding/binary"
	"fmt"
)

// OpenFlow 1.3 multipart types (ofp_multipart_type).
const (
	ofpmpAggregate = 2 // OFPST_AGGREGATE
	ofpmpTable     = 3 // OFPST_TABLE
	ofpmpPort      = 4 // OFPST_PORT
)

// PortStat is a decoded ofp_port_stats entry (OpenFlow 1.3).
type PortStat struct {
	PortNo    uint32
	RxPackets uint64
	TxPackets uint64
	RxBytes   uint64
	TxBytes   uint64
	RxDropped uint64
	TxDropped uint64
	RxErrors  uint64
	TxErrors  uint64
}

// AggregateStat is a decoded ofp_aggregate_stats_reply: totals across every
// flow matching the (empty) request match, i.e. the whole bridge.
type AggregateStat struct {
	PacketCount uint64
	ByteCount   uint64
	FlowCount   uint64
}

// TableStat is a decoded ofp_table_stats entry: per-table flow occupancy
// and datapath activity. One fixed-size reply covers every configured
// table of the bridge without dumping any flows.
type TableStat struct {
	TableID      uint8
	ActiveCount  uint32
	LookupCount  uint64
	MatchedCount uint64
}

// The package-level one-shot dump functions (DumpTableStats/DumpPortStats/
// DumpAggregateStats dialing their own connection) were removed as dead API:
// production only uses the Session variants bounded by the scrape budget
// (session.go). The reply parsers below are shared with the Session
// implementation.

// ofp_table_stats entry: table_id(1) pad(3) active_count(4)
// lookup_count(8) matched_count(8) = 24 bytes.
const ofpTableStatsLen = 24

// parseTableStatsReply decodes the OFPST_TABLE entries of a full multipart
// reply message (the 16-byte reply header is sliced off here).
func parseTableStatsReply(msg []byte) ([]TableStat, error) {
	if len(msg) < 16 {
		return nil, fmt.Errorf("short table stats reply: %d bytes", len(msg))
	}
	body := msg[16:]
	var out []TableStat
	var pos int
	for ; pos+ofpTableStatsLen <= len(body); pos += ofpTableStatsLen {
		e := body[pos : pos+ofpTableStatsLen]
		out = append(out, TableStat{
			TableID:      e[0],
			ActiveCount:  binary.BigEndian.Uint32(e[4:8]),
			LookupCount:  binary.BigEndian.Uint64(e[8:16]),
			MatchedCount: binary.BigEndian.Uint64(e[16:24]),
		})
	}
	// Entries are fixed-size and 8-aligned; a remainder means a truncated
	// or corrupt reply tail (framing loss) — fail the dump instead of
	// silently undercounting tables.
	if pos != len(body) {
		return nil, fmt.Errorf("trailing %d bytes after table stats entries", len(body)-pos)
	}
	return out, nil
}

// ofp_port_stats entry: port_no(4) pad(4) + 12 uint64 counters +
// duration_sec(4) duration_nsec(4) = 112 bytes.
const ofpPortStatsLen = 112

// parsePortStatsReply decodes the OFPST_PORT entries of a full multipart
// reply message (the 16-byte reply header is sliced off here).
func parsePortStatsReply(msg []byte) ([]PortStat, error) {
	if len(msg) < 16 {
		return nil, fmt.Errorf("short port stats reply: %d bytes", len(msg))
	}
	body := msg[16:]
	var out []PortStat
	var pos int
	for ; pos+ofpPortStatsLen <= len(body); pos += ofpPortStatsLen {
		e := body[pos : pos+ofpPortStatsLen]
		out = append(out, PortStat{
			PortNo:    binary.BigEndian.Uint32(e[0:4]),
			RxPackets: binary.BigEndian.Uint64(e[8:16]),
			TxPackets: binary.BigEndian.Uint64(e[16:24]),
			RxBytes:   binary.BigEndian.Uint64(e[24:32]),
			TxBytes:   binary.BigEndian.Uint64(e[32:40]),
			RxDropped: binary.BigEndian.Uint64(e[40:48]),
			TxDropped: binary.BigEndian.Uint64(e[48:56]),
			RxErrors:  binary.BigEndian.Uint64(e[56:64]),
			TxErrors:  binary.BigEndian.Uint64(e[64:72]),
		})
	}
	// Fixed-size 8-aligned entries: a remainder means a truncated or
	// corrupt reply tail (framing loss) — fail the dump instead of
	// silently undercounting ports.
	if pos != len(body) {
		return nil, fmt.Errorf("trailing %d bytes after port stats entries", len(body)-pos)
	}
	return out, nil
}

// parseAggregateStatsReply decodes the fixed-size OFPST_AGGREGATE reply
// (full message including the 16-byte reply header, like the other parsers).
// ofp_aggregate_stats_reply is 24 bytes on the wire (20 payload + 4
// alignment pad); OVS always sends the padded 24. The unpadded 20 is
// accepted defensively for legacy/nonconforming servers only.
func parseAggregateStatsReply(msg []byte, agg *AggregateStat) error {
	if len(msg) < 36 {
		return fmt.Errorf("short aggregate stats reply: %d bytes", len(msg))
	}
	b := msg[16:]
	// Strict body length like the other parsers: bytes beyond the single
	// fixed-size entry are a truncated/corrupt reply tail (framing loss) —
	// fail the dump instead of silently ignoring them.
	switch {
	case len(b) == 20, len(b) == 24:
	default:
		if len(b) > 24 {
			return fmt.Errorf("trailing %d bytes after aggregate stats entry", len(b)-24)
		}
		return fmt.Errorf("bad aggregate stats body length %d bytes (want 20 or 24)", len(b))
	}
	agg.PacketCount = binary.BigEndian.Uint64(b[0:8])
	agg.ByteCount = binary.BigEndian.Uint64(b[8:16])
	agg.FlowCount = uint64(binary.BigEndian.Uint32(b[16:20]))
	return nil
}
