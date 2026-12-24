// Package ofclient implements a minimal OpenFlow 1.3 client that dumps
// flow statistics (OFPST_FLOW / OFPMP_FLOW) from an OVS bridge management
// socket.
//
// SPDX-License-Identifier: Apache-2.0
package ofclient

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
)

// OpenFlow 1.3 wire constants.
const (
	ofpVersion13         = 0x04
	ofptHello            = 0
	ofphetVersionBitmap  = 1
	ofptError            = 1
	ofptEchoRequest      = 2
	ofptEchoReply        = 3
	ofptMultipartRequest = 18
	ofptMultipartReply   = 19
	ofpmpFlow            = 1
	ofpmpfReplyMore      = 0x0001
	ofpmtOXM             = 1
	ofpitApplyActions    = 4
	ofpitWriteActions    = 3
	ofpatOutput          = 0
	ofpatVendor          = 0xffff
	nxVendorID           = 0x00002320
	nxastClone           = 42 // ofp-actions.c: "NX1.0+(42): struct ext_action_header"
	nxastCT              = 35 // ofp-actions.c: "NX1.0+(35): struct nx_action_conntrack"
	nxastNAT             = 36 // ofp-actions.c: "NX1.0+(36): struct nx_action_nat"
	nxNatFSrc            = 0x0001
	nxNatFDst            = 0x0002
	ofppAny              = 0xffffffff
	// ofpttAll is the OFPTT_ALL table id: an all-tables wildcard for
	// multipart FLOW_STATS requests (the reply entries still carry their
	// real source table id).
	ofpttAll = 0xff
)

// OXM/NXM headers (32-bit wire: class<<16 | field<<9 | hasmask<<8 | len;
// see ovs/lib/nx-match.inc and NXM_HEADER in ovs/lib/nx-match.c).
const (
	oxmReg15    = 0x00011E04 // NXM_NX_REG15  class 0x0001 field 15 len 4
	oxmMetadata = 0x80000408 // OXM_OF_METADATA class 0x8000 field 2 len 8
	oxmInPort   = 0x80000004 // OXM_OF_IN_PORT class 0x8000 field 0 len 4
	oxmVLANVid  = 0x80000C02 // OXM_OF_VLAN_VID class 0x8000 field 6 len 2
	oxmVLANVidW = 0x80000D04 // OXM_OF_VLAN_VID (hasmask=1) class 0x8000 field 6 len 4
	nxmVLANTCI  = 0x00000802 // NXM_OF_VLAN_TCI class 0x0000 field 4 len 2
	nxmVLANTCIW = 0x00000904 // NXM_OF_VLAN_TCI (hasmask=1) class 0x0000 field 4 len 4
	oxmConjID   = 0x00014A04 // NXM_NX_CONJ_ID class 0x0001 field 37 len 4
	oxmIPv4Src  = 0x80001604 // OXM_OF_IPV4_SRC class 0x8000 field 11 len 4
	oxmIPv4Dst  = 0x80001804 // OXM_OF_IPV4_DST class 0x8000 field 12 len 4
	oxmIPv6Src  = 0x80003410 // OXM_OF_IPV6_SRC class 0x8000 field 26 len 16
	oxmIPv6Dst  = 0x80003610 // OXM_OF_IPV6_DST class 0x8000 field 27 len 16
)

// OXM is a decoded match: OXM header -> payload bytes.
type OXM map[uint32][]byte

// cloneOXM returns a deep copy of m whose byte slices are decoupled from the
// 64 KiB OpenFlow reply buffer so retained FlowStat entries do not pin whole
// multipart response frames in memory.
func cloneOXM(m OXM) OXM {
	cp := make(OXM, len(m))
	for k, v := range m {
		vb := make([]byte, len(v))
		copy(vb, v)
		cp[k] = vb
	}
	return cp
}

// Reg15 returns the reg15 (logical output port key) value if matched.
func (m OXM) Reg15() (uint32, bool) { return u32(m, oxmReg15) }

// Metadata returns the metadata (logical datapath key) value if matched.
func (m OXM) Metadata() (uint64, bool) { return u64(m, oxmMetadata) }

// InPort returns the matched OpenFlow input port number if present.
func (m OXM) InPort() (uint32, bool) { return u32(m, oxmInPort) }

// HasVLAN reports whether the match constrains a VLAN id (tagged variant).
func (m OXM) HasVLAN() bool {
	for _, h := range []uint32{oxmVLANVid, oxmVLANVidW, nxmVLANTCI, nxmVLANTCIW} {
		if _, ok := m[h]; ok {
			return true
		}
	}
	return false
}

// HasConjID reports whether the match is a conjunction flow (port security
// auxiliary flows); such flows must not be counted.
func (m OXM) HasConjID() bool { _, ok := m[oxmConjID]; return ok }

// IPv4Src returns the matched source IPv4 address ("1.2.3.4") if the match
// is an exact (unmasked) IPv4 source constraint. Masked CIDR matches (the
// has-mask OXM variant, a different field header) return false: the per-FIP
// join only consumes exact /32 matches.
func (m OXM) IPv4Src() (string, bool) { return ipv4(m, oxmIPv4Src) }

// IPv4Dst is IPv4Src for the destination address.
func (m OXM) IPv4Dst() (string, bool) { return ipv4(m, oxmIPv4Dst) }

func ipv4(m OXM, field uint32) (string, bool) {
	b, ok := m[field]
	if !ok || len(b) != 4 {
		return "", false
	}
	return net.IP(b).String(), true
}

// IPv6Src returns the matched source IPv6 address in canonical RFC 5952 form
// if the match is an exact (unmasked) IPv6 source constraint. Masked prefix
// matches (the has-mask OXM header 0x80003520) and IPv4-mapped IPv6 addresses
// return false: the per-FIP join only consumes exact /128 IPv6 matches.
func (m OXM) IPv6Src() (string, bool) { return ipv6(m, oxmIPv6Src) }

// IPv6Dst is IPv6Src for the destination address (masked header 0x80003720
// returns false).
func (m OXM) IPv6Dst() (string, bool) { return ipv6(m, oxmIPv6Dst) }

func ipv6(m OXM, field uint32) (string, bool) {
	b, ok := m[field]
	if !ok || len(b) != 16 {
		return "", false
	}
	addr := netip.AddrFrom16([16]byte(b))
	if addr.Is4In6() {
		return "", false
	}
	return addr.String(), true
}

// IPSrc returns the exact matched source IP address, checking IPv4 first and
// then IPv6.
func (m OXM) IPSrc() (string, bool) {
	if ip, ok := m.IPv4Src(); ok {
		return ip, true
	}
	return m.IPv6Src()
}

// IPDst returns the exact matched destination IP address, checking IPv4 first
// and then IPv6.
func (m OXM) IPDst() (string, bool) {
	if ip, ok := m.IPv4Dst(); ok {
		return ip, true
	}
	return m.IPv6Dst()
}

// FlowStat is a decoded ofp_flow_stats entry.
type FlowStat struct {
	Priority    uint16
	PacketCount uint64
	ByteCount   uint64
	TableID     uint8 // table the flow was dumped from (ofp_flow_stats.table_id)
	Match       OXM
	HasClone    bool     // contains an NXAST_CLONE action (datapath jump)
	HasNAT      bool     // contains an NXAST_NAT action (a ct(..., nat) translation)
	NATSrc      bool     // the NAT action carries a src spec (nat(src=...))
	NATDst      bool     // the NAT action carries a dst spec (nat(dst=...))
	OutputPorts []uint16 // OFPAT_OUTPUT ports in apply/write actions
}

// The package-level one-shot dump functions (DumpFlowStats/DumpTableStats/
// DumpPortStats/DumpAggregateStats dialing their own connection) were removed
// as dead API: production only uses the Session variants bounded by the
// scrape budget (session.go). readMessage/echoReply below and the reply
// parsers are shared with the Session implementation.

// readMessage reads one full OpenFlow frame: 8-byte header (version, type,
// length, xid) + body of the declared length.
func readMessage(conn net.Conn) ([]byte, error) {
	hdr := make([]byte, 8)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return nil, fmt.Errorf("read header: %w", err)
	}
	length := binary.BigEndian.Uint16(hdr[2:4])
	if length < 8 {
		return nil, fmt.Errorf("invalid openflow message length %d", length)
	}
	body := make([]byte, length)
	copy(body, hdr)
	if _, err := io.ReadFull(conn, body[8:]); err != nil {
		return nil, fmt.Errorf("read body: %w", err)
	}
	return body, nil
}

// echoReply answers an OFPT_ECHO_REQUEST in place (same header + xid, type
// flipped to ECHO_REPLY, no body).
func echoReply(conn net.Conn, req []byte) error {
	reply := make([]byte, len(req))
	copy(reply, req)
	reply[1] = ofptEchoReply
	_, err := conn.Write(reply)
	return err
}

// ofp_flow_stats minimum length: 48-byte fixed header + 8-byte padded ofp_match.
const ofpFlowStatsMinLen = 56

// parseFlowStatsReply decodes the body of an OFPMP_FLOW reply into entries.
func parseFlowStatsReply(msg []byte) ([]FlowStat, error) {
	if len(msg) < 16 {
		return nil, fmt.Errorf("short flow stats reply: %d bytes", len(msg))
	}
	// ofp_multipart_reply: header(8) + type(2) + flags(2) + pad(4) = 16.
	body := msg[16:]
	var out []FlowStat
	var pos int
	for pos+ofpFlowStatsMinLen <= len(body) {
		length := binary.BigEndian.Uint16(body[pos : pos+2])
		if int(length) < ofpFlowStatsMinLen || pos+int(length) > len(body) {
			return nil, fmt.Errorf("bad flow stats entry length %d at %d", length, pos)
		}
		e := body[pos : pos+int(length)]
		fs := FlowStat{
			TableID:     e[2],
			Priority:    binary.BigEndian.Uint16(e[12:14]),
			PacketCount: binary.BigEndian.Uint64(e[32:40]),
			ByteCount:   binary.BigEndian.Uint64(e[40:48]),
			Match:       OXM{},
		}
		// ofp_match at 48: type(2) length(2) then OXM TLVs padded to 8.
		// Empty match has length 4 (+4 padding).
		matchLen := int(binary.BigEndian.Uint16(e[50:52]))
		if matchLen < 4 || 48+((matchLen+7)&^7) > len(e) {
			return nil, fmt.Errorf("bad ofp_match length %d", matchLen)
		}
		if mt := binary.BigEndian.Uint16(e[48:50]); mt != ofpmtOXM {
			return nil, fmt.Errorf("unsupported match type %d", mt)
		}
		matchEnd := 48 + ((matchLen + 7) &^ 7)
		// Real OXM payload ends at the declared match length; the bytes
		// up to matchEnd are alignment padding (zeros would decode as a
		// bogus empty header 0 entry).
		if err := parseOXM(fs.Match, e[52:48+matchLen]); err != nil {
			return nil, fmt.Errorf("flow stats entry at %d: %w", pos, err)
		}

		// Instructions follow the (padded) match.
		if err := parseInstructions(&fs, e[matchEnd:]); err != nil {
			return nil, fmt.Errorf("flow stats entry at %d: %w", pos, err)
		}

		out = append(out, fs)
		pos += int(length)
	}
	// OF multipart reply bodies carry whole 8-aligned entries; a remainder
	// that cannot hold even a minimal entry means a truncated/corrupt tail
	// (framing loss). Failing the dump beats silently undercounting flows.
	if pos != len(body) {
		return nil, fmt.Errorf("trailing %d bytes after flow stats entries", len(body)-pos)
	}
	return out, nil
}

// parseOXM decodes OXM/NXM TLVs into the map. Experimenter entries (class
// 0xffff) include a 4-byte experimenter id after the header.
//
// Fail-fast on a malformed match: a truncated tail (or a zero-length
// payload, invalid per the OXM wire format) means a corrupt reply —
// silently dropping the tail would under-decode matches and quietly lose
// metadata/reg15/IP fields, so the error fails the whole dump instead.
func parseOXM(m OXM, b []byte) error {
	for len(b) >= 4 {
		header := binary.BigEndian.Uint32(b)
		n := int(header & 0xff)
		// Per ovs nx-match.c the OXM length field already includes the
		// 4-byte experimenter id for class 0xffff entries.
		if n == 0 {
			return fmt.Errorf("invalid OXM header %#x: zero payload length", header)
		}
		if len(b) < 4+n {
			return fmt.Errorf("truncated OXM tail: header %#x wants %d bytes, %d remain", header, n, len(b)-4)
		}
		m[header] = b[4 : 4+n]
		b = b[4+n:]
	}
	if len(b) != 0 {
		return fmt.Errorf("truncated OXM tail: %d stray bytes", len(b))
	}
	return nil
}

// parseInstructions scans instructions for actions and records clone/output.
//
// Fail-fast like parseOXM: a malformed instruction length means a corrupt
// reply — returning the partially-decoded entry would silently drop the
// NAT/output information the entry carries, so the error fails the dump.
// Instructions are 8-aligned on the wire (OVS requires instructions_len to
// be a multiple of OFP11_INSTRUCTION_ALIGN, and every instruction is padded
// to 8), so both a non-aligned length and a 1-7 byte stray remainder after
// the last instruction are framing loss, not decodable data.
func parseInstructions(fs *FlowStat, b []byte) error {
	for len(b) >= 8 {
		it := binary.BigEndian.Uint16(b)
		il := int(binary.BigEndian.Uint16(b[2:4]))
		if il < 8 || il > len(b) {
			return fmt.Errorf("bad instruction length %d (type %d) in %d-byte tail", il, it, len(b))
		}
		if il%8 != 0 {
			return fmt.Errorf("bad instruction length %d (type %d): not 8-aligned", il, it)
		}
		switch it {
		case ofpitApplyActions, ofpitWriteActions:
			if err := parseActions(fs, b[8:il]); err != nil {
				return err
			}
		}
		b = b[il:]
	}
	if len(b) != 0 {
		return fmt.Errorf("truncated instruction tail: %d stray bytes", len(b))
	}
	return nil
}

// parseActions scans an action list; detects NXAST_CLONE (with its nested
// actions), NXAST_CT (with its nested actions — the NXAST_NAT spec of
// ct(...,nat) lives there) and OFPAT_OUTPUT.
//
// Fail-fast like parseOXM: a malformed action length means a corrupt reply
// — returning the partially-decoded entry would silently drop the NAT flag
// or output port it carries, so the error fails the dump. Actions are
// 8-aligned on the wire (OVS pads every action, including the nested
// regions of CT/clone, via pad_ofpat), so both a non-aligned length and a
// 1-7 byte stray remainder after the last action are framing loss, not
// decodable data.
func parseActions(fs *FlowStat, b []byte) error {
	for len(b) >= 8 {
		at := binary.BigEndian.Uint16(b)
		al := int(binary.BigEndian.Uint16(b[2:4]))
		if al < 8 || al > len(b) {
			return fmt.Errorf("bad action length %d (type %d) in %d-byte tail", al, at, len(b))
		}
		if al%8 != 0 {
			return fmt.Errorf("bad action length %d (type %d): not 8-aligned", al, at)
		}
		switch at {
		case ofpatOutput:
			// ofp_action_output: type(2) len(2) port(4: bytes 4-8) ...
			// port is 32-bit; OVN ofports fit into 16 bits.
			if al >= 16 {
				port := binary.BigEndian.Uint32(b[4:8])
				if port <= 0xffff {
					fs.OutputPorts = append(fs.OutputPorts, uint16(port))
				}
			}
		case ofpatVendor:
			if al >= 16 && binary.BigEndian.Uint32(b[4:8]) == nxVendorID {
				switch binary.BigEndian.Uint16(b[8:10]) {
				case nxastClone:
					fs.HasClone = true
					// struct ext_action_header is 16 bytes (type/len/
					// vendor/subtype/pad[6], "len at least 16"); zero or
					// more nested actions follow (the length is included
					// in the action's len). A container like CT: scan so
					// NAT/output inside the clone is not missed.
					if al >= 16 {
						if err := parseActions(fs, b[16:al]); err != nil {
							return err
						}
					}
				case nxastCT:
					// struct nx_action_conntrack is 24 bytes; zero or more
					// nested actions follow (the length is included in the
					// action's len), and the NAT spec — bare nat vs
					// nat(src/dst=...) — is an NXAST_NAT entry there.
					if al >= 24 {
						if err := parseActions(fs, b[24:al]); err != nil {
							return err
						}
					}
				case nxastNAT:
					// struct nx_action_nat: flags at offset 12; the
					// NX_NAT_F_SRC/DST bits mark a src/dst address+range
					// spec (nat(src=...) / nat(dst=...)); a bare nat has
					// neither.
					if al >= 16 {
						fs.HasNAT = true
						flags := binary.BigEndian.Uint16(b[12:14])
						if flags&nxNatFSrc != 0 {
							fs.NATSrc = true
						}
						if flags&nxNatFDst != 0 {
							fs.NATDst = true
						}
					}
				}
			}
		}
		b = b[al:]
	}
	if len(b) != 0 {
		return fmt.Errorf("truncated action tail: %d stray bytes", len(b))
	}
	return nil
}

func u32(m OXM, h uint32) (uint32, bool) {
	v, ok := m[h]
	if !ok || len(v) != 4 {
		return 0, false
	}
	return binary.BigEndian.Uint32(v), true
}

func u64(m OXM, h uint32) (uint64, bool) {
	v, ok := m[h]
	if !ok || len(v) != 8 {
		return 0, false
	}
	return binary.BigEndian.Uint64(v), true
}
