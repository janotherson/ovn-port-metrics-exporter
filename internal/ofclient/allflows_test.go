// SPDX-License-Identifier: Apache-2.0

package ofclient

import (
	"context"
	"encoding/binary"
	"path/filepath"
	"testing"
)

// ofTestFlowEntry builds a raw ofp_flow_stats entry: table id, counters and
// an OXM match (already-encoded TLV bytes).
func ofTestFlowEntry(table uint8, pkts, byts uint64, oxm []byte) []byte {
	matchLen := 4 + len(oxm)
	matchPadded := (matchLen + 7) &^ 7
	total := 48 + matchPadded
	e := make([]byte, total)
	binary.BigEndian.PutUint16(e[0:2], uint16(total))
	e[2] = table
	binary.BigEndian.PutUint64(e[32:40], pkts)
	binary.BigEndian.PutUint64(e[40:48], byts)
	binary.BigEndian.PutUint16(e[48:50], ofpmtOXM)
	binary.BigEndian.PutUint16(e[50:52], uint16(matchLen))
	copy(e[52:], oxm)
	return e
}

// ofTestFlowEntryInst is ofTestFlowEntry with an instructions block
// (pre-encoded instruction bytes) appended after the padded match.
func ofTestFlowEntryInst(table uint8, pkts, byts uint64, oxm, inst []byte) []byte {
	matchLen := 4 + len(oxm)
	matchPadded := (matchLen + 7) &^ 7
	total := 48 + matchPadded + len(inst)
	e := make([]byte, total)
	binary.BigEndian.PutUint16(e[0:2], uint16(total))
	e[2] = table
	binary.BigEndian.PutUint64(e[32:40], pkts)
	binary.BigEndian.PutUint64(e[40:48], byts)
	binary.BigEndian.PutUint16(e[48:50], ofpmtOXM)
	binary.BigEndian.PutUint16(e[50:52], uint16(matchLen))
	copy(e[52:], oxm)
	copy(e[48+matchPadded:], inst)
	return e
}

// ctNatInstruction builds an OFPIT_APPLY_ACTIONS instruction holding one
// NXAST_CT action (24-byte nx_action_conntrack) with one nested NXAST_NAT
// (16-byte nx_action_nat, flags per natFlags): the wire shape of
// ct(table=..,zone=..,nat) and ct(commit,..,nat(src/dst=..)).
func ctNatInstruction(natFlags uint16) []byte {
	const ctLen = 24 + 16
	inst := make([]byte, 8+ctLen)
	binary.BigEndian.PutUint16(inst[0:2], ofpitApplyActions)
	binary.BigEndian.PutUint16(inst[2:4], uint16(len(inst)))
	ct := inst[8:]
	binary.BigEndian.PutUint16(ct[0:2], ofpatVendor)
	binary.BigEndian.PutUint16(ct[2:4], ctLen)
	binary.BigEndian.PutUint32(ct[4:8], nxVendorID)
	binary.BigEndian.PutUint16(ct[8:10], nxastCT)
	ct[18] = 0xff // recirc_table = NX_CT_RECIRC_NONE
	nat := ct[24:]
	binary.BigEndian.PutUint16(nat[0:2], ofpatVendor)
	binary.BigEndian.PutUint16(nat[2:4], 16)
	binary.BigEndian.PutUint32(nat[4:8], nxVendorID)
	binary.BigEndian.PutUint16(nat[8:10], nxastNAT)
	binary.BigEndian.PutUint16(nat[12:14], natFlags)
	return inst
}

// ofFlowReplyMsg wraps raw ofp_flow_stats entries into one full multipart
// reply message (parseFlowStatsReply consumes the whole message).
func ofFlowReplyMsg(entries ...[]byte) []byte {
	var body []byte
	for _, e := range entries {
		body = append(body, e...)
	}
	msg := make([]byte, 16+len(body))
	msg[0] = ofpVersion13
	msg[1] = ofptMultipartReply
	binary.BigEndian.PutUint16(msg[2:4], uint16(len(msg)))
	binary.BigEndian.PutUint16(msg[8:10], ofpmpFlow)
	copy(msg[16:], body)
	return msg
}

func ipv4DstOXM(ip [4]byte) []byte {
	oxm := make([]byte, 8)
	binary.BigEndian.PutUint32(oxm[0:4], oxmIPv4Dst)
	copy(oxm[4:8], ip[:])
	return oxm
}

func ipv4SrcOXM(ip [4]byte) []byte {
	oxm := make([]byte, 8)
	binary.BigEndian.PutUint32(oxm[0:4], oxmIPv4Src)
	copy(oxm[4:8], ip[:])
	return oxm
}

// TestParseFlowStatsReplyTableIDAndNATActions pins the reply parsing: each
// ofp_flow_stats entry's table_id (offset 2) is retained in FlowStat.TableID,
// and the NXAST_NAT action nested in NXAST_CT is decoded into the
// HasNAT/NATSrc/NATDst fields — the bare nat (no src/dst flags) is the
// unsnat/undnat fingerprint the FIP table detection relies on.
func TestParseFlowStatsReplyTableIDAndNATActions(t *testing.T) {
	ext := [4]byte{203, 0, 113, 7}
	internal := [4]byte{10, 0, 0, 5}
	entries := [][]byte{
		// unsnat shape: table 13, ip4.dst == FIP, bare ct(...,nat).
		ofTestFlowEntryInst(13, 9, 90, ipv4DstOXM(ext), ctNatInstruction(0)),
		// dnat commit shape: table 16, same match, nat(dst=...).
		ofTestFlowEntryInst(16, 3, 30, ipv4DstOXM(ext), ctNatInstruction(nxNatFDst)),
		// undnat shape: table 46, ip4.src == internal, bare nat.
		ofTestFlowEntryInst(46, 7, 70, ipv4SrcOXM(internal), ctNatInstruction(0)),
		// snat commit shape: table 48, nat(src=...).
		ofTestFlowEntryInst(48, 5, 50, ipv4SrcOXM(internal), ctNatInstruction(nxNatFSrc)),
		// dnat_and_snat commit shape: both specs at once.
		ofTestFlowEntryInst(16, 1, 10, ipv4DstOXM(ext), ctNatInstruction(nxNatFSrc|nxNatFDst)),
		// A plain output flow: no ct/nat at all, table id 0.
		ofTestFlowEntry(0, 2, 20, nil),
	}
	flows, err := parseFlowStatsReply(ofFlowReplyMsg(entries...))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(flows) != len(entries) {
		t.Fatalf("parsed %d flows, want %d", len(flows), len(entries))
	}
	wantTables := []uint8{13, 16, 46, 48, 16, 0}
	for i, w := range wantTables {
		if flows[i].TableID != w {
			t.Errorf("flows[%d].TableID = %d, want %d", i, flows[i].TableID, w)
		}
	}
	if !flows[0].HasNAT || flows[0].NATSrc || flows[0].NATDst {
		t.Errorf("flows[0] (bare nat) = %+v, want HasNAT with neither src nor dst spec", flows[0])
	}
	if !flows[1].NATDst || flows[1].NATSrc {
		t.Errorf("flows[1] (nat(dst=)) = %+v, want NATDst only", flows[1])
	}
	if !flows[2].HasNAT || flows[2].NATSrc || flows[2].NATDst {
		t.Errorf("flows[2] (bare nat) = %+v, want bare", flows[2])
	}
	if !flows[3].NATSrc || flows[3].NATDst {
		t.Errorf("flows[3] (nat(src=)) = %+v, want NATSrc only", flows[3])
	}
	if !flows[4].NATSrc || !flows[4].NATDst {
		t.Errorf("flows[4] (nat(src,dst)) = %+v, want both specs", flows[4])
	}
	if flows[5].HasNAT {
		t.Errorf("flows[5] (no ct) = %+v, want no nat", flows[5])
	}
}

// TestDumpAllFlowsEncodesOFPTTAllAndPerTableStays pins the ofclient dump
// contract: DumpAllFlowsContext requests OFPMP_FLOW with table_id = OFPTT_ALL
// (0xff) and the reply entries keep their per-flow table id, while the
// per-table DumpFlowsContext still encodes the requested table id and works
// unchanged on the same session.
func TestDumpAllFlowsEncodesOFPTTAllAndPerTableStays(t *testing.T) {
	// Declared separately: the handler below closes over srv.
	var srv *fakeOFServer
	srv = startFakeOF(t, func(xid uint32, mt uint16, send func([]byte)) {
		if mt != ofpmpFlow {
			t.Errorf("unexpected multipart type %d", mt)
			return
		}
		tbl := byte(ofpttAll)
		if req := srv.lastMultipartReq(); len(req) > 16 {
			tbl = req[16]
		}
		if tbl == ofpttAll {
			// Two tables' flows in one MORE-flagged reply chain: the
			// per-flow table ids must survive into FlowStat.TableID.
			m1 := mpReplyFor(xid, mt, ofTestFlowEntry(13, 1, 10, nil))
			binary.BigEndian.PutUint16(m1[10:12], ofpmpfReplyMore)
			send(m1)
			send(mpReplyFor(xid, mt, ofTestFlowEntry(46, 2, 20, nil)))
			return
		}
		send(mpReplyFor(xid, mt, ofTestFlowEntry(tbl, 3, 30, nil)))
	})
	sess, err := OpenSession(filepath.Join(filepath.Dir(srv.ln.Addr().String()), "br-int.mgmt"))
	if err != nil {
		t.Fatalf("open session: %v", err)
	}
	defer sess.Close()

	flows, err := sess.DumpAllFlowsContext(context.Background())
	if err != nil {
		t.Fatalf("DumpAllFlowsContext: %v", err)
	}
	if req := srv.lastMultipartReq(); len(req) <= 16 || req[16] != ofpttAll {
		t.Fatalf("all-tables request table_id = %v, want 0xff (OFPTT_ALL)", req)
	}
	if len(flows) != 2 || flows[0].TableID != 13 || flows[1].TableID != 46 {
		t.Fatalf("all-tables flows = %+v, want table ids 13 and 46", flows)
	}

	flows, err = sess.DumpFlowsContext(context.Background(), 7)
	if err != nil {
		t.Fatalf("DumpFlowsContext(7): %v", err)
	}
	if req := srv.lastMultipartReq(); len(req) <= 16 || req[16] != 7 {
		t.Fatalf("per-table request table_id = %v, want 7", req)
	}
	if len(flows) != 1 || flows[0].TableID != 7 {
		t.Fatalf("per-table flows = %+v, want one flow with TableID 7", flows)
	}
}

func TestDumpAllFlowsFilteredContext(t *testing.T) {
	ext := [4]byte{203, 0, 113, 7}
	keptWire := ofTestFlowEntryInst(13, 9, 90, ipv4DstOXM(ext), ctNatInstruction(0))
	droppedCommit := ofTestFlowEntryInst(16, 3, 30, ipv4DstOXM(ext), ctNatInstruction(nxNatFDst))
	droppedNoise := ofTestFlowEntry(65, 2, 20, nil)

	srv := startFakeOF(t, func(xid uint32, mt uint16, send func([]byte)) {
		m1 := mpReplyFor(xid, mt, append(append([]byte{}, keptWire...), droppedCommit...))
		binary.BigEndian.PutUint16(m1[10:12], ofpmpfReplyMore)
		send(m1)
		send(mpReplyFor(xid, mt, droppedNoise))
	})
	sess, err := OpenSession(filepath.Join(filepath.Dir(srv.ln.Addr().String()), "br-int.mgmt"))
	if err != nil {
		t.Fatalf("open session: %v", err)
	}
	defer sess.Close()

	flows, counts, err := sess.DumpAllFlowsFilteredContext(context.Background(), func(f *FlowStat) bool {
		return f.HasNAT && !f.NATSrc && !f.NATDst
	})
	if err != nil {
		t.Fatalf("DumpAllFlowsFilteredContext: %v", err)
	}
	if len(flows) != 1 || flows[0].TableID != 13 {
		t.Fatalf("filtered flows = %+v, want 1 kept flow from table 13", flows)
	}
	if counts[13] != 1 || counts[16] != 1 || counts[65] != 1 {
		t.Fatalf("table counts = %v, want {13:1, 16:1, 65:1}", counts)
	}
	ip, ok := flows[0].Match.IPv4Dst()
	if !ok || ip != "203.0.113.7" {
		t.Fatalf("kept IPv4Dst = (%q, %v), want 203.0.113.7", ip, ok)
	}
	if cap(flows[0].Match[oxmIPv4Dst]) != 4 {
		t.Errorf("cloned OXM slice cap = %d, want 4 (must not alias 64K frame buffer)", cap(flows[0].Match[oxmIPv4Dst]))
	}
}

// ctCloneNATInstruction builds one OFPIT_APPLY_ACTIONS instruction whose
// action list holds NXAST_CT (with a nested bare NXAST_NAT) followed by
// NXAST_CLONE (with nested NXAST_NAT(src) + OFPAT_OUTPUT): the full
// OVS commit-flow shape proving the alignment and stray-tail checks do not
// over-reject legitimate nested containers.
func ctCloneNATInstruction() []byte {
	const ctLen = 24 + 16
	ct := make([]byte, ctLen)
	binary.BigEndian.PutUint16(ct[0:2], ofpatVendor)
	binary.BigEndian.PutUint16(ct[2:4], ctLen)
	binary.BigEndian.PutUint32(ct[4:8], nxVendorID)
	binary.BigEndian.PutUint16(ct[8:10], nxastCT)
	ct[18] = 0xff // recirc_table = NX_CT_RECIRC_NONE
	nat := ct[24:]
	binary.BigEndian.PutUint16(nat[0:2], ofpatVendor)
	binary.BigEndian.PutUint16(nat[2:4], 16)
	binary.BigEndian.PutUint32(nat[4:8], nxVendorID)
	binary.BigEndian.PutUint16(nat[8:10], nxastNAT)

	cloneNested := append(natAction(nxNatFSrc), outputAction(9)...)
	clone := make([]byte, 16+len(cloneNested))
	binary.BigEndian.PutUint16(clone[0:2], ofpatVendor)
	binary.BigEndian.PutUint16(clone[2:4], uint16(len(clone)))
	binary.BigEndian.PutUint32(clone[4:8], nxVendorID)
	binary.BigEndian.PutUint16(clone[8:10], nxastClone)
	copy(clone[16:], cloneNested)

	actions := append(append([]byte{}, ct...), clone...)
	inst := make([]byte, 8+len(actions))
	binary.BigEndian.PutUint16(inst[0:2], ofpitApplyActions)
	binary.BigEndian.PutUint16(inst[2:4], uint16(len(inst)))
	copy(inst[8:], actions)
	return inst
}

// TestParseFlowStatsReplyCTCloneNATValidShape pins that the fail-fast
// alignment/stray-tail checks accept the legitimate OVS nested shape:
// APPLY_ACTIONS { NXAST_CT { NXAST_NAT bare }, NXAST_CLONE { NXAST_NAT(src),
// OFPAT_OUTPUT } } parses cleanly with all fields decoded.
func TestParseFlowStatsReplyCTCloneNATValidShape(t *testing.T) {
	entry := ofTestFlowEntryInst(48, 5, 50, ipv4SrcOXM([4]byte{10, 0, 0, 5}), ctCloneNATInstruction())
	flows, err := parseFlowStatsReply(ofFlowReplyMsg(entry))
	if err != nil {
		t.Fatalf("valid CT+clone+NAT shape rejected: %v", err)
	}
	if len(flows) != 1 {
		t.Fatalf("parsed %d flows, want 1", len(flows))
	}
	fs := flows[0]
	if !fs.HasNAT || !fs.NATSrc || fs.NATDst {
		t.Errorf("NAT flags = %+v, want HasNAT with src only", fs)
	}
	if !fs.HasClone {
		t.Errorf("HasClone not set: %+v", fs)
	}
	if len(fs.OutputPorts) != 1 || fs.OutputPorts[0] != 9 {
		t.Errorf("output ports = %v, want [9]", fs.OutputPorts)
	}
}

// TestParseOXMFailFast pins the fail-fast contract of the OXM match parser:
// a well-formed TLV list decodes cleanly, while a corrupt reply — a
// truncated tail or a zero-length payload (invalid per the OXM wire
// format) — returns an error instead of silently dropping fields (a silent
// drop under-decodes matches and quietly loses metadata/reg15/IP fields).
// Short-but-valid payload lengths stay accepted: OXM_OF_VLAN_VID carries a
// 2-byte payload.
func TestParseOXMFailFast(t *testing.T) {
	valid := func() []byte {
		b := make([]byte, 12)
		binary.BigEndian.PutUint32(b[0:4], oxmMetadata)
		for i := 4; i < 12; i++ {
			b[i] = byte(i)
		}
		return b
	}
	m := OXM{}
	if err := parseOXM(m, valid()); err != nil {
		t.Fatalf("valid OXM list rejected: %v", err)
	}
	if _, ok := m[oxmMetadata]; !ok {
		t.Fatal("valid OXM list not decoded")
	}

	// Truncated tail: metadata header declaring 8 payload bytes with only
	// 3 present.
	trunc := valid()[:11]
	if err := parseOXM(OXM{}, trunc); err == nil {
		t.Fatal("truncated OXM tail accepted")
	}

	// Zero-length payload: invalid OXM header.
	zero := make([]byte, 4)
	binary.BigEndian.PutUint32(zero, 0x80000400)
	if err := parseOXM(OXM{}, zero); err == nil {
		t.Fatal("zero-length OXM payload accepted")
	}

	// Stray 1-3 byte remainder: framing loss, not decodable.
	stray := append(valid(), 0x80)
	if err := parseOXM(OXM{}, stray); err == nil {
		t.Fatal("stray OXM tail bytes accepted")
	}

	// 2-byte payload (VLAN VID) must stay valid: a literal n<4 rejection
	// would fail dumps of legitimate VLAN-tagged flows.
	vlan := make([]byte, 6)
	binary.BigEndian.PutUint32(vlan[0:4], oxmVLANVid)
	vlan[4], vlan[5] = 0x10, 0x64
	if err := parseOXM(OXM{}, vlan); err != nil {
		t.Fatalf("2-byte VLAN VID OXM rejected: %v", err)
	}

	// A corrupt match fails the whole dump via parseFlowStatsReply
	// (threaded through the caller).
	bad := ofTestFlowEntry(9, 1, 2, valid()[:11])
	if _, err := parseFlowStatsReply(ofFlowReplyMsg(bad)); err == nil {
		t.Fatal("parseFlowStatsReply accepted a corrupt OXM match")
	}
}

// cloneInstruction builds an OFPIT_APPLY_ACTIONS instruction holding one
// NXAST_CLONE wrapping the given nested action bytes: the wire shape of
// clone(recirc_table=.., <actions>). Per ovs ofp-actions.c the clone is
// "struct ext_action_header" (16 bytes: type/len/vendor/subtype/pad[6],
// len at least 16) followed by the embedded actions.
func cloneInstruction(nested []byte) []byte {
	total := 16 + len(nested)
	inst := make([]byte, 8+total)
	binary.BigEndian.PutUint16(inst[0:2], ofpitApplyActions)
	binary.BigEndian.PutUint16(inst[2:4], uint16(len(inst)))
	clone := inst[8:]
	binary.BigEndian.PutUint16(clone[0:2], ofpatVendor)
	binary.BigEndian.PutUint16(clone[2:4], uint16(total))
	binary.BigEndian.PutUint32(clone[4:8], nxVendorID)
	binary.BigEndian.PutUint16(clone[8:10], nxastClone)
	copy(clone[16:], nested)
	return inst
}

// natAction builds a standalone 16-byte NXAST_NAT action with the given
// flags (also usable nested inside clone/CT).
func natAction(natFlags uint16) []byte {
	a := make([]byte, 16)
	binary.BigEndian.PutUint16(a[0:2], ofpatVendor)
	binary.BigEndian.PutUint16(a[2:4], 16)
	binary.BigEndian.PutUint32(a[4:8], nxVendorID)
	binary.BigEndian.PutUint16(a[8:10], nxastNAT)
	binary.BigEndian.PutUint16(a[12:14], natFlags)
	return a
}

// outputAction builds a 16-byte OFPAT_OUTPUT action for the given port.
func outputAction(port uint32) []byte {
	a := make([]byte, 16)
	binary.BigEndian.PutUint16(a[0:2], ofpatOutput)
	binary.BigEndian.PutUint16(a[2:4], 16)
	binary.BigEndian.PutUint32(a[4:8], port)
	return a
}

// TestParseFlowStatsReplyNATInsideClone pins the NXAST_CLONE recursion:
// clone is a container action like CT, and a NAT spec (or output port)
// nested inside it must be detected, not missed.
func TestParseFlowStatsReplyNATInsideClone(t *testing.T) {
	nested := append(natAction(nxNatFSrc|nxNatFDst), outputAction(9)...)
	entry := ofTestFlowEntryInst(13, 4, 40, ipv4DstOXM([4]byte{203, 0, 113, 7}), cloneInstruction(nested))
	flows, err := parseFlowStatsReply(ofFlowReplyMsg(entry))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(flows) != 1 {
		t.Fatalf("parsed %d flows, want 1", len(flows))
	}
	fs := flows[0]
	if !fs.HasClone {
		t.Errorf("HasClone not set: %+v", fs)
	}
	if !fs.HasNAT || !fs.NATSrc || !fs.NATDst {
		t.Errorf("NAT inside clone not decoded: %+v", fs)
	}
	if len(fs.OutputPorts) != 1 || fs.OutputPorts[0] != 9 {
		t.Errorf("output inside clone not decoded: OutputPorts=%v", fs.OutputPorts)
	}
}

// TestParseFlowStatsRejectsMalformedActionLengths pins the fail-fast
// action/instruction parsing: a malformed length must fail the whole dump
// instead of returning the partially-decoded entry (whose NAT flag / output
// port would be silently lost) as valid.
func TestParseFlowStatsRejectsMalformedActionLengths(t *testing.T) {
	cases := map[string][]byte{
		// Instruction length 4 (< 8, impossible per the wire format).
		"short instruction length": func() []byte {
			inst := ctNatInstruction(0)
			binary.BigEndian.PutUint16(inst[2:4], 4)
			return inst
		}(),
		// Instruction length beyond the entry tail.
		"oversized instruction length": func() []byte {
			inst := ctNatInstruction(0)
			binary.BigEndian.PutUint16(inst[2:4], 1<<12)
			return inst
		}(),
		// Action length 4 inside a valid APPLY_ACTIONS instruction.
		"short action length": func() []byte {
			inst := make([]byte, 8+16)
			binary.BigEndian.PutUint16(inst[0:2], ofpitApplyActions)
			binary.BigEndian.PutUint16(inst[2:4], uint16(len(inst)))
			a := inst[8:]
			binary.BigEndian.PutUint16(a[0:2], ofpatOutput)
			binary.BigEndian.PutUint16(a[2:4], 4)
			return inst
		}(),
		// Action length beyond the instruction body.
		"oversized action length": func() []byte {
			inst := make([]byte, 8+16)
			binary.BigEndian.PutUint16(inst[0:2], ofpitApplyActions)
			binary.BigEndian.PutUint16(inst[2:4], uint16(len(inst)))
			a := inst[8:]
			binary.BigEndian.PutUint16(a[0:2], ofpatOutput)
			binary.BigEndian.PutUint16(a[2:4], 1<<12)
			return inst
		}(),
		// 4 stray bytes after a valid instruction (8-aligned until the
		// remainder): previously silently dropped, must now fail.
		"stray instruction tail": func() []byte {
			return append(ctNatInstruction(0), 0xde, 0xad, 0xbe, 0xef)
		}(),
		// Non-aligned instruction length 44 (declared within bounds;
		// OVS never emits it — instructions are 8-aligned).
		"non-aligned instruction length": func() []byte {
			inst := ctNatInstruction(0)
			binary.BigEndian.PutUint16(inst[2:4], 44)
			return inst
		}(),
		// 8-aligned instruction (il=24) holding an action claiming al=12
		// (must pass parseInstructions and fail in parseActions's al%8 check).
		"non-aligned action length": func() []byte {
			inst := make([]byte, 8+16)
			binary.BigEndian.PutUint16(inst[0:2], ofpitApplyActions)
			binary.BigEndian.PutUint16(inst[2:4], uint16(len(inst)))
			a := inst[8:]
			binary.BigEndian.PutUint16(a[0:2], ofpatOutput)
			binary.BigEndian.PutUint16(a[2:4], 12)
			return inst
		}(),
	}
	for name, inst := range cases {
		entry := ofTestFlowEntryInst(13, 1, 10, ipv4DstOXM([4]byte{203, 0, 113, 7}), inst)
		flows, err := parseFlowStatsReply(ofFlowReplyMsg(entry))
		if err == nil {
			t.Errorf("%s: parseFlowStatsReply accepted the malformed entry: %+v", name, flows)
		}
		if len(flows) != 0 {
			t.Errorf("%s: partial entry must not be returned, got %d", name, len(flows))
		}
	}
	if err := parseActions(&FlowStat{}, append(outputAction(9), 0xde, 0xad, 0xbe, 0xef)); err == nil {
		t.Fatal("parseActions accepted 4-byte stray action tail")
	}
}
