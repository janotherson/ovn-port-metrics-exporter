// SPDX-License-Identifier: Apache-2.0

package ofclient

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func ipv6OXM(header uint32, ip netip.Addr) []byte {
	raw := ip.As16()
	oxm := make([]byte, 4+len(raw))
	binary.BigEndian.PutUint32(oxm[0:4], header)
	copy(oxm[4:], raw[:])
	return oxm
}

func ipv6MaskedOXM(header uint32, ip, mask netip.Addr) []byte {
	ipRaw := ip.As16()
	maskRaw := mask.As16()
	oxm := make([]byte, 4+16+16)
	binary.BigEndian.PutUint32(oxm[0:4], header)
	copy(oxm[4:20], ipRaw[:])
	copy(oxm[20:36], maskRaw[:])
	return oxm
}

func metadataOXM(v uint64) []byte {
	oxm := make([]byte, 12)
	binary.BigEndian.PutUint32(oxm[0:4], oxmMetadata)
	binary.BigEndian.PutUint64(oxm[4:12], v)
	return oxm
}

func TestOXMIPv6Constants(t *testing.T) {
	if got, want := uint32(oxmIPv6Src), uint32(0x8000<<16|26<<9|16); got != want {
		t.Errorf("oxmIPv6Src = %#x, want %#x", got, want)
	}
	if got, want := uint32(oxmIPv6Dst), uint32(0x8000<<16|27<<9|16); got != want {
		t.Errorf("oxmIPv6Dst = %#x, want %#x", got, want)
	}
}

func TestOXMIPv6ExactCanonicalAndRejections(t *testing.T) {
	const (
		oxmIPv6SrcW = 0x80003520 // OXM_OF_IPV6_SRC (hasmask=1, len=32)
		oxmIPv6DstW = 0x80003720 // OXM_OF_IPV6_DST (hasmask=1, len=32)
	)
	nonCanon := netip.MustParseAddr("2001:0db8:0000:0000::1")
	wantCanon := "2001:db8::1"
	mappedV4 := netip.MustParseAddr("::ffff:192.0.2.1")
	mask64 := netip.MustParseAddr("ffff:ffff:ffff:ffff::")

	t.Run("exact canonical RFC 5952", func(t *testing.T) {
		raw := nonCanon.As16()
		m := OXM{
			oxmIPv6Src: raw[:],
			oxmIPv6Dst: raw[:],
		}
		if got, ok := m.IPv6Src(); !ok || got != wantCanon {
			t.Errorf("IPv6Src() = (%q, %v), want (%q, true)", got, ok, wantCanon)
		}
		if got, ok := m.IPv6Dst(); !ok || got != wantCanon {
			t.Errorf("IPv6Dst() = (%q, %v), want (%q, true)", got, ok, wantCanon)
		}
	})

	t.Run("masked prefix headers rejected", func(t *testing.T) {
		ipRaw := nonCanon.As16()
		maskRaw := mask64.As16()
		maskedVal := append(append([]byte{}, ipRaw[:]...), maskRaw[:]...)
		m := OXM{
			oxmIPv6SrcW: maskedVal,
			oxmIPv6DstW: maskedVal,
		}
		if got, ok := m.IPv6Src(); ok || got != "" {
			t.Errorf("IPv6Src() with masked header = (%q, %v), want (\"\", false)", got, ok)
		}
		if got, ok := m.IPv6Dst(); ok || got != "" {
			t.Errorf("IPv6Dst() with masked header = (%q, %v), want (\"\", false)", got, ok)
		}
		if got, ok := m.IPSrc(); ok || got != "" {
			t.Errorf("IPSrc() with masked header = (%q, %v), want (\"\", false)", got, ok)
		}
		if got, ok := m.IPDst(); ok || got != "" {
			t.Errorf("IPDst() with masked header = (%q, %v), want (\"\", false)", got, ok)
		}
	})

	t.Run("wrong payload lengths rejected", func(t *testing.T) {
		for _, n := range []int{0, 4, 15, 17, 32} {
			payload := make([]byte, n)
			m := OXM{
				oxmIPv6Src: payload,
				oxmIPv6Dst: payload,
			}
			if got, ok := m.IPv6Src(); ok || got != "" {
				t.Errorf("len=%d: IPv6Src() = (%q, %v), want (\"\", false)", n, got, ok)
			}
			if got, ok := m.IPv6Dst(); ok || got != "" {
				t.Errorf("len=%d: IPv6Dst() = (%q, %v), want (\"\", false)", n, got, ok)
			}
		}
	})

	t.Run("IPv4-mapped IPv6 rejected", func(t *testing.T) {
		raw := mappedV4.As16()
		m := OXM{
			oxmIPv6Src: raw[:],
			oxmIPv6Dst: raw[:],
		}
		if got, ok := m.IPv6Src(); ok || got != "" {
			t.Errorf("IPv6Src() on ::ffff:192.0.2.1 = (%q, %v), want (\"\", false)", got, ok)
		}
		if got, ok := m.IPv6Dst(); ok || got != "" {
			t.Errorf("IPv6Dst() on ::ffff:192.0.2.1 = (%q, %v), want (\"\", false)", got, ok)
		}
		if got, ok := m.IPSrc(); ok || got != "" {
			t.Errorf("IPSrc() on ::ffff:192.0.2.1 = (%q, %v), want (\"\", false)", got, ok)
		}
		if got, ok := m.IPDst(); ok || got != "" {
			t.Errorf("IPDst() on ::ffff:192.0.2.1 = (%q, %v), want (\"\", false)", got, ok)
		}
	})
}

func TestOXMIPSrcAndIPDst(t *testing.T) {
	v4Src := [4]byte{10, 0, 0, 5}
	v4Dst := [4]byte{203, 0, 113, 7}
	v6Src := netip.MustParseAddr("fd00:0000:0000:0001::10")
	v6Dst := netip.MustParseAddr("2001:0db8:0000:0000::1")
	v6SrcRaw := v6Src.As16()
	v6DstRaw := v6Dst.As16()

	cases := []struct {
		name    string
		m       OXM
		wantSrc string
		srcOK   bool
		wantDst string
		dstOK   bool
	}{
		{
			name: "empty",
			m:    OXM{},
		},
		{
			name: "ipv4 only",
			m: OXM{
				oxmIPv4Src: v4Src[:],
				oxmIPv4Dst: v4Dst[:],
			},
			wantSrc: "10.0.0.5",
			srcOK:   true,
			wantDst: "203.0.113.7",
			dstOK:   true,
		},
		{
			name: "ipv6 only",
			m: OXM{
				oxmIPv6Src: v6SrcRaw[:],
				oxmIPv6Dst: v6DstRaw[:],
			},
			wantSrc: "fd00:0:0:1::10",
			srcOK:   true,
			wantDst: "2001:db8::1",
			dstOK:   true,
		},
		{
			name: "ipv4 takes precedence over ipv6",
			m: OXM{
				oxmIPv4Src: v4Src[:],
				oxmIPv6Src: v6SrcRaw[:],
				oxmIPv4Dst: v4Dst[:],
				oxmIPv6Dst: v6DstRaw[:],
			},
			wantSrc: "10.0.0.5",
			srcOK:   true,
			wantDst: "203.0.113.7",
			dstOK:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got, ok := tc.m.IPSrc(); ok != tc.srcOK || got != tc.wantSrc {
				t.Errorf("IPSrc() = (%q, %v), want (%q, %v)", got, ok, tc.wantSrc, tc.srcOK)
			}
			if got, ok := tc.m.IPDst(); ok != tc.dstOK || got != tc.wantDst {
				t.Errorf("IPDst() = (%q, %v), want (%q, %v)", got, ok, tc.wantDst, tc.dstOK)
			}
		})
	}
}

func TestParseFlowStatsReplyIPv6AndBareNAT(t *testing.T) {
	const (
		oxmIPv6SrcW = 0x80003520
		oxmIPv6DstW = 0x80003720
	)
	extV6 := netip.MustParseAddr("2001:0db8:0000:0000::1")
	intV6 := netip.MustParseAddr("fd00:0000:0000:0000::42")
	mask64 := netip.MustParseAddr("ffff:ffff:ffff:ffff::")
	mapped := netip.MustParseAddr("::ffff:192.0.2.1")

	unsnatOXM := append(metadataOXM(0x1a), ipv6OXM(oxmIPv6Dst, extV6)...)
	undnatOXM := append(metadataOXM(0x1a), ipv6OXM(oxmIPv6Src, intV6)...)
	maskedOXM := append(metadataOXM(0x1a), ipv6MaskedOXM(oxmIPv6DstW, extV6, mask64)...)
	maskedSrcOXM := append(metadataOXM(0x1a), ipv6MaskedOXM(oxmIPv6SrcW, intV6, mask64)...)
	mappedOXM := append(metadataOXM(0x1a), ipv6OXM(oxmIPv6Dst, mapped)...)
	v4OXM := append(metadataOXM(0x1b), ipv4DstOXM([4]byte{203, 0, 113, 9})...)

	entries := [][]byte{
		// IPv6 unsnat: table 13, metadata=0x1a, ip6.dst == 2001:db8::1, bare ct(...,nat).
		ofTestFlowEntryInst(13, 12, 1200, unsnatOXM, ctNatInstruction(0)),
		// IPv6 undnat: table 46, metadata=0x1a, ip6.src == fd00::42, bare ct(...,nat).
		ofTestFlowEntryInst(46, 8, 800, undnatOXM, ctNatInstruction(0)),
		// Masked IPv6 dst /64: must not yield an exact IP.
		ofTestFlowEntryInst(13, 3, 300, maskedOXM, ctNatInstruction(0)),
		// Masked IPv6 src /64: must not yield an exact IP.
		ofTestFlowEntryInst(46, 4, 400, maskedSrcOXM, ctNatInstruction(0)),
		// IPv4-mapped IPv6 dst: must be rejected.
		ofTestFlowEntryInst(13, 5, 500, mappedOXM, ctNatInstruction(0)),
		// IPv4 unsnat for side-by-side IPDst check.
		ofTestFlowEntryInst(13, 7, 700, v4OXM, ctNatInstruction(0)),
		// Empty match flow.
		ofTestFlowEntry(0, 1, 64, nil),
	}

	flows, err := parseFlowStatsReply(ofFlowReplyMsg(entries...))
	if err != nil {
		t.Fatalf("parseFlowStatsReply: %v", err)
	}
	if len(flows) != len(entries) {
		t.Fatalf("got %d flows, want %d", len(flows), len(entries))
	}

	// Flow 0: IPv6 unsnat.
	if md, ok := flows[0].Match.Metadata(); !ok || md != 0x1a {
		t.Errorf("flows[0] Metadata = (%#x, %v), want (0x1a, true)", md, ok)
	}
	if !flows[0].HasNAT || flows[0].NATSrc || flows[0].NATDst {
		t.Errorf("flows[0] NAT flags = %+v, want bare nat", flows[0])
	}
	if ip, ok := flows[0].Match.IPDst(); !ok || ip != "2001:db8::1" {
		t.Errorf("flows[0] IPDst = (%q, %v), want (\"2001:db8::1\", true)", ip, ok)
	}
	if _, ok := flows[0].Match.IPSrc(); ok {
		t.Errorf("flows[0] unexpectedly matched IPSrc")
	}

	// Flow 1: IPv6 undnat.
	if md, ok := flows[1].Match.Metadata(); !ok || md != 0x1a {
		t.Errorf("flows[1] Metadata = (%#x, %v), want (0x1a, true)", md, ok)
	}
	if !flows[1].HasNAT || flows[1].NATSrc || flows[1].NATDst {
		t.Errorf("flows[1] NAT flags = %+v, want bare nat", flows[1])
	}
	if ip, ok := flows[1].Match.IPSrc(); !ok || ip != "fd00::42" {
		t.Errorf("flows[1] IPSrc = (%q, %v), want (\"fd00::42\", true)", ip, ok)
	}
	if _, ok := flows[1].Match.IPDst(); ok {
		t.Errorf("flows[1] unexpectedly matched IPDst")
	}

	// Flow 2 & 3: masked IPv6 prefixes rejected.
	if ip, ok := flows[2].Match.IPDst(); ok || ip != "" {
		t.Errorf("flows[2] masked dst IPDst = (%q, %v), want (\"\", false)", ip, ok)
	}
	if ip, ok := flows[3].Match.IPSrc(); ok || ip != "" {
		t.Errorf("flows[3] masked src IPSrc = (%q, %v), want (\"\", false)", ip, ok)
	}

	// Flow 4: IPv4-mapped IPv6 rejected.
	if ip, ok := flows[4].Match.IPDst(); ok || ip != "" {
		t.Errorf("flows[4] mapped v4 IPDst = (%q, %v), want (\"\", false)", ip, ok)
	}

	// Flow 5: IPv4 unsnat still matches via IPDst.
	if ip, ok := flows[5].Match.IPDst(); !ok || ip != "203.0.113.9" {
		t.Errorf("flows[5] IPDst = (%q, %v), want (\"203.0.113.9\", true)", ip, ok)
	}

	// Flow 6: empty match returns false for both.
	if _, ok := flows[6].Match.IPSrc(); ok {
		t.Errorf("flows[6] empty IPSrc matched")
	}
	if _, ok := flows[6].Match.IPDst(); ok {
		t.Errorf("flows[6] empty IPDst matched")
	}
}
