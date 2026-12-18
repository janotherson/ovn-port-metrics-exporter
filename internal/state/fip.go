// SPDX-License-Identifier: Apache-2.0

package state

import (
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"github.com/janotherson/ovn-port-metrics-exporter/internal/ovsdbclient"
)

// The per-FIP inventory is parsed from SB Logical_Flow rows: northd
// materializes every NB NAT dnat_and_snat rule as a flow pair in the
// logical-router pipeline — lr_in_dnat (match contains `ip4.dst == <FIP>` or
// `ip6.dst == <FIP>`, action `ct_dnat(<internal>);`) and lr_out_snat (match
// contains `ip4.src == <internal>` or `ip6.src == <internal>`, action
// `ct_snat(<FIP>);`), with the router datapath UUID in the logical_datapath
// column (present on both 24.03 and 26.03 schemas; the plain "datapath" name
// is not a valid SB column — the NB Port_Binding-style name fails the whole
// select). No NB access is needed at all. Both select and monitor_cond_since
// filter Logical_Flow server-side via external_ids["stage-name"] ("lr_in_dnat"
// / "lr_out_snat") and non-empty logical_datapath; the parser below strictly
// re-validates every row inside those stages (and OVSDB string conditions on
// actions remain unused because actions includes ... returns zero rows on
// 26.03).
//
// Action shapes seen live (OVN 26.03): all 328 dnat rows are
// plain `ct_dnat(<internal>);`; on the snat side only 30 rows are plain
// `ct_snat(<fip>);` while the dominant 298-row form is compound —
// `eth.src = fa:16:3e:xx:xx:xx; ct_snat(<fip>);`. The action string is
// therefore parsed statement-by-statement (split on `;`, trimmed): the
// row is accepted when exactly one statement matches the single-IP
// target op, the opposite op never appears, and every other statement is
// empty, a bare `ct_commit` (benign northd commit action in the same
// pipeline stage), a bare `next`, or a simple assignment without any `ct_`
// token (the `eth.src = ...` preamble). Any other `ct_*` statement (ct_lb,
// ct_nat, multi-arg LB forms, no-arg hairpin forms, ct_snat_to_gw) or a bare
// garbage token rejects the whole row.

const lfTable = "Logical_Flow"

// Statement-level single-IP (IPv4 or IPv6) action regexes. Everything northd
// generates that is NOT a FIP-rule statement must fail here:
//   - LB load-balancing statements: `ct_dnat(ip1,ip2)` (multi-arg) and
//     the no-arg hairpin form `ct_dnat()` — the arg class admits only
//     characters valid in a single IPv4 or IPv6 literal (commas, slashes,
//     percent signs, and spaces break the charset);
//   - `ct_dnat_to_gw(...)`, `ct_lb`, `ct_nat` and any other ct_* token —
//     rejected by the statement scan below;
//   - subnet SNAT / CIDR matches: lfMatchIP below admits only a bare
//     host address in the match.
//
// Both match and action addresses are re-validated strictly with
// netip.ParseAddr, enforcing exact address-family parity between ip4.* and
// ip6.* matches and their action arguments (and rejecting IPv4-mapped IPv6
// addresses and zone IDs).
//
// The match side is NOT anchored: OVN 26.03 northd writes compound
// matches (`ip && ip4.dst == 203.0.113.x && inport == "lrp-<uuid>"`),
// so lfIPAddrRe locates the `ip4.dst == <addr>` / `ip6.dst == <addr>` /
// `ip4.src == <addr>` / `ip6.src == <addr>` tokens inside the match and
// lfMatchIP applies the host-address rules.
var (
	lfDNATStmtRe = regexp.MustCompile(`^ct_dnat(?:_in_czone)?\(\s*(?:"([0-9a-fA-F:.]+)"|([0-9a-fA-F:.]+))\s*\)$`)
	lfSNATStmtRe = regexp.MustCompile(`^ct_snat(?:_in_czone)?\(\s*(?:"([0-9a-fA-F:.]+)"|([0-9a-fA-F:.]+))\s*\)$`)
	// lfBenignStmtRe admits simple assignments (`eth.src = fa:...`,
	// `reg9[4] = 1`) as non-ct_ companion statements: a left-hand token
	// (including register bit slices) followed by `=`.
	lfBenignStmtRe = regexp.MustCompile(`^[A-Za-z0-9_.\[\]]+\s*=`)
	// lfIPAddrRe captures: (1) family ("4"|"6"), (2) "dst"|"src", then the
	// address either quoted (3) or bare (4) — two separate branches instead
	// of independently optional quotes, so an unbalanced quote never parses;
	// whitespace around `==` is flexible — both bare and quoted address forms
	// occur across OVN versions.
	lfIPAddrRe = regexp.MustCompile(`ip(4|6)\.(dst|src)\s*==\s*(?:"([0-9a-fA-F:.]+)"|([0-9a-fA-F:.]+))`)
)

// parseStrictHostAddr parses a bare host IPv4 or IPv6 address matching the
// expected family. It rejects CIDRs, zone IDs, and IPv4-mapped IPv6 literals.
func parseStrictHostAddr(s string, wantV6 bool) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	if wantV6 {
		if !addr.Is6() || addr.Is4In6() {
			return netip.Addr{}, false
		}
		return addr, true
	}
	if !addr.Is4() {
		return netip.Addr{}, false
	}
	return addr, true
}

// lfActionArg extracts the address from an action regex match: group 1 is
// the quoted branch, group 2 the bare one (RE2 forbids duplicate group
// names, so the alternation uses two groups — exactly one is non-empty).
// Two separate branches instead of independently optional quotes: the old
// `"?ip"?` shape also accepted unbalanced quotes (`ct_dnat("10.0.0.5);`).
func lfActionArg(m []string) string {
	if m[1] != "" {
		return m[1]
	}
	return m[2]
}

// lfFIPActionStmt scans the statements of one Logical_Flow action string
// (split on `;`, trimmed; empty statements from the canonical trailing
// `;` are skipped) for the single-IP statement of op (`ct_dnat` or
// `ct_snat`). Acceptance rules for the row:
//   - exactly ONE statement matches `op(<single-ip>)` — its argument
//     is the result; two occurrences are ambiguous;
//   - NO statement may contain the opposite op token (`ct_snat(` on a
//     dnat row, `ct_dnat(` on a snat row);
//   - every OTHER statement must be empty, a bare `ct_commit` (benign
//     northd commit action in the same pipeline stage — the only ct_*
//     exception), a bare `next`, or a simple assignment without any `ct_`
//     substring (`eth.src = fa:16:3e:...`, the dominant 26.03 snat preamble);
//     a ct_* statement that fails the single-IP target form (multi-arg LB,
//     no-arg hairpin, ct_snat_to_gw, ...) or a bare garbage token rejects the
//     whole row.
func lfFIPActionStmt(actions, op string) (string, bool) {
	targetRe, opposite, oppositeCZ := lfDNATStmtRe, "ct_snat(", "ct_snat_in_czone("
	if op == "ct_snat" {
		targetRe, opposite, oppositeCZ = lfSNATStmtRe, "ct_dnat(", "ct_dnat_in_czone("
	}
	var arg string
	for _, stmt := range strings.Split(actions, ";") {
		stmt = strings.TrimSpace(stmt)
		if stmt == "" || stmt == "ct_commit" || stmt == "next" {
			continue
		}
		if strings.Contains(stmt, opposite) || strings.Contains(stmt, oppositeCZ) {
			return "", false
		}
		if !strings.Contains(stmt, "ct_") {
			if lfBenignStmtRe.MatchString(stmt) {
				continue // simple assignment preamble (eth.src = ..., reg9[4] = 1)
			}
			return "", false // bare garbage token
		}
		m := targetRe.FindStringSubmatch(stmt)
		if m == nil {
			return "", false // foreign ct_* form: LB, hairpin, ct_nat, ...
		}
		if arg != "" {
			return "", false // second target statement: ambiguous
		}
		arg = lfActionArg(m)
	}
	if arg == "" {
		return "", false // no target statement at all
	}
	return arg, true
}

// lfLeadingByte reports whether c may precede "ip4.<field>" or "ip6.<field>"
// inside a larger identifier token (e.g. "xip4.dst" or "foo.ip6.dst").
func lfLeadingByte(c byte) bool {
	return c == '_' || c == '.' ||
		(c >= '0' && c <= '9') ||
		(c >= 'a' && c <= 'z') ||
		(c >= 'A' && c <= 'Z')
}

// lfTrailingByte reports whether c may continue an ip4/ip6.<field> address
// token: digits, letters, '.', ':', '/', '%', and '"' extend an octet/hextet,
// make a CIDR suffix or zone ID, or leave a trailing unbalanced quote.
func lfTrailingByte(c byte) bool {
	return c == '.' || c == ':' || c == '/' || c == '%' || c == '"' ||
		(c >= '0' && c <= '9') ||
		(c >= 'a' && c <= 'z') ||
		(c >= 'A' && c <= 'Z')
}

// lfMatchIP extracts the canonical host address and family of every
// `ip4.<field> == <addr>` or `ip6.<field> == <addr>` token in a Logical_Flow
// match. The row is a FIP half only when the field occurs with exactly one
// distinct bare host address in one address family: any CIDR suffix (subnet
// SNAT /22, /25, /64, /128...), zone ID, IPv4-mapped IPv6 address, trailing
// junk hugging the address or its closing quote, unbalanced quote pair, or a
// second token with a different address or family makes the comparison
// non-host or ambiguous — the row is skipped. Tokens of the other field
// (ip4.src/ip6.src on a dnat row) are ignored: dst and src never collide.
func lfMatchIP(match, field string) (addr netip.Addr, isV6 bool, ok bool) {
	for _, loc := range lfIPAddrRe.FindAllStringSubmatchIndex(match, -1) {
		if loc[0] > 0 && lfLeadingByte(match[loc[0]-1]) {
			continue
		}
		if match[loc[4]:loc[5]] != field {
			continue
		}
		// Address span: the quoted branch (group 3) or the bare one
		// (group 4); exactly one matched.
		s, e := loc[8], loc[9]
		if loc[6] >= 0 {
			s, e = loc[6], loc[7]
		}
		if loc[1] < len(match) && lfTrailingByte(match[loc[1]]) {
			return netip.Addr{}, false, false
		}
		famV6 := match[loc[2]:loc[3]] == "6"
		parsed, valid := parseStrictHostAddr(match[s:e], famV6)
		if !valid {
			return netip.Addr{}, false, false
		}
		if !ok {
			addr, isV6, ok = parsed, famV6, true
		} else if isV6 != famV6 || addr != parsed {
			return netip.Addr{}, false, false // conflicting addresses or families: ambiguous
		}
	}
	return addr, isV6, ok
}

// parseFIPDNATFlow parses one lr_in_dnat Logical_Flow row: it is a FIP
// translation when the match carries a single bare `ip4.dst == <fip>` or
// `ip6.dst == <fip>` comparison and the action passes the statement scan for
// `ct_dnat` with a matching address family. Returns the canonical (fip,
// internal) pair.
func parseFIPDNATFlow(match, actions string) (fip, internal string, ok bool) {
	internalArg, ok := lfFIPActionStmt(actions, "ct_dnat")
	if !ok {
		return "", "", false
	}
	fipAddr, isV6, ok := lfMatchIP(match, "dst")
	if !ok {
		return "", "", false
	}
	internalAddr, ok := parseStrictHostAddr(internalArg, isV6)
	if !ok {
		return "", "", false
	}
	return fipAddr.String(), internalAddr.String(), true
}

// parseFIPSNATFlow is the lr_out_snat twin: `ip4.src == <internal>` /
// `ct_snat(<fip>);` (or the `ip6.src` IPv6 equivalent) — on OVN 26.03 mostly
// in the compound statement form `eth.src = fa:16:3e:xx:xx:xx; ct_snat(<fip>);`.
func parseFIPSNATFlow(match, actions string) (internal, fip string, ok bool) {
	fipArg, ok := lfFIPActionStmt(actions, "ct_snat")
	if !ok {
		return "", "", false
	}
	internalAddr, isV6, ok := lfMatchIP(match, "src")
	if !ok {
		return "", "", false
	}
	fipAddr, ok := parseStrictHostAddr(fipArg, isV6)
	if !ok {
		return "", "", false
	}
	return internalAddr.String(), fipAddr.String(), true
}

// parsedLF caches the extracted FIP DNAT/SNAT halves for one Logical_Flow row.
type parsedLF struct {
	dpUUID       string
	hasDNAT      bool
	dnatFIP      string
	dnatInternal string
	hasSNAT      bool
	snatInternal string
	snatFIP      string
}

func (p parsedLF) isCandidate() bool {
	return p.hasDNAT || p.hasSNAT
}

func parseLFRow(r ovsdbclient.Row) parsedLF {
	actions := ovsdbclient.AsString(r["actions"])
	if !strings.Contains(actions, "ct_dnat(") && !strings.Contains(actions, "ct_dnat_in_czone(") &&
		!strings.Contains(actions, "ct_snat(") && !strings.Contains(actions, "ct_snat_in_czone(") {
		return parsedLF{}
	}
	match := ovsdbclient.AsString(r["match"])
	var p parsedLF
	if fip, internal, ok := parseFIPDNATFlow(match, actions); ok {
		p.hasDNAT = true
		p.dnatFIP = fip
		p.dnatInternal = internal
	}
	if internal, fip, ok := parseFIPSNATFlow(match, actions); ok {
		p.hasSNAT = true
		p.snatInternal = internal
		p.snatFIP = fip
	}
	if p.isCandidate() {
		p.dpUUID = ovsdbclient.AsUUID(r["logical_datapath"])
	}
	return p
}

// isFIPCandidateLFRow reports whether a Logical_Flow row is a FIP DNAT or SNAT
// candidate worth retaining in the sbReplica row map and inspecting in buildFIPs.
func isFIPCandidateLFRow(r ovsdbclient.Row) bool {
	return parseLFRow(r).isCandidate()
}

// buildFIPs joins the Logical_Flow dnat+snat rows into FIP records.
func (s *State) buildFIPs(lfRows []ovsdbclient.Row, dpByUUID map[string]*Datapath) {
	parsed := make([]parsedLF, 0, len(lfRows))
	for _, r := range lfRows {
		if p := parseLFRow(r); p.isCandidate() && p.dpUUID != "" {
			parsed = append(parsed, p)
		}
	}
	s.buildFIPsFromParsed(parsed, dpByUUID)
}

// buildFIPsFromParsed joins pre-parsed Logical_Flow dnat+snat halves into FIP
// records. A FIP is kept only when BOTH sides of the translation pair are
// present with the same (datapath, internal, fip) triple — a real
// dnat_and_snat rule. Plain dnat-only rules (no SNAT counterpart) do not pass
// the join and are dropped. Rows on a datapath missing from the snapshot or of
// a non-router type are skipped. Results are deduplicated and sorted by
// (ExternalIP, LogicalIP, RouterDPKey) for deterministic series order.
func (s *State) buildFIPsFromParsed(lfs []parsedLF, dpByUUID map[string]*Datapath) {
	type fipKey struct {
		dp       string
		internal string
		fip      string
	}
	dnat := map[fipKey]bool{}
	snat := map[fipKey]bool{}
	for _, p := range lfs {
		if p.dpUUID == "" {
			continue
		}
		if p.hasDNAT {
			dnat[fipKey{dp: p.dpUUID, internal: p.dnatInternal, fip: p.dnatFIP}] = true
		}
		if p.hasSNAT {
			snat[fipKey{dp: p.dpUUID, internal: p.snatInternal, fip: p.snatFIP}] = true
		}
	}
	var fips []FIP
	for k := range snat {
		if !dnat[k] {
			continue
		}
		dp := dpByUUID[k.dp]
		if dp == nil || dp.Type != "logical-router" {
			continue
		}
		fips = append(fips, FIP{
			RouterDPKey: dp.TunnelKey,
			RouterName:  s.DisplayName(dp),
			ExternalIP:  k.fip,
			LogicalIP:   k.internal,
		})
	}
	// Fully deterministic order: (ExternalIP, LogicalIP) with RouterDPKey
	// as the final tiebreak.
	sort.Slice(fips, func(i, j int) bool {
		if fips[i].ExternalIP != fips[j].ExternalIP {
			return fips[i].ExternalIP < fips[j].ExternalIP
		}
		if fips[i].LogicalIP != fips[j].LogicalIP {
			return fips[i].LogicalIP < fips[j].LogicalIP
		}
		return fips[i].RouterDPKey < fips[j].RouterDPKey
	})
	for _, f := range fips {
		idx := len(s.FIPs)
		s.FIPs = append(s.FIPs, f)
		s.FIPsByLogicalIP[f.LogicalIP] = append(s.FIPsByLogicalIP[f.LogicalIP], idx)
		s.FIPsByExternalIP[f.ExternalIP] = append(s.FIPsByExternalIP[f.ExternalIP], idx)
	}
}
