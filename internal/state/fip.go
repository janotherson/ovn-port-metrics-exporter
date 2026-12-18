// SPDX-License-Identifier: Apache-2.0

package state

import (
	"net"
	"regexp"
	"sort"
	"strings"

	"github.com/janotherson/ovn-port-metrics-exporter/internal/ovsdbclient"
)

// The per-FIP inventory is parsed from SB Logical_Flow rows: northd
// materializes every NB NAT dnat_and_snat rule as a flow pair in the
// logical-router pipeline — lr_in_dnat (match contains `ip4.dst == <FIP>`,
// action `ct_dnat(<internal>);`) and lr_out_snat (match contains
// `ip4.src == <internal>`, action `ct_snat(<FIP>);`), with the router
// datapath UUID in the logical_datapath column (present on both 24.03 and
// 26.03 schemas; the plain "datapath" name is not a valid SB column — the
// NB Port_Binding-style name fails the whole select). No NB access is
// needed at all. Both select and monitor_cond_since filter Logical_Flow
// server-side via external_ids["stage-name"] ("lr_in_dnat" / "lr_out_snat")
// and non-empty logical_datapath; the parser below strictly re-validates
// every row inside those stages (and OVSDB string conditions on actions
// remain unused because actions includes ... returns zero rows on 26.03).
//
// Action shapes seen live (OVN 26.03): all 328 dnat rows are
// plain `ct_dnat(<internal>);`; on the snat side only 30 rows are plain
// `ct_snat(<fip>);` while the dominant 298-row form is compound —
// `eth.src = fa:16:3e:xx:xx:xx; ct_snat(<fip>);`. The action string is
// therefore parsed statement-by-statement (split on `;`, trimmed): the
// row is accepted when exactly one statement matches the single-IPv4
// target op, the opposite op never appears, and every other statement is
// empty, a bare `ct_commit` (benign northd commit action in the same
// pipeline stage) or a simple assignment without any `ct_` token (the
// `eth.src = ...` preamble). Any other `ct_*` statement (ct_lb, ct_nat,
// multi-arg LB forms, no-arg hairpin forms, ct_snat_to_gw) or a bare
// garbage token rejects the whole row.

const lfTable = "Logical_Flow"

// Statement-level single-IPv4 action regexes. Everything northd
// generates that is NOT a FIP-rule statement must fail here:
//   - LB load-balancing statements: `ct_dnat(ip1,ip2)` (multi-arg) and
//     the no-arg hairpin form `ct_dnat()` — the arg class admits exactly
//     one IPv4 (a comma or a colon breaks the charset);
//   - `ct_dnat_to_gw(...)`, `ct_lb`, `ct_nat` and any other ct_* token —
//     rejected by the statement scan below;
//   - subnet SNAT / CIDR matches: lfMatchIP below admits only a bare
//     host address in the match.
//
// The `[0-9.]` character class excludes IPv6 by construction; the
// length window 7..15 bounds it to plausible dotted-quad strings
// ("0.0.0.0".."255.255.255.255"). Both sides are re-validated with
// net.ParseIP.
//
// The match side is NOT anchored: OVN 26.03 northd writes compound
// matches (`ip && ip4.dst == 203.0.113.x && inport == "lrp-<uuid>"`),
// so lfIPAddrRe locates the `ip4.dst == <addr>` / `ip4.src == <addr>`
// tokens inside the match and lfMatchIP applies the host-address rules.
var (
	lfDNATStmtRe = regexp.MustCompile(`^ct_dnat(?:_in_czone)?\(\s*(?:"([0-9.]{7,15})"|([0-9.]{7,15}))\s*\)$`)
	lfSNATStmtRe = regexp.MustCompile(`^ct_snat(?:_in_czone)?\(\s*(?:"([0-9.]{7,15})"|([0-9.]{7,15}))\s*\)$`)
	// lfBenignStmtRe admits simple assignments (`eth.src = fa:...`,
	// `reg9[4] = 1`) as non-ct_ companion statements: a left-hand token
	// (including register bit slices) followed by `=`.
	lfBenignStmtRe = regexp.MustCompile(`^[A-Za-z0-9_.\[\]]+\s*=`)
	// lfIPAddrRe captures: (1) dst|src, then the address either quoted
	// (2) or bare (3) — two separate branches instead of independently
	// optional quotes, so an unbalanced quote never parses (same trick
	// as the action regexes); whitespace around `==` is flexible — both
	// bare and quoted address forms occur across OVN versions.
	lfIPAddrRe = regexp.MustCompile(`ip4\.(dst|src)\s*==\s*(?:"((?:[0-9]{1,3}\.){3}[0-9]{1,3})"|((?:[0-9]{1,3}\.){3}[0-9]{1,3}))`)
)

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
// `;` are skipped) for the single-IPv4 statement of op (`ct_dnat` or
// `ct_snat`). Acceptance rules for the row:
//   - exactly ONE statement matches `op(<single-ipv4>)` — its argument
//     is the result; two occurrences are ambiguous;
//   - NO statement may contain the opposite op token (`ct_snat(` on a
//     dnat row, `ct_dnat(` on a snat row);
//   - every OTHER statement must be empty, a bare `ct_commit` (benign
//     northd commit action in the same pipeline stage — the only ct_*
//     exception) or a simple assignment without any `ct_` substring
//     (`eth.src = fa:16:3e:...`, the dominant 26.03 snat preamble); a
//     ct_* statement that fails the single-IP target form (multi-arg
//     LB, no-arg hairpin, ct_snat_to_gw, ...) or a bare garbage token
//     rejects the whole row.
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

// lfLeadingByte reports whether c may precede "ip4.<field>" inside a larger
// identifier token (e.g. "xip4.dst" or "foo.ip4.dst").
func lfLeadingByte(c byte) bool {
	return c == '_' || c == '.' ||
		(c >= '0' && c <= '9') ||
		(c >= 'a' && c <= 'z') ||
		(c >= 'A' && c <= 'Z')
}

// lfTrailingByte reports whether c may continue an ip4.<field> address
// token: the reject set [0-9A-Za-z./] — digits or letters extend an
// octet or trail a closing quote, a dot or a slash makes a CIDR suffix.
func lfTrailingByte(c byte) bool {
	return c == '.' || c == '/' ||
		(c >= '0' && c <= '9') ||
		(c >= 'a' && c <= 'z') ||
		(c >= 'A' && c <= 'Z')
}

// lfMatchIP extracts the address of every `ip4.<field> == <addr>` token
// in a Logical_Flow match. The row is a FIP half only when the field
// occurs with exactly one distinct bare host address: any CIDR suffix
// (subnet SNAT /22, /25...), trailing junk hugging the address or its
// closing quote, an unbalanced quote pair or a second token
// with a different address makes the comparison non-host or ambiguous —
// the row is skipped. Tokens of the other field (ip4.src on a dnat row)
// are ignored: dst and src never collide. inport/outport/cookie parts of
// the match are never inspected.
func lfMatchIP(match, field string) (string, bool) {
	var ip string
	for _, loc := range lfIPAddrRe.FindAllStringSubmatchIndex(match, -1) {
		if loc[0] > 0 && lfLeadingByte(match[loc[0]-1]) {
			continue
		}
		if match[loc[2]:loc[3]] != field {
			continue
		}
		// Address span: the quoted branch (group 2) or the bare one
		// (group 3); exactly one matched.
		s, e := loc[6], loc[7]
		if loc[4] >= 0 {
			s, e = loc[4], loc[5]
		}
		// A character continuing the token past the address — a word
		// char (digit, letter), a dot or a slash — means a CIDR suffix
		// (…/22), a longer octet (`1.2.3.4x`) or junk hugging the
		// closing quote (`"1.2.3.4"garbage`): never a bare host
		// address. The whole match ends at the address (bare branch)
		// or at the closing quote (quoted branch), so the guard is the
		// byte immediately following the whole match.
		if loc[1] < len(match) && lfTrailingByte(match[loc[1]]) {
			return "", false
		}
		addr := match[s:e]
		if ip == "" {
			ip = addr
		} else if ip != addr {
			return "", false // two different ip4.<field> addresses: ambiguous
		}
	}
	return ip, ip != ""
}

// parseFIPDNATFlow parses one lr_in_dnat Logical_Flow row: it is an FIP
// translation when the match carries a single bare `ip4.dst == <fip>`
// comparison (a compound match with inport etc. is fine) and the action
// passes the statement scan for `ct_dnat` (see lfFIPActionStmt — plain
// `ct_dnat(<internal>);` on 24.03, compound `eth.src = ...; ct_dnat(...)`
// preambles and a bare `ct_commit` are accepted on 26.03).
// Returns the (fip, internal) pair.
func parseFIPDNATFlow(match, actions string) (fip, internal string, ok bool) {
	internalArg, ok := lfFIPActionStmt(actions, "ct_dnat")
	if !ok {
		return "", "", false
	}
	fipArg, ok := lfMatchIP(match, "dst")
	if !ok {
		return "", "", false
	}
	fipIP := net.ParseIP(fipArg).To4()
	internalIP := net.ParseIP(internalArg).To4()
	if fipIP == nil || internalIP == nil {
		return "", "", false
	}
	return fipIP.String(), internalIP.String(), true
}

// parseFIPSNATFlow is the lr_out_snat twin: `ip4.src == <internal>` /
// `ct_snat(<fip>);` — on OVN 26.03 mostly in the compound statement
// form `eth.src = fa:16:3e:xx:xx:xx; ct_snat(<fip>);`.
func parseFIPSNATFlow(match, actions string) (internal, fip string, ok bool) {
	fipArg, ok := lfFIPActionStmt(actions, "ct_snat")
	if !ok {
		return "", "", false
	}
	internalArg, ok := lfMatchIP(match, "src")
	if !ok {
		return "", "", false
	}
	internalIP := net.ParseIP(internalArg).To4()
	fipIP := net.ParseIP(fipArg).To4()
	if internalIP == nil || fipIP == nil {
		return "", "", false
	}
	return internalIP.String(), fipIP.String(), true
}

// isFIPCandidateLFRow reports whether a Logical_Flow row is a FIP DNAT or SNAT
// candidate worth retaining in the sbReplica row map and inspecting in buildFIPs.
func isFIPCandidateLFRow(r ovsdbclient.Row) bool {
	actions := ovsdbclient.AsString(r["actions"])
	if !strings.Contains(actions, "ct_dnat(") && !strings.Contains(actions, "ct_dnat_in_czone(") &&
		!strings.Contains(actions, "ct_snat(") && !strings.Contains(actions, "ct_snat_in_czone(") {
		return false
	}
	match := ovsdbclient.AsString(r["match"])
	if _, _, ok := parseFIPDNATFlow(match, actions); ok {
		return true
	}
	_, _, ok := parseFIPSNATFlow(match, actions)
	return ok
}

// buildFIPs joins the Logical_Flow dnat+snat rows into FIP records. A FIP is
// kept only when BOTH sides of the translation pair are present with the same
// (datapath, internal, fip) triple — a real dnat_and_snat rule. Plain dnat-only
// rules (no SNAT counterpart) do not pass the join and are dropped; that is by
// design: a FIP entry point is a bidirectional mapping. Rows on a datapath
// missing from the snapshot or of a non-router type (transient churn,
// switch-local hairpin rules) are skipped. Results are deduplicated and sorted
// by (ExternalIP, LogicalIP, RouterDPKey) for deterministic series order.
func (st *State) buildFIPs(lfRows []ovsdbclient.Row, dpByUUID map[string]*Datapath) {
	type fipKey struct {
		dp       string
		internal string
		fip      string
	}
	dnat := map[fipKey]bool{}
	snat := map[fipKey]bool{}
	for _, r := range lfRows {
		dp := ovsdbclient.AsUUID(r["logical_datapath"])
		if dp == "" {
			continue
		}
		match := ovsdbclient.AsString(r["match"])
		actions := ovsdbclient.AsString(r["actions"])
		if fip, internal, ok := parseFIPDNATFlow(match, actions); ok {
			dnat[fipKey{dp: dp, internal: internal, fip: fip}] = true
		}
		if internal, fip, ok := parseFIPSNATFlow(match, actions); ok {
			snat[fipKey{dp: dp, internal: internal, fip: fip}] = true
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
			RouterName:  st.DisplayName(dp),
			ExternalIP:  k.fip,
			LogicalIP:   k.internal,
		})
	}
	// Fully deterministic order: (ExternalIP, LogicalIP) with RouterDPKey
	// as the final tiebreak — equal (ExternalIP, LogicalIP) pairs on
	// different routers are distinct records (the join key includes the
	// datapath), and sort.Slice without the tiebreak would leave their
	// relative order to the map-driven input order.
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
		idx := len(st.FIPs)
		st.FIPs = append(st.FIPs, f)
		st.FIPsByLogicalIP[f.LogicalIP] = append(st.FIPsByLogicalIP[f.LogicalIP], idx)
		st.FIPsByExternalIP[f.ExternalIP] = append(st.FIPsByExternalIP[f.ExternalIP], idx)
	}
}
