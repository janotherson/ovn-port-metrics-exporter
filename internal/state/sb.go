// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/janotherson/ovn-port-metrics-exporter/internal/ovsdbclient"
)

// parsedDP holds the immutable parsed representation of one Datapath_Binding row.
type parsedDP struct {
	dp      *Datapath
	skipped bool
}

// parsedPort holds the immutable parsed representation of one Port_Binding row
// before its datapath UUID is resolved to a tunnel key.
type parsedPort struct {
	port    *Port
	dpUUID  string
	skipped bool
}

// chassisEntry holds the immutable parsed representation of one Chassis row.
type chassisEntry struct {
	name   string
	encaps []string
}

// stageError marks which stage of loadSB failed, so the failure can be
// attributed correctly: only SB-endpoint failures put an endpoint on
// cooldown — an NB outage must not demote a healthy SB endpoint, and
// ctx-caused failures (scrape budget, request abort) say nothing about
// endpoint health at all.
type stageError struct {
	stage string // "sb" (select or state build) or "nb"
	err   error
}

func (e *stageError) Error() string { return e.err.Error() }
func (e *stageError) Unwrap() error { return e.err }

// ctxCaused reports whether the failure stems from the caller's context
// (scrape budget exhausted, request aborted) rather than from the endpoint.
func ctxCaused(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// tryEndpoints calls fn for each endpoint until it succeeds and returns the
// endpoint used, the result, and all collected errors (joined). Empty list
// yields an error without calling fn. A done ctx (scrape budget expired /
// request canceled) stops the loop before the next attempt; onFailure, when
// non-nil, is notified for every failed attempt (used to put endpoints on
// cooldown).
func tryEndpoints[T any](ctx context.Context, endpoints []string, fn func(string) (T, error), onFailure func(string, error)) (string, T, error) {
	var errs []error
	for _, ep := range endpoints {
		if err := ctx.Err(); err != nil {
			errs = append(errs, fmt.Errorf("scrape budget exceeded: %w", err))
			break
		}
		v, err := fn(ep)
		if err == nil {
			return ep, v, nil
		}
		if onFailure != nil {
			onFailure(ep, err)
		}
		errs = append(errs, fmt.Errorf("%s: %w", ep, err))
	}
	var zero T
	if len(endpoints) == 0 {
		return "", zero, errors.New("no endpoints configured")
	}
	return "", zero, errors.Join(errs...)
}

// sbSchemaHint builds a best-effort " (SB schema version: X)" suffix for
// LoadSB errors. Only the first endpoint is probed: a total SB failure has
// already burned the per-endpoint deadlines in the select attempts, and a
// version probe must not add another full round of timeouts to the scrape.
func sbSchemaHint(ctx context.Context, endpoints []string, tlsCfg *tls.Config, cause error) string {
	if len(endpoints) == 0 || cause == nil || ctx.Err() != nil {
		return ""
	}
	// Only probe schema version for OVSDB application/op errors (not dial,
	// EOF, or timeout failures — probing an unreachable socket just wastes
	// another round of timeouts).
	if !strings.Contains(cause.Error(), "ovsdb") {
		return ""
	}
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if v, err := ovsdbclient.SchemaVersionContextWithTLS(probeCtx, endpoints[0], tlsCfg, "OVN_Southbound"); err == nil && v != "" {
		return fmt.Sprintf(" (SB schema version: %s)", v)
	}
	return ""
}

// datapathType resolves the datapath kind without the SB Datapath_Binding
// "type" column (added only in OVN 26.03, SB schema 21.8.0): northd has
// always stamped external_ids with the logical-router/logical-switch key
// carrying the NB object UUID, in every supported OVN version. An empty
// result means the datapath has no recognizable kind marker; consumers
// treat it as neither router nor switch.
func datapathType(ext map[string]string) string {
	if _, ok := ext["logical-router"]; ok {
		return "logical-router"
	}
	if _, ok := ext["logical-switch"]; ok {
		return "logical-switch"
	}
	return ""
}

// LoadSB loads SB (and optionally NB) state without a cache in one shot
// (used by tests and the loaddebug tool). The one-shot path always includes
// the per-FIP Logical_Flow ops: it serves debug/test tooling, which wants
// the full picture regardless of the process's metric flags.
func LoadSB(sbEndpoints, nbEndpoints []string) (*State, error) {
	return LoadSBContext(context.Background(), sbEndpoints, nbEndpoints)
}

// LoadSBContext is LoadSB bounded additionally by ctx (the scrape budget):
// a done context stops the endpoint attempts and surfaces as the error.
func LoadSBContext(ctx context.Context, sbEndpoints, nbEndpoints []string) (*State, error) {
	return loadSB(ctx, nil, sbEndpoints, nbEndpoints, true)
}

// lfStageWhere builds the OVSDB where-clause filtering Logical_Flow rows to
// one logical-router NAT stage (lr_in_dnat or lr_out_snat) with a non-empty
// logical_datapath.
func lfStageWhere(stage string) []any {
	return []any{
		[]any{"external_ids", "includes", []any{"map", []any{[]any{"stage-name", stage}}}},
		[]any{"logical_datapath", "!=", []any{"set", []any{}}},
	}
}

// lfMonitorWhere builds the monitor_cond / monitor_cond_since "where" array
// for Logical_Flow. Unlike select (AND), ovsdb-server evaluates a
// monitor_cond "where" array as a disjunction (OR). Do not add
// ["logical_datapath", "!=", ["set", []]] here — under OR semantics that
// would match every non-dp-group Logical_Flow across the entire database.
func lfMonitorWhere() []any {
	return []any{
		[]any{"external_ids", "includes", []any{"map", []any{[]any{"stage-name", "lr_in_dnat"}}}},
		[]any{"external_ids", "includes", []any{"map", []any{[]any{"stage-name", "lr_out_snat"}}}},
	}
}

// sbTables is the SB select spec: table -> selected columns.
func sbTables(fipEnabled bool) map[string]map[string]any {
	return sbTablesWithOpts(fipEnabled, false, false)
}

func sbTablesWithOpts(fipEnabled, omitVIFs, needPortMAC bool) map[string]map[string]any {
	pbCols := []string{"_uuid", "tunnel_key", "logical_port", "type", "datapath", "chassis", "external_ids", "options"}
	if fipEnabled || needPortMAC {
		pbCols = append(pbCols, "mac")
	}
	pbWhere := []any{}
	if omitVIFs && !fipEnabled {
		pbWhere = []any{[]any{"type", "!=", ""}}
	}
	spec := map[string]map[string]any{
		"Datapath_Binding": {"op": "select", "where": []any{}, "table": "Datapath_Binding", "columns": []string{
			"_uuid", "tunnel_key", "external_ids"}},
		"Port_Binding": {"op": "select", "where": pbWhere, "table": "Port_Binding", "columns": pbCols},
		"Chassis": {"op": "select", "where": []any{}, "table": "Chassis", "columns": []string{
			"_uuid", "name", "encaps"}},
		"Encap": {"op": "select", "where": []any{}, "table": "Encap", "columns": []string{
			"_uuid", "ip"}},
	}
	if !fipEnabled {
		return spec
	}
	lfCols := []string{"match", "actions", "logical_datapath"}
	spec["lf_dnat"] = map[string]any{"op": "select", "where": lfStageWhere("lr_in_dnat"), "table": lfTable, "columns": lfCols}
	spec["lf_snat"] = map[string]any{"op": "select", "where": lfStageWhere("lr_out_snat"), "table": lfTable, "columns": lfCols}
	return spec
}

// sbMonitorRequests builds the monitor_cond / monitor_cond_since table
// requests matching sbTablesWithOpts.
func sbMonitorRequests(fipEnabled, omitVIFs, needPortMAC bool) map[string][]ovsdbclient.MonitorTableRequest {
	pbCols := []string{"_uuid", "tunnel_key", "logical_port", "type", "datapath", "chassis", "external_ids", "options"}
	if fipEnabled || needPortMAC {
		pbCols = append(pbCols, "mac")
	}
	pbReq := ovsdbclient.MonitorTableRequest{Columns: pbCols}
	if omitVIFs && !fipEnabled {
		pbReq.Where = []any{[]any{"type", "!=", ""}}
		pbReq.NoV1Fallback = true
	}
	reqs := map[string][]ovsdbclient.MonitorTableRequest{
		"Datapath_Binding": {{Columns: []string{"_uuid", "tunnel_key", "external_ids"}}},
		"Port_Binding":     {pbReq},
		"Chassis":          {{Columns: []string{"_uuid", "name", "encaps"}}},
		"Encap":            {{Columns: []string{"_uuid", "ip"}}},
	}
	if fipEnabled {
		lfCols := []string{"match", "actions", "logical_datapath"}
		reqs[lfTable] = []ovsdbclient.MonitorTableRequest{
			{Columns: lfCols, Where: lfMonitorWhere(), NoV1Fallback: true},
		}
	}
	return reqs
}

func parseDatapathRow(r ovsdbclient.Row) *parsedDP {
	tk, ok := ovsdbclient.AsInt(r["tunnel_key"])
	if !ok || tk <= 0 {
		// A decode failure must not become a phantom datapath 0 that
		// swallows flow matches with metadata 0; skip the row.
		return &parsedDP{skipped: true}
	}
	ext := ovsdbclient.AsStringMap(r["external_ids"])
	return &parsedDP{
		dp: &Datapath{
			UUID:      ovsdbclient.AsUUID(r["_uuid"]),
			TunnelKey: uint64(tk),
			Type:      datapathType(ext),
			Name:      ext["name"],
			Name2:     ext["name2"],
		},
	}
}

func parseChassisRow(r ovsdbclient.Row) (string, chassisEntry) {
	return ovsdbclient.AsUUID(r["_uuid"]), chassisEntry{
		name:   ovsdbclient.AsString(r["name"]),
		encaps: ovsdbclient.AsUUIDSet(r["encaps"]),
	}
}

func parseEncapRow(r ovsdbclient.Row) (string, string) {
	return ovsdbclient.AsUUID(r["_uuid"]), ovsdbclient.AsString(r["ip"])
}

func canonicalizeIP(s string) (string, bool) {
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.Zone() != "" || addr.Is4In6() {
		return "", false
	}
	return addr.String(), true
}

func parsePortRow(r ovsdbclient.Row) *parsedPort {
	tk, ok := ovsdbclient.AsInt(r["tunnel_key"])
	if !ok || tk <= 0 {
		// Same phantom-key guard as for datapaths.
		return &parsedPort{skipped: true}
	}
	p := &Port{
		UUID:        ovsdbclient.AsUUID(r["_uuid"]),
		LogicalPort: ovsdbclient.AsString(r["logical_port"]),
		Type:        ovsdbclient.AsString(r["type"]),
		TunnelKey:   uint64(tk),
		Chassis:     ovsdbclient.AsUUID(r["chassis"]),
		ExternalIDs: ovsdbclient.AsStringMap(r["external_ids"]),
		Options:     ovsdbclient.AsStringMap(r["options"]),
		Addresses:   parsePortBindingAddresses(r["mac"]),
	}
	if p.Type == "virtual" {
		if vipStr, ok := canonicalizeIP(strings.TrimSpace(p.Options["virtual-ip"])); ok {
			if !slices.Contains(p.Addresses, vipStr) {
				p.Addresses = append(p.Addresses, vipStr)
			}
		}
	}
	return &parsedPort{
		port:   p,
		dpUUID: ovsdbclient.AsUUID(r["datapath"]),
	}
}

// parsePortBindingAddresses extracts and canonicalizes IP addresses (v4/v6)
// from the Port_Binding mac column: a set of space-joined "mac ip1 ip2..."
// strings (plus OVN keywords like "unknown"/"routable" as standalone
// elements). Zone-scoped addresses and non-IP tokens are skipped.
func parsePortBindingAddresses(v any) []string {
	raw, ok := v.([]any)
	if ok && len(raw) == 2 && raw[0] == "set" {
		inner, ok := raw[1].([]any)
		if !ok {
			return nil
		}
		raw = inner
	} else if !ok {
		// Single-element sets may arrive as a plain string.
		if s, ok := v.(string); ok {
			raw = []any{s}
		} else {
			return nil
		}
	}
	var out []string
	for _, elem := range raw {
		s, ok := elem.(string)
		if !ok {
			continue
		}
		for _, tok := range strings.Fields(s) {
			if ip, ok := canonicalizeIP(tok); ok {
				out = append(out, ip)
			}
		}
	}
	return out
}

// buildStateFromParsed constructs an indexed State from immutable pre-parsed
// SB row records without mutating any cached *Port or *Datapath in place.
func buildStateFromParsed(
	dps []*parsedDP,
	ports []*parsedPort,
	chassis map[string]chassisEntry,
	encaps map[string]string,
	lfs []parsedLF,
	cms CMS,
) (*State, error) {
	if cms == nil {
		cms = cmsNone{}
	}
	st := &State{
		Datapaths:         make(map[uint64]*Datapath, len(dps)),
		PortByUUID:        make(map[string]*Port, len(ports)),
		PortByKey:         make(map[DPPortKey]*Port, len(ports)),
		PortByName:        make(map[string]*Port, len(ports)),
		PortByDP:          map[uint64][]*Port{},
		ChassisNameByUUID: make(map[string]string, len(chassis)),
		lspRouterPort:     map[string]string{},
		IfByOfPort:        map[int64]string{},
		IfNameByOfPort:    map[int64]string{},
		ChassisByEncapIP:  map[string]string{},
		FIPsByLogicalIP:   map[string][]int{},
		FIPsByExternalIP:  map[string][]int{},
		PortsByIP:         map[string][]string{},
		RouterSwitchDPs:   map[uint64]map[uint64]bool{},
		cms:               cms,
	}
	dpByUUID := make(map[string]*Datapath, len(dps))

	for uuid, entry := range chassis {
		if uuid != "" {
			st.ChassisNameByUUID[uuid] = entry.name
		}
		for _, eu := range entry.encaps {
			if ip := encaps[eu]; ip != "" {
				st.ChassisByEncapIP[ip] = entry.name
			}
		}
	}

	var skipped int
	for _, pdp := range dps {
		if pdp == nil {
			continue
		}
		if pdp.skipped {
			skipped++
			continue
		}
		dp := pdp.dp
		st.Datapaths[dp.TunnelKey] = dp
		if dp.UUID != "" {
			dpByUUID[dp.UUID] = dp
		}
	}

	st.buildFIPsFromParsed(lfs, dpByUUID)

	for _, pp := range ports {
		if pp == nil {
			continue
		}
		if pp.skipped {
			skipped++
			continue
		}
		p := pp.port
		var dpKey uint64
		if dp := dpByUUID[pp.dpUUID]; dp != nil {
			dpKey = dp.TunnelKey
		}
		// Never mutate a cached *Port: shallow-copy if the resolved DPKey differs
		// (for example when Datapath_Binding arrives out of order or changes tunnel_key).
		if p.DPKey != dpKey {
			cp := *p
			cp.DPKey = dpKey
			p = &cp
		}
		st.PortByUUID[p.UUID] = p
		st.PortByKey[DPPortKey{DPKey: p.DPKey, PortKey: uint32(p.TunnelKey)}] = p
		st.PortByName[p.LogicalPort] = p
		if p.DPKey != 0 {
			st.PortByDP[p.DPKey] = append(st.PortByDP[p.DPKey], p)
		}
		for _, ip := range p.Addresses {
			st.PortsByIP[ip] = append(st.PortsByIP[ip], p.LogicalPort)
		}
	}
	st.sortPortsByIP()
	for dpKey, dp := range st.Datapaths {
		if dp.Type == "logical-router" {
			if sw := st.computeRouterSwitches(dpKey); len(sw) > 0 {
				st.RouterSwitchDPs[dpKey] = sw
			}
		}
	}
	st.SkippedRows = skipped
	return st, nil
}

// buildSBState builds the indexed State from raw SB table rows (shared by
// the one-shot select path and unit tests).
func buildSBState(res map[string][]ovsdbclient.Row) (*State, error) {
	return buildSBStateWithCMS(res, nil)
}

func buildSBStateWithCMS(res map[string][]ovsdbclient.Row, cms CMS) (*State, error) {
	encaps := make(map[string]string, len(res["Encap"]))
	for _, r := range res["Encap"] {
		uuid, ip := parseEncapRow(r)
		encaps[uuid] = ip
	}
	chassis := make(map[string]chassisEntry, len(res["Chassis"]))
	// Preserve encaps from any Chassis row lacking _uuid by tracking separately.
	var unnamedChassis []chassisEntry
	for _, r := range res["Chassis"] {
		uuid, entry := parseChassisRow(r)
		if uuid == "" {
			unnamedChassis = append(unnamedChassis, entry)
			continue
		}
		chassis[uuid] = entry
	}
	dps := make([]*parsedDP, 0, len(res["Datapath_Binding"]))
	for _, r := range res["Datapath_Binding"] {
		dps = append(dps, parseDatapathRow(r))
	}
	ports := make([]*parsedPort, 0, len(res["Port_Binding"]))
	for _, r := range res["Port_Binding"] {
		ports = append(ports, parsePortRow(r))
	}

	var lfRows []ovsdbclient.Row
	if len(res["lf_dnat"]) > 0 || len(res["lf_snat"]) > 0 {
		lfRows = make([]ovsdbclient.Row, 0, len(res[lfTable])+len(res["lf_dnat"])+len(res["lf_snat"]))
		lfRows = append(lfRows, res[lfTable]...)
		lfRows = append(lfRows, res["lf_dnat"]...)
		lfRows = append(lfRows, res["lf_snat"]...)
	} else {
		lfRows = res[lfTable]
	}
	lfs := make([]parsedLF, 0, len(lfRows))
	for _, r := range lfRows {
		if p := parseLFRow(r); p.isCandidate() && p.dpUUID != "" {
			lfs = append(lfs, p)
		}
	}

	st, err := buildStateFromParsed(dps, ports, chassis, encaps, lfs, cms)
	if err != nil {
		return nil, err
	}
	for _, entry := range unnamedChassis {
		for _, eu := range entry.encaps {
			if ip := encaps[eu]; ip != "" {
				st.ChassisByEncapIP[ip] = entry.name
			}
		}
	}
	st.RawLFRows = len(lfRows)
	return st, nil
}

// loadSB loads the SB snapshot through cli when it is non-nil (persistent
// connection) or one-shot dials otherwise; then builds the indexed state and
// optionally merges the NB router-port map.
func loadSB(ctx context.Context, cli *ovsdbclient.Client, sbEndpoints, nbEndpoints []string, fipEnabled bool) (*State, error) {
	return loadSBWithOpts(ctx, cli, sbEndpoints, nbEndpoints, nil, fipEnabled, false, false, nil)
}

func loadSBWithOpts(ctx context.Context, cli *ovsdbclient.Client, sbEndpoints, nbEndpoints []string, tlsCfg *tls.Config, fipEnabled, omitVIFs, needPortMAC bool, cms CMS) (*State, error) {
	var res map[string][]ovsdbclient.Row
	var err error
	if cli != nil {
		res, err = cli.SelectMultiContext(ctx, "OVN_Southbound", sbTablesWithOpts(fipEnabled, omitVIFs, needPortMAC))
	} else {
		_, res, err = tryEndpoints(ctx, sbEndpoints, func(ep string) (map[string][]ovsdbclient.Row, error) {
			return ovsdbclient.SelectMultiContextWithTLS(ctx, ep, tlsCfg, "OVN_Southbound", sbTablesWithOpts(fipEnabled, omitVIFs, needPortMAC))
		}, nil)
	}
	if err != nil {
		if ctxCaused(err) {
			return nil, &stageError{stage: "sb", err: fmt.Errorf("ovn sb: %w", err)}
		}
		return nil, &stageError{stage: "sb", err: fmt.Errorf("ovn sb: %w%s", err, sbSchemaHint(ctx, sbEndpoints, tlsCfg, err))}
	}
	st, err := buildSBStateWithCMS(res, cms)
	if err != nil {
		return nil, &stageError{stage: "sb", err: fmt.Errorf("ovn sb: %w", err)}
	}

	if len(nbEndpoints) > 0 {
		_, nbRes, err := tryEndpoints(ctx, nbEndpoints, func(ep string) (map[string][]ovsdbclient.Row, error) {
			return ovsdbclient.SelectMultiContextWithTLS(ctx, ep, tlsCfg, "OVN_Northbound", map[string]map[string]any{
				"lsp": {"op": "select", "where": []any{}, "table": "Logical_Switch_Port", "columns": []string{
					"name", "type", "options"}},
			})
		}, nil)
		if err != nil {
			return nil, &stageError{stage: "nb", err: fmt.Errorf("ovn nb: %w", err)}
		}
		for _, r := range nbRes["lsp"] {
			if ovsdbclient.AsString(r["type"]) != "router" {
				continue
			}
			opts := ovsdbclient.AsStringMap(r["options"])
			if rp := opts["router-port"]; rp != "" {
				st.lspRouterPort[ovsdbclient.AsString(r["name"])] = rp
			}
		}
	}

	return st, nil
}
