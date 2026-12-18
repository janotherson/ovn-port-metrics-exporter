// Package state loads OVN SB/NB / OVS DB snapshots and provides
// tunnel-key -> logical object resolution for metric enrichment.
//
// SPDX-License-Identifier: Apache-2.0
package state

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"net"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/janotherson/ovn-port-metrics-exporter/internal/ovsdbclient"
)

// Endpoint selection orders for multi-endpoint HA (Loader.EndpointOrder /
// --ovn.sb-endpoint-order). The "random" order shuffles the candidate list
// once per process so a fleet of exporters spreads across the advertised SB
// servers instead of all sticking to endpoints[0]; "advertised"
// (EndpointOrderAdvertised) keeps the ovn-remote order (the
// pre-randomization behavior, escape hatch). Any other value (including the
// zero value) means random: the config validates the flag against these two
// literal values, and the loader treats "not advertised" as random — see the
// EndpointOrder field comment.
const (
	EndpointOrderAdvertised = "advertised"
)

// randUint64 is the random source for endpoint ranks, indirected so tests
// can stub it and pin the shuffled order deterministically.
var randUint64 = rand.Uint64

// Datapath is a resolved OVN SB Datapath_Binding row.
type Datapath struct {
	UUID      string
	TunnelKey uint64
	Type      string // "logical-switch" | "logical-router" | ""
	Name      string // external_ids:name (OVN name, e.g. neutron UUID or ovn name)
	Name2     string // external_ids:name2 (neutron:router_name / network_name)
}

// Port is a resolved OVN SB Port_Binding row.
type Port struct {
	UUID        string
	LogicalPort string
	Type        string // "" for VIF, patch, chassisredirect, localnet, ...
	TunnelKey   uint64
	DPKey       uint64
	Chassis     string // chassis _uuid the port is bound to ("" when unbound)
	ExternalIDs map[string]string
	Options     map[string]string
	// Addresses lists the IP addresses (v4 and v6) parsed from the
	// Port_Binding mac column ("mac ip1 ip2..." strings; MAC and
	// OVN keywords like "unknown"/"routable" skipped). Feeds the FIP
	// attribution join (NAT logical_ip -> port) on landscapes without
	// neutron external_ids.
	Addresses []string
}

// FIP is a resolved OVN NB NAT rule of type dnat_and_snat — a floating IP
// and the internal address it maps to on one logical router.
type FIP struct {
	RouterDPKey uint64 // logical-router Datapath_Binding tunnel key
	RouterName  string // DisplayName of the router datapath (label value)
	ExternalIP  string // the floating (public) address
	LogicalIP   string // the internal address the FIP maps to
}

// DPPortKey identifies a port binding within a datapath (tunnel keys).
type DPPortKey struct {
	DPKey   uint64
	PortKey uint32
}

// InternalIface is an OVS interface that is not a VM VIF: a tunnel vport
// (geneve/vxlan/stt/gre), a patch pair, an internal bridge device (br-ex,
// br-int) or a physical NIC. It carries the OVSDB Interface.statistics
// counters verbatim; absent keys mean "this interface type does not report
// the counter" (e.g. geneve vports report no drops — the shared kernel
// device genev_sys_* must be read from sysfs instead, see the netdev
// collector).
type InternalIface struct {
	Name   string
	Type   string // OVS Interface.type ("" for physical NICs)
	Remote string // tunnel options:remote_ip ("" for non-tunnels)
	Stats  map[string]uint64
}

// State is a snapshot used for enrichment within one scrape.
type State struct {
	Datapaths  map[uint64]*Datapath
	PortByUUID map[string]*Port
	PortByKey  map[DPPortKey]*Port
	PortByName map[string]*Port
	PortByDP   map[uint64][]*Port // DPKey -> ports of that datapath
	// ChassisNameByUUID maps SB Chassis _uuid -> name (hostname) for all
	// chassis registered in the OVN SB cluster.
	ChassisNameByUUID map[string]string
	// lspRouterPort maps an NB Logical_Switch_Port (type=router) name to its
	// peer Logical_Router_Port name (options:router-port). Only populated
	// when an NB endpoint is configured (--ovn.nb-endpoint). Replaces the
	// removed Port_Binding:peer column of OVN 26.03.
	lspRouterPort map[string]string

	ChassisID string
	// SkippedRows counts rows dropped during the build because a mandatory
	// column (tunnel_key) was missing or undecodable. A schema/type drift
	// that silently skips every row must not look like a healthy empty SB:
	// LoadSBContext warn-logs when this is non-zero.
	SkippedRows int
	// RawLFRows counts pre-filter Logical_Flow rows received from SB (either
	// via select or monitor_cond_since before Phase 1 client-side FIP
	// filtering). Used as a smoke-check: every OVN logical router carries
	// default lr_in_dnat/lr_out_snat flows even with 0 FIPs, so RawLFRows == 0
	// while routers exist warns about a mis-evaluated server-side where clause.
	RawLFRows  int
	OvnRemote  string           // Open_vSwitch external_ids:ovn-remote (SB endpoint)
	IfByOfPort map[int64]string // ofport -> external_ids:iface-id
	// IfNameByOfPort maps ofport -> Interface.name for every interface with
	// a positive ofport (VIF taps, tunnels, patch and localnet ports).
	// Used to label OpenFlow port statistics (OFPST_PORT).
	IfNameByOfPort map[int64]string
	// ChassisByEncapIP maps an encapsulation IP (SB Encap.ip, i.e. the
	// options:remote_ip of the OVS tunnel interfaces) to the chassis name
	// via SB Chassis.encaps. Lets tunnel series label the remote by chassis
	// name instead of the raw IP.
	ChassisByEncapIP map[string]string
	// FIPs lists the per-FIP entry points (floating IPs) resolved from
	// the SB Logical_Flow table: a dnat+snat flow pair on the same
	// logical-router datapath — match `ip4.dst == <FIP>` / action
	// `ct_dnat(<ip>);` and match `ip4.src == <internal>` / action
	// `ct_snat(<FIP>);` — is exactly the flow materialization of a
	// NB dnat_and_snat rule; dnat-only rules (no SNAT counterpart on
	// the same datapath) do not pass the join. No NB access is needed;
	// FIPsByLogicalIP and FIPsByExternalIP index the records for the
	// per-FIP families (logical_ip for egress attribution of the SNAT
	// side, external_ip for ingress matching in the router pipeline).
	FIPs             []FIP
	FIPsByLogicalIP  map[string][]int
	FIPsByExternalIP map[string][]int

	// PortsByIP indexes logical port names by the IP addresses of their
	// Port_Binding (Port.Addresses): the FIP attribution join
	// (NAT logical_ip -> bound port). Deterministic: names sorted, deduped.
	PortsByIP map[string][]string
	// RouterSwitchDPs maps each logical-router Datapath tunnel key to the
	// connected logical-switch Datapath tunnel keys (via patch/lrp peers)
	// so FIPPortCandidates scopes internal IP lookups to the router's own switches.
	RouterSwitchDPs map[uint64]map[uint64]bool
	// InternalIfaces lists non-VIF interfaces (tunnels, patch pairs,
	// internal bridge devices, physical NICs) with their OVSDB stats.
	InternalIfaces []InternalIface
}

// ParseEndpoints splits a comma-separated OVSDB endpoint list
// ("tcp:a:6641,tcp:b:6641", as ovn-remote may advertise for HA) into
// trimmed, non-empty endpoints.
func ParseEndpoints(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// SBEndpoints returns all OVN SB endpoints discovered in the local OVS DB
// (external_ids:ovn-remote), in the advertised order.
func (s *State) SBEndpoints() []string {
	return ParseEndpoints(s.OvnRemote)
}

// stageError marks which stage of loadSB failed, so the failure can be
// attributed correctly: only SB-endpoint failures put an endpoint on
// cooldown — an NB outage must not demote a healthy SB endpoint (F5-style
// misattribution), and ctx-caused failures (scrape budget, request abort)
// say nothing about endpoint health at all.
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
// Callers pass the ORDERED candidate list. In the Loader path the select
// attempts run one candidate at a time ([]string{ep} per attempt), so the
// probe hits the just-failed candidate — usually yielding no hint after a
// total failure, which is by design: a version probe must not add another
// full round of timeouts to the scrape. The one-shot LoadSB path passes the
// raw list, so there endpoints[0] is the (randomized) first candidate.
func sbSchemaHint(ctx context.Context, endpoints []string, cause error) string {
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
	if v, err := ovsdbclient.SchemaVersionContext(probeCtx, endpoints[0], "OVN_Southbound"); err == nil && v != "" {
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
// logical_datapath. Both OVN 24.03 and 26.03 northd unconditionally stamp
// external_ids["stage-name"] on every Logical_Flow row (northd/lflow-mgr.c),
// and the clause is identical across all nodes so sb-relay shares one cached
// ovsdb_monitor across the entire fleet. Note: Distributed Routers always
// populate logical_datapath (inport/outport matches prevent dp-group sharing);
// identical FIPs across multiple Gateway Routers (options:chassis) share a
// Logical_DP_Group with empty logical_datapath and are excluded here.
func lfStageWhere(stage string) []any {
	return []any{
		[]any{"external_ids", "includes", []any{"map", []any{[]any{"stage-name", stage}}}},
		[]any{"logical_datapath", "!=", []any{"set", []any{}}},
	}
}

// lfMonitorWhere builds the monitor_cond / monitor_cond_since "where" array
// for Logical_Flow. Unlike select (AND), ovsdb-server evaluates a
// monitor_cond "where" array as a disjunction (OR via
// ovsdb_condition_match_any_clause), and ovsdb-server (ovsdb/monitor.c)
// forbids mentioning the same column in multiple monitor requests for one
// table ("column <name> mentioned more than once"). Do not add
// ["logical_datapath", "!=", ["set", []]] here — under OR semantics that
// would match every non-dp-group Logical_Flow across the entire database.
func lfMonitorWhere() []any {
	return []any{
		[]any{"external_ids", "includes", []any{"map", []any{[]any{"stage-name", "lr_in_dnat"}}}},
		[]any{"external_ids", "includes", []any{"map", []any{[]any{"stage-name", "lr_out_snat"}}}},
	}
}

// sbTables is the SB select spec: table -> selected columns. Datapath_Binding
// has no type column here on purpose: it exists only since OVN 26.03 (SB
// schema 21.8.0), and during a rolling migration the SB schema is often
// older than ovn-controller (OVN 24.03 / schema 20.33). The
// datapath kind is inferred from external_ids instead (see datapathType),
// which northd has always stamped in every supported version.
func sbTables(fipEnabled bool) map[string]map[string]any {
	return sbTablesWithOpts(fipEnabled, false)
}

func sbTablesWithOpts(fipEnabled, omitVIFs bool) map[string]map[string]any {
	pbCols := []string{"_uuid", "tunnel_key", "logical_port", "type", "datapath", "chassis", "external_ids", "options"}
	if fipEnabled {
		// The addresses column is NB-only; the SB Port_Binding column is
		// "mac" (same "mac ip1 ip2..." string set). Only needed for FIP
		// internal-IP -> port attribution.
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
	// Per-FIP inventory: select only the two logical-router NAT stages
	// (lr_in_dnat and lr_out_snat) with a non-empty logical_datapath so
	// ovsdb-server / sb-relay filters out >99% of unrelated Logical_Flow rows
	// (ACLs, switch stages, LB, dp_groups) before JSON serialization.
	lfCols := []string{"match", "actions", "logical_datapath"}
	spec["lf_dnat"] = map[string]any{"op": "select", "where": lfStageWhere("lr_in_dnat"), "table": lfTable, "columns": lfCols}
	spec["lf_snat"] = map[string]any{"op": "select", "where": lfStageWhere("lr_out_snat"), "table": lfTable, "columns": lfCols}
	return spec
}

// sbMonitorRequests builds the monitor_cond / monitor_cond_since table
// requests matching sbTablesWithOpts. For Logical_Flow, a single entry ORs
// lr_in_dnat and lr_out_snat in Where so no column is repeated across multiple
// monitor requests for the same table. Tables with server-side Where filters
// set NoV1Fallback: true so a v1-only server cannot silently drop Where and
// stream the unfiltered Logical_Flow or VIF tables.
func sbMonitorRequests(fipEnabled, omitVIFs bool) map[string][]ovsdbclient.MonitorTableRequest {
	pbCols := []string{"_uuid", "tunnel_key", "logical_port", "type", "datapath", "chassis", "external_ids", "options"}
	if fipEnabled {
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

// buildSBState builds the indexed State from raw SB table rows (shared by
// the one-shot select path and the monitor replica).
func buildSBState(res map[string][]ovsdbclient.Row) (*State, error) {
	st := &State{
		Datapaths:         map[uint64]*Datapath{},
		PortByUUID:        map[string]*Port{},
		PortByKey:         map[DPPortKey]*Port{},
		PortByName:        map[string]*Port{},
		PortByDP:          map[uint64][]*Port{},
		ChassisNameByUUID: map[string]string{},
		lspRouterPort:     map[string]string{},
		IfByOfPort:        map[int64]string{},
		IfNameByOfPort:    map[int64]string{},
		ChassisByEncapIP:  map[string]string{},
		FIPsByLogicalIP:   map[string][]int{},
		FIPsByExternalIP:  map[string][]int{},
		PortsByIP:         map[string][]string{},
		RouterSwitchDPs:   map[uint64]map[uint64]bool{},
	}
	dpByUUID := map[string]*Datapath{}

	for _, r := range res["Chassis"] {
		if uuid := ovsdbclient.AsUUID(r["_uuid"]); uuid != "" {
			st.ChassisNameByUUID[uuid] = ovsdbclient.AsString(r["name"])
		}
	}
	// Tunnel endpoint resolution: SB Chassis.encaps (set of Encap uuids,
	// delivered either as a set or a single-uuid union) -> Encap.ip. Used to
	// label tunnel interfaces by remote chassis name.
	encapIP := map[string]string{}
	for _, r := range res["Encap"] {
		encapIP[ovsdbclient.AsUUID(r["_uuid"])] = ovsdbclient.AsString(r["ip"])
	}
	for _, r := range res["Chassis"] {
		name := ovsdbclient.AsString(r["name"])
		for _, eu := range ovsdbclient.AsUUIDSet(r["encaps"]) {
			if ip := encapIP[eu]; ip != "" {
				st.ChassisByEncapIP[ip] = name
			}
		}
	}

	var skipped int
	for _, r := range res["Datapath_Binding"] {
		tk, ok := ovsdbclient.AsInt(r["tunnel_key"])
		if !ok || tk <= 0 {
			// A decode failure must not become a phantom datapath 0 that
			// swallows flow matches with metadata 0; skip the row.
			skipped++
			continue
		}
		ext := ovsdbclient.AsStringMap(r["external_ids"])
		dp := &Datapath{
			UUID:      ovsdbclient.AsUUID(r["_uuid"]),
			TunnelKey: uint64(tk),
			Type:      datapathType(ext),
			Name:      ext["name"],
			Name2:     ext["name2"],
		}
		st.Datapaths[dp.TunnelKey] = dp
		if dp.UUID != "" {
			dpByUUID[dp.UUID] = dp
		}
	}

	// Per-FIP inventory: join the Logical_Flow dnat+snat halves (see fip.go).
	// SelectMulti delivers them under lf_dnat + lf_snat; monitor / unit tests
	// deliver them under Logical_Flow.
	var lfRows []ovsdbclient.Row
	if len(res["lf_dnat"]) > 0 || len(res["lf_snat"]) > 0 {
		lfRows = make([]ovsdbclient.Row, 0, len(res[lfTable])+len(res["lf_dnat"])+len(res["lf_snat"]))
		lfRows = append(lfRows, res[lfTable]...)
		lfRows = append(lfRows, res["lf_dnat"]...)
		lfRows = append(lfRows, res["lf_snat"]...)
	} else {
		lfRows = res[lfTable]
	}
	st.RawLFRows = len(lfRows)
	st.buildFIPs(lfRows, dpByUUID)

	for _, r := range res["Port_Binding"] {
		tk, ok := ovsdbclient.AsInt(r["tunnel_key"])
		if !ok || tk <= 0 {
			// Same phantom-key guard as for datapaths.
			skipped++
			continue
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
			if vip := net.ParseIP(strings.TrimSpace(p.Options["virtual-ip"])); vip != nil {
				vipStr := vip.String()
				if !slices.Contains(p.Addresses, vipStr) {
					p.Addresses = append(p.Addresses, vipStr)
				}
			}
		}
		if dp := dpByUUID[ovsdbclient.AsUUID(r["datapath"])]; dp != nil {
			p.DPKey = dp.TunnelKey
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

// parsePortBindingAddresses extracts the IP addresses (v4/v6) from the
// Port_Binding mac column: a set of space-joined "mac ip1 ip2..."
// strings (plus OVN keywords like "unknown"/"routable" as standalone
// elements). Wire forms: a multi-element set arrives wrapped as
// ["set", [elem, ...]], a single-element set may be abbreviated to the
// bare element (string or one-element array). Anything that does not
// parse as an IP is skipped.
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
			if net.ParseIP(tok) != nil {
				out = append(out, tok)
			}
		}
	}
	return out
}

// sortPortsByIP makes the PortsByIP candidate lists deterministic (SB map
// iteration order is not): names sorted, duplicates removed.
func (s *State) sortPortsByIP() {
	for ip, names := range s.PortsByIP {
		sort.Strings(names)
		s.PortsByIP[ip] = slices.Compact(names)
	}
}

// loadSB loads the SB snapshot through cli when it is non-nil (persistent
// connection) or one-shot dials otherwise; then builds the indexed state and
// optionally merges the NB router-port map. ctx bounds the endpoint attempts
// (scrape budget). fipEnabled gates the Logical_Flow select ops (and with
// them the per-FIP inventory): matching the monitor path, which subscribes
// to Logical_Flow only when the mode is enabled (see newSBReplica).
func loadSB(ctx context.Context, cli *ovsdbclient.Client, sbEndpoints, nbEndpoints []string, fipEnabled bool) (*State, error) {
	return loadSBWithOpts(ctx, cli, sbEndpoints, nbEndpoints, fipEnabled, false)
}

func loadSBWithOpts(ctx context.Context, cli *ovsdbclient.Client, sbEndpoints, nbEndpoints []string, fipEnabled, omitVIFs bool) (*State, error) {
	var res map[string][]ovsdbclient.Row
	var err error
	if cli != nil {
		res, err = cli.SelectMultiContext(ctx, "OVN_Southbound", sbTablesWithOpts(fipEnabled, omitVIFs))
	} else {
		_, res, err = tryEndpoints(ctx, sbEndpoints, func(ep string) (map[string][]ovsdbclient.Row, error) {
			return ovsdbclient.SelectMultiContext(ctx, ep, "OVN_Southbound", sbTablesWithOpts(fipEnabled, omitVIFs))
		}, nil)
	}
	if err != nil {
		if ctxCaused(err) {
			// Budget spent / request aborted: the error explains itself,
			// and a schema probe would burn more wall time past the
			// budget while scrapeMu is still held.
			return nil, &stageError{stage: "sb", err: fmt.Errorf("ovn sb: %w", err)}
		}
		// Best-effort schema version: when the select itself fails (e.g. a
		// column this build does not expect, or a protocol-level problem),
		// the SB schema version is the fastest way to tell an unsupported
		// OVN from a network issue.
		return nil, &stageError{stage: "sb", err: fmt.Errorf("ovn sb: %w%s", err, sbSchemaHint(ctx, sbEndpoints, err))}
	}
	st, err := buildSBState(res)
	if err != nil {
		return nil, &stageError{stage: "sb", err: fmt.Errorf("ovn sb: %w", err)}
	}

	// NB block: the router-port map (unchanged semantics). The per-FIP
	// inventory lives entirely in the SB Logical_Flow table (see fip.go)
	// and is built above — the NB is never required for per-FIP metrics.
	// With no NB endpoint configured the router-port map stays empty and
	// the SB-only resolution paths (neutron naming convention) take over.
	if len(nbEndpoints) > 0 {
		_, nbRes, err := tryEndpoints(ctx, nbEndpoints, func(ep string) (map[string][]ovsdbclient.Row, error) {
			return ovsdbclient.SelectMultiContext(ctx, ep, "OVN_Northbound", map[string]map[string]any{
				"lsp": {"op": "select", "where": []any{}, "table": "Logical_Switch_Port", "columns": []string{
					"name", "type", "options"}},
			})
		}, nil)
		if err != nil {
			// Not attributed to the SB endpoint: stageError makes the
			// cooldown callback skip it.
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

// LoadOVS adds chassis identity and the ofport -> iface-id mapping from the
// local OVS DB. The ofport maps are scoped to the given bridge: OpenFlow
// port numbers are per-bridge, so with more than one OVS bridge (br-int +
// br-ex is a normal OVN gateway layout) unscoped maps would collide (every
// bridge has a LOCAL port at 65534; small ofports collide too) and
// last-row-wins would mislabel series. InternalIfaces is not scoped: it is
// keyed by interface name, which is globally unique, and the internal
// section intentionally covers all local bridges. It replaces (rather than
// mutates) the maps so concurrent readers of a cached State never observe a
// half-built index. The ctx (scrape budget) bounds the wait: without it a
// wedged local ovsdb-server would hold the scrape up to the full per-call
// timeout past budget expiry, while scrapeMu blocks the next scrape.
func (s *State) LoadOVS(ctx context.Context, bridge, ovsRundir string) error {
	ovsSock := filepath.Join(ovsRundir, "db.sock")
	ores, err := ovsdbclient.Shared("unix:"+ovsSock).SelectMultiContext(ctx, "Open_vSwitch", map[string]map[string]any{
		"vswitch": {"op": "select", "where": []any{}, "table": "Open_vSwitch", "columns": []string{
			"external_ids"}},
		"interfaces": {"op": "select", "where": []any{}, "table": "Interface", "columns": []string{
			"_uuid", "name", "ofport", "type", "external_ids", "options", "statistics"}},
		"Port_Binding": {"op": "select", "where": []any{}, "table": "Port", "columns": []string{
			"_uuid", "interfaces"}},
		"bridges": {"op": "select", "where": []any{}, "table": "Bridge", "columns": []string{
			"name", "ports"}},
	})
	if err != nil {
		return fmt.Errorf("ovs db: %w", err)
	}
	chassisID := ""
	ovnRemote := ""
	ifByOfPort := map[int64]string{}
	ifNameByOfPort := map[int64]string{}
	var internal []InternalIface
	for _, r := range ores["vswitch"] {
		ext := ovsdbclient.AsStringMap(r["external_ids"])
		chassisID = ext["system-id"]
		ovnRemote = ext["ovn-remote"]
	}
	// iface uuid -> bridge name (via Port.interfaces and Bridge.ports).
	ifaceBridge := map[string]string{}
	portBridge := map[string]string{}
	for _, r := range ores["bridges"] {
		name := ovsdbclient.AsString(r["name"])
		for _, pu := range ovsdbclient.AsUUIDSet(r["ports"]) {
			portBridge[pu] = name
		}
	}
	for _, r := range ores["Port_Binding"] {
		name := portBridge[ovsdbclient.AsUUID(r["_uuid"])]
		if name == "" {
			continue
		}
		for _, iu := range ovsdbclient.AsUUIDSet(r["interfaces"]) {
			ifaceBridge[iu] = name
		}
	}
	for _, r := range ores["interfaces"] {
		ofport, ok := ovsdbclient.AsInt(r["ofport"])
		if !ok || ofport <= 0 {
			continue
		}
		name := ovsdbclient.AsString(r["name"])
		ext := ovsdbclient.AsStringMap(r["external_ids"])
		if id := ext["iface-id"]; id == "" && name != "" {
			// Non-VIF interface: tunnel vport, patch pair, internal bridge
			// device or physical NIC. VIF taps are covered by the logical
			// ovn_interface_* metrics (OFPST_PORT) instead. Not scoped to
			// the bridge: names are globally unique and the internal
			// section covers all local bridges (br-ex, tunnels, NICs).
			internal = append(internal, InternalIface{
				Name:   name,
				Type:   ovsdbclient.AsString(r["type"]),
				Remote: ovsdbclient.AsStringMap(r["options"])["remote_ip"],
				Stats:  ovsdbclient.AsIntMap(r["statistics"]),
			})
		}
		// The ofport maps feed br-int flow attribution and must be scoped
		// to the integration bridge (ofports collide across bridges).
		if bridge != "" && ifaceBridge[ovsdbclient.AsUUID(r["_uuid"])] != bridge {
			continue
		}
		if name != "" {
			ifNameByOfPort[ofport] = name
		}
		if id := ext["iface-id"]; id != "" {
			ifByOfPort[ofport] = id
		}
	}
	s.ChassisID = chassisID
	s.OvnRemote = ovnRemote
	s.IfByOfPort = ifByOfPort
	s.IfNameByOfPort = ifNameByOfPort
	s.InternalIfaces = internal
	return nil
}

// Clone returns a shallow copy of the state for private mutation of the
// OVS part (ChassisID/OvnRemote/IfByOfPort) without touching a possibly
// cached, shared snapshot. The OVN maps are shared; MergeOVS only replaces
// (never mutates) the OVS fields, so copies stay consistent.
func (s *State) Clone() *State {
	c := *s
	return &c
}

// MergeOVS copies the local OVS part (chassis identity, discovered
// ovn-remote, ofport map, internal interface stats) from another state.
// Used to combine a possibly cached SB snapshot with a freshly loaded
// local OVS DB.
func (s *State) MergeOVS(from *State) {
	s.ChassisID = from.ChassisID
	s.OvnRemote = from.OvnRemote
	s.IfByOfPort = from.IfByOfPort
	s.IfNameByOfPort = from.IfNameByOfPort
	s.InternalIfaces = from.InternalIfaces
}

// Chassis returns the chassis label value (state or resolved system-id).
func (s *State) Chassis() string {
	if s.ChassisID != "" {
		return s.ChassisID
	}
	return "unknown"
}

// PatchIfaceMap maps OVS interface names of patch/localnet/external ports
// to their logical port bindings. OVN 26.03 does not create OVS patch
// interfaces for logical patch ports bound to the same bridge (datapaths
// are consolidated into one pipeline), so in practice this only matches
// localnet-derived interfaces. OVS names them symmetrically
// ("patch-<A>-to-<B>"); candidates are checked against the actual
// interface names of the local OVS DB, so only real matches resolve.
// VIF taps are not covered here (resolve them via IfByOfPort).
func (s *State) PatchIfaceMap(bridge string) map[string]*Port {
	m := map[string]*Port{}
	known := map[string]bool{}
	for _, n := range s.IfNameByOfPort {
		known[n] = true
	}
	try := func(name string, p *Port) {
		if known[name] && m[name] == nil {
			m[name] = p
		}
	}
	for _, p := range s.PortByUUID {
		switch p.Type {
		case "patch", "localnet", "external":
			try("patch-"+bridge+"-to-"+p.LogicalPort, p)
			try("patch-"+p.LogicalPort+"-to-"+bridge, p)
			if peer := p.Options["peer"]; peer != "" {
				try("patch-"+peer+"-to-"+p.LogicalPort, p)
				try("patch-"+p.LogicalPort+"-to-"+peer, p)
			}
		}
	}
	return m
}

// RouterPort resolves a table-65 clone (jump) flow match to a logical
// router port plus direction.
//
// Empirically validated semantics (see docs/flow-map.md):
//   - dp = logical-router datapath, port = its LRP (or cr-* redirect port)
//     -> router egress;
//   - dp = logical-switch datapath, port = join LSP whose NB
//     options:router-port peer lives in a logical-router datapath
//     -> router ingress (peer LRP carries the name).
func (s *State) RouterPort(dpKey uint64, portKey uint32) (port *Port, dp *Datapath, direction, router, routerPort string, ok bool) {
	dp = s.Datapaths[dpKey]
	if dp == nil {
		return nil, nil, "", "", "", false
	}
	port = s.PortByKey[DPPortKey{DPKey: dpKey, PortKey: portKey}]
	if port == nil {
		return nil, dp, "", "", "", false
	}
	switch dp.Type {
	case "logical-router":
		name := port.LogicalPort
		if port.Type == "chassisredirect" {
			if peer, found := s.PortByName[PeerName(port.LogicalPort)]; found {
				name = peer.LogicalPort
			} else {
				name = PeerName(port.LogicalPort)
			}
		}
		return port, dp, "egress", DisplayName(dp), name, true
	case "logical-switch":
		// Ingress: join LSP -> peer LRP.
		// 1) NB options:router-port (if NB enabled);
		// 2) neutron naming convention: join LSP is named with the LRP
		//    UUID (e.g. LSP "00000001-..." <-> LRP "lrp-00000001-...");
		// 3) neutron:device_id (router UUID) == LR Datapath_Binding
		//    external_ids:name -> router-level attribution.
		lrpName, found := s.lspRouterPort[port.LogicalPort]
		if !found {
			if peer := port.Options["peer"]; peer != "" {
				if cand := s.PortByName[peer]; cand != nil {
					lrpName, found = cand.LogicalPort, true
				}
			}
		}
		if !found {
			if cand := s.PortByName["lrp-"+port.LogicalPort]; cand != nil {
				lrpName, found = cand.LogicalPort, true
			}
		}
		if !found {
			devID := port.ExternalIDs["neutron:device_id"]
			if devID != "" {
				for _, cdp := range s.Datapaths {
					if cdp.Type == "logical-router" && cdp.Name == devID {
						return port, dp, "ingress", DisplayName(cdp), "", true
					}
				}
			}
			return nil, dp, "", "", "", false
		}
		lrpPB := s.PortByName[lrpName]
		if lrpPB == nil {
			return nil, dp, "", "", "", false
		}
		lrDP := s.Datapaths[lrpPB.DPKey]
		if lrDP == nil || lrDP.Type != "logical-router" {
			return nil, dp, "", "", "", false
		}
		return port, dp, "ingress", DisplayName(lrDP), lrpName, true
	}
	return nil, dp, "", "", "", false
}

// VIFPort resolves a port binding that must be a VM VIF (type "").
func (s *State) VIFPort(dpKey uint64, portKey uint32) (*Port, *Datapath, bool) {
	dp := s.Datapaths[dpKey]
	if dp == nil || dp.Type != "logical-switch" {
		return nil, nil, false
	}
	p := s.PortByKey[DPPortKey{DPKey: dpKey, PortKey: portKey}]
	if p == nil || p.Type != "" {
		return nil, nil, false
	}
	return p, dp, true
}

// VIFPortByName resolves a logical port name to a VM VIF port binding.
func (s *State) VIFPortByName(name string) (*Port, *Datapath, bool) {
	p := s.PortByName[name]
	if p == nil || p.Type != "" {
		return nil, nil, false
	}
	dp := s.Datapaths[p.DPKey]
	if dp == nil || dp.Type != "logical-switch" {
		return nil, nil, false
	}
	return p, dp, true
}

// PortAddresses returns the IP networks of a logical port in order of the
// space-separated neutron:cidrs external_ids entry (neutron keeps the list
// space-joined in one string). Stable order, duplicates removed.
func PortAddresses(p *Port) []string {
	raw := p.ExternalIDs["neutron:cidrs"]
	if raw == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, f := range strings.Fields(raw) {
		if !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	return out
}

func (s *State) computeRouterSwitches(routerDPKey uint64) map[uint64]bool {
	var out map[uint64]bool
	for _, p := range s.PortByDP[routerDPKey] {
		lp := p
		if lp.Type == "chassisredirect" {
			if peer := s.PortByName[PeerName(lp.LogicalPort)]; peer != nil {
				lp = peer
			}
		}
		for _, cand := range []string{lp.Options["peer"], strings.TrimPrefix(lp.LogicalPort, "lrp-")} {
			if cand == "" {
				continue
			}
			q := s.PortByName[cand]
			if q == nil {
				continue
			}
			if dp := s.Datapaths[q.DPKey]; dp != nil && dp.Type == "logical-switch" {
				if out == nil {
					out = map[uint64]bool{}
				}
				out[q.DPKey] = true
			}
		}
	}
	return out
}

func (s *State) routerSwitches(routerDPKey uint64) map[uint64]bool {
	if s.RouterSwitchDPs != nil {
		return s.RouterSwitchDPs[routerDPKey]
	}
	return s.computeRouterSwitches(routerDPKey)
}

// FIPPortCandidates lists the logical ports whose addresses carry the FIP's
// logical_ip, scoped to switches attached to the FIP's router when switch
// topology is present (preventing RFC1918 collisions across unrelated routers),
// in deterministic (sorted) order. Falls back to unscoped candidates when no
// attached switch patch ports exist (e.g. minimal synthetic fixtures).
func (s *State) FIPPortCandidates(fip FIP) []*Port {
	switches := s.routerSwitches(fip.RouterDPKey)
	var out []*Port
	for _, name := range s.PortsByIP[fip.LogicalIP] {
		if p := s.PortByName[name]; p != nil {
			if len(switches) > 0 && !switches[p.DPKey] {
				continue
			}
			out = append(out, p)
		}
	}
	return out
}

// RouterPortAddresses returns the IP networks of a router port (LRP) side.
// SB-only: neutron mirrors NB Logical_Router_Port.networks into neutron:cidrs
// of the switch-side patch Port_Binding (the LSP; verified in OVN 26.03: all
// patch<->LRP pairs match exactly). The router-side patch port (name
// "lrp-<LSP uuid>") itself carries no cidrs, so the peer is resolved via the
// neutron naming convention and OVN 26.03 options:peer. Chassisredirect
// ports first resolve to the plain patch port of the same LRP.
func (s *State) RouterPortAddresses(p *Port) []string {
	if p.Type == "chassisredirect" {
		if peer, ok := s.PortByName[PeerName(p.LogicalPort)]; ok {
			p = peer
		}
	}
	// Switch-side patch port candidates: LSP uuid from the lrp- naming
	// convention (no-op for the LSP-side port itself) and options:peer.
	for _, name := range []string{strings.TrimPrefix(p.LogicalPort, "lrp-"), p.Options["peer"]} {
		if name == "" {
			continue
		}
		if q, ok := s.PortByName[name]; ok {
			if addrs := PortAddresses(q); len(addrs) > 0 {
				return addrs
			}
		}
	}
	return PortAddresses(p)
}

// RouterPortNetwork resolves the neutron network label of a router port the
// same way emitVMInfo labels VM ports: via DisplayName of the logical-switch
// datapath (SB Datapath_Binding name2 = NB LS
// external_ids["neutron:network_name"], per en-datapath-logical-switch.c).
// The LRP's own neutron:network_name external id is NOT joinable with the
// VM-side label (live check: LRP ext-ids are all "neutron-<uuid>" while LS
// name2 values are "<name>-<uuid_nodashes>", disjoint uuid sets), so it is
// used only as a fallback when the peer switch cannot be resolved.
func (s *State) RouterPortNetwork(p *Port) string {
	// Ingress-side join LSPs already live on the switch datapath.
	if dp := s.Datapaths[p.DPKey]; dp != nil && dp.Type == "logical-switch" {
		return DisplayName(dp)
	}
	// chassisredirect ports have no peer of their own: the plain patch port
	// of the same LRP carries the switch-facing side.
	if p.Type == "chassisredirect" {
		peer, ok := s.PortByName[PeerName(p.LogicalPort)]
		if !ok {
			return p.ExternalIDs["neutron:network_name"]
		}
		p = peer
	}
	// Switch-side port candidates: neutron naming convention (LRP
	// "lrp-<lsp>" <-> LSP "<lsp>", same pattern as RouterPortAddresses)
	// and NB options:peer.
	for _, name := range []string{strings.TrimPrefix(p.LogicalPort, "lrp-"), p.Options["peer"]} {
		if name == "" {
			continue
		}
		q, ok := s.PortByName[name]
		if !ok {
			continue
		}
		if dp := s.Datapaths[q.DPKey]; dp != nil && dp.Type == "logical-switch" {
			return DisplayName(dp)
		}
	}
	return p.ExternalIDs["neutron:network_name"]
}

// PeerName returns the plain logical-port name of a chassisredirect port
// ("cr-<name>" -> "<name>"); a no-op for any other name.
func PeerName(name string) string {
	return strings.TrimPrefix(name, "cr-")
}

// IsLocalPort reports whether the port binding belongs to this exporter's
// chassis (matched by SB Chassis name or options:requested-chassis).
func (s *State) IsLocalPort(p *Port) bool {
	if s.ChassisID == "" {
		return false
	}
	if s.ChassisNameByUUID[p.Chassis] == s.ChassisID {
		return true
	}
	if p.Chassis == "" {
		return p.Options["requested-chassis"] == s.ChassisID
	}
	return false
}

// VirtualPortChassis resolves the chassis that realizes a virtual port
// binding. Virtual ports (octavia VIP, keepalived VIP) are never claimed by
// a chassis themselves: the traffic is delivered to the parent port that
// currently holds the virtual IP. Resolution: the chassis column of the
// virtual binding when ovn-controller has it populated (it claims the VIP
// via GARP from the active amphora), else the chassis of the first BOUND
// parent from options:virtual-parents — in octavia ACTIVE_STANDBY both
// amphora parent ports are bound, so this is deterministic but not
// necessarily the currently active amphora after a failover. Empty when
// no parent is bound: the entry point is not realized anywhere and must
// emit no inventory series (while its traffic metrics may still exist).
func (s *State) VirtualPortChassis(p *Port) string {
	if name := s.ChassisNameByUUID[p.Chassis]; name != "" {
		return name
	}
	for _, name := range strings.Split(p.Options["virtual-parents"], ",") {
		trimmed := strings.TrimSpace(name)
		if trimmed == "" {
			continue
		}
		parent := s.PortByName[trimmed]
		if parent == nil {
			continue
		}
		if pn := s.ChassisNameByUUID[parent.Chassis]; pn != "" {
			return pn
		}
	}
	return ""
}

// DisplayName returns the human-readable datapath name (name2 preferred).
func DisplayName(dp *Datapath) string {
	if dp.Name2 != "" {
		return dp.Name2
	}
	return dp.Name
}

// PortsDebug exposes port index contents for debugging tools.
func (s *State) PortsDebug() map[string]*Port {
	out := map[string]*Port{}
	for k, p := range s.PortByKey {
		out[fmt.Sprintf("dp=%d key=%d name=%s type=%q", k.DPKey, k.PortKey, p.LogicalPort, p.Type)] = p
	}
	return out
}

// Loader produces State snapshots with TTL caching of the OVN SB/NB part.
// A cached *State is reused verbatim across scrapes within the TTL, so the
// OVSDB round-trips happen at cache-refresh rate instead of scrape rate.
// Endpoint lists enable HA failover: the last good endpoint is tried first,
// the remaining ones by their per-process random rank (or in the advertised
// order with EndpointOrderAdvertised). The OVS part is always loaded
// fresh (local unix socket, sub-millisecond).
type Loader struct {
	// SBTTL is the SB cache TTL; 0 disables caching.
	SBTTL time.Duration
	// Logger (optional) receives failover and stale-fallback warnings.
	Logger *log.Logger
	// MonitorEnabled opts in to a persistent SB monitor subscription
	// (monitor_cond_since incremental updates instead of full loads on cache
	// miss). When SelectFallback is true (non-collector default), an unhealthy
	// monitor falls back to full selects; when SelectFallback is false (default
	// in collector.New), scrapes serve stale cache on disconnects and fail over
	// inside sbReplica. NB is not monitored: setting --ovn.nb-endpoint uses
	// the select path.
	MonitorEnabled bool
	// FIPEnabled gates the per-FIP Logical_Flow surface (the Logical_Flow select
	// op on the select path and the LF monitor subscription on the replica
	// path). Static config (--traffic.fip): fixed for the loader lifetime,
	// no runtime toggling. Must stay consistent between the paths — both
	// read this field, and the replica inherits it at construction.
	FIPEnabled bool
	// OmitVIFs filters Port_Binding server-side with ["type", "!=", ""] when
	// VM ports, FIP, and OpenFlow port-stats are all disabled.
	OmitVIFs bool
	// SelectFallback controls whether LoadSBContext falls back to full OVSDB
	// select queries when MonitorEnabled is true and the monitor replica is
	// not yet seeded or is reconnecting. Default in NewLoaderWithLogger is
	// true; collector.New wires it from --cache.sb-select-fallback (default
	// false) to eliminate the SB "double-hit" (startup select + monitor dump,
	// and periodic selects during reconnects).
	SelectFallback bool
	// EndpointOrder selects the candidate order for multi-endpoint HA:
	// The "random" order (default) assigns every endpoint a random rank
	// once per process lifetime, so the initial choice (and the failover
	// tail order) is shuffled but then sticky — the last-good logic below
	// is untouched. The "advertised" order keeps the advertised
	// (ovn-remote / --ovn.sb-endpoint) order. Anything else behaves as
	// "random".
	EndpointOrder string

	mu           sync.Mutex
	sb           *State
	sbAt         time.Time
	sbEndpoint   string    // endpoint the cached snapshot was loaded from
	nextRetryAt  time.Time // backoff gate after total refresh failure
	refreshFails int
	// skippedWarned is the last replica-snapshot skip count logged on the
	// fast path: the fast path runs per scrape, so warn only on change.
	skippedWarned int
	sbHits        int64
	sbMisses      int64

	// epRank maps an endpoint to its random failover rank (lower = tried
	// earlier), decided lazily on first use and then FIXED for the process
	// lifetime (modulo pruneRetired, which evicts the ranks of endpoints
	// dropped from both the SB and NB advertised lists — a re-advertised
	// endpoint draws a fresh rank): the shuffled tail order stays deterministic across loads,
	// which the failover reasoning (and tests) rely on. Ranks are uniform
	// random uint64 over the full space — independent of the list length
	// at first-fill time; collisions are practically impossible (birthday
	// bound over 2^64). Endpoints that appear in ovn-remote mid-life are
	// ranked on their first appearance. Guarded by mu; nil in
	// EndpointOrderAdvertised mode — the mode is fixed for the loader lifetime
	// (config validates it once at startup), so stale ranks cannot leak back
	// in after a mode flip. Missing entries rank 0, which degenerates to the
	// advertised order.
	epRank map[string]uint64

	// cool maps an endpoint to the deadline until which fresh load
	// attempts skip it (endpoint failure cooldown, endpointCooldown).
	// Guarded by mu; entries expire by time without a cleanup pass, and
	// entries of endpoints no longer advertised are evicted on the next
	// successful refresh (pruneRetired).
	cool map[string]time.Time

	replica  *sbReplica
	replicas map[string]*ovsdbclient.Client // endpoint -> persistent client
	closed   bool
}

// NewLoaderWithLogger builds a Loader that reports failovers and stale
// fallbacks to the logger.
func NewLoaderWithLogger(sbTTL time.Duration, logger *log.Logger) *Loader {
	return &Loader{SBTTL: sbTTL, Logger: logger, SelectFallback: true}
}

// orderCandidates returns the endpoint list to try: the last good endpoint
// first (if still in the list), then the remaining ones by their
// per-process random rank (the "random" order) or in the advertised order
// (EndpointOrderAdvertised). The ranks are decided once per Loader lifetime
// (see epRank), so the tail order is stable across loads — only the
// last-good promotion moves candidates, never a re-shuffle.
func (l *Loader) orderCandidates(endpoints []string, lastGood string) []string {
	l.mu.Lock()
	if l.EndpointOrder != EndpointOrderAdvertised {
		if l.epRank == nil {
			l.epRank = map[string]uint64{}
		}
		for _, ep := range endpoints {
			if _, ranked := l.epRank[ep]; ranked {
				continue
			}
			// Design decision (consolidated review Fix 1): NO collision
			// retry. Each newly seen endpoint gets one uniform random
			// uint64 over the full space — independent of list length,
			// unbiased. Collision probability is negligible (birthday
			// bound over 2^64); if one ever happens, the stable sort
			// below keeps the advertised relative order (documented
			// tie-break, deterministic).
			l.epRank[ep] = randUint64()
		}
	}
	ranks := make(map[string]uint64, len(endpoints))
	for _, ep := range endpoints {
		ranks[ep] = l.epRank[ep] // missing entry = 0 (advertised mode)
	}
	l.mu.Unlock()

	rank := func(ep string) uint64 { return ranks[ep] }
	out := make([]string, 0, len(endpoints))
	rest := make([]string, 0, len(endpoints))
	for _, ep := range endpoints {
		if ep == lastGood {
			out = append(out, ep)
			break
		}
	}
	for _, ep := range endpoints {
		if ep != lastGood {
			rest = append(rest, ep)
		}
	}
	// Stable sort: equal ranks (advertised mode ranks everything 0) keep
	// the advertised relative order — the exact pre-randomization behavior.
	// Same tie-break is the documented fallback for the (practically
	// impossible) uint64 rank collision.
	sort.SliceStable(rest, func(i, j int) bool { return rank(rest[i]) < rank(rest[j]) })
	return append(out, rest...)
}

// endpointCooldown is how long a failed SB endpoint is skipped by fresh
// load attempts: without it, orderCandidates keeps the dead last-good
// endpoint first and every refresh pays the full dial/deadline penalty on
// it again before failing over. Matters for multi-endpoint HA under
// partition; a single-endpoint deployment never has an alternative to try
// anyway (see the all-cooling fallback below).
const endpointCooldown = 90 * time.Second

// coolingEndpoints splits the candidate list into endpoints outside their
// failure cooldown (tried first, relative order preserved: last-good still
// wins among them) and endpoints still cooling down (tried only if every
// active candidate fails, so a single-endpoint deployment or a total
// partition still gets an attempt instead of failing by policy). The
// cooldown map is read under l.mu.
func (l *Loader) coolingEndpoints(candidates []string) (active, cooled []string) {
	now := time.Now()
	l.mu.Lock()
	for _, ep := range candidates {
		if until, ok := l.cool[ep]; ok && now.Before(until) {
			cooled = append(cooled, ep)
			continue
		}
		active = append(active, ep)
	}
	l.mu.Unlock()
	return active, cooled
}

// coolEndpoint puts the endpoint on its failure cooldown. Called from
// tryEndpoints' onFailure callback (no locks held there). Failures caused
// by the caller's own context (scrape budget, request abort) or by a
// non-SB stage of loadSB say nothing about this endpoint's health: cooling
// a healthy endpoint would invert the failover order the cooldown exists
// to protect.
func (l *Loader) coolEndpoint(ep string, err error) {
	if ctxCaused(err) {
		return
	}
	var se *stageError
	if errors.As(err, &se) && se.stage != "sb" {
		return
	}
	l.mu.Lock()
	if l.cool == nil {
		l.cool = map[string]time.Time{}
	}
	l.cool[ep] = time.Now().Add(endpointCooldown)
	l.mu.Unlock()
}

// LoadSB returns the SB part, served from cache when fresh. HA semantics:
// endpoints are tried last-good first; on failover the winning endpoint is
// remembered and a warning is logged. A cached snapshot is only reused for
// an endpoint that is still in the current list; cached snapshots must
// otherwise be treated as immutable by callers. LoadOVS is the only
// mutator and is safe to call concurrently (build-then-assign).
func (l *Loader) LoadSB(sbEndpoints, nbEndpoints []string) (*State, error) {
	return l.LoadSBContext(context.Background(), sbEndpoints, nbEndpoints)
}

// staleRetryDelay returns a jittered exponential backoff in [d/2, d) for
// consecutive total SB refresh failures, capped at 5 minutes.
func staleRetryDelay(ttl time.Duration, fails int) time.Duration {
	if ttl <= 0 {
		return 0
	}
	shift := fails - 1
	if shift < 0 {
		shift = 0
	}
	if shift > 6 {
		shift = 6
	}
	d := ttl << shift
	const maxDelay = 5 * time.Minute
	if d > maxDelay || d <= 0 {
		d = maxDelay
	}
	half := d / 2
	if half <= 0 {
		return d
	}
	return half + time.Duration(rand.Int64N(int64(d-half)))
}

// LoadSBContext is LoadSB bounded additionally by ctx (the scrape budget /
// the HTTP request context): endpoint attempts stop when ctx is done and
// the ctx error surfaces wrapped ("scrape budget exceeded").
func (l *Loader) LoadSBContext(ctx context.Context, sbEndpoints, nbEndpoints []string) (*State, error) {
	l.mu.Lock()
	prevGood := l.sbEndpoint
	// Captured under the lock: the fast-path empty-guard below needs to
	// know whether any snapshot was ever loaded and whether the cached one
	// is itself empty (a genuinely drained SB must not wedge the fast path
	// closed forever), and reading l.sb outside l.mu would race with the
	// writers below.
	prevLoaded := l.sb != nil
	prevEmpty := prevLoaded && len(l.sb.Datapaths) == 0 && len(l.sb.PortByUUID) == 0
	now := time.Now()
	cacheValidEp := l.SBTTL > 0 && l.sb != nil && l.sbEndpoint != "" && slices.Contains(sbEndpoints, l.sbEndpoint)
	// Serve within TTL immediately. Outage backoff (nextRetryAt) is checked
	// AFTER the healthy monitor fast path so a recovered monitor replica takes
	// effect right away instead of remaining on stale cache up to 5 minutes.
	if cacheValidEp && now.Sub(l.sbAt) < l.SBTTL {
		l.sbHits++
		sb := l.sb
		l.mu.Unlock()
		return sb, nil
	}
	inBackoff := cacheValidEp && now.Before(l.nextRetryAt)
	staleSB := l.sb
	l.mu.Unlock()

	// Monitor fast path: a healthy replica serves the snapshot with zero
	// network cost. Skipped when NB endpoints are configured — the NB
	// router-port map is only built by the select path. A snapshot with
	// zero datapaths/ports is treated as not-ready while the TTL cache
	// still holds real data: serving (and cache-warming) an empty replica
	// snapshot would poison the cache and hide the outage behind healthy
	// gauges. The guard opens up when no snapshot ever existed (e.g., cold
	// start in monitor-only mode before initial seed) and when the cached
	// snapshot is itself empty, so a legitimately drained SB keeps using the
	// fast path.
	if l.MonitorEnabled && len(nbEndpoints) == 0 {
		if !l.SelectFallback {
			if len(sbEndpoints) == 0 {
				l.mu.Lock()
				l.sbMisses++
				l.mu.Unlock()
				return nil, errors.New("no endpoints configured")
			}
			candidates := l.orderCandidates(sbEndpoints, prevGood)
			r := l.ensureReplicaEndpoints(candidates, true)
			trySnap := func() (*State, bool) {
				if r == nil {
					return nil, false
				}
				ep := r.Endpoint()
				if !slices.Contains(sbEndpoints, ep) {
					return nil, false
				}
				st, ok := r.Snapshot()
				if !ok || (len(st.Datapaths) == 0 && len(st.PortByUUID) == 0 && prevLoaded && !prevEmpty) {
					return nil, false
				}
				l.mu.Lock()
				l.sbHits++
				l.sb, l.sbAt, l.sbEndpoint = st, time.Now(), ep
				l.refreshFails = 0
				l.nextRetryAt = time.Time{}
				if l.Logger != nil && st.SkippedRows > 0 && st.SkippedRows != l.skippedWarned {
					l.Logger.Printf("[warn] ovn sb: %d rows skipped in the replica snapshot (undecodable tunnel_key; OVN schema/type drift?)", st.SkippedRows)
					l.skippedWarned = st.SkippedRows
				}
				l.mu.Unlock()
				l.pruneRetired(sbEndpoints, nbEndpoints)
				return st, true
			}
			if st, ok := trySnap(); ok {
				return st, nil
			}
			// Replica is temporarily reconnecting: serve the last cached
			// snapshot without firing a SelectMulti (sbAge grows monotonically
			// until the replica resumes).
			if staleSB != nil && prevGood != "" && slices.Contains(sbEndpoints, prevGood) {
				l.mu.Lock()
				l.sbHits++
				l.mu.Unlock()
				return staleSB, nil
			}
			// Cold start (no cached snapshot yet): wait up to ctx for the
			// initial monitor dump instead of issuing a duplicate SelectMulti.
			if r != nil && r.WaitSeeded(ctx) {
				if st, ok := trySnap(); ok {
					return st, nil
				}
			}
			l.mu.Lock()
			l.sbMisses++
			l.mu.Unlock()
			ep := ""
			if r != nil {
				ep = r.Endpoint()
			}
			if err := ctx.Err(); err != nil {
				return nil, fmt.Errorf("ovn sb: monitor replica on %s not yet seeded: %w", ep, err)
			}
			return nil, fmt.Errorf("ovn sb: monitor replica on %s not yet seeded (select fallback disabled)", ep)
		}
		if r := l.currentReplica(); r != nil && slices.Contains(sbEndpoints, r.Endpoint()) {
			if st, ok := r.Snapshot(); ok && (len(st.Datapaths) > 0 || len(st.PortByUUID) > 0 || !prevLoaded || prevEmpty) {
				l.mu.Lock()
				l.sbHits++
				// Keep the TTL cache warm so a total-failure fallback has
				// a recent snapshot to serve.
				l.sb, l.sbAt, l.sbEndpoint = st, time.Now(), r.Endpoint()
				l.refreshFails = 0
				l.nextRetryAt = time.Time{}
				// Unlike the select path (once per TTL), the fast path runs
				// per scrape: warn only when the skip count changed, or a
				// partial tunnel_key drift would spam every scrape.
				if l.Logger != nil && st.SkippedRows > 0 && st.SkippedRows != l.skippedWarned {
					l.Logger.Printf("[warn] ovn sb: %d rows skipped in the replica snapshot (undecodable tunnel_key; OVN schema/type drift?)", st.SkippedRows)
					l.skippedWarned = st.SkippedRows
				}
				l.mu.Unlock()
				return st, nil
			}
		}
	}

	if inBackoff && staleSB != nil {
		l.mu.Lock()
		sb := staleSB
		if l.sb != nil && l.sbEndpoint != "" && slices.Contains(sbEndpoints, l.sbEndpoint) {
			sb = l.sb
		}
		l.sbHits++
		l.mu.Unlock()
		return sb, nil
	}

	candidates := l.orderCandidates(sbEndpoints, prevGood)
	// NB endpoints get the same per-process random rank order (same shuffle
	// source). No last-good tracking for NB — the NB select is a one-shot
	// failover loop inside loadSB; the random tail is sticky per process.
	nbCandidates := l.orderCandidates(nbEndpoints, "")
	// Failure cooldown: endpoints that just failed an attempt are moved to
	// the tail (tried only after every healthy candidate failed), so a
	// partitioned last-good endpoint does not cost its dial/deadline
	// penalty on every refresh. orderCandidates' last-good-first order is
	// preserved among the healthy ones.
	active, cooled := l.coolingEndpoints(candidates)
	ordered := append(append(make([]string, 0, len(candidates)), active...), cooled...)
	idx := 0
	win, st, err := tryEndpoints(ctx, ordered, func(ep string) (*State, error) {
		attemptCtx := ctx
		var cancel context.CancelFunc
		var slice time.Duration
		if dl, ok := ctx.Deadline(); ok {
			rem := time.Until(dl)
			left := len(ordered) - idx
			if left > 1 && rem > 0 {
				slice = rem / time.Duration(left)
				if slice < 200*time.Millisecond && rem >= 200*time.Millisecond {
					slice = 200 * time.Millisecond
				}
				attemptCtx, cancel = context.WithTimeout(ctx, slice)
			}
		}
		idx++
		st, err := loadSBWithOpts(attemptCtx, l.sbClient(ep), []string{ep}, nbCandidates, l.FIPEnabled, l.OmitVIFs)
		if cancel != nil {
			cancel()
		}
		if err != nil && ctxCaused(err) && ctx.Err() == nil {
			var se *stageError
			if !errors.As(err, &se) || se.stage == "sb" {
				// Per-endpoint slice expired while the parent scrape budget is
				// still alive: strip the child deadline marker (%v, not %w)
				// so ctxCaused is false and coolEndpoint cools the hung endpoint.
				return nil, &stageError{stage: "sb", err: fmt.Errorf("endpoint timeout after %s: %v", slice, err)}
			}
		}
		return st, err
	}, l.coolEndpoint)
	if err == nil {
		l.mu.Lock()
		l.sb, l.sbAt, l.sbEndpoint = st, time.Now(), win
		l.sbMisses++
		l.refreshFails = 0
		l.nextRetryAt = time.Time{}
		delete(l.cool, win) // the winner proved healthy: drop any cooldown
		l.mu.Unlock()
		if l.Logger != nil && st.SkippedRows > 0 {
			// Rows skipped for an undecodable tunnel_key would silently
			// shrink the metric surface (or, in the worst case, empty the
			// snapshot entirely) while everything else looks healthy.
			l.Logger.Printf("[warn] ovn sb: %d rows skipped in the snapshot build (undecodable tunnel_key; OVN schema/type drift?)", st.SkippedRows)
		}
		// Same condition as the monitor fast path above: with NB endpoints
		// configured the select path always runs (the NB router-port map is
		// only built there), so a replica would hold a connection and a
		// full dump nobody reads.
		if l.MonitorEnabled && len(nbEndpoints) == 0 {
			l.ensureReplica(win)
		}
		// The refresh succeeded, so sbEndpoints is the live advertised
		// list: retire persistent clients and cooldown entries of
		// endpoints dropped from it (no-op for single-endpoint setups).
		l.pruneRetired(sbEndpoints, nbEndpoints)
		if l.Logger != nil {
			switch {
			case prevGood == "" && win != candidates[0]:
				l.Logger.Printf("[warn] ovn sb: skipped unavailable endpoints, using %s (list: %s)",
					win, strings.Join(candidates, ","))
			case prevGood != "" && prevGood != win:
				l.Logger.Printf("[warn] ovn sb: endpoint %s unavailable, failed over to %s", prevGood, win)
			}
		}
		return st, nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	// Total failure: serve the previous snapshot only when it belongs to an
	// endpoint that is still advertised (a stale snapshot from another SB
	// would mislabel the data).
	if l.sb != nil && slices.Contains(sbEndpoints, l.sbEndpoint) {
		l.sbHits++
		if l.SBTTL > 0 {
			l.refreshFails++
			l.nextRetryAt = time.Now().Add(staleRetryDelay(l.SBTTL, l.refreshFails))
		}
		if l.Logger != nil {
			l.Logger.Printf("[warn] ovn sb: refresh failed (%v), serving cached snapshot from %s", err, l.sbEndpoint)
		}
		return l.sb, nil
	}
	l.sbMisses++
	return nil, err
}

// sbClient returns a persistent client for the endpoint (created lazily).
func (l *Loader) sbClient(ep string) *ovsdbclient.Client {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		cli := ovsdbclient.NewClient(ep)
		cli.Close()
		return cli
	}
	if l.replicas == nil {
		l.replicas = map[string]*ovsdbclient.Client{}
	}
	cli := l.replicas[ep]
	if cli == nil {
		cli = ovsdbclient.NewClient(ep)
		l.replicas[ep] = cli
	}
	return cli
}

// pruneRetired closes and removes the per-endpoint state of endpoints that
// are no longer advertised: their persistent clients (TCP conn + readLoop
// goroutine each) would otherwise stay connected for the process lifetime
// after a failover drops them from ovn-remote, and their cooldown entries
// (l.cool) and random failover ranks (l.epRank) would idle forever. epRank
// holds ranks for both SB and NB endpoints, so a rank is evicted only when
// its endpoint is gone from BOTH lists; a re-advertised endpoint simply
// gets a fresh rank on its next orderCandidates call.
//
// Conservative by design: it runs only after a SUCCESSFUL refresh, where
// sbEndpoints is known to be the live advertised list — a refresh that
// failed (or served the stale snapshot) proves nothing about the live
// endpoint set, so pruning there could evict healthy-but-unreachable
// endpoints during a total outage. The just-won endpoint is always in
// sbEndpoints (candidates are derived from it), so the active endpoint is
// never pruned; the same holds for the monitor replica, which ensureReplica
// migrates onto the winner.
func (l *Loader) pruneRetired(sbEndpoints, nbEndpoints []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return
	}
	var pruned []string
	for ep, cli := range l.replicas {
		if slices.Contains(sbEndpoints, ep) {
			continue
		}
		cli.Close()
		delete(l.replicas, ep)
		pruned = append(pruned, ep)
	}
	for ep := range l.cool {
		if !slices.Contains(sbEndpoints, ep) {
			delete(l.cool, ep)
		}
	}
	// Same eviction for the random failover ranks: a retired endpoint's
	// rank would idle here forever (and reappear verbatim if the endpoint
	// is ever re-advertised). epRank also carries NB ranks, so an entry is
	// evicted only when its endpoint is gone from both lists; a
	// re-advertised endpoint gets a fresh rank on its next orderCandidates
	// call.
	for ep := range l.epRank {
		if !slices.Contains(sbEndpoints, ep) && !slices.Contains(nbEndpoints, ep) {
			delete(l.epRank, ep)
		}
	}
	if len(pruned) > 0 && l.Logger != nil {
		sort.Strings(pruned)
		l.Logger.Printf("[info] ovn sb: closed retired endpoint clients (no longer in ovn-remote): %s", strings.Join(pruned, ","))
	}
}

// currentReplica returns the live replica (if any).
func (l *Loader) currentReplica() *sbReplica {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.replica != nil && !l.closed {
		return l.replica
	}
	return nil
}

// ensureReplicaEndpoints starts (or updates the endpoint list of) the monitor
// replica directly without waiting for a preliminary SelectMulti.
func (l *Loader) ensureReplicaEndpoints(endpoints []string, immediateFirst bool) *sbReplica {
	if !l.MonitorEnabled || len(endpoints) == 0 {
		return nil
	}
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	if l.replica != nil {
		r := l.replica
		l.mu.Unlock()
		r.setEndpoints(endpoints)
		return r
	}
	r := newSBReplicaEndpoints(endpoints, l.FIPEnabled, l.OmitVIFs, immediateFirst)
	l.replica = r
	l.mu.Unlock()
	go r.run(l.Logger)
	return r
}

// ensureReplica starts (or migrates) the monitor replica for the endpoint
// that just served a successful full load. Best effort: replica failures
// only cost the select fallback. Monitor-disabled loaders never start one,
// and neither do loaders with NB endpoints configured (the select path
// always runs there, so the replica would serve nobody).
func (l *Loader) ensureReplica(win string) {
	if !l.MonitorEnabled || len(win) == 0 {
		return
	}
	l.mu.Lock()
	if l.replica != nil {
		if l.replica.Endpoint() == win {
			l.mu.Unlock()
			return // already following the winner
		}
		l.replica.Close()
		l.replica = nil
	}
	if l.closed {
		l.mu.Unlock()
		return
	}
	r := newSBReplicaWithOpts(win, l.FIPEnabled, l.OmitVIFs)
	l.replica = r
	l.mu.Unlock()
	go r.run(l.Logger)
}

// Close stops background replica goroutines (used in tests; production
// Exporter lives for the process lifetime).
func (l *Loader) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	if l.replica != nil {
		l.replica.Close()
		l.replica = nil
	}
	for _, cli := range l.replicas {
		cli.Close()
	}
	l.replicas = nil
}

// SBHits returns the cumulative number of SB cache hits.
func (l *Loader) SBHits() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sbHits
}

// SBMisses returns the cumulative number of SB cache misses (refreshes).
func (l *Loader) SBMisses() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sbMisses
}

// SBAge returns the age of the loaded SB snapshot: the time since the last
// successful SB load (select path or monitor replica hand-off). It grows
// monotonically on the stale-serve path — LoadSB deliberately does not
// refresh sbAt when it falls back to the previous snapshot after a failed
// refresh — so a persistently failing SB shows a growing age even though
// scrapes keep succeeding with stale enrichment. Zero when no snapshot was
// ever loaded.
func (l *Loader) SBAge() time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.sbAt.IsZero() {
		return 0
	}
	return time.Since(l.sbAt)
}

// SBEndpoint returns the endpoint the current SB snapshot was loaded from
// (the last-good winner, already the randomized first candidate in
// "random" mode). Empty before the first successful load. Used
// by the collector for ovn_port_metrics_sb_endpoint_info.
func (l *Loader) SBEndpoint() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sbEndpoint
}

// SetSBEndpointForTest seeds the last-good endpoint without a live SB
// (test-only hook for collector metric tests).
func (l *Loader) SetSBEndpointForTest(ep string) {
	l.mu.Lock()
	l.sbEndpoint = ep
	l.mu.Unlock()
}

// ReplicaHealthy reports whether the SB monitor replica is currently usable:
// a replica exists, its connection is alive and the initial monitor dump has
// arrived (seeded). False when the monitor is disabled (no replica is ever
// started) or while the loader serves via the select fallback after a
// connection loss.
func (l *Loader) ReplicaHealthy() bool {
	r := l.currentReplica()
	if r == nil {
		return false
	}
	return r.healthy()
}

// CacheFresh reports whether LoadSBContext has a valid in-memory SB snapshot or
// stale-serve backoff window for sbEndpoints that can be returned without
// network I/O. Used by the collector's scrape-budget gate to avoid skipping a
// free cache hit when remaining scrape budget is low.
func (l *Loader) CacheFresh(sbEndpoints, nbEndpoints []string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.sb == nil || l.sbEndpoint == "" || !slices.Contains(sbEndpoints, l.sbEndpoint) {
		return false
	}
	if l.MonitorEnabled && !l.SelectFallback && len(nbEndpoints) == 0 {
		// Monitor-only mode serves the cached snapshot without network I/O
		// while the replica reconnects, regardless of SBTTL (bypassed when
		// NB endpoints force the SelectMulti path).
		return true
	}
	if l.SBTTL <= 0 {
		return false
	}
	now := time.Now()
	return now.Sub(l.sbAt) < l.SBTTL || now.Before(l.nextRetryAt)
}
