// Package state loads OVN SB/NB / OVS DB snapshots and provides
// tunnel-key -> logical object resolution for metric enrichment.
//
// SPDX-License-Identifier: Apache-2.0
package state

import (
	"fmt"
	"slices"
	"sort"
	"strings"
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
	OvnRemote  string // Open_vSwitch external_ids:ovn-remote (SB endpoint)
	OvnSSLCA   string // Open_vSwitch SSL.ca_cert
	OvnSSLCert string // Open_vSwitch SSL.certificate
	OvnSSLKey  string // Open_vSwitch SSL.private_key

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
	// logical-router datapath — match `ip4.dst == <FIP>` / `ip6.dst == <FIP>`
	// and `ct_dnat(<ip>);` paired with `ip4.src == <internal>` /
	// `ip6.src == <internal>` and `ct_snat(<FIP>);`.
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

	cms CMS
}

// CMS returns the configured CMS adapter, defaulting to native OVN ("none")
// when s or its adapter is nil.
func (s *State) CMS() CMS {
	if s == nil || s.cms == nil {
		return cmsNone{}
	}
	return s.cms
}

// SetCMS configures the CMS adapter for this State. A nil adapter selects
// native OVN ("none").
func (s *State) SetCMS(cms CMS) {
	if s == nil {
		return
	}
	if cms == nil {
		s.cms = cmsNone{}
		return
	}
	s.cms = cms
}

// DisplayName returns the datapath's human-readable name via s.CMS().
func (s *State) DisplayName(dp *Datapath) string {
	return s.CMS().DatapathDisplayName(dp)
}

// PortAddresses returns the IP addresses or CIDRs of p via s.CMS().
func (s *State) PortAddresses(p *Port) []string {
	return s.CMS().PortAddresses(p)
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

// sortPortsByIP makes the PortsByIP candidate lists deterministic (SB map
// iteration order is not): names sorted, duplicates removed.
func (s *State) sortPortsByIP() {
	for ip, names := range s.PortsByIP {
		sort.Strings(names)
		s.PortsByIP[ip] = slices.Compact(names)
	}
}

// Clone returns a shallow copy of the state for private mutation of the
// OVS part (ChassisID/OvnRemote/SSL/IfByOfPort) without touching a possibly
// cached, shared snapshot. The OVN maps are shared; MergeOVS only replaces
// (never mutates) the OVS fields, so copies stay consistent.
func (s *State) Clone() *State {
	c := *s
	return &c
}

// MergeOVS copies the local OVS part (chassis identity, discovered
// ovn-remote, SSL certificate paths, ofport map, internal interface stats)
// from another state. Used to combine a possibly cached SB snapshot with a
// freshly loaded local OVS DB.
func (s *State) MergeOVS(from *State) {
	s.ChassisID = from.ChassisID
	s.OvnRemote = from.OvnRemote
	s.OvnSSLCA = from.OvnSSLCA
	s.OvnSSLCert = from.OvnSSLCert
	s.OvnSSLKey = from.OvnSSLKey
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
		return port, dp, "egress", s.DisplayName(dp), name, true
	case "logical-switch":
		lrpName, lrDP, found := s.CMS().ResolvePeerLRP(port, s)
		if !found || lrDP == nil {
			return nil, dp, "", "", "", false
		}
		return port, dp, "ingress", s.DisplayName(lrDP), lrpName, true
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

func (s *State) computeRouterSwitches(routerDPKey uint64) map[uint64]bool {
	var out map[uint64]bool
	cms := s.CMS()
	for _, p := range s.PortByDP[routerDPKey] {
		q, ok := cms.ResolvePeerLSP(p, s)
		if !ok || q == nil {
			continue
		}
		if dp := s.Datapaths[q.DPKey]; dp != nil && dp.Type == "logical-switch" {
			if out == nil {
				out = map[uint64]bool{}
			}
			out[q.DPKey] = true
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

// RouterPortAddresses returns the IP addresses or CIDRs of a router port (LRP),
// following the peer LSP and chassisredirect peer via s.CMS().
func (s *State) RouterPortAddresses(p *Port) []string {
	if p == nil {
		return nil
	}
	cms := s.CMS()
	if lsp, ok := cms.ResolvePeerLSP(p, s); ok {
		if addrs := cms.PortAddresses(lsp); len(addrs) > 0 {
			return addrs
		}
	}
	if s != nil && p.Type == "chassisredirect" {
		if peer, ok := s.PortByName[PeerName(p.LogicalPort)]; ok {
			if addrs := cms.PortAddresses(peer); len(addrs) > 0 {
				return addrs
			}
		}
	}
	return cms.PortAddresses(p)
}

// RouterPortNetwork resolves the network label of a router port via its owning
// or peer logical switch, falling back to s.CMS().PortNetworkFallback (checking
// the chassisredirect peer first).
func (s *State) RouterPortNetwork(p *Port) string {
	if p == nil {
		return ""
	}
	cms := s.CMS()
	if s != nil {
		if dp := s.Datapaths[p.DPKey]; dp != nil && dp.Type == "logical-switch" {
			return cms.DatapathDisplayName(dp)
		}
		if lsp, ok := cms.ResolvePeerLSP(p, s); ok {
			if dp := s.Datapaths[lsp.DPKey]; dp != nil && dp.Type == "logical-switch" {
				return cms.DatapathDisplayName(dp)
			}
		}
		if p.Type == "chassisredirect" {
			if peer, ok := s.PortByName[PeerName(p.LogicalPort)]; ok {
				if netName := cms.PortNetworkFallback(peer); netName != "" {
					return netName
				}
			}
		}
	}
	return cms.PortNetworkFallback(p)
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

// PortsDebug exposes port index contents for debugging tools.
func (s *State) PortsDebug() map[string]*Port {
	out := map[string]*Port{}
	for k, p := range s.PortByKey {
		out[fmt.Sprintf("dp=%d key=%d name=%s type=%q", k.DPKey, k.PortKey, p.LogicalPort, p.Type)] = p
	}
	return out
}
