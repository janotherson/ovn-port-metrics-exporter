// SPDX-License-Identifier: Apache-2.0

package state

import (
	"fmt"
	"strings"
)

// CMS adapts OVN Southbound metadata resolution and CMS-specific metric labels
// for a Cloud Management System profile ("none" or "openstack").
type CMS interface {
	Name() string
	DatapathDisplayName(dp *Datapath) string
	ResolvePeerLRP(lsp *Port, st *State) (lrpName string, routerDP *Datapath, ok bool)
	ResolvePeerLSP(lrp *Port, st *State) (*Port, bool)
	PortAddresses(p *Port) []string
	RouterPortAddresses(p *Port, st *State) []string
	RouterPortNetwork(p *Port, st *State) string
	PreferVMInfoPort(a, b *Port) int

	RouterPortInfoLabels() []string
	RouterPortInfoValues(p *Port) []string
	VMPortInfoLabels() []string
	VMPortInfoValues(p *Port) []string
	FIPInfoLabels() []string
	FIPInfoValues(p *Port) []string
	FIPTrafficLabels() []string
	FIPTrafficValues(st *State, fip FIP) []string
}

// NewCMS constructs a CMS adapter for the given profile ("none" or "openstack").
func NewCMS(name string) (CMS, error) {
	switch name {
	case "none":
		return cmsNone{}, nil
	case "openstack":
		return cmsOpenStack{}, nil
	default:
		return nil, fmt.Errorf("unknown CMS adapter %q: must be \"none\" or \"openstack\"", name)
	}
}

func dedupStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func resolveRouterPortByName(st *State, name string) (string, *Datapath, bool) {
	if st == nil || name == "" {
		return "", nil, false
	}
	pb := st.PortByName[name]
	if pb == nil {
		return "", nil, false
	}
	dp := st.Datapaths[pb.DPKey]
	if dp == nil || dp.Type != "logical-router" {
		return "", nil, false
	}
	return pb.LogicalPort, dp, true
}

func resolveSwitchPortByName(st *State, name string) (*Port, bool) {
	if st == nil || name == "" {
		return nil, false
	}
	pb := st.PortByName[name]
	if pb == nil {
		return nil, false
	}
	dp := st.Datapaths[pb.DPKey]
	if dp == nil || dp.Type != "logical-switch" {
		return nil, false
	}
	return pb, true
}

func derefChassisRedirect(p *Port, st *State) *Port {
	if p != nil && p.Type == "chassisredirect" && st != nil {
		if peer, ok := st.PortByName[PeerName(p.LogicalPort)]; ok {
			return peer
		}
	}
	return p
}

// cmsNone implements strict native OVN resolution without any CMS conventions.
type cmsNone struct{}

func (cmsNone) Name() string { return "none" }

func (cmsNone) DatapathDisplayName(dp *Datapath) string {
	if dp == nil {
		return ""
	}
	return dp.Name
}

func (cmsNone) ResolvePeerLRP(lsp *Port, st *State) (string, *Datapath, bool) {
	if lsp == nil || st == nil {
		return "", nil, false
	}
	for _, cand := range []string{st.lspRouterPort[lsp.LogicalPort], lsp.Options["peer"]} {
		if lrpName, lrDP, ok := resolveRouterPortByName(st, cand); ok {
			return lrpName, lrDP, true
		}
	}
	return "", nil, false
}

func (cmsNone) ResolvePeerLSP(lrp *Port, st *State) (*Port, bool) {
	if lrp == nil || st == nil {
		return nil, false
	}
	p := derefChassisRedirect(lrp, st)
	return resolveSwitchPortByName(st, p.Options["peer"])
}

func (cmsNone) PortAddresses(p *Port) []string {
	if p == nil {
		return nil
	}
	return dedupStrings(p.Addresses)
}

func (c cmsNone) RouterPortAddresses(p *Port, st *State) []string {
	if p == nil {
		return nil
	}
	if lsp, ok := c.ResolvePeerLSP(p, st); ok {
		if addrs := c.PortAddresses(lsp); len(addrs) > 0 {
			return addrs
		}
	}
	if p.Type == "chassisredirect" && st != nil {
		if peer, ok := st.PortByName[PeerName(p.LogicalPort)]; ok {
			if addrs := c.PortAddresses(peer); len(addrs) > 0 {
				return addrs
			}
		}
	}
	return c.PortAddresses(p)
}

func (c cmsNone) RouterPortNetwork(p *Port, st *State) string {
	if p == nil || st == nil {
		return ""
	}
	if dp := st.Datapaths[p.DPKey]; dp != nil && dp.Type == "logical-switch" {
		return c.DatapathDisplayName(dp)
	}
	if lsp, ok := c.ResolvePeerLSP(p, st); ok {
		if dp := st.Datapaths[lsp.DPKey]; dp != nil && dp.Type == "logical-switch" {
			return c.DatapathDisplayName(dp)
		}
	}
	return ""
}

func (cmsNone) PreferVMInfoPort(_, _ *Port) int { return 0 }

func (cmsNone) RouterPortInfoLabels() []string        { return nil }
func (cmsNone) RouterPortInfoValues(*Port) []string   { return nil }
func (cmsNone) VMPortInfoLabels() []string            { return nil }
func (cmsNone) VMPortInfoValues(*Port) []string       { return nil }
func (cmsNone) FIPInfoLabels() []string               { return nil }
func (cmsNone) FIPInfoValues(*Port) []string          { return nil }
func (cmsNone) FIPTrafficLabels() []string            { return nil }
func (cmsNone) FIPTrafficValues(*State, FIP) []string { return nil }

// cmsOpenStack implements Neutron / Nova / Octavia metadata enrichment.
type cmsOpenStack struct{}

func (cmsOpenStack) Name() string { return "openstack" }

func (cmsOpenStack) DatapathDisplayName(dp *Datapath) string {
	if dp == nil {
		return ""
	}
	if dp.Name2 != "" {
		return dp.Name2
	}
	return dp.Name
}

func (cmsOpenStack) ResolvePeerLRP(lsp *Port, st *State) (string, *Datapath, bool) {
	if lsp == nil || st == nil {
		return "", nil, false
	}
	for _, cand := range []string{
		st.lspRouterPort[lsp.LogicalPort],
		"lrp-" + lsp.LogicalPort,
		lsp.Options["peer"],
	} {
		if lrpName, lrDP, ok := resolveRouterPortByName(st, cand); ok {
			return lrpName, lrDP, true
		}
	}
	if devID := lsp.ExternalIDs["neutron:device_id"]; devID != "" {
		var best *Datapath
		for _, cdp := range st.Datapaths {
			if cdp.Type == "logical-router" && cdp.Name == devID {
				if best == nil || cdp.TunnelKey < best.TunnelKey {
					best = cdp
				}
			}
		}
		if best != nil {
			return "", best, true
		}
	}
	return "", nil, false
}

func (cmsOpenStack) ResolvePeerLSP(lrp *Port, st *State) (*Port, bool) {
	if lrp == nil || st == nil {
		return nil, false
	}
	p := derefChassisRedirect(lrp, st)
	for _, cand := range []string{
		strings.TrimPrefix(p.LogicalPort, "lrp-"),
		p.Options["peer"],
	} {
		if cand == "" || cand == p.LogicalPort {
			continue
		}
		if q, ok := resolveSwitchPortByName(st, cand); ok {
			return q, true
		}
	}
	return nil, false
}

func (cmsOpenStack) PortAddresses(p *Port) []string {
	if p == nil {
		return nil
	}
	if raw := p.ExternalIDs["neutron:cidrs"]; raw != "" {
		if addrs := dedupStrings(strings.Fields(raw)); len(addrs) > 0 {
			return addrs
		}
	}
	return dedupStrings(p.Addresses)
}

func (c cmsOpenStack) RouterPortAddresses(p *Port, st *State) []string {
	if p == nil {
		return nil
	}
	if lsp, ok := c.ResolvePeerLSP(p, st); ok {
		if addrs := c.PortAddresses(lsp); len(addrs) > 0 {
			return addrs
		}
	}
	if p.Type == "chassisredirect" && st != nil {
		if peer, ok := st.PortByName[PeerName(p.LogicalPort)]; ok {
			if addrs := c.PortAddresses(peer); len(addrs) > 0 {
				return addrs
			}
		}
	}
	return c.PortAddresses(p)
}

func (c cmsOpenStack) RouterPortNetwork(p *Port, st *State) string {
	if p == nil {
		return ""
	}
	if st != nil {
		if dp := st.Datapaths[p.DPKey]; dp != nil && dp.Type == "logical-switch" {
			return c.DatapathDisplayName(dp)
		}
		if lsp, ok := c.ResolvePeerLSP(p, st); ok {
			if dp := st.Datapaths[lsp.DPKey]; dp != nil && dp.Type == "logical-switch" {
				return c.DatapathDisplayName(dp)
			}
		}
		if p.Type == "chassisredirect" {
			if peer, ok := st.PortByName[PeerName(p.LogicalPort)]; ok {
				if netName := peer.ExternalIDs["neutron:network_name"]; netName != "" {
					return netName
				}
			}
		}
	}
	return p.ExternalIDs["neutron:network_name"]
}

func (cmsOpenStack) PreferVMInfoPort(a, b *Port) int {
	aHas := a != nil && a.ExternalIDs["neutron:device_id"] != ""
	bHas := b != nil && b.ExternalIDs["neutron:device_id"] != ""
	if aHas == bHas {
		return 0
	}
	if aHas {
		return 1
	}
	return -1
}

func (cmsOpenStack) RouterPortInfoLabels() []string {
	return []string{"ext_gw"}
}

func (cmsOpenStack) RouterPortInfoValues(p *Port) []string {
	if p == nil {
		return []string{""}
	}
	return []string{strings.ToLower(p.ExternalIDs["neutron:is_ext_gw"])}
}

func (cmsOpenStack) VMPortInfoLabels() []string {
	return []string{"project_id", "device_id", "fip"}
}

func (cmsOpenStack) VMPortInfoValues(p *Port) []string {
	if p == nil {
		return []string{"", "", ""}
	}
	return []string{
		p.ExternalIDs["neutron:project_id"],
		p.ExternalIDs["neutron:device_id"],
		p.ExternalIDs["neutron:port_fip"],
	}
}

func (cmsOpenStack) FIPInfoLabels() []string {
	return []string{"project_id", "port_name", "entry_kind", "device_id"}
}

func (cmsOpenStack) FIPInfoValues(p *Port) []string {
	if p == nil {
		return []string{"", "", "", ""}
	}
	return []string{
		p.ExternalIDs["neutron:project_id"],
		p.ExternalIDs["neutron:port_name"],
		entryKind(p.ExternalIDs["neutron:device_owner"]),
		p.ExternalIDs["neutron:device_id"],
	}
}

func (cmsOpenStack) FIPTrafficLabels() []string {
	return []string{"project_id"}
}

func (cmsOpenStack) FIPTrafficValues(st *State, fip FIP) []string {
	if st == nil {
		return []string{""}
	}
	for _, p := range st.FIPPortCandidates(fip) {
		if p.Type != "" && p.Type != "virtual" {
			continue
		}
		if proj := p.ExternalIDs["neutron:project_id"]; proj != "" {
			return []string{proj}
		}
	}
	return []string{""}
}

// entryKind classifies a Neutron port binding by device_owner ("lb" for Octavia
// load balancer ports, "vm" for Nova compute VIFs, "" otherwise).
func entryKind(deviceOwner string) string {
	owner := strings.ToLower(strings.TrimSpace(deviceOwner))
	switch {
	case strings.HasPrefix(owner, "octavia"):
		return "lb"
	case strings.HasPrefix(owner, "compute:"):
		return "vm"
	}
	return ""
}
