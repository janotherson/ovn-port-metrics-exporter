// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
	"fmt"
	"path/filepath"

	"github.com/janotherson/ovn-port-metrics-exporter/internal/ovsdbclient"
)

func ovsTables() map[string]map[string]any {
	return map[string]map[string]any{
		"vswitch": {"op": "select", "where": []any{}, "table": "Open_vSwitch", "columns": []string{
			"external_ids"}},
		"ssl": {"op": "select", "where": []any{}, "table": "SSL", "columns": []string{
			"ca_cert", "certificate", "private_key"}},
		"interfaces": {"op": "select", "where": []any{}, "table": "Interface", "columns": []string{
			"_uuid", "name", "ofport", "type", "external_ids", "options", "statistics"}},
		"Port_Binding": {"op": "select", "where": []any{}, "table": "Port", "columns": []string{
			"_uuid", "interfaces"}},
		"bridges": {"op": "select", "where": []any{}, "table": "Bridge", "columns": []string{
			"name", "ports"}},
	}
}

func (s *State) applyOVSResult(ores map[string][]ovsdbclient.Row, bridge string) {
	chassisID := ""
	ovnRemote := ""
	sslCA := ""
	sslCert := ""
	sslKey := ""
	ifByOfPort := map[int64]string{}
	ifNameByOfPort := map[int64]string{}
	var internal []InternalIface

	for _, r := range ores["vswitch"] {
		ext := ovsdbclient.AsStringMap(r["external_ids"])
		chassisID = ext["system-id"]
		ovnRemote = ext["ovn-remote"]
	}
	for _, r := range ores["ssl"] {
		if v := ovsdbclient.AsString(r["ca_cert"]); v != "" {
			sslCA = v
		}
		if v := ovsdbclient.AsString(r["certificate"]); v != "" {
			sslCert = v
		}
		if v := ovsdbclient.AsString(r["private_key"]); v != "" {
			sslKey = v
		}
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
			// device or physical NIC. Not scoped to the bridge: names are
			// globally unique and the internal section covers all local bridges.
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
	s.OvnSSLCA = sslCA
	s.OvnSSLCert = sslCert
	s.OvnSSLKey = sslKey
	s.IfByOfPort = ifByOfPort
	s.IfNameByOfPort = ifNameByOfPort
	s.InternalIfaces = internal
}

// LoadOVS adds chassis identity, discovered ovn-remote/SSL paths, and the
// bridge-scoped ofport -> iface-id mapping from the local OVS DB using a
// one-shot connection.
func (s *State) LoadOVS(ctx context.Context, bridge, ovsRundir string) error {
	ovsSock := filepath.Join(ovsRundir, "db.sock")
	ores, err := ovsdbclient.SelectMultiContext(ctx, "unix:"+ovsSock, "Open_vSwitch", ovsTables())
	if err != nil {
		return fmt.Errorf("ovs db: %w", err)
	}
	s.applyOVSResult(ores, bridge)
	return nil
}

// LoadOVSWithClient populates the OVS fields on s using the provided
// persistent OVSDB client.
func (s *State) LoadOVSWithClient(ctx context.Context, cli *ovsdbclient.Client, bridge string) error {
	ores, err := cli.SelectMultiContext(ctx, "Open_vSwitch", ovsTables())
	if err != nil {
		return fmt.Errorf("ovs db: %w", err)
	}
	s.applyOVSResult(ores, bridge)
	return nil
}

// LoadOVS loads the local OVS DB snapshot using a Loader-owned persistent
// client keyed by socket endpoint (closed in Loader.Close).
func (l *Loader) LoadOVS(ctx context.Context, bridge, ovsRundir string) (*State, error) {
	ovsSock := "unix:" + filepath.Join(ovsRundir, "db.sock")
	st := &State{}
	if err := st.LoadOVSWithClient(ctx, l.ovsClient(ovsSock), bridge); err != nil {
		return nil, err
	}
	return st, nil
}
