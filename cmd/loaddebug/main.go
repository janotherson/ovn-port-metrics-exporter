// SPDX-License-Identifier: Apache-2.0

// Debug tool: loads state from live endpoints and prints resolution results.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"sort"
	"time"

	"github.com/janotherson/ovn-port-metrics-exporter/internal/ovsdbclient"
	"github.com/janotherson/ovn-port-metrics-exporter/internal/state"
)

func main() {
	fs := flag.NewFlagSet("loaddebug", flag.ContinueOnError)
	nbRaw := fs.String("ovn.nb-endpoint", "", "optional OVN NB DB endpoint(s), comma-separated")
	sslCA := fs.String("ovn.ssl-ca", "", "path to PEM CA bundle for ssl: OVSDB endpoints")
	sslCert := fs.String("ovn.ssl-cert", "", "path to PEM client certificate for ssl: OVSDB endpoints")
	sslKey := fs.String("ovn.ssl-key", "", "path to PEM client private key for ssl: OVSDB endpoints")
	cmsName := fs.String("cms", "none", "CMS metadata adapter profile (none or openstack)")
	fip := fs.Bool("fip", true, "include FIP Logical_Flow / Port_Binding.mac queries")
	omitVIFs := fs.Bool("omit-vifs", false, "filter out VM VIF Port_Binding rows server-side (only when --fip=false)")
	monitor := fs.Bool("monitor", false, "test monitor_cond_since replica startup instead of one-shot select")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: loaddebug [flags] [sb-endpoint[,sb-endpoint...]]\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		os.Exit(2)
	}
	cms, err := state.NewCMS(*cmsName)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERR:", err)
		os.Exit(2)
	}
	tlsCfg, err := ovsdbclient.LoadTLSConfig(*sslCA, *sslCert, *sslKey)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERR:", err)
		os.Exit(2)
	}
	if fs.NArg() > 1 {
		fmt.Fprintln(os.Stderr, "ERR: expected at most one SB endpoint list argument")
		os.Exit(2)
	}
	sb := "unix:/run/ovn/ovnsb_db.sock"
	if fs.NArg() == 1 {
		sb = fs.Arg(0)
	}
	endpoints := state.ParseEndpoints(sb)
	if len(endpoints) == 0 {
		fmt.Fprintln(os.Stderr, "ERR: empty SB endpoint list")
		os.Exit(1)
	}
	nbEndpoints := state.ParseEndpoints(*nbRaw)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	loader := state.NewLoaderWithLogger(30*time.Second, logger)
	if tlsCfg != nil {
		loader.SetTLSConfig(tlsCfg)
	}
	loader.CMS = cms
	loader.MonitorEnabled = *monitor
	loader.SelectFallback = !*monitor
	loader.FIPEnabled = *fip
	loader.OmitVIFs = *omitVIFs && !*fip
	loader.NeedPortMAC = !*omitVIFs && cms.Name() == "none"
	defer loader.Close()
	st, err := loader.LoadSBContext(ctx, endpoints, nbEndpoints)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERR:", err)
		os.Exit(1)
	}
	fmt.Printf("dps: %d ports: %d bykey: %d lf_rows: %d fips: %d skipped: %d\n",
		len(st.Datapaths), len(st.PortByUUID), len(st.PortByKey), st.RawLFRows, len(st.FIPs), st.SkippedRows)
	if *fip && st.RawLFRows == 0 {
		for _, dp := range st.Datapaths {
			if dp.Type == "logical-router" {
				fmt.Fprintln(os.Stderr, "[warn] SB Logical_Flow returned 0 rows while logical routers exist (possible monitor_cond where AND-semantics or missing external_ids:stage-name)")
				break
			}
		}
	}
	debugPorts := st.PortsDebug()
	keys := make([]string, 0, len(debugPorts))
	for k := range debugPorts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		p := debugPorts[k]
		fmt.Printf("%s uuid=%q chassis=%q\n", k, p.UUID, p.Chassis)
	}
	dpKeys := make([]uint64, 0, len(st.Datapaths))
	for k := range st.Datapaths {
		dpKeys = append(dpKeys, k)
	}
	slices.Sort(dpKeys)
	for _, k := range dpKeys {
		dp := st.Datapaths[k]
		fmt.Printf("dp tk=%d uuid=%q type=%s name=%q name2=%s display=%q\n", dp.TunnelKey, dp.UUID, dp.Type, dp.Name, dp.Name2, st.DisplayName(dp))
	}
}
