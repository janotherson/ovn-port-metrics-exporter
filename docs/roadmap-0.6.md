# v0.6.0 Roadmap & Specification

This document is the single source of truth for the `v0.6.0` breaking release:
isolating CMS metadata enrichment behind explicit pluggable adapters and
unifying the Prometheus metric/label schema.

## 1. CLI Flags & Default Changes

| Flag | Env | `v0.5.x` | `v0.6.0` | Notes |
|---|---|---|---|---|
| `--cms` | `ORE_CMS` | _(none)_ | `"none"` | Allowed values: `"none"` \| `"openstack"`. Unknown value fails startup. Also added to `cmd/loaddebug` (default `"none"`). No `"auto"` mode and no cross-CMS fallback chains. |
| `--traffic.chassis-rollup` | `ORE_TRAFFIC_CHASSIS_ROLLUP` | `true` | `false` | Opt-in in favor of `recording-rules/`. Gates `ovn_router_traffic_*` and `ovn_network_traffic_*`. |

`Loader.NeedPortMAC` is set to `(cfg.RouterPortsEnabled || cfg.VMPortsEnabled) && cfg.CMS == "none"` so
`sbTablesWithOpts` and `sbMonitorRequests` include the `"mac"` column on
`Port_Binding` whenever `fipEnabled || needPortMAC` (enabling native OVN router
and VM `addresses` without Neutron).

## 2. CMS Adapter Interface (`internal/state/cms.go`)

```go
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

func NewCMS(name string) (CMS, error) // accepts "none" and "openstack"
```

### `none` adapter (default — strictly native OVN)
- Zero references to `neutron:*`, `lrp-<uuid>`, `external_ids:name2`, `octavia*`, or `compute:*`.
- `DatapathDisplayName`: returns `dp.Name` only.
- `ResolvePeerLRP`: checks optional NB `lspRouterPort` first (when `--ovn.nb-endpoint` is set), then native `options:peer` -> `PortByName[peer]` -> logical-router datapath.
- `ResolvePeerLSP`: checks native `options:peer` (dereferencing `chassisredirect` via `PeerName` first) -> `PortByName[peer]` on a logical-switch datapath.
- `PortAddresses`: returns deduplicated `p.Addresses` (parsed from native `Port_Binding.mac` and `options:virtual-ip`).
- `RouterPortAddresses`: resolves peer LSP via `ResolvePeerLSP` and returns `PortAddresses(lsp)` (falling back to `PortAddresses(p)`).
- `RouterPortNetwork`: if `p` lives on a logical switch, returns `DatapathDisplayName(dp)`; else resolves peer LSP via `ResolvePeerLSP` and returns `DatapathDisplayName(switchDP)`; else `""`.
- `PreferVMInfoPort`: returns `0` (falls through to UUID tiebreak).
- All 4 `*Labels()` and `*Values()` methods return `nil`.

### `openstack` adapter (Neutron / Nova / Octavia)
- Evaluates OpenStack rules deterministically and **first**:
  - `DatapathDisplayName`: `dp.Name2` if non-empty, else `dp.Name`.
  - `ResolvePeerLRP`: NB `lspRouterPort` (if configured) -> `lrp-<lsp.LogicalPort>` -> `options:peer` -> `neutron:device_id` matched against LR `Datapath.Name` (returning `lrpName=""` on router-level match, preserving `0.5.x` behavior).
  - `ResolvePeerLSP`: dereferences `chassisredirect` via `PeerName`, checks `lrp-<uuid>` stripped name first, then `options:peer` -> logical-switch datapath.
  - `PortAddresses`: space-separated deduplicated `neutron:cidrs` first, else `p.Addresses`.
  - `RouterPortAddresses`: resolves switch-side peer via `ResolvePeerLSP` (preferring peer with non-empty `PortAddresses`), else `PortAddresses(p)`.
  - `RouterPortNetwork`: if `p` lives on a logical switch, returns `DatapathDisplayName(dp)`; else resolves switch-side peer via `ResolvePeerLSP` and returns `DatapathDisplayName(switchDP)`; else `p.ExternalIDs["neutron:network_name"]`.
  - `PreferVMInfoPort`: prefers port with non-empty `neutron:device_id` (returns `1` if `a` wins, `-1` if `b` wins, `0` on tie).
  - Extra CMS labels & values:
    - `RouterPortInfoLabels()` = `["ext_gw"]`, value = `strings.ToLower(p.ExternalIDs["neutron:is_ext_gw"])`
    - `VMPortInfoLabels()` = `["project_id", "device_id", "fip"]`, values = `neutron:project_id`, `neutron:device_id`, `neutron:port_fip`
    - `FIPInfoLabels()` = `["project_id", "port_name", "entry_kind", "device_id"]`, values = `neutron:project_id`, `neutron:port_name`, `entryKind(neutron:device_owner)` (`octavia*` -> `"lb"`, `compute:*` -> `"vm"`, else `""`), `neutron:device_id`
    - `FIPTrafficLabels()` = `["project_id"]`, value = `neutron:project_id` from first workload candidate (`Type == ""` or `"virtual"`) in `st.FIPPortCandidates(fip)`

## 3. State & Loader Wiring

- `State.CMS() CMS` returns `cmsNone{}` when the internal `cms` field is nil (zero-value structs never panic).
- `State.SetCMS(CMS)` sets the adapter (defaults nil to `cmsNone{}`).
- `State.Clone()` preserves `cms` via shallow struct copy.
- `State.DisplayName(dp *Datapath) string` and `State.PortAddresses(p *Port) []string` delegate to `s.CMS()`.
- `Loader.CMS CMS` and `Loader.NeedPortMAC bool` propagate to `sbReplica` and `buildSBState` / `loadSBWithOpts`.

## 4. Metric & Label Schema (`v0.6.0`)

### Renamed / Changed Metrics

| `v0.5.x` | `v0.6.0` | Labels in `v0.6.0` | Notes |
|---|---|---|---|
| `ovn_port_metrics_up{chassis, kind}` | `ovn_port_metrics_up` | `{chassis, section}` | `section`: `router`, `vm`, `fip` (`fip-router` -> `fip`). |
| `ovn_port_metrics_series_emitted{chassis, kind}` | `ovn_port_metrics_series_emitted` | `{chassis, section}` | `section`: `router`, `vm`, `fip`, `bridge_port` (`interface` -> `bridge_port`), `internal` (includes netdev), `table`. |
| `ovn_port_metrics_flows{chassis, table}` | `ovn_port_metrics_dumped_flows` | `{chassis, table}` | Disambiguates dumped flows from `ovn_bridge_table_flows`. |
| `ovn_port_metrics_cache_hits_total{chassis, cache="sb"}` | `ovn_port_metrics_sb_cache_hits_total` | `{chassis}` | Drops constant `cache="sb"` label. |
| `ovn_port_metrics_cache_misses_total{chassis, cache="sb"}` | `ovn_port_metrics_sb_cache_misses_total` | `{chassis}` | Drops constant `cache="sb"` label. |
| `ovn_port_info{kind="router", ...}` | `ovn_router_port_info` | `{chassis, router, port, network, addresses[, ext_gw]}` | Split from `ovn_port_info`; `ext_gw` only under `--cms=openstack`. |
| `ovn_port_info{kind="vm", ...}` | `ovn_vm_port_info` | `{chassis, port, network, addresses[, project_id, device_id, fip]}` | Split from `ovn_port_info`; CMS labels only under `--cms=openstack`. |
| `ovn_traffic_{packets,bytes}_total{kind="router", ...}` | `ovn_router_traffic_{packets,bytes}_total` | `{chassis, router, direction}` | Gated by `--traffic.chassis-rollup` (default `false`). |
| `ovn_traffic_{packets,bytes}_total{kind="vm", ...}` | `ovn_chassis_vm_traffic_{packets,bytes}_total` | `{chassis, direction}` | Emitted whenever `--vm-ports.enabled=true`. |
| `ovn_fip_router_traffic_{packets,bytes}_total` | `ovn_fip_traffic_{packets,bytes}_total` | `{chassis, router, fip, direction[, project_id]}` | Drops `router` infix; `project` -> `project_id` under `--cms=openstack`. |
| `ovn_fip_info` | `ovn_fip_info` | `{chassis, router, fip, logical_ip, port[, project_id, port_name, entry_kind, device_id]}` | `project` -> `project_id`; CMS labels only under `--cms=openstack`. |
| `ovn_interface_{receive,transmit}_{packets,bytes,dropped,errors}_total` | `ovn_bridge_port_{receive,transmit}_{packets,bytes,dropped,errors}_total` | `{chassis, interface, port, network}` | Distinguishes OpenFlow `OFPST_PORT` from OVSDB `ovn_ovs_interface_*`. |

### Unchanged Metrics
- `ovn_port_traffic_{packets,bytes}_total{kind, chassis, router, port, network, direction}`
- `ovn_network_traffic_{packets,bytes}_total{kind, chassis, network, direction}` (gated by `--traffic.chassis-rollup`, default now `false`)
- `ovn_bridge_flow_{packets,bytes}_total{chassis}`, `ovn_bridge_flows{chassis}`
- `ovn_bridge_table_{flows,lookups_total,matched_total}{chassis, table}`, `ovn_bridge_table_info{chassis, table, name}`
- `ovn_ovs_interface_{receive,transmit}_{packets,bytes,dropped,errors}_total{chassis, interface, type, remote}`
- `ovn_netdev_{receive,transmit}_{dropped,errors}_total{chassis, interface}`
- `ovn_port_metrics_{scrape_duration_seconds,last_scrape_timestamp_seconds,phase_duration_seconds,sb_objects,sb_age_seconds,sb_replica_up,sb_endpoint_info,scrape_errors_total}`

### Recording Rules
- `ovn:chassis_drops:rate5m` in `recording-rules/ovn-port-metrics.rules.yaml` switches from `ovn_interface_{receive,transmit}_dropped_total` to `ovn_bridge_port_{receive,transmit}_dropped_total`.

## 5. Planned Commit Sequence (`feat/v0.6.0`)

1. `docs: add v0.6.0 implementation plan and metric schema`
2. `feat(cms,config,state): add pluggable CMS adapter interface with none and openstack profiles`
3. `refactor(dashboards,rules): migrate dashboards and recording rules to 0.6.0 metrics`
4. `docs: add 0.6.0 migration guide and update architecture, README, and CHANGELOG`
5. `feat(collector)!: unify metric names, CMS-scoped labels, and dashboard parity check`
