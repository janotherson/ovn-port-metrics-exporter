# v0.6.0 Roadmap & Specification

This document is the single source of truth for the `v0.6.0` breaking release:
isolating CMS metadata enrichment behind explicit pluggable adapters and
unifying the Prometheus metric/label schema.

## 1. CLI Flags & Default Changes

| Flag | Env | `v0.5.x` | `v0.6.0` | Notes |
|---|---|---|---|---|
| `--cms` | `ORE_CMS` | _(none)_ | `"none"` | Allowed values: `"none"` \| `"openstack"`. Unknown value fails startup. Also added to `cmd/loaddebug` (default `"none"`). No `"auto"` mode and no cross-CMS fallback chains. |
| `--traffic.chassis-rollup` | `ORE_TRAFFIC_CHASSIS_ROLLUP` | `true` | `false` | Opt-in in favor of `recording-rules/`. Gates `ovn_router_traffic_*` and `ovn_network_traffic_*`. |
| `--ovn.ssl-ca` | `ORE_OVN_SSL_CA` | _(none)_ | `""` | CA certificate PEM path for OVSDB `ssl:` endpoints (empty = system roots). Also in `cmd/loaddebug`. |
| `--ovn.ssl-cert` | `ORE_OVN_SSL_CERT` | _(none)_ | `""` | Client certificate PEM path for OVSDB `ssl:` mTLS endpoints (must be set with `--ovn.ssl-key`). Also in `cmd/loaddebug`. |
| `--ovn.ssl-key` | `ORE_OVN_SSL_KEY` | _(none)_ | `""` | Client private key PEM path for OVSDB `ssl:` mTLS endpoints (must be set with `--ovn.ssl-cert`). Also in `cmd/loaddebug`. |
| `--log.format` | `ORE_LOG_FORMAT` | _(none)_ | `"text"` | Structured `log/slog` output format: `"text"` or `"json"`. Pairs with `--log.level` (`"info"` \| `"debug"`). |
| `--scrape.coalesce` | `ORE_SCRAPE_COALESCE` | _(none)_ | `0` | Optional TTL for reusing a completed scrape result across rapid/concurrent scrapes; `0` disables TTL reuse (in-flight sharing is always active). |

`--ovn.sb-endpoint` and `--ovn.nb-endpoint` (plus `cmd/loaddebug`) accept
`ssl:<host>:<port>` alongside `unix:<path>` and `tcp:<host>:<port>`. `/readyz`
is added and reserved alongside `/healthz` against `--web.metrics-path`.

`Loader.NeedPortMAC` is set to `(cfg.RouterPortsEnabled || cfg.VMPortsEnabled) && cfg.CMS == "none"` so
`sbTablesWithOpts` and `sbMonitorRequests` include the `"mac"` column on
`Port_Binding` whenever `fipEnabled || needPortMAC` (enabling native OVN router
and VM `addresses` without Neutron).

## 2. CMS Adapter Interface (`internal/state/cms.go`)

```go
type LabelSchema struct {
	RouterPortInfo []string
	VMPortInfo     []string
	FIPInfo        []string
	FIPTraffic     []string
}

type CMS interface {
	Name() string
	DatapathDisplayName(dp *Datapath) string
	ResolvePeerLRP(lsp *Port, st *State) (lrpName string, routerDP *Datapath, ok bool)
	ResolvePeerLSP(lrp *Port, st *State) (*Port, bool)
	PortAddresses(p *Port) []string
	PortNetworkFallback(p *Port) string
	PreferVMInfoPort(a, b *Port) int

	Labels() LabelSchema
	RouterPortInfoValues(p *Port) []string
	VMPortInfoValues(p *Port) []string
	FIPInfoValues(p *Port) []string
	FIPTrafficValues(st *State, fip FIP) []string
}

func ValidateCMS(c CMS) error
func AlignLabelValues(vals []string, want int) []string
func NewCMS(name string) (CMS, error) // accepts "none" and "openstack"; runs ValidateCMS
```

Shared router-port traversal (`State.RouterPortAddresses(p *Port)` and
`State.RouterPortNetwork(p *Port)`) is hoisted into `internal/state/model.go`;
adapters supply only `PortAddresses` and `PortNetworkFallback`.

### `none` adapter (default — strictly native OVN)
- Zero references to `neutron:*`, `lrp-<uuid>`, `external_ids:name2`, `octavia*`, or `compute:*`.
- `DatapathDisplayName`: returns `dp.Name` only.
- `ResolvePeerLRP`: checks optional NB `lspRouterPort` first (when `--ovn.nb-endpoint` is set), then native `options:peer` -> `PortByName[peer]` -> logical-router datapath.
- `ResolvePeerLSP`: checks native `options:peer` (dereferencing `chassisredirect` via `PeerName` first) -> `PortByName[peer]` on a logical-switch datapath.
- `PortAddresses`: returns deduplicated `p.Addresses` (parsed from native `Port_Binding.mac` and `options:virtual-ip`).
- `PortNetworkFallback`: returns `""`.
- `PreferVMInfoPort`: returns `0` (falls through to UUID tiebreak).
- `Labels()` returns `LabelSchema{}` and all 4 `*Values()` methods return `nil`.

### `openstack` adapter (Neutron / Nova / Octavia)
- Evaluates OpenStack rules deterministically and **first**:
  - `DatapathDisplayName`: `dp.Name2` if non-empty, else `dp.Name`.
  - `ResolvePeerLRP`: NB `lspRouterPort` (if configured) -> `lrp-<lsp.LogicalPort>` -> `options:peer` -> `neutron:device_id` matched against LR `Datapath.Name` (returning `lrpName=""` on router-level match, preserving `0.5.x` behavior).
  - `ResolvePeerLSP`: dereferences `chassisredirect` via `PeerName`, checks `lrp-<uuid>` stripped name first, then `options:peer` -> logical-switch datapath.
  - `PortAddresses`: space-separated deduplicated `neutron:cidrs` first, else `p.Addresses`.
  - `PortNetworkFallback`: returns `p.ExternalIDs["neutron:network_name"]`.
  - `PreferVMInfoPort`: prefers port with non-empty `neutron:device_id` (returns `1` if `a` wins, `-1` if `b` wins, `0` on tie).
  - Extra CMS labels (`Labels()`) & values:
    - `RouterPortInfo`: `["ext_gw"]`, value = `strings.ToLower(p.ExternalIDs["neutron:is_ext_gw"])`
    - `VMPortInfo`: `["project_id", "device_id", "fip"]`, values = `neutron:project_id`, `neutron:device_id`, `neutron:port_fip`
    - `FIPInfo`: `["project_id", "port_name", "entry_kind", "device_id"]`, values = `neutron:project_id`, `neutron:port_name`, `entryKind(neutron:device_owner)` (`octavia*` -> `"lb"`, `compute:*` -> `"vm"`, else `""`), `neutron:device_id`
    - `FIPTraffic`: `["project_id"]`, value = `neutron:project_id` from first workload candidate (`Type == ""` or `"virtual"`) in `st.FIPPortCandidates(fip)`

## 3. State & Loader Wiring

- `State.CMS() CMS` returns `cmsNone{}` when the internal `cms` field is nil (zero-value structs never panic).
- `State.SetCMS(CMS)` sets the adapter (defaults nil to `cmsNone{}`).
- `State.Clone()` preserves `cms` via shallow struct copy.
- `State.DisplayName(dp *Datapath) string` and `State.PortAddresses(p *Port) []string` delegate to `s.CMS()`.
- `Loader.CMS CMS` and `Loader.NeedPortMAC bool` propagate to `sbReplica` and `buildSBStateWithCMS` / `loadSBWithOpts`.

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

## 5. Additional `v0.6.0` Capabilities & Hardening (Landed)

- **OVSDB `ssl:` / mTLS**: `internal/ovsdbclient/tls.go` (`LoadTLSConfig`, TLS 1.2+ enforcement, symmetric cert/key validation), startup fail-fast validation, `ssl:` endpoints for SB/NB and `cmd/loaddebug`, and automatic local OVSDB `SSL` table discovery (`ca_cert`, `certificate`, `private_key`).
- **Structured logging (`log/slog`)**: `--log.format=text|json` (`ORE_LOG_FORMAT`, default `text`), `--log.level=info|debug`, and `ovsdbclient` warnings migrated to `log/slog`.
- **`/readyz` & non-blocking startup warmup**: `/readyz` returns `200 ok` when traffic sections are disabled or when the SB monitor replica is healthy/seeded or a snapshot is loaded (`503 not ready` while cold/unseeded); reserved alongside `/healthz`; warmed asynchronously via `Exporter.Start()`.
- **In-flight scrape coalescing & bounded concurrency**: overlapping scrapes share one `scrapeFlight` with a detached `ScrapeBudget` context and `recordOnce` side-effect dedup; optional TTL reuse via `--scrape.coalesce`; per-request `Exporter.CollectorFor(ctx)` replacing `PushScrapeContext`; HTTP semaphore capped at `4` (`503` when full).
- **IPv6 FIP (`dnat_and_snat`) support**: `ip6.dst`/`ip6.src` + `ct_dnat`/`ct_snat` parsing with strict family matching and RFC 5952 canonicalization (`internal/state/fip.go`, `sb.go`), exact `/128` `OXM_OF_IPV6_SRC`/`OXM_OF_IPV6_DST` matching rejecting masked prefixes and IPv4-mapped IPv6 (`internal/ofclient/client.go`), and `IPDst()`/`IPSrc()` matching (`internal/collector/fiptables_detect.go`).
- **Architectural cleanup & reliability**:
  - Slimmed `CMS` interface with `PortNetworkFallback`, `Labels() LabelSchema`, `ValidateCMS`, `AlignLabelValues`, and router-port traversal hoisted into `State`.
  - Parsed-row caching in `sbReplica` (immutable per-UUID records, shallow-copy `*Port` on out-of-order `DPKey` resolution).
  - Removal of global `ovsdbclient.Shared` singleton (`Loader`-owned persistent OVS clients closed in `Loader.Close()`).
  - Decomposed file layouts: `internal/state/{model,sb,ovs,loader,cms,fip,replica}.go` and `internal/collector/{exporter,scrape,emit_traffic,emit_bridge,netdev,fip_detector,warn,fiptables_detect,tableinfo}.go`.
  - Enhanced `internal/collector/dashboard_parity_test.go` with PromQL selector/grouping/join label checks and strict structural YAML validation of `recording-rules/ovn-port-metrics.rules.yaml`.

## 6. Commit Sequence (`feat/v0.6.0`)

1. `docs: add v0.6.0 implementation plan and metric schema`
2. `feat(cms,config,state): add pluggable CMS adapter interface with none and openstack profiles`
3. `refactor(dashboards,rules): migrate dashboards and recording rules to 0.6.0 metrics`
4. `docs: add 0.6.0 migration guide and update architecture, README, and CHANGELOG`
5. `feat(collector)!: unify metric names, CMS-scoped labels, and dashboard parity check`
6. `fix(config,collector,docs): address v0.6.0 audit findings (NeedPortMAC, help text, sections)`
7. `feat(ovsdbclient): add ssl:/mTLS support and migrate warnings to log/slog`
8. `feat(ofclient): add OpenFlow 1.3 IPv6 src/dst OXM matchers`
9. `feat(config): add TLS/mTLS, log format, scrape coalesce flags and /readyz reservation`
10. `refactor(state): decompose state, add TLS/IPv6 FIPs, parsed-row cache, and CMS schema validation`
11. `refactor(collector,main): decompose collector, add coalescing/slog/TLS/readyz/IPv6 FIPs`
