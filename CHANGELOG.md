# Changelog

## v0.6.0 (unreleased)

Breaking release separating CMS metadata enrichment from the OVN core behind explicit pluggable adapters (`--cms`) and unifying the Prometheus metric and label schema. See [`docs/migration-0.6.md`](docs/migration-0.6.md) for the complete `0.5.x` -> `0.6.0` upgrade guide, rename tables, and PromQL migration examples.

### Added

- **Pluggable CMS metadata adapter interface (`internal/state/cms.go`)**: introduced the `CMS` interface, `LabelSchema`, `ValidateCMS`, `AlignLabelValues`, `NewCMS(name)` factory (`"none"` | `"openstack"`), `State.CMS()`/`SetCMS()`, and `Loader.CMS`, isolating Neutron/Nova/Octavia enrichment from the native OVN core.
- **`--cms` (`ORE_CMS`) flag**: added to `ovn-port-metrics-exporter` and `cmd/loaddebug`, defaulting to `"none"`. Allowed values are `"none"` (strictly native OVN) and `"openstack"` (Neutron/Nova/Octavia); unknown values fail startup with no `"auto"` mode or cross-CMS fallback chains.
- **Native OVN addresses (`Loader.NeedPortMAC`)**: when (`--router-ports.enabled=true` or `--vm-ports.enabled=true`) and `--cms=none`, SB queries automatically include `Port_Binding.mac` (even with `--traffic.fip=false`) so `ovn_router_port_info{addresses=...}` and `ovn_vm_port_info{addresses=...}` are populated without Neutron.
- **OVSDB `ssl:` / mTLS support (`internal/ovsdbclient/tls.go`)**: added `--ovn.ssl-ca` (`ORE_OVN_SSL_CA`), `--ovn.ssl-cert` (`ORE_OVN_SSL_CERT`), and `--ovn.ssl-key` (`ORE_OVN_SSL_KEY`) to the exporter and `cmd/loaddebug`, with TLS 1.2+ enforcement, symmetric cert/key validation, startup fail-fast checks, `ssl:<host>:<port>` support for `--ovn.sb-endpoint` / `--ovn.nb-endpoint`, and automatic local OVSDB `SSL` table discovery (`ca_cert`, `certificate`, `private_key`) when explicit flags are unset.
- **Structured logging (`log/slog`)**: added `--log.format=text|json` (`ORE_LOG_FORMAT`, default `"text"`) alongside `--log.level=info|debug`, and migrated `ovsdbclient` warnings to `log/slog`.
- **`/readyz` readiness endpoint & non-blocking startup warmup**: `/readyz` returns `200 OK` (`ok\n`) when traffic sections are disabled, or when the SB monitor replica is healthy/seeded or a snapshot is loaded (`503 Service Unavailable`, `not ready\n` while cold/unseeded); reserved alongside `/healthz` against `--web.metrics-path`. `Exporter.Start()` kicks off non-blocking background warmup before serving requests.
- **In-flight scrape coalescing & `--scrape.coalesce` (`ORE_SCRAPE_COALESCE`, default `0`)**: overlapping scrapes share one in-flight `scrapeFlight` (running with a detached `ScrapeBudget` context and `recordOnce` side-effect dedup so warnings and error counters are never double-counted); optional short TTL reuse when `--scrape.coalesce > 0`; per-request `Exporter.CollectorFor(ctx)` context-aware collector; bounded concurrent HTTP scrape semaphore (`4`, returning `503 Service Unavailable` when full).
- **IPv6 FIP (`dnat_and_snat`) support**: added `ip6.dst`/`ip6.src` + `ct_dnat`/`ct_snat` parsing with strict address-family parity and RFC 5952 canonicalization (`internal/state/fip.go`, `sb.go`), exact `/128` `OXM_OF_IPV6_SRC`/`OXM_OF_IPV6_DST` matchers rejecting masked prefixes and IPv4-mapped IPv6 (`internal/ofclient/client.go`), and `IPDst()`/`IPSrc()` matching (`internal/collector/fiptables_detect.go`).
- **Parsed-row caching in `sbReplica`**: caches immutable per-UUID parsed `*Datapath`/`*Port`/chassis/encap/LF records during `applyCond` so `Snapshot()` only links and indexes pre-parsed records, shallow-copying `*Port` on out-of-order `DPKey` resolution or `tunnel_key` changes.
- **Enhanced dashboard & recording-rules parity test (`internal/collector/dashboard_parity_test.go`)**: added PromQL selector/grouping/join label checks (including `label_replace`/`label_join`) and strict structural YAML validation of `recording-rules/ovn-port-metrics.rules.yaml`.
- **Migration guide**: added [`docs/migration-0.6.md`](docs/migration-0.6.md) covering flag defaults, metric/label renames, CMS label scoping, and before/after PromQL and alerting rules.

### Changed

- **Slimmed `CMS` interface**: replaced per-adapter router-port traversal with `PortNetworkFallback` and `Labels() LabelSchema`, hoisting shared `RouterPortAddresses` / `RouterPortNetwork` traversal into `State` (`internal/state/model.go`).
- **Decomposed package layouts**: split monolithic files into `internal/state/{model,sb,ovs,loader,cms,fip,replica}.go` and `internal/collector/{exporter,scrape,emit_traffic,emit_bridge,netdev,fip_detector,warn,fiptables_detect,tableinfo}.go`.

- **BREAKING (`--cms` default):** `--cms` defaults to `"none"`, which disables OpenStack heuristics (`neutron:*`, `lrp-<uuid>`, `external_ids:name2`, `octavia*`, `compute:*`) and omits CMS-scoped labels from metric label sets. OpenStack deployments must set `--cms=openstack` (or `ORE_CMS=openstack`).
- **BREAKING (`--traffic.chassis-rollup` default):** flipped `--traffic.chassis-rollup` (`ORE_TRAFFIC_CHASSIS_ROLLUP`) default from `true` to `false` (opt-in in favor of `recording-rules/ovn-port-metrics.rules.yaml`); gates `ovn_router_traffic_*` and `ovn_network_traffic_*`.
- **BREAKING (inventory split):** split `ovn_port_info` into `ovn_router_port_info{chassis,router,port,network,addresses[,ext_gw]}` and `ovn_vm_port_info{chassis,port,network,addresses[,project_id,device_id,fip]}`; CMS-scoped labels are emitted only under `--cms=openstack`.
- **BREAKING (rollup split):** split `ovn_traffic_{packets,bytes}_total` into `ovn_router_traffic_{packets,bytes}_total{chassis,router,direction}` (gated by `--traffic.chassis-rollup`) and `ovn_chassis_vm_traffic_{packets,bytes}_total{chassis,direction}` (emitted whenever `--vm-ports.enabled=true`, dropping constant `router=""`).
- **BREAKING (FIP schema):** renamed `ovn_fip_router_traffic_{packets,bytes}_total` -> `ovn_fip_traffic_{packets,bytes}_total{chassis,router,fip,direction[,project_id]}` and renamed `project` -> `project_id` on `ovn_fip_traffic_*` and `ovn_fip_info`; CMS-scoped labels (`project_id`, `port_name`, `entry_kind`, `device_id`) are omitted under `--cms=none`.
- **BREAKING (bridge port counters):** renamed `ovn_interface_{receive,transmit}_{packets,bytes,dropped,errors}_total` -> `ovn_bridge_port_{receive,transmit}_{packets,bytes,dropped,errors}_total` to disambiguate OpenFlow `OFPST_PORT` stats from OVSDB `ovn_ovs_interface_*`. Updated `ovn:chassis_drops:rate5m` in `recording-rules/ovn-port-metrics.rules.yaml`.
- **BREAKING (self-metrics):**
  - `ovn_port_metrics_flows` -> `ovn_port_metrics_dumped_flows`
  - `ovn_port_metrics_cache_{hits,misses}_total{cache="sb"}` -> `ovn_port_metrics_sb_cache_{hits,misses}_total{chassis}`
  - `ovn_port_metrics_up` and `ovn_port_metrics_series_emitted`: renamed label `kind` -> `section` and values `"fip-router"` -> `"fip"`, `"interface"` -> `"bridge_port"`.
- **Dashboards & rules:** migrated `dashboards/ovn-port-metrics.json`, `dashboards/ovn-port-metrics-rules.json`, `dashboards/ovn-port-metrics-fip.json`, and `recording-rules/ovn-port-metrics.rules.yaml` to the `v0.6.0` metric and label schema.

### Removed

- **Global `ovsdbclient.Shared` singleton**: replaced by `Loader`-owned persistent OVSDB clients closed in `Loader.Close()`.
- **Legacy `PushScrapeContext` queue shim**: replaced by the per-request context-aware collector (`Exporter.CollectorFor(r.Context())`).

## v0.5.2 (2026-12-18)

Initial public release of `ovn-port-metrics-exporter` (`v0.5.2`), tested against OVN 24.03 / 26.03 and OVS 3.x (including OpenFlow 1.3 hello negotiation against switches advertising OF 1.4/1.5 `0x05`/`0x06` and `OFPHET_VERSIONBITMAP` bit 4).

### Highlights

- **Per-port OVN traffic & inventory metrics (`ovn_port_traffic_*`, `ovn_port_info`):**
  - Collects logical router port (LRP, `--router-ports.enabled=true`) and VM VIF port (`--vm-ports.enabled=false`) counters directly via OpenFlow 1.3 (`br-int`, `OFTABLE_LOG_TO_PHY=65` / `OFTABLE_PHY_TO_LOG=0`) and enriches them from OVN Southbound + local OVS DB (`SB-only` by default via `neutron` `external_ids` and `neutron:cidrs`, with optional `--ovn.nb-endpoint`).
  - Emits redundant chassis-local `ovn_port_info{kind="router"}` across every node for self-contained joins (aggregate router info series with `max`/`count`, never `sum`), and aligns router `network` labels with peer logical-switch `DisplayName`.
- **Distributed per-FIP traffic accounting (`--traffic.fip`):**
  - `ovn_fip_router_traffic_{packets,bytes}_total{chassis,project,router,fip,direction}` counts router-pipeline traffic in `lr_in_unsnat` (`ingress`, `ip4.dst == <FIP>`) and `lr_out_undnat` (`egress`, `ip4.src == <internal IP>`) regardless of binding location; fleet total is `sum by (fip)`.
  - `ovn_fip_info{...}` exposes bound entry points (`entry_kind`: `lb` / `vm` / empty), degrading cleanly to empty OpenStack labels on vanilla OVN.
  - Automatic FIP OpenFlow table detection (`--of.table.fip-dnat=0`, `--of.table.fip-snat=0`) via a streaming `OFPTT_ALL` dump on an isolated session (OVN 24.03: `13`/`46`; OVN 26.03: `13`/`49`), re-probing with exponential backoff (`1m`–`15m`) if flows disappear for 3 consecutive healthy scrapes.
- **Conditional OVN SB monitor, server-side filtering & double-hit elimination:**
  - Persistent `monitor_cond_since` (`update3`) replica (`--cache.sb-monitor=true`, default) with `last_txn_id` delta resume and automatic `monitor_cond` fallback on older servers, unlocked `Snapshot()` reads, and two-phase `apply()`. `NoV1Fallback` disables falling back to RFC 7047 v1 `monitor` whenever server-side `where` filtering is active (`--traffic.fip` or VIF omission), preventing legacy v1 servers from streaming the unfiltered `Logical_Flow` table.
  - **Server-side `Logical_Flow` filtering:** restricts `monitor_cond_since` (one `Logical_Flow` request with OR-ed `external_ids includes ["map", [["stage-name", "lr_in_dnat"]]]` / `"lr_out_snat"` clauses) and `select` queries (`lf_dnat`, `lf_snat`, adding non-empty `logical_datapath`) to only the two FIP NAT stages and requests only `match`, `actions`, and `logical_datapath` — enabling shared `ovsdb_monitor` caching across the fleet on `sb-relay`.
  - **`Logical_Flow` row-count smoke-check:** exposes pre-filter `Logical_Flow` and resolved `fip` counts via `ovn_port_metrics_sb_objects{type="logical_flow"|"fip"}` (and `lf_rows` in `cmd/loaddebug`), and logs a once-per-episode `[warn]` when 0 raw `Logical_Flow` rows arrive while logical routers exist (flagging AND-semantics `where` evaluation or missing `external_ids:stage-name`).
  - **Server-side `Port_Binding` filtering:** omits `mac` when `--traffic.fip=false`, and filters out VM VIF rows (`type != ""`) when `--vm-ports.enabled=false`, `--traffic.fip=false`, and `--of.port-stats.enabled=false` are all off.
  - **Monitor-only mode (`--cache.sb-select-fallback=false`, env `ORE_CACHE_SB_SELECT_FALLBACK`, default `false`):** eliminates startup and reconnect `select` double-hits by seeding the replica directly (`WaitSeeded`), serving stale snapshots during reconnects (`ovn_port_metrics_sb_age_seconds`), failing over across HA endpoints inside `sbReplica`, and preserving full-jitter triangular-ladder resubscribe backoff (`1, 3, 6, 10, 15, 21, 28, 30m` cap).
- **Rollups, bridge stats, OVS internal & netdev counters:**
  - Per-chassis `ovn_network_traffic_*` and `ovn_traffic_{packets,bytes}_total{kind="router"}` rollups computed in one flow pass and gated by `--traffic.chassis-rollup=true`.
  - `OFPST_AGGREGATE` (`ovn_bridge_flows`, `ovn_bridge_flow_*`), `OFPST_TABLE` (`ovn_bridge_table_*`, `ovn_bridge_table_info`), `OFPST_PORT` (`ovn_interface_*`), OVSDB `Interface.statistics` (`ovn_ovs_interface_*`), and sysfs `genev_sys_*` drop counters (`ovn_netdev_*`) with `UINT64_MAX` normalization.
- **Scrape safety, packaging, rules & dashboards:**
  - Parallel OpenFlow dumps over a multiplexed `Session`, single-flight scrape guard bounded by `--scrape.budget=45s`, sticky-random HA endpoint selection (`--ovn.sb-endpoint-order=random`), and 512 MiB OVSDB frame decode cap.
  - `/healthz`, strict `--web.metrics-path`, `--version`, multi-arch `scratch` `Dockerfile`, `cmd/loaddebug`, recording rules ([`recording-rules/ovn-port-metrics.rules.yaml`](recording-rules/ovn-port-metrics.rules.yaml)), and Grafana dashboards ([`dashboards/ovn-port-metrics.json`](dashboards/ovn-port-metrics.json), [`dashboards/ovn-port-metrics-rules.json`](dashboards/ovn-port-metrics-rules.json), [`dashboards/ovn-port-metrics-fip.json`](dashboards/ovn-port-metrics-fip.json)).
