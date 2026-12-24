# Migrating from v0.5.x to v0.6.0

`v0.6.0` is a breaking release with two primary goals:

1. **Pluggable CMS metadata adapters (`--cms`)**: isolate OpenStack/Neutron/Nova/Octavia enrichment from the native OVN core so vanilla OVN deployments run without OpenStack heuristics or empty CMS labels, while OpenStack deployments opt into deterministic OpenStack attribution via `--cms=openstack`.
2. **Unified metric & label schema**: split overloaded `ovn_port_info` and `ovn_traffic_*` families, disambiguate OpenFlow port counters from OVSDB interface counters, normalize self-metric labels (`kind` -> `section`), and fold constant labels into metric names.

---

## 1. CLI Flags & Default Changes

| Flag | Env var | `v0.5.x` | `v0.6.0` | Action / Notes |
|---|---|---|---|---|
| `--cms` | `ORE_CMS` | _(none)_ | `"none"` | Allowed values: `"none"` \| `"openstack"`. Unknown values fail startup. There is no `"auto"` mode and no cross-CMS fallback chain. **OpenStack clusters must set `--cms=openstack`.** |
| `--traffic.chassis-rollup` | `ORE_TRAFFIC_CHASSIS_ROLLUP` | `true` | `false` | Changed from opt-out to opt-in in favor of `recording-rules/ovn-port-metrics.rules.yaml`. Gates `ovn_router_traffic_*` and `ovn_network_traffic_*`. `ovn_chassis_vm_traffic_*` remains emitted whenever `--vm-ports.enabled=true`. |
| `--ovn.ssl-ca` | `ORE_OVN_SSL_CA` | _(none)_ | `""` | CA certificate PEM path for OVSDB `ssl:` endpoints (empty = system roots). Validated fail-fast at startup; TLS 1.2+ enforced. |
| `--ovn.ssl-cert` | `ORE_OVN_SSL_CERT` | _(none)_ | `""` | Client certificate PEM path for OVSDB `ssl:` mTLS endpoints (must be set together with `--ovn.ssl-key`). |
| `--ovn.ssl-key` | `ORE_OVN_SSL_KEY` | _(none)_ | `""` | Client private key PEM path for OVSDB `ssl:` mTLS endpoints (must be set together with `--ovn.ssl-cert`). |
| `--log.format` | `ORE_LOG_FORMAT` | _(none)_ | `"text"` | Structured `log/slog` output format: `"text"` or `"json"`. Pairs with `--log.level` (`"info"` \| `"debug"`). |
| `--scrape.coalesce` | `ORE_SCRAPE_COALESCE` | _(none)_ | `0` | Optional TTL for reusing a completed scrape result across rapid or concurrent scrapes (e.g. `5s`). `0` disables TTL reuse; in-flight sharing is always active. |
| `cmd/loaddebug --cms` | _(CLI flag only)_ | _(none)_ | `"none"` | Debug CLI accepts `--cms=none\|openstack` (default `"none"`). |
| `cmd/loaddebug --ovn.ssl-{ca,cert,key}` | _(CLI flags only)_ | _(none)_ | `""` | Debug CLI accepts TLS/mTLS PEM paths for `ssl:` OVSDB endpoints. |

### Operational & behavioral changes in `v0.6.0`

- **OVSDB `ssl:` / mTLS endpoints**: `--ovn.sb-endpoint` and `--ovn.nb-endpoint` (and `cmd/loaddebug`) now accept `ssl:<host>:<port>`. TLS 1.2+ is enforced, `--ovn.ssl-cert` and `--ovn.ssl-key` are validated symmetrically and fail-fast at startup, and when no explicit TLS flags are set on an `ssl:` endpoint, the exporter auto-discovers certificate paths from the local OVSDB `SSL` table (`ca_cert`, `certificate`, `private_key`).
- **Structured logging (`log/slog`)**: set `--log.format=json` (`ORE_LOG_FORMAT=json`) for JSON logs; `--log.level` accepts `info` (default) or `debug`. OVSDB client warnings now emit via `log/slog`.
- **`/readyz` readiness endpoint & startup warmup**: `/readyz` returns `200 OK` (`ok\n`) when traffic sections are disabled, or once the SB monitor replica is healthy/seeded or a snapshot is loaded (`503 Service Unavailable`, `not ready\n` while cold/unseeded). `/readyz` is now reserved alongside `/healthz` — using `--web.metrics-path=/readyz` fails startup. `Exporter.Start()` performs non-blocking background warmup before serving requests.
- **In-flight scrape coalescing & concurrency cap**: overlapping scrapes share one in-flight collection cycle (with detached `--scrape.budget` context and `recordOnce` side-effect dedup so warnings and `ovn_port_metrics_scrape_errors_total` are never double-counted). Concurrent HTTP metric requests are capped by a semaphore (`4`; excess requests receive `503 Service Unavailable`).
- **IPv6 FIP (`dnat_and_snat`) support**: `--traffic.fip` now accounts for both IPv4 and IPv6 floating IPs with strict address-family matching, RFC 5952 canonicalization, and exact `/128` OpenFlow matching (masked prefixes and IPv4-mapped IPv6 are rejected).

### Behavioral changes for `--cms=none` vs `--cms=openstack`

- **OpenStack deployments upgrading from `v0.5.x`**: add `--cms=openstack` (or `ORE_CMS=openstack`) to exporter and `cmd/loaddebug` invocations to keep `dp.Name2`, `lrp-<uuid>` join resolution, `neutron:cidrs` addresses, `neutron:network_name` fallback, `neutron:device_id` VM tie-breaking, and OpenStack labels (`ext_gw`, `project_id`, `device_id`, `fip`, `port_name`, `entry_kind`).
- **Native OVN deployments (`--cms=none`, default)**:
  - OpenStack labels are **absent** from metric descriptors (not emitted as `""`), eliminating wasted label slots on non-OpenStack clusters.
  - All `neutron:*`, `lrp-<uuid>`, `external_ids:name2`, `octavia*`, and `compute:*` heuristics are disabled; resolution uses strictly native OVN fields (`options:peer`, `Datapath_Binding.external_ids:name`, `Port_Binding.mac`, `options:virtual-ip`, or optional `--ovn.nb-endpoint`).
  - When (`--router-ports.enabled=true` or `--vm-ports.enabled=true`) and `--cms=none`, `Loader.NeedPortMAC` automatically requests `Port_Binding.mac` from OVN Southbound (even with `--traffic.fip=false`) so `ovn_router_port_info{addresses=...}` and `ovn_vm_port_info{addresses=...}` are populated natively without Neutron.

---

## 2. Metric Rename Table

All per-port (`ovn_port_traffic_*`), network rollup (`ovn_network_traffic_*`), bridge (`ovn_bridge_*`), OVSDB (`ovn_ovs_interface_*`), netdev (`ovn_netdev_*`), and remaining self-metrics (`scrape_duration_seconds`, `last_scrape_timestamp_seconds`, `phase_duration_seconds`, `sb_objects`, `sb_age_seconds`, `sb_replica_up`, `sb_endpoint_info`, `scrape_errors_total`) keep their `v0.5.x` names.

| `v0.5.x` metric | `v0.6.0` metric | Exact `v0.6.0` label set | Notes |
|---|---|---|---|
| `ovn_port_metrics_up{chassis, kind}` | `ovn_port_metrics_up` | `{chassis, section}` | `section`: `router`, `vm`, `fip` (`fip-router` -> `fip`). |
| `ovn_port_metrics_series_emitted{chassis, kind}` | `ovn_port_metrics_series_emitted` | `{chassis, section}` | `section`: `router`, `vm`, `fip`, `bridge_port` (`interface` -> `bridge_port`), `internal` (includes netdev), `table`. |
| `ovn_port_metrics_flows{chassis, table}` | `ovn_port_metrics_dumped_flows` | `{chassis, table}` | Disambiguates OpenFlow dumped flow count from `ovn_bridge_table_flows`. |
| `ovn_port_metrics_cache_hits_total{chassis, cache="sb"}` | `ovn_port_metrics_sb_cache_hits_total` | `{chassis}` | Drops constant `cache="sb"` label. |
| `ovn_port_metrics_cache_misses_total{chassis, cache="sb"}` | `ovn_port_metrics_sb_cache_misses_total` | `{chassis}` | Drops constant `cache="sb"` label. |
| `ovn_port_info{kind="router", ...}` | `ovn_router_port_info` | `{chassis, router, port, network, addresses[, ext_gw]}` | Split out of `ovn_port_info`. `ext_gw` is emitted only with `--cms=openstack`. |
| `ovn_port_info{kind="vm", ...}` | `ovn_vm_port_info` | `{chassis, port, network, addresses[, project_id, device_id, fip]}` | Split out of `ovn_port_info`. `project_id`, `device_id`, `fip` are emitted only with `--cms=openstack`. |
| `ovn_traffic_{packets,bytes}_total{kind="router", ...}` | `ovn_router_traffic_{packets,bytes}_total` | `{chassis, router, direction}` | Split out of `ovn_traffic_*`. Gated by `--traffic.chassis-rollup` (default `false`). |
| `ovn_traffic_{packets,bytes}_total{kind="vm", ...}` | `ovn_chassis_vm_traffic_{packets,bytes}_total` | `{chassis, direction}` | Split out of `ovn_traffic_*`; drops constant `router=""`. Emitted whenever `--vm-ports.enabled=true`. |
| `ovn_fip_router_traffic_{packets,bytes}_total` | `ovn_fip_traffic_{packets,bytes}_total` | `{chassis, router, fip, direction[, project_id]}` | Drops `_router_` infix; `project` -> `project_id` (emitted only with `--cms=openstack`). |
| `ovn_fip_info` | `ovn_fip_info` | `{chassis, router, fip, logical_ip, port[, project_id, port_name, entry_kind, device_id]}` | `project` -> `project_id`; CMS labels (`project_id`, `port_name`, `entry_kind`, `device_id`) emitted only with `--cms=openstack`. |
| `ovn_interface_{receive,transmit}_{packets,bytes,dropped,errors}_total` | `ovn_bridge_port_{receive,transmit}_{packets,bytes,dropped,errors}_total` | `{chassis, interface, port, network}` | Distinguishes OpenFlow `OFPST_PORT` bridge-port stats from OVSDB `ovn_ovs_interface_*`. |

### Recording rules update

In `recording-rules/ovn-port-metrics.rules.yaml`:
- `ovn:chassis_drops:rate5m` switches from `ovn_interface_{receive,transmit}_dropped_total` to `ovn_bridge_port_{receive,transmit}_dropped_total`.
- Redeploy the updated `recording-rules/ovn-port-metrics.rules.yaml` and `dashboards/*.json` alongside the `v0.6.0` exporter upgrade.

---

## 3. Label Rename & Scope Table

| Scope / Metric | `v0.5.x` label / value | `v0.6.0` label / value | Notes |
|---|---|---|---|
| `ovn_fip_info`, `ovn_fip_traffic_*` | `project` | `project_id` | Aligns FIP labels with `ovn_vm_port_info`; present only under `--cms=openstack`. |
| `ovn_port_metrics_up`, `ovn_port_metrics_series_emitted` | `kind` | `section` | Avoids collision with data-metric `kind` (`router` / `vm`). |
| `ovn_port_metrics_up`, `ovn_port_metrics_series_emitted` | `kind="fip-router"` | `section="fip"` | Matches `--traffic.fip` and `ovn_fip_traffic_*`. |
| `ovn_port_metrics_series_emitted` | `kind="interface"` | `section="bridge_port"` | Matches `ovn_bridge_port_*`. |
| `ovn_port_metrics_sb_cache_{hits,misses}_total` | `cache="sb"` | _(removed)_ | Constant label folded into the `sb_cache` metric name. |
| `ovn_chassis_vm_traffic_*` | `router=""` | _(removed)_ | Split into dedicated VM chassis family without dummy `router` label. |
| `ovn_router_port_info` | `ext_gw` (always present) | `ext_gw` only under `--cms=openstack` | Absent under `--cms=none`. |
| `ovn_vm_port_info` | `project_id, device_id, fip` (always present) | `project_id, device_id, fip` only under `--cms=openstack` | Absent under `--cms=none`. |
| `ovn_fip_info` | `project, port_name, entry_kind, device_id` (always present) | `project_id, port_name, entry_kind, device_id` only under `--cms=openstack` | Absent under `--cms=none`. |
| `ovn_fip_traffic_*` | `project` (always present) | `project_id` only under `--cms=openstack` | Absent under `--cms=none`. |

> **Note:** `kind` (`"router"` / `"vm"`) on `ovn_port_traffic_*` and `ovn_network_traffic_*` is **unchanged**.

---

## 4. Before / After PromQL & Alerting Rule Examples

### 4.1 Router & VM Chassis Rollups (`ovn_router_traffic_*`, `ovn_chassis_vm_traffic_*`)

Because `--traffic.chassis-rollup` now defaults to `false`, `ovn_router_traffic_*` and `ovn_network_traffic_*` are only emitted if you pass `--traffic.chassis-rollup=true`. Prefer the pre-aggregated recording rules (`ovn:router_traffic_bytes:rate5m`, `ovn:network_traffic_bytes:rate5m`, `ovn:chassis_traffic_bytes:rate5m`) for fleet dashboards, or enable `--traffic.chassis-rollup=true` until consumers migrate.

**Top logical routers by throughput (raw rollup with `--traffic.chassis-rollup=true`):**

```promql
# v0.5.x
topk(10, 8 * max by (router) (sum by (router, direction) (
  rate(ovn_traffic_bytes_total{kind="router"}[5m])
)))

# v0.6.0 (with --traffic.chassis-rollup=true)
topk(10, 8 * max by (router) (sum by (router, direction) (
  rate(ovn_router_traffic_bytes_total[5m])
)))

# v0.6.0 (recommended, using recording rules with --traffic.chassis-rollup=false)
topk(10, 8 * max by (router) (ovn:router_traffic_bytes:rate5m))
```

**VM traffic per chassis (always emitted when `--vm-ports.enabled=true`):**

```promql
# v0.5.x
8 * sum by (chassis, direction) (rate(ovn_traffic_bytes_total{kind="vm"}[5m]))

# v0.6.0
8 * sum by (chassis, direction) (rate(ovn_chassis_vm_traffic_bytes_total[5m]))
```

**Mixed router + VM chassis overview (splitting queries that previously matched `kind=~"router|vm"` on `ovn_traffic_bytes_total`):**

```promql
# v0.5.x
topk(5, 8 * max by (chassis) (sum by (chassis, kind, direction) (
  rate(ovn_traffic_bytes_total{kind=~"router|vm"}[5m])
)))

# v0.6.0 (with --traffic.chassis-rollup=true)
topk(5, 8 * max by (chassis) (
  sum by (chassis, direction) (rate(ovn_router_traffic_bytes_total[5m]))
  or
  sum by (chassis, direction) (rate(ovn_chassis_vm_traffic_bytes_total[5m]))
))
```

### 4.2 Port Inventory & Traffic Joins (`ovn_router_port_info`, `ovn_vm_port_info`)

**Router port metadata join (`ext_gw` requires `--cms=openstack`):**

```promql
# v0.5.x
sum by (chassis, router, port) (rate(ovn_port_traffic_bytes_total{kind="router", direction="egress"}[5m]))
  * on(chassis, port) group_left(network, addresses, ext_gw)
  topk by (chassis, port) (1, max by (chassis, port, network, addresses, ext_gw) (ovn_port_info{kind="router"}))

# v0.6.0 (--cms=openstack)
sum by (chassis, router, port) (rate(ovn_port_traffic_bytes_total{kind="router", direction="egress"}[5m]))
  * on(chassis, port) group_left(network, addresses, ext_gw)
  topk by (chassis, port) (1, max by (chassis, port, network, addresses, ext_gw) (ovn_router_port_info))

# v0.6.0 (--cms=none — omit ext_gw)
sum by (chassis, router, port) (rate(ovn_port_traffic_bytes_total{kind="router", direction="egress"}[5m]))
  * on(chassis, port) group_left(network, addresses)
  topk by (chassis, port) (1, max by (chassis, port, network, addresses) (ovn_router_port_info))
```

**VM port metadata join (`device_id`, `project_id`, `fip` require `--cms=openstack`):**

```promql
# v0.5.x
sum by (chassis, port) (rate(ovn_port_traffic_bytes_total{kind="vm", direction="egress"}[5m]))
  * on(chassis, port) group_left(addresses, device_id)
  topk by (chassis, port) (1, max by (chassis, port, addresses, device_id) (ovn_port_info{kind="vm"}))

# v0.6.0 (--cms=openstack)
sum by (chassis, port) (rate(ovn_port_traffic_bytes_total{kind="vm", direction="egress"}[5m]))
  * on(chassis, port) group_left(addresses, device_id)
  topk by (chassis, port) (1, max by (chassis, port, addresses, device_id) (ovn_vm_port_info))

# v0.6.0 (--cms=none — omit device_id)
sum by (chassis, port) (rate(ovn_port_traffic_bytes_total{kind="vm", direction="egress"}[5m]))
  * on(chassis, port) group_left(addresses)
  topk by (chassis, port) (1, max by (chassis, port, addresses) (ovn_vm_port_info))
```

### 4.3 Bridge Port Counters (`ovn_bridge_port_*`)

```promql
# v0.5.x
sum by (chassis, interface) (rate(ovn_interface_receive_dropped_total{port!=""}[5m]))
  + sum by (chassis, interface) (rate(ovn_interface_transmit_dropped_total{port!=""}[5m]))

# v0.6.0
sum by (chassis, interface) (rate(ovn_bridge_port_receive_dropped_total{port!=""}[5m]))
  + sum by (chassis, interface) (rate(ovn_bridge_port_transmit_dropped_total{port!=""}[5m]))
```

Recording rule `ovn:chassis_drops:rate5m`:

```yaml
# v0.5.x
- record: ovn:chassis_drops:rate5m
  expr: sum by (environment, bundle, chassis) (rate(ovn_interface_receive_dropped_total[5m])) + sum by (environment, bundle, chassis) (rate(ovn_interface_transmit_dropped_total[5m]))

# v0.6.0
- record: ovn:chassis_drops:rate5m
  expr: sum by (environment, bundle, chassis) (rate(ovn_bridge_port_receive_dropped_total[5m])) + sum by (environment, bundle, chassis) (rate(ovn_bridge_port_transmit_dropped_total[5m]))
```

### 4.4 Floating IP Traffic & Inventory (`ovn_fip_traffic_*`, `ovn_fip_info`)

```promql
# v0.5.x
sum by (fip, project) (8 * rate(ovn_fip_router_traffic_bytes_total{direction="egress"}[5m]))

# v0.6.0 (--cms=openstack)
sum by (fip, project_id) (8 * rate(ovn_fip_traffic_bytes_total{direction="egress"}[5m]))

# v0.6.0 (--cms=none — omit project_id)
sum by (fip) (8 * rate(ovn_fip_traffic_bytes_total{direction="egress"}[5m]))
```

FIP inventory join (`project_id`, `port_name`, `entry_kind`, `device_id` require `--cms=openstack`):

```promql
# v0.5.x
max by (router, fip, logical_ip, port, project, port_name, entry_kind, device_id) (ovn_fip_info)

# v0.6.0 (--cms=openstack)
max by (router, fip, logical_ip, port, project_id, port_name, entry_kind, device_id) (ovn_fip_info)

# v0.6.0 (--cms=none)
max by (router, fip, logical_ip, port) (ovn_fip_info)
```

### 4.5 Self-Metrics (`ovn_port_metrics_sb_cache_*`, `ovn_port_metrics_dumped_flows`, `ovn_port_metrics_up`, `ovn_port_metrics_series_emitted`)

**SB cache hit ratio:**

```promql
# v0.5.x
rate(ovn_port_metrics_cache_hits_total{cache="sb"}[5m])
  / (rate(ovn_port_metrics_cache_hits_total{cache="sb"}[5m]) + rate(ovn_port_metrics_cache_misses_total{cache="sb"}[5m]))

# v0.6.0
rate(ovn_port_metrics_sb_cache_hits_total[5m])
  / (rate(ovn_port_metrics_sb_cache_hits_total[5m]) + rate(ovn_port_metrics_sb_cache_misses_total[5m]))
```

**Dumped flows per table:**

```promql
# v0.5.x
ovn_port_metrics_flows{table="65"}

# v0.6.0
ovn_port_metrics_dumped_flows{table="65"}
```

**Alerting rules (`ovn_port_metrics_up`, `ovn_port_metrics_series_emitted`, `ovn_bridge_port_*`):**

```yaml
# v0.5.x
- alert: OvnPortMetricsSectionDown
  expr: ovn_port_metrics_up == 0
  for: 5m
  labels:
    severity: warning
  annotations:
    summary: "OVN exporter section {{ $labels.kind }} down on {{ $labels.chassis }}"

- alert: OvnFipCollectorDown
  expr: ovn_port_metrics_up{kind="fip-router"} == 0
  for: 5m

# v0.6.0
- alert: OvnPortMetricsSectionDown
  expr: ovn_port_metrics_up == 0
  for: 5m
  labels:
    severity: warning
  annotations:
    summary: "OVN exporter section {{ $labels.section }} down on {{ $labels.chassis }}"

- alert: OvnFipCollectorDown
  expr: ovn_port_metrics_up{section="fip"} == 0
  for: 5m
```

Cardinality query for emitted series:

```promql
# v0.5.x
ovn_port_metrics_series_emitted{kind=~"fip-router|interface"}

# v0.6.0
ovn_port_metrics_series_emitted{section=~"fip|bridge_port"}
```

---

## 5. Recommended Upgrade Order

1. **Before upgrading exporter pods/binaries**:
   - Decide your CMS profile: set `--cms=openstack` (or `ORE_CMS=openstack`) on OpenStack deployments, or keep the default `--cms=none` on vanilla OVN.
   - If dashboards or alerts still query `ovn_router_traffic_*` / `ovn_network_traffic_*` directly instead of `recording-rules/ovn-port-metrics.rules.yaml`, pass `--traffic.chassis-rollup=true` temporarily until consumers switch to the recording rules.
2. **Deploy updated recording rules** (`recording-rules/ovn-port-metrics.rules.yaml`, updating `ovn:chassis_drops:rate5m` to `ovn_bridge_port_*`).
3. **Roll out the `v0.6.0` exporter binary/image** across chassis.
4. **Import updated Grafana dashboards** (`dashboards/ovn-port-metrics.json`, `dashboards/ovn-port-metrics-rules.json`, `dashboards/ovn-port-metrics-fip.json`) and update any custom PromQL queries/alerts using the tables above.
5. **Disable `--traffic.chassis-rollup`** (return to the `v0.6.0` default `false`) once all fleet consumers read the recording rules.
