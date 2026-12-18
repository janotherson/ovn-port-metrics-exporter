# Security Policy

## Supported Versions

Security fixes are maintained for the active release branches:

| Branch / Release Line | Supported |
|---|---|
| `0.5.x` (`main`) | Yes |
| `< 0.5` | No |

## Reporting a Vulnerability

Please report security vulnerabilities privately through
[GitHub Security Advisories](https://github.com/janotherson/ovn-port-metrics-exporter/security/advisories/new)
rather than opening a public issue or pull request.

Include as much detail as possible to reproduce the issue (affected version,
deployment topology, configuration flags, and proof-of-concept steps).

## Operational Security Notes

- The HTTP server exposes OVN/OpenStack inventory labels (`fip`, `addresses`,
  `project_id`, `device_id`) and per-port traffic counters without built-in
  authentication. Bind `--web.listen-address` to an internal management
  interface or restrict access at the host firewall / network policy layer.
- Grant container instances access to `/run/openvswitch` (`db.sock` and
  `<bridge>.mgmt`) using `--read-only`, `--cap-drop=ALL`, and the host
  socket supplementary group (`--group-add`) where possible.
