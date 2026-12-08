# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/), and this project adheres to
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.1] - 2026-12-07

### Added
- `FortiSIEMClient.cmdb_devices(organization=, include_ips=, exclude_ips=)` -> typed
  `CmdbDevice` list from the XML `cmdbDeviceInfo/devices`. A range that matches nothing
  returns `[]`.
- `FortiSIEMClient.cmdb_device(ip, organization=)` -> `CmdbDevice` or `None` when no
  device is registered at that address (`cmdbDeviceInfo/device`).
- `FortiSIEMClient.submit_event_query(xml)`, `event_query_progress(id)`,
  `wait_for_event_query(id)` and `event_query_results(id, begin=, end=)` for the XML
  `query/eventQuery` lifecycle. Results come back in the `xmltodict` shape.
- `CmdbDevice` model; `raw` keeps the whole device element.
- `FortiSIEMClient(..., transport=)` for offline tests.

### Fixed
- `AsyncFortiSIEMClient.get_incident()` sent no time range when none was given, and
  FortiSIEM rejects that (`400 code 255`). With no window it now looks across all history
  (`timeFrom` 0 through now). Pass `time_from` / `time_to` to narrow it.

## [0.2.0] - 2026-10-21

### Added
- `FortiSIEMClient.license_info()` -> typed `LicenseInfo` (serial, type, EPS/device/collector
  counts, license/support end, per-feature rows, `is_valid()` / `days_left()`), read from
  the GUI's h5 `sec/license` (the public `system/license` answers 403 even to super/admin).
- `FortiSIEMClient.health_summary()` -> typed `HealthOrg` / `HealthNode` list from
  `system/health/summary`; `HealthOrg.ok` requires every node `Normal`.

## [0.1.0] - 2026-06-25

### Added
- Initial public release.
- `AsyncFortiSIEMClient` — fully-async, typed REST client over the FortiSIEM
  incident/event surface; basic-auth and OAuth2-bearer modes; configurable
  `max_concurrency`; direct and start/progress/result event lifecycles; marquee
  `get_incident_with_events` / bulk `list_incidents_with_events`.
- `FortiSIEMClient` — sync client covering all three auth flows (basic, h5/CSRF
  session, OAuth2) plus OAuth API-token credential management.
- `MCPSession` — typed session over the FortiSIEM 8.0 MCP server (17 tools) with
  `unwrap_mcp_content` envelope decoding.
- Pydantic models for incidents, events, MCP tool I/O, and auth artifacts.
- Offline pytest suites (httpx MockTransport + captured MCP response fixtures).
