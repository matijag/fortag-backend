# Fortag Network Security Scanner API Reference

This document defines the communication APIs and payload schemas for the Fortag system, including the MQTT messaging interface and the Home Assistant WebSocket API.

---

## 1. MQTT API Reference

All MQTT messages use JSON payloads. Sections 1.1 and 1.2 preserve the legacy
v1 topic reference for migration context; the UUID-scoped namespace and MQTT
API v3 contract below are normative for current releases. V3 commands include
a JSON `command_id`, including `scan_now`.

### 1.1. Outbound Topics (Published by Go Scanner)

#### `fortag/scanner/state`
Publishes the full state of the network scan. This message is published with the **retain flag set to true** so that new clients receive the latest state immediately upon subscription.

*   **Trigger:** Scanner startup after database migrations and before the first
    scan; complete scan execution; or database modification (Rename,
    Acknowledge, Update Range). Startup publication waits for MQTT to confirm
    the retained message before scanning begins.
*   **JSON Schema:**
    ```json
    {
      "api_version": "integer (currently 1)",
      "scanner_version": "string (scanner build version)",
      "schema_version": "integer (SQLite schema version, currently 4)",
      "last_scan": "string (RFC3339 timestamp)",
      "duration": "string (seconds, e.g., '12.34s')",
      "scan_range": "string (active range persisted in SQLite)",
      "hosts": [
        {
          "mac": "string (hex format, upper case)",
          "ip": "string (IPv4 address)",
          "hostname": "string",
          "custom_name": "string (empty if not customized)",
          "os": "string (OS guess string)",
          "ports": [
            {
              "port": "integer",
              "protocol": "string ('tcp' or 'udp')",
              "service": "string (e.g., 'ssh')",
              "service_source": "scanner | etc_services (optional)",
              "service_confidence": "observed | high | medium | low (optional)",
              "service_ambiguous": "boolean (optional)",
              "state": "string (e.g., 'open')",
              "scripts": "string (concatenated script output)",
              "is_new": "boolean",
              "is_acknowledged": "boolean"
            }
          ],
          "is_new_host": "boolean",
          "is_acknowledged": "boolean",
          "is_randomized": "boolean",
          "is_current": "boolean (successfully identified in the latest completed scan)",
          "matched_from": "string (MAC address of bridged source, empty if not bridged)"
        }
      ]
    }
    ```

TCP ports are included in scanner state only when their latest successful scan
reports exact state `open`. When bounded UDP scanning is enabled, every port in
the fixed UDP policy is published with state `open`, `closed`, `filtered`, or
`open_or_filtered`; silence is never reported as confirmed open. Only a
transition to exact `open` creates a new unacknowledged exposure.

When the scanner has not identified a service directly, it may use the runtime
container's `/etc/services` entry as a non-authoritative port-name guess.
`high` means a well-known system port below 1024, `medium` means a registered
port, and `low` means a dynamic/private-range or ambiguous assignment. These
labels describe confidence in the conventional port assignment, not proof of
the service actually listening on the device.

#### `fortag/scanner/progress`
Publishes real-time scanning progress updates.

*   **Trigger:** Transition between scanning phases or completion of a scan attempt.
    MQTT API v2 publishes this retained at QoS 1. The `status` vocabulary stays
    fixed for compatibility; optional outcome fields are additive.
*   **JSON Schema:**
    ```json
    {
      "status": "string (scanning_hosts | scanning_ports | idle)",
      "target": "string (subnet range or IP address being scanned)",
      "outcome": "optional string (success | partial | failed; present when status is idle)",
      "error_code": "optional stable string for partial or failed outcomes",
      "message": "optional short user-facing summary",
      "detail": "optional sanitized user-facing explanation",
      "updated_at": "RFC3339 timestamp"
    }
    ```

#### `fortag/scanner/alert`
Publishes security events for new hosts or new open ports.

*   **Trigger:** Discovery of a truly new host or a new open port.
*   **JSON Schema (New Host):**
    ```json
    {
      "type": "new_host",
      "mac": "string (MAC address)",
      "ip": "string (IP address)",
      "custom_name": "string (optional user-assigned host name)"
    }
    ```
*   **JSON Schema (New Port):**
    ```json
    {
      "type": "new_port",
      "mac": "string (MAC address)",
      "port": "integer",
      "protocol": "string (e.g., 'tcp')",
      "custom_name": "string (optional user-assigned host name)"
    }
    ```

Alerts are published after scan results have been committed to SQLite. A newly
discovered host emits one `new_host` alert and one `new_port` alert for each newly
discovered open port.

---

### 1.2. Inbound Topics (Subscribed by Go Scanner)

#### `fortag/scanner/command/rename`
Instructs the scanner to assign a friendly name to a device.

*   **JSON Schema:**
    ```json
    {
      "mac": "string (MAC address)",
      "name": "string (new name)"
    }
    ```

#### `fortag/scanner/command/acknowledge`
Acknowledges a security warning for a new host or a new open port, silences alerts, and marks the item as reviewed.

*   **JSON Schema (Acknowledge Host):**
    ```json
    {
      "mac": "string (MAC address)"
    }
    ```
*   **JSON Schema (Acknowledge Port):**
    ```json
    {
      "mac": "string (MAC address)",
      "port": "integer",
      "protocol": "string (e.g., 'tcp')"
    }
    ```

#### `fortag/scanner/command/set_range`
Updates the default RFC1918 range to scan.

*   **JSON Schema:**
    ```json
    {
      "range": "string (valid RFC1918 IP or CIDR network)"
    }
    ```

MQTT API v2 also accepts an empty `range` string to remove the persisted
override and immediately return to local-interface auto-detection. The scanner
only removes the override after detection produces a valid private IPv4 target;
otherwise it rejects the command and preserves the previous range.

#### `fortag/scanner/command/scan_now`
Triggers an immediate phased network scan.

*   **Payload:** Empty / Null.

### 1.3. MQTT API v2 beta identity and topic namespace

The first beta pair, scanner `1.1.0-rc.1` and Home Assistant integration
`1.1.1b1`, implement MQTT API version `2`. A stable, generated
`scanner_uuid` becomes the canonical topic identity; a new random `instance_id`
identifies each running process. This prepares topic routing and collision
detection but does not add multi-scanner UI support. Home Assistant continues to
support one configured scanner at a time, and multi-scanner aggregation is
unscheduled. The beta components must be upgraded in lockstep; MQTT API v1
frontend/backend combinations are not supported. Existing databases remain
upgradeable through schema version `2`.

The current validation pair is scanner `1.1.0-rc.2` with integration
`1.1.1b2`. It retains MQTT API v2 and adds empty-range auto-detection plus exact
open-port state reconciliation; install the pair together.

Discovery topics:

```text
fortag/discovery/{scanner_uuid}/info
fortag/discovery/{scanner_uuid}/instances/{instance_id}
```

Operational topics:

```text
fortag/scanners/{scanner_uuid}/state
fortag/scanners/{scanner_uuid}/progress
fortag/scanners/{scanner_uuid}/availability
fortag/scanners/{scanner_uuid}/alert
fortag/scanners/{scanner_uuid}/desired/config
fortag/scanners/{scanner_uuid}/reported/config
fortag/scanners/{scanner_uuid}/command/rename_scanner
fortag/scanners/{scanner_uuid}/command/rename
fortag/scanners/{scanner_uuid}/command/acknowledge
fortag/scanners/{scanner_uuid}/command/set_range
fortag/scanners/{scanner_uuid}/command/scan_now
fortag/scanners/{scanner_uuid}/command/scan_target
fortag/scanners/{scanner_uuid}/command/scan_tcp_content
fortag/scanners/{scanner_uuid}/command/result
```

Cancellation will be a separate command from starting a scan, but its final
topic name and the final name of the start command are still open decisions.

Retention is set per published message:

| Message class | Retained | Reason |
| --- | --- | --- |
| Discovery info and instance presence | Yes | New subscribers need identity and ownership state; graceful shutdown deletes presence with a zero-length retained publication. |
| Availability and progress leases | Yes | Home Assistant must detect current, offline, or stale processes. |
| Scanner state | Yes | New subscribers need the latest database snapshot. |
| Desired and reported configuration | Yes | Configuration represents convergent state. |
| Action commands | No | A command must not execute after an unrelated reconnect. |
| Command results and alerts | No | These are correlated events, not durable desired state. |

Every command carries a required UUID `command_id`. The scanner publishes an
immediate `accepted` result followed by exactly one terminal `completed`,
`rejected`, or `failed` result on the shared
`fortag/scanners/{scanner_uuid}/command/result` topic. Results include
`command_id`, the command name, a structured `error_code` when applicable, and a
human-readable `message`. Commands and results use MQTT QoS 1. MQTT delivery acknowledgements do not prove
application processing, so this explicit result reports execution state.

A duplicate means another delivery using a `command_id` the scanner has already
seen; it does not mean two independently identified commands happen to request
the same operation. The scanner keeps a bounded in-memory cache. The same ID and
payload returns the known current or terminal result without executing again;
the same ID with a different payload is rejected with `command_id_conflict`.
Different IDs represent distinct commands. The cache holds at most 1,000 command
IDs and entries expire 24 hours after they were first received. Evicting an
entry means a later reuse of that ID is treated as a new command; the cache does
not survive a scanner restart.

Home Assistant adopts the first scanner registration when no scanner is active,
and the scanner waits for explicit approval before scanning. Home Assistant
receipt order is definitive; lower scanner UUID is the fallback when timestamps
are equal at Home Assistant's available resolution. A scanner observing an
active owner of its UUID generates and persists a replacement UUID. Home
Assistant creates one notification for each additional scanner registration or
adopted-scanner UUID change, reports that the registration was rejected, and
prunes stale instance-presence records after 24 hours.

The balanced timing profile uses a 30-second MQTT keepalive, presence and later
progress heartbeats every 15 seconds, and a 60-second stale threshold. Reconnect
uses equal-jitter exponential backoff from 1 second to a 60-second cap and resets
after two minutes of stable connectivity.

Home Assistant approval is a renewable lease. Loss of MQTT or expiry of approval
prevents a new scan from starting, but an already-running scan may finish locally.
The initial scanner name is the hostname when available, otherwise
`Fortag <short UUID>`, and user changes are persisted in `scanner_identity`.

MQTT API v2 progress keeps `status` limited to `idle`, `scanning_hosts`, and
`scanning_ports`. A completed attempt may add `outcome`, `error_code`, `message`,
and `detail`. Consumers must ignore unknown fields. `detail` is sanitized and
must not contain raw command output, credentials, broker addresses, filesystem
paths, or arbitrary network responses; technical errors remain in scanner logs.

### MQTT API v3 identity and configuration contract

MQTT API v3 is the current coordinated compatibility boundary. A v3 Home Assistant
integration approves only registrations advertising `api_version: 3`,
`config_schema: 1`, and `progress_schema: 1`. V2 and v3 components must not be
mixed. Registration also advertises a bounded `capabilities` array; consumers
must ignore unknown capability names.

Frontend `1.2.0b4` additionally requires the `home_assistant_registry`,
`udp_state_scan`, and `tcp_content_scan` capabilities and therefore pairs with
backend `1.2.0-rc.6` or newer. Backends implementing structured observations
from content jobs additionally advertise `service_enrichment`.

The retained state payload adds a selected identity and at most 16 active
observations per host:

```json
{
  "api_version": 3,
  "hosts": [{
    "mac": "00:11:22:33:44:55",
    "display_name": "Office Printer",
    "display_name_source": "mdns",
    "identity_observations": [{
      "source": "mdns",
      "kind": "friendly_name",
      "value": "Office Printer",
      "confidence": 80,
      "stability": "transient",
      "observed_address": "192.168.1.20",
      "first_seen": "2026-11-13T12:00:00Z",
      "last_seen": "2026-11-13T12:05:00Z",
      "expires_at": "2026-11-14T12:05:00Z",
      "evidence": {"service":"_ipp._tcp.local"}
    }]
  }]
}
```

Observation `source` and `kind` use the closed vocabularies in ADR 0001.
Values are UTF-8 text limited to 256 bytes; evidence is a JSON object limited
to 2,048 encoded bytes. A host payload is limited to 16 active observations,
ordered by display priority, confidence, and recency. The database may retain
up to 64 active or historical observations per host.

An HTTP(S) content job also records bounded, transient service observations
without sending another request. TLS observations use the kinds
`certificate_dns_name`, `certificate_ip_address`, `certificate_common_name`,
and `certificate_issuer`; the bounded HTTP `Server` value uses `service`.
Certificate claims are deliberately not display-name candidates. Evidence
identifies the handler, port, and source field. After each successful
inspection, observations from that endpoint which were not present in the new
response are deactivated rather than left current until their TTL expires.
Endpoint observations use an internal `tcp:<port>` scope so identical values
reported by ports 80 and 443 remain independent.

Home Assistant publishes the complete retained desired configuration to
`fortag/scanners/{scanner_uuid}/desired/config` at QoS 1:

```json
{
  "schema_version": 1,
  "scanner_uuid": "8dff77be-651f-49d0-90dd-f9dc1ed7db59",
  "revision": "4c45ca55-d61d-43e6-83c8-492bfebab2b4",
  "collectors": {"mdns": true, "ssdp": true},
  "automatic_targeted_scans": {"dhcp": false, "ipv6_ndp": false},
  "udp_scanning": false,
  "automatic_tcp_content": false,
  "updated_at": "2026-11-13T12:00:00Z"
}
```

The scanner validates the topic UUID, schema, revision UUID, exact booleans,
and payload size (maximum 16 KiB). Unknown keys are ignored and listed as
unsupported. Invalid desired payloads do not replace the last effective
configuration. It publishes retained reported configuration at QoS 1:

```json
{
  "schema_version": 1,
  "scanner_uuid": "8dff77be-651f-49d0-90dd-f9dc1ed7db59",
  "instance_id": "a36c69e4-3432-4c97-b1b4-7085e9d989df",
  "revision": "4c45ca55-d61d-43e6-83c8-492bfebab2b4",
  "effective": {"collectors":{"mdns":true,"ssdp":true},"udp_scanning":false,"automatic_tcp_content":false},
  "limits": {
    "udp_ports": [53,67,68,69,123,137,138,161,162,500,514,520,1900,4500,5353],
    "udp_rate_per_second": 100,
    "udp_timeout_ms": 750,
    "udp_payload_bytes": 1,
    "tcp_content_ports": [80,443],
    "tcp_content_max_bytes": 4096,
    "tcp_content_display_bytes": 13312,
    "tcp_content_cooldown_seconds": 300
  },
  "collector_health": {
    "mdns": {"status":"running","updated_at":"2026-11-13T12:00:00Z"},
    "ssdp": {"status":"running","updated_at":"2026-11-13T12:00:00Z"},
    "service_enrichment": {"status":"running","updated_at":"2026-11-13T12:00:00Z"}
  },
  "errors": {},
  "unsupported": [],
  "updated_at": "2026-11-13T12:00:00Z"
}
```

Collector health statuses are `disabled`, `running`, `degraded`, or
`unavailable`; absence of observations never implies that a protocol is absent.

UDP scanning is disabled by default. When enabled, routine and targeted jobs
send one neutral zero byte to the fixed reported port policy. A reply confirms
`open`; ICMP/socket errors may confirm `closed` or `filtered`; silence becomes
`open_or_filtered`. Fortag sends no protocol-specific UDP payload, performs no
service identification, and requires no Nmap knowledge or database. Progress
uses `scanning_udp` while this bounded phase is active.

TCP content collection is independently disabled by default for automatic use.
The scanner accepts `scan_tcp_content` only for TCP/80 (HTTP) or TCP/443
(HTTPS) already recorded open on the supplied host MAC and current IPv4
address. It follows no redirects, sends no credentials, has a five-second
deadline, reads and displays at most 4096 response bytes, and persists at most
13312 sanitized display bytes. For HTTPS, up to 8192 of those bytes are reserved
for bounded certificate metadata, so SAN values cannot displace the issuer or
validity fields. HTTP status and Content-Type values are sanitized and bounded
before assembly, so response headers cannot displace certificate metadata. The
result includes bounded DNS and IP
SANs, legacy Common Name, issuer, and validity dates from the certificate
returned by the default IP-based TLS handshake. These are certificate claims,
not an exhaustive list of virtual hosts accepted by the service. The command
payload contains `command_id`, `mac`,
`ip`, and `port`; its enqueue result uses the same bounded `details.job_id` and
`details.queue_position` fields as `scan_target`. Progress uses
`scanning_tcp_content`; the active job includes its `port`. A completed
endpoint enters a five-minute cooldown shared by manual and automatic
requests. Completion and bounded failure categories are published through the
ordinary progress outcome fields; the reported `service_enrichment` health is
`degraded` after a collection, persistence, reconciliation, or queueing
failure and returns to `running` after a successful inspection.

Home Assistant publishes convergent device-registry knowledge to
`fortag/scanners/{scanner_uuid}/desired/identity` at QoS 1 with retain enabled:

```json
{
  "schema_version": 1,
  "scanner_uuid": "8dff77be-651f-49d0-90dd-f9dc1ed7db59",
  "revision": "9c0a7ccb-9851-46fb-aee6-456ae2ad11e5",
  "devices": [{
    "device_id": "home-assistant-device-id",
    "name": "Office Printer",
    "manufacturer": "Example",
    "model": "Laser 2000",
    "mac_addresses": ["00:11:22:33:44:55"],
    "ip_addresses": ["192.168.1.20"]
  }],
  "updated_at": "2026-11-18T12:00:00Z"
}
```

The payload is limited to 128 KiB, 256 devices, eight MAC addresses and eight
RFC1918 IPv4 addresses per device, and 256 bytes per identity value. Devices
without a name or correlation address are omitted. Fortag-owned registry
devices and entities are excluded to prevent a feedback loop.

The scanner correlates an exact MAC first. Only when no MAC matches may one
IPv4 address correlate to exactly one current host. MAC matches create stable
Home Assistant observations; IP-only matches are transient for 24 hours. A
valid replacement snapshot deactivates Home Assistant observations no longer
present. Invalid or oversized snapshots leave the previous effective
observations unchanged. This topic represents desired knowledge and is not a
command.

V3 retained progress contains `schema_version: 1`, a monotonically increasing
`revision`, scanner and instance IDs, an active job or `null`, a maximum of 64
queued targeted jobs, and `updated_at`. Job objects contain `job_id`, `kind`,
`source`, optional MAC, IPv4 target, phase, creation time, optional expiry, and
queue position. `scan_target` accepts a command UUID, optional validated MAC,
one IPv4 target inside the configured range, and source `user`; its terminal
command result reports enqueue success with bounded `details.job_id` and
`details.queue_position`. DHCP and NDP enqueue internally and never impersonate
a user command.

The Home Assistant WebSocket command `fortag_scanner/scan_tcp_content` accepts
`mac`, `ip`, and integer `port`, forwards a correlated MQTT command, and
returns its enqueue details. Only currently open allowlisted ports are valid.

#### Home Assistant approval lease

Retained discovery and instance-presence messages act as the scanner's
registration request. After adopting a scanner, Home Assistant publishes a
non-retained QoS 1 approval every 15 seconds to:

```text
fortag/scanners/{scanner_uuid}/instances/{instance_id}/approval
```

```json
{
  "scanner_uuid": "8dff77be-651f-49d0-90dd-f9dc1ed7db59",
  "instance_id": "a36c69e4-3432-4c97-b1b4-7085e9d989df",
  "approved": true,
  "lease_seconds": 60,
  "issued_at": "2026-08-22T12:00:00Z"
}
```

The scanner validates both IDs and measures the 60-second lease from local
receipt time; `issued_at` is diagnostic and does not require synchronized
clocks. Retained approval is forbidden. On restart, Home Assistant reads the
adopted UUID from its config entry and automatically resumes approval for that
scanner's current instance. Until a fresh approval arrives, no new scan starts.

#### Schema version 2 scanner identity

MQTT API v2 requires the persistent identity created by this schema migration:

```sql
CREATE TABLE scanner_identity (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    scanner_uuid TEXT NOT NULL UNIQUE,
    scanner_name TEXT NOT NULL,
    previous_uuid TEXT,
    uuid_changed_at DATETIME,
    uuid_change_reason TEXT,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
```

The complete transactional migration and naming rules are defined in
`ARCHITECTURE.md` section 3.

#### Remaining progress enhancements

The implemented v3 scheduler snapshot supersedes the earlier v2 recovery
proposal. A later scan-recovery increment may extend the retained
`fortag/scanners/{scanner_uuid}/progress` payload:

```json
{
  "scan_id": "UUID",
  "instance_id": "UUID",
  "status": "scanning_hosts",
  "target": "192.168.1.20",
  "target_index": 3,
  "target_total": 12,
  "completed_targets": 2,
  "started_at": "2026-08-22T12:00:00Z",
  "updated_at": "2026-08-22T12:04:15Z"
}
```

Possible additional statuses are `idle`, `discovering`, `scanning_hosts`, `cancelling`,
`cancelled`, `completed`, `partial`, and `failed`. `target_index` is the
one-based target currently running; `completed_targets` counts only finished
targets. The final cancel/start topics and payloads remain a decision gate for
that later beta.

---

## 2. Home Assistant WebSocket API Reference

The custom component registers WebSocket command handlers mapping to the Home Assistant dashboard frontend.

### 2.1. `fortag_scanner/get_state`
Fetches the cached network scanning state and progress.

*   **Request Format:**
    ```json
    {
      "id": "integer (auto-increment message ID)",
      "type": "fortag_scanner/get_state"
    }
    ```
*   **Response Format:**
    ```json
    {
      "id": "integer",
      "type": "result",
      "success": true,
      "result": {
        "state": {
          "last_scan": "string (RFC3339 timestamp)",
          "duration": "string",
          "hosts": [ ... ]
        },
        "progress": {
          "status": "string",
          "target": "string",
          "outcome": "optional string",
          "error_code": "optional string",
          "message": "optional string",
          "detail": "optional string"
        }
      }
    }
    ```

### 2.2. `fortag_scanner/rename`
Renames a host by publishing an MQTT rename command.

*   **Request Format:**
    ```json
    {
      "id": "integer",
      "type": "fortag_scanner/rename",
      "mac": "string (MAC address)",
      "name": "string (new name)"
    }
    ```

### 2.3. `fortag_scanner/acknowledge`
Acknowledges a host or specific port alert.

*   **Request Format (Host):**
    ```json
    {
      "id": "integer",
      "type": "fortag_scanner/acknowledge",
      "mac": "string (MAC address)"
    }
    ```
*   **Request Format (Port):**
    ```json
    {
      "id": "integer",
      "type": "fortag_scanner/acknowledge",
      "mac": "string (MAC address)",
      "port": "integer",
      "protocol": "string (e.g., 'tcp')"
    }
    ```

### 2.4. `fortag_scanner/set_range`
Updates the scan target subnet range. An empty string enables auto-detection and
removes the persisted override after detection succeeds.

*   **Request Format:**
    ```json
    {
      "id": "integer",
      "type": "fortag_scanner/set_range",
      "range": "string (private IPv4 CIDR/IP, or empty for auto-detection)"
    }
    ```

### 2.5. `fortag_scanner/scan_now`
Triggers a manual network scan.

*   **Request Format:**
    ```json
    {
      "id": "integer",
      "type": "fortag_scanner/scan_now"
    }
    ```

### 2.6. `fortag_scanner/scan_target`

Queues one device behind the active scan. The response contains its `job_id`
and initial `queue_position`; retained progress is authoritative afterward.

* **Request Format:**
  ```json
  {
    "id": "integer",
    "type": "fortag_scanner/scan_target",
    "mac": "string (MAC address, or empty when unknown)",
    "ip": "string (one private IPv4 address inside the configured range)"
  }
  ```
