# HTTP REST API

The HTTP REST API is disabled by default. Enable it with `IXTR_API_ENABLE=true`. The default base URL is `http://127.0.0.1:8853`.

All request and response bodies use `Content-Type: application/json`, except where noted.

## Authentication

Every endpoint except `/healthcheck` requires:

```
Authorization: Bearer <token>
```

Set `IXTR_API_KEY` to the expected token. If `IXTR_API_KEY` is unset, all requests are rejected, since no token matches an absent key.

| Response | Condition |
|---|---|
| `401` `{"error": "API key is not configured"}` | `IXTR_API_KEY` is unset |
| `401` `{"error": "missing Authorization header"}` | Header absent |
| `401` `{"error": "Authorization header must use Bearer scheme"}` | Wrong scheme |
| `401` `{"error": "invalid API key"}` | Wrong token |

## Error format

All errors return:

```json
{ "error": "human-readable message" }
```

Common status codes: `400` bad input, `401` unauthorized, `404` not found, `409` conflict, `422` invalid record content, `500` internal error.

## Health

### GET /healthcheck

No authentication required. Returns `200 OK` with plain text `ok`.

## Metrics

Both endpoints are unauthenticated, like `/healthcheck`: they expose operational data meant for monitoring tooling rather than a managed resource under `/api/v1`. Both allow cross-origin reads (`Access-Control-Allow-Origin: *`) so browser-based dashboards can fetch them directly. Both return `404` with the standard error body if metrics collection is disabled.

### GET /metrics

Returns `200 OK` with the latest published metrics snapshot as JSON. Attribute lists are `[key, value]` pairs rather than objects. `buckets` lists only finite upper bounds; the implicit `+Inf` bucket's cumulative count is not repeated there since it always equals `count`:

```json
{
  "resource": { "attributes": [["service.name", "ixtr"], ["service.version", "0.0.2"]] },
  "counters": [
    { "name": "dns.query.count", "unit": "1", "attributes": [["transport", "udp"]], "value": 42 }
  ],
  "gauges": [
    { "name": "dns.cache.entries", "unit": "1", "attributes": [], "value": 128 }
  ],
  "histograms": [
    {
      "name": "dns.query.duration",
      "unit": "s",
      "attributes": [],
      "buckets": [[0.001, 10], [0.01, 40]],
      "sum": 0.53,
      "count": 42
    }
  ]
}
```

### GET /metrics/prometheus

Returns `200 OK` with the same snapshot rendered in [Prometheus text exposition format](https://github.com/prometheus/docs/blob/main/docs/instrumenting/exposition_formats.md) (`Content-Type: text/plain; version=0.0.4`).

## Zones

Zone names are FQDNs without a trailing dot (e.g. `example.com`), normalized to lowercase. Zones are created implicitly when a record is upserted, so explicit zone creation is typically unnecessary.

### GET /api/v1/zones

Returns `200 OK` with a list of all zones.

```json
[
  { "name": "example.com", "rrsets": [] }
]
```

### POST /api/v1/zones

Creates a zone. Returns `201 Created`.

Request:

```json
{ "name": "example.com" }
```

Response:

```json
{
  "name": "example.com",
  "rrsets": []
}
```

### GET /api/v1/zones/{zone}

Returns `200 OK` with all RRsets in the zone. Returns `404` if the zone does not exist.

```json
{
  "name": "example.com",
  "rrsets": [
    {
      "name": "www",
      "record_type": "A",
      "ttl_client_secs": 300,
      "records": [{ "content": "192.0.2.1" }]
    }
  ]
}
```

### DELETE /api/v1/zones/{zone}

Deletes a zone and marks all its records as NXDOMAIN. Returns `204 No Content`.

## Records

Record names are relative to the zone. Use `@` for the zone apex. Names and zone names are normalized to lowercase.

Zone records are permanent: they have no server-side TTL and persist until explicitly deleted.

### GET /api/v1/zones/{zone}/records

Returns `200 OK` with all RRsets in a zone.

```json
[
  {
    "name": "www",
    "record_type": "A",
    "ttl_client_secs": 300,
    "records": [{ "content": "192.0.2.1" }]
  }
]
```

### POST /api/v1/zones/{zone}/records/{name}/{type}

Creates or replaces an RRset atomically. Returns `201 Created`.

Path parameters:
- `{zone}`: zone name, e.g. `example.com`
- `{name}`: relative record name, e.g. `www` or `@` for apex
- `{type}`: record type in uppercase, e.g. `A`, `AAAA`, `MX`

Request:

```json
{
  "ttl_client_secs": 300,
  "records": [
    { "content": "192.0.2.1" }
  ]
}
```

| Field | Type | Description |
|---|---|---|
| `ttl_client_secs` | `u32` | TTL returned to DNS clients (seconds) |
| `records` | array | One or more records in the RRset |
| `records[].content` | `string` | Human-readable RDATA (see [Supported record types](#supported-record-types)) |

Response:

```json
{
  "name": "www",
  "record_type": "A",
  "ttl_client_secs": 300,
  "records": [
    { "content": "192.0.2.1" }
  ]
}
```

Errors: `400` unknown record type, `422` invalid content for the given type.

### GET /api/v1/zones/{zone}/records/{name}/{type}

Returns `200 OK` with the same shape as the upsert response.

Errors: `400` unknown type, `404` not found, `500` internal parse error.

### DELETE /api/v1/zones/{zone}/records/{name}/{type}

Deletes an RRset and marks the name/type as NODATA with a TTL of 86,400 seconds. Returns `204 No Content`.

## Services

A service is identified by its fully qualified domain (`{name}.{zone}`, or just
`{zone}` when `name` is `@`) and holds one or more *instances*: independent
registrants that each carry their own IP, TTL, and health check state.

Multiple instances can register the same domain concurrently. The DNS answer
for the domain aggregates every instance currently registered under it
(subject to the readiness gate described below), enabling redundancy and
round-robin DNS.

Registrations are ephemeral: each instance carries a server-side TTL and must be
renewed periodically, or the server removes it once the TTL lapses. Use
`ixtr service register` for periodic self-registration.

Service registrations are separate from zone records. If a zone record already
exists for the same domain and record type (A or AAAA), registration returns
`409 Conflict`.

### POST /api/v1/zones/{zone}/services/{name}/instances

Registers a new instance with a server-generated `instance_id` (128 bits of
randomness, hex-encoded). Returns `201 Created`.

### POST /api/v1/zones/{zone}/services/{name}/instances/{instance_id}

Registers a new instance, or renews an existing one, with a caller-chosen
`instance_id`. Idempotent: repeated calls with the same `instance_id` renew that
instance in place. Returns `200 OK`.

Path parameters:
- `{zone}`: zone name, e.g. `example.com`
- `{name}`: zone-relative service name, e.g. `web`, or `@` for the zone apex
- `{instance_id}`: caller-chosen registrant identifier, unique within this service

Request (same body for both routes):

```json
{
  "ttl_server_secs": 60,
  "ttl_client_secs": 30,
  "ip": "192.0.2.10",
  "health_check_liveness": {
    "probe": { "type": "http", "url": "http://localhost:8080/live", "method": "get" },
    "interval_ms": 5000,
    "timeout_ms": 1000
  },
  "health_check_readiness": {
    "probe": { "type": "tcp", "host": "localhost", "port": 8080 },
    "interval_ms": 2000,
    "timeout_ms": 500
  }
}
```

| Field | Type | Description |
|---|---|---|
| `ttl_server_secs` | `u32` | How long the server retains this instance before it is swept as stale (seconds) |
| `ttl_client_secs` | `u32` | TTL contributed to the domain's aggregated DNS answer (seconds) |
| `ip` | `string` or `null` | IP address to register; omit to use the client's remote address |
| `health_check_liveness` | object or `null` | Pull-model liveness probe configuration; omit to preserve the existing one |
| `health_check_readiness` | object or `null` | Pull-model readiness probe configuration; omit to preserve the existing one |

**`health_check_liveness` / `health_check_readiness` object:**

| Field | Type | Description |
|---|---|---|
| `probe` | object | Probe target (see probe types below) |
| `interval_ms` | `u32` | How often to run the probe (milliseconds) |
| `timeout_ms` | `u32` | Probe timeout (milliseconds) |

**Probe types** (`probe.type`):

| Type | Additional fields | Description |
|---|---|---|
| `"tcp"` | `host` (string), `port` (u16) | Opens a TCP connection to the given host and port |
| `"http"` | `url` (string), `method` (`"get"` / `"head"` / `"post"`, optional) | Sends an HTTP request; 2xx = success. Default method is `get` |

Only readiness affects whether an instance appears in DNS answers; liveness is
informational only.

When `health_check_readiness` is configured, the instance is excluded from DNS
answers until its first successful probe, and excluded again if a later probe
fails. Without a readiness check configured, the instance is always included.

Supplying a probe configuration for the first time, or replacing an existing
one, resets that probe's status to `"unknown"` until the next scheduled run.

Response. `record_type` is `"A"` for IPv4 or `"AAAA"` for IPv6.

```json
{
  "instance_id": "3f9c1a2b8e4d4f6a9b0c1d2e3f4a5b6c",
  "ip": "192.0.2.10",
  "record_type": "A",
  "ttl_server_secs": 60,
  "ttl_client_secs": 30,
  "last_renewed_at": 1716000000000,
  "liveness": "unknown",
  "readiness": "unknown",
  "health_check_liveness": {
    "probe": { "type": "http", "url": "http://localhost:8080/live", "method": "get" },
    "interval_ms": 5000,
    "timeout_ms": 1000
  },
  "health_check_readiness": {
    "probe": { "type": "tcp", "host": "localhost", "port": 8080 },
    "interval_ms": 2000,
    "timeout_ms": 500
  }
}
```

Errors: `400` invalid IP address, `409` zone record conflict.

### GET /api/v1/services

Returns `200 OK` with a list of every service group across all zones, each with
its current instances.

```json
[
  {
    "name": "web",
    "zone": "example.com",
    "domain": "web.example.com",
    "instances": [ ]
  }
]
```

### GET /api/v1/zones/{zone}/services/{name}

Returns `200 OK` with one service group and every instance currently registered
under it, in the same shape as one element of the `GET /api/v1/services` list.
Returns `404` if the group does not exist.

### DELETE /api/v1/zones/{zone}/services/{name}/instances/{instance_id}

Deregisters one instance: removes it from the registry, aborts its health check
probes, and resynchronizes the domain's DNS answer to reflect the remaining
instances (removing the record outright if none are left). Returns
`204 No Content`. Returns `404` if the instance does not exist.

## Supported record types

These types are accepted by the record upsert endpoint. Content is always a human-readable string.

| Type | Content format | Example |
|---|---|---|
| `A` | IPv4 address | `"192.0.2.1"` |
| `AAAA` | IPv6 address | `"2001:db8::1"` |
| `CNAME` | FQDN | `"target.example.com"` |
| `NS` | FQDN | `"ns.example.com"` |
| `PTR` | FQDN | `"mail.example.com"` |
| `TXT` | Text string (≤ 255 bytes) | `"v=spf1 -all"` |
| `MX` | `<priority> <exchange>` | `"10 mail.example.com"` |

Other types are not currently supported.
