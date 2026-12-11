# HTTP REST API

The HTTP REST API is disabled by default. Enable it with `IXTR_API_ENABLE=true`.

The default base URL is `http://127.0.0.1:8853`.

All request and response bodies use `Content-Type: application/json`, except where noted.

Shell examples in this document assume `$BASE` is the API base URL and `$TOKEN` is a valid `IXTR_API_KEY`.

## Contents

- [Authentication](#authentication)
- [Error format](#error-format)
- [Health](#health)
  - `GET /healthcheck`
- [Metrics](#metrics)
  - `GET /metrics`
  - `GET /metrics/prometheus`
- [Zones](#zones)
  - `GET /api/v1/zones`
  - `POST /api/v1/zones`
  - `GET /api/v1/zones/{zone}`
  - `DELETE /api/v1/zones/{zone}`
- [Records](#records)
  - `GET /api/v1/zones/{zone}/records`
  - `POST /api/v1/zones/{zone}/records/{name}/{type}`
  - `GET /api/v1/zones/{zone}/records/{name}/{type}`
  - `DELETE /api/v1/zones/{zone}/records/{name}/{type}`
- [Services](#services)
  - `POST /api/v1/zones/{zone}/services/{name}/instances`
  - `POST /api/v1/zones/{zone}/services/{name}/instances/{instance_id}`
  - `GET /api/v1/services`
  - `GET /api/v1/zones/{zone}/services/{name}`
  - `DELETE /api/v1/zones/{zone}/services/{name}/instances/{instance_id}`
- [Supported record types](#supported-record-types)

## Authentication

Every endpoint except `/healthcheck` requires:

```
Authorization: Bearer <token>
```

Set `IXTR_API_KEY` to the expected token.

If `IXTR_API_KEY` is unset, every request is rejected. No token can match an absent key.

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

Common status codes:

- `400` bad input
- `401` unauthorized
- `404` not found
- `409` conflict
- `422` invalid record content
- `500` internal error

## Health

### GET `/healthcheck`

No authentication required.

Returns `200 OK` with plain text `ok`.

```bash
curl -s "$BASE/healthcheck"
# ok
```

## Metrics

Both metrics endpoints:
- Require the same Bearer token as `/api/v1`. Metric counts reveal traffic volume and upstream failures, so they are not public.
- Live outside `/api/v1` because they expose operational data for monitoring tooling, not a managed resource.
- Return `404` if metrics collection is disabled.

A Prometheus scrape job passes the token with `authorization`:

```yaml
scrape_configs:
  - job_name: ixtr
    metrics_path: /metrics/prometheus
    authorization:
      type: Bearer
      credentials: <token>
    static_configs:
      - targets: ["ixtr:8853"]
```

### GET `/metrics`

Returns `200 OK` with the latest published metrics snapshot as JSON.

Attribute lists are `[key, value]` pairs rather than objects.

`buckets` lists only finite upper bounds. The implicit `+Inf` bucket's cumulative count is not repeated there, since it always equals `count`.

```bash
curl -s "$BASE/metrics" -H "Authorization: Bearer $TOKEN"
```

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

### GET `/metrics/prometheus`

Returns `200 OK` with the same snapshot rendered in [Prometheus text exposition format](https://github.com/prometheus/docs/blob/main/docs/instrumenting/exposition_formats.md).

Content type: `text/plain; version=0.0.4`.

```bash
curl -s "$BASE/metrics/prometheus" -H "Authorization: Bearer $TOKEN"
# dns_cache_entries 128
# dns_query_count{transport="udp"} 42
```

## Zones

Zone names follow these rules:
- FQDN without a trailing dot (e.g. `example.com`)
- Normalized to lowercase

Zones are created implicitly, either when a record is upserted or when a service instance is registered. Explicit zone creation is typically unnecessary.

### GET `/api/v1/zones`

Returns `200 OK` with a list of all zones.

Each zone includes its RRsets and the service groups registered under it.

```bash
curl -s "$BASE/api/v1/zones" -H "Authorization: Bearer $TOKEN"
```

```json
{
  "zones": [
    { "name": "example.com", "rrsets": [], "services": [] }
  ]
}
```

### POST `/api/v1/zones`

Creates a zone. Returns `201 Created`.

```bash
curl -s -X POST "$BASE/api/v1/zones" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name": "example.com"}'
```

Response:

```json
{
  "name": "example.com",
  "rrsets": [],
  "services": []
}
```

### GET `/api/v1/zones/{zone}`

Returns `200 OK` with all RRsets and service groups in the zone.

Returns `404` if the zone does not exist.

```bash
curl -s "$BASE/api/v1/zones/example.com" -H "Authorization: Bearer $TOKEN"
```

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
  ],
  "services": [
    {
      "name": "web",
      "zone": "example.com",
      "domain": "web.example.com",
      "instances": [ ]
    }
  ]
}
```

### DELETE `/api/v1/zones/{zone}`

Deletes a zone and marks all its records as NXDOMAIN.

Returns `204 No Content`.

```bash
curl -s -X DELETE "$BASE/api/v1/zones/example.com" -H "Authorization: Bearer $TOKEN"
```

## Records

Record names follow these rules:
- Relative to the zone. Use `@` for the zone apex.
- Normalized to lowercase, along with the zone name.

Zone records are permanent. They have no server-side TTL, and persist until explicitly deleted.

### GET `/api/v1/zones/{zone}/records`

Returns `200 OK` with all RRsets in a zone.

```bash
curl -s "$BASE/api/v1/zones/example.com/records" -H "Authorization: Bearer $TOKEN"
```

```json
{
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

### POST `/api/v1/zones/{zone}/records/{name}/{type}`

Creates or replaces an RRset atomically.

Returns `201 Created`.

Path parameters:
- `{zone}`: zone name, e.g. `example.com`
- `{name}`: relative record name, e.g. `www` or `@` for apex
- `{type}`: record type in uppercase, e.g. `A`, `AAAA`, `MX`

```bash
curl -s -X POST "$BASE/api/v1/zones/example.com/records/www/A" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"ttl_client_secs": 300, "records": [{"content": "192.0.2.1"}]}'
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

Errors:
- `400` unknown record type
- `409` a service is already registered for this domain and record type
- `422` invalid content for the given type

### GET `/api/v1/zones/{zone}/records/{name}/{type}`

Returns `200 OK` with the same shape as the upsert response.

```bash
curl -s "$BASE/api/v1/zones/example.com/records/www/A" -H "Authorization: Bearer $TOKEN"
```

Errors:
- `400` unknown type
- `404` not found
- `500` internal parse error

### DELETE `/api/v1/zones/{zone}/records/{name}/{type}`

Deletes an RRset and marks the name/type as NODATA with a TTL of 86,400 seconds.

Returns `204 No Content`.

```bash
curl -s -X DELETE "$BASE/api/v1/zones/example.com/records/www/A" -H "Authorization: Bearer $TOKEN"
```

## Services

A service is identified by its fully qualified domain: `{name}.{zone}`, or just `{zone}` when `name` is `@`.

A service holds one or more instances. Each instance is an independent registrant with its own IP, TTL, and health check state. Multiple instances can register the same domain concurrently, enabling redundancy and round-robin DNS.

#### Aggregation

The DNS answer for the domain combines every instance currently registered, subject to the readiness gate (see [Health checks](#health-checks)).

```bash
# Two instances register the same domain, each with its own IP.
curl -s -X POST "$BASE/api/v1/zones/example.com/services/web/instances/i1" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"ttl_server_secs": 60, "ttl_client_secs": 30, "ip": "192.0.2.10"}'

curl -s -X POST "$BASE/api/v1/zones/example.com/services/web/instances/i2" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"ttl_server_secs": 60, "ttl_client_secs": 30, "ip": "192.0.2.11"}'

# The DNS answer aggregates both instances.
dig @127.0.0.1 -p 1553 web.example.com A +short
# 192.0.2.10
# 192.0.2.11
```

#### Expiry

Registrations are ephemeral. Each instance carries a server-side TTL and must be renewed periodically, or the server removes it once the TTL lapses.

Use `ixtr service register` for periodic self-registration.

```bash
# Register an instance with a 60-second server-side TTL.
curl -s -X POST "$BASE/api/v1/zones/example.com/services/web/instances/i1" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"ttl_server_secs": 60, "ttl_client_secs": 30, "ip": "192.0.2.10"}'

# With no renewal call, the instance is swept once the TTL lapses.
sleep 61
curl -s "$BASE/api/v1/zones/example.com/services/web" -H "Authorization: Bearer $TOKEN"
# {"error":"not found"}
```

#### Conflict with zone records

A service and a zone record share the same (domain, record type) slot in DNS answers. Whichever exists first wins:

- Registering an instance where a zone record already occupies that domain and type returns `409 Conflict`.
- Upserting a zone record where a service already occupies that domain and type returns `409 Conflict`.

```bash
# A service registers api.example.com first.
curl -s -X POST "$BASE/api/v1/zones/example.com/services/api/instances/i1" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"ttl_server_secs": 60, "ttl_client_secs": 30, "ip": "10.0.0.1"}'

# A zone record for the same name and type is rejected, not silently applied.
curl -s -X POST "$BASE/api/v1/zones/example.com/records/api/A" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"ttl_client_secs": 60, "records": [{"content": "9.9.9.9"}]}'
# {"error":"a service is already registered for this domain and record type"}
```

### POST `/api/v1/zones/{zone}/services/{name}/instances`

Registers a new instance with a server-generated `instance_id` (128 bits of randomness, hex-encoded). The generated id comes back in the response body.

Every call creates a new instance. There is no `instance_id` to target, so this route cannot renew an existing one.

Use it when the caller does not track its own instance identity, for example a short-lived batch job that registers once and lets the entry expire on its own.

Returns `201 Created`.

Minimal request, using the client's remote address as `ip` and no health checks:

```bash
curl -s -X POST "$BASE/api/v1/zones/example.com/services/web/instances" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"ttl_server_secs": 60, "ttl_client_secs": 30}'
```

Minimal response:

```json
{
  "instance_id": "3f9c1a2b8e4d4f6a9b0c1d2e3f4a5b6c",
  "ip": "192.0.2.10",
  "record_type": "A",
  "ttl_server_secs": 60,
  "ttl_client_secs": 30,
  "last_renewed_at": 1716000000000,
  "liveness": "not_configured",
  "readiness": "not_configured",
  "health_check_liveness": null,
  "health_check_readiness": null
}
```

Full request, with an explicit `ip` and both probe types configured:

```bash
curl -s -X POST "$BASE/api/v1/zones/example.com/services/web/instances" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{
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
  }'
```

Full response:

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

### POST `/api/v1/zones/{zone}/services/{name}/instances/{instance_id}`

Registers a new instance, or renews an existing one, with a caller-chosen `instance_id`. This is the route `ixtr service register` uses.

Idempotent. A repeated call with the same `instance_id` renews that instance instead of creating a new one. It refreshes `last_renewed_at` and resets the server-side TTL.

Use this route for long-lived processes that register once and renew on a timer (see [Expiry](#expiry)). The process just keeps calling the same URL, with no server-generated id to remember.

Returns `200 OK`.

Path parameters:
- `{zone}`: zone name, e.g. `example.com`
- `{name}`: zone-relative service name, e.g. `web`, or `@` for the zone apex
- `{instance_id}`: caller-chosen registrant identifier, unique within this service

Both routes take the same request body, shown in the minimal and full examples above. Only `ttl_server_secs` and `ttl_client_secs` are required; every other field can be omitted.

| Field | Type | Description |
|---|---|---|
| `ttl_server_secs` | `u32` | How long the server retains this instance before it is swept as stale (seconds) |
| `ttl_client_secs` | `u32` | TTL contributed to the domain's aggregated DNS answer (seconds) |
| `ip` | `string` or `null` | IP address to register; omit to use the client's remote address |
| `health_check_liveness` | object or `null` | Pull-model liveness probe configuration; omit to preserve the existing one |
| `health_check_readiness` | object or `null` | Pull-model readiness probe configuration; omit to preserve the existing one |

#### Health checks

**`health_check_liveness` / `health_check_readiness` object:**

| Field | Type | Description |
|---|---|---|
| `probe` | object | Probe target (see probe types below) |
| `interval_ms` | `u32` | How often to run the probe (milliseconds). Values below `100` are rejected with `422` |
| `timeout_ms` | `u32` | Probe timeout (milliseconds) |

**Probe types** (`probe.type`):

| Type | Additional fields | Description |
|---|---|---|
| `"tcp"` | `host` (string), `port` (u16) | Opens a TCP connection to the given host and port |
| `"http"` | `url` (string), `method` (`"get"` / `"head"` / `"post"`, optional) | Sends an HTTP request; 2xx = success. Redirects are followed only while they stay on the same host (up to 10); a redirect to another host is not followed and fails the probe. Default method is `get` |

Readiness gates DNS eligibility. Liveness is informational only.

- No readiness check: the instance is always included.
- Readiness check configured: excluded until the first successful probe, then excluded again on any later failure.
- New or replaced probe config: resets to `"unknown"` until the next scheduled run.

Both routes return the same response shape (see the examples above). `record_type` is `"A"` for IPv4 or `"AAAA"` for IPv6.

Errors:
- `400` invalid IP address
- `409` zone record conflict

### GET `/api/v1/services`

Returns `200 OK` with a list of every service group across all zones.

Each group includes its current instances.

```bash
curl -s "$BASE/api/v1/services" -H "Authorization: Bearer $TOKEN"
```

```json
{
  "services": [
    {
      "name": "web",
      "zone": "example.com",
      "domain": "web.example.com",
      "instances": [ ]
    }
  ]
}
```

### GET `/api/v1/zones/{zone}/services/{name}`

Returns `200 OK` with one service group and every instance currently registered under it.

The shape matches one element of the `GET /api/v1/services` list.

Returns `404` if the group does not exist.

```bash
curl -s "$BASE/api/v1/zones/example.com/services/web" -H "Authorization: Bearer $TOKEN"
```

### DELETE `/api/v1/zones/{zone}/services/{name}/instances/{instance_id}`

Deregisters one instance.

This removes it from the registry, aborts its health check probes, and resynchronizes the domain's DNS answer to reflect the remaining instances. If no instances are left, the record is removed outright.

Returns `204 No Content`.

Returns `404` if the instance does not exist.

```bash
curl -s -X DELETE "$BASE/api/v1/zones/example.com/services/web/instances/i1" \
  -H "Authorization: Bearer $TOKEN"
```

## Supported record types

These types are accepted by the record upsert endpoint.

Content is always a human-readable string.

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
