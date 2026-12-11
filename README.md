# ixtr

A single-binary DNS server.

Authoritative, recursive, and service discovery.

## Notice

This is a deeply personal project. It exists to manage the meager network traffic flowing through
a dusty mini PC sitting on my windowsill.

Production use is strongly discouraged. Nothing here is guaranteed, least of all the API and
the request-processing model underneath it, which may still get torn up and rebuilt.

Issues and pull requests are not accepted at this time.

## Contents

- [Features](#features)
- [Usage](#usage)
  - [Server](#server)
  - [Client](#client)
  - [Port 53 conflicts](#port-53-conflicts)
  - [Binding port 53](#binding-port-53)
  - [Running under systemd](#running-under-systemd)
- [Configuration](#configuration)
  - [serve](#serve)
  - [service register](#service-register)
- [Development](#development)
- [License](#license)
- [References](#references)

## Features

- Authoritative DNS
  - UDP and TCP transport
  - Standard record types: A, AAAA, MX, CNAME, NS, TXT, and others
  - Zone and record management via REST API
  - Per-source-IP rate limiting
- DNS Resolution
  - Forwarding and iterative modes
  - Root server list kept current by priming queries (RFC 9609) in iterative mode
  - Upstream replies matched to the query by ID, name, class, and type (RFC 5452)
  - Response caching (positive and negative, per RFC 2308)
  - DNSSEC chain validation against the root trust anchors
  - DO/AD/CD bit handling per RFC 4035
- Service Registration
  - HTTP API for registering service instances as A/AAAA records
  - Multiple instances per service, aggregated for redundancy and round-robin DNS
  - Pull-model liveness and readiness health checks (TCP or HTTP)
  - Built-in client for periodic or one-shot self-registration (`ixtr service register`)
  - Optional Bearer token authentication

- Not Yet Implemented
  - DNS over TLS (RFC 7858), DNS over HTTPS (RFC 8484), DNS over QUIC (RFC 9250)
  - Configuration hot reload
  - REST API record creation for SVCB, CAA, TLSA, HTTPS (parsing and query responses already support them)
  - Authentication methods other than a static Bearer token (e.g. OAuth/OIDC)

- Not Planned
  - DNSSEC signing
  - Trust anchor auto-rollover (RFC 5011); trust anchors are updated by upgrading ixtr
  - AXFR / IXFR zone transfers
  - Service discovery via SRV records
  - Proxy sidecar

## Usage

### Server

Minimal - start with all defaults:

```sh
ixtr serve
```

With common options (forwarding mode):

```sh
IXTR_DNS_BIND_HOST=127.0.0.1 \
IXTR_DNS_BIND_PORT=53 \
IXTR_API_ENABLE=true \
IXTR_API_BIND_HOST=127.0.0.1 \
IXTR_API_BIND_PORT=8853 \
IXTR_API_KEY=your-secret-token \
IXTR_RESOLVER_MODE=forwarding \
IXTR_RESOLVER_UPSTREAMS="8.8.8.8,1.1.1.1" \
ixtr serve
```

With iterative resolver (no upstream dependency). Root hints are required; a
file path works as well as a URL:

```sh
IXTR_DNS_BIND_HOST=127.0.0.1 \
IXTR_DNS_BIND_PORT=53 \
IXTR_RESOLVER_MODE=iterative \
IXTR_RESOLVER_ROOT_HINTS_PATH=https://www.internic.net/domain/named.root \
ixtr serve
```

See [Configuration - serve](#serve) for the full list of environment variables.

### Client

Minimal - register once and keep re-registering on an interval. The registered
domain is `{IXTR_SERVICE_NAME}.{IXTR_SERVICE_ZONE}` (or just the zone when the
name is `@`):

```sh
IXTR_API_URL=http://127.0.0.1:8853 \
IXTR_SERVICE_NAME=my-api \
IXTR_SERVICE_ZONE=internal.example.com \
ixtr service register
```

One-shot registration (register once and exit). `IXTR_INSTANCE_ID` is optional;
omit it to have the server generate one on first registration:

```sh
IXTR_API_URL=http://127.0.0.1:8853 \
IXTR_SERVICE_NAME=my-api \
IXTR_SERVICE_ZONE=internal.example.com \
IXTR_INSTANCE_ID=my-api-1 \
IXTR_API_KEY=your-secret-token \
IXTR_INTERVAL_MS=15000 \
IXTR_TTL_SERVER_SECS=60 \
IXTR_TTL_CLIENT_SECS=30 \
ixtr service register --once
```

See [Configuration - service register](#service-register) for the full list of environment variables.

### Port 53 conflicts

On Ubuntu and other distributions running `systemd-resolved`, port 53 is
already bound by its stub listener (`127.0.0.53:53`).

Set this in `/etc/systemd/resolved.conf`, then restart the service:

```
# /etc/systemd/resolved.conf
DNSStubListener=no
```

```sh
sudo systemctl restart systemd-resolved
```

Search for `systemd-resolved` details specific to your distribution if you need more.

### Binding port 53

Ports below 1024 require a privilege.
`ixtr` doesn't need that privilege for anything else, so run it as root only for this:

```sh
sudo ixtr serve
```

Or grant the binary the one capability it actually needs and run
unprivileged:

```sh
sudo setcap 'cap_net_bind_service=+ep' /path/to/ixtr
```

### Running under systemd

See [docs/systemd.md](docs/systemd.md) for unit samples covering `serve`
and `service register`, each as a binary, a Docker container, or Docker
Compose.

## Configuration

### serve

| Variable | Default | Description |
|---|---|---|
| `IXTR_LOG_LEVEL` | `info` | Log level: `debug`, `info`, `warn`, `error` (case-insensitive) |
| `IXTR_DNS_BIND_HOST` | `127.0.0.1` | IP address to bind the DNS server to |
| `IXTR_DNS_BIND_PORT` | `53` | Port the DNS server listens on |
| `IXTR_DNS_MAX_THREADS` | `4` | Worker threads for UDP and TCP DNS listeners combined |
| `IXTR_DNS_ENABLE_ANY_QUERY` | `false` | Enable QTYPE=ANY queries (disabled per RFC 8482) |
| `IXTR_DNS_RATE_LIMIT_IP_RPS` | `100` | Max queries per second per source (an IPv4 address or an IPv6 /64), counted for every UDP datagram and every TCP message; `0` disables rate limiting |
| `IXTR_DNS_RATE_LIMIT_SLIP` | `2` | Every Nth over-limit UDP query gets an empty truncated reply so the client retries over TCP; the rest are dropped. `0` drops them all. Over-limit TCP connections are closed |
| `IXTR_RESOLVER_MODE` | `off` | Resolution strategy: `off` (disabled), `forwarding` (delegate to upstream), or `iterative` (walk NS from root hints) |
| `IXTR_RESOLVER_CACHE_ENABLE` | `true` | Cache resolver responses (positive and negative); applies to all resolver modes |
| `IXTR_RESOLVER_CACHE_POSITIVE_TTL_SEC` | *(none)* | Override how long positive responses are retained in the resolver cache (seconds); unset uses the minimum TTL from the answer records, capped at 86400 (a TTL with the top bit set counts as 0, RFC 2181 §8). Does not affect TTL values returned to clients |
| `IXTR_RESOLVER_CACHE_NEGATIVE_TTL_SEC` | *(none)* | Override how long negative responses (NXDOMAIN / NODATA) are retained in the resolver cache (seconds); unset derives retention from the SOA minimum TTL per RFC 2308, capped at 10800. Does not affect TTL values returned to clients |
| `IXTR_RESOLVER_UPSTREAMS` | *(none)* | Comma-separated upstream resolvers, e.g. `"8.8.8.8,1.1.1.1:53"`; required when `IXTR_RESOLVER_MODE=forwarding`, ignored otherwise |
| `IXTR_RESOLVER_UPSTREAM_TIMEOUT_MS` | `5000` | How long each upstream exchange waits for a reply (milliseconds) |
| `IXTR_RESOLVER_FAILURE_CACHE_SEC` | `5` | How long a query that failed upstream (timeout or unusable reply) is answered with SERVFAIL without going upstream again, after its first failure (seconds). Each consecutive failure doubles the duration up to `IXTR_RESOLVER_FAILURE_CACHE_MAX_SEC` (RFC 9520) |
| `IXTR_RESOLVER_FAILURE_CACHE_MAX_SEC` | `300` | Longest failure cache duration (seconds, capped at 300 per RFC 9520) |
| `IXTR_RESOLVER_SOCKET_POOL_PER_THREAD` | `8` | Upstream UDP sockets per thread, per upstream server |
| `IXTR_RESOLVER_SOCKET_POOL_MAX` | *(unlimited)* | Hard cap on total upstream sockets (forwarding mode only) |
| `IXTR_RESOLVER_ROOT_HINTS_PATH` | *(none)* | File path or HTTP(S) URL to an RFC 1035 zone file listing root hints; required when `IXTR_RESOLVER_MODE=iterative`, ignored otherwise. Read once at startup; priming queries (RFC 9609) keep the list current afterwards |
| `IXTR_UDP_CONCURRENT_MAX` | `4096` | Max UDP queries processed at once outside the receive loop (cache hits on the fast path are not counted); queries beyond it are dropped |
| `IXTR_UDP_READ_TIMEOUT_MS` | `500` | UDP read timeout in milliseconds |
| `IXTR_UDP_SEND_WORKERS` | *(auto)* | Dedicated UDP send-to workers; defaults to `(dns_max_threads / 2).max(1)` |
| `IXTR_TCP_CONNECTIONS_MAX` | `1000` | Max simultaneous TCP connections |
| `IXTR_TCP_READ_TIMEOUT_MS` | `500` | TCP read timeout in milliseconds |
| `IXTR_TCP_MESSAGE_BYTES_MAX` | `4096` | Max DNS message size accepted over TCP in bytes |
| `IXTR_API_ENABLE` | `false` | Enable the HTTP REST API server |
| `IXTR_API_BIND_HOST` | `127.0.0.1` | IP address to bind the API server to |
| `IXTR_API_BIND_PORT` | `8853` | Port the API server listens on |
| `IXTR_API_KEY` | *(none)* | Bearer token for API authentication; empty string is treated as unset |
| `IXTR_DNSSEC_VALIDATE` | `true` | Cryptographically validate DNSSEC signatures on upstream responses. Set to `false` as an operational kill switch (e.g. during a trust-anchor rollover) to fall back to passing through upstream results unvalidated |

### service register

| Variable | Default | Description |
|---|---|---|
| `IXTR_LOG_LEVEL` | `info` | Log level: `debug`, `info`, `warn`, `error` (case-insensitive) |
| `IXTR_API_URL` | **required** | Base URL of the Ixtr API server, e.g. `http://127.0.0.1:8853` |
| `IXTR_API_KEY` | *(none)* | Bearer token for API authentication; empty string is treated as unset |
| `IXTR_SERVICE_NAME` | **required** | Zone-relative name to register, e.g. `my-api`, or `@` for the zone apex |
| `IXTR_SERVICE_ZONE` | **required** | Zone the service registers into, e.g. `internal.example.com` |
| `IXTR_INSTANCE_ID` | *(none)* | Identifier for this registrant within the service group; unset generates one on first registration and reuses it for the process's lifetime |
| `IXTR_INTERVAL_MS` | `30000` | Re-registration interval in milliseconds |
| `IXTR_TTL_SERVER_SECS` | `60` | Server-side TTL: how long the server retains the entry (seconds) |
| `IXTR_TTL_CLIENT_SECS` | `30` | Client-side TTL: DNS TTL returned to resolvers (seconds) |

## Development

- [docs/api.md](docs/api.md) - HTTP REST API reference
- [docs/development.md](docs/development.md) - build, test, and benchmark instructions
- [docs/release.md](docs/release.md) - release process

## License

MIT - see [LICENSE](LICENSE).

## References

- [RFC 1034 - Domain names - concepts and facilities](https://datatracker.ietf.org/doc/html/rfc1034)
- [RFC 1035 - Domain names - implementation and specification](https://datatracker.ietf.org/doc/html/rfc1035)
- [RFC 1123 - Requirements for Internet Hosts - Application and Support](https://datatracker.ietf.org/doc/html/rfc1123)
- [RFC 1982 - Serial Number Arithmetic](https://datatracker.ietf.org/doc/html/rfc1982)
- [RFC 1996 - A Mechanism for Prompt Notification of Zone Changes (DNS NOTIFY)](https://datatracker.ietf.org/doc/html/rfc1996)
- [RFC 2136 - Dynamic Updates in the Domain Name System (DNS UPDATE)](https://datatracker.ietf.org/doc/html/rfc2136)
- [RFC 2181 - Clarifications to the DNS Specification](https://datatracker.ietf.org/doc/html/rfc2181)
- [RFC 2308 - Negative Caching of DNS Queries (DNS NCACHE)](https://datatracker.ietf.org/doc/html/rfc2308)
- [RFC 2782 - A DNS RR for specifying the location of services (DNS SRV)](https://datatracker.ietf.org/doc/html/rfc2782)
- [RFC 3110 - RSA/SHA-1 SIGs and RSA KEYs in the Domain Name System (DNS)](https://datatracker.ietf.org/doc/html/rfc3110)
- [RFC 3225 - Indicating Resolver Support of DNSSEC](https://datatracker.ietf.org/doc/html/rfc3225)
- [RFC 3425 - Obsoleting IQUERY](https://datatracker.ietf.org/doc/html/rfc3425)
- [RFC 3596 - DNS Extensions to Support IP Version 6](https://datatracker.ietf.org/doc/html/rfc3596)
- [RFC 3597 - Handling of Unknown DNS Resource Record (RR) Types](https://datatracker.ietf.org/doc/html/rfc3597)
- [RFC 4033 - DNS Security Introduction and Requirements](https://datatracker.ietf.org/doc/html/rfc4033)
- [RFC 4034 - Resource Records for the DNS Security Extensions](https://datatracker.ietf.org/doc/html/rfc4034)
- [RFC 4035 - Protocol Modifications for the DNS Security Extensions](https://datatracker.ietf.org/doc/html/rfc4035)
- [RFC 4343 - Domain Name System (DNS) Case Insensitivity Clarification](https://datatracker.ietf.org/doc/html/rfc4343)
- [RFC 4509 - Use of SHA-256 in DNSSEC Delegation Signer (DS) Resource Records (RRs)](https://datatracker.ietf.org/doc/html/rfc4509)
- [RFC 4592 - The Role of Wildcards in the Domain Name System](https://datatracker.ietf.org/doc/html/rfc4592)
- [RFC 5011 - Automated Updates of DNS Security (DNSSEC) Trust Anchors](https://datatracker.ietf.org/doc/html/rfc5011)
- [RFC 5155 - DNS Security (DNSSEC) Hashed Authenticated Denial of Existence](https://datatracker.ietf.org/doc/html/rfc5155)
- [RFC 5452 - Measures for Making DNS More Resilient against Forged Answers](https://datatracker.ietf.org/doc/html/rfc5452)
- [RFC 5625 - DNS Proxy Implementation Guidelines](https://datatracker.ietf.org/doc/html/rfc5625)
- [RFC 5702 - Use of SHA-2 Algorithms with RSA in DNSKEY and RRSIG Resource Records for DNSSEC](https://datatracker.ietf.org/doc/html/rfc5702)
- [RFC 5936 - DNS Zone Transfer Protocol (AXFR)](https://datatracker.ietf.org/doc/html/rfc5936)
- [RFC 6605 - Elliptic Curve Digital Signature Algorithm (DSA) for DNSSEC](https://datatracker.ietf.org/doc/html/rfc6605)
- [RFC 6672 - DNAME Redirection in the DNS](https://datatracker.ietf.org/doc/html/rfc6672)
- [RFC 6840 - Clarifications and Implementation Notes for DNS Security (DNSSEC)](https://datatracker.ietf.org/doc/html/rfc6840)
- [RFC 6891 - Extension Mechanisms for DNS (EDNS(0))](https://datatracker.ietf.org/doc/html/rfc6891)
- [RFC 6895 - Domain Name System (DNS) IANA Considerations](https://datatracker.ietf.org/doc/html/rfc6895)
- [RFC 7344 - Automating DNSSEC Delegation Trust Maintenance](https://datatracker.ietf.org/doc/html/rfc7344)
- [RFC 7766 - DNS Transport over TCP - Implementation Requirements](https://datatracker.ietf.org/doc/html/rfc7766)
- [RFC 7828 - The edns-tcp-keepalive EDNS0 Option](https://datatracker.ietf.org/doc/html/rfc7828)
- [RFC 7858 - Specification for DNS over Transport Layer Security (TLS)](https://datatracker.ietf.org/doc/html/rfc7858)
- [RFC 7873 - Domain Name System (DNS) Cookies](https://datatracker.ietf.org/doc/html/rfc7873)
- [RFC 8080 - Edwards-Curve Digital Security Algorithm (EdDSA) for DNSSEC](https://datatracker.ietf.org/doc/html/rfc8080)
- [RFC 8482 - Providing Minimal-Sized Responses to DNS Queries That Have QTYPE=ANY](https://datatracker.ietf.org/doc/html/rfc8482)
- [RFC 8484 - DNS Queries over HTTPS (DoH)](https://datatracker.ietf.org/doc/html/rfc8484)
- [RFC 8767 - Serving Stale Data to Improve DNS Resiliency](https://datatracker.ietf.org/doc/html/rfc8767)
- [RFC 8945 - Secret Key Transaction Authentication for DNS (TSIG)](https://datatracker.ietf.org/doc/html/rfc8945)
- [RFC 9156 - DNS Query Name Minimisation to Improve Privacy](https://datatracker.ietf.org/doc/html/rfc9156)
- [RFC 9210 - DNS Transport over TCP - Operational Requirements](https://datatracker.ietf.org/doc/html/rfc9210)
- [RFC 9250 - DNS over Dedicated QUIC Connections](https://datatracker.ietf.org/doc/html/rfc9250)
- [RFC 9276 - Guidance for NSEC3 Parameter Settings](https://datatracker.ietf.org/doc/html/rfc9276)
- [RFC 9460 - Service Binding and Parameter Specification via the DNS (SVCB and HTTPS Resource Records)](https://datatracker.ietf.org/doc/html/rfc9460)
- [RFC 9462 - Discovery of Designated Resolvers](https://datatracker.ietf.org/doc/html/rfc9462)
- [RFC 9499 - DNS Terminology](https://datatracker.ietf.org/doc/html/rfc9499)
- [RFC 9520 - Negative Caching of DNS Resolution Failures](https://datatracker.ietf.org/doc/html/rfc9520)
- [RFC 9609 - Initializing a DNS Resolver with Priming Queries](https://datatracker.ietf.org/doc/html/rfc9609)
- [RFC 9619 - In the DNS, QDCOUNT Is (Usually) One](https://datatracker.ietf.org/doc/html/rfc9619)
- [RFC 9904 - DNSSEC Cryptographic Algorithm Recommendation Update Process](https://datatracker.ietf.org/doc/html/rfc9904)
- [RFC 9905 - Deprecating the Use of SHA-1 in DNSSEC Signature Algorithms](https://datatracker.ietf.org/doc/html/rfc9905)
