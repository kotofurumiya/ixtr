# Running under systemd

`ixtr serve` binds UDP/TCP port 53 by default, which requires either root or
the `CAP_NET_BIND_SERVICE` capability. The binary-direct unit samples below
run as an unprivileged, systemd-managed user and grant only that
capability.

Environment variables (see [`compose.sample.yaml`](../compose.sample.yaml)
for the full list) are set directly in the unit with `Environment=`.

## Contents

- [serve](#serve)
  - [Option 1: binary directly](#option-1-binary-directly)
  - [Option 2: docker](#option-2-docker)
  - [Option 3: docker compose](#option-3-docker-compose)
- [service](#service)
  - [Option 1: binary directly](#option-1-binary-directly-1)
  - [Option 2: docker](#option-2-docker-1)
  - [Option 3: docker compose](#option-3-docker-compose-1)
- [Logs](#logs)

## serve

### Option 1: binary directly

Place the `ixtr` binary wherever you like and point `ExecStart` at it.
Replace `/path/to/ixtr` below with the actual path on your system.

`/etc/systemd/system/ixtr.service`:

```ini
[Unit]
Description=ixtr DNS server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/path/to/ixtr serve
Environment=IXTR_DNS_BIND_HOST=0.0.0.0
Environment=IXTR_DNS_BIND_PORT=53
Environment=IXTR_API_ENABLE=true
Environment=IXTR_API_BIND_HOST=127.0.0.1
Environment=IXTR_API_BIND_PORT=8853
DynamicUser=yes
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

`DynamicUser=yes` creates and tears down a transient unprivileged user for
the unit's lifetime; `AmbientCapabilities` hands that user just enough
privilege to bind port 53 without running as root.

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now ixtr.service
```

### Option 2: docker

`/etc/systemd/system/ixtr-docker.service`:

```ini
[Unit]
Description=ixtr DNS server (Docker)
After=network-online.target docker.service
Wants=network-online.target
Requires=docker.service

[Service]
Type=simple
ExecStartPre=-/usr/bin/docker rm -f ixtr
ExecStart=/usr/bin/docker run --rm --name ixtr \
  -e IXTR_DNS_BIND_HOST=0.0.0.0 \
  -e IXTR_DNS_BIND_PORT=53 \
  -e IXTR_API_ENABLE=true \
  -e IXTR_API_BIND_HOST=0.0.0.0 \
  -e IXTR_API_BIND_PORT=8853 \
  -p 53:53/udp -p 53:53/tcp -p 8853:8853 \
  ixtr:latest
ExecStop=/usr/bin/docker stop -t 10 ixtr
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

`docker run` blocks in the foreground for the container's lifetime, which is
what `Type=simple` expects. Port binding privilege is handled by the Docker
daemon (typically running as root), not by this unit, so no capability
directives are needed here.

### Option 3: docker compose

Copy [`compose.sample.yaml`](../compose.sample.yaml) to `/etc/ixtr/compose.yaml`
and adjust it, then reference it from the unit:

`/etc/systemd/system/ixtr-compose.service`:

```ini
[Unit]
Description=ixtr DNS server (Docker Compose)
After=network-online.target docker.service
Wants=network-online.target
Requires=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
WorkingDirectory=/etc/ixtr
ExecStart=/usr/bin/docker compose --profile serve up -d
ExecStop=/usr/bin/docker compose --profile serve down
TimeoutStartSec=60

[Install]
WantedBy=multi-user.target
```

`docker compose up -d` detaches immediately and hands lifecycle management
to the Docker daemon, so `Type=oneshot` with `RemainAfterExit=yes` fits
better here than `Type=simple`: systemd considers the unit started once the
`up` command exits, and `down` on `ExecStop` tears the stack down cleanly on
`systemctl stop`.

## service

`ixtr service register` is typically run on a different host than `serve`
(the machine hosting the workload being registered, not the DNS server
itself), so these units don't assume `serve` is running locally. Point
`IXTR_API_URL` at the `serve` instance's actual host. The daemon needs no
bind capability, so its units also drop the capability directives used for
`serve`.

### Option 1: binary directly

`/etc/systemd/system/ixtr-service.service`:

```ini
[Unit]
Description=ixtr service registration
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/path/to/ixtr service register
Environment=IXTR_API_URL=http://ixtr-server.example.com:8853
Environment=IXTR_SERVICE_NAME=sample-service
Environment=IXTR_SERVICE_ZONE=internal.example.com
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

### Option 2: docker

`/etc/systemd/system/ixtr-service-docker.service`:

```ini
[Unit]
Description=ixtr service registration (Docker)
After=network-online.target docker.service
Wants=network-online.target
Requires=docker.service

[Service]
Type=simple
ExecStartPre=-/usr/bin/docker rm -f ixtr-service
ExecStart=/usr/bin/docker run --rm --name ixtr-service \
  -e IXTR_API_URL=http://ixtr-server.example.com:8853 \
  -e IXTR_SERVICE_NAME=sample-service \
  -e IXTR_SERVICE_ZONE=internal.example.com \
  ixtr:latest service register
ExecStop=/usr/bin/docker stop -t 10 ixtr-service
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

### Option 3: docker compose

A separate `/etc/ixtr/compose.yaml` from the `serve` host, starting only
the `service` profile. Update `IXTR_API_URL` in that file: the sample
defaults to `http://serve:8853`, which only resolves when `serve` runs in
the same compose project.

`/etc/systemd/system/ixtr-service-compose.service`:

```ini
[Unit]
Description=ixtr service registration (Docker Compose)
After=network-online.target docker.service
Wants=network-online.target
Requires=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
WorkingDirectory=/etc/ixtr
ExecStart=/usr/bin/docker compose --profile service up -d
ExecStop=/usr/bin/docker compose --profile service down
TimeoutStartSec=60

[Install]
WantedBy=multi-user.target
```

## Logs

All options log to stdout/stderr, which systemd captures in the journal:

```sh
journalctl -u ixtr.service -f
```
