# Architecture: separate containers

German original: [../architektur.md](../architektur.md).

In Docker, syschecker runs as **three processes from the same image** with a shared database. Caddy sits in front and
routes requests by path. Without Docker (systemd) or for testing, everything stays in one process
(`SYSCHECKER_ROLE=all`, the default).

```
                       ┌──────────── Caddy (443, TLS) ─────────────┐
 Admins / VPN ────────▶│ everything else   (only SYSCHECKER_ADMIN_NETS) │──▶ web     interface + user API (+ mobile app)
 Agents, installers ──▶│ agent/installer paths         (anywhere)   │──▶ ingest  reports, jobs, installers, boot files
                       └────────────────────────────────────────────┘
 PXE/installer (HTTP) ─────────────── port 8000 ─────────────────────────▶ ingest  (agent/installer paths only)
                                                                            worker  schedules, ping, notifications,
                                                                                    log forwarding, Proxmox sync,
                                                                                    trends, on-call escalation
                          web, ingest, worker share the database: SQLite in the volume syschecker-data (WAL) or PostgreSQL
```

## Why this – and not "backend and frontend"?

The interface is rendered on the server (HTML templates) and uses the same functions as the REST API. A separate
frontend container would only serve static files, and the interface would have had to be rewritten completely without
becoming more secure. What makes sense is splitting by **who talks to the server**:

| Container | Who accesses it | What it answers | Can there be several? |
|---|---|---|---|
| `web` | admins in the browser, scripts, the mobile app | interface, REST API (`/api/v1/…` except agent paths), `/api/docs` | one per server (see [Scaling](#scaling)) |
| `ingest` | agents, installers, PXE, GPO/MDM scripts | only the paths below, everything else is `404` | one per server |
| `worker` | nobody | only `/healthz` – works in the background | **exactly one active** (with PostgreSQL: one per server, only one works) |

### What this gives you for security

- **Smaller attack surface where many devices connect:** agents and installers only reach `ingest`. The sign-in page,
  admin API, API docs and settings don't exist there. A bug in the interface cannot be reached from the machine
  network, not even via port 8000 (PXE).
- **Interface only from admin networks:** Caddy only lets `web` be reached from `SYSCHECKER_ADMIN_NETS` (default:
  private address ranges, i.e. LAN and VPN). From elsewhere you only see `404`. Example:
  `SYSCHECKER_ADMIN_NETS=10.10.0.0/24 10.99.0.0/16` (admin VLAN and VPN).
- **Foreign machines** (only Proxmox and the base installation, no agent) don't talk to syschecker anyway; the split
  changes nothing about that.
- **The `worker` accepts no requests** (except `/healthz` in the internal Docker network); it has no port to the
  outside.
- All three run as an unprivileged user (`syschecker`, UID 10001); only `ingest` has a port to the outside (8000, only
  for PXE, otherwise remove it).

### Paths of `ingest`

Defined in `server/syschecker_server/roles.py` and identically in `deploy/Caddyfile` (a test checks that both match):

| Path | Purpose |
|---|---|
| `/api/v1/agent/*` | enroll, report, heartbeat, jobs (agent token) |
| `/agent/*`, `/install.sh`, `/ca.crt` | Linux agent, installer, internal CA |
| `/windows/install-agent.ps1`, `/windows/syschecker-agent.ps1(.sig)`, `/windows/agent-version` | Windows agent and self-update |
| `/api/v1/windows/setup`, `/api/v1/windows/setup/log` | setup of new Windows VMs (blueprint token) |
| `/macos/*` | macOS agent, installer, self-update |
| `/provision/*`, `/boot/*` | installer configuration and boot files (PXE, USB/ISO) |
| `/healthz` | health check for Docker/monitoring |

Not included because sign-in is required: `/windows/prepare-template.ps1`, `/windows/unattend.xml` and the GPO script
(`/clients/gpo/…`). An admin downloads these via the interface.

## Operation

```bash
docker compose -f deploy/docker-compose.yml build --pull
docker compose -f deploy/docker-compose.yml up -d --remove-orphans
docker compose -f deploy/docker-compose.yml ps                 # worker, web, ingest, caddy – all "healthy"/"running"
docker compose -f deploy/docker-compose.yml logs -f worker web ingest
docker compose -f deploy/docker-compose.yml exec web syschecker-server reset-password admin
```

- **Start order:** `worker` first. On the first start it creates the database, tokens and the first admin and brings
  the schema up to date. `web` and `ingest` only start once it is healthy. This way two processes never write the
  schema at the same time.
- **Migrating from the old variant with a single container `syschecker`:** data and volume stay the same.
  `--remove-orphans` removes the old container.
- **Restoring a backup:** stop all three, restore with a one-off container, start again:

  ```bash
  docker compose -f deploy/docker-compose.yml stop web ingest worker
  docker compose -f deploy/docker-compose.yml run --rm --no-deps worker syschecker-server restore /data/backups/<file> --force
  docker compose -f deploy/docker-compose.yml up -d
  ```

- **Everything in one container** (small environments, tests): `deploy/docker-compose.test.yml` or
  `SYSCHECKER_ROLE=all`. Then point the Caddyfile block `handle @ingest` at the same container. Without Docker (systemd,
  [INSTALL.md](INSTALL.md#b5-without-docker-advanced)) this is the normal case.
- `SYSCHECKER_ROLE`: `all` (default), `web`, `ingest`, `worker`. An unknown value prevents the start.

## Mobile app

The app (iPhone/iPad, later Android) only talks to `web`, via the same REST API as scripts, with its own device token
(role and host group permissions as on the web) and a feed token that may only read events. Because `web` is only
reachable from `SYSCHECKER_ADMIN_NETS`, the app works in the LAN or via VPN, not openly from the internet. Pairing via
QR code, sign-in, device management, event feed, live stream for the company Wi-Fi and Apple Push without content:
[../app.md](../app.md) (German).

The `worker` sends Apple Push notifications: it needs **outbound** `api.push.apple.com:443`, nothing inbound. The live
stream (`/api/v1/app/stream`) is served by `web`; it reads new events from the shared database, no matter which
process created them.

## Scaling

What the split already gives you today: load peaks from agents (many clients at 8 a.m., ISO downloads during PXE) no
longer slow down the interface, and long background runs (Proxmox sync, OSV sync, backups) don't block requests. The
SQLite database runs in WAL mode: reads in parallel, writes one after the other. Each process waits up to 30 s for a
write lock instead of failing immediately with "database is locked".

**Limits with SQLite:**

- **One host:** SQLite lives on a volume, all containers must run on the same machine.
- **`worker` exactly once:** otherwise schedules, pings and notifications run twice.

This is enough for a few hundred to a few thousand machines.

**With PostgreSQL** (`SYSCHECKER_DATABASE_URL`, [standby.md](standby.md)) these limits go away:

- Several syschecker servers on the same database – for example a **standby** that takes over when the first one
  fails. Each server runs `web`, `ingest` and `worker`.
- Or **all servers at once behind a load balancer**: each one answers the interface, API and agents, without sticky
  sessions ([standby.md](standby.md#several-active-servers-behind-a-load-balancer), `SYSCHECKER_LB_NETS`).
- The background services still run on **one** server only: whoever holds the lock `pg_try_advisory_lock` in the
  database is active; the others wait and take over after about 30 s if it fails (`standby.py`).
- The "running right now" state (backup plan, restore, snapshot before an update, blueprint build, reserved VMIDs) is
  kept in the database (`run_locks`, `runlock.py`) and applies to all processes and servers – with SQLite too, for the
  three containers.
- Write transactions run one after the other as with SQLite (a second lock in the database); reads run in parallel.

syschecker still writes its queries in the SQLite dialect; `pgsql.py` translates them for PostgreSQL. The test suite
runs against both databases (`SYSCHECKER_TEST_PG=postgresql://… python -m pytest`).
