# PostgreSQL and standby server

By default syschecker keeps everything in an SQLite file (`/data/syschecker.db`). That is enough for a few hundred to
a few thousand machines – but everything depends on **one** server. With **PostgreSQL** as the database a **second
syschecker server can run as a standby** and takes over when the first one fails.

German version (more detail): [../standby.md](../standby.md)

| | SQLite (default) | PostgreSQL |
|---|---|---|
| Setup | nothing to do | database server, `SYSCHECKER_DATABASE_URL` |
| syschecker servers | one | several on the same database (one active, the others standby) |
| syschecker server fails | down until it runs again or is rebuilt from a backup | the standby takes over after about 30 s |
| Database fails | – | with a standby database (streaming replication): promote it, see [part 5](#5-database-failure) |
| Backups | as before | as before (same format), additionally `pg_dump`/pgBackRest if you like |

## 1. How it works

```
                 admins, agents, installers
                            │
                 DNS name / virtual IP  (keepalived, load balancer)
                 ┌──────────┴──────────┐
         syschecker A (active)   syschecker B (standby)
         web, ingest, worker     web, ingest, worker
                 └──────────┬──────────┘
                    PostgreSQL (primary) ──streaming replication──▶ PostgreSQL (standby, optional)
```

- **All data lives in PostgreSQL** – hosts, jobs, settings, session key, tokens, backup plans and also the "running
  right now" state (backup plan, restore, snapshot before an update, reserved VMIDs). Both servers see the same;
  sign-ins and tokens work on both.
- **Only one server runs the background services** (schedules, VM backups, restore tests, notifications, on call,
  ping, log forwarding, Proxmox sync). The database decides via a lock (`pg_try_advisory_lock`): whoever holds it is
  **active**. If the active server fails or loses its connection, PostgreSQL releases the lock after about 30 seconds
  and the standby takes over. Schedules never run twice – not even when both servers are alive but cannot see each
  other.
- **Web interface, API and agents** are answered by both servers. A shared name points to both so that admins and
  agents always reach one: a **virtual IP** with keepalived (recommended, example below) or a load balancer.
- Write transactions run one after the other (as with SQLite), via a second lock in the database.

Which server is active: **About syschecker → Servers and database**, via API `GET /api/v1/system/nodes`, or on the
server `docker compose exec web syschecker-server standby-status`.

## 2. Setting up PostgreSQL

### Option A: PostgreSQL in the same Docker Compose (one server, to get started)

```bash
cd syschecker/deploy
echo "POSTGRES_PASSWORD=$(openssl rand -hex 24)" >> .env
docker compose -f docker-compose.yml -f docker-compose.postgres.yml up -d
```

[`deploy/docker-compose.postgres.yml`](../../deploy/docker-compose.postgres.yml) starts PostgreSQL 16 in the internal
network (no port to the outside) and sets `SYSCHECKER_DATABASE_URL` for `web`, `ingest` and `worker`.

### Option B: your own PostgreSQL server (for standby)

On the database server (PostgreSQL 14 or newer):

```sql
CREATE USER syschecker WITH PASSWORD '…';
CREATE DATABASE syschecker OWNER syschecker;
GRANT pg_monitor TO syschecker;   -- optional: lets "About syschecker" show the replication
```

In `deploy/.env` of both syschecker servers:

```bash
SYSCHECKER_DATABASE_URL=postgresql://syschecker:PASSWORD@db1.example.lan:5432/syschecker?sslmode=verify-full&sslrootcert=/tls/ca.crt
```

The password must not contain characters with a meaning in URLs (`@ : / ? # &`) – simplest is
`openssl rand -hex 24`. Over the network **always use TLS** (`sslmode=verify-full`). syschecker creates and updates
its tables itself; it needs no superuser rights.

## 3. Moving from SQLite to PostgreSQL

```bash
cd syschecker/deploy
docker compose exec worker syschecker-server backup-now        # a backup first, to be safe
docker compose stop web ingest worker
# set SYSCHECKER_DATABASE_URL in .env, then:
docker compose run --rm worker syschecker-server migrate-db    # reads /data/syschecker.db, writes to SYSCHECKER_DATABASE_URL
docker compose up -d
```

With option A start the database first (`docker compose -f docker-compose.yml -f docker-compose.postgres.yml up -d
postgres`) and call `migrate-db` with both `-f`.

- `migrate-db` only writes into an **empty** database; `--force` replaces existing data. `--from file.db` reads
  another SQLite file (e.g. from a backup), `--to postgresql://…` another target.
- The SQLite file stays untouched – going back means removing `SYSCHECKER_DATABASE_URL` again.
- Rows with invalid references (very old databases) are skipped and counted.

**Backups** work the same with PostgreSQL (*Administration → Backup*, schedule, second location). The archive still
contains an SQLite file with the state of the database – it can be restored on **both**:
`syschecker-server restore <backup> --force` writes to PostgreSQL when `SYSCHECKER_DATABASE_URL` is set, otherwise to
the SQLite file.

## 4. Adding a second syschecker server as standby

Requirement: PostgreSQL as in option B, both syschecker servers reach the database.

1. **Install the second server** like the first ([INSTALL.md](INSTALL.md), part B) – with **the same**
   `deploy/.env` (especially `SYSCHECKER_DATABASE_URL`, `SYSCHECKER_PUBLIC_URL`, `SYSCHECKER_DOMAIN`,
   `SYSCHECKER_ADMIN_NETS`). Plus per server `SYSCHECKER_NODE_NAME=syschecker-a` or `-b` – otherwise the hostname
   is shown, in Docker the container ID.
2. **Copy the same files** to both servers: `deploy/tls/` (certificate for the shared name, CA), the agent update
   signing key from the volume (`/data/agent-signing.key`), and for PXE the boot files under `/data/boot`.
   ```bash
   docker compose cp worker:/data/agent-signing.key ./agent-signing.key     # on server A
   docker compose cp ./agent-signing.key worker:/data/agent-signing.key     # on server B
   ```
3. **Shared name:** `SYSCHECKER_DOMAIN` / `SYSCHECKER_PUBLIC_URL` points to a **virtual IP** that keepalived gives to
   the healthy server. Example `/etc/keepalived/keepalived.conf` (on B with `state BACKUP` and `priority 100`):
   ```
   vrrp_script syschecker {
       script "/usr/bin/curl -fsk https://127.0.0.1/healthz"
       interval 5
       fall 3
       rise 2
   }
   vrrp_instance SYSCHECKER {
       state MASTER
       interface eth0
       virtual_router_id 53
       priority 150
       advert_int 1
       virtual_ipaddress { 10.10.0.50/24 }
       track_script { syschecker }
   }
   ```
   `/healthz` only answers when syschecker runs **and** reaches the database.
4. Start (`docker compose up -d`) and check: *About syschecker → Servers and database* shows both servers, one of them
   **active**, the other **ready**.

**Testing a failure:** stop the active server (`docker compose stop`). After about 30 seconds the other one shows as
**active**, keepalived moves the virtual IP, agents report at their next heartbeat. Started again, the first server
stays **ready** (the active one does not hand over by itself).

**What is lost in a failure:** tasks running on the failed server at that moment (e.g. a VM backup) are aborted and
show as cancelled under **Jobs**; their locks are released after at most 30 minutes and the plan starts again at its
next time. An update job sent to an agent keeps running on the host and is reported to the other server.

## 5. Database failure

For a really fail-safe setup PostgreSQL needs a standby too (streaming replication), e.g. with
`pg_basebackup -h db1 -U replicator -D … -R -X stream` (details in the PostgreSQL documentation, "High Availability,
Load Balancing, and Replication"). syschecker talks to both database servers through a URL with **several hosts** and
automatically connects to the one that accepts writes:

```bash
SYSCHECKER_DATABASE_URL=postgresql://syschecker:PASSWORD@db1.example.lan:5432,db2.example.lan:5432/syschecker?target_session_attrs=read-write&sslmode=verify-full&sslrootcert=/tls/ca.crt
```

If the primary fails, **promote** the standby (`pg_ctl promote` or `SELECT pg_promote();`) – syschecker reconnects by
itself (requests in the seconds in between fail). Tools such as Patroni or a managed PostgreSQL service can do this
automatically. **Never** make both databases writable at the same time (split brain).

## 6. Notes

- Run both syschecker servers on the **same version**; update the standby first, then the active one.
- **Backups** are created by the active server in its volume – set up the **second location**.
- All servers and the database need a correct clock (NTP).
- **Monitoring:** `syschecker_server_node_active` (exactly one should be 1), `syschecker_server_node_up` per server
  and `syschecker_db_size_bytes`; example alert: `sum(syschecker_server_node_active) != 1` for 2 minutes.
- The database contains all credentials (Proxmox tokens, backup targets, mail): access only from the syschecker
  servers (`pg_hba.conf`), TLS, encrypted database backups ([security.md](security.md)).
