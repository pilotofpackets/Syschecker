"""Datenhaltung: SQLite (Standard) oder PostgreSQL (pgsql.py)."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from . import firewall, pgsql

SCHEMA = """
CREATE TABLE IF NOT EXISTS server_nodes (
    key        TEXT PRIMARY KEY,                -- Server/Rolle/Prozess
    node       TEXT NOT NULL,
    role       TEXT NOT NULL,
    version    TEXT NOT NULL DEFAULT '',
    pid        INTEGER NOT NULL DEFAULT 0,
    started_at INTEGER NOT NULL,
    seen_at    INTEGER NOT NULL,
    active     INTEGER NOT NULL DEFAULT 0        -- 1 = führt die Hintergrund-Dienste aus (standby.py)
);

CREATE TABLE IF NOT EXISTS run_locks (
    name        TEXT PRIMARY KEY,               -- z. B. policy:3, restore:1/101, snapshot-host:<id> (runlock.py)
    owner       TEXT NOT NULL DEFAULT '',
    process     TEXT NOT NULL,
    acquired_at INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hosts (
    id              TEXT PRIMARY KEY,
    machine_id      TEXT UNIQUE NOT NULL,
    hostname        TEXT NOT NULL,
    fqdn            TEXT,
    token_hash      TEXT NOT NULL,
    profile         TEXT,
    tags            TEXT NOT NULL DEFAULT '',
    os_id           TEXT,
    os_version      TEXT,
    os_pretty       TEXT,
    kernel          TEXT,
    arch            TEXT,
    pkg_manager     TEXT,
    agent_version   TEXT,
    primary_ip      TEXT,
    uptime_seconds  INTEGER,
    reboot_required INTEGER NOT NULL DEFAULT 0,
    package_count   INTEGER NOT NULL DEFAULT 0,
    update_count    INTEGER NOT NULL DEFAULT 0,
    security_count  INTEGER NOT NULL DEFAULT 0,
    facts_json      TEXT NOT NULL DEFAULT '{}',
    first_seen      INTEGER NOT NULL,
    last_seen       INTEGER,
    last_report     INTEGER
);

CREATE TABLE IF NOT EXISTS packages (
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    name    TEXT NOT NULL,
    arch    TEXT NOT NULL,
    version TEXT NOT NULL,
    PRIMARY KEY (host_id, name, arch)
);
CREATE INDEX IF NOT EXISTS idx_packages_name ON packages(name);

CREATE TABLE IF NOT EXISTS updates (
    host_id         TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    arch            TEXT NOT NULL,
    current_version TEXT,
    new_version     TEXT NOT NULL,
    source          TEXT,
    security        INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (host_id, name, arch)
);
CREATE INDEX IF NOT EXISTS idx_updates_name ON updates(name);

CREATE TABLE IF NOT EXISTS package_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id     TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    ts          INTEGER NOT NULL,
    name        TEXT NOT NULL,
    arch        TEXT NOT NULL,
    action      TEXT NOT NULL,      -- installed | removed | upgraded | downgraded | changed
    old_version TEXT,
    new_version TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_host ON package_events(host_id, ts);

CREATE TABLE IF NOT EXISTS report_history (
    host_id        TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    ts             INTEGER NOT NULL,
    kernel         TEXT,
    package_count  INTEGER,
    update_count   INTEGER,
    security_count INTEGER
);
CREATE INDEX IF NOT EXISTS idx_history_host ON report_history(host_id, ts);

CREATE TABLE IF NOT EXISTS containers (
    host_id          TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    name             TEXT NOT NULL,
    container_id     TEXT,
    image            TEXT,
    image_id         TEXT,
    image_digest     TEXT,
    remote_digest    TEXT,
    update_available INTEGER NOT NULL DEFAULT 0,
    recreate_needed  INTEGER NOT NULL DEFAULT 0,
    state            TEXT,
    status           TEXT,
    health           TEXT,
    exit_code        INTEGER,
    restart_count    INTEGER,
    restart_policy   TEXT,
    started_at       TEXT,
    compose_project  TEXT,
    compose_service  TEXT,
    ports            TEXT,
    problem          TEXT,
    PRIMARY KEY (host_id, name)
);
CREATE INDEX IF NOT EXISTS idx_containers_image ON containers(image);

CREATE TABLE IF NOT EXISTS changes (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    title        TEXT NOT NULL,
    note         TEXT NOT NULL DEFAULT '',
    actions_json TEXT NOT NULL DEFAULT '{}',
    created_by   TEXT,
    created_at   INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS change_items (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    change_id INTEGER NOT NULL REFERENCES changes(id) ON DELETE CASCADE,
    host_id   TEXT NOT NULL,
    hostname  TEXT NOT NULL,
    action    TEXT NOT NULL,
    job_id    INTEGER,
    skipped   INTEGER NOT NULL DEFAULT 0,
    note      TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_change_items ON change_items(change_id);

CREATE TABLE IF NOT EXISTS jobs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id     TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    type        TEXT NOT NULL,
    params_json TEXT NOT NULL DEFAULT '{}',
    status      TEXT NOT NULL DEFAULT 'pending', -- draft | pending | running | success | failed | cancelled | retry (automatisch wiederholt)
    created_at  INTEGER NOT NULL,
    created_by  TEXT,
    started_at  INTEGER,
    finished_at INTEGER,
    exit_code   INTEGER,
    output      TEXT
);
CREATE INDEX IF NOT EXISTS idx_jobs_host ON jobs(host_id, status);

CREATE TABLE IF NOT EXISTS profiles (
    name               TEXT PRIMARY KEY,
    description        TEXT NOT NULL DEFAULT '',
    os_id              TEXT NOT NULL DEFAULT 'ubuntu',
    os_version         TEXT NOT NULL DEFAULT '',
    kernel_pattern     TEXT NOT NULL DEFAULT '',
    required_packages  TEXT NOT NULL DEFAULT '',
    forbidden_packages TEXT NOT NULL DEFAULT '',
    install_json       TEXT NOT NULL DEFAULT '{}',
    updated_at         INTEGER
);

CREATE TABLE IF NOT EXISTS users (
    username      TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'viewer',   -- viewer | operator | admin
    email         TEXT NOT NULL DEFAULT '',
    disabled      INTEGER NOT NULL DEFAULT 0,
    session_gen   INTEGER NOT NULL DEFAULT 0,       -- erhöhen = alle Sessions ungültig
    created_at    INTEGER NOT NULL,
    last_login    INTEGER
);

CREATE TABLE IF NOT EXISTS audit_log (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    ts       INTEGER NOT NULL,
    username TEXT,
    action   TEXT NOT NULL,
    detail   TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS notifications (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         INTEGER NOT NULL,
    kind       TEXT NOT NULL,
    severity   TEXT NOT NULL,
    host_id    TEXT,
    hostname   TEXT,
    title      TEXT NOT NULL,
    body       TEXT NOT NULL DEFAULT '',
    status     TEXT NOT NULL DEFAULT 'pending',  -- pending | sent | failed | skipped
    attempts   INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    sent_at    INTEGER
);
CREATE INDEX IF NOT EXISTS idx_notifications_status ON notifications(status);

CREATE TABLE IF NOT EXISTS services (
    host_id     TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    enabled     TEXT,      -- enabled | disabled | static | masked | indirect | ...
    preset      TEXT,
    active      TEXT,      -- active | inactive | failed | activating
    sub         TEXT,      -- running | exited | dead | failed
    description TEXT,
    PRIMARY KEY (host_id, name)
);

CREATE TABLE IF NOT EXISTS host_users (
    host_id   TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    name      TEXT NOT NULL,
    uid       INTEGER,
    gid       INTEGER,
    home      TEXT,
    shell     TEXT,
    groups    TEXT NOT NULL DEFAULT '',
    system    INTEGER NOT NULL DEFAULT 0,
    login     INTEGER NOT NULL DEFAULT 0,
    admin     INTEGER NOT NULL DEFAULT 0,
    password  TEXT,        -- set | locked | empty | unknown (nie der Hash)
    disabled  INTEGER,     -- 1 = Konto gesperrt (abgelaufen), 0 = nein, NULL = Agent vor 0.11.38
    ssh_keys  TEXT NOT NULL DEFAULT '[]',
    key_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (host_id, name)
);
CREATE INDEX IF NOT EXISTS idx_host_users_name ON host_users(name);

CREATE TABLE IF NOT EXISTS ip_addresses (
    host_id  TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    iface    TEXT NOT NULL,
    family   TEXT NOT NULL,
    address  TEXT NOT NULL,
    prefix   INTEGER,
    network  TEXT,         -- Subnetz in CIDR-Schreibweise
    mac      TEXT,
    scope    TEXT,
    dynamic  INTEGER NOT NULL DEFAULT 0,
    virtual  INTEGER NOT NULL DEFAULT 0,  -- Docker-/libvirt-Bridges u. ä. (nicht für Duplikatprüfung)
    PRIMARY KEY (host_id, iface, address)
);
CREATE INDEX IF NOT EXISTS idx_ip_address ON ip_addresses(address);

CREATE TABLE IF NOT EXISTS listening_ports (
    host_id  TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    proto    TEXT NOT NULL,
    address  TEXT NOT NULL,
    port     INTEGER NOT NULL,
    process  TEXT,
    loopback INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (host_id, proto, address, port)
);

CREATE TABLE IF NOT EXISTS inventory_events (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id   TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    ts        INTEGER NOT NULL,
    kind      TEXT NOT NULL,   -- user | admin | service | ip | port
    name      TEXT NOT NULL,
    action    TEXT NOT NULL,   -- added | removed | changed
    old_value TEXT,
    new_value TEXT
);
CREATE INDEX IF NOT EXISTS idx_inv_events_host ON inventory_events(host_id, ts);

CREATE TABLE IF NOT EXISTS categories (
    name       TEXT PRIMARY KEY,
    description TEXT NOT NULL DEFAULT '',
    patterns   TEXT NOT NULL DEFAULT '',
    sort_order INTEGER NOT NULL DEFAULT 100
);

CREATE TABLE IF NOT EXISTS host_software (
    host_id  TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    category TEXT NOT NULL,
    name     TEXT NOT NULL,
    version  TEXT,
    source   TEXT NOT NULL,   -- package | container:<name>
    PRIMARY KEY (host_id, category, name, source)
);

CREATE TABLE IF NOT EXISTS min_versions (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    package     TEXT NOT NULL,
    min_version TEXT NOT NULL,
    os_filter   TEXT NOT NULL DEFAULT '',   -- leer = alle; "ubuntu 24.04, debian 13"
    reason      TEXT NOT NULL DEFAULT '',   -- z. B. CVE-Nummer oder Link
    severity    TEXT NOT NULL DEFAULT 'critical',
    created_by  TEXT,
    created_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_min_versions_pkg ON min_versions(package);

CREATE TABLE IF NOT EXISTS min_version_hits (
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    rule_id INTEGER NOT NULL REFERENCES min_versions(id) ON DELETE CASCADE,
    since   INTEGER NOT NULL,
    PRIMARY KEY (host_id, rule_id)
);

CREATE TABLE IF NOT EXISTS mfa_recovery (
    username  TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    PRIMARY KEY (username, code_hash)
);

CREATE TABLE IF NOT EXISTS enroll_tokens (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash TEXT NOT NULL UNIQUE,
    label      TEXT NOT NULL DEFAULT '',
    profile    TEXT,
    uses_left  INTEGER NOT NULL DEFAULT 1,
    expires_at INTEGER NOT NULL,
    created_by TEXT,
    created_at INTEGER NOT NULL,
    last_used  INTEGER,
    used_by    TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS host_plans (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    hostname   TEXT NOT NULL,
    method     TEXT NOT NULL,           -- agent | proxmox | pxe | iso
    status     TEXT NOT NULL,           -- geplant | wird erstellt | installiert | verbunden | fehlgeschlagen
    host_id    TEXT REFERENCES hosts(id) ON DELETE SET NULL,
    plan_json  TEXT NOT NULL,
    log        TEXT NOT NULL DEFAULT '',
    created_by TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_host_plans_host ON host_plans(host_id);

-- Sicherheitsmeldungen der Distributionen (OSV) und Treffer je Host
CREATE TABLE IF NOT EXISTS vuln_advisories (
    id        TEXT PRIMARY KEY,
    bucket    TEXT NOT NULL,
    summary   TEXT NOT NULL DEFAULT '',
    cves      TEXT NOT NULL DEFAULT '',
    severity  TEXT NOT NULL DEFAULT '',
    published TEXT NOT NULL DEFAULT '',
    modified  TEXT NOT NULL DEFAULT '',
    url       TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS vuln_packages (
    advisory_id TEXT NOT NULL REFERENCES vuln_advisories(id) ON DELETE CASCADE,
    ecosystem   TEXT NOT NULL,
    package     TEXT NOT NULL,           -- Quellpaket
    introduced  TEXT NOT NULL DEFAULT '0',
    fixed       TEXT NOT NULL,
    PRIMARY KEY (advisory_id, ecosystem, package, introduced, fixed)
);
CREATE INDEX IF NOT EXISTS idx_vuln_packages_eco ON vuln_packages(ecosystem, package);
CREATE TABLE IF NOT EXISTS vuln_hits (
    host_id     TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    advisory_id TEXT NOT NULL,
    package     TEXT NOT NULL,           -- installiertes (Binär-)Paket
    source      TEXT NOT NULL,
    installed   TEXT NOT NULL,
    fixed       TEXT NOT NULL,
    first_seen  INTEGER NOT NULL,
    PRIMARY KEY (host_id, advisory_id, package)
);
CREATE INDEX IF NOT EXISTS idx_vuln_hits_adv ON vuln_hits(advisory_id);
CREATE TABLE IF NOT EXISTS vuln_sync (
    bucket        TEXT PRIMARY KEY,
    last_modified TEXT,
    last_sync     INTEGER,
    fetched       INTEGER NOT NULL DEFAULT 0,
    error         TEXT NOT NULL DEFAULT '',
    retry         TEXT NOT NULL DEFAULT '[]'    -- beim letzten Mal nicht ladbare Meldungen
);

-- Persönliche API-Tokens (gehasht); Rolle höchstens die des Benutzers
CREATE TABLE IF NOT EXISTS api_tokens (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    username    TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    token_hash  TEXT NOT NULL UNIQUE,
    prefix      TEXT NOT NULL,
    role        TEXT NOT NULL,
    expires_at  INTEGER NOT NULL,
    created_at  INTEGER NOT NULL,
    last_used   INTEGER,
    last_ip     TEXT
);

-- Hostgruppen (Regeln, siehe groups.py)
CREATE TABLE IF NOT EXISTS host_groups (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    rules_json  TEXT NOT NULL DEFAULT '{}',
    created_at  INTEGER NOT NULL
);

-- Rollouts: Jobs in Wellen (siehe rollouts.py)
CREATE TABLE IF NOT EXISTS update_guards (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id         INTEGER NOT NULL UNIQUE,         -- das geprüfte Update (compose_update, git_pull)
    host_id        TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    job_type       TEXT NOT NULL,
    label          TEXT NOT NULL DEFAULT '',        -- z. B. „Compose-Projekt shop“, „Git-Projekt api“
    cluster_id     INTEGER,
    vmid           INTEGER,
    snapshot       TEXT NOT NULL DEFAULT '',        -- leer = keine Proxmox-VM bzw. Snapshot abgeschaltet
    was_running    INTEGER NOT NULL DEFAULT 1,
    state          TEXT NOT NULL,                   -- snapshot | update | verify | rollback | recheck | ok | rolled_back | failed | cancelled
    checks_json    TEXT NOT NULL DEFAULT '{}',
    verify_job_id  INTEGER,
    recheck_job_id INTEGER,
    detail_json    TEXT NOT NULL DEFAULT '{}',
    message        TEXT NOT NULL DEFAULT '',
    log            TEXT NOT NULL DEFAULT '',
    created_at     INTEGER NOT NULL,
    finished_at    INTEGER
);
CREATE INDEX IF NOT EXISTS idx_update_guards_state ON update_guards(state);
CREATE TABLE IF NOT EXISTS rollouts (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT NOT NULL,
    job_type     TEXT NOT NULL,
    params_json  TEXT NOT NULL DEFAULT '{}',
    waves_json   TEXT NOT NULL DEFAULT '[]',
    state        TEXT NOT NULL,              -- running | waiting | paused | done | cancelled
    current_wave INTEGER NOT NULL DEFAULT 0,
    wave_done_at INTEGER,
    schedule_id  INTEGER,
    created_at   INTEGER NOT NULL,
    created_by   TEXT,
    finished_at  INTEGER,
    log          TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS rollout_hosts (
    rollout_id  INTEGER NOT NULL REFERENCES rollouts(id) ON DELETE CASCADE,
    wave        INTEGER NOT NULL,
    pos         INTEGER NOT NULL,
    host_id     TEXT NOT NULL,
    status      TEXT NOT NULL,               -- waiting | running | success | failed | skipped | cancelled
    job_id      INTEGER,
    started_at  INTEGER,
    finished_at INTEGER,
    note        TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (rollout_id, host_id)
);

-- Überwachte Konfigurationsdateien (siehe filewatch.py)
CREATE TABLE IF NOT EXISTS host_files (
    host_id    TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    path       TEXT NOT NULL,
    sha256     TEXT NOT NULL,
    size       INTEGER NOT NULL DEFAULT 0,
    mode       TEXT NOT NULL DEFAULT '',
    owner      TEXT NOT NULL DEFAULT '',
    mtime      INTEGER,
    hash_only  INTEGER NOT NULL DEFAULT 0,
    content    TEXT,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (host_id, path)
);
CREATE TABLE IF NOT EXISTS file_changes (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    path    TEXT NOT NULL,
    ts      INTEGER NOT NULL,
    kind    TEXT NOT NULL,                 -- changed | added | removed | permissions
    diff    TEXT NOT NULL DEFAULT '',
    cause   TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_file_changes_host ON file_changes(host_id, ts);
CREATE INDEX IF NOT EXISTS idx_file_changes_ts ON file_changes(ts);

-- Warteschlange für Syslog/Splunk/SIEM (siehe forward.py)
CREATE TABLE IF NOT EXISTS log_outbox (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    ts      INTEGER NOT NULL,
    payload TEXT NOT NULL
);

-- Teams: Verantwortliche und Empfänger für Meldungen (siehe teams.py)
CREATE TABLE IF NOT EXISTS teams (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT NOT NULL UNIQUE,
    emails        TEXT NOT NULL DEFAULT '',
    slack_webhook TEXT NOT NULL DEFAULT '',
    description   TEXT NOT NULL DEFAULT '',
    created_at    INTEGER NOT NULL
);
-- Teams automatisch zuordnen: die erste passende Regel gilt (teamrules.py)
CREATE TABLE IF NOT EXISTS team_rules (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    position   INTEGER NOT NULL,
    team_id    INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    rules_json TEXT NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL
);

-- Sicherheits-Grundcheck (siehe baseline.py)
CREATE TABLE IF NOT EXISTS host_baseline (
    host_id    TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    check_id   TEXT NOT NULL,
    status     TEXT NOT NULL,
    detail     TEXT NOT NULL DEFAULT '',
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (host_id, check_id)
);
-- bestätigte Abweichungen (Reiter „Abweichungen“): zählen nicht mehr, bis sich die Meldung ändert
CREATE TABLE IF NOT EXISTS drift_acks (
    host_id    TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    akey       TEXT NOT NULL,
    note       TEXT NOT NULL DEFAULT '',
    created_by TEXT,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (host_id, akey)
);

CREATE TABLE IF NOT EXISTS baseline_exceptions (
    host_id    TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    check_id   TEXT NOT NULL,
    reason     TEXT NOT NULL,
    created_by TEXT,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (host_id, check_id)
);

-- VMs ohne aktuelles Backup (Meldestand, siehe vmbackup.py)
CREATE TABLE IF NOT EXISTS vm_backup_alerts (
    cluster_id INTEGER NOT NULL,
    vmid       INTEGER NOT NULL,
    severity   TEXT NOT NULL,
    message    TEXT NOT NULL,
    since      INTEGER NOT NULL,
    notified   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (cluster_id, vmid)
);

-- Festplattenbelegung über die Zeit (Prognose, siehe forecast.py)
CREATE TABLE IF NOT EXISTS disk_samples (
    host_id  TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    mount    TEXT NOT NULL,
    ts       INTEGER NOT NULL,
    used     INTEGER NOT NULL,
    capacity INTEGER NOT NULL,
    PRIMARY KEY (host_id, mount, ts)
);

-- Verläufe: CPU, RAM, Platte, Antwortzeit je Host bzw. fremder VM (siehe trends.py)
CREATE TABLE IF NOT EXISTS metric_samples (
    subject TEXT NOT NULL,              -- Host-ID oder vm:<Umgebung>:<VMID>
    ts      INTEGER NOT NULL,
    cpu     REAL,                       -- CPU-Auslastung in %
    load    REAL,                       -- Systemlast (1 min) je Kern
    mem     REAL,                       -- Arbeitsspeicher belegt in %
    disk    REAL,                       -- am vollsten belegtes Laufwerk in %
    ping    REAL,                       -- Antwortzeit in ms
    up      INTEGER,                    -- 1 = auf Ping geantwortet, 0 = nicht, NULL = nicht gepingt
    PRIMARY KEY (subject, ts)
);
CREATE TABLE IF NOT EXISTS metric_hourly (
    subject  TEXT NOT NULL,
    hour     INTEGER NOT NULL,
    cpu      REAL, cpu_max REAL, load REAL, mem REAL, mem_max REAL, disk REAL, ping REAL, ping_max REAL, up REAL,
    n        INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (subject, hour)
);

-- Bereitschaft: Alarme mit Bestätigen/Erledigen, Verlauf je Alarm und Vertretungen (siehe oncall.py)
CREATE TABLE IF NOT EXISTS alerts (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    dedup_key    TEXT NOT NULL,
    kind         TEXT NOT NULL,
    severity     TEXT NOT NULL,
    host_id      TEXT,
    hostname     TEXT,
    title        TEXT NOT NULL,
    body         TEXT NOT NULL DEFAULT '',
    status       TEXT NOT NULL DEFAULT 'open',   -- open | acked | resolved
    opened_at    INTEGER NOT NULL,
    last_at      INTEGER NOT NULL,
    count        INTEGER NOT NULL DEFAULT 1,
    level        INTEGER NOT NULL DEFAULT 0,      -- nächste Eskalationsstufe
    next_at      INTEGER,                         -- wann die nächste Stufe/Erinnerung fällig ist
    paged        TEXT NOT NULL DEFAULT '[]',      -- bisher gerufene Benutzer
    acked_by     TEXT,
    acked_at     INTEGER,
    announced    INTEGER NOT NULL DEFAULT 0,
    resolved_by  TEXT,
    resolved_at  INTEGER,
    resolve_note TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS alerts_status ON alerts(status, next_at);
CREATE INDEX IF NOT EXISTS alerts_key ON alerts(dedup_key, status);
CREATE TABLE IF NOT EXISTS alert_log (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    ts       INTEGER NOT NULL,
    action   TEXT NOT NULL,                       -- opened | paged | acked | resolved
    username TEXT NOT NULL DEFAULT '',
    detail   TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS oncall_overrides (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    username   TEXT NOT NULL,
    starts_at  INTEGER NOT NULL,
    ends_at    INTEGER NOT NULL,
    note       TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);

-- Anmeldeschutz pro Adresse und bekannte Adressen je Benutzer (Kontosperre gilt dort nicht)
CREATE TABLE IF NOT EXISTS login_ip_failures (
    ip           TEXT PRIMARY KEY,
    failures     INTEGER NOT NULL DEFAULT 0,
    first_at     INTEGER NOT NULL,
    locked_until INTEGER
);
CREATE TABLE IF NOT EXISTS login_known_ips (
    username TEXT NOT NULL,
    ip       TEXT NOT NULL,
    last_ok  INTEGER NOT NULL,
    PRIMARY KEY (username, ip)
);

-- Betriebszustand: aktive Probleme (Speicherplatz, Dienste, Zertifikate, Last/RAM) je Host
CREATE TABLE IF NOT EXISTS host_health (
    host_id    TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    key        TEXT NOT NULL,              -- disk:/var, inode:/var, unit:nginx.service, cert:<serial>, mem, load
    kind       TEXT NOT NULL,              -- disk | unit | cert | resource
    severity   TEXT NOT NULL,
    message    TEXT NOT NULL,
    since      INTEGER NOT NULL,
    notified   INTEGER NOT NULL DEFAULT 0, -- 0 = nein, 1 = als Warnung, 2 = als kritisch gemeldet
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (host_id, key)
);
CREATE TABLE IF NOT EXISTS health_ignores (
    host_id    TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    key        TEXT NOT NULL,
    created_by TEXT,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (host_id, key)
);

-- Cronjobs, Skripte in cron.daily usw. und systemd-Timer je Host
CREATE TABLE IF NOT EXISTS host_cron (
    host_id  TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    id       TEXT NOT NULL,             -- vom Agent: Hash aus Datei und Zeile
    kind     TEXT NOT NULL,             -- crontab | script | timer
    source   TEXT NOT NULL,
    line     INTEGER NOT NULL DEFAULT 0,
    user     TEXT NOT NULL DEFAULT '',
    schedule TEXT NOT NULL DEFAULT '',
    command  TEXT NOT NULL DEFAULT '',
    enabled  INTEGER NOT NULL DEFAULT 1,
    next_run INTEGER,
    last_run INTEGER,
    PRIMARY KEY (host_id, id)
);

-- Proxmox-Umgebungen (Cluster oder Einzel-Node), Zugangsdaten als JSON
CREATE TABLE IF NOT EXISTS proxmox_clusters (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL UNIQUE,
    config_json TEXT NOT NULL,
    created_at  INTEGER NOT NULL
);

-- VMs/Container aller Proxmox-Umgebungen (Abgleich jede Minute)
CREATE TABLE IF NOT EXISTS proxmox_vms (
    cluster_id     INTEGER NOT NULL REFERENCES proxmox_clusters(id) ON DELETE CASCADE,
    vmid           INTEGER NOT NULL,
    kind           TEXT NOT NULL DEFAULT 'qemu',    -- qemu | lxc
    node           TEXT NOT NULL DEFAULT '',
    name           TEXT NOT NULL DEFAULT '',
    status         TEXT NOT NULL DEFAULT '',
    template       INTEGER NOT NULL DEFAULT 0,
    cpu            REAL,
    maxcpu         INTEGER,
    mem            INTEGER,
    maxmem         INTEGER,
    disk           INTEGER,
    maxdisk        INTEGER,
    uptime         INTEGER,
    tags           TEXT NOT NULL DEFAULT '',
    macs           TEXT NOT NULL DEFAULT '',
    snapshots_json TEXT NOT NULL DEFAULT '[]',
    backups_json   TEXT NOT NULL DEFAULT '[]',
    host_id        TEXT REFERENCES hosts(id) ON DELETE SET NULL,
    plan_id        INTEGER REFERENCES host_plans(id) ON DELETE SET NULL,
    details_at     INTEGER,
    updated_at     INTEGER NOT NULL,
    PRIMARY KEY (cluster_id, vmid)
);

-- VM-Vorlagen (Katalog) für Bestellungen per Weboberfläche oder API
-- VM-Sicherungspläne: Backups (auch an einen zweiten Ort) und rollierende Snapshots per Zeitplan
CREATE TABLE IF NOT EXISTS vm_policies (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL,
    enabled     INTEGER NOT NULL DEFAULT 1,
    kind        TEXT NOT NULL,                 -- backup | snapshot
    target      TEXT NOT NULL DEFAULT 'all',   -- all | cluster:<id> | group:<name> | tag:<tag> | vms:<cid>/<vmid>,…
    storage     TEXT NOT NULL DEFAULT '',      -- veraltet (frei eingetragener Storage), wird in target1_id übernommen
    keep        INTEGER NOT NULL DEFAULT 7,
    storage2    TEXT NOT NULL DEFAULT '',      -- veraltet, wird in target2_id übernommen
    keep2       INTEGER NOT NULL DEFAULT 7,
    time        TEXT NOT NULL DEFAULT '01:30',
    days        TEXT NOT NULL DEFAULT '1234567',
    last_run    INTEGER NOT NULL DEFAULT 0,
    last_result TEXT NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL
);
-- Sicherungsziele (einmal definieren, in Plänen auswählen): Proxmox-Storage oder extern (S3/SFTP/FTP per Hook)
CREATE TABLE IF NOT EXISTS vm_backup_targets (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT NOT NULL UNIQUE,
    type       TEXT NOT NULL,                  -- pve | s3 | sftp | ftp
    config     TEXT NOT NULL DEFAULT '{}',     -- JSON, enthält Zugangsdaten
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS vm_policy_runs (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    policy_id INTEGER NOT NULL REFERENCES vm_policies(id) ON DELETE CASCADE,
    ts        INTEGER NOT NULL,
    vm        TEXT NOT NULL,
    ok        INTEGER NOT NULL,
    message   TEXT NOT NULL DEFAULT ''
);
-- Server-Aufgaben: was syschecker selbst ausführt (VM-Sicherung, Wiederherstellen, Umzug …) – unter Jobs (tasks.py)
CREATE TABLE IF NOT EXISTS tasks (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    kind        TEXT NOT NULL,
    title       TEXT NOT NULL,
    target      TEXT NOT NULL DEFAULT '',
    target_url  TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL DEFAULT 'running',   -- running | success | failed | cancelled
    created_by  TEXT NOT NULL DEFAULT '',
    started_at  INTEGER NOT NULL,
    finished_at INTEGER,
    params_json TEXT NOT NULL DEFAULT '{}',
    message     TEXT NOT NULL DEFAULT '',
    output      TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS tasks_started ON tasks(started_at);
-- Was eine laufende Server-Aufgabe angelegt hat und bei einem Abbruch (Neustart) aufgeräumt werden muss
-- (recovery.py): Test-VMs des Wiederherstellungstests, vom externen Ziel geholte Dateien
CREATE TABLE IF NOT EXISTS cleanup_items (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id     INTEGER,
    kind        TEXT NOT NULL,                     -- test_vm | fetched_file
    cluster_id  INTEGER,
    node        TEXT NOT NULL DEFAULT '',
    vmid        INTEGER,
    source_vmid INTEGER,
    source_name TEXT NOT NULL DEFAULT '',
    storage     TEXT NOT NULL DEFAULT '',
    volid       TEXT NOT NULL DEFAULT '',
    job_id      INTEGER,
    created_at  INTEGER NOT NULL
);
-- Einmalige Sicherung einer VM („Jetzt sichern“) – an ein beliebiges Ziel (vmpolicy.backup_once)
CREATE TABLE IF NOT EXISTS vm_backup_now (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    cluster_id  INTEGER NOT NULL,
    vmid        INTEGER NOT NULL,
    vm          TEXT NOT NULL DEFAULT '',
    target1_id  INTEGER,
    target2_id  INTEGER,
    state       TEXT NOT NULL DEFAULT 'running',   -- running | ok | failed
    message     TEXT NOT NULL DEFAULT '',
    by_user     TEXT NOT NULL DEFAULT '',
    started_at  INTEGER NOT NULL,
    finished_at INTEGER
);
CREATE INDEX IF NOT EXISTS vm_backup_now_vm ON vm_backup_now(cluster_id, vmid, id);
-- Gefundene Geräte (AD, DHCP) – nur aufgelistet, nie angefasst (discovery.py)
CREATE TABLE IF NOT EXISTS discovered_devices (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    mac           TEXT NOT NULL DEFAULT '',          -- leer = nur aus dem AD bekannt
    ip            TEXT NOT NULL DEFAULT '',
    hostname      TEXT NOT NULL DEFAULT '',          -- Kurzname, klein
    fqdn          TEXT NOT NULL DEFAULT '',
    os            TEXT NOT NULL DEFAULT '',
    vendor        TEXT NOT NULL DEFAULT '',
    sources       TEXT NOT NULL DEFAULT '',          -- ad, kea:<name>, opnsense:<name>, windows:<dhcp-server>
    ad_dn         TEXT NOT NULL DEFAULT '',
    ad_enabled    INTEGER NOT NULL DEFAULT 0,
    ad_last_logon INTEGER,
    lease_expires INTEGER,
    first_seen    INTEGER NOT NULL,
    last_seen     INTEGER NOT NULL,
    status        TEXT NOT NULL DEFAULT 'new',       -- new | ignored | foreign
    note          TEXT NOT NULL DEFAULT '',
    host_id       TEXT
);
CREATE INDEX IF NOT EXISTS idx_discovered_mac ON discovered_devices(mac);
CREATE INDEX IF NOT EXISTS idx_discovered_name ON discovered_devices(hostname);
CREATE TABLE IF NOT EXISTS discovery_sources (
    source   TEXT PRIMARY KEY,
    last_run INTEGER NOT NULL,
    ok       INTEGER NOT NULL,
    count    INTEGER NOT NULL DEFAULT 0,
    error    TEXT NOT NULL DEFAULT ''
);
-- SSH-Push des Linux-Agents auf Clients (push.py)
CREATE TABLE IF NOT EXISTS client_pushes (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    address     TEXT NOT NULL,
    port        INTEGER NOT NULL DEFAULT 22,
    username    TEXT NOT NULL,
    host_key    TEXT NOT NULL,
    device_id   INTEGER,
    status      TEXT NOT NULL,                 -- running | success | failed
    exit_code   INTEGER,
    output      TEXT NOT NULL DEFAULT '',
    created_by  TEXT,
    created_at  INTEGER NOT NULL,
    finished_at INTEGER
);
-- Wiederherstellungstests (je VM: neuestes Backup als Test-VM zurückgespielt, gestartet, geprüft, gelöscht)
CREATE TABLE IF NOT EXISTS vm_restore_tests (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    cluster_id  INTEGER NOT NULL,
    vmid        INTEGER NOT NULL,
    name        TEXT NOT NULL DEFAULT '',
    policy_id   INTEGER,
    ts          INTEGER NOT NULL,
    ok          INTEGER NOT NULL,
    volid       TEXT NOT NULL DEFAULT '',
    backup_time INTEGER,
    duration    INTEGER NOT NULL DEFAULT 0,
    message     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_vm_restore_tests_vm ON vm_restore_tests(cluster_id, vmid);
-- VM verschieben: auf einen anderen Node (Migration im Cluster) oder in eine andere Umgebung (Remote-Migration)
CREATE TABLE IF NOT EXISTS vm_moves (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    kind           TEXT NOT NULL,             -- node | cluster
    created_by     TEXT NOT NULL DEFAULT '',
    created_at     INTEGER NOT NULL,
    finished_at    INTEGER,
    name           TEXT NOT NULL DEFAULT '',
    src_cluster_id INTEGER NOT NULL,
    src_vmid       INTEGER NOT NULL,
    src_node       TEXT NOT NULL DEFAULT '',
    dst_cluster_id INTEGER NOT NULL,
    dst_vmid       INTEGER NOT NULL,
    dst_node       TEXT NOT NULL DEFAULT '',
    options_json   TEXT NOT NULL DEFAULT '{}',
    status         TEXT NOT NULL DEFAULT 'läuft',   -- läuft | Abgleich | fertig | fehlgeschlagen
    message        TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_vm_moves_src ON vm_moves(src_cluster_id, src_vmid);

-- Proxmox-Überwachung: letzter Zustand je Umgebung und Storage-Verlauf (für die Prognose)
CREATE TABLE IF NOT EXISTS pve_health (
    cluster_id  INTEGER PRIMARY KEY,
    data_json   TEXT NOT NULL DEFAULT '{}',
    issues_json TEXT NOT NULL DEFAULT '[]',
    checked_at  INTEGER NOT NULL,
    error       TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS vm_restores (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    cluster_id  INTEGER NOT NULL,
    vmid        INTEGER NOT NULL,
    name        TEXT NOT NULL DEFAULT '',
    volid       TEXT NOT NULL,
    mode        TEXT NOT NULL,                  -- new | replace
    new_vmid    INTEGER,
    status      TEXT NOT NULL,                  -- running | ok | failed
    message     TEXT NOT NULL DEFAULT '',
    log         TEXT NOT NULL DEFAULT '',
    started_at  INTEGER NOT NULL,
    finished_at INTEGER,
    created_by  TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS backup_target_checks (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id INTEGER NOT NULL,
    ts        INTEGER NOT NULL,
    ok        INTEGER NOT NULL,
    message   TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS backup_target_items (
    target_id  INTEGER PRIMARY KEY,               -- Inhalt eines externen Ziels (nach jedem Sicherungslauf gemeldet)
    ts         INTEGER NOT NULL,
    items_json TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS pbs_servers (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL UNIQUE,
    config_json TEXT NOT NULL DEFAULT '{}',
    created_at  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS pbs_health (
    server_id   INTEGER PRIMARY KEY,
    data_json   TEXT NOT NULL DEFAULT '{}',
    issues_json TEXT NOT NULL DEFAULT '[]',
    checked_at  INTEGER NOT NULL,
    error       TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS pve_storage_samples (
    cluster_id INTEGER NOT NULL,
    storage    TEXT NOT NULL,           -- Name (gemeinsamer Storage) bzw. node/name
    ts         INTEGER NOT NULL,
    used       INTEGER NOT NULL,
    total      INTEGER NOT NULL,
    PRIMARY KEY (cluster_id, storage, ts)
);

-- Windows-Programmkatalog (winget / Chocolatey) für Windows-Baupläne
CREATE TABLE IF NOT EXISTS win_programs (
    manager    TEXT NOT NULL,                  -- winget | choco
    package_id TEXT NOT NULL,
    label      TEXT NOT NULL DEFAULT '',
    category   TEXT NOT NULL DEFAULT 'Allgemein',
    created_at INTEGER NOT NULL,
    PRIMARY KEY (manager, package_id)
);

-- Paketkatalog: Pakete, die installiert werden dürfen (Auswahl statt Freitext)
CREATE TABLE IF NOT EXISTS package_catalog (
    name        TEXT PRIMARY KEY,
    label       TEXT NOT NULL DEFAULT '',
    category    TEXT NOT NULL DEFAULT 'Allgemein',
    rpm_name    TEXT NOT NULL DEFAULT '',     -- Name auf dnf/yum/zypper-Systemen, falls abweichend
    description TEXT NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS vm_templates (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL UNIQUE,          -- Kennung für die API, z. B. ubuntu-24.04-klein
    title       TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    enabled     INTEGER NOT NULL DEFAULT 1,
    config_json TEXT NOT NULL,                 -- Umgebung, Node, Template, Größen, Grenzen, Profil, Verwaltung
    created_at  INTEGER NOT NULL
);

-- Registrierungen, die auf Freigabe durch einen Admin warten (nur bei aktivierter Host-Freigabe)
CREATE TABLE IF NOT EXISTS pending_hosts (
    id               TEXT PRIMARY KEY,
    machine_id       TEXT NOT NULL,
    hostname         TEXT NOT NULL,
    token_hash       TEXT NOT NULL UNIQUE,
    profile          TEXT,
    existing_host_id TEXT,                  -- gesetzt = bekannter Host meldet sich neu an
    remote_addr      TEXT,
    info_json        TEXT NOT NULL DEFAULT '{}',
    first_seen       INTEGER NOT NULL,
    last_seen        INTEGER NOT NULL
);

-- Zeitpläne: legen zu festen Zeiten Jobs an (z. B. Sicherheitsupdates jede Nacht 03:00)
CREATE TABLE IF NOT EXISTS schedules (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL,
    enabled     INTEGER NOT NULL DEFAULT 1,
    job_type    TEXT NOT NULL,
    params_json TEXT NOT NULL DEFAULT '{}',
    target      TEXT NOT NULL,              -- wie Massenaktion: all | security | updates | reboot | profile | ...
    profile     TEXT NOT NULL DEFAULT '',
    days        TEXT NOT NULL,              -- Wochentage 0=Mo … 6=So, kommagetrennt
    time        TEXT NOT NULL,              -- HH:MM in der eingestellten Zeitzone
    last_run    INTEGER,
    last_result TEXT NOT NULL DEFAULT '',
    created_by  TEXT,
    created_at  INTEGER NOT NULL
);

-- Wartungsfenster: bestimmte Jobarten werden nur innerhalb des Fensters ausgeliefert
CREATE TABLE IF NOT EXISTS maintenance_windows (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL,
    enabled     INTEGER NOT NULL DEFAULT 1,
    profile     TEXT NOT NULL DEFAULT '',   -- leer = alle Hosts
    days        TEXT NOT NULL,
    start       TEXT NOT NULL,              -- HH:MM
    duration    INTEGER NOT NULL,           -- Minuten
    job_types   TEXT NOT NULL,              -- kommagetrennt, z. B. reboot,upgrade
    created_by  TEXT,
    created_at  INTEGER NOT NULL
);

-- Vorab registrierte Maschinen (MAC -> Hostname/Profil) für Zero-Touch.
CREATE TABLE IF NOT EXISTS machines (
    mac        TEXT PRIMARY KEY,
    hostname   TEXT NOT NULL,
    profile    TEXT,
    notes      TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    last_boot  INTEGER,
    installed_at INTEGER,          -- gesetzt, sobald eine Installation abgeschlossen wurde
    reinstall  INTEGER NOT NULL DEFAULT 0  -- 1 = beim nächsten PXE-Boot neu installieren
);

-- Veraltete Programme (Windows: winget, macOS: Homebrew-Katalog), siehe appupdates.py
CREATE TABLE IF NOT EXISTS app_updates (
    host_id    TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    app_id     TEXT NOT NULL DEFAULT '',      -- winget-ID bzw. Homebrew-Cask
    installed  TEXT NOT NULL DEFAULT '',
    available  TEXT NOT NULL DEFAULT '',
    source     TEXT NOT NULL DEFAULT '',      -- winget | homebrew
    risky      INTEGER NOT NULL DEFAULT 0,
    first_seen INTEGER NOT NULL,
    PRIMARY KEY (host_id, name)
);
CREATE TABLE IF NOT EXISTS cask_catalog (
    app      TEXT PRIMARY KEY,                -- Programmname klein, ohne .app
    token    TEXT NOT NULL,
    version  TEXT NOT NULL,
    name     TEXT NOT NULL DEFAULT '',
    homepage TEXT NOT NULL DEFAULT ''
);

-- Sicherheitsrelevante Einträge aus den Protokollen der Hosts (Anmeldungen, Konten, Virenschutz …), siehe seclog.py
CREATE TABLE IF NOT EXISTS host_seclog (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id   TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    ts        INTEGER NOT NULL,
    kind      TEXT NOT NULL,
    severity  TEXT NOT NULL DEFAULT 'info',
    user      TEXT NOT NULL DEFAULT '',
    source    TEXT NOT NULL DEFAULT '',       -- z. B. Absender-IP
    message   TEXT NOT NULL,
    received  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_host_seclog ON host_seclog(host_id, ts);

-- Geräte der App (iPhone/iPad, später Android): je Gerät ein Geräte-Token (volle Rechte des Benutzers) und ein
-- Feed-Token (darf nur Meldungen lesen), dazu die Push-Einstellungen (siehe appdevices.py)
CREATE TABLE IF NOT EXISTS devices (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    platform        TEXT NOT NULL DEFAULT 'ios',
    model           TEXT NOT NULL DEFAULT '',
    app_version     TEXT NOT NULL DEFAULT '',
    token_id        INTEGER NOT NULL REFERENCES api_tokens(id) ON DELETE CASCADE,
    feed_token_id   INTEGER REFERENCES api_tokens(id) ON DELETE SET NULL,
    push_enabled    INTEGER NOT NULL DEFAULT 1,
    events_json     TEXT NOT NULL DEFAULT '[]',       -- leer = alle Ereignisarten
    min_severity    TEXT NOT NULL DEFAULT 'warning',
    apns_token      TEXT NOT NULL DEFAULT '',
    apns_env        TEXT NOT NULL DEFAULT 'production',
    last_push_at    INTEGER,
    last_push_error TEXT NOT NULL DEFAULT '',
    stream_seen     INTEGER,                          -- Local Push / Live-Verbindung zuletzt aktiv
    created_at      INTEGER NOT NULL,
    last_seen       INTEGER,
    last_ip         TEXT NOT NULL DEFAULT ''
);

-- Ereignisse für die App (Feed, Push, Stream) – alle Ereignisse, unabhängig von E-Mail/Slack …, 30 Tage
CREATE TABLE IF NOT EXISTS app_events (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts        INTEGER NOT NULL,
    kind      TEXT NOT NULL,
    severity  TEXT NOT NULL,
    title     TEXT NOT NULL,
    body      TEXT NOT NULL DEFAULT '',
    host_id   TEXT,
    hostname  TEXT
);
CREATE INDEX IF NOT EXISTS idx_app_events_ts ON app_events(ts);

-- Git-Projekte auf Servern (gitprojects.py) und vom Agent gefundene Repositories unter git_roots
CREATE TABLE IF NOT EXISTS git_sets (               -- dasselbe Git-Projekt auf mehreren Maschinen (gitsets.py)
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT NOT NULL,
    url           TEXT NOT NULL,
    path          TEXT NOT NULL,
    run_as        TEXT NOT NULL DEFAULT '',
    branch        TEXT NOT NULL DEFAULT '',
    script        TEXT NOT NULL DEFAULT '',
    script_always INTEGER NOT NULL DEFAULT 0,
    script_clone  INTEGER NOT NULL DEFAULT 0,      -- Startskript auch gleich nach dem ersten Klonen
    script_timeout INTEGER NOT NULL DEFAULT 600,
    script_root   INTEGER NOT NULL DEFAULT 0,
    interval_min  INTEGER NOT NULL DEFAULT 15,
    action        TEXT NOT NULL DEFAULT 'notify',
    checks        TEXT NOT NULL DEFAULT '',
    rolling       INTEGER NOT NULL DEFAULT 1,      -- 1 = eine Maschine nach der anderen aktualisieren
    roll_json     TEXT NOT NULL DEFAULT '{}',      -- laufender bzw. letzter Durchgang
    notified_sha  TEXT NOT NULL DEFAULT '',
    created_at    INTEGER NOT NULL,
    created_by    TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS git_projects (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id       TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    path          TEXT NOT NULL,
    run_as        TEXT NOT NULL DEFAULT '',
    branch        TEXT NOT NULL DEFAULT '',
    script        TEXT NOT NULL DEFAULT '',
    script_always INTEGER NOT NULL DEFAULT 0,
    script_clone  INTEGER NOT NULL DEFAULT 0,      -- Startskript auch gleich nach dem ersten Klonen
    script_timeout INTEGER NOT NULL DEFAULT 600,
    script_root   INTEGER NOT NULL DEFAULT 0,
    interval_min  INTEGER NOT NULL DEFAULT 15,
    action        TEXT NOT NULL DEFAULT 'notify',
    status_json   TEXT NOT NULL DEFAULT '{}',
    checked_at    INTEGER,
    last_pull_at  INTEGER,
    last_pull_ok  INTEGER,
    last_job_id   INTEGER,
    notified_sha  TEXT NOT NULL DEFAULT '',
    clone_url     TEXT NOT NULL DEFAULT '',
    retry_count   INTEGER NOT NULL DEFAULT 0,      -- gescheiterte automatische Abgleiche in Folge
    retry_at      INTEGER NOT NULL DEFAULT 0,      -- nächster Versuch nach einem Fehlschlag (0 = keiner geplant)
    created_at    INTEGER NOT NULL,
    created_by    TEXT NOT NULL DEFAULT '',
    UNIQUE(host_id, path)
);
CREATE TABLE IF NOT EXISTS git_found (
    host_id    TEXT PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
    data_json  TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

-- Dienstzugang (serviceaccess.py): geprüfte Angaben und Ergebnis der Prüfung, höchstens einen Tag
CREATE TABLE IF NOT EXISTS service_access_checks (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id       TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    job_id        INTEGER,
    apply_job_id  INTEGER,
    spec_json     TEXT NOT NULL,                -- mit Skript, bis angewendet
    packages_json TEXT NOT NULL DEFAULT '[]',
    result_json   TEXT NOT NULL DEFAULT '',
    created_by    TEXT NOT NULL,
    created_at    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS pve_target_nodes (
    target_id   INTEGER NOT NULL,                -- Sicherungsziel (vm_backup_targets.id)
    host_id     TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    job_id      INTEGER,
    fingerprint TEXT NOT NULL DEFAULT '',        -- Stand der Einstellungen beim Einrichten (pvenodes.fingerprint)
    action      TEXT NOT NULL DEFAULT 'install',
    created_at  INTEGER NOT NULL,
    PRIMARY KEY (target_id, host_id)
);
-- Platz am Sicherungsziel je Ziel und Tag (targetspace.py): belegt von den Sicherungen, gesamt, frei (Bytes)
CREATE TABLE IF NOT EXISTS backup_target_space (
    target_id INTEGER NOT NULL,
    day       INTEGER NOT NULL,
    ts        INTEGER NOT NULL,
    used      INTEGER,
    total     INTEGER,
    free      INTEGER,
    PRIMARY KEY (target_id, day)
);
-- CIS-Abgleich (cis.py): Prüfinhalt je Produkt (Datastream gzip + Regel-Index), letztes Ergebnis je Host, Verlauf,
-- Ausnahmen (host_id '' = für alle Hosts)
CREATE TABLE IF NOT EXISTS cis_content (
    product     TEXT PRIMARY KEY,
    version     TEXT NOT NULL,
    sha256      TEXT NOT NULL,
    size        INTEGER NOT NULL,
    data        BLOB NOT NULL,
    rules       BLOB,
    profiles    TEXT NOT NULL DEFAULT '[]',
    imported_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS cis_results (
    host_id     TEXT PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
    scanned_at  INTEGER NOT NULL,
    product     TEXT NOT NULL,
    profile     TEXT NOT NULL,
    version     TEXT NOT NULL DEFAULT '',
    duration    INTEGER,
    job_id      INTEGER,
    counts_json TEXT NOT NULL DEFAULT '{}',
    rules_json  TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS cis_history (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id    TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    scanned_at INTEGER NOT NULL,
    profile    TEXT NOT NULL,
    passed     INTEGER NOT NULL,
    failed     INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS cis_history_host ON cis_history(host_id, scanned_at);
CREATE TABLE IF NOT EXISTS cis_exceptions (
    host_id    TEXT NOT NULL DEFAULT '',
    rule       TEXT NOT NULL,
    reason     TEXT NOT NULL,
    created_by TEXT,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (host_id, rule)
);
"""

GIT_STUCK_AFTER = 900      # so lange darf ein automatischer Git-Abgleich laufen, ehe er trotz „ausblenden“ erscheint
JOB_TYPES = {
    "refresh": "Inventar aktualisieren",
    "update_cache": "Paketquellen aktualisieren",
    "upgrade": "Updates installieren",
    "full_upgrade": "Vollständiges Upgrade (dist-upgrade)",
    "install": "Pakete installieren",
    "remove": "Pakete entfernen",
    "autoremove": "Unbenutzte Pakete entfernen",
    "reboot": "Neustart",
    "container_start": "Container starten",
    "container_stop": "Container stoppen",
    "container_restart": "Container neu starten",
    "compose_update": "Compose-Projekt aktualisieren (pull + up)",
    "image_prune": "Ungenutzte Images entfernen",
    "user_ensure": "Benutzer anlegen/aktualisieren",
    "user_edit": "Benutzer anlegen/bearbeiten",
    "user_remove": "Benutzer sperren/löschen",
    "service_access": "Dienstzugang (Konto für genau einen Befehl)",
    "linux_harden": "Grundschutz herstellen (Cloud-Image-Reste, SSH)",
    "cis_scan": "CIS-Abgleich (OpenSCAP, nur prüfen)",
    "service_set": "Dienste ein-/abschalten (laut Profil)",
    "locale_set": "Sprache und Tastatur setzen",
    "root_set": "root-Konto (Passwort, SSH-Anmeldung)",
    "firewall_enable": "Firewall einschalten (erreichbare Ports bleiben offen)",
    "nic_apply": "Zusätzliche Netzwerkkarte einrichten (mit Rückabwicklung)",
    "nic_remove": "Zusätzliche Netzwerkkarte entfernen",
    "network_apply": "Netzwerk anwenden (mit Rückabwicklung)",
    "agent_update": "Agent aktualisieren (signiert)",
    "cron_set": "Cronjob ändern",
    "git_status": "Git-Projekt abgleichen",
    "git_pull": "Git-Projekt aktualisieren (pull + Startskript)",
    "git_script": "Git: Startskript ausführen (ohne Pull)",
    "git_keygen": "Git: Deploy-Key anlegen",
    "git_clone": "Git-Projekt klonen",
    "git_roots_set": "Git: freigegebene Verzeichnisse setzen (agent.conf)",
    "autoupdate_set": "Automatische OS-Updates ein/aus",
    "win_harden": "Windows härten (Grundschutz-Fix)",
    "verify": "Funktionsprüfung (Dienste, Ports, URLs)",
    "ssh_password": "SSH-Anmeldung mit Passwort (an/aus)",
    "diagnose": "Log abrufen (Diagnose)",
    "pkg_search": "Paketquellen durchsuchen (nur lesen)",
    "time_set": "Zeit/NTP-Server einstellen",
    "win_install": "Windows-Programme installieren (winget/Chocolatey)",
    "mac_harden": "macOS härten (Grundschutz-Fix)",
    "app_update": "Veraltete Programme aktualisieren (winget)",
    "mac_notify": "Benutzer am Mac erinnern (Mitteilung)",
    "pve_backup_setup": "Sicherungsziel auf dem Proxmox-Node einrichten",
    "pve_restore_fetch": "Sicherung vom externen Ziel holen (Wiederherstellungstest)",
}

# Jobs, die der Windows-Agent kennt (andere lehnt er mit Begründung ab)
WINDOWS_JOB_TYPES = ("refresh", "upgrade", "reboot", "win_install", "agent_update", "verify", "autoupdate_set",
                     "diagnose", "win_harden", "app_update", "pkg_search")
# Jobs, die der macOS-Agent kennt (nur Clients)
MAC_JOB_TYPES = ("refresh", "upgrade", "reboot", "agent_update", "verify", "autoupdate_set", "diagnose", "mac_harden",
                 "mac_notify")


# Jobs, die Pakete verändern – betroffen von der Update-Sperre
UPDATE_JOB_TYPES = ("upgrade", "full_upgrade", "install", "remove", "autoremove", "app_update")

ROLES = {"viewer": "Betrachter", "operator": "Operator", "admin": "Admin"}
APP_TOKEN_DAYS = 90                   # Laufzeit der App-Tokens (Gerät, Feed); verlängert sich bei Nutzung

ROLE_LEVEL = {"viewer": 1, "operator": 2, "admin": 3}


def has_role(role: str | None, required: str) -> bool:
    return ROLE_LEVEL.get(role or "", 0) >= ROLE_LEVEL[required]


# Schnittstellen, deren Adressen auf vielen Hosts gleich sind (Docker, libvirt, …)
VIRTUAL_IFACE_RE = re.compile(r"^(docker\d*|br-[0-9a-f]+|veth.*|virbr\d*|cni\d*|flannel.*|cali.*|podman\d*|"
                              r"lxcbr\d*|lxdbr\d*|incusbr\d*|vnet\d*|kube-.*|tailscale\d*|zt.*)$")

PROFILE_TEXT_FIELDS = ("description", "os_id", "os_version", "kernel_pattern", "required_packages",
                       "forbidden_packages", "required_containers", "required_users", "forbidden_users",
                       "allowed_admins", "required_services", "forbidden_services", "expected_dns",
                       "firewall_required", "allowed_ports")


def _is_ip(value) -> bool:
    """Nur echte IP-Adressen übernehmen: Die gemeldete Adresse steht im SSH-Befehl zum Kopieren und geht an ping."""
    try:
        ipaddress.ip_address(value if isinstance(value, str) else "")
    except ValueError:
        return False
    return "%" not in value


def _route_ip(report: dict) -> str | None:
    """IPv4 der Schnittstelle mit der Default-Route – die Adresse, unter der der Host erreichbar ist
    (nicht die einer Docker-Brücke o. ä.)."""
    net = report.get("net") if isinstance(report.get("net"), dict) else {}
    dev = next((r.get("dev") for r in net.get("routes") or [] if isinstance(r, dict) and r.get("dst") == "default"
                and r.get("family", "inet") == "inet" and r.get("dev")), None)
    for i in net.get("interfaces") or []:
        if isinstance(i, dict) and i.get("name") == dev:
            for a in i.get("addresses") or []:
                if a.get("family") == "inet" and a.get("scope", "global") == "global" and a.get("address"):
                    return a["address"]
    return None


def subnet_of(address: str, prefix) -> str:
    try:
        return str(ipaddress.ip_interface(f"{address}/{int(prefix)}").network)
    except (ValueError, TypeError):
        return ""


def container_problem(c: dict) -> str:
    """Leerer String, wenn der Container in Ordnung ist, sonst eine Beschreibung."""
    state = (c.get("state") or "").lower()
    if (c.get("health") or "").lower() == "unhealthy":
        return "unhealthy"
    if state == "restarting":
        return "startet ständig neu"
    if state in ("exited", "dead") and c.get("exit_code") not in (0, None):
        return f"beendet mit Exit-Code {c.get('exit_code')}"
    return ""


_PG_SCHEMA = pgsql.Schema(SCHEMA)       # Spalten aus MIGRATIONS kommen nach der Klasse dazu


def now() -> int:
    return int(time.time())


# Fehlgeschlagene Jobs, die später auf demselben Host mit derselben Aktion und denselben Parametern erfolgreich liefen
# (z. B. „↻ erneut“), gelten als erledigt: nicht mehr als Fehlschlag zählen, nicht mehr rot zeigen.
# Proxmox-Nodes (Host, auf dem die VMs laufen – auch die von syschecker selbst) sind geschützt: syschecker führt dort
# nie Updates, Neustarts, Paket- oder Systemänderungen aus. Erlaubt sind lesende Aufträge und das Update des
# syschecker-Agents selbst (signiert geprüft; tauscht nur die Agent-Datei und startet den Agent-Dienst neu – System,
# Pakete und VMs bleiben unberührt), auch aus Zeitplänen; die Einrichtung von Sicherungszielen nur, wenn ein Admin sie
# für diesen Node ausdrücklich auslöst.
PVE_SAFE_JOBS = ("refresh", "verify", "diagnose", "agent_update")
# nur auf ausdrücklichen Auftrag eines Admins bzw. eines vom Admin angelegten Wiederherstellungstests; holt höchstens
# eine Sicherung in die Zwischenablage (mit Platzprüfung) – nie Updates, Neustarts oder Systemänderungen
PVE_EXPLICIT_JOBS = ("pve_backup_setup", "pve_restore_fetch")
PVE_REASON = ("Proxmox-Node – geschützt: syschecker führt hier keine Updates, Neustarts oder Änderungen aus "
              "(nur Inventar, Agent-Updates und, von Hand ausgelöst, die Einrichtung von Sicherungszielen)")
PVE_PACKAGES = ("pve-manager", "proxmox-ve")


def pve_job_allowed(jtype: str, explicit: bool = False) -> bool:
    return jtype in PVE_SAFE_JOBS or (explicit and jtype in PVE_EXPLICIT_JOBS)


RESOLVE_SQL = ("UPDATE jobs AS f SET resolved_by = (SELECT MIN(s.id) FROM jobs s WHERE s.host_id = f.host_id "
               "AND s.type = f.type AND s.params_json = f.params_json AND s.status = 'success' AND s.id > f.id) "
               "WHERE f.status = 'failed' AND EXISTS (SELECT 1 FROM jobs s WHERE s.host_id = f.host_id "
               "AND s.type = f.type AND s.params_json = f.params_json AND s.status = 'success' AND s.id > f.id)")


# Clients: Beginn der aktuellen Verbindung. Kam länger als SESSION_GAP kein Lebenszeichen (zugeklappt, VPN weg),
# beginnt mit dem nächsten eine neue – Zeitplan-Jobs, die in der Pause fällig wurden, warten danach noch kurz
SESSION_GAP = 300
ONLINE_SINCE_SQL = ("online_since = CASE WHEN last_seen IS NULL OR last_seen < ? THEN ? "
                    "ELSE COALESCE(online_since, last_seen) END")


def _natural(version: str) -> list:
    return [(0, int(t), "") if t.isdigit() else (1, 0, t) for t in re.findall(r"\d+|[A-Za-z]+", str(version or ""))]


def _one_per_name(packages: list) -> list:
    """Gleicher Name doppelt (macOS: Siri in /System/Applications und in CoreServices) – sonst gewänne je nach
    Reihenfolge mal der eine, mal der andere, und die Änderungsliste zeigte ständig „aktualisiert“ hin und her.
    Bevorzugt: Programme-Ordner, dann höhere Version, dann Pfad – immer derselbe Eintrag."""
    seen: dict = {}
    dup = False
    for p in packages:
        if isinstance(p, dict) and p.get("name"):
            k = (p["name"], p.get("arch", ""))
            dup = dup or k in seen
            seen.setdefault(k, []).append(p)
    if not dup:
        return packages

    def rank(p) -> int:
        path = str(p.get("path") or "")
        if re.match(r"^/(System/)?Applications/", path):
            return 0
        if re.match(r"^/Users/[^/]+/Applications/", path):
            return 1
        return 2 if path else 3
    out = []
    for group in seen.values():
        if len(group) == 1:
            out.append(group[0])
            continue
        top_rank = min(rank(p) for p in group)
        top = [p for p in group if rank(p) == top_rank]
        out.append(max(top, key=lambda p: (_natural(p.get("version")), str(p.get("path") or ""))))
    return out



def clip_output(output, limit=100000):
    """Job-Ausgabe begrenzen: Anfang und Ende behalten – am Ende stehen Ergebnis und Fehler."""
    if not output:
        return ""
    if len(output) <= limit:
        return output
    head = limit // 5
    return output[:head] + "\n[… gekürzt …]\n" + output[-(limit - head - 20):]

def _private(path: str) -> None:
    """Datenbankdatei (Zugangsdaten!) nur für den Benutzer des Servers lesbar; SQLite legt sie sonst mit 0644 an.
    -wal und -shm übernehmen die Rechte der Hauptdatei, vorhandene werden nachgezogen."""
    try:
        os.close(os.open(path, os.O_RDWR | os.O_CREAT, 0o600))
        for p in (path, f"{path}-wal", f"{path}-shm"):
            if os.path.exists(p) and os.stat(p).st_mode & 0o077:
                os.chmod(p, 0o600)
    except OSError as e:                       # gehört einem anderen Benutzer: weiter wie bisher
        logging.getLogger("syschecker").warning("Rechte von %s nicht änderbar: %s", path, e)


class Database:
    """Datenhaltung: SQLite-Datei (Standard) oder PostgreSQL (``SYSCHECKER_DATABASE_URL``, siehe pgsql.py)."""

    def __init__(self, path: str):
        self.lock = threading.RLock()
        self.path = path
        self._ro = None                     # zweite, nur lesende Verbindung für große Auswertungen
        self._ro_lock = threading.Lock()
        self.pg = pgsql.is_url(path)
        self.backend = "postgresql" if self.pg else "sqlite"
        if self.pg:
            self.conn = pgsql.Connection(path, _PG_SCHEMA)
            with self.lock:
                # mehrere Container/Server starten gleichzeitig: Schema nur einer auf einmal anlegen
                self.conn.execute(f"SELECT pg_advisory_lock({pgsql.TX_LOCK})")
                try:
                    for stmt in pgsql.HELPERS:
                        self.conn._raw(stmt)
                    self.conn.executescript(SCHEMA)
                    self.conn.execute("CREATE INDEX IF NOT EXISTS idx_hosts_token ON hosts(token_hash)")
                    self._migrate()
                finally:
                    self.conn.execute(f"SELECT pg_advisory_unlock({pgsql.TX_LOCK})")
            return
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            _private(path)
        self.conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None, timeout=30)
        self.conn.row_factory = sqlite3.Row
        with self.lock:
            self.conn.execute("PRAGMA foreign_keys = ON")
            if path != ":memory:":
                self.conn.execute("PRAGMA journal_mode = WAL")
                self.conn.execute("PRAGMA synchronous = NORMAL")    # unter WAL sicher, viel weniger fsyncs
            self.conn.executescript(SCHEMA)
            self.conn.execute("CREATE INDEX IF NOT EXISTS idx_hosts_token ON hosts(token_hash)")
            self._migrate()

    def columns(self, table: str) -> set[str]:
        if self.pg:
            return self.conn.columns(table)
        return {r[1] for r in self.conn.execute(f"PRAGMA table_info({table})")}

    def tables(self) -> list[str]:
        if self.pg:
            return self.conn.tables()
        return [r[0] for r in self.conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]

    def version(self) -> str:
        """Datenbank und Version, z. B. „PostgreSQL 16.4“ oder „SQLite 3.45.1“."""
        if self.pg:
            return "PostgreSQL " + self.conn.version().split()[0]
        return "SQLite " + sqlite3.sqlite_version

    # Spalten, die nach der ersten Version hinzugekommen sind (für bestehende Datenbanken)
    MIGRATIONS = [
        ("api_tokens", "kind", "TEXT NOT NULL DEFAULT ''"),          # '' persönlich, device (App), feed (nur Meldungen)
        ("teams", "member_users", "TEXT NOT NULL DEFAULT ''"),        # syschecker-Benutzer (Komma), E-Mail folgt
        ("teams", "webhooks_json", "TEXT NOT NULL DEFAULT '[]'"),     # [{type: slack|teams|webhook, url}]
        ("teams", "contact", "TEXT NOT NULL DEFAULT ''"),             # gilt für Hosts ohne eigenen Ansprechpartner
        ("users", "theme", "TEXT NOT NULL DEFAULT ''"),
        ("users", "expires_at", "INTEGER"),                             # Ablauf des Kontos (leer = nie), siehe userexpiry.py
        ("users", "expires_action", "TEXT NOT NULL DEFAULT ''"),        # disable | delete
        ("users", "language", "TEXT NOT NULL DEFAULT ''"),              # '' = Standardsprache des Servers, de, en
        ("users", "timezone", "TEXT NOT NULL DEFAULT ''"),              # '' = automatisch (Browser), sonst IANA-Name
        ("jobs", "heartbeat_at", "INTEGER"),                           # letztes Lebenszeichen des Agents zu diesem Job
        ("jobs", "resolved_by", "INTEGER"),                            # fehlgeschlagen, aber später erfolgreich wiederholt
        ("jobs", "resolved_note", "TEXT NOT NULL DEFAULT ''"),          # von Hand erledigt: von wem (resolved_by = id)
        ("jobs", "resolved_at", "INTEGER"),
        ("tasks", "resolved_by", "TEXT"),                               # fehlgeschlagene Server-Aufgabe von Hand erledigt
        ("tasks", "resolved_at", "INTEGER"),
        ("updates", "cves", "TEXT NOT NULL DEFAULT ''"),              # Windows Update: CVE-Nummern, Komma-getrennt
        ("updates", "severity", "TEXT NOT NULL DEFAULT ''"),          # Windows Update: MsrcSeverity
        ("schedules", "role", "TEXT NOT NULL DEFAULT ''"),               # nur server / client / leer = beide
        ("hosts", "role", "TEXT NOT NULL DEFAULT 'server'"),           # server | client (clients.py)
        ("hosts", "role_manual", "INTEGER NOT NULL DEFAULT 0"),          # 1 = Rolle von Hand gesetzt
        ("hosts", "enrolled_as", "TEXT NOT NULL DEFAULT ''"),            # client = über Client-Token registriert
        ("hosts", "orphan_notified", "INTEGER NOT NULL DEFAULT 0"),
        ("pending_hosts", "enrolled_as", "TEXT NOT NULL DEFAULT ''"),
        ("enroll_tokens", "role", "TEXT NOT NULL DEFAULT ''"),           # client = Einmal-Token für einen Client
        ("vm_policies", "restore_storage", "TEXT NOT NULL DEFAULT ''"),   # Wiederherstellungstest: Ziel-Storage
        ("vm_policies", "restore_count", "INTEGER NOT NULL DEFAULT 1"),   # … VMs je Lauf
        ("vm_policies", "restore_timeout", "INTEGER NOT NULL DEFAULT 300"),  # … Wartezeit auf das Gastsystem (s)               # Design: '' = wie System, light, dark
        ("vm_policies", "target1_id", "INTEGER"),
        ("vm_policies", "last_task_id", "INTEGER"),                     # letzter Lauf als Server-Aufgabe
        ("vm_backup_now", "task_id", "INTEGER"),
        ("vm_restores", "task_id", "INTEGER"),
        ("vm_moves", "task_id", "INTEGER"),
        ("proxmox_vms", "guest_json", "TEXT"),                       # QEMU-Guest-Agent (nur lesend)
        ("vm_policies", "target2_id", "INTEGER"),
        ("vm_policies", "waiting_since", "INTEGER NOT NULL DEFAULT 0"),   # wartet auf das Upload-Zeitfenster
        ("hosts", "held_count", "INTEGER NOT NULL DEFAULT 0"),
        ("vm_policies", "restore_source", "INTEGER NOT NULL DEFAULT 0"),  # Wiederherstellungstest: 0 = Proxmox, sonst Ziel   # Updates zurückgestellt (gestaffelt/zurückgehalten)
        ("hosts", "agent_server_url", "TEXT"),
        ("proxmox_vms", "ostype", "TEXT NOT NULL DEFAULT ''"),      # z. B. l26, win11, win2k22
        ("proxmox_vms", "cputype", "TEXT NOT NULL DEFAULT ''"),      # leer = Proxmox-Standard (kvm64 bzw. ab PVE 8 x86-64-v2-AES)
        ("proxmox_vms", "ip_guest", "TEXT NOT NULL DEFAULT ''"),     # vom QEMU-Guest-Agent bzw. Cloud-Init
        ("proxmox_vms", "ip_manual", "TEXT NOT NULL DEFAULT ''"),    # fest an der VM eingetragen (für Ping)
        ("proxmox_vms", "ping_ms", "REAL"),
        ("proxmox_vms", "ping_ok_at", "INTEGER"),
        ("proxmox_vms", "ping_checked_at", "INTEGER"),
        ("proxmox_vms", "ping_alert", "INTEGER NOT NULL DEFAULT 0"),
        ("proxmox_vms", "adopted", "INTEGER NOT NULL DEFAULT 0"),     # ohne Agent in der Serverliste geführt
        ("proxmox_vms", "down_since", "INTEGER"),                    # lief und ist seitdem aus (vmwatch.py)
        ("proxmox_vms", "down_alert", "INTEGER NOT NULL DEFAULT 0"),  # 1 = unerwartet, gemeldet
        ("proxmox_vms", "team_id", "INTEGER"),                       # verantwortliches Team, solange kein Agent darauf läuft
        ("notifications", "vm_ref", "TEXT NOT NULL DEFAULT ''"),      # Meldung zu einer VM: <cluster_id>/<vmid>
        ("alerts", "vm_ref", "TEXT NOT NULL DEFAULT ''"),
        ("app_events", "client", "INTEGER NOT NULL DEFAULT 0"),       # 1 = Meldung eines Clients
        ("devices", "push_clients", "INTEGER NOT NULL DEFAULT 1"),    # 0 = keine Mitteilungen zu Clients
        ("proxmox_vms", "auto_start", "INTEGER NOT NULL DEFAULT 0"),  # 1 = nach unerwartetem Ausfall wieder starten
        ("proxmox_vms", "auto_start_at", "INTEGER"),                 # letzter automatischer Start (auch gescheitert)
        ("proxmox_vms", "auto_start_note", "TEXT NOT NULL DEFAULT ''"),  # Ergebnis bzw. worauf er wartet
        ("proxmox_vms", "down_note", "TEXT NOT NULL DEFAULT ''"),     # wer sie ausgeschaltet hat bzw. was gleichzeitig lief
        ("jobs", "note", "TEXT"),                     # Beschreibung (z. B. bei Fix-Entwürfen)       # Adresse, über die der Agent den Server erreicht
        ("hosts", "container_count", "INTEGER NOT NULL DEFAULT 0"),
        ("hosts", "container_problems", "INTEGER NOT NULL DEFAULT 0"),
        ("hosts", "container_updates", "INTEGER NOT NULL DEFAULT 0"),
        ("profiles", "required_containers", "TEXT NOT NULL DEFAULT ''"),
        ("hosts", "offline_notified", "INTEGER NOT NULL DEFAULT 0"),
        ("hosts", "added_count", "INTEGER NOT NULL DEFAULT 0"),
        ("hosts", "user_count", "INTEGER NOT NULL DEFAULT 0"),
        ("hosts", "admin_count", "INTEGER NOT NULL DEFAULT 0"),
        ("hosts", "service_count", "INTEGER NOT NULL DEFAULT 0"),
        ("packages", "manual", "INTEGER"),
        ("packages", "added", "INTEGER NOT NULL DEFAULT 0"),
        ("profiles", "required_users", "TEXT NOT NULL DEFAULT ''"),
        ("profiles", "forbidden_users", "TEXT NOT NULL DEFAULT ''"),
        ("profiles", "allowed_admins", "TEXT NOT NULL DEFAULT ''"),
        ("profiles", "required_services", "TEXT NOT NULL DEFAULT ''"),
        ("profiles", "forbidden_services", "TEXT NOT NULL DEFAULT ''"),
        ("profiles", "expected_dns", "TEXT NOT NULL DEFAULT ''"),
        ("profiles", "firewall_required", "TEXT NOT NULL DEFAULT ''"),
        ("profiles", "allowed_ports", "TEXT NOT NULL DEFAULT ''"),
        ("users", "mfa_method", "TEXT NOT NULL DEFAULT ''"),  # '' | totp | email
        ("users", "totp_secret", "TEXT"),
        ("users", "totp_pending", "TEXT"),
        ("users", "totp_last_counter", "INTEGER"),
        ("users", "mfa_email_code", "TEXT"),
        ("users", "mfa_email_expires", "INTEGER"),
        ("users", "mfa_attempts", "INTEGER NOT NULL DEFAULT 0"),
        ("hosts", "ping_ms", "REAL"),
        ("hosts", "ping_ok_at", "INTEGER"),
        ("hosts", "ping_checked_at", "INTEGER"),
        ("hosts", "fw_type", "TEXT"),
        ("hosts", "fw_active", "INTEGER"),
        ("git_projects", "script_root", "INTEGER NOT NULL DEFAULT 0"),
        ("git_projects", "retry_count", "INTEGER NOT NULL DEFAULT 0"),
        ("git_projects", "retry_at", "INTEGER NOT NULL DEFAULT 0"),
        ("hosts", "fw_default_in", "TEXT"),
        ("hosts", "fw_rule_count", "INTEGER NOT NULL DEFAULT 0"),
        ("hosts", "exposed_ports", "INTEGER NOT NULL DEFAULT 0"),
        ("listening_ports", "exposure", "TEXT NOT NULL DEFAULT ''"),
        ("listening_ports", "exposure_detail", "TEXT NOT NULL DEFAULT ''"),
        ("listening_ports", "container", "TEXT NOT NULL DEFAULT ''"),
        ("host_plans", "enroll_token", "TEXT NOT NULL DEFAULT ''"),  # Einmal-Token, leer = verbraucht
        ("jobs", "immediate", "INTEGER NOT NULL DEFAULT 0"),  # 1 = Wartungsfenster ignorieren
        ("users", "failed_logins", "INTEGER NOT NULL DEFAULT 0"),
        ("packages", "source", "TEXT"),            # Quellpaket, falls abweichend vom Paketnamen
        ("hosts", "vuln_count", "INTEGER NOT NULL DEFAULT 0"),
        ("hosts", "cron_count", "INTEGER NOT NULL DEFAULT 0"),
        ("hosts", "autoupdate_tool", "TEXT"),
        ("hosts", "autoupdate_enabled", "INTEGER"),          # NULL = unbekannt
        ("hosts", "autoupdate_detail", "TEXT"),
        ("hosts", "update_lock", "INTEGER NOT NULL DEFAULT 0"),
        ("hosts", "update_lock_reason", "TEXT"),
        ("hosts", "cron_edit", "INTEGER NOT NULL DEFAULT 0"),   # Agent erlaubt das Ändern von Cron-Befehlen
        ("packages", "source_version", "TEXT"),
        ("users", "locked_until", "INTEGER"),
        ("jobs", "pre_snapshot", "TEXT NOT NULL DEFAULT ''"),   # Proxmox-Snapshot vor Updates: pending|ok:…|reused:…|failed:…
        ("jobs", "pre_snapshot_at", "INTEGER"),
        ("jobs", "lock_wait_since", "INTEGER"),
        ("jobs", "auto_retry_id", "INTEGER"),                          # wegen VM-Sperre gescheitert: automatisch neu als                        # VM gesperrt (Backup …): wartet seit
        ("proxmox_vms", "smbios_uuid", "TEXT NOT NULL DEFAULT ''"),
        ("updates", "first_seen", "INTEGER"),                         # seit wann das Update ansteht
        ("updates", "held_back", "TEXT NOT NULL DEFAULT ''"),        # phased (Ubuntu verteilt gestaffelt) | kept_back
        ("notifications", "done_channels", "TEXT NOT NULL DEFAULT ''"),   # erfolgreich zugestellt über …
        ("schedules", "group_name", "TEXT NOT NULL DEFAULT ''"),
        ("schedules", "waves_json", "TEXT NOT NULL DEFAULT ''"),     # leer = alle auf einmal
        ("users", "host_groups", "TEXT NOT NULL DEFAULT ''"),      # leer = alle Hosts; sonst nur diese Gruppen
        ("users", "source", "TEXT NOT NULL DEFAULT 'local'"),     # local | ldap | oidc
        ("rollouts", "checks_json", "TEXT NOT NULL DEFAULT ''"),  # Funktionsprüfung nach jedem Host
        ("git_projects", "checks", "TEXT NOT NULL DEFAULT ''"),    # Funktionsprüfung nach dem Update (Zeilen)
        ("git_projects", "set_id", "INTEGER"),                       # gehört zu git_sets (gleiche Einstellungen)
        ("git_projects", "script_clone", "INTEGER NOT NULL DEFAULT 0"),   # Startskript gleich nach dem Klonen
        ("git_sets", "script_clone", "INTEGER NOT NULL DEFAULT 0"),
        ("git_projects", "wait_job_id", "INTEGER"),                  # Einrichten wartet auf diesen Job (Git installieren)
        ("git_projects", "guard_block_sha", "TEXT NOT NULL DEFAULT ''"),  # zurückgespielter Stand: nicht automatisch erneut
        ("rollout_hosts", "verify_job_id", "INTEGER"),
        ("rollout_hosts", "verify_params", "TEXT NOT NULL DEFAULT ''"),
        ("schedules", "checks_json", "TEXT NOT NULL DEFAULT ''"),
        ("hosts", "maintenance_until", "INTEGER"),                # Wartungsmodus: keine Meldungen bis dahin
        ("hosts", "maintenance_reason", "TEXT"),
        ("hosts", "maintenance_by", "TEXT"),
        ("hosts", "baseline_score", "INTEGER"),                   # Sicherheits-Grundcheck 0–100
        ("host_users", "disabled", "INTEGER"),                    # Konto gesperrt (NULL = Agent vor 0.11.38)
        ("hosts", "team_id", "INTEGER"),                          # verantwortliches Team (direkt)
        ("hosts", "contact", "TEXT NOT NULL DEFAULT ''"),         # Ansprechpartner
        ("hosts", "location", "TEXT NOT NULL DEFAULT ''"),        # Standort (Rechenzentrum, Rack, Raum …)
        ("hosts", "notes", "TEXT NOT NULL DEFAULT ''"),
        ("host_groups", "team_id", "INTEGER"),                    # Team für alle Hosts der Gruppe
        ("hosts", "health_crit", "INTEGER NOT NULL DEFAULT 0"),
        ("hosts", "health_warn", "INTEGER NOT NULL DEFAULT 0"),
        ("hosts", "outdated_apps", "INTEGER NOT NULL DEFAULT 0"),           # veraltete Programme
        ("hosts", "inventory_no", "TEXT NOT NULL DEFAULT ''"),              # Inventarnummer
        ("hosts", "supplier", "TEXT NOT NULL DEFAULT ''"),                  # Händler: wo gekauft
        ("hosts", "purchase_date", "TEXT NOT NULL DEFAULT ''"),             # JJJJ-MM-TT
        ("hosts", "warranty_until", "TEXT NOT NULL DEFAULT ''"),            # JJJJ-MM-TT
        ("hosts", "pve_node", "INTEGER NOT NULL DEFAULT 0"),               # 1 = Proxmox-Node: geschützt (s. o.)
        ("packages", "path", "TEXT"),                  # macOS: Ort der App (system_profiler)
        ("packages", "bundle_id", "TEXT"),             # macOS: CFBundleIdentifier (für den Befehl zum Entfernen)
        ("packages", "size", "BIGINT"),                # Größe in Byte (macOS: du der App, Windows: EstimatedSize)
        ("tasks", "cancel_requested", "INTEGER NOT NULL DEFAULT 0"),   # „Abbrechen“ geklickt (Server-Aufgaben)
        ("hosts", "online_since", "INTEGER"),          # Beginn der aktuellen Verbindung (nach > 5 min Pause neu)
        ("metric_samples", "cpu_max", "REAL"),          # Minutenwerte vom Agent (alle 10–30 s gemessen): Spitze
        ("metric_samples", "mem_max", "REAL"),
        ("vm_policy_runs", "duration", "INTEGER"),      # Sekunden für diese VM (Sicherung und Upload)
        ("vm_policy_runs", "uploaded", "BIGINT"),       # hochgeladene Byte (externe Ziele), NULL = unbekannt
        ("vm_policy_runs", "total", "BIGINT"),          # Größe der Sicherung dazu
        ("backup_target_space", "source", "TEXT NOT NULL DEFAULT ''"),   # api | df | about | '' (alt/unbekannt)
    ]

    def _migrate(self) -> None:
        if self.pg:
            return self._add_columns()
        with self.tx():                     # in einem Rutsch: sonst schreibt SQLite je Spalte einzeln auf die Platte
            self._add_columns()

    def _add_columns(self) -> None:
        known: dict[str, set[str]] = {}
        for table, column, decl in self.MIGRATIONS:
            cols = known.setdefault(table, self.columns(table))
            if column not in cols:
                if self.pg:
                    self.conn._raw(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {column} {pgsql.column_type(decl)}")
                else:
                    self.conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {decl}")
                cols.add(column)
        # Fehlschläge, die schon vor dieser Version erfolgreich wiederholt wurden, als erledigt markieren
        self.conn.execute(RESOLVE_SQL + " AND f.resolved_by IS NULL", ())
        # Proxmox-Nodes: feste Kategorie ohne Profil (nur Abgleich) – früher zugeordnete Profile entfernen
        if {"profile", "pve_node"} <= known.get("hosts", set()):
            self.conn.execute("UPDATE hosts SET profile = NULL WHERE pve_node = 1 AND profile IS NOT NULL", ())

    # -- Grundfunktionen ---------------------------------------------------

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        with self.lock:
            if self.pg:
                self.conn.begin()
                try:
                    yield self.conn
                except BaseException:
                    self.conn.rollback()
                    raise
                else:
                    self.conn.commit()
                return
            self.conn.execute("BEGIN")
            try:
                yield self.conn
            except BaseException:
                self.conn.execute("ROLLBACK")
                raise
            else:
                self.conn.execute("COMMIT")

    def query(self, sql: str, params: tuple | dict = ()) -> list[dict]:
        with self.lock:
            return [dict(r) for r in self.conn.execute(sql, params).fetchall()]

    def query_ro(self, sql: str, params: tuple | dict = ()) -> list[dict]:
        """Lange Lese-Abfragen (Auswertungen über alle Pakete) über eine eigene Verbindung – blockiert nicht die
        globale Sperre, unter der Lebenszeichen und Reports laufen."""
        if self.path == ":memory:":
            return self.query(sql, params)
        with self._ro_lock:
            if self._ro is None and self.pg:
                self._ro = pgsql.Connection(self.path, _PG_SCHEMA, readonly=True)
            if self._ro is None:
                self._ro = sqlite3.connect(f"file:{self.path}?mode=ro", uri=True, check_same_thread=False, timeout=30)
                self._ro.row_factory = sqlite3.Row
            return [dict(r) for r in self._ro.execute(sql, params).fetchall()]

    def one(self, sql: str, params: tuple | dict = ()) -> dict | None:
        with self.lock:
            row = self.conn.execute(sql, params).fetchone()
            return dict(row) if row else None

    def execute(self, sql: str, params: tuple | dict = ()) -> sqlite3.Cursor:
        with self.lock:
            return self.conn.execute(sql, params)

    # -- Settings ----------------------------------------------------------

    def get_setting(self, key: str) -> str | None:
        row = self.one("SELECT value FROM settings WHERE key = ?", (key,))
        return row["value"] if row else None

    def set_setting(self, key: str, value: str) -> None:
        self.execute("INSERT INTO settings(key, value) VALUES(?, ?) "
                     "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, value))

    # -- Hosts -------------------------------------------------------------

    def enroll_host(self, machine_id: str, hostname: str, token_hash: str, profile: str | None,
                    enrolled_as: str = "") -> str:
        existing = self.one("SELECT id, profile FROM hosts WHERE machine_id = ?", (machine_id,))
        if existing:
            self.execute("UPDATE hosts SET token_hash = ?, hostname = ?, profile = COALESCE(NULLIF(?, ''), profile), "
                         "enrolled_as = CASE WHEN ? != '' THEN ? ELSE enrolled_as END WHERE id = ?",
                         (token_hash, hostname, profile or "", enrolled_as, enrolled_as, existing["id"]))
            return existing["id"]
        host_id = str(uuid.uuid4())
        self.execute("INSERT INTO hosts(id, machine_id, hostname, token_hash, profile, first_seen, last_seen, "
                     "enrolled_as, role) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)",
                     (host_id, machine_id, hostname, token_hash, profile or None, now(), now(), enrolled_as,
                      "client" if enrolled_as == "client" else "server"))
        return host_id

    # -- Freigabe neuer Hosts ----------------------------------------------

    def add_pending(self, machine_id: str, hostname: str, token_hash: str, profile: str | None,
                    remote_addr: str = "", enrolled_as: str = "") -> dict:
        existing = self.one("SELECT id FROM hosts WHERE machine_id = ?", (machine_id,))
        self.execute("DELETE FROM pending_hosts WHERE machine_id = ?", (machine_id,))
        pid = existing["id"] if existing else str(uuid.uuid4())
        self.execute("INSERT INTO pending_hosts(id, machine_id, hostname, token_hash, profile, existing_host_id, "
                     "remote_addr, first_seen, last_seen, enrolled_as) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                     (pid, machine_id, hostname, token_hash, profile, existing["id"] if existing else None,
                      remote_addr, now(), now(), enrolled_as))
        return {"id": pid, "existing": bool(existing)}

    def pending_by_token(self, token_hash: str) -> dict | None:
        return self.one("SELECT * FROM pending_hosts WHERE token_hash = ?", (token_hash,))

    def touch_pending(self, pid: str, info: dict | None = None) -> None:
        if info is None:
            self.execute("UPDATE pending_hosts SET last_seen = ? WHERE id = ?", (now(), pid))
        else:
            self.execute("UPDATE pending_hosts SET last_seen = ?, info_json = ? WHERE id = ?",
                         (now(), json.dumps(info), pid))

    def list_pending(self) -> list[dict]:
        rows = self.query("SELECT * FROM pending_hosts ORDER BY first_seen DESC")
        for r in rows:
            r["info"] = json.loads(r.pop("info_json") or "{}")
        return rows

    def approve_pending(self, pid: str) -> str | None:
        """Übernimmt eine Registrierung in die Hostliste. Bekannte Hosts bekommen nur das neue Token."""
        p = self.one("SELECT * FROM pending_hosts WHERE id = ?", (pid,))
        if not p:
            return None
        with self.tx() as c:
            if p["existing_host_id"] and c.execute("SELECT 1 FROM hosts WHERE id = ?",
                                                   (p["existing_host_id"],)).fetchone():
                c.execute("UPDATE hosts SET token_hash = ?, hostname = ?, profile = COALESCE(?, profile), "
                          "last_seen = ?, enrolled_as = CASE WHEN ? != '' THEN ? ELSE enrolled_as END WHERE id = ?",
                          (p["token_hash"], p["hostname"], p["profile"], now(), p["enrolled_as"], p["enrolled_as"],
                           p["existing_host_id"]))
                host_id = p["existing_host_id"]
            else:
                host_id = p["id"]
                c.execute("INSERT INTO hosts(id, machine_id, hostname, token_hash, profile, first_seen, last_seen, "
                          "enrolled_as, role) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)",
                          (host_id, p["machine_id"], p["hostname"], p["token_hash"], p["profile"], p["first_seen"],
                           now(), p["enrolled_as"], "client" if p["enrolled_as"] == "client" else "server"))
            c.execute("DELETE FROM pending_hosts WHERE id = ?", (pid,))
        return host_id

    def reject_pending(self, pid: str) -> bool:
        return self.execute("DELETE FROM pending_hosts WHERE id = ?", (pid,)).rowcount > 0

    def host_by_token(self, token_hash: str) -> dict | None:
        return self.one("SELECT * FROM hosts WHERE token_hash = ?", (token_hash,))

    def get_host(self, host_id: str) -> dict | None:
        host = self.one("SELECT * FROM hosts WHERE id = ?", (host_id,))
        if host:
            host["facts"] = json.loads(host.pop("facts_json") or "{}")
        return host

    def recount_all_updates(self) -> int:
        """Beim Start: Zähler aller Hosts nach der aktuellen Regel (sonst bliebe ein alter Stand stehen, bis der Host
        das nächste Mal ein geändertes Inventar meldet)."""
        ids = [r["id"] for r in self.query("SELECT id FROM hosts")]
        with self.tx() as c:
            for hid in ids:
                recount_updates(c, hid)
        return len(ids)

    def list_hosts(self) -> list[dict]:
        return self.query("SELECT id, hostname, fqdn, profile, tags, os_id, os_version, os_pretty, kernel, arch, "
                          "pkg_manager, agent_version, primary_ip, uptime_seconds, reboot_required, package_count, "
                          "update_count, held_count, security_count, container_count, container_problems, container_updates, "
                          "added_count, user_count, admin_count, service_count, fw_type, fw_active, fw_default_in, "
                          "fw_rule_count, exposed_ports, ping_ms, ping_ok_at, ping_checked_at, vuln_count, "
                          "health_crit, health_warn, update_lock, update_lock_reason, pve_node, autoupdate_tool, autoupdate_enabled, "
                          "maintenance_until, maintenance_reason, baseline_score, team_id, contact, location, "
                          "role, role_manual, first_seen, last_seen, last_report FROM hosts "
                          "ORDER BY hostname COLLATE NOCASE")

    def delete_host(self, host_id: str) -> None:
        self.execute("DELETE FROM hosts WHERE id = ?", (host_id,))

    def update_host_meta(self, host_id: str, profile: str | None = None, tags: str | None = None) -> None:
        if profile is not None:          # Proxmox-Nodes: feste Kategorie ohne Profil (nur Abgleich)
            self.execute("UPDATE hosts SET profile = ? WHERE id = ? AND pve_node = 0", (profile or None, host_id))
        if tags is not None:
            self.execute("UPDATE hosts SET tags = ? WHERE id = ?", (tags, host_id))

    def touch_host(self, host_id: str) -> None:
        t = now()
        self.execute(f"UPDATE hosts SET {ONLINE_SINCE_SQL}, last_seen = ? WHERE id = ?", (t - SESSION_GAP, t, t, host_id))

    def store_report(self, host_id: str, report: dict[str, Any]) -> dict[str, Any]:
        """Speichert einen Agent-Report, protokolliert Paketänderungen und liefert Zustandswechsel
        (neue Sicherheitsupdates, Neustart nötig, Container-Probleme) für Benachrichtigungen."""
        ts = now()
        packages = report.get("packages") or []
        updates = report.get("updates") or []
        os_info = report.get("os") or {}
        kernel = (report.get("kernel") or {}).get("release", "")
        network = report.get("network") or []
        primary_ip = next((a for a in (_route_ip(report),
                                       *(n.get("address") for n in network if n.get("family") == "inet"),
                                       *(n.get("address") for n in network)) if a and _is_ip(a)), None)

        facts = {k: report.get(k) for k in (
            "kernel", "hardware", "disks", "network", "failed_units", "reboot_reasons",
            "held_packages", "boot_time", "collected_at", "agent_update_key", "resources", "certs", "windows", "macos", "console_user",
            "mobile")}
        facts.update(clean_health_facts(report))
        from .serviceaccess import clean_inventory
        facts.update(clean_inventory(report))
        facts["os"] = os_info
        net = report.get("net") if isinstance(report.get("net"), dict) else None
        if net:
            facts["net"] = {"interfaces": net.get("interfaces") or [], "routes": net.get("routes") or [],
                            "dns": net.get("dns") or {}, "firewall": net.get("firewall")}
        docker = report.get("docker")
        containers = []
        if isinstance(docker, dict):
            containers = [c for c in docker.get("containers") or [] if isinstance(c, dict) and c.get("name")]
            facts["docker"] = {k: docker.get(k) for k in ("available", "engine", "version", "api_version", "images",
                                                         "socket", "error")}
        for ct in containers:
            ct["problem"] = container_problem(ct)

        security_count = sum(1 for u in updates if u.get("security"))
        update_count = sum(1 for u in updates if update_counts(u))
        held_count = len(updates) - update_count            # zurückgestellt (gestaffelt bzw. zurückgehalten)
        changes: dict[str, Any] = {"installed": 0, "removed": 0, "changed": 0, "events": []}

        with self.tx() as c:
            prev = c.execute("SELECT reboot_required, last_report, primary_ip FROM hosts WHERE id = ?",
                             (host_id,)).fetchone()
            if prev and prev["last_report"] and prev["primary_ip"] and primary_ip and prev["primary_ip"] != primary_ip:
                changes["events"].append({"kind": "ip_changed", "old": prev["primary_ip"], "new": primary_ip})
            old_security = {r["name"] for r in c.execute(
                "SELECT name FROM updates WHERE host_id = ? AND security = 1", (host_id,))}
            old_containers = {r["name"]: dict(r) for r in c.execute(
                "SELECT name, problem, update_available FROM containers WHERE host_id = ?", (host_id,))}
            old = {(r["name"], r["arch"]): r["version"] for r in
                   c.execute("SELECT name, arch, version FROM packages WHERE host_id = ?", (host_id,))}
            packages = _one_per_name(packages)
            new = {(p["name"], p.get("arch", "")): p["version"] for p in packages if p.get("name")}
            pkg_flags = {(p["name"], p.get("arch", "")): (p.get("manual"), 1 if p.get("added") else 0,
                                                           str(p.get("source") or "")[:128] or None,
                                                           str(p.get("source_version") or "")[:128] or None,
                                                           str(p.get("path") or "")[:300] or None,
                                                           (str(p.get("bundle_id") or "")[:200] or None)
                                                           if re.fullmatch(r"[A-Za-z0-9.-]{3,200}", str(p.get("bundle_id") or ""))
                                                           else None,
                                                           _size(p.get("size")))
                         for p in packages if p.get("name")}
            had_inventory = c.execute("SELECT last_report FROM hosts WHERE id = ?",
                                      (host_id,)).fetchone()["last_report"] is not None
            # leere Paketliste bei vorhandenem Inventar = Abfrage auf dem Host fehlgeschlagen (dpkg/rpm gesperrt …):
            # Pakete und Updates dann behalten statt 2000 „entfernt“-Ereignisse und Drift zu erzeugen
            keep_packages = not new and bool(old)
            if keep_packages:
                new = old
                updates = [dict(r) for r in c.execute("SELECT name, arch, current_version, new_version, source, "
                                                      "security, cves, held_back FROM updates WHERE host_id = ?",
                                                      (host_id,))]
                security_count = sum(1 for u in updates if u["security"])
                update_count = sum(1 for u in updates if update_counts(u))
                held_count = len(updates) - update_count
                changes["packages_kept"] = True

            if had_inventory and not keep_packages:
                events = []
                for key, ver in new.items():
                    if key not in old:
                        events.append((host_id, ts, key[0], key[1], "installed", None, ver))
                        changes["installed"] += 1
                    elif old[key] != ver:
                        events.append((host_id, ts, key[0], key[1], "changed", old[key], ver))
                        changes["changed"] += 1
                for key, ver in old.items():
                    if key not in new:
                        events.append((host_id, ts, key[0], key[1], "removed", ver, None))
                        changes["removed"] += 1
                c.executemany("INSERT INTO package_events(host_id, ts, name, arch, action, old_version, new_version) "
                              "VALUES(?, ?, ?, ?, ?, ?, ?)", events)

            if not keep_packages:
                c.execute("DELETE FROM packages WHERE host_id = ?", (host_id,))
                c.executemany("INSERT OR REPLACE INTO packages(host_id, name, arch, version, manual, added, source, "
                              "source_version, path, bundle_id, size) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                              [(host_id, k[0], k[1], v,
                                None if pkg_flags[k][0] is None else (1 if pkg_flags[k][0] else 0), pkg_flags[k][1],
                                pkg_flags[k][2], pkg_flags[k][3], pkg_flags[k][4], pkg_flags[k][5], pkg_flags[k][6])
                               for k, v in new.items()])
                c.execute("UPDATE hosts SET added_count = ? WHERE id = ?",
                          (sum(1 for f in pkg_flags.values() if f[1]), host_id))
            self._store_inventory(c, host_id, report, ts, prev["last_report"] is not None, changes)
            au = report.get("autoupdate") if isinstance(report.get("autoupdate"), dict) else None
            if au is not None:
                c.execute("UPDATE hosts SET autoupdate_tool = ?, autoupdate_enabled = ?, autoupdate_detail = ? "
                          "WHERE id = ?", (str(au.get("tool") or "")[:40],
                                           None if au.get("enabled") is None else (1 if au.get("enabled") else 0),
                                           str(au.get("detail") or "")[:200], host_id))
            # seit wann ist ein Update offen? (bleibt erhalten, solange für das Paket ein Update ansteht)
            first_seen = {(r["name"], r["arch"]): r["first_seen"] for r in c.execute(
                "SELECT name, arch, first_seen FROM updates WHERE host_id = ?", (host_id,))}
            if not keep_packages:
                c.execute("DELETE FROM updates WHERE host_id = ?", (host_id,))
            c.executemany(
                "INSERT OR REPLACE INTO updates(host_id, name, arch, current_version, new_version, source, security, "
                "first_seen, cves, severity, held_back) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [(host_id, u["name"], u.get("arch", ""), u.get("current_version"), u.get("new_version", ""),
                  u.get("source"), 1 if u.get("security") else 0,
                  first_seen.get((u["name"], u.get("arch", ""))) or ts, _update_cves(u),
                  str(u.get("severity") or "")[:20].lower(),
                  u.get("held_back") if u.get("held_back") in ("phased", "kept_back") else "")
                 for u in updates if u.get("name")]
                if not keep_packages else [])
            c.execute(f"UPDATE hosts SET {ONLINE_SINCE_SQL} WHERE id = ?", (ts - SESSION_GAP, ts, host_id))
            c.execute(
                "UPDATE hosts SET hostname = ?, fqdn = ?, os_id = ?, os_version = ?, os_pretty = ?, kernel = ?, "
                "arch = ?, pkg_manager = ?, agent_version = ?, primary_ip = ?, uptime_seconds = ?, "
                "reboot_required = ?, package_count = ?, update_count = ?, security_count = ?, facts_json = ?, "
                "last_seen = ?, last_report = ?, profile = CASE WHEN pve_node = 1 THEN NULL "
                "ELSE COALESCE(profile, NULLIF(?, '')) END WHERE id = ?",
                (report.get("hostname") or "unknown", report.get("fqdn"), os_info.get("id"),
                 os_info.get("version_id"), os_info.get("pretty_name"), kernel, report.get("arch"),
                 report.get("package_manager"), report.get("agent_version"), primary_ip,
                 report.get("uptime_seconds"), 1 if report.get("reboot_required") else 0, len(new), update_count,
                 security_count, json.dumps(facts), ts, ts, report.get("profile") or "", host_id))
            c.execute("UPDATE hosts SET held_count = ? WHERE id = ?", (held_count, host_id))
            if not keep_packages:
                recount_updates(c, host_id)          # gleiche Regel wie beim Abgleich der Sicherheitsmeldungen
            # Proxmox-Node? Der Agent meldet es selbst; sonst am Paket erkennbar. Bleibt gesetzt (Schutz).
            if report.get("proxmox_node") or any((p or {}).get("name") in PVE_PACKAGES for p in packages):
                # feste Kategorie „Proxmox-Node“: nur Abgleich, kein Soll-Profil
                c.execute("UPDATE hosts SET pve_node = 1, profile = NULL WHERE id = ? AND pve_node = 0", (host_id,))
            if "docker" in report:  # ältere Agents senden das Feld nicht
                c.execute("DELETE FROM containers WHERE host_id = ?", (host_id,))
                c.executemany(
                    "INSERT OR REPLACE INTO containers(host_id, name, container_id, image, image_id, image_digest, "
                    "remote_digest, update_available, recreate_needed, state, status, health, exit_code, "
                    "restart_count, restart_policy, started_at, compose_project, compose_service, ports, problem) "
                    "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    [(host_id, ct["name"], ct.get("id"), ct.get("image"), ct.get("image_id"), ct.get("image_digest"),
                      ct.get("remote_digest"), 1 if ct.get("update_available") else 0,
                      1 if ct.get("recreate_needed") else 0, ct.get("state"), ct.get("status"), ct.get("health"),
                      ct.get("exit_code"), ct.get("restart_count"), ct.get("restart_policy"), ct.get("started_at"),
                      ct.get("compose_project"), ct.get("compose_service"), json.dumps(ct.get("ports") or []),
                      ct["problem"]) for ct in containers])
                c.execute("UPDATE hosts SET container_count = ?, container_problems = ?, container_updates = ? "
                          "WHERE id = ?", (len(containers), sum(1 for ct in containers if ct["problem"]),
                                           sum(1 for ct in containers if ct.get("update_available")
                                               or ct.get("recreate_needed")), host_id))

            # Zustandswechsel für Benachrichtigungen (nicht beim allerersten Report)
            if prev["last_report"] is not None:
                new_sec = sorted({u["name"] for u in updates if u.get("security")} - old_security)
                if new_sec:
                    changes["events"].append({"kind": "security", "packages": new_sec})
                if report.get("reboot_required") and not prev["reboot_required"]:
                    changes["events"].append({"kind": "reboot", "reasons": report.get("reboot_reasons") or []})
                for ct in containers:
                    before = old_containers.get(ct["name"]) or {}
                    if ct["problem"] and not before.get("problem"):
                        changes["events"].append({"kind": "container_problem", "container": ct["name"],
                                                  "problem": ct["problem"], "image": ct.get("image")})
                    elif not ct["problem"] and before.get("problem"):
                        changes["events"].append({"kind": "container_recovered", "container": ct["name"]})
                    if ct.get("update_available") and not before.get("update_available"):
                        changes["events"].append({"kind": "container_update", "container": ct["name"],
                                                  "image": ct.get("image")})

            # Verlauf: nur bei Änderung oder alle 6 h ein Eintrag (statt 288 gleicher Zeilen pro Tag)
            last = c.execute("SELECT ts, kernel, package_count, update_count, security_count FROM report_history "
                             "WHERE host_id = ? ORDER BY ts DESC LIMIT 1", (host_id,)).fetchone()
            if not last or ts - last["ts"] >= 6 * 3600 or \
                    (last["kernel"], last["package_count"], last["update_count"], last["security_count"]) != \
                    (kernel, len(new), update_count, security_count):
                c.execute("INSERT INTO report_history(host_id, ts, kernel, package_count, update_count, "
                          "security_count) VALUES(?, ?, ?, ?, ?, ?)",
                          (host_id, ts, kernel, len(new), update_count, security_count))
            # Historie auf ~90 Tage begrenzen
            c.execute("DELETE FROM report_history WHERE host_id = ? AND ts < ?", (host_id, ts - 90 * 86400))
        return changes

    def _store_inventory(self, c: sqlite3.Connection, host_id: str, report: dict, ts: int, track: bool,
                         changes: dict) -> None:
        """Dienste, Konten, IP-Adressen und offene Ports speichern und Änderungen protokollieren."""
        events: list[tuple] = []

        def diff(kind: str, old: dict, new: dict, describe=lambda v: v):
            for key in new.keys() - old.keys():
                events.append((host_id, ts, kind, key, "added", None, describe(new[key])))
            for key in old.keys() - new.keys():
                events.append((host_id, ts, kind, key, "removed", describe(old[key]), None))
            for key in new.keys() & old.keys():
                if old[key] != new[key]:
                    events.append((host_id, ts, kind, key, "changed", describe(old[key]), describe(new[key])))

        if isinstance(report.get("services"), list):
            svcs = [x for x in report["services"] if isinstance(x, dict) and x.get("name")]
            old = {r["name"]: r["enabled"] for r in c.execute(
                "SELECT name, enabled FROM services WHERE host_id = ?", (host_id,))}
            c.execute("DELETE FROM services WHERE host_id = ?", (host_id,))
            c.executemany("INSERT OR REPLACE INTO services(host_id, name, enabled, preset, active, sub, description) "
                          "VALUES(?, ?, ?, ?, ?, ?, ?)",
                          [(host_id, x["name"], x.get("enabled"), x.get("preset"), x.get("active"), x.get("sub"),
                            (x.get("description") or "")[:300]) for x in svcs])
            c.execute("UPDATE hosts SET service_count = ? WHERE id = ?", (len(svcs), host_id))
            # nur Aktivierung protokollieren (Laufzustand schwankt zu stark)
            if track:
                diff("service", {k: v for k, v in old.items() if v in ("enabled", "masked")},
                     {x["name"]: x.get("enabled") for x in svcs if x.get("enabled") in ("enabled", "masked")})

        if isinstance(report.get("users"), list):
            users = [u for u in report["users"] if isinstance(u, dict) and u.get("name")]
            old_rows = {r["name"]: dict(r) for r in c.execute(
                "SELECT name, uid, admin, password, ssh_keys FROM host_users WHERE host_id = ?", (host_id,))}
            c.execute("DELETE FROM host_users WHERE host_id = ?", (host_id,))
            c.executemany(
                "INSERT OR REPLACE INTO host_users(host_id, name, uid, gid, home, shell, groups, system, login, admin, "
                "password, ssh_keys, key_count, disabled) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [(host_id, u["name"], u.get("uid"), u.get("gid"), u.get("home"), u.get("shell"),
                  ",".join(u.get("groups") or []), 1 if u.get("system") else 0, 1 if u.get("login") else 0,
                  1 if u.get("admin") else 0, u.get("password") or "unknown", json.dumps(u.get("ssh_keys") or []),
                  len(u.get("ssh_keys") or []),
                  None if u.get("disabled") is None else 1 if u["disabled"] else 0) for u in users])
            c.execute("UPDATE hosts SET user_count = ?, admin_count = ? WHERE id = ?",
                      (sum(1 for u in users if u.get("login") and not u.get("system")),
                       sum(1 for u in users if u.get("admin")), host_id))
            if track:
                diff("user", {k: f"uid {v['uid']}" for k, v in old_rows.items()},
                     {u["name"]: f"uid {u.get('uid')}" for u in users})
                diff("admin", {k: "admin" for k, v in old_rows.items() if v["admin"]},
                     {u["name"]: "admin" for u in users if u.get("admin")})
                diff("ssh_key", {f"{k}:{key['fingerprint']}": key.get("comment", "") for k, v in old_rows.items()
                                 for key in json.loads(v["ssh_keys"] or "[]")},
                     {f"{u['name']}:{key['fingerprint']}": key.get("comment", "") for u in users
                      for key in u.get("ssh_keys") or []})
                for name, ev in ((e[3], e) for e in list(events) if e[2] == "admin" and e[4] == "added"):
                    changes["events"].append({"kind": "admin_added", "user": name})
                for e in events:
                    if e[2] == "user" and e[4] in ("added", "removed"):
                        changes["events"].append({"kind": "user_" + e[4], "user": e[3]})
                    if e[2] == "ssh_key" and e[4] == "added":
                        changes["events"].append({"kind": "ssh_key_added", "user": e[3].split(":", 1)[0],
                                                  "comment": e[6] or ""})

        if isinstance(report.get("cron"), list):
            crons = [x for x in report["cron"] if isinstance(x, dict) and x.get("id") and x.get("source")][:2000]
            old_cron = {f"{r['source']} {r['command'][:120]}": f"{r['schedule']}{'' if r['enabled'] else ' (aus)'}"
                        for r in c.execute("SELECT source, command, schedule, enabled FROM host_cron WHERE host_id = ?",
                                           (host_id,))}
            c.execute("DELETE FROM host_cron WHERE host_id = ?", (host_id,))
            c.executemany("INSERT OR REPLACE INTO host_cron(host_id, id, kind, source, line, user, schedule, command, "
                          "enabled, next_run, last_run) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                          [(host_id, str(x["id"])[:16], str(x.get("kind") or "crontab")[:10], str(x["source"])[:300],
                            int(x.get("line") or 0), str(x.get("user") or "")[:64], str(x.get("schedule") or "")[:100],
                            str(x.get("command") or "")[:1000], 1 if x.get("enabled") else 0,
                            x.get("next_run") or None, x.get("last_run") or None) for x in crons])
            c.execute("UPDATE hosts SET cron_count = ?, cron_edit = ? WHERE id = ?",
                      (sum(1 for x in crons if x.get("enabled")), 1 if report.get("cron_command_edit") else 0, host_id))
            if track:
                new_cron = {f"{x['source']} {str(x.get('command') or '')[:120]}":
                            f"{x.get('schedule')}{'' if x.get('enabled') else ' (aus)'}" for x in crons}
                before = len(events)
                diff("cron", old_cron, new_cron)
                for e in events[before:]:
                    if e[4] == "added":
                        changes["events"].append({"kind": "cron_added", "entry": e[3], "schedule": e[6]})

        net = report.get("net") if isinstance(report.get("net"), dict) else None
        if net is not None:
            old_ips = {f"{r['iface']} {r['address']}": f"/{r['prefix']}" for r in c.execute(
                "SELECT iface, address, prefix FROM ip_addresses WHERE host_id = ?", (host_id,))}
            rows = []
            for iface in net.get("interfaces") or []:
                if not isinstance(iface, dict) or iface.get("name") == "lo":
                    continue
                for a in iface.get("addresses") or []:
                    if not a.get("address") or a.get("scope") == "host":
                        continue
                    rows.append((host_id, iface["name"], a.get("family") or "", a["address"], a.get("prefix"),
                                 subnet_of(a["address"], a.get("prefix")), iface.get("mac") or "",
                                 a.get("scope") or "", 1 if a.get("dynamic") else 0,
                                 1 if VIRTUAL_IFACE_RE.match(iface["name"]) else 0))
            c.execute("DELETE FROM ip_addresses WHERE host_id = ?", (host_id,))
            c.executemany("INSERT OR REPLACE INTO ip_addresses(host_id, iface, family, address, prefix, network, mac, "
                          "scope, dynamic, virtual) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
            ports = [p for p in net.get("listening") or [] if isinstance(p, dict) and p.get("port") is not None]
            old_ports = {f"{r['proto']} {r['address']}:{r['port']}": r["process"] or "" for r in c.execute(
                "SELECT proto, address, port, process FROM listening_ports WHERE host_id = ? AND loopback = 0",
                (host_id,))}
            fw = net.get("firewall") if isinstance(net.get("firewall"), dict) else None
            docker = report.get("docker") if isinstance(report.get("docker"), dict) else {}
            exposure = firewall.analyze(fw, ports, docker.get("containers") or [])
            c.execute("DELETE FROM listening_ports WHERE host_id = ?", (host_id,))
            c.executemany("INSERT OR REPLACE INTO listening_ports(host_id, proto, address, port, process, loopback, "
                          "exposure, exposure_detail, container) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)",
                          [(host_id, p.get("proto"), p.get("address"), int(p["port"]), p.get("process") or "",
                            1 if p.get("loopback") else 0, p["exposure"], p["exposure_detail"], p["container"])
                           for p in exposure])
            c.execute("UPDATE hosts SET fw_type = ?, fw_active = ?, fw_default_in = ?, fw_rule_count = ?, "
                      "exposed_ports = ? WHERE id = ?",
                      ((fw.get("type") or fw.get("tool")) if fw else None, (1 if fw.get("active") else 0) if fw else None,
                       (fw or {}).get("default_incoming") if fw else None, len((fw or {}).get("rules") or []),
                       sum(1 for e in exposure if e["exposure"] in (firewall.OPEN, firewall.NO_FIREWALL,
                                                                   firewall.DOCKER)), host_id))
            if track and fw is not None:
                prev_facts = json.loads(c.execute("SELECT facts_json FROM hosts WHERE id = ?",
                                                  (host_id,)).fetchone()["facts_json"] or "{}")
                prev_fw = (prev_facts.get("net") or {}).get("firewall")
                if isinstance(prev_fw, dict):
                    before = len(events)
                    if "rules" in prev_fw or "rules" not in fw:     # erster Bericht mit Regeln: nicht alle „neu“
                        diff("firewall", {firewall.rule_key(r): "" for r in prev_fw.get("rules") or []},
                             {firewall.rule_key(r): "" for r in fw.get("rules") or []})
                    rule_changes = events[before:]
                    if bool(prev_fw.get("active")) != bool(fw.get("active")) or prev_fw.get("type") != fw.get("type"):
                        state = lambda f: f"{f.get('type')} {'aktiv' if f.get('active') else 'inaktiv'}"
                        events.append((host_id, ts, "firewall", "Status", "changed", state(prev_fw), state(fw)))
                        changes["events"].append({"kind": "firewall_status", "old": state(prev_fw),
                                                  "new": state(fw), "disabled": not fw.get("active")})
                    if rule_changes:
                        changes["events"].append({"kind": "firewall_rules",
                                                  "added": [e[3] for e in rule_changes if e[4] == "added"],
                                                  "removed": [e[3] for e in rule_changes if e[4] == "removed"]})
            if track:
                diff("ip", old_ips, {f"{r[1]} {r[3]}": f"/{r[4]}" for r in rows if not r[9]})
                new_ports = {f"{p.get('proto')} {p.get('address')}:{p['port']}": p.get("process") or ""
                             for p in ports if not p.get("loopback")}
                before = len(events)
                diff("port", {k: "" for k in old_ports}, {k: "" for k in new_ports})
                for e in events[before:]:
                    if e[4] == "added":
                        changes["events"].append({"kind": "port_opened", "port": e[3],
                                                  "process": new_ports.get(e[3], "")})

        if events:
            c.executemany("INSERT INTO inventory_events(host_id, ts, kind, name, action, old_value, new_value) "
                          "VALUES(?, ?, ?, ?, ?, ?, ?)", events)

    # -- Jobs --------------------------------------------------------------

    def create_job(self, host_id: str, jtype: str, params: dict | None = None, created_by: str = "",
                   immediate: bool = False, draft: bool = False, explicit: bool = False) -> int:
        """draft=True: Entwurf – wird erst nach „Ausführen“ (run_draft) an den Agent ausgeliefert.
        explicit=True: ein Admin hat den Auftrag für genau diesen Host ausgelöst (für geschützte Proxmox-Nodes)."""
        if jtype not in JOB_TYPES:
            raise ValueError(f"Unbekannter Job-Typ: {jtype}")
        pve = self.one("SELECT pve_node FROM hosts WHERE id = ?", (host_id,)) or {}
        if pve.get("pve_node") and not pve_job_allowed(jtype, explicit):
            # nie ausliefern – aber sichtbar unter Jobs, damit niemand rätselt
            cur = self.execute(
                "INSERT INTO jobs(host_id, type, params_json, created_at, created_by, immediate, status, finished_at, "
                "exit_code, output) VALUES(?, ?, ?, ?, ?, 0, 'failed', ?, 3, ?)",
                (host_id, jtype, json.dumps(params or {}), now(), created_by, now(), "Nicht ausgeführt. " + PVE_REASON))
            logging.getLogger("syschecker.db").warning("Auftrag %s für geschützten Proxmox-Node %s abgelehnt (%s)",
                                                       jtype, host_id, created_by)
            return int(cur.lastrowid)
        if jtype == "install" and (params or {}).get("packages"):
            # Katalog: RPM-Systeme bekommen den dort hinterlegten Paketnamen
            from .pkgcatalog import resolve
            row = self.one("SELECT pkg_manager FROM hosts WHERE id = ?", (host_id,)) or {}
            params = dict(params, packages=resolve(self, row.get("pkg_manager"), list(params["packages"])))
        cur = self.execute("INSERT INTO jobs(host_id, type, params_json, created_at, created_by, immediate, status) "
                           "VALUES(?, ?, ?, ?, ?, ?, ?)",
                           (host_id, jtype, json.dumps(params or {}), now(), created_by, 1 if immediate else 0,
                            "draft" if draft else "pending"))
        return int(cur.lastrowid)

    def run_draft(self, job_id: int) -> bool:
        cur = self.execute("UPDATE jobs SET status = 'pending', immediate = 1, created_at = ? "
                           "WHERE id = ? AND status = 'draft'", (now(), job_id))
        return cur.rowcount > 0

    def claim_jobs(self, host_id: str, deliver=None) -> list[dict]:
        """Ausstehende Jobs übernehmen. deliver(job) -> False hält einen Job zurück (Wartungsfenster)."""
        with self.tx() as c:
            rows = [dict(r) for r in c.execute(
                "SELECT id, type, params_json, immediate, pre_snapshot, pre_snapshot_at, lock_wait_since, created_at, "
                "created_by FROM jobs WHERE host_id = ? "
                "AND status = 'pending' "
                "ORDER BY id", (host_id,))]
            pve = (c.execute("SELECT pve_node FROM hosts WHERE id = ?", (host_id,)).fetchone() or [0])[0]
            if pve:                  # zweite Sicherung: was nicht erlaubt ist, wird nie ausgeliefert
                for r in [r for r in rows if r["type"] not in PVE_SAFE_JOBS + PVE_EXPLICIT_JOBS]:
                    c.execute("UPDATE jobs SET status = 'failed', exit_code = 3, finished_at = ?, output = ? WHERE id = ?",
                              (now(), "Nicht ausgeführt. " + PVE_REASON, r["id"]))
                rows = [r for r in rows if r["type"] in PVE_SAFE_JOBS + PVE_EXPLICIT_JOBS]
            rows = [r for r in rows if deliver is None or deliver(r)]
            rows = self._gate_min_agent(c, host_id, rows)
            # Nach einem Agent-Update startet der Agent neu – spätere Jobs bekommt erst die neue Version
            # (sonst blieben sie als „läuft“ hängen, weil die alte Version sie nie zurückmeldet)
            cut = next((i for i, r in enumerate(rows) if r["type"] == "agent_update"), None)
            if cut is not None:
                rows = rows[:cut + 1]
            for r in rows:
                c.execute("UPDATE jobs SET status = 'running', started_at = ? WHERE id = ?", (now(), r["id"]))
        return [{"id": r["id"], "type": r["type"], "params": json.loads(r["params_json"])} for r in rows]

    @staticmethod
    def _gate_min_agent(c, host_id: str, rows: list[dict]) -> list[dict]:
        """Jobs mit params.min_agent nur an einen Agent ab dieser Version: ältere ignorieren unbekannte Felder und
        täten sonst etwas anderes (z. B. alles holen statt nur bis zu einem Commit). Steht ein Agent-Update an,
        wartet der Job darauf; sonst schlägt er mit Hinweis fehl."""
        def ver(v):
            return tuple(int(x) for x in re.findall(r"\d+", str(v or "")))
        have = (c.execute("SELECT agent_version FROM hosts WHERE id = ?", (host_id,)).fetchone() or [""])[0]
        updating = any(r["type"] == "agent_update" for r in rows) or c.execute(
            "SELECT 1 FROM jobs WHERE host_id = ? AND type = 'agent_update' AND status = 'running'",
            (host_id,)).fetchone()
        out = []
        for r in rows:
            need = (json.loads(r["params_json"] or "{}") or {}).get("min_agent") if r["params_json"] else None
            if need and ver(have) < ver(need):
                if not updating:
                    c.execute("UPDATE jobs SET status = 'failed', exit_code = 3, finished_at = ?, output = ? "
                              "WHERE id = ?", (now(), f"Agent {have or '?'} ist zu alt für diesen Auftrag – "
                                               f"mindestens {need} nötig. Agent aktualisieren, dann erneut ausführen. "
                                               "(Nicht ausgeführt: ein älterer Agent würde etwas anderes tun.)",
                                               r["id"]))
                continue
            out.append(r)
        return out

    def finish_job(self, host_id: str, job_id: int, status: str, exit_code: int | None, output: str) -> bool:
        if status not in ("success", "failed"):
            status = "failed"
        cur = self.execute("UPDATE jobs SET status = ?, exit_code = ?, output = ?, finished_at = ? "
                           "WHERE id = ? AND host_id = ? AND status = 'running'",
                           (status, exit_code, clip_output(output), now(), job_id, host_id))
        if cur.rowcount and status == "success":
            self.resolve_failed_by(job_id)
        return cur.rowcount > 0

    def resolve_failed_by(self, job_id: int) -> int:
        """Frühere Fehlschläge derselben Aktion auf demselben Host als erledigt markieren (Wiederholung erfolgreich)."""
        job = self.one("SELECT host_id, type, params_json FROM jobs WHERE id = ?", (job_id,))
        if not job:
            return 0
        return self.execute("UPDATE jobs SET resolved_by = ? WHERE host_id = ? AND type = ? AND params_json = ? "
                            "AND status = 'failed' AND id < ? AND resolved_by IS NULL",
                            (job_id, job["host_id"], job["type"], job["params_json"], job_id)).rowcount

    # Fehlgeschlagene Jobs von Hand abschließen: „erledigt“ (bleibt in der Liste, zählt nicht mehr als Fehlschlag –
    # wie eine erfolgreiche Wiederholung, resolved_by zeigt dann auf den Job selbst) oder ganz löschen.
    JOB_REFS = (("change_items", ("job_id",), "einer Änderung"),
                ("update_guards", ("job_id", "verify_job_id", "recheck_job_id"), "einem geprüften Update"),
                ("rollout_hosts", ("job_id",), "einem Rollout"))

    def resolve_job(self, job_id: int, by: str) -> bool:
        return self.execute("UPDATE jobs SET resolved_by = id, resolved_note = ?, resolved_at = ? WHERE id = ? "
                            "AND status = 'failed' AND resolved_by IS NULL", (by, now(), job_id)).rowcount > 0

    def resolve_failed_jobs(self, by: str, host_ids: list[str] | None = None) -> int:
        """Alle noch offenen Fehlschläge als erledigt markieren (optional nur dieser Hosts)."""
        sql = ("UPDATE jobs SET resolved_by = id, resolved_note = ?, resolved_at = ? WHERE status = 'failed' "
               "AND resolved_by IS NULL")
        args: tuple = (by, now())
        if host_ids is not None:
            if not host_ids:
                return 0
            sql += " AND host_id IN (%s)" % ",".join("?" * len(host_ids))
            args += tuple(host_ids)
        return self.execute(sql, args).rowcount

    def job_reference(self, job_id: int) -> str:
        """Gehört der Job zu einer Änderung, einem Rollout oder geprüften Update? -> „einem Rollout“, sonst ''."""
        for table, cols, label in self.JOB_REFS:
            where = " OR ".join(f"{c} = ?" for c in cols)
            if self.one(f"SELECT 1 AS x FROM {table} WHERE {where} LIMIT 1", tuple(job_id for _ in cols)):
                return label
        return ""

    def delete_job(self, job_id: int) -> str:
        """Fehlgeschlagenen oder abgebrochenen Job löschen. -> '' bei Erfolg, sonst Grund."""
        job = self.one("SELECT status FROM jobs WHERE id = ?", (job_id,))
        if not job:
            return "Job nicht gefunden"
        if job["status"] not in ("failed", "cancelled"):
            return "Nur fehlgeschlagene oder abgebrochene Jobs lassen sich löschen"
        ref = self.job_reference(job_id)
        if ref:
            return f"Job #{job_id} gehört zu {ref} und bleibt für dessen Verlauf – stattdessen als erledigt markieren"
        self.execute("DELETE FROM jobs WHERE id = ? AND status IN ('failed', 'cancelled')", (job_id,))
        return ""

    def cancel_job(self, job_id: int, running: bool = False, by: str = "") -> bool:
        """Wartenden Job verwerfen; mit ``running`` auch einen laufenden abbrechen (der Agent ab 0.11.19 beendet ihn
        beim nächsten Lebenszeichen, ein späteres Ergebnis wird verworfen)."""
        states = ("pending", "draft", "running", "retry") if running else ("pending", "draft")
        note = f"\n[syschecker] Abgebrochen{' von ' + by if by else ''}."
        cur = self.execute(f"UPDATE jobs SET status = 'cancelled', finished_at = ?, "
                           f"output = CASE WHEN status = 'running' THEN COALESCE(output, '') || ? ELSE output END "
                           f"WHERE id = ? AND status IN ({','.join('?' * len(states))})",
                           (now(), note, job_id, *states))
        return cur.rowcount > 0

    def orphan_running_jobs(self, host_id: str) -> list[int]:
        """Der Agent arbeitet Jobs nacheinander ab und fragt erst danach wieder nach neuen. Steht bei der Abfrage noch
        ein Job auf „läuft“, ist sein Ergebnis nie angekommen (Verbindung weg, Agent neu gestartet) – nicht 6 h
        hängen lassen."""
        # erst nach 60 s: eine abgebrochene und sofort wiederholte Abfrage ist kein verlorenes Ergebnis
        rows = self.query("SELECT id FROM jobs WHERE host_id = ? AND status = 'running' AND started_at < ?",
                          (host_id, now() - 60))
        for r in rows:
            self.execute("UPDATE jobs SET status = 'failed', finished_at = ?, output = COALESCE(output, '') || ? "
                         "WHERE id = ? AND status = 'running'",
                         (now(), "\n[syschecker] Ergebnis nicht angekommen – der Agent hat schon neue Jobs abgefragt "
                                 "(Verbindung unterbrochen oder Agent neu gestartet). Ob der Job gelaufen ist, ist "
                                 "unbekannt.", r["id"]))
        return [r["id"] for r in rows]

    def job_heartbeat(self, host_id: str, job_id: int) -> str | None:
        """Lebenszeichen des Agents zu einem laufenden Job -> aktueller Status (z. B. „cancelled“)."""
        self.execute("UPDATE jobs SET heartbeat_at = ? WHERE id = ? AND host_id = ? AND status = 'running'",
                     (now(), job_id, host_id))
        row = self.one("SELECT status FROM jobs WHERE id = ? AND host_id = ?", (job_id, host_id))
        return row["status"] if row else None

    def list_jobs(self, host_id: str | None = None, limit: int = 200, include_active: bool = False,
                  hide_git: bool = False) -> list[dict]:
        """Neueste Jobs; mit ``include_active`` zusätzlich alle wartenden und laufenden, auch wenn sie älter sind als
        die neuesten ``limit`` (sonst verschwände ein hängender Job aus der Liste). ``hide_git`` lässt Git-Abgleiche
        weg, bevor das Limit zählt – außer von Hand gestartete, die noch laufen, und automatische, die hängen."""
        sql = ("SELECT j.id, j.host_id, h.hostname, j.type, j.params_json, j.status, j.created_at, j.created_by, "
               "j.started_at, j.finished_at, j.exit_code, j.immediate, j.pre_snapshot, j.pre_snapshot_at, "
               "j.lock_wait_since, j.resolved_by, j.resolved_note "
               "FROM jobs j JOIN hosts h ON h.id = j.host_id ")
        params: tuple = ()
        if host_id:
            sql += "WHERE j.host_id = ? "
            params = (host_id,)
        if hide_git:
            sql += ("AND " if host_id else "WHERE ") + (
                "(j.type <> 'git_status' OR (j.created_by <> ? AND j.status IN ('pending', 'running')) "
                "OR (j.status = 'running' AND COALESCE(j.started_at, j.created_at) < ?)) ")
            params += ("automatisch", int(time.time()) - GIT_STUCK_AFTER)
        rows = self.query(sql + "ORDER BY j.id DESC LIMIT ?", params + (limit,))
        if include_active and len(rows) >= limit:
            seen = {r["id"] for r in rows}
            more = self.query(sql + ("AND " if params else "WHERE ") + "j.status IN ('pending', 'running', 'retry') "
                              "AND j.id < ? ORDER BY j.id DESC LIMIT 500", params + (min(seen),))
            rows += [r for r in more if r["id"] not in seen]
        for r in rows:
            r["params"] = json.loads(r.pop("params_json"))
        return rows

    def get_job(self, job_id: int) -> dict | None:
        job = self.one("SELECT j.*, h.hostname FROM jobs j JOIN hosts h ON h.id = j.host_id WHERE j.id = ?", (job_id,))
        if job:
            job["params"] = json.loads(job.pop("params_json"))
        return job

    # -- Profile -----------------------------------------------------------

    def list_profiles(self) -> list[dict]:
        return [self._profile(r) for r in self.query("SELECT * FROM profiles ORDER BY name")]

    def get_profile(self, name: str) -> dict | None:
        row = self.one("SELECT * FROM profiles WHERE name = ?", (name,))
        return self._profile(row) if row else None

    @staticmethod
    def _profile(row: dict) -> dict:
        row = dict(row)
        row["install"] = json.loads(row.pop("install_json") or "{}")
        return row

    def save_profile(self, profile: dict) -> None:
        fields = ["name", *PROFILE_TEXT_FIELDS, "install_json", "updated_at"]
        values = {f: (profile.get(f) or ("ubuntu" if f == "os_id" else "")) for f in PROFILE_TEXT_FIELDS}
        values.update(name=profile["name"], install_json=json.dumps(profile.get("install") or {}),
                      updated_at=now())
        updates = ", ".join(f"{f} = excluded.{f}" for f in fields if f != "name")
        self.execute(f"INSERT INTO profiles({', '.join(fields)}) VALUES({', '.join(':' + f for f in fields)}) "
                     f"ON CONFLICT(name) DO UPDATE SET {updates}", values)

    def delete_profile(self, name: str) -> None:
        self.execute("DELETE FROM profiles WHERE name = ?", (name,))

    # -- Benutzer und Audit-Log --------------------------------------------

    def list_users(self) -> list[dict]:
        return self.query("SELECT username, role, email, disabled, created_at, last_login, mfa_method, failed_logins, "
                          "locked_until, host_groups, source, language, expires_at, expires_action "
                          "FROM users ORDER BY username")

    def get_user(self, username: str) -> dict | None:
        return self.one("SELECT * FROM users WHERE username = ?", (username,))

    def create_user(self, username: str, password_hash: str, role: str, email: str = "") -> None:
        if role not in ROLES:
            raise ValueError(f"Unbekannte Rolle: {role}")
        self.execute("INSERT INTO users(username, password_hash, role, email, created_at) VALUES(?, ?, ?, ?, ?)",
                     (username, password_hash, role, email, now()))

    def update_user(self, username: str, *, role: str | None = None, email: str | None = None,
                    disabled: bool | None = None, password_hash: str | None = None,
                    language: str | None = None, timezone: str | None = None) -> None:
        if language is not None:
            self.execute("UPDATE users SET language = ? WHERE username = ?", (language, username))
        if timezone is not None:
            self.execute("UPDATE users SET timezone = ? WHERE username = ?", (timezone, username))
        if role is not None:
            if role not in ROLES:
                raise ValueError(f"Unbekannte Rolle: {role}")
            self.execute("UPDATE users SET role = ? WHERE username = ?", (role, username))
        if email is not None:
            self.execute("UPDATE users SET email = ? WHERE username = ?", (email, username))
        if disabled is not None:
            self.execute("UPDATE users SET disabled = ?, session_gen = session_gen + ? WHERE username = ?",
                         (1 if disabled else 0, 1 if disabled else 0, username))
        if password_hash is not None:
            # Neues Passwort beendet alle bestehenden Sessions
            self.execute("UPDATE users SET password_hash = ?, session_gen = session_gen + 1 WHERE username = ?",
                         (password_hash, username))

    def delete_user(self, username: str) -> None:
        self.execute("DELETE FROM users WHERE username = ?", (username,))

    def other_admins(self, username: str, permanent: bool = False) -> int:
        """Aktive, nicht abgelaufene Admins außer ``username``; permanent: nur Konten ohne Ablaufdatum."""
        return self.one("SELECT COUNT(*) AS n FROM users WHERE role = 'admin' AND disabled = 0 AND username != ? AND "
                        "(expires_at IS NULL OR (expires_at > ? AND ? = 0))", (username, now(), int(permanent)))["n"]

    def user_active(self, row: dict) -> bool:
        """Darf das Konto benutzt werden? Gilt sekundengenau, auch bevor der Hintergrund-Dienst es deaktiviert oder
        löscht (userexpiry.py). Der letzte Admin läuft nie ab – sonst käme niemand mehr hinein."""
        if row["disabled"]:
            return False
        if not row.get("expires_at") or row["expires_at"] > now():
            return True
        return row["role"] == "admin" and not self.other_admins(row["username"])

    # -- Persönliche API-Tokens --------------------------------------------

    def create_api_token(self, username: str, name: str, role: str, expires_at: int, kind: str = "") -> str:
        token = "sc_" + secrets.token_urlsafe(32)
        self.execute("INSERT INTO api_tokens(username, name, token_hash, prefix, role, expires_at, created_at, kind) "
                     "VALUES(?, ?, ?, ?, ?, ?, ?, ?)", (username, name, hashlib.sha256(token.encode()).hexdigest(),
                                                        token[:10], role, expires_at, now(), kind))
        return token

    def api_token_identity(self, token: str, ip: str = "") -> dict | None:
        """Benutzer und wirksame Rolle zu einem persönlichen Token (None = ungültig/abgelaufen/gesperrt)."""
        row = self.one("SELECT t.id, t.role AS token_role, t.kind, t.expires_at, t.last_used, u.username, u.role, "
                       "u.disabled, u.expires_at AS user_expires_at FROM api_tokens t JOIN users u ON u.username = t.username WHERE t.token_hash = ?",
                       (hashlib.sha256(token.encode()).hexdigest(),))
        if not row or row["expires_at"] < now() or not self.user_active({**row, "expires_at": row["user_expires_at"]}):
            return None
        if not row["last_used"] or now() - row["last_used"] > 60:
            self.execute("UPDATE api_tokens SET last_used = ?, last_ip = ? WHERE id = ?", (now(), ip, row["id"]))
            if row["kind"] in ("device", "feed") and row["expires_at"] - now() < (APP_TOKEN_DAYS - 1) * 86400:
                # App-Tokens verlängern sich bei Nutzung (gleitend); unbenutzte Geräte laufen nach 90 Tagen ab
                self.execute("UPDATE api_tokens SET expires_at = ? WHERE id = ?",
                             (now() + APP_TOKEN_DAYS * 86400, row["id"]))
        if row["kind"] in ("device", "feed"):
            # App-Tokens: Rechte wie im Web, Rollenwechsel wirken sofort (Feed-Token: Bereich in deps.FEED_PATHS)
            role = row["role"]
        else:
            role = row["token_role"] if ROLE_LEVEL[row["token_role"]] <= ROLE_LEVEL[row["role"]] else row["role"]
        return {"username": row["username"], "role": role, "token_id": row["id"],
                "scope": "feed" if row["kind"] == "feed" else ""}

    def list_api_tokens(self, username: str | None = None) -> list[dict]:
        sql = "SELECT id, username, name, prefix, role, kind, expires_at, created_at, last_used, last_ip FROM api_tokens "
        if username:
            return self.query(sql + "WHERE username = ? ORDER BY id DESC", (username,))
        return self.query(sql + "ORDER BY username, id DESC")

    def revoke_api_token(self, token_id: int, username: str | None = None) -> bool:
        # Geräte-Token einer App: auch das Feed-Token des Geräts widerrufen (das Gerät verschwindet mit)
        dev = self.one("SELECT feed_token_id FROM devices WHERE token_id = ?", (token_id,))
        if dev and dev["feed_token_id"] and (not username or self.one(
                "SELECT 1 AS x FROM api_tokens WHERE id = ? AND username = ?", (token_id, username))):
            self.execute("DELETE FROM api_tokens WHERE id = ?", (dev["feed_token_id"],))
        if username:
            return self.execute("DELETE FROM api_tokens WHERE id = ? AND username = ?",
                                (token_id, username)).rowcount > 0
        return self.execute("DELETE FROM api_tokens WHERE id = ?", (token_id,)).rowcount > 0

    def touch_login(self, username: str) -> None:
        self.execute("UPDATE users SET last_login = ?, failed_logins = 0, locked_until = NULL WHERE username = ?",
                     (now(), username))

    def login_failed(self, username: str, lock_after: int, lock_minutes: int) -> int | None:
        """Zählt einen Fehlversuch. Ab `lock_after` Fehlversuchen wird das Konto `lock_minutes` gesperrt – nach
        Ablauf führt jeder weitere Fehlversuch sofort zur nächsten Sperre. Liefert das Sperrende oder None."""
        self.execute("UPDATE users SET failed_logins = failed_logins + 1 WHERE username = ?", (username,))
        row = self.one("SELECT failed_logins FROM users WHERE username = ?", (username,))
        if row and lock_after > 0 and row["failed_logins"] >= lock_after:
            until = now() + lock_minutes * 60
            self.execute("UPDATE users SET locked_until = ? WHERE username = ?", (until, username))
            return until
        return None

    # -- Anmeldeschutz pro IP-Adresse ------------------------------------------

    def ip_locked_until(self, ip: str) -> int | None:
        row = self.one("SELECT locked_until FROM login_ip_failures WHERE ip = ?", (ip,))
        return row["locked_until"] if row and (row["locked_until"] or 0) > now() else None

    def ip_failed(self, ip: str, lock_after: int, lock_minutes: int) -> int | None:
        """Fehlversuch von einer Adresse (Zähler gilt eine Stunde). Liefert das Sperrende, wenn jetzt gesperrt."""
        if not ip or lock_after <= 0:
            return None
        ts = now()
        self.execute("INSERT INTO login_ip_failures(ip, failures, first_at) VALUES(?, 1, ?) ON CONFLICT(ip) DO UPDATE "
                     "SET failures = CASE WHEN first_at < ? THEN 1 ELSE failures + 1 END, "
                     "first_at = CASE WHEN first_at < ? THEN ? ELSE first_at END",
                     (ip, ts, ts - 3600, ts - 3600, ts))
        row = self.one("SELECT failures FROM login_ip_failures WHERE ip = ?", (ip,))
        if row and row["failures"] >= lock_after:
            until = ts + lock_minutes * 60
            self.execute("UPDATE login_ip_failures SET locked_until = ? WHERE ip = ?", (until, ip))
            return until
        return None

    def ip_login_ok(self, username: str, ip: str) -> None:
        if not ip:
            return
        self.execute("DELETE FROM login_ip_failures WHERE ip = ?", (ip,))
        self.execute("INSERT INTO login_known_ips(username, ip, last_ok) VALUES(?, ?, ?) ON CONFLICT(username, ip) "
                     "DO UPDATE SET last_ok = excluded.last_ok", (username, ip, now()))

    def ip_known(self, username: str, ip: str, days: int = 90) -> bool:
        return bool(ip) and self.one("SELECT 1 AS x FROM login_known_ips WHERE username = ? AND ip = ? AND last_ok > ?",
                                     (username, ip, now() - days * 86400)) is not None

    def list_locked_ips(self) -> list[dict]:
        return self.query("SELECT * FROM login_ip_failures WHERE locked_until > ? ORDER BY locked_until DESC",
                          (now(),))

    def unlock_ip(self, ip: str) -> None:
        self.execute("DELETE FROM login_ip_failures WHERE ip = ?", (ip,))

    def unlock_user(self, username: str) -> None:
        self.execute("UPDATE users SET failed_logins = 0, locked_until = NULL, mfa_attempts = 0 WHERE username = ?",
                     (username,))

    def audit(self, username: str | None, action: str, detail: str = "") -> None:
        self.execute("INSERT INTO audit_log(ts, username, action, detail) VALUES(?, ?, ?, ?)",
                     (now(), username, action, detail[:1000]))
        for hook in getattr(self, "audit_hooks", ()):
            try:
                hook(username, action, detail[:1000])
            except Exception:  # noqa: BLE001 – Weiterleitung darf das Protokollieren nie verhindern
                logging.getLogger("syschecker.db").exception("Audit-Weiterleitung")

    def list_audit(self, limit: int = 200) -> list[dict]:
        return self.query("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,))

    # -- Host-Baupläne -----------------------------------------------------

    def save_plan(self, plan: dict, user: str, plan_id: int | None = None, status: str = "geplant",
                  host_id: str | None = None) -> int:
        if plan_id:
            self.execute("UPDATE host_plans SET hostname = ?, method = ?, plan_json = ?, updated_at = ? WHERE id = ?",
                         (plan["hostname"], plan["method"], json.dumps(plan), now(), plan_id))
            return plan_id
        token = "" if host_id else self.new_plan_token()
        cur = self.execute("INSERT INTO host_plans(hostname, method, status, host_id, plan_json, created_by, "
                           "created_at, updated_at, enroll_token) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)",
                           (plan["hostname"], plan["method"], status, host_id, json.dumps(plan), user, now(), now(),
                            token))
        return int(cur.lastrowid)

    @staticmethod
    def new_plan_token() -> str:
        return "pl_" + secrets.token_urlsafe(24)

    def set_plan_meta(self, plan_id: int, **fields) -> None:
        """Zusatzfelder eines Bauplans (z. B. Bestellreferenz) im JSON speichern."""
        row = self.get_plan(plan_id)
        if row:
            plan = row["plan"]
            plan.update(fields)
            self.execute("UPDATE host_plans SET plan_json = ?, updated_at = ? WHERE id = ?",
                         (json.dumps(plan), now(), plan_id))

    def plan_by_token(self, token: str) -> dict | None:
        """Bauplan zu einem noch nicht verbrauchten Bauplan-Token."""
        if not token or not token.startswith("pl_"):
            return None
        for row in self.query("SELECT id, enroll_token FROM host_plans WHERE enroll_token != ''"):
            if hmac.compare_digest(row["enroll_token"].encode(), token.encode("utf-8", "replace")):
                return self.get_plan(row["id"])
        return None

    def rearm_plan(self, plan_id: int) -> str:
        """Neues Einmal-Token, Verknüpfung lösen – für eine Neuinstallation."""
        token = self.new_plan_token()
        self.execute("UPDATE host_plans SET enroll_token = ?, host_id = NULL, status = 'geplant', updated_at = ? "
                     "WHERE id = ?", (token, now(), plan_id))
        return token

    def consume_plan_token(self, plan_id: int, token: str) -> bool:
        cur = self.execute("UPDATE host_plans SET enroll_token = '' WHERE id = ? AND enroll_token = ? "
                           "AND enroll_token != ''", (plan_id, token))
        return cur.rowcount == 1

    def link_plan_id(self, plan_id: int, host_id: str, hostname: str) -> None:
        """Registrierung mit Bauplan-Token: Token verbrauchen und Host verbinden."""
        self.execute("UPDATE host_plans SET host_id = NULL WHERE host_id = ? AND id != ?", (host_id, plan_id))
        self.execute("UPDATE host_plans SET host_id = ?, status = 'verbunden', enroll_token = '', updated_at = ? "
                     "WHERE id = ?", (host_id, now(), plan_id))
        self.plan_log(plan_id, f"Agent hat sich mit dem Bauplan-Token registriert – mit Host {hostname} verbunden")

    def get_plan(self, plan_id: int) -> dict | None:
        row = self.one("SELECT * FROM host_plans WHERE id = ?", (plan_id,))
        if row:
            row["plan"] = json.loads(row.pop("plan_json"))
        return row

    def plan_for_host(self, host_id: str) -> dict | None:
        row = self.one("SELECT id FROM host_plans WHERE host_id = ? ORDER BY id DESC LIMIT 1", (host_id,))
        return self.get_plan(row["id"]) if row else None

    def list_plans(self) -> list[dict]:
        rows = self.query("SELECT p.*, h.hostname AS linked_hostname FROM host_plans p "
                          "LEFT JOIN hosts h ON h.id = p.host_id ORDER BY p.id DESC LIMIT 500")
        for r in rows:
            r["plan"] = json.loads(r.pop("plan_json"))
        return rows

    def plan_log(self, plan_id: int, message: str, status: str | None = None) -> None:
        from .usertz import stamp
        line = stamp() + message + "\n"                 # angezeigt in der Zeitzone des Benutzers (usertz.log_text)
        if status:
            self.execute("UPDATE host_plans SET log = log || ?, status = ?, updated_at = ? WHERE id = ?",
                         (line, status, now(), plan_id))
        else:
            self.execute("UPDATE host_plans SET log = log || ?, updated_at = ? WHERE id = ?", (line, now(), plan_id))

    def link_plan(self, host_id: str, hostname: str, macs: list[str]) -> int | None:
        """Ordnet einen neu gemeldeten Host seinem Bauplan zu (per MAC, sonst per Hostname)."""
        if self.one("SELECT id FROM host_plans WHERE host_id = ?", (host_id,)):
            return None
        for row in self.query("SELECT id, plan_json FROM host_plans WHERE host_id IS NULL ORDER BY id DESC"):
            plan = json.loads(row["plan_json"])
            if (plan.get("mac") and plan["mac"] in macs) or plan.get("hostname") == hostname:
                self.execute("UPDATE host_plans SET host_id = ?, status = 'verbunden', enroll_token = '', "
                             "updated_at = ? WHERE id = ?", (host_id, now(), row["id"]))
                self.plan_log(row["id"], f"Agent hat sich gemeldet – mit Host {hostname} verbunden")
                return row["id"]
        return None

    # -- Vorregistrierte Maschinen ----------------------------------------

    def list_machines(self) -> list[dict]:
        return self.query("SELECT * FROM machines ORDER BY hostname")

    def get_machine(self, mac: str) -> dict | None:
        return self.one("SELECT * FROM machines WHERE mac = ?", (normalize_mac(mac),))

    def save_machine(self, mac: str, hostname: str, profile: str | None, notes: str = "") -> None:
        self.execute("INSERT INTO machines(mac, hostname, profile, notes, created_at) VALUES(?, ?, ?, ?, ?) "
                     "ON CONFLICT(mac) DO UPDATE SET hostname = excluded.hostname, profile = excluded.profile, "
                     "notes = excluded.notes", (normalize_mac(mac), hostname, profile or None, notes, now()))

    def delete_machine(self, mac: str) -> None:
        self.execute("DELETE FROM machines WHERE mac = ?", (normalize_mac(mac),))

    def mark_machine_boot(self, mac: str) -> None:
        self.execute("UPDATE machines SET last_boot = ? WHERE mac = ?", (now(), normalize_mac(mac)))

    def mark_machine_installed(self, mac: str, hostname: str, profile: str | None) -> None:
        """Wird am Ende einer Installation aufgerufen; legt unbekannte Maschinen automatisch an."""
        mac = normalize_mac(mac)
        if not mac:
            return
        self.execute("INSERT INTO machines(mac, hostname, profile, created_at, installed_at, reinstall) "
                     "VALUES(?, ?, ?, ?, ?, 0) ON CONFLICT(mac) DO UPDATE SET installed_at = excluded.installed_at, "
                     "reinstall = 0", (mac, hostname, profile or None, now(), now()))

    def set_machine_reinstall(self, mac: str, reinstall: bool) -> None:
        self.execute("UPDATE machines SET reinstall = ? WHERE mac = ?", (1 if reinstall else 0, normalize_mac(mac)))


def _num(value, lo: float = 0, hi: float = 2 ** 62):
    """Zahl in einem sinnvollen Bereich oder None (Agent-Daten sind nicht vertrauenswürdig)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value != value:
        return None
    return value if lo <= value <= hi else None


def _str(value, limit: int = 300) -> str:
    return value[:limit] if isinstance(value, str) else ""


_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")


def recount_updates(c, host_id: str) -> tuple[int, int]:
    """update_count und held_count eines Hosts aus seinen Updates neu berechnen – an einer Stelle, damit Bericht,
    Abgleich der Sicherheitsmeldungen und Serverstart dasselbe zählen. Zurückgestellte Updates (gestaffelt bzw.
    zurückgehalten) zählen als offen, wenn sie Sicherheitsupdates sind, eine CVE schließen oder ein Paket mit einer
    bekannten Lücke betreffen (vuln_hits). -> (offen, zurückgestellt)"""
    affected = {r["package"] for r in c.execute("SELECT DISTINCT package FROM vuln_hits WHERE host_id = ?",
                                                (host_id,))}
    ups = [dict(r) for r in c.execute("SELECT name, security, cves, held_back FROM updates WHERE host_id = ?",
                                      (host_id,))]
    n = sum(1 for u in ups if update_counts(u) or u["name"] in affected)
    c.execute("UPDATE hosts SET update_count = ?, held_count = ? WHERE id = ?", (n, len(ups) - n, host_id))
    return n, len(ups) - n


def update_counts(u: dict) -> bool:
    """Zählt ein Update als „offen“ (Übersicht, Filter, Zeitpläne, Kennzahlen)? Nicht, solange es zurückgestellt ist:
    Ubuntu verteilt es noch gestaffelt („Phasing“, kommt in den nächsten Tagen von selbst) oder apt hält es zurück,
    weil es neue Pakete braucht (typisch: Kernel-Metapakete wie linux-generic – kommt mit dem nächsten vollständigen
    Upgrade). Das ist kein ungepatchtes System. Ausnahmen: Sicherheitsupdates und Updates mit bekannten Lücken (CVE)
    zählen immer."""
    if u.get("held_back") not in ("phased", "kept_back"):
        return True
    cves = u.get("cves")
    return bool(u.get("security")) or bool(cves if isinstance(cves, list) else (cves or "").strip("[] "))


def _update_cves(u: dict) -> str:
    """CVE-Nummern eines (Windows-)Updates, geprüft und Komma-getrennt."""
    cves = u.get("cves") if isinstance(u.get("cves"), list) else []
    return ",".join(sorted({c for c in cves if isinstance(c, str) and _CVE_RE.match(c)}))[:4000]


# macOS: Xcode-Simulatoren, Laufzeit- und Cryptex-Abbilder (schreibgeschützt, immer randvoll) – kein Datenträger.
# Der Agent ab 0.2.7-mac lässt alle schreibgeschützten Volumes weg; diese Liste gilt auch für ältere Agents.
DEV_MOUNTS = ("/Library/Developer/", "/private/var/run/com.apple.security.cryptexd/",
              "/var/run/com.apple.security.cryptexd/", "/System/Volumes/Preboot/Cryptexes/")


def _size(v) -> int | None:
    """Größe in Byte aus einem Agent-Bericht: ganze Zahl zwischen 1 Byte und 100 TB, sonst nichts."""
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 < v < 100 * 1024 ** 4:
        return None
    return int(v)


def clean_health_facts(report: dict) -> dict:
    """Datenträger, Dienste, Zertifikate und Ressourcen typgerecht übernehmen – kaputte Einträge verwerfen,
    damit eine fehlerhafte Meldung keine Seite (Zustand, Zertifikate, Host) dauerhaft unbrauchbar macht."""
    disks = []
    for d in report.get("disks") if isinstance(report.get("disks"), list) else []:
        if isinstance(d, dict) and isinstance(d.get("mount"), str) and _num(d.get("used")) is not None \
                and _num(d.get("free")) is not None and not d["mount"].startswith(DEV_MOUNTS):
            disk = {"mount": _str(d["mount"], 500), "device": _str(d.get("device"), 200),
                    "fstype": _str(d.get("fstype"), 50), "used": d["used"], "free": d["free"],
                    "total": _num(d.get("total")) or d["used"] + d["free"]}
            if _num(d.get("inodes_total")) and _num(d.get("inodes_free")) is not None:
                disk["inodes_total"], disk["inodes_free"] = d["inodes_total"], d["inodes_free"]
            if _num(d.get("purgeable")):              # macOS: löschbarer Speicher (iCloud, Caches, Snapshots)
                disk["purgeable"] = d["purgeable"]
            disks.append(disk)
    units = [_str(u, 200) for u in (report.get("failed_units") if isinstance(report.get("failed_units"), list)
                                    else []) if isinstance(u, str) and u][:500]
    certs = []
    for c in report.get("certs") if isinstance(report.get("certs"), list) else []:
        if isinstance(c, dict) and _num(c.get("not_after"), 0, 2 ** 34) is not None:
            certs.append({"subject": _str(c.get("subject")), "issuer": _str(c.get("issuer")),
                          "serial": _str(c.get("serial"), 100), "source": _str(c.get("source"), 500),
                          "not_after": int(c["not_after"]), "not_before": int(_num(c.get("not_before"), 0, 2 ** 34)
                                                                              or 0),
                          "names": [_str(n, 255) for n in (c.get("names") if isinstance(c.get("names"), list)
                                                           else []) if isinstance(n, str)][:50],
                          "ca": bool(c.get("ca"))})
    res = report.get("resources") if isinstance(report.get("resources"), dict) else {}
    resources = {k: _num(res.get(k)) for k in ("cores", "mem_total_kb", "mem_available_kb", "swap_total_kb",
                                               "swap_free_kb")}
    resources["load"] = [x for x in (res.get("load") if isinstance(res.get("load"), list) else [])
                         if _num(x, 0, 1e6) is not None][:3]
    cpu_pct = _num(res.get("cpu_pct"), 0, 100)              # Linux-Agent ab 0.11.20, Windows-Agent
    if cpu_pct is not None:
        resources["cpu_pct"] = round(float(cpu_pct), 1)
    hard = report.get("hardening") if isinstance(report.get("hardening"), dict) else {}
    sshd = hard.get("sshd") if isinstance(hard.get("sshd"), dict) else None
    hardening = {"sshd": {_str(k, 50): _str(v, 100) for k, v in list(sshd.items())[:30] if isinstance(v, str)}
                 if sshd is not None else None,
                 "sshd_source": _str(hard.get("sshd_source"), 30) if hard.get("sshd_source") else None,
                 "ntp_synced": hard["ntp_synced"] if isinstance(hard.get("ntp_synced"), bool) else None}
    return {"disks": disks, "failed_units": units, "certs": certs[:500],
            "resources": {k: v for k, v in resources.items() if v is not None and v != []} or None,
            "hardening": hardening if "hardening" in report else None}


def normalize_mac(mac: str) -> str:
    hexchars = "".join(ch for ch in (mac or "").lower() if ch in "0123456789abcdef")
    if len(hexchars) != 12:
        return ""
    return ":".join(hexchars[i:i + 2] for i in range(0, 12, 2))


_PG_SCHEMA.add_columns(Database.MIGRATIONS)
