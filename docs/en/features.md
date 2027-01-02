# Feature overview

Everything syschecker can do – grouped by area, each briefly summarised, with a link to the detailed guide. As of
syschecker 0.17, Linux agent 0.11.38. What changed when is in the [CHANGELOG](../../CHANGELOG.md) (German).
Links marked *(German)* lead to guides that only exist in German so far. German version of this page:
[../funktionen.md](../funktionen.md). **Screenshots** of the main pages (German interface):
[../screenshots/aktuell](../screenshots/aktuell/README.md), regenerated with `python3 tools/screenshots.py`.

**In one sentence:** syschecker inventories, monitors and controls Linux, Windows and macOS machines as well as
iPhones/iPads, builds new machines from a blueprint (Proxmox, PXE, USB), backs up Proxmox VMs and checks security –
through a web interface, a REST API and an iPhone/iPad app.

| Area | In short |
|---|---|
| [1. Adding and provisioning machines](#1-adding-and-provisioning-machines) | Blueprint, series, zero touch (Proxmox, PXE, USB), one-liner, Windows via GPO, Mac, iPhone/iPad via QR code |
| [2. Inventory and overview](#2-inventory-and-overview) | Packages, kernels, software, accounts, network, services, containers, cron, inventory list, search, groups |
| [3. Updates and jobs](#3-updates-and-jobs) | Updates (also security only), jobs for the agents, schedules, maintenance windows, waves, changes |
| [4. Desired state and drift](#4-desired-state-and-drift) | Profiles, drift, desired state per host, minimum versions, package catalogue |
| [5. Health and performance](#5-health-and-performance) | Disk, services, certificates, RAM/load, trends, forecasts, end of support, maintenance mode |
| [6. Security](#6-security) | Baseline, CIS check, vulnerabilities, logins & events, accounts, file changes |
| [7. Proxmox](#7-proxmox) | Environments and clusters, VM control, snapshots, safety net, checked updates, moving VMs, Proxmox health |
| [8. VM backup](#8-vm-backup) | Backup plans, targets (PBS, S3, SFTP, Restic, Borg, Rclone), restore, restore test |
| [9. Git projects](#9-git-projects) | Applications from GitHub & co.: compare state, pull + start script, deploy keys |
| [10. Clients (workstations)](#10-clients-workstations) | Client role, Windows/macOS agent, outdated programs, discovered devices (AD, DHCP) |
| [11. Notifications and on call](#11-notifications-and-on-call) | E-mail, Slack, Teams, Telegram, Matrix, ntfy, SMS gateway, webhook, app push, on-call rota with escalation |
| [12. Reports, export and interfaces](#12-reports-export-and-interfaces) | CSV/JSON, PDF reports, REST API, Prometheus/Grafana, syslog/Splunk/SIEM |
| [13. Users, sign-in and permissions](#13-users-sign-in-and-permissions) | Roles, permissions per host group, LDAP/AD, SSO, two-factor, API tokens, audit log |
| [14. App for iPhone and iPad](#14-app-for-iphone-and-ipad) | Manage like on the web, push without content, device mode for staff devices |
| [15. Running syschecker](#15-running-syschecker) | Docker, PostgreSQL, standby, load balancer, backup, signed updates, TLS, setup wizard |
| [16. Principles](#16-principles) | Pull instead of push, fixed job types, Proxmox nodes protected, check instead of silently changing |

---

## 1. Adding and provisioning machines

- **New host from a blueprint:** hostname, network (DHCP or static, VLAN, IPv6, DNS), users (also SSH key only),
  packages, profile – syschecker creates the VM directly in **Proxmox** (clone of a cloud-image template with
  cloud-init) or serves everything to **PXE** or a **USB stick/ISO**. The VM waits for the network instead of giving
  up; the gateway is checked beforehand. [bauplan.md](../bauplan.md), [zero-touch.md](../zero-touch.md),
  [pxe.md](../pxe.md) *(German)*, [proxmox.md](proxmox.md)
- **Series:** `lxws01`, `lxws02` … from one blueprint (prefix + name + running number, IPs from a range), "more hosts
  of this series" with one click. A Proxmox template can be bound to a profile.
- **IPAM (NetBox or your own API):** pick the network from the IPAM in the blueprint – netmask, gateway, VLAN
  and the next free address come from there; when the VM is created syschecker registers the address (with hostname
  and MAC), and if it is already there under another name no VM is created. The network page shows the IPAM name of
  every address and flags what is missing there. Nothing is ever deleted in the IPAM. [ipam.md](ipam.md)
- **Rebuild completely** from the blueprint – with an automatic vzdump backup first.
- **Existing machines** (*Add machines*): ready-made commands for Linux (one-liner), **Windows** (servers with a
  registration token, workstations via a GPO startup script), **Mac** (one-liner or MDM), **iPhone/iPad** (QR code).
  Linux also via **SSH push** from syschecker. [clients.md](../clients.md), [windows.md](../windows.md),
  [macos.md](../macos.md), [ios.md](../ios.md) *(German)*
- **Windows VMs** from templates with domain join, Windows LAPS and a program catalogue. [windows.md](../windows.md) *(German)*
- **Approving new hosts:** new agents wait for an admin – or are approved automatically (client network + in AD,
  one-time token, blueprint token).
- **Foreign machines without an agent** (Proxmox + ping only) and a **VM ordering API** with catalogue and limits.
  [api-vms.md](../api-vms.md) *(German)*

Supported (agent): Ubuntu, Debian, Rocky/Alma/RHEL, Fedora, openSUSE/SLES, Arch (apt, dnf, zypper, pacman), Windows
(PowerShell agent), macOS (own agent without extra software), iPhone/iPad (device mode of the app).

## 2. Inventory and overview

- **Per machine:** operating system, kernels (running and installed), hardware, disks, network cards, installed
  packages with versions, services, open ports, accounts with admin rights and SSH keys, containers, cron jobs and
  timers, watched configuration files, change history (what was installed/removed when).
- **Fleet:** package matrix "which version runs where?", kernel overview, **software by category** (web server,
  database, VPN …) and additionally installed software, "which SSH key is where?", IP overview per subnet with
  duplicate IPs, container images and newer versions.
- **Inventory list** of all computers with manufacturer, model, serial number, end of support, asset number,
  warranty, location – CSV/JSON export and CSV import. [inventar.md](../inventar.md) *(German)*
- **Global search** by host, IP, MAC, package, account, container, service.
- **Host groups** by services, packages, tags, profiles, categories, name patterns or fixed; **teams** with owners,
  contact person and location per host, including clients and Proxmox nodes; the contact of a team applies to all its
  hosts without their own. **Rules** assign teams automatically, e.g. a default team for all clients, or by system, name
  (regular expression), tag and network. [clients.md](../clients.md#standard-team-für-clients) *(German)*
- **Discovered devices without an agent** from Active Directory, Windows DHCP, Kea and OPNsense (several instances).
  [clients.md](../clients.md#gefundene-geräte-ad-dhcp) *(German)*

## 3. Updates and jobs

- **Updates:** pending updates per host, security updates separately ("9 security"; "updates" counts only the
  others, not both twice), reboot required. **Phased or held-back
  updates** (e.g. Ubuntu phasing) are shown calmly as "deferred", not as an error.
- **Jobs for the agents** – fixed types only: updates (all/security only), dist-upgrade, install/remove packages,
  remove old kernels, reboot, containers and Compose projects, users, SSH, time/NTP, DNS, network (with automatic
  rollback), services, language/keyboard, cron, automatic updates, baseline fixes, diagnostics, CIS check, agent
  update. Individually, as a **bulk action** (including “Install deferred updates” for all machines with phased/kept-back
  updates) or as a **fix draft** that only runs after confirmation.
  [README → Jobs](../../README.md#jobs) *(German)*
- **Update specific packages everywhere** (e.g. `nodejs` after a vulnerability): preview, then one job per host.
- **Schedules and maintenance windows** (per host, group, role), update locks, "now" to skip the window.
- **Rollouts in waves:** test group first, then e.g. reverse proxies one after another, then the rest; stops on
  errors.
- **Changes** (NTP, DNS, users) for many hosts at once. Locking, unlocking and deleting users works directly in the
  account list of a machine – optionally on all machines with the same account.
- **All activities under Jobs:** agent jobs **and** server tasks (VM backup, snapshots, restore, move, backup,
  update, loading CIS content) with status, trigger and log; cancel, detect timeouts, "run again"; a failure counts
  as resolved once the retry succeeds. Running backups and restore tests can be **cancelled** (a running Proxmox
  backup is stopped). "Hide Git syncs" hides the syncs, including running and repeated ones. Only those you
  started yourself and that are still running stay visible, and a sync that has been stuck for more than 15 minutes.
- **VM locked (backup running):** update jobs wait until the backup has finished instead of failing; jobs that
  failed this way earlier are retried once automatically. [proxmox.md](proxmox.md#7-safety-net-snapshot-before-updates-backup-before-rebuilding)

## 4. Desired state and drift

- **Profiles:** required and forbidden packages, version rules, OS version, kernel pattern, required containers,
  services, users, firewall. [README → Profile](../../README.md#profile-soll-zustand) *(German)*
- **Drift** per host, coloured rows, acknowledge with a reason ("intended like this").
- **Desired state per host:** profile + additions from the blueprint; network, users and packages are applied **only
  at the push of a button**.
- **Minimum versions** (e.g. "OpenSSL ≥ 3.0.13") with notification.
- **Package catalogue** (Linux) and **program catalogue** (Windows, winget) for blueprints and profiles – search the
  package sources of a host directly (apt, dnf, zypper, pacman, winget; read-only job, never on Proxmox nodes) and add
  packages together with their description.

## 5. Health and performance

- Disk/inodes almost full with a **forecast "full in N days"**, failed systemd services, expiring **TLS
  certificates** (files and local ports), persistently low RAM or high load, security updates open for too long,
  **end of support of the operating system**, VMs without a recent backup. [zustand.md](../zustand.md) *(German)*
- **Mac in detail:** autostart (login/background items, LaunchAgents/Daemons with signature), permissions (full disk
  access, screen recording …), battery, Time Machine, startup security, configuration profiles, browser extensions
  (Safari, Chrome, Edge, Firefox …), sharing, Bluetooth, printers. [../macos.md](../macos.md) (German)
- **Clean up Mac software:** a removal command per app, Homebrew package and installer package (grouped by
  vendor); tick several → **one combined command**. No remote deletion – you run it by hand in Terminal.
- **Network at a glance** (overview of every machine): active adapter, IP, gateway, DNS servers and search domains –
  each marked **automatic (DHCP)** or **static**.
- **Trends** of CPU, RAM, disk and response time (6 hours to 1 year, also for VMs without an agent); the agent
  measures every 10–30 s and sends per-minute values with **peaks**, backfilled for up to 24 h after an outage.
- **Maintenance mode** per host or group (no notifications), configurable thresholds, "ignore" per host.
- Reachability via ping and heartbeat; offline reasons are shown.

## 6. Security

Own area with explanations in plain language. [security.md](security.md)

- **Baseline:** score per host – Linux (root login via SSH, password login, firewall, automatic updates, accounts
  without a password, Telnet/FTP …), Windows (Defender, SMBv1, RDP/NLA, UAC, BitLocker …), macOS (FileVault,
  Gatekeeper, SIP …); exceptions with a reason, fix buttons, notification when it gets worse.
- **CIS check for Linux:** OpenSCAP with the CIS profiles from ComplianceAsCode (level 1/2, server/workstation) –
  compliance, rules with CIS number, rationale and remediation script, exceptions, history, CSV report; check only.
  [cis.md](cis.md)
- **Vulnerabilities:** daily comparison with the security advisories of the distributions (osv.dev or a mirror) –
  CVEs, affected hosts, what helps (update, reboot, remove old kernels) or "watch only".
- **Logins & events** (security logs of Linux, Windows, macOS): failed logins, lockouts, admin rights, cleared logs,
  malware. [log-weiterleitung.md](../log-weiterleitung.md#sicherheitsprotokolle-der-hosts) *(German)*
- **Service access:** restricted account that lets another system run exactly one command over SSH, on the host and in
  profiles and blueprints, with a preview. [service-access.md](service-access.md)
- **User accounts** and SSH keys, **certificates**, **file changes** (sshd_config, sudoers, passwd, cron, package
  sources … with diff; secrets only as checksum), **minimum versions**.
- **Outdated programs** on Windows/macOS count as vulnerabilities.
- **iPhone/iPad:** iOS outdated, no passcode, not reporting. [ios.md](../ios.md) *(German)*

## 7. Proxmox

[proxmox.md](proxmox.md)

- **Several environments** (sites, clusters), marked as production, test or development; clusters with fallback
  addresses, cluster CA, pinned fingerprints.
- **Alert when a VM is unexpectedly off** – also without an agent; such VMs can be taken over into the server list.
- **Start VMs again automatically** after an unexpected outage – per VM, once per outage, only with enough free memory.
- **Watch and control VMs** – also without an agent: status, CPU, RAM, disk, node, snapshots, backups; start, shut
  down, reboot, delete, rebuild; create, delete and roll back snapshots.
- **Safety net:** snapshot before every update (waits while the VM is locked), backup before rebuilding, automatic
  clean-up.
- **Checked Docker and Git updates:** snapshot → update → function check (services, containers, URLs) → delete
  the snapshot or roll back automatically.
- **Move VMs** to another node or another environment.
- **Monitor Proxmox itself:** nodes, storages with forecast, ZFS, Ceph, quorum, certificates, SMART/wearout of the
  disks, **updates of the nodes (display only)**, Proxmox Backup Server (usage, verify, GC, sync).
- **Protected Proxmox nodes:** syschecker never runs updates, reboots or changes on nodes – neither from the server
  nor from the agent; only read-only jobs and, explicitly triggered, setting up backup targets.
- **VM templates** and a **VM ordering API** with catalogue. [api-vms.md](../api-vms.md) *(German)*

## 8. VM backup

[proxmox.md → VM backup](proxmox.md#vm-backup-and-backup-targets)

- **Backup and snapshot plans** per VM, group or environment; "back up now" for single VMs; progress with remaining
  time, duration and upload amount estimated beforehand and measured at the end.
- **Targets:** Proxmox storages, **PBS**, **S3, SFTP, FTP**, **Restic, Borg, Rclone** (encrypted); set up on the
  nodes with one click; missing tools are installed along the way.
- **Bandwidth and upload window** per target, **space at the target** with history and warning, need per VM.
- **Backup overview (3-2-1):** is every VM backed up, how old, verified, off site, tested?
- **Checking the off-site copies** (borg/restic check, file list).
- **Restore** from syschecker (new VM or replace), also **from external targets**.
- **Restore test:** does the backup really work? Also from Restic/Borg/S3, with a "fix" button.
- **Monthly backup report as PDF** and the notification "VM backup finished" with the amount per VM.
- **Backup of syschecker itself** (database, daily, copy to a second location).

## 9. Git projects

[git.md](../git.md) *(German)*

- Bind or clone applications from GitHub & co., compare state (new commits, local changes).
- `git pull` plus start script at the push of a button or automatically; public repos via https, private ones via
  SSH with a deploy key per project.
- Only in released directories (`git_roots`); Git runs as the owner of the repository.
- Optionally as a **checked update** with snapshot and rollback.
- One Git job per project at a time: a sync that is only waiting gives way to a manual action; otherwise the
  message names the blocking job (number, type, age, reason) so it can be cancelled under Jobs.

## 10. Clients (workstations)

[clients.md](../clients.md) *(German)*

- **Role server or client** (automatically by client networks), own rules: no maintenance windows, orphaned after
  N days, controlled separately.
- **Windows agent** (updates on schedule, baseline, winget programs), **macOS agent** (softwareupdate, baseline,
  note to the user), **iPhone/iPad** in the device mode of the app.
- **Outdated programs** (browsers, PDF readers, Java, Zoom, VPN …): Windows via winget with update at the push of a
  button, macOS against the Homebrew catalogue.
- **Discovered devices** without an agent from AD and DHCP.

## 11. Notifications and on call

- **Channels:** e-mail, Slack, Microsoft Teams, Telegram, Matrix, ntfy, SMS (any HTTP SMS gateway), webhook, Apple push to the app, local push
  on the Wi-Fi. Targeted at the host's **responsible team**; events selectable individually and **separately for servers and clients** (security updates,
  offline, job failed, container, disk full, certificate, baseline, CIS regression, backup, Proxmox …); delivery log.
  Several notifications at once are summarised (“CRITICAL: 3 notifications: offline: web01, db02, app03”); the SMS has no link
  and no emoji. E-mail, Slack, Teams, Matrix, Telegram, ntfy, webhook, SMS and the app's notifications name level and machine first, then
  what happened. E-mail, Slack, Teams, Matrix, Telegram, ntfy and webhook also show details, time and a link to the machine and group several notifications by urgency (the e-mail as
  HTML and text, Teams as a card in the colour of the level, ntfy with priority and an "Open machine" button, the webhook also with
  fields per event: level, machine, what, details, time in UTC, link). SMS example: "[syschecker] Warning: web01" / "System
  disk (/) will be full in about 13 days …", with several notifications one line each with level ("CRITICAL offline:
  web01, db02"); only characters of the standard SMS alphabet so 160 characters fit into one SMS. Every notification carries its real
  level: a disk that will only be full in days arrives as a warning (not critical) and does not raise an on-call alert
  (default "all critical").
- **No alert for what syschecker does itself:** scheduled or manual reboots, updates, agent updates and other jobs,
  “restart/shut down VM”, snapshots, restores and moves report no outages (offline, ping, container restarted) as
  long as the machine comes back within the expected window (reboot: scheduled time + 15 min, other jobs 10 min, VM
  tasks 15 min). A **restart of syschecker itself** triggers nothing either: the time the server was gone does not
  count, and agents get a good 5 minutes to report again. A task that fails is still reported.
- **On call:** critical notifications become alerts that someone has to acknowledge; on-call rota with rotation and
  substitutes, escalation (on call → substitute → admins), all-clear closes alerts. [oncall.md](oncall.md)

## 12. Reports, export and interfaces

- **Export** as CSV (Excel) and JSON: hosts, updates, packages, services, accounts, network, vulnerabilities,
  health, inventory, CIS results.
- **PDF reports:** monthly patch report, monthly backup report – also automatically by e-mail.
- **REST API** for everything the interface can do (`/api/docs`, [api.md](api.md)), personal API tokens.
- **Prometheus metrics** (`/api/v1/metrics`), example alerts, ready-made **Grafana dashboard**.
  [monitoring.md](../monitoring.md) *(German)*
- **Log forwarding** of audit log and events to syslog (UDP/TCP/TLS, JSON/CEF), Splunk HEC and SIEM, with a queue.
  [log-weiterleitung.md](../log-weiterleitung.md) *(German)*

## 13. Users, sign-in and permissions

[anmeldung.md](../anmeldung.md) *(German)*

- **Roles** viewer, operator, admin; **permissions per host group**.
- Switch accounts **off and on**; **expiry date** with time at which an account is disabled or deleted.
- Sign-in locally, via **LDAP/Active Directory** or **SSO (OpenID Connect)**, groups → roles.
- **Two-factor** (authenticator app or e-mail code, recovery codes), mandatory 2FA per role, lockout after failed
  attempts.
- **Audit log** of all changes; **time zone and language** per user.

## 14. App for iPhone and iPad

Separate repository; [app.md](../app.md), [ios.md](../ios.md) *(German)*

- **Manage** with the same functions and permissions as on the web: overview, machines, updates & jobs, Proxmox,
  VM backup, security (incl. CIS), provisioning, administration.
- Pairing via QR code with certificate pinning, sign-in with 2FA, **Face ID**, device management.
- Notifications via **Apple push without content**, background refresh and **local push on the company Wi-Fi**.
- **Device mode:** connect staff iPhones/iPads via QR code without an account; the app reports iOS version,
  passcode, Face ID/Touch ID and battery (no location, no apps), daily via a shortcut; reminder via push.

## 15. Running syschecker

- **Installation** with Docker Compose or without Docker; **setup wizard** that guides you through everything after the first login (*Administration → Setup*).
  [INSTALL.md](INSTALL.md)
- **Built-in help:** the **❓** button at the top right (or the <kbd>?</kbd> key) explains the current page – what it
  is about, how to proceed, the terms on it. The **help centre** (*Overview → Help & first steps*, `/help`) brings
  together first steps, all areas, the colours, a glossary and frequently asked questions, with search; German and
  English.
- **On the phone:** below 900 px width the main menu opens with the *Menu* button.
- **Database** SQLite or PostgreSQL; **standby server** and **several servers behind a load balancer**; separate
  process roles (web, ingest, worker). [standby.md](standby.md), [architecture.md](architecture.md)
- **Updating syschecker at the push of a button** – signed releases only; signed agents (Ed25519), SBOM.
  [releases.md](../releases.md) *(German)*
- **TLS** with an internal CA, an existing reverse proxy or Let's Encrypt. [tls.md](../tls.md) *(German)*
- **Moving the server address** (agents take over the new address with fallback).
- **Bilingual** (German/English – interface, API, e-mails, app), light/dark design, accessible; each menu area has
  its own colour, consistent page headers, buttons and metric tiles, also usable on a phone.
- Network and firewall overview: [netzwerk.md](../netzwerk.md); attack surface: [angriffsflaeche.md](../angriffsflaeche.md);
  security test: [sicherheitstest.md](../sicherheitstest.md) *(German)*.

## 16. Principles

- **Pull instead of push:** the agent opens the connection itself (HTTPS) – no incoming ports on the hosts.
- **Fixed job types only:** no arbitrary commands; parameters are checked on server and agent; `allowed_jobs` limits
  them per host.
- **Proxmox nodes are protected:** no updates, reboots or automated changes.
- **Check instead of silently changing:** baseline, CIS, drift and desired state only show; changes happen at the
  push of a button, as a fix draft or on a schedule – with a snapshot first where possible.
- **Traceable:** every activity under Jobs, every change in the audit log.
