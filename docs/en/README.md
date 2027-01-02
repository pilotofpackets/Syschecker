# syschecker – English documentation

Central management and monitoring of Linux machines (plus Windows and macOS clients and Proxmox VMs) – with zero-touch
installation. The web interface, API texts, e-mails and the app are available in **German and English** per user
(user menu → *Display → Language*, or *My account*; server default: `SYSCHECKER_LANGUAGE=en`).

> **New here?** Follow [INSTALL.md](INSTALL.md). After installing, **Administration → Setup (step by step)** shows what
> is left to do and detects by itself what is already done. On every page the **❓** button at the top right explains
> what it is about; everything else is in the help centre (*Overview → Help & first steps*).
> **Security:** what the agent may do, ports and communication paths: [security.md](security.md).
> Changes per version: [../../CHANGELOG.md](../../CHANGELOG.md) (German).

## What it does

- **Inventory**: packages with versions, kernels, OS, hardware, disks, network, failed systemd units, containers,
  accounts with admin rights and SSH keys, services, cron jobs and timers, certificates; asset data (serial, warranty,
  location) with CSV export/import.
- **Updates**: which packages are outdated, which are security updates, where a reboot is needed; install with a
  button, per host or as a bulk action; **rollouts in waves** (test group first, then one by one); schedules and
  maintenance windows; checked updates for Docker/Git with snapshot and automatic rollback.
- **Known vulnerabilities**: daily matching against the distributions' security advisories (Ubuntu USN, Debian
  DSA/DLA, Rocky, Alma, SUSE; data from osv.dev or an internal mirror) with CVEs and what helps per host.
- **Health**: disks filling up (with a forecast when they will be full), failed services, expiring TLS certificates,
  memory/load, end of OS support, VMs without a recent backup; **performance trends** of CPU, memory, disk and response
  time for 6 hours to 1 year (per-minute values with peaks), also for foreign VMs without agent.
- **On call**: critical events become alerts that someone has to acknowledge; rotation with overrides, escalation
  (on call → backup → admins) via e-mail, app push and ntfy – [oncall.md](oncall.md).
- **Baseline security**: score per host (SSH root/password login, firewall, automatic updates, accounts without
  password …) with fix buttons; file change monitoring with diffs; security logs (failed sign-ins, admin rights,
  cleared logs, malware) from Linux, Windows and macOS.
- **Drift / desired state**: hosts against profiles (required/forbidden packages, versions, kernel), host-specific
  additions; network, users and packages are applied only on request (network with automatic rollback).
- **Proxmox**: several environments (production/test/dev), cluster-aware; VMs, snapshots, templates, node health
  (SMART/wearout, storage, ZFS/Ceph, quorum), Proxmox Backup Server; **VM backup plans** to Proxmox storages and
  external targets (S3, SFTP, FTP, Borg, Restic incl. Hetzner Storage Box, Rclone) – encrypted, checked at the target,
  3-2-1 coverage overview, restore tests, restore from syschecker, monthly PDF report; back up a single VM now to any
  target.
- **New machines by blueprint**: hostname, network (VLAN, static/DHCP, IPv6, DNS), users and packages – syschecker
  creates the VM in Proxmox or delivers everything to PXE or a USB stick; series like `web01`, `web02` …; machines are
  completely finished (all updates, reboot) before they count as ready. Also **foreign machines** without agent (only
  Proxmox and the base installation).
- **Zero touch**: USB/ISO and PXE for Ubuntu, Debian, Rocky, AlmaLinux and Fedora, cloud-init for VMs, a one-liner for
  existing machines.
- **Windows and macOS clients**: agents, GPO/MDM onboarding, Windows Update and outdated programs (winget, Homebrew
  catalog), hardening checks – see [../windows.md](../windows.md), [../macos.md](../macos.md),
  [../clients.md](../clients.md) (German).
- **Git projects on servers**: bind or clone applications, compare state, `git pull` plus start script by button or
  automatically, deploy keys per project.
- **App for iPhone and iPad**: same functions and rights as on the web, pairing via QR code, 2FA and Face ID, push
  notifications without content, local push in the company Wi-Fi – LAN/VPN only.
- **Users & roles**: viewer, operator, admin with audit log, permissions per host group, teams as owners of hosts;
  sign-in via LDAP/Active Directory or SSO (OpenID Connect).
- **Notifications**: e-mail, Slack, Microsoft Teams, Matrix, Telegram, ntfy, SMS gateway, webhook – targeted at the responsible
  team; **log forwarding** to syslog, Splunk HEC and SIEM; **Prometheus metrics** and a Grafana dashboard.
- **Releases and updates**: versioned releases with changelog; the updater on the syschecker host installs new
  versions at the push of a button with a backup and automatic rollback.
- **Interfaces**: REST API with **400+ endpoints** ([api.md](api.md), interactive at `/api/docs`) and Prometheus
  metrics.

| Distribution | Monitoring | Zero touch (ISO/PXE) | cloud-init (VM) |
|---|---|---|---|
| Ubuntu 22.04+ | apt | autoinstall | ✓ |
| Debian 12/13 | apt | preseed | ✓ |
| Rocky / AlmaLinux / RHEL 8–10 | dnf | kickstart | ✓ |
| Fedora | dnf | kickstart (untested) | ✓ |
| openSUSE Leap / Tumbleweed, SLES 15 | zypper | – | ✓ |
| Arch Linux | pacman | – | ✓ |

The agent always opens the connection itself (pull): machines behind NAT or firewalls work without inbound ports.

## Documents

In English:

| Document | Content |
|---|---|
| [features.md](features.md) | **all features by area, briefly summarised** – start here |
| [INSTALL.md](INSTALL.md) | installation: test VM in 15 minutes, production with HTTPS, updating |
| [security.md](security.md) | security analysis: agent rights, what is sent, jobs, ports, secrets, risks, recommendations |
| [architecture.md](architecture.md) | containers `web`, `ingest`, `worker`, Caddy, scaling limits |
| [oncall.md](oncall.md) | on call: alerts, acknowledging, escalation, rotation, overrides |
| [standby.md](standby.md) | PostgreSQL instead of SQLite, moving data, a second server as standby, database replication |
| [proxmox.md](proxmox.md) | Proxmox environments, clusters, VM backup and backup targets, restore, PBS, node health |
| [ipam.md](ipam.md) | connecting NetBox or your own API: networks in blueprints, next free IP, registering, reverse lookup |
| [api.md](api.md) | all REST endpoints with role and purpose (generated) |
| [cis.md](cis.md) | CIS check for Linux with OpenSCAP and the ComplianceAsCode CIS profiles |
| [service-access.md](service-access.md) | service access: an account for exactly one command over SSH, template format |
| [../../SECURITY.md](../../SECURITY.md) | reporting a vulnerability (German/English) |

In German (the interface itself is fully available in English):

| Document | Content |
|---|---|
| [../bauplan.md](../bauplan.md) | blueprints for new hosts: network, users, packages, series, foreign machines |
| [../zustand.md](../zustand.md) | health checks, thresholds, performance trends, forecast, maintenance mode, baseline score |
| [../windows.md](../windows.md) | Windows agent, templates, domain join, Windows Update, hardening |
| [../macos.md](../macos.md) | macOS agent, MDM, software updates, hardening |
| [../ios.md](../ios.md) | iPhone and iPad: device mode of the app (iOS version, passcode, reminders) |
| [../clients.md](../clients.md) | client onboarding (GPO, MDM, SSH push), outdated programs |
| [../git.md](../git.md) | Git projects on servers: roots, clone, pull, start script, deploy keys |
| [../netzwerk.md](../netzwerk.md) | every network connection of server, agents, Proxmox, PXE |
| [../tls.md](../tls.md) | certificates: internal CA, Let's Encrypt, reverse proxy |
| [../anmeldung.md](../anmeldung.md) | sign-in: LDAP/Active Directory, SSO (OpenID Connect), 2FA |
| [../app.md](../app.md) | iPhone/iPad app: pairing, push, local push, API for the app |
| [../monitoring.md](../monitoring.md) | Prometheus metrics, alert examples, Grafana dashboard |
| [../log-weiterleitung.md](../log-weiterleitung.md) | log forwarding: syslog, Splunk HEC, SIEM, host security logs |
| [../inventar.md](../inventar.md) | asset inventory, CSV import/export |
| [../pxe.md](../pxe.md), [../zero-touch.md](../zero-touch.md) | network boot and USB/ISO installation |
| [../api-vms.md](../api-vms.md) | VM ordering API with templates and limits |
| [../abnahme.md](../abnahme.md) | acceptance test against a real test Proxmox |
| [../releases.md](../releases.md) | signed releases (SSH), verifying, SBOM (CycloneDX) |
| [../sicherheitstest.md](../sicherheitstest.md) | documents for a penetration test: trust boundaries, test setup, focus areas |
| [../angriffsflaeche.md](../angriffsflaeche.md) | every HTTP route with container, authentication and role (generated) |

## License

syschecker is licensed under the [GNU Affero General Public License 3.0](../../LICENSE) (`AGPL-3.0-only`), © 2026 pilotofpackets. Everybody may use, study, change and share it. Whoever passes on a **changed** version, or offers it to others over a network, must give them its source code under the same license. There is no warranty. Swagger UI is included under Apache-2.0.
