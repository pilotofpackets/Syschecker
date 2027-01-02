# Security analysis

German original: [../sicherheit.md](../sicherheit.md) (authoritative if the two ever differ).

Status: version 0.12 and later (Linux agent 0.11, Windows agent 0.13-win, macOS agent 0.2-mac), after a complete
code review (sign-in, agent, provisioning/Proxmox, server core, interface). The statements are derived from the source
code: commands, files and network destinations were taken directly from `agent/syschecker_agent.py` and the server
code.

**Summary:**
- The **agent runs as root** and only opens **outbound** connections.
- **No inbound ports** are needed on monitored hosts.
- The **syschecker server is a particularly sensitive system**: whoever takes it over, or an admin/operator account,
  can install and remove packages, control containers and trigger reboots on all hosts.
- **The server cannot make hosts run arbitrary shell commands.**

---

## 1. What happens when the agent is installed?

`curl -fsSL 'https://SERVER/install.sh?token=…&profile=…' | sudo sh` does exactly this:

| Step | Effect |
|---|---|
| checks `python3` and `curl` | if missing, they are installed via the package manager (`apt-get update` + `install` or `dnf install`) |
| downloads `/usr/local/bin/syschecker-agent` | one Python file without further dependencies |
| downloads `/etc/systemd/system/syschecker-agent.service` | systemd service as `root`, `Nice=10`, I/O class `idle` |
| writes `/etc/syschecker/agent.conf` (mode `0600`) | contains server URL, **enrollment token** and profile (only created if the file does not exist yet) |
| enables and starts the service | `systemctl enable --now syschecker-agent` |

On the first start:
1. **Enrollment** with the server (`POST /api/v1/agent/enroll`) with machine ID and hostname. The server replies with
   **its own token for this host**, stored in `/var/lib/syschecker/state.json` (`0600`).
2. `apt-get update` or `dnf makecache` refreshes the package sources, then every 6 h (`refresh_interval`). This is the
   only change to the system in normal operation.
3. Send the inventory (every 5 min) and a heartbeat every 10 s, which also asks for jobs.

**Uninstalling:**

```bash
sudo systemctl disable --now syschecker-agent
sudo rm -rf /usr/local/bin/syschecker-agent /etc/systemd/system/syschecker-agent.service /etc/syschecker /var/lib/syschecker
sudo systemctl daemon-reload
```

Then delete the host in the web UI. This also invalidates its token.

For zero-touch installations (ISO/PXE) `late.sh` places the same files directly in the target system. For profiles
without a password, `/etc/sudoers.d/90-syschecker` (NOPASSWD for the profile user) is added, on Debian
`authorized_keys`, on SELinux systems a `restorecon`.

## 2. Which rights does the agent have and why?

The agent runs as **root**. This is needed for:

| Purpose | needs root because … |
|---|---|
| installing updates/packages (jobs) | package manager |
| password state of accounts | `/etc/shadow` is only readable by root |
| process behind open ports | `/proc/<pid>/fd` of other processes |
| Docker/Podman | access to the socket is root-equivalent |
| reboot jobs | `shutdown -r` |
| file monitoring (`sshd_config`, `sudoers`, …) | some files (e.g. `/etc/sudoers`) are only readable by root |

**What file monitoring transmits:** checksum, size, permissions and owner of the monitored files; the **content only
on a change** (for the diff) and **never** for secrets – `/etc/shadow`, `/etc/gshadow`, `*.key`, `*.pem`, `*.p12`,
`*/private/*`, SSH host keys and files with "secret", "password", "token" or "credentials" in their name. The server
can define the list of monitored files, but **only paths below `/etc/`** (symlinks are resolved and checked too);
other paths only locally via `watch_files` in `agent.conf`. Switch off per host: `file_watch = false` in `agent.conf`.

If you only want monitoring, switch off remote actions. The agent keeps running as root but performs no changing
actions:

```ini
# /etc/syschecker/agent.conf
allowed_jobs = none                         # monitoring only
# allowed_jobs = update_cache,upgrade       # allow updates only
docker = false                              # don't touch the Docker socket
```

### Read (read-only)

| Area | Source |
|---|---|
| System | `/etc/os-release`, `/etc/machine-id`, `/proc/cpuinfo`, `/proc/meminfo`, `/proc/stat` (CPU usage), `/proc/mounts`, `/proc/uptime`, load average, `statvfs` (usage/inodes), `/sys/class/dmi/id/{sys_vendor,product_name,product_uuid,product_serial}`, `/boot` (kernel file names), logged-in users (`loginctl`) |
| Security log (only if enabled on the server) | `journalctl -o json` only for sshd, sudo, su, useradd, userdel, usermod, gpasswd, passwd, chpasswd, login – alternatively `/var/log/auth.log` or `/var/log/secure` from the last read position |
| Cron | `/etc/crontab`, `/etc/cron.d/*`, user crontabs (`/var/spool/cron…`), `/etc/cron.{hourly,daily,weekly,monthly}`, `systemctl list-timers` |
| Certificates | certificate files in common places (Let's Encrypt, nginx, Apache, HAProxy, Postfix, Dovecot, `/etc/pki`, `/etc/ssl`, own `cert_paths`) – only the **public** part (`BEGIN CERTIFICATE`), key files are skipped; TLS handshake to the host's own listening ports (443, 8443, 636, 993 …) |
| Firewall | `ufw status`, `firewall-cmd --list-all` |
| Packages | `dpkg-query`, `apt list --upgradable`, `apt-mark`, `/var/log/apt/history.log*`, `/var/log/installer/initial-status.gz` or `rpm -qa`, `dnf check-update`, `dnf updateinfo` |
| Accounts | `/etc/passwd`, `/etc/group`, `/etc/shadow`, `/etc/sudoers`, `/etc/sudoers.d/*`, `~/.ssh/authorized_keys` of all accounts |
| Services | `systemctl list-units`, `systemctl list-unit-files`, `systemctl --failed` |
| Network | `ip -j addr/link/route`, alternatively `/proc/net/*`, `/sys/class/net/*`, `/etc/resolv.conf`, `/run/systemd/resolve/resolv.conf`, `/proc/<pid>/comm` |
| Containers | Docker/Podman API via `/var/run/docker.sock` or `/run/podman/podman.sock` |

### What is sent to the server and what is not

| sent | **not** sent |
|---|---|
| package names and versions, available updates | file contents, configuration files |
| account name, UID, groups, shell, home, admin yes/no | **password hashes**: only the state *set / locked / empty* |
| SSH key type, **SHA256 fingerprint** and comment | the public key itself |
| service names and state | logs (exception: selected security entries, see below), process arguments (exception: cron command lines) |
| security log: failed/remote sign-ins (account, source IP), accounts created/deleted, admin rights, password changed (only *that* it changed), log cleared, malware, antivirus off – per entry the line (shortened to 300–500 characters) | other log entries, passwords |
| serial number, logged-in user (inventory) | |
| IPs, MACs, routes, DNS servers, open ports with process names | network traffic |
| container name, image, state, health, compose project | **environment variables** and volumes of containers (often contain passwords) |
| hardware (incl. SMBIOS UUID for safe VM matching), disk usage, CPU usage/load/RAM, kernel | |
| cron jobs and timers: schedule, user, **command line** (shortened to 500 characters) | script contents |
| certificates: name, other names, issuer, expiry date, location | private keys |
| firewall rules (ufw/firewalld; Windows: enabled inbound rules with program path and service) | |

Note: the comment of an SSH key is often an e-mail address or a device name.

### Executed

Only these fixed programs, always without a shell (no `shell=True`, no string commands):

`dpkg-query`, `apt`, `apt-get`, `apt-mark`, `apt-config`, `unattended-upgrade`, `rpm`, `dnf`/`yum`,
`needs-restarting`, `zypper`, `pacman`, `checkupdates`, `arch-audit`, `systemctl`, `systemd-detect-virt`, `ip`,
`loginctl`, `journalctl` (read-only), `ufw` (only `status`), `firewall-cmd` (read-only), `shutdown`,
`docker compose` / `docker-compose` / `podman-compose`

Only for the jobs `user_ensure`, `user_remove`, `service_access`, `linux_harden` and `network_apply`: `useradd`, `usermod`, `userdel`,
`visudo` (checks the sudoers file before activating it), `restorecon` (SELinux), `netplan`, `nmcli`,
`systemctl restart networking`, `systemctl restart systemd-networkd`. For `cron_set`: `crontab -u <user>`,
`systemctl enable/disable --now <timer>`.

### What the server can trigger (jobs)

| Job | Effect | Restriction |
|---|---|---|
| `refresh` | send the inventory immediately | – |
| `update_cache` | `apt-get update` / `dnf makecache` | – |
| `upgrade`, `full_upgrade` | install updates (`dist-upgrade` / `distro-sync`) | configuration files are kept (`--force-confold`) |
| `install`, `remove`, `autoremove` | packages from the **configured package sources** | package names are checked on server **and** agent against `^[A-Za-z0-9][A-Za-z0-9+._:~-]*(=…)?$`, so no options and no shell characters are possible |
| `reboot` | `shutdown -r +N` | – |
| `container_start/stop/restart`, `image_prune` | Docker API | container name checked against a strict pattern |
| `compose_update` | `docker compose pull && up -d` in the project directory | directory from the container labels; only someone with Docker rights can set those |
| `user_ensure` | create/adjust a user: groups, shell, sudo (`/etc/sudoers.d/90-syschecker-<name>`), password hash, SSH keys | only on request (host → desired state) or once after a blueprint installation. Name, groups and shell checked against fixed patterns/lists; only SHA-512/yescrypt hashes, never plain text; SSH keys are managed in a marked block in `authorized_keys`, own keys are kept – written **with the user's rights** (child process with their uid/gid), so symlinks in the home cannot reach anything outside; the shell must be in `/etc/shells`; `root` and system accounts (UID < 1000) are off limits |
| `linux_harden` | delete the cloud image's default account (`userdel -r`), remove the NOPASSWD rule `/etc/sudoers.d/90-cloud-init-users`, `X11Forwarding no` | only once after a blueprint installation or as a fix draft. Never users from profile/blueprint, never root/system accounts, never the last admin; a sudo rule is only removed if the user stays admin afterwards (otherwise it stays with a note); changed SSH configuration is checked with `sshd -t` and reset otherwise |
| `service_access` | service access: system account for exactly **one** command under `/usr/local/sbin` or `/usr/local/bin`, plus the key line (`restrict,command=…`) and optionally `/etc/sudoers.d/95-syschecker-dienst-<name>` for this path only ([service-access.md](service-access.md)) | admins only, with an audit log entry (SHA-256, never the script contents). The agent builds the key line and the sudo rule itself from validated fields. It does not take over existing accounts and only replaces foreign files after confirmation in the preview. The script and the folders above it must belong to root and must not be writable for others. **Installing scripts** amounts to arbitrary code as root: only with a matching SHA-256, foreign files only after the preview. Switch it off with `allow_service_scripts = false` in agent.conf; the server cannot override that. Never on Proxmox nodes. Linux agent 0.11.40 or later |
| `service_set` | `systemctl enable --now` / `disable --now` for single services | only once after a blueprint installation (required/forbidden services of the profile) or as a fix draft. Unit names checked against a fixed pattern; the syschecker agent is never switched off |
| `locale_set` | `locale-gen`, `localectl set-locale` / `set-x11-keymap` / `set-keymap`, `/etc/default/keyboard`, if needed `apt-get install console-setup`, `setupcon` | only language and keyboard from the profile, values checked against fixed patterns |
| `network_apply` | network according to the blueprint (IP, mask, gateway, VLAN, IPv6 on/off, DNS, MTU) via netplan, NetworkManager, ifupdown or systemd-networkd | the agent checks all values too (IP addresses, domains, numbers) before touching a file. The old configuration is backed up; exactly what this change altered is reverted. If the agent cannot reach the server within **90 s** afterwards, it restores the old configuration automatically (also after a crash/restart of the agent) |
| `cron_set` | disable/enable a cron job (the line is commented out with `#syschecker-off#`), change the schedule; cron.daily scripts via the execute bit, systemd timers via `systemctl enable/disable` | only the schedule can be changed freely. **Changing commands** amounts to arbitrary code as root and is therefore only possible with `allow_cron_command_edit = true` in agent.conf (default: off). Changes only if the line still looks exactly as reported |
| `autoupdate_set` | switch unattended-upgrades or dnf-automatic on/off (own file `/etc/apt/apt.conf.d/52syschecker-auto-upgrades` or `systemctl enable/disable` of the dnf-automatic timers) | installs the tool from the configured sources when switching on, if needed |
| `pkg_search` | search the package sources for a name (`apt-cache search`/`policy`, `dnf repoquery`, `zypper search`, `pacman -Ss`) for the package catalogue | **Read-only** – no package is installed, no package source refreshed. The search term is checked on server and agent against `^[A-Za-z0-9][A-Za-z0-9+._-]{1,63}$`, programs run without a shell. Never on Proxmox nodes. From Linux agent 0.11.33 |
| `agent_update` | replace the agent's own file with the version from the server and reload | only with a valid Ed25519 signature for the key stored at installation, never a downgrade (see below) |
| `pve_restore_fetch` | Proxmox nodes only: fetch **one** backup from the set-up target into the staging storage for the restore test (`restic dump`, `borg extract --stdout`, `rclone cat`, `openssl` to decrypt if needed) | The server sends only the storage name and the backup (name, ID, path, size), all validated; credentials come from the setup on the node. Space check first (at least 5 GiB or 10 % stay free), low priority, the file gets its name only after success. No package, no update, no reboot |
| `pve_backup_setup` | Proxmox nodes only: set up or remove a backup target – install `rclone`/`restic`/`borgbackup` if missing (never updates), create the staging storage with `pvesm add dir`, configuration under `/etc/syschecker/` (0600), upload hook in `/etc/vzdump.conf`, test the connection | The server sends data only; every field is validated (storage name, package list, allowed rclone options, environment variables), programs run without a shell. The upload script is part of the signed agent. Only when an admin triggers it explicitly |

**Proxmox nodes are protected:** on a host with `/etc/pve` the agent only runs `refresh`, `verify`, `diagnose`,
`pve_backup_setup`, `pve_restore_fetch` and `agent_update` and refuses everything else – even if the server sends it. For detected Proxmox
nodes the server only creates read-only jobs anyway; backup target setup and agent update only when an admin triggers
them for exactly this node. Schedules, rollouts and bulk actions skip Proxmox nodes (details in
[../proxmox.md](../proxmox.md#geschützte-proxmox-nodes), German).

**Not possible:** a general job for arbitrary commands, reading or writing arbitrary files, packages from foreign
sources, changing other configuration. Exceptions that amount to custom code as root: scripts for service access
(`service_access`, can be switched off), users with sudo (`user_ensure`) and, only if allowed on the host, commands of
cron jobs (`allow_cron_command_edit`).

**Service access – what is newly possible and what is not:** an admin can place a script under `/usr/local/sbin` or
`/usr/local/bin` and allow a foreign SSH key to call exactly that script, as root if wanted. **Whoever takes over the
server or an admin account can use this to run their own code as root on the Linux hosts.** In effect `user_ensure` (a
user with sudo and their own key) already allowed that, but it required SSH access to the host. Not possible through
this job: other paths, fixed arguments, files outside these two folders, and replacing foreign scripts unnoticed. A
script with sudo may do everything it permits itself: if it does not check the request, the restriction does not help
either. On sensitive hosts set `allow_service_scripts = false` (then only programs that already exist in the two folders
can be called) or leave `service_access` out of `allowed_jobs`. If you use an [offline key](#agent-updates-agent_update)
so that a server takeover cannot distribute code, you need one of the two on every host.

If you don't want `user_ensure`/`network_apply` on a host, exclude them via `allowed_jobs` (e.g.
`allowed_jobs = refresh,update_cache,upgrade,install`). The same applies to `git_roots_set` (admins release directories
for Git projects from syschecker, the agent writes them into its agent.conf): without this job type only the local
release applies. A Git project with **"run start script as root"** (admins only, in the audit log) gives everyone who
may push to the repository root on the host – only use it for your own, protected repositories; to exclude this on a
host, leave `git_pull` and `git_script` out of `allowed_jobs`.

**Git projects** (`git_status`, `git_pull`, `git_script`, `git_keygen`, `git_clone`, see [../git.md](../git.md)) only
run in directories released on the host itself via `git_roots` in agent.conf (default: none). Git and the start script
run as the owner of the repository, never as root; the start script must be a checked-in, executable file in the
repository. So the server cannot specify an arbitrary command. Deploy keys are generated on the host, the private key
never leaves it; credentials in repository addresses are rejected or never reported. Jobs that an older agent would
misunderstand (only start script, only up to a commit, start script as root) are only handed to an agent with the
required version. If an agent update is pending, the job waits. Otherwise it fails with a note instead of executing
something else.

**Still powerful:** whoever controls the server can e.g. remove `openssh-server`, reboot hosts or install a package
from your sources that opens a service. Newly installed hosts also download the agent from the server. A compromised
server could therefore deliver manipulated code there.

### Agent updates (`agent_update`)

Agents update **only on request** (host page or Deploy → Add machines → Agent updates) and only if the new file
carries a valid **Ed25519 signature**. The agent receives the public key at installation (`update_pubkey` in
agent.conf); only root on the host can change it. Older versions are not installed (no downgrade to a vulnerable but
validly signed version) – unless `allow_downgrade = true` is set locally in agent.conf; the server cannot switch this
on. Before replacing, the agent checks the syntax; the old file stays as `.bak`.

| Mode | Who signs | Protection |
|---|---|---|
| **Server key** (default) | the server, key `agent-signing.key` next to the database (0600) | against manipulated files and transfer errors – **not** against a taken-over server |
| **Offline key** (`SYSCHECKER_AGENT_PUBKEY`) | you, on another computer | a taken-over server cannot distribute its own code to the hosts |

Set up an offline key:

```bash
# on your admin computer (not the server):
syschecker-server agent-keygen ~/syschecker-agent.key      # prints SYSCHECKER_AGENT_PUBKEY=…
# for every new agent version:
syschecker-server sign-agent ~/syschecker-agent.key agent/syschecker_agent.py   # creates …py.sig
syschecker-server sign-agent ~/syschecker-agent.key agent/syschecker-agent.ps1  # Windows agent (…ps1.sig)
```

Set `SYSCHECKER_AGENT_PUBKEY` in the server configuration, put `syschecker_agent.py.sig` next to the agent file,
reinstall hosts once via `install.sh` (new key). Without a valid `.sig` the server offers no update.

If you don't want self-updates on a host at all: don't include `agent_update` in `allowed_jobs`.

## 3. Firewall and communication

Complete list of all connections (server, agent, Proxmox, VMs without agent, PXE, API users):
**[../netzwerk.md](../netzwerk.md)** (German).

**Principle:** agents connect to the server, never the other way round.

```
 Hosts (agent) ──HTTPS 443──►  syschecker server  ◄──HTTPS 443── admin browser
                                   │
                                   ├──► SMTP (587/465/25)  mail server
                                   └──► HTTPS 443          hooks.slack.com, ntfy, Teams …
```

### On the syschecker server: inbound

| Port | from | for | needed? |
|---|---|---|---|
| **443/tcp** | all agents and admins | web UI, API, agent connections (Caddy). Docker: web UI and user API only from `SYSCHECKER_ADMIN_NETS`, agent paths go to the separate container `ingest` ([architecture.md](architecture.md)) | yes |
| 80/tcp | LAN | Caddy: redirect to HTTPS; from the internet only with Let's Encrypt (`SYSCHECKER_TLS_MODE=auto`) | no |
| 8000/tcp | installation network | `SYSCHECKER_PROVISIONING_URL`: HTTP only for boot files and installer configuration (PXE/iPXE); Docker: only the container `ingest`, interface and admin API don't exist there | only for PXE, otherwise block. Everything else is rejected over HTTP |

### On the syschecker server: outbound

| Destination | Port | for |
|---|---|---|
| mail server | 587 (STARTTLS) / 465 (SSL) / 25 | e-mail notifications, on-call paging |
| `hooks.slack.com` | 443 | Slack notifications |
| Teams workflow, `api.telegram.org`, Matrix homeserver, ntfy server (also personal on-call topics), webhook target | as configured | further notification channels (only if set up) |
| `api.push.apple.com` | 443 | push notifications to the app (only if set up) |
| `acme-v02.api.letsencrypt.org` | 443 | **only** with Let's Encrypt via Caddy (`SYSCHECKER_TLS_MODE=auto`); not needed with an internal CA, see [../tls.md](../tls.md) |
| DNS | 53 | name resolution |
| Proxmox API (each environment) | 8006 | create VMs, inventory every minute, actions – only with Proxmox |
| `osv-vulnerabilities.storage.googleapis.com` | 443 | security advisories (daily, download only; can be switched off or mirrored internally) |
| `formulae.brew.sh` | 443 | Homebrew catalog for outdated programs on Macs (every 2 h by default, download only, only if there are Macs; can be switched off) |
| `api.hetzner.com` | 443 | **only** with a Hetzner API token on a backup target on a Storage Box: read size, usage and snapshots (every 30 minutes, `GET` only), see [proxmox.md](proxmox.md#hetzner-storage-box) |

### On every monitored host

| Direction | Destination | Port | for |
|---|---|---|---|
| outbound | syschecker server | 443 (or 8000) | agent. **The only new connection.** |
| outbound | package sources (archive.ubuntu.com, security.ubuntu.com, deb.debian.org, Rocky/Alma mirror or own mirror) | 80/443 | existed before; the agent triggers `apt-get update` |
| outbound | container registries (registry-1.docker.io, ghcr.io, …) | 443 | only with Docker: the **Docker daemon** asks for new image digests every 6 h (`image_check_interval = 0` switches this off) |
| inbound | syschecker server | ICMP echo (ping) | optional: ping display, response time trends and offline detection. Without ICMP only the HTTPS heartbeat counts |
| inbound | otherwise | – | **none** |

Proxy: the agent honours `HTTPS_PROXY`/`NO_PROXY`. Set them as a systemd override:

```bash
sudo systemctl edit syschecker-agent
# [Service]
# Environment=HTTPS_PROXY=http://proxy.lan:3128
```

### During a zero-touch installation

| Who | Destination | Port | for |
|---|---|---|---|
| installer | syschecker server | 8000 or 443 | configuration (autoinstall/preseed/kickstart), `late.sh`, agent |
| installer (Ubuntu PXE) | syschecker server | 8000 | ISO download (~3 GB) from `/boot/` |
| installer | package sources | 80/443 | packages (Debian, Rocky, Ubuntu updates) |
| PXE client | DHCP/proxy DHCP | 67/udp, 4011/udp | network boot |
| PXE client | TFTP server | 69/udp | iPXE binary |
| Proxmox host | syschecker server | 443 | load the cloud-init snippet |
| Proxmox host | cloud-images.ubuntu.com | 443 | cloud image (once) |

The preparation tools (`prepare-netboot.sh`, `build-ipxe.sh`) download from releases.ubuntu.com, deb.debian.org,
dl.rockylinux.org, repo.almalinux.org, dl.fedoraproject.org and github.com (iPXE source code).

### Machines without agent (foreign VMs)

For Proxmox VMs with `managed: false` syschecker installs **no** agent. On first boot the VM loads a script with its
one-time token (hostname, packages from its own sources, users with SSH keys/password hash/sudo), sends back the last
lines of the log (`/var/log/syschecker-grundinstallation.log`) and has no connection afterwards; the token expires in
the process. From then on syschecker sees and controls the machine only via the Proxmox API (including the CPU and
memory trends).

### Windows (setup and Windows agent)

- **Setup on first boot**: the bootstrap in the template reads the blueprint token from the SMBIOS serial number and
  fetches a script only for this VM via HTTPS (`POST /api/v1/windows/setup`). If a domain join was chosen, it contains
  the **password of the join account**. Therefore: a dedicated account that may only create computer objects in the
  target OU (no domain admin). The script is only executed in memory; the answer file with the administrator password
  is deleted by `SetupComplete.cmd` or the setup. Without agent the token expires after the setup, with agent on its
  enrollment. As long as the token is valid, anyone who knows it (e.g. Proxmox admins via the VM configuration) can
  fetch the script.
- **Windows agent**: PowerShell script as a scheduled task under **SYSTEM** (equivalent to root), no open port. The
  host token is stored encrypted with **DPAPI (LocalMachine)** in `C:\ProgramData\syschecker\agent.json`; the
  directory is only accessible to SYSTEM and administrators. It **only** runs `refresh`, `upgrade` (Windows Update),
  `reboot`, `win_install` (programs from the Windows catalog, winget/Chocolatey), `verify` (read-only), `diagnose`
  (read-only, fixed commands per topic), `win_harden` (exactly one of six built-in hardenings: firewall on, SMBv1 off,
  RDP only with NLA, guest account off, UAC on, Defender real-time protection on), `autoupdate_set` (Windows Update
  policy), `app_update` (outdated programs via `winget upgrade`, only valid winget IDs), `pkg_search` (read-only `winget search` for the program catalogue, from 0.14.4-win) and `agent_update`; it also
  reads `winget upgrade` (every 2 h by default) and – only if enabled on the server – selected events of the event log
  (security, system, Defender); every other job, topic or hardening is rejected. Self-updates as with the Linux agent:
  only with a valid **Ed25519 signature** (same key, offline key too; the public key is in `agent.json` since
  installation) and never as a downgrade.
- **macOS agent** (clients only): script (JavaScript for Automation) as a LaunchDaemon under **root**, no open port.
  Host token in `/Library/Application Support/syschecker/agent.json` (0600, directory 0700); for `curl` it is in a
  header file (0600) instead of on the command line (otherwise visible in `ps`). It **only** runs `refresh`, `upgrade`
  (`softwareupdate`), `reboot`, `agent_update` (Ed25519 signature, no downgrade), `verify`, `autoupdate_set`,
  `diagnose` (fixed commands per topic), `mac_harden` (five fixed hardenings) and `mac_notify` (message to the
  logged-in user); everything else is rejected. Security log (only if enabled): `log show` with a fixed filter (sshd,
  sudo, failed sign-in, accounts).
- **Foreign Windows VMs** get no agent; syschecker only reads the QEMU guest agent's information via Proxmox (without
  `exec`).

### External backup targets (S3, SFTP, FTP, Borg, Restic, Rclone)

The credentials are stored in the syschecker database and – after setup – on every Proxmox node under
`/etc/syschecker/` (readable by root only). The setup command contains them in plain text and is only visible to
admins (the call is in the audit log). For S3 create a key with rights only on the target bucket/prefix; with a
passphrase the backups are encrypted before upload.

## 4. Secrets and where they are stored

| Secret | Location | Protection |
|---|---|---|
| agent token (per host) | host: `/var/lib/syschecker/state.json` (0600) · server: only a **SHA-256 hash** | deleting the host in the UI invalidates the token |
| enrollment token (global) | server DB, `agent.conf` (0600), **in installer URLs and PXE configuration** | shared secret, see risks |
| blueprint token (`pl_…`) | server DB, installer URLs/ISO of this one host, SMBIOS serial number of the Proxmox VM | valid for one blueprint only, opens only its installer data, expires on enrollment |
| API token, global (admin rights) | server DB, only admins see it | treat like an admin password; better deactivate it (users → API tokens) |
| personal API tokens (`sc_…`) | server DB only as a **SHA-256 hash**, shown once | role at most the user's, expiry date (max. 365 days), invalid when the account is disabled, revocable; the audit log shows the user |
| updater token (`upd_…`) | server DB only as a **SHA-256 hash**; on the syschecker host in `/etc/syschecker-updater.conf` | may only report releases and fetch requested updates |
| web passwords | server DB, PBKDF2-SHA256 (600,000 rounds; older hashes are renewed at the next login) | at least 10 characters |
| password hash in a profile | server DB, delivered in autoinstall/kickstart/preseed/cloud-init | SHA-512-crypt; better leave empty and use SSH keys |
| client token (GPO script, one-liner) | server DB; in the GPO script | store the script readable only by domain computers; token can be rotated. Enrolls only as a client; approved automatically only with an enabled AD account + client network |
| AD read account, Kea password, OPNsense API secret | server DB in plain text, never shown in UI and API | grant read rights only (AD: normal domain account; OPNsense: dedicated API user only for DHCP leases) |
| SSH key for SSH push | server DB (private), public part on the page | only add on clients syschecker may onboard; can be rotated. Push passwords are not stored |
| SMTP password, Slack/Teams webhook, Matrix access token, Telegram bot token, ntfy token, webhook secret, personal on-call ntfy topics | server DB in plain text, never shown in UI and API (ntfy topics only to admins) | protect the DB file and backups; for Matrix/Telegram dedicated bot accounts with access only to the alert room |
| Proxmox API token | server DB in plain text, never shown in the UI | create the token with privilege separation and only the needed roles (`PVEVMAdmin`, `PVEDatastoreUser`, `PVEAuditor` – the latter read-only); TLS via fingerprint pinning |
| LDAP service account, SSO client secret | server DB in plain text, never shown in the UI | service account with read rights only; user passwords are checked by the directory server (bind), syschecker never stores them – see [../anmeldung.md](../anmeldung.md) |
| Splunk HEC token, SIEM header | server DB in plain text, never shown in the UI | token only with write access to the target index; also keep the audit log externally (syslog/SIEM) so it survives a compromised server |
| password hashes in blueprints | server DB, delivered to the agent (`user_ensure`) or Proxmox (`cipassword`) | SHA-512-crypt; prefer users without a password (SSH key only) |
| session secret | server DB | signs the sign-in cookies |
| domain join account (Windows) | server DB in plain text, never shown in the UI; sent once via HTTPS to new Windows VMs | account only with the right "create computer objects" in the target OU |
| credentials of external backup targets (S3 secret, SFTP key, FTP password, passphrase, restic/borg passwords) | server DB and `/etc/syschecker/` on the Proxmox nodes (0600) | limit rights at the target to writing/deleting in your own area |
| Windows agent token | Windows: `agent.json`, DPAPI-encrypted · server: only a **SHA-256 hash** | deleting the host in the UI invalidates the token |

**The database (`/data/syschecker.db`) is the most valuable target** – and so is every backup
(`/data/backups/*.tar.gz`, which also contains the signing key). Backups are 0600; if you store them elsewhere,
protect them just as well. Besides the secrets the database contains a complete map of your infrastructure: accounts,
open ports, versions with known vulnerabilities. With PostgreSQL ([standby.md](standby.md)) the same applies to the database server: access only from the
syschecker servers (`pg_hba.conf`), connection with TLS (`sslmode=verify-full`); the password is in
`SYSCHECKER_DATABASE_URL` (`deploy/.env`, 0600).

## 5. Protection mechanisms in the server

- Every host has its own token and sees and finishes **only its own** jobs.
- Roles: viewer, operator, admin, checked server-side for web and API. Only admins see tokens and password hashes –
  they are redacted for others in job parameters and profile users too.
- Sessions: signed cookie, `HttpOnly`, `SameSite=Strict`, bound to a session generation. Changing the password,
  disabling **and signing out** end all sessions immediately.
- Mandatory 2FA applies to personal API tokens as well; changing the second factor is only possible after disabling it
  with the password.
- CSRF: writing requests with a foreign `Origin` are rejected, including `null` (sandboxed frames) and requests
  without a cookie. Return addresses (`next`, `back`) only lead to pages on the server itself.
- Containers: the server runs as an unprivileged user, without Linux capabilities and with `no-new-privileges`.
- LDAP: referrals to other servers are not followed, so the service account password only goes to the configured
  servers.
- Output is HTML-escaped (Jinja autoescape). Data from agents or Proxmox (hostnames, cron users, VM names) never ends
  up in JavaScript – confirmation prompts are `data-confirm` attributes.
- A known host (same machine ID) is only re-keyed with its previous token; without it the enrollment lands in the
  approval list.
- Proxmox VMs are matched to hosts via blueprint, then SMBIOS UUID and only last via a unique MAC – a host cannot
  "grab" a foreign VM (snapshots, rebuilds).
- **App (iPhone/iPad):** per device a device token (rights as on the web, readable on the device only after Face ID)
  and a feed token that may only read events; both 90 days, extended on use, revocable individually (My account,
  Administration → App devices). Apple Push transmits no content – on-call pages too only say "alert – please
  acknowledge" ([oncall.md](oncall.md)). Details: [../app.md](../app.md).
- `X-Forwarded-*` only counts from the configured reverse proxy (`SYSCHECKER_TRUSTED_PROXIES`; Docker: only the Caddy
  container) and from load balancers explicitly listed in `SYSCHECKER_LB_NETS`
  ([standby.md](standby.md#several-active-servers-behind-a-load-balancer)).
- Audit log for sign-ins (failed ones too), jobs, profile and user changes, alert acknowledgements.
- Provisioning endpoints require the enrollment token. A blueprint token is valid only for the profile of its
  blueprint; if the global token is switched off, it delivers nothing except the PXE entry. Unknown MACs do **not**
  install automatically via PXE by default.

## 6. Known risks and limits

| Risk | Assessment | Countermeasure |
|---|---|---|
| **Takeover of the server or an admin/operator account** | high: install/remove packages and reboot on all hosts | isolate the server, web UI only via VPN/management network, few operators/admins, check the audit log; `allowed_jobs` on sensitive hosts |
| **Enrollment token known** | medium: an attacker can enroll fantasy hosts (wrong inventory data). Taking over a **known** host has not been possible without its previous token since 0.8 – otherwise the enrollment waits for approval | switch on **approval of new hosts** (Deploy → Add machines → Tokens & enrollment): hosts enrolled with the global token – also a re-enrollment with the machine ID of a known host – first land in an approval list and get neither jobs nor insight until then; the old token of the known host stays valid meanwhile. Also use **one-time tokens** for onboarding and block the global token for agent enrollments – blueprints (Proxmox, PXE, USB/ISO) bring their own one-time token and keep working; rotate the global token in the UI. Agents delete the token from their configuration after onboarding |
| **HTTP** (only the provisioning URL for PXE) | low to medium in the installation network: installer configuration can be read | HTTPS is enforced; agent code and all agent connections always use HTTPS with an embedded CA. Offer the provisioning URL only in the installation VLAN |
| `curl … \| sh` | trust in server and transport | only via HTTPS; alternatively download and check the script first |
| password guessing | low: 1 s delay per failed attempt; **lock per address** after 10 failed attempts within an hour for 30 min (whatever the user name); **account lock** after 5 failed attempts (password or 2FA code) for 15 min, after that every further failed attempt locks again immediately – the account lock does not apply to addresses the user has already signed in from successfully, so strangers cannot lock anyone out permanently; notification "web account locked" | additionally make **2FA** mandatory for admins/operators. Admins unlock accounts and addresses under users; `SYSCHECKER_LOCK_AFTER` / `_LOCK_MINUTES`, `SYSCHECKER_IP_LOCK_AFTER` / `_IP_LOCK_MINUTES`. Behind a reverse proxy set `SYSCHECKER_TRUSTED_PROXIES` correctly, otherwise all sign-ins look like one address |
| agent as root | inherent | the code is one file without dependencies and can be reviewed; `allowed_jobs`, `docker = false` |
| Docker daemon queries registries | low: metadata requests, no pull | `image_check_interval = 0` |

## 7. Recommendations (order = priority)

*For an external security test:* [../sicherheitstest.md](../sicherheitstest.md) and the list of all routes [../angriffsflaeche.md](../angriffsflaeche.md) (German). *Verifying releases, SBOM:* [../releases.md](../releases.md).

1. **HTTPS everywhere**: ideally with a certificate from your internal CA and `SYSCHECKER_CA_FILE` – then all new
   machines get the CA automatically, and mail servers/Proxmox with certificates of your own CA are verified too
   ([../tls.md](../tls.md)). Plus `SYSCHECKER_PUBLIC_URL=https://…`, `SYSCHECKER_SECURE_COOKIES=true`.
2. **Open port 8000 only in the installation network**, or close it completely if you don't use PXE/ISO.
3. **Web UI not public**, reachable only via VPN or management network – in Docker with `SYSCHECKER_ADMIN_NETS`
   (default: private networks only), see [architecture.md](architecture.md).
4. **Few admins and operators**; everybody else gets the viewer role. Keep the notifications "account gets admin
   rights" and "new SSH key" active.
5. **Profiles with SSH keys instead of passwords.**
6. **Rotate the enrollment token** when ISOs, snippets or PXE configurations are no longer needed or might have fallen
   into the wrong hands.
7. **Encrypt database backups** (volume `syschecker-data`).
8. On particularly sensitive hosts `allowed_jobs = none` or only `update_cache,upgrade`.
