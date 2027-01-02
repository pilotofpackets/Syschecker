# REST API – all endpoints

Generated from the OpenAPI description (`python tools/gen_api_doc.py`) – do not edit by hand. German version: [../api.md](../api.md).
Interactive, with all fields and examples: `https://<syschecker>/api/docs` (in the language of the request).

Authentication: `Authorization: Bearer <API token>` (personal token under *My account → API tokens* or the global token). Roles: **viewer** reads, **operator** triggers, **admin** configures; permissions per host group apply here as well. The API never returns secrets (passwords, tokens, keys), only `…_set: true/false`; empty secret fields keep the old value when saving. Write calls are recorded in the audit log. Errors: `400` invalid, `403` role/host group, `404` unknown, `409` conflict/busy, `502` remote side (Proxmox, mail …) unreachable.

Language: texts in responses (error messages, labels, events) come in English with the account language set to English, `Accept-Language: en` or `?lang=en`. Identifiers (names, status, kind …) stay unchanged; German identifiers get the translation next to them in `<field>_label` (`status_label`, `state_label`, `kind_label` …).

**476 endpoints.**

## Agents and setup

| Method | Path | Role | Purpose |
|---|---|---|---|
| POST | `/api/v1/agent/cis` | agent token | Result of a CIS check (agent 0.11.25 or later): ``product``, ``profile``, ``version``, ``rules`` [{id, t, r, s, c}], ``counts``, ``duration``, ``job_id``. |
| GET | `/api/v1/agent/cis/content/{product}` | agent token | Datastream (gzip) for the check; the agent verifies the SHA-256 from the job. |
| POST | `/api/v1/agent/enroll` | enrollment token | Agent Enroll |
| GET | `/api/v1/agent/jobs` | agent token | Agent jobs |
| POST | `/api/v1/agent/jobs/{job_id}` | agent token | Agent Job Result |
| GET | `/api/v1/agent/ping` | agent token | Connection test of the agent (e.g. after a network change); counts as a heartbeat. With ``job``: heartbeat for a running job – "cancel": true if it was cancelled (the agent then stops it). |
| POST | `/api/v1/agent/report` | agent token | Agent Report |
| POST | `/api/v1/windows/setup` | blueprint token | Setup script (PowerShell) for the VM with this blueprint token. Fetched again after restarts until the setup is finished. May contain the password of the domain join account. |
| POST | `/api/v1/windows/setup/log` | blueprint token | Progress of the setup into the blueprint log; step “fertig” (finished) completes it. |

## App (iPhone/iPad) – sign-in, devices, events

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/api/v1/account/devices` | signed in | Your own app devices; `current` = the device of the calling token. |
| DELETE | `/api/v1/account/devices/{device_id}` | signed in | Account Device Revoke |
| GET | `/api/v1/account/pairing` | signed in | Content of the QR code for pairing the app (address, fingerprint of the internal CA). |
| GET | `/api/v1/app/device` | signed in (feed token too) | Your own device with push settings (also with the feed token). |
| PATCH | `/api/v1/app/device` | signed in | Name, app version, push (on/off, event types, minimum severity, `push_clients`: clients too) and APNs device token (`apns_token` as hex, empty = sign out; `apns_env` sandbox/production). Only with the device token. |
| GET | `/api/v1/app/events` | signed in | Event types for the push settings of the app (label, severity, default). |
| GET | `/api/v1/app/feed` | signed in (feed token too) | Events for the app (ascending). `after` = `last_id` of the previous call; without: the last `limit`. Account events only for admins. Also with the feed token. |
| GET | `/api/v1/app/info` | public | Without sign-in: name, version, sign-in methods and push options of the server as well as the fingerprint of the internal CA (for pairing the app). |
| GET | `/api/v1/app/stream` | signed in (feed token too) | Server-sent events for the Local Push extension (company Wi-Fi) and the app in the foreground: only events matching the device's push settings. A comment as a sign of life every 25 s; after one hour the stream ends and t |
| POST | `/api/v1/auth/login` | public | App sign-in like on the web (local or LDAP, second factor, account and address lockout, audit log). Without `otp` and with 2FA: 401 with `mfa_required` (with email the code is sent now). Returns a device token (permissio |
| POST | `/api/v1/auth/logout` | signed in | Signs out this device: device and feed tokens are revoked. |
| GET | `/api/v1/devices` | admin | All app devices of all users. |
| DELETE | `/api/v1/devices/{device_id}` | admin | Device Revoke Any |
| GET | `/api/v1/settings/app-push` | admin | APNs access (Team ID, Key ID, Bundle ID; the key is never returned, only `key_set`). |
| PUT | `/api/v1/settings/app-push` | admin | `private_key` = content of the .p8 file; empty leaves the stored key unchanged. |
| POST | `/api/v1/settings/app-push/test` | admin | Test notification to all your own devices with push notifications enabled. |

## Git projects

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/api/v1/git-projects` | viewer | All Git projects of all hosts with their state (state: current, behind, ahead, dirty, detached = no branch checked out, error, unknown), running job (busy: job_id, type, status, label; otherwise null) and counters. |
| POST | `/api/v1/git-projects/bulk` | operator | Bulk action: {"ids": [1, 2], "action": "pull" / "run-script" / "check"}. pull = git pull and start script as configured; run-script = start script only on the current commit (fetches nothing). Projects with a running Git |
| DELETE | `/api/v1/git-projects/{pid}` | admin | Stop managing the project – nothing changes on the host. If it belongs to a shared project, only this machine drops out. |
| GET | `/api/v1/git-projects/{pid}` | viewer | Project Get |
| PUT | `/api/v1/git-projects/{pid}` | admin | Change name, user, branch, start script (also script_root = as root), check interval, action and checks (function check after the update); not the path. 400 if it belongs to a shared project (set_id) – then PUT /git-sets |
| POST | `/api/v1/git-projects/{pid}/check` | operator | Sync now (git fetch): branch, state, how many commits ahead/behind, local changes. If a sync is already running or waiting, its ``job_id`` is returned with ``already: true`` (no new job, no error). |
| POST | `/api/v1/git-projects/{pid}/clone` | admin | Clone (after adding the deploy key on GitHub). {"url": "…"} adds or changes the repository address (e.g. project bound before the directory existed). The agent creates missing directories under git_roots. |
| POST | `/api/v1/git-projects/{pid}/detach` | admin | Detach the project from the shared project: it remains on this machine as an individual project with the same settings. |
| POST | `/api/v1/git-projects/{pid}/keygen` | admin | Create a deploy key on the host (or show the existing one) and store it in the repository; {"ssh_remote": true} switches an https address of GitHub/GitLab to SSH. Add the public key at GitHub under Settings → Deploy keys |
| POST | `/api/v1/git-projects/{pid}/pull` | operator | git pull --ff-only and – on a new state or with script_always – the start script. With local changes or the wrong branch nothing is changed. {"target": "<commit>"} updates only up to and including this commit (fast-forwa |
| POST | `/api/v1/git-projects/{pid}/run-script` | operator | Run the start script now on the current commit – fetches nothing (new commits stay out). 400 if no start script is set. |
| GET | `/api/v1/hosts/{host_id}/git-projects` | viewer | Bound projects of a host and the repositories found by the agent under git_roots. |
| POST | `/api/v1/hosts/{host_id}/git-projects` | admin | Bind an existing repository: {"path": "/srv/app", "name", "run_as" (empty = owner), "branch", "script" (relative, committed, executable), "script_always", "script_timeout", "script_root" (start script as root, agent 0.11 |
| POST | `/api/v1/hosts/{host_id}/git-projects/clone` | admin | Fetch a new project: like "bind" plus {"url": "git@github.com:firma/app.git"}; the directory must not exist yet (the agent creates missing directories under git_roots). Without "path" = first shared directory + repositor |

## Hosts

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/api/v1/diagnose-topics` | viewer | Topics for POST /hosts/{id}/diagnose (identifier -> label); "unit" additionally needs a service name (systemd unit or Windows service name). Linux only: ssh, cloud-init; Windows only: defender, rdp. |
| GET | `/api/v1/hosts` | viewer | All hosts with status; drift_count = deviations from the profile (like the row color in the web interface). |
| DELETE | `/api/v1/hosts/{host_id}` | admin | Delete host |
| GET | `/api/v1/hosts/{host_id}` | viewer | Get host |
| PATCH | `/api/v1/hosts/{host_id}` | operator | Patch host |
| GET | `/api/v1/hosts/{host_id}/accounts` | viewer | User accounts with SSH keys and the last request for SSH password login. |
| POST | `/api/v1/hosts/{host_id}/apply/{what}` | operator | Apply the desired state: what = packages (install missing ones) / users / service_access (admins only) / network. |
| GET | `/api/v1/hosts/{host_id}/apps/outdated` | viewer | Outdated programs of a computer (installed, available, source winget/homebrew, risky yes/no). |
| PATCH | `/api/v1/hosts/{host_id}/asset` | operator | Set inventory number, supplier, purchase, warranty until (YYYY-MM-DD or DD.MM.YYYY), location, contact and team (team: name or ID, empty = none); omitted fields stay unchanged. |
| GET | `/api/v1/hosts/{host_id}/baseline` | viewer | Baseline check of a host: score and result per check (excepted = reason for the exception). |
| POST | `/api/v1/hosts/{host_id}/baseline/exceptions` | operator | Add an exception for a check (reason required) – it then no longer counts toward the score. |
| DELETE | `/api/v1/hosts/{host_id}/baseline/exceptions/{check_id}` | operator | Baseline Exception Remove |
| GET | `/api/v1/hosts/{host_id}/cis` | viewer | Result of a host's last CIS check with all rules (``result`` pass / fail / notapplicable / notchecked / error …, ``cis`` = number(s) in the benchmark, ``excepted``) and the history. |
| GET | `/api/v1/hosts/{host_id}/cis.csv` | viewer | CIS host CSV |
| DELETE | `/api/v1/hosts/{host_id}/cis/exceptions/{rule}` | operator | Cis Exception Remove |
| PUT | `/api/v1/hosts/{host_id}/cis/exceptions/{rule}` | operator | Exception for a rule on this host (``reason`` required) – it then no longer counts. |
| POST | `/api/v1/hosts/{host_id}/cis/scan` | operator | Start a CIS check (job ``cis_scan``): installs openscap-scanner if needed, only checks. 409 with a reason if the host is not possible (Proxmox node, system not supported, content missing). |
| GET | `/api/v1/hosts/{host_id}/cron` | viewer | Cron jobs and systemd timers of the host; cron_edit = commands may be changed (agent.conf). |
| POST | `/api/v1/hosts/{host_id}/cron/{entry_id}` | operator | Disable or enable a cron entry/timer, change the schedule or (if allowed) the command. |
| GET | `/api/v1/hosts/{host_id}/desired` | viewer | Desired/actual comparison: packages, users, network (ok/problems) and the associated blueprint. |
| GET | `/api/v1/hosts/{host_id}/diagnose` | viewer | Recent diagnostic jobs of the host with status and output (newest first). |
| POST | `/api/v1/hosts/{host_id}/diagnose` | operator | Fetch log/status on a topic from the agent. The output is then in the job (GET /jobs/{job_id}, field output) or under GET /hosts/{id}/diagnose. |
| POST | `/api/v1/hosts/{host_id}/dns` | operator | Change DNS servers: save in the desired state (blueprint) and apply the network with rollback. 409 if the host has no matching desired state with network. |
| GET | `/api/v1/hosts/{host_id}/events` | viewer | Get Host Events |
| GET | `/api/v1/hosts/{host_id}/export` | signed in | All data of a host in one document (packages, updates, services, accounts, network, containers, cron, vulnerabilities, status, jobs, blueprint, Proxmox VM). Secrets only for admins. |
| GET | `/api/v1/hosts/{host_id}/files` | viewer | Monitored configuration files and their recent changes. |
| POST | `/api/v1/hosts/{host_id}/fix` | operator | Prepare fix: create the matching job as a draft. It only runs with POST /jobs/{job_id}/run. |
| PUT | `/api/v1/hosts/{host_id}/git-roots` | admin | Set the directories allowed for Git projects: {"roots": ["/srv", "/opt/apps"]} (empty = block). The agent (0.11.1 or later) writes them as git_roots into its agent.conf and then reports the repositories found. Only if gi |
| GET | `/api/v1/hosts/{host_id}/groups` | viewer | Groups of the host (via rules or directly) and those it is directly assigned to. |
| PUT | `/api/v1/hosts/{host_id}/groups` | admin | Assign the host directly to exactly these groups (as “fixed host”); rule memberships remain. |
| GET | `/api/v1/hosts/{host_id}/health` | viewer | Operating status of a host: alerts (including ignored ones, with key for .../health/ignore) and disk space forecasts per mount point. |
| POST | `/api/v1/hosts/{host_id}/health/ignore` | operator | Stop reporting an alert on this host (ignored=true) or report it again (false). |
| GET | `/api/v1/hosts/{host_id}/history` | viewer | History of the reports (updates, packages … per point in time). |
| GET | `/api/v1/hosts/{host_id}/inventory-events` | viewer | Inventory changes (services, accounts, ports …); package changes: GET /hosts/{id}/events. |
| GET | `/api/v1/hosts/{host_id}/issues` | viewer | Findings (profile drift, operating status …) and unmet baseline items, each with the fix key for POST /hosts/{id}/fix (null = no automatic fix). |
| DELETE | `/api/v1/hosts/{host_id}/issues/ack` | operator | Withdraw the acknowledgement (?key=…) – the issue counts again. |
| POST | `/api/v1/hosts/{host_id}/issues/ack` | operator | Acknowledge an issue: {"key": "<key from GET …/issues>", "note": "reason"}. It then no longer counts (row colour, figures, deviations) until the message changes (e.g. a new version). |
| POST | `/api/v1/hosts/{host_id}/jobs` | operator | Create job |
| DELETE | `/api/v1/hosts/{host_id}/maintenance` | operator | Stop Maintenance |
| POST | `/api/v1/hosts/{host_id}/maintenance` | operator | Maintenance mode: no alerts for this host until the end (e.g. from a script before work). |
| GET | `/api/v1/hosts/{host_id}/network` | viewer | Network adapters, IP addresses, open ports, SSH access and additional adapters according to the blueprint. |
| POST | `/api/v1/hosts/{host_id}/nics` | operator | Add a network adapter afterwards: for Proxmox VMs attach it to the VM via hotplug, then set it up in the system via the agent and record it in the blueprint. |
| POST | `/api/v1/hosts/{host_id}/nics/remove` | operator | Remove an additional adapter (MAC or name in the system); for Proxmox VMs also from the VM. Never the main adapter. |
| GET | `/api/v1/hosts/{host_id}/owner` | viewer | Ownership: directly assigned team, effective team (possibly via group or rule), contact, location, notes. `effective_contact` = own contact, otherwise that of the team. |
| PUT | `/api/v1/hosts/{host_id}/owner` | operator | Set team, contact, location and notes of the host (replaces all four fields). |
| GET | `/api/v1/hosts/{host_id}/packages` | viewer | Get Host Packages |
| POST | `/api/v1/hosts/{host_id}/remind` | operator | iPhone/iPad (device mode of the app): reminder via Apple Push to the device – without content (“There are open items for this device”); the app shows what to do. 409 if the device has not reported a push token or Apple P |
| POST | `/api/v1/hosts/{host_id}/role` | operator | Set the role (server/client) or let it be determined automatically again (auto). |
| POST | `/api/v1/hosts/{host_id}/root` | operator | root account: set/lock password, SSH login as root. |
| GET | `/api/v1/hosts/{host_id}/service-access` | viewer | Service accesses of this host with deviations. `supported` is empty if the host offers them, otherwise it holds the reason; `scripts_allowed` = the agent may install scripts (default; off with `allow_service_scripts = fa |
| POST | `/api/v1/hosts/{host_id}/service-access` | admin | Create or change: `{"check": 12}` applies a checked preview, but only if the state on the host is still the same. Or directly the fields as in …/check; then nothing foreign is replaced, instead the job fails with the rea |
| POST | `/api/v1/hosts/{host_id}/service-access/check` | admin | Check the details and build a preview; changes nothing on the host. Fields: name, comment, ssh_keys (list), from (list of allowed senders, empty = any), path (directly in /usr/local/sbin or /usr/local/bin), sudo, pass_or |
| GET | `/api/v1/hosts/{host_id}/service-access/checks/{check_id}` | admin | Result of a check (valid for one day). `state`: running, failed, blocked (not possible like this), waiting (script is missing, run `command` once as root), ready (can be applied) or applied. `result` holds the account, k |
| POST | `/api/v1/hosts/{host_id}/service-access/checks/{check_id}/recheck` | admin | Check again with the same details; `install: true` first installs the missing packages of the template. |
| DELETE | `/api/v1/hosts/{host_id}/service-access/{name}` | admin | Remove a service access: keys, sudo rule and account. The script stays, except with `remove_script=true` (only if syschecker installed it and it is unchanged since). |
| GET | `/api/v1/hosts/{host_id}/services` | viewer | Services of the host and comparison with similar hosts (same profile or same OS version). |
| GET | `/api/v1/hosts/{host_id}/software` | viewer | Software by category and packages installed later (not from the base installation). |
| POST | `/api/v1/hosts/{host_id}/ssh-password` | operator | Turn SSH password login on/off (for all, none or specific users). |
| POST | `/api/v1/hosts/{host_id}/time` | operator | Set NTP servers and/or time zone. |
| GET | `/api/v1/hosts/{host_id}/trends` | viewer | Trends of CPU, system load per core, memory, disk (the fullest drive) and response time. |
| GET | `/api/v1/hosts/{host_id}/vulns` | viewer | Known vulnerabilities of the installed packages (covered = ecosystem is being synced). |

## Jobs and bulk jobs

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/api/v1/jobs` | viewer | List jobs |
| POST | `/api/v1/jobs/bulk` | operator | Create Bulk jobs |
| POST | `/api/v1/jobs/resolve-failed` | operator | Mark all open failures as done – jobs of your own hosts and server tasks. They stay in the lists (``resolved_by``/``resolved_note`` set) but no longer count as failures. |
| DELETE | `/api/v1/jobs/{job_id}` | admin | Delete a failed or cancelled job (admin). 409 if it is running, succeeded, or belongs to a rollout, a change or a verified update (then mark it as done). |
| GET | `/api/v1/jobs/{job_id}` | viewer | Get job |
| POST | `/api/v1/jobs/{job_id}/cancel` | operator | Cancel a pending or running job. The agent (0.11.19 or later) stops a running one at its next heartbeat; a later result is discarded. Checked update: the function check then decides. |
| POST | `/api/v1/jobs/{job_id}/now` | operator | Deliver a waiting job right away – without waiting for the maintenance window (update locks still apply). |
| POST | `/api/v1/jobs/{job_id}/resolve` | operator | Mark a failed job as done (stays visible, no longer counts as a failure; ``resolved_by`` = its own number, ``resolved_note`` = who). 409 if it did not fail or is already done. |
| POST | `/api/v1/jobs/{job_id}/retry` | operator | Run a failed or cancelled job again: a new job with the same parameters. |
| POST | `/api/v1/jobs/{job_id}/run` | operator | Run a draft (e.g. created by a fix button or with draft=true) now. |

## Changes

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/api/v1/changes` | viewer | Changes List |
| POST | `/api/v1/changes` | operator | Change Create |
| GET | `/api/v1/changes/{cid}` | viewer | Change Get |

## Schedules, maintenance windows, update control

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/api/v1/maintenance-windows` | viewer | Windows List |
| POST | `/api/v1/maintenance-windows` | operator | Window Create |
| DELETE | `/api/v1/maintenance-windows/{wid}` | operator | Window Delete |
| GET | `/api/v1/maintenance-windows/{wid}` | viewer | Window Get |
| PUT | `/api/v1/maintenance-windows/{wid}` | operator | Window update |
| POST | `/api/v1/maintenance-windows/{wid}/disable` | operator | Disable: held jobs run immediately. |
| POST | `/api/v1/maintenance-windows/{wid}/enable` | operator | Window Enable |
| GET | `/api/v1/schedules` | viewer | Schedules List |
| POST | `/api/v1/schedules` | operator | Schedule Create |
| GET | `/api/v1/schedules/timezone` | viewer | Timezone Get |
| PUT | `/api/v1/schedules/timezone` | admin | Timezone Set |
| DELETE | `/api/v1/schedules/{sid}` | operator | Schedule Delete |
| GET | `/api/v1/schedules/{sid}` | viewer | Schedule Get |
| PUT | `/api/v1/schedules/{sid}` | operator | Schedule update |
| POST | `/api/v1/schedules/{sid}/disable` | operator | Schedule Disable |
| POST | `/api/v1/schedules/{sid}/enable` | operator | Schedule Enable |
| POST | `/api/v1/schedules/{sid}/run` | operator | Run a schedule now (create jobs/rollout or send a report). |
| GET | `/api/v1/updates/lock` | viewer | Global lock for scheduled package changes and the individually locked hosts. |
| PUT | `/api/v1/updates/lock` | admin | Updates Lock Set |
| GET | `/api/v1/updates/os-autoupdate` | viewer | Hosts by state of automatic OS updates (on / off / unknown). |
| POST | `/api/v1/updates/os-autoupdate` | operator | Turn automatic OS updates on/off on all (allowed) apt/dnf hosts (creates jobs). |
| GET | `/api/v1/updates/packages` | viewer | Which hosts have an update for these packages? `packages` = names or patterns, separated by commas/spaces (e.g. `nodejs,php*`). Windows/macOS excluded. |
| POST | `/api/v1/updates/packages` | operator | Update specific packages wherever an update is pending: one update job per host with exactly the matching packages (e.g. after a vulnerability in Node.js or PHP). Update locks and host group permissions apply; without `i |

## Rollouts

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/api/v1/rollouts` | viewer | Rollouts (newest first) with progress (total/done); log and hosts under GET /rollouts/{id}. |
| POST | `/api/v1/rollouts` | operator | Create a rollout and start the first wave. Hosts only from groups the user may control. |
| GET | `/api/v1/rollouts/{rid}` | viewer | Rollout with waves, state, hosts (wave, status, job) and log. |
| POST | `/api/v1/rollouts/{rid}/cancel` | operator | Rollout Cancel |
| POST | `/api/v1/rollouts/{rid}/resume` | operator | Continue a stopped rollout (failed hosts are skipped). |

## Host groups and teams

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/api/v1/groups` | viewer | List Host Groups |
| POST | `/api/v1/groups` | admin | Group Create |
| POST | `/api/v1/groups/preview` | admin | Which hosts would these (not yet saved) rules match? Structure as `rules` for POST /groups (lists or multi-line text). → {"count", "hosts": [{"id", "hostname"}]} (at most 200). |
| DELETE | `/api/v1/groups/{gid}` | admin | Group Delete |
| GET | `/api/v1/groups/{gid}` | viewer | Group by ID or name, with rules, team and current members. |
| PUT | `/api/v1/groups/{gid}` | admin | Change rules/name (replaces all rules). Renaming carries schedules and user permissions along. |
| DELETE | `/api/v1/groups/{gid}/maintenance` | operator | Group Maintenance Stop |
| POST | `/api/v1/groups/{gid}/maintenance` | operator | Maintenance mode for all hosts of the group that the user may control. |
| PUT | `/api/v1/groups/{gid}/team` | admin | Responsible team of the group (applies to all hosts of the group without their own team). |
| GET | `/api/v1/teams` | viewer | Teams with their hosts (directly, via a group or a rule) and VMs without an agent, plus the hosts without a team. |
| POST | `/api/v1/teams` | admin | Create a team: members (syschecker users), additional email addresses and webhooks (Slack, Microsoft Teams, JSON). recipients in the response = actual email recipients. |
| DELETE | `/api/v1/teams/{tid}` | admin | Delete a team; hosts and groups lose the assignment. |
| GET | `/api/v1/teams/{tid}` | viewer | Team by ID or name. |
| PUT | `/api/v1/teams/{tid}` | admin | Team update |

## Profiles, minimum versions, catalogs

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/api/v1/min-versions` | viewer | List Min Versions |
| POST | `/api/v1/min-versions` | admin | Add Min Version |
| DELETE | `/api/v1/min-versions/{rule_id}` | admin | Delete Min Version |
| POST | `/api/v1/min-versions/{rule_id}/upgrade` | operator | Update jobs for all affected hosts of this rule (only hosts the user may control). |
| GET | `/api/v1/package-catalog` | viewer | Approved packages; `only` = installations only from the catalog (applies as soon as the catalog has entries). |
| POST | `/api/v1/package-catalog-import` | admin | Approve several packages at once (e.g. from the suggestions); invalid names are skipped. |
| POST | `/api/v1/package-catalog-settings` | admin | Catalog Settings |
| GET | `/api/v1/package-catalog-suggestions` | viewer | Packages installed on the hosts that are not yet in the catalog (with number of hosts). |
| POST | `/api/v1/package-catalog/search` | admin | Search the package sources of a reference host (job ``pkg_search``, read only, listed under Jobs). Linux asks apt/dnf/zypper/pacman, Windows asks winget. Result: ``GET /package-catalog/search/{job_id}``. |
| GET | `/api/v1/package-catalog/search/hosts` | viewer | Hosts the package search may run on: Linux (apt, dnf, zypper, pacman) and Windows (winget) – without Proxmox nodes and macOS; ``kind`` linux/windows, ``manager``, most recently used first. |
| GET | `/api/v1/package-catalog/search/{job_id}` | viewer | Status and results of a package search: ``status`` (pending, running, success, failed), ``manager``, ``items`` (name, version, summary; for winget name = package ID, label = program name) with ``in_catalog``. |
| POST | `/api/v1/package-catalog/search/{job_id}/add` | admin | Add results of a package search: Linux to the package catalog (with description), winget to the Windows program catalog. Names already present or unknown are skipped. |
| DELETE | `/api/v1/package-catalog/{name}` | admin | Catalog Delete |
| PUT | `/api/v1/package-catalog/{name}` | admin | Catalog Put |
| GET | `/api/v1/profiles` | signed in | List Profiles |
| DELETE | `/api/v1/profiles/{name}` | admin | Delete Profile |
| GET | `/api/v1/profiles/{name}` | signed in | Get Profile |
| PUT | `/api/v1/profiles/{name}` | admin | Create or replace a profile (same structure as GET; `install.pve_templates` = Proxmox template per environment, e.g. {"1": 9000}). Passwords as in the form: `install.password`, `install.users[].password`, `install.root.p |
| POST | `/api/v1/profiles/{name}/apply-time` | admin | Apply the profile's NTP servers and time zone to all hosts with this profile (blueprint NTP takes precedence). |
| POST | `/api/v1/profiles/{name}/clear-password` | admin | Remove the main user's password (login only via SSH key). |
| GET | `/api/v1/software` | viewer | Software by category on all hosts (optionally only one category). |
| GET | `/api/v1/software/added` | viewer | Packages installed later (not from the base installation) with number of hosts. |
| GET | `/api/v1/software/categories` | viewer | Categories List |
| POST | `/api/v1/software/categories` | admin | Create or change a software category; all hosts are reassigned. |
| DELETE | `/api/v1/software/categories/{name}` | admin | Category Delete |
| GET | `/api/v1/windows/programs` | viewer | Win Programs |
| POST | `/api/v1/windows/programs` | admin | Win Program Save |
| DELETE | `/api/v1/windows/programs/{manager}/{package_id}` | admin | Win Program Delete |

## Inventory (whole fleet)

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/api/v1/accounts` | viewer | Accounts of all hosts by name. filter: login / admin / human / keys / risky / all; plus SSH keys with locations. |
| GET | `/api/v1/certs` | viewer | Certificates of all hosts by expiry date (days = remaining days); q filters name, host, issuer. |
| GET | `/api/v1/containers` | viewer | List Containers |
| GET | `/api/v1/cron` | viewer | Cron jobs/timers of all hosts, identical entries combined. show: "" (without scripts) / all / off. |
| GET | `/api/v1/drift` | viewer | Fleet Drift |
| GET | `/api/v1/files` | viewer | Recent changes to monitored files (all hosts), patterns and number of monitored files. |
| DELETE | `/api/v1/files/patterns` | admin | Back to the default list. |
| GET | `/api/v1/files/patterns` | viewer | Patterns of monitored files (custom = own list instead of default). |
| PUT | `/api/v1/files/patterns` | admin | Save your own pattern list (applies from the next agent report). |
| GET | `/api/v1/kernels` | viewer | Kernel versions (hosts per kernel), pending kernel updates, hosts with pending reboot. |
| GET | `/api/v1/metrics` | viewer | Prometheus metrics (text format): totals over all hosts, Proxmox, jobs, alerts, backups and – without ?hosts=0 – series per host and container. List of metrics: docs/monitoring.md. |
| GET | `/api/v1/network` | viewer | IP addresses by subnet (with duplicates), DNS servers, gateways, open ports, firewalls. With an IPAM connected, per address ``ipam_name`` and ``ipam_state`` (ok, name = different name, missing = not in the IPAM), per sub |
| GET | `/api/v1/packages` | viewer | Search Packages |
| GET | `/api/v1/packages/{name}` | viewer | Package Detail |
| GET | `/api/v1/search` | viewer | Search across hosts (name, FQDN, IP, machine ID), IP/MAC addresses, packages, accounts, containers and services. |
| GET | `/api/v1/services/{name}` | viewer | One service on all hosts (status, enabled). |
| GET | `/api/v1/summary` | viewer | Key figures as on the overview and dashboard. |

## Baseline, vulnerabilities, health

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/api/v1/baseline` | viewer | Baseline check of the fleet (optionally of a host group): score per host, violations per check, exceptions. |
| GET | `/api/v1/vulns` | viewer | Known vulnerabilities with affected hosts (optional ?host=<id>&severity=high). |
| POST | `/api/v1/vulns/sync` | operator | Start the vulnerability sync in the background. |
| GET | `/api/v1/vulns/{advisory_id}` | viewer | Vulns Detail |

## Blueprints

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/api/v1/plans` | viewer | Plans List |
| POST | `/api/v1/plans` | operator | Create and start a blueprint – structure as in the form (docs/bauplan.md), e.g. {"hostname": "web01", "method": "proxmox", "profile": "ubuntu-24.04", "network": {"ipv4": {"mode": "dhcp"}}, "proxmox": {"template": 9000, " |
| GET | `/api/v1/plans/series/preview` | viewer | Which hostnames and IPs a series would get (next free numbers, optionally from `start`, and addresses) – creates nothing. |
| DELETE | `/api/v1/plans/{plan_id}` | operator | Delete only the blueprint – VM/machine remain unchanged (delete VM: DELETE /vms/{id}). |
| GET | `/api/v1/plans/{plan_id}` | viewer | Plan Get |
| PUT | `/api/v1/plans/{plan_id}` | operator | Change a blueprint like in the form “Edit blueprint” (structure as POST /plans or GET /plans/{id}). Nothing is reinstalled (use …/rebuild or …/reinstall for that). Passwords: without a new `password` the previous hash is |
| POST | `/api/v1/plans/{plan_id}/ipam` | operator | Register the static IPv4 address of the build plan in the IPAM (hostname, MAC, build plan). 409 if it is already there under another name – then nothing is changed. Nothing is ever deleted in the IPAM. |
| POST | `/api/v1/plans/{plan_id}/more` | operator | Create and start more hosts of the same series: {"count": 2} – same build plan, next numbers and IPs. |
| POST | `/api/v1/plans/{plan_id}/rebuild` | operator | Completely rebuild a Proxmox machine from its build plan: delete the old VM (backed up first with "backup": true), remove the host, create and fully set up again – same name, same IP. For an existing machine "confirm_nam |
| POST | `/api/v1/plans/{plan_id}/reinstall` | operator | Reuse a PXE/USB build plan: new one-time token (PXE: schedule reinstallation, ISO: new command). Proxmox VMs: …/rebuild (deletes the old VM and builds it again). Not for existing hosts (method agent). |

## Proxmox

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/api/v1/proxmox/capacity` | viewer | Memory (bytes) and cores per node and in total: used by running VMs, assigned to them, available. |
| GET | `/api/v1/proxmox/choices` | operator | Choice lists of an environment (default: first) for blueprints/templates. |
| GET | `/api/v1/proxmox/clusters` | admin | List Clusters |
| POST | `/api/v1/proxmox/clusters` | admin | Create Cluster |
| DELETE | `/api/v1/proxmox/clusters/{cluster_id}` | admin | Delete Cluster |
| GET | `/api/v1/proxmox/clusters/{cluster_id}` | admin | Get Cluster |
| PUT | `/api/v1/proxmox/clusters/{cluster_id}` | admin | Update Cluster |
| POST | `/api/v1/proxmox/clusters/{cluster_id}/test` | admin | Connection test like “Save” in the web interface. Connection errors are in error (ok = false); endpoints checks each node address individually ([{url, ok, error}]). |
| GET | `/api/v1/proxmox/firstboot-snippet` | admin | Cloud-init snippet that must be on the snippet storage of the nodes (contains no secret). |
| GET | `/api/v1/proxmox/health` | viewer | State of all Proxmox environments: nodes, storages (with forecast), ZFS, Ceph, quorum, certificates, problems. Per node pending updates for display only: ``updates`` (count), ``update_list`` (package, old, new, origin, k |
| POST | `/api/v1/proxmox/health/check` | operator | Check now (otherwise every 5 minutes); returns the problems per environment. |
| GET | `/api/v1/proxmox/health/settings` | viewer | Api Health Settings |
| PUT | `/api/v1/proxmox/health/settings` | admin | Thresholds: storage_warn/storage_crit (%), forecast_days, cert_days, mem_warn (%), load_factor, enabled. |
| GET | `/api/v1/proxmox/restores/{rid}` | viewer | Restore Status |
| GET | `/api/v1/proxmox/safety` | admin | Get Safety |
| PUT | `/api/v1/proxmox/safety` | admin | Set Safety |
| GET | `/api/v1/proxmox/snapshots/cleanup` | viewer | Snapshots to clean up: per VM the conspicuous ones – ``orphan`` (plan deleted/changed, will never be rotated), ``stale`` (automatic update snapshot that should be gone per retention), ``stuck`` (``vzdump`` of an aborted  |
| GET | `/api/v1/proxmox/sync` | viewer | Time of the last sync and errors per environment. |
| POST | `/api/v1/proxmox/sync` | operator | Sync all environments now (incl. details: MACs, snapshots, backups, guest agent). |
| GET | `/api/v1/proxmox/vm-moves` | viewer | Moves (node → node and environment → environment), newest first; status läuft (running) / Abgleich (syncing) / fertig (done) / fehlgeschlagen (failed). |
| GET | `/api/v1/proxmox/vm-moves/{move_id}` | viewer | Get Move |
| GET | `/api/v1/proxmox/vm-templates` | operator | All VM templates including configuration (also disabled ones). |
| POST | `/api/v1/proxmox/vm-templates` | admin | Create template |
| DELETE | `/api/v1/proxmox/vm-templates/{tid}` | admin | Delete template |
| GET | `/api/v1/proxmox/vm-templates/{tid}` | operator | Get template |
| PUT | `/api/v1/proxmox/vm-templates/{tid}` | admin | Only the fields passed are changed. |
| GET | `/api/v1/proxmox/vms` | viewer | All VMs and templates of all environments (also foreign, not ordered VMs) from the inventory. |
| DELETE | `/api/v1/proxmox/vms/{cluster_id}/{vmid}` | admin | Delete a VM including disks and snapshots (if it is running, it is stopped first). confirm_name = name of the VM. |
| GET | `/api/v1/proxmox/vms/{cluster_id}/{vmid}` | viewer | Details of a VM: status, snapshots, backups, guest agent info, ping, host and blueprint. |
| POST | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/actions` | operator | Vm Action |
| PUT | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/adopted` | operator | Keep a VM without agent in the server list or take it out again; nothing changes on the VM itself. |
| PUT | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/auto-start` | operator | Automatic start after an unexpected outage: at most once per outage, only with enough free memory on the node, not after switching off via syschecker or Proxmox. |
| POST | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/backup` | operator | One-off backup via vzdump: with ``target1_id`` to this backup target (external too, e.g. Restic on a storage box; optionally ``target2_id`` in addition), otherwise to the environment's backup storage (default: first back |
| POST | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/guest` | operator | Read guest agent info now – read-only, therefore also for foreign VMs. |
| PUT | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/ip` | operator | Set Ip |
| POST | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/migrate` | operator | Move to another node of the same environment (running VMs live, local disks are copied along; containers with a short restart). Runs in the background; status under GET /proxmox/vm-moves/{move_id}. |
| POST | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/move` | admin | Move to another Proxmox environment, e.g. from test to production (Proxmox remote migration, marked as experimental by Proxmox). The source cluster connects to the target node itself (port 8006) and receives the target e |
| POST | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/rebuild` | admin | Delete a VM and recreate it from its blueprint (in the background, progress in the blueprint). |
| POST | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/restore` | operator | Restore a VM from a backup (runs in the background; status: GET /api/v1/proxmox/restores/{id}). |
| GET | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/restores` | viewer | Recent restores of this VM (also as a new VM) with steps and result. |
| POST | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/snapshots` | operator | Snapshot Create |
| DELETE | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/snapshots/{name}` | admin | Snapshot Delete |
| POST | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/snapshots/{name}/rollback` | admin | Roll a VM back to a snapshot – everything changed afterwards is lost. |
| PUT | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/team` | operator | Team of a VM without an agent: receives the notifications about outage, ping and backup. For VMs with an agent the machine's team applies (409). |
| GET | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/trends` | viewer | Trends of a VM. With agent: the host's values (like ``/hosts/{id}/trends``); foreign VM without agent: CPU and memory from Proxmox, for containers also the disk, plus the response time. |
| GET | `/api/v1/vm-templates` | viewer | List Vm templates |
| GET | `/api/v1/vms` | viewer | List Vm Orders |
| POST | `/api/v1/vms` | operator | Order Vm |
| DELETE | `/api/v1/vms/{plan_id}` | admin or requester (operator) | Delete Vm Order |
| GET | `/api/v1/vms/{plan_id}` | viewer | Get Vm Order |
| POST | `/api/v1/vms/{plan_id}/actions` | operator | Vm Order Action |
| POST | `/api/v1/vms/{plan_id}/rebuild` | admin or requester (operator) | Rebuild Vm Order |

## VM backup

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/api/v1/vm-backup-targets` | admin | Backup targets (credentials only as set/not set), with "transfer" (what is transferred per run), "limits" (bandwidth, upload window) and, for external targets, the state on the Proxmox nodes with agent (nodes_total, node |
| POST | `/api/v1/vm-backup-targets` | admin | Fields as in the form, e.g. {"name": "PBS", "type": "pve", "storage": "pbs"}, {"name": "Wasabi", "type": "s3", "via_storage": "offsite", "keep": 14, "s3_bucket": …} or Restic on a Storage Box with password: {"type": "res |
| DELETE | `/api/v1/vm-backup-targets/{tid}` | admin | Target Delete |
| PUT | `/api/v1/vm-backup-targets/{tid}` | admin | Empty secrets keep their previous value. |
| PUT | `/api/v1/vm-backup-targets/{tid}/hetzner-token` | admin | Store the Hetzner API token for a target on a Storage Box and query the box right away. -> {"ok", "error"} (ok=false: saved, but the query fails). |
| GET | `/api/v1/vm-backup-targets/{tid}/items` | admin | What is at the external target (reported by the Proxmox node after every backup run): {"ts": as of, "items": [{vmid, id, ts, name, size, raw, restore_commands}]}, newest first (raw: raw images – restore_commands reassemb |
| POST | `/api/v1/vm-backup-targets/{tid}/nodes` | admin | Set up the target on the Proxmox nodes via the syschecker agent – instead of copying the command. One job per node “Set up backup target on the Proxmox node” (installs at most rclone/restic/borgbackup, never updates). St |
| GET | `/api/v1/vm-backup-targets/{tid}/setup` | admin | Commands for setting up the upload hook on the Proxmox nodes (contain credentials). |
| GET | `/api/v1/vm-backup-targets/{tid}/space` | admin | Space at the external target (reported by the Proxmox node after every backup run, agent 0.11.24 or later): ``state`` with used (taken by the backups), total/free (null if the target does not report it, e.g. S3), pct, fo |
| POST | `/api/v1/vm-backup-targets/{tid}/staging/clear` | admin | Empty the staging storage of an external target: deletes all backups there on all nodes, including those fetched back by hand; everything at the target stays. 409 while a backup or restore is running on Proxmox. -> {ok,  |
| GET | `/api/v1/vm-policies` | viewer | Policies List |
| POST | `/api/v1/vm-policies` | admin | Policy Create |
| DELETE | `/api/v1/vm-policies/{pid}` | admin | Policy Delete |
| PUT | `/api/v1/vm-policies/{pid}` | admin | Policy update |
| POST | `/api/v1/vm-policies/{pid}/run` | operator | Run the plan now in the background; result under GET /vm-policies/{id}/runs. |
| GET | `/api/v1/vm-policies/{pid}/runs` | viewer | Last runs per VM, newest first: ok, result, duration (seconds), uploaded and total (bytes for external targets: uploaded and size of the backup; null = unknown). |

## Provisioning (PXE, tokens, approval)

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/api/v1/pending` | admin | Registrations waiting for approval. |
| POST | `/api/v1/pending/{pid}/{action}` | admin | action: approve / reject |
| GET | `/api/v1/provisioning/machines` | operator | Known machines (MAC -> hostname/profile) for PXE installation; reinstall = at the next boot. |
| POST | `/api/v1/provisioning/machines` | operator | Create or change a machine (same MAC = change). |
| DELETE | `/api/v1/provisioning/machines/{mac}` | operator | Machine Delete |
| POST | `/api/v1/provisioning/machines/{mac}/reinstall` | operator | Schedule a reinstallation at the next PXE boot (enable=false: cancel). |
| POST | `/api/v1/provisioning/mobile-enroll` | operator | Add an iPhone/iPad: content for a QR code (``payload``, JSON with server address, CA fingerprint and one-time token ``device_token``; one device, 7 days, role client). The syschecker app scans it and switches to device m |
| GET | `/api/v1/provisioning/tokens` | admin | One-time enrollment tokens (without token value). |
| POST | `/api/v1/provisioning/tokens` | admin | One-time token (label, profile, uses, hours) – the value is only in this response. |
| POST | `/api/v1/provisioning/tokens/global/reveal` | admin | Show the global enrollment token (as for admins on the provisioning page; is logged). |
| POST | `/api/v1/provisioning/tokens/rotate` | admin | New global enrollment token (already connected hosts keep running). |
| DELETE | `/api/v1/provisioning/tokens/{token_id}` | admin | Enroll Token Revoke |

## Users, account, tokens

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/api/v1/account` | signed in | Own account. `timezone`: configured time zone ("" = automatic: browser or device), `effective_timezone`: the one in effect for this request (account → browser cookie → server). |
| PATCH | `/api/v1/account` | signed in | Change email and password; always requires the current password. A new password ends all sessions (personal API tokens stay valid). `theme` (design: "", "light", "dark") and `language` (language for the web interface, e- |
| GET | `/api/v1/account/2fa` | signed in | State of your own two-factor sign-in: method ("", totp, email), required for the role, recovery codes. |
| POST | `/api/v1/account/2fa/disable` | signed in | Turn off two-factor sign-in ({"password"}) – not if it is required for the role. |
| POST | `/api/v1/account/2fa/email/confirm` | signed in | Step 2: {"code"} from the email → active; returns the recovery codes (only now). |
| POST | `/api/v1/account/2fa/email/start` | signed in | Set up code by email, step 1: send a code to the stored address. |
| POST | `/api/v1/account/2fa/recovery-codes` | signed in | New recovery codes ({"password"}); the old ones become invalid. |
| POST | `/api/v1/account/2fa/totp/confirm` | signed in | Step 2: {"code"} from the authenticator app → active; returns the recovery codes (only now). |
| POST | `/api/v1/account/2fa/totp/start` | signed in | Set up the authenticator app, step 1: new secret → {"secret", "otpauth_uri"} (show as QR code or open in the authenticator app). Then confirm with a code. |
| GET | `/api/v1/account/tokens` | signed in | Account Tokens |
| POST | `/api/v1/account/tokens` | signed in | New personal token – the value is only in this response. At most your own role (or the role of the calling token) and never valid longer than the calling token. |
| DELETE | `/api/v1/account/tokens/{token_id}` | signed in | Account Token Revoke |
| GET | `/api/v1/login-blocks` | admin | Addresses locked due to failed attempts. |
| POST | `/api/v1/login-blocks/unlock` | admin | Login Blocks Unlock |
| GET | `/api/v1/tokens` | admin | All personal API tokens (without token value). |
| DELETE | `/api/v1/tokens/{token_id}` | admin | Tokens Revoke Any |
| GET | `/api/v1/users` | admin | Users List |
| POST | `/api/v1/users` | admin | username, password, role, email; optional expiry: expires_at (Unix seconds) and expires_action (disable, the default, or delete). |
| DELETE | `/api/v1/users/{username}` | admin | Users Delete |
| GET | `/api/v1/users/{username}` | admin | Users Get |
| PATCH | `/api/v1/users/{username}` | admin | Role, e-mail, disabled, new password, host groups, language (de, en or empty = server default), expiry (expires_at in Unix seconds, null = never; expires_action: disable or delete) – fields not given stay unchanged. |
| POST | `/api/v1/users/{username}/reset-2fa` | admin | Users Reset Mfa |
| POST | `/api/v1/users/{username}/unlock` | admin | Users Unlock |

## Settings

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/api/v1/notifications` | admin | Delivery log of the notifications (newest first). |
| GET | `/api/v1/settings/appupdates` | admin | Settings (on/off, Homebrew sync, intervals winget_hours/cask_hours in hours, what counts as a vulnerability, pattern list) and state of the catalog. |
| PUT | `/api/v1/settings/appupdates` | admin | Partial change, e.g. {"scope": "all"}, {"winget_hours": 2, "cask_hours": 2} (1–24) or {"risky_patterns": "chrome\nfirefox"}. |
| GET | `/api/v1/settings/auth` | admin | Auth Get |
| PUT | `/api/v1/settings/auth` | admin | LDAP/SSO; ldap_bind_password and oidc_client_secret: empty = unchanged, “…_clear”: true deletes. |
| POST | `/api/v1/settings/auth/test` | admin | what: ldap (optional username/password of a test sign-in) / oidc (discovery). |
| GET | `/api/v1/settings/backup` | admin | Backup Get |
| PUT | `/api/v1/settings/backup` | admin | enabled, time (HH:MM), keep_days, encrypt (off/offsite/all), passphrase (empty = unchanged). |
| GET | `/api/v1/settings/backup/offsite` | admin | Offsite Get |
| PUT | `/api/v1/settings/backup/offsite` | admin | Copy at the second location (dir/sftp/smb/s3). sftp_key, smb_password, s3_secret_key: empty = unchanged. |
| POST | `/api/v1/settings/backup/offsite/{action}` | admin | keyscan (adopt SFTP server key) / test / copy_latest |
| GET | `/api/v1/settings/baseline` | admin | Baseline Get |
| PUT | `/api/v1/settings/baseline` | admin | {"disabled": [checks]} or {"enabled": [checks]}; afterwards all hosts are re-evaluated. |
| GET | `/api/v1/settings/cis` | viewer | ``level`` 1/2, ``workstation_for_clients`` (clients with the workstation profile), ``auto`` + ``interval_days`` + ``hour`` (schedule), ``version`` and ``url`` of the ComplianceAsCode release; plus the loaded content. |
| PUT | `/api/v1/settings/cis` | admin | Cis Settings Save |
| GET | `/api/v1/settings/clients` | viewer | Api Client Settings |
| PUT | `/api/v1/settings/clients` | admin | networks (client networks, one CIDR per line/comma), orphan_days (orphaned after, days), job_days (jobs expire after, days), reboot_warn (reboot warning, minutes), reconnect_delay (minutes after reconnecting until a job  |
| GET | `/api/v1/settings/discovery` | admin | Settings of the sources, secrets only as …_set. |
| PUT | `/api/v1/settings/discovery` | admin | Partial change, e.g. {"ad": {"enabled": true, "urls": "ldaps://dc1.corp.lan", "bind_dn": "…", "bind_password": "…", "base_dn": "DC=corp,DC=lan"}, "kea": [{"name": "dhcp-berlin", "url": "http://dhcp1.berlin:8000"}, {"name |
| POST | `/api/v1/settings/discovery/test/{source}` | admin | Test the connection of a source (ad, kea:<name>, opnsense:<name>; kea/opnsense alone with exactly one instance): reads, but imports nothing. |
| GET | `/api/v1/settings/eol` | admin | Eol Get |
| PUT | `/api/v1/settings/eol` | admin | overrides: {"ubuntu 20.04": "2030-04-30"} (or text as in the form), sync_enabled: bool. |
| POST | `/api/v1/settings/eol/sync` | admin | Fetch end-of-support data from endoflife.date now. |
| GET | `/api/v1/settings/forward` | admin | Forward Get |
| PUT | `/api/v1/settings/forward` | admin | splunk_token and http_header_value: empty = unchanged, “…_clear”: true deletes. |
| POST | `/api/v1/settings/forward/fingerprint/{target}` | admin | Fetch the target's certificate fingerprint and pin it (please compare with the server). |
| POST | `/api/v1/settings/forward/test/{target}` | admin | Forward Test |
| GET | `/api/v1/settings/health` | admin | Health Get |
| PUT | `/api/v1/settings/health` | admin | Thresholds (partial change); afterwards all hosts are re-evaluated. |
| GET | `/api/v1/settings/ipam` | admin | Settings of the IPAM connection, the token only as ``token_set``. |
| PUT | `/api/v1/settings/ipam` | admin | Partial update, e.g. {"enabled": true, "provider": "netbox" / "custom", "url": "https://netbox.example.lan", "token": "…", "fingerprint": "", "register": true, "interval_minutes": 15}. Empty token = unchanged, ``token_cl |
| POST | `/api/v1/settings/ipam/test` | admin | Check the connection and sync right away. |
| GET | `/api/v1/settings/notify` | admin | Notify Get |
| PUT | `/api/v1/settings/notify` | admin | Partial change, e.g. {"email": {"enabled": true, "host": "smtp.corp.lan", "password": "…", "events": {"offline": true}}, "slack": {"webhook_url": "https://hooks…"}, "route_mode": "both"}. Per channel, events applies to s |
| POST | `/api/v1/settings/notify/test/{channel}` | admin | Notify Test |
| GET | `/api/v1/settings/provisioning` | admin | Provisioning Get |
| PUT | `/api/v1/settings/provisioning` | admin | default_profile, pxe_unknown_action (menu/install), global_enroll_enabled, host_approval. |
| GET | `/api/v1/settings/seclog` | admin | Settings: collect on/off, pass to log forwarding, retention, threshold for failed sign-ins. |
| PUT | `/api/v1/settings/seclog` | admin | Partial change, e.g. {"forward": false} or {"failed_threshold": 20}. |
| GET | `/api/v1/settings/server` | admin | Server Get |
| PUT | `/api/v1/settings/server` | admin | Adopt a new address ({"url": …}); if it is not reachable from the server, only with "force": true. |
| POST | `/api/v1/settings/server/reset` | admin | Back to SYSCHECKER_PUBLIC_URL (agents are not switched). |
| POST | `/api/v1/settings/server/test` | admin | Server Test |
| GET | `/api/v1/settings/users` | admin | 2FA requirement from role, global API token on/off and the server default language (de/en – for accounts without their own choice, notifications to channels and files for machines). |
| PUT | `/api/v1/settings/users` | admin | User Settings Save |
| GET | `/api/v1/settings/vulns` | admin | Vulns Settings Get |
| PUT | `/api/v1/settings/vulns` | admin | enabled, url (empty = default source). |
| GET | `/api/v1/settings/windows` | admin | Windows Get |
| PUT | `/api/v1/settings/windows` | admin | join_password: empty = unchanged, join_password_clear: true deletes. |

## Server backups

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/api/v1/backups` | admin | Backups List |
| POST | `/api/v1/backups` | admin | Create a backup now (incl. copy to the second location, if set up). |
| GET | `/api/v1/backups/coverage` | viewer | Backup overview: every VM by the 3-2-1 rule – state ok / warn / crit / exempt / unknown, the individual checks (plan, fresh, places, offsite, verified, restored) with reasons, gaps as text and totals. |
| DELETE | `/api/v1/backups/{name}` | admin | Backups Delete |
| GET | `/api/v1/backups/{name}` | admin | Backups Download |

## Reports, exports, audit log

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/api/v1/audit` | admin | Audit log (newest first), optionally filtered by action (prefix, e.g. `job.`) or user. |
| GET | `/api/v1/exports` | viewer | Available exports (identifier -> description). |
| GET | `/api/v1/exports/{kind}` | viewer | Export as JSON (columns + rows) or CSV (`format=csv`), optionally only one host group (`group`), one host (`host_id`), only servers or clients (`role=server/client`) or rows with a search text (`q`). |
| GET | `/api/v1/reports/backup` | viewer | Backup report of a month (`YYYY-MM`, default: previous month) as JSON or PDF: rating of every VM by the 3-2-1 rule (state at creation), backup runs, checks at the target and restore tests in the month. |
| GET | `/api/v1/reports/patch` | viewer | Patch report of a month (`YYYY-MM`, default: previous month) as JSON, CSV or PDF; `role` = server or client (empty = both, shown separately in `by_role`). |

## Other

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/api/v1/about` | viewer | Versions: server, Linux, Windows and macOS agent (with signature status), agent versions in use. |
| GET | `/api/v1/alerts` | viewer | Alerts: ``status`` = active (open and acknowledged) / open / acked / resolved / all. |
| GET | `/api/v1/alerts/{aid}` | viewer | One alert with its timeline (``log``: raised, paged, acknowledged, resolved). |
| POST | `/api/v1/alerts/{aid}/ack` | viewer | Acknowledge (“I'm on it”): no further escalation; the others paged learn who took over. |
| POST | `/api/v1/alerts/{aid}/resolve` | viewer | Close as resolved (also without acknowledging first). |
| POST | `/api/v1/apps/catalog/sync` | admin | Load the Homebrew catalog now (otherwise daily, as soon as there are Macs). |
| GET | `/api/v1/apps/outdated` | viewer | Outdated programs fleet-wide, per program with the affected computers (risky ones first). |
| POST | `/api/v1/apps/outdated/remind` | operator | {"name": "Google Chrome"}: remind the users of all Macs with this outdated program via notification. |
| POST | `/api/v1/apps/outdated/update` | operator | {"name": "Google Chrome"}: update via winget on all Windows computers with this outdated program. |
| GET | `/api/v1/cis` | viewer | Fleet: per Linux host the compliance (``score`` in %, exceptions do not count), profile, last check or ``reason`` why none is possible; ``top_failing`` = rules not met on most hosts; ``content`` = loaded content per syst |
| GET | `/api/v1/cis.csv` | viewer | All rules of all checked hosts as a table (semicolon, Excel) – for audits. |
| POST | `/api/v1/cis/content/download` | admin | Load the configured version of the ComplianceAsCode content (in the background, progress under Jobs → Server). Archive ~175 MB, SHA-512 is verified. |
| POST | `/api/v1/cis/content/upload` | admin | Without internet: upload ``scap-security-guide-<version>.zip`` or ``ssg-<product>-ds.xml`` (field ``file``). |
| DELETE | `/api/v1/cis/content/{product}` | admin | Cis Content Remove |
| GET | `/api/v1/cis/exceptions` | viewer | Exceptions for all hosts (e.g. "we do not use AIDE"). |
| DELETE | `/api/v1/cis/exceptions/{rule}` | admin | Cis Global Exception Remove |
| PUT | `/api/v1/cis/exceptions/{rule}` | admin | Cis Global Exception Set |
| GET | `/api/v1/cis/rules/{product}/{rule}` | viewer | Rule in detail: description, rationale, CIS number, severity and remediation script (``fix``, shell, from ComplianceAsCode – review first, then run by hand; syschecker does not run it). |
| POST | `/api/v1/cis/scan-all` | operator | Check all Linux hosts that are supported and reachable (no duplicates; never Proxmox nodes). |
| GET | `/api/v1/clients` | viewer | Clients with status (online / away = not connected), last seen and orphaned. Filters: connected, away, orphaned, security, vulns, reboot, windows, macos, linux. |
| GET | `/api/v1/clients/enroll` | admin | Client token and how to use it: GPO script (Windows), one-liner (Linux, macOS – also as MDM script). |
| GET | `/api/v1/clients/gpo-script` | admin | GPO startup script (PowerShell, UTF-8 with BOM) with server address, client token and internal CA if applicable. |
| POST | `/api/v1/clients/push` | operator | Install the Linux agent via SSH (in the background); result under GET /clients/pushes/{id}. |
| POST | `/api/v1/clients/push/hostkey` | operator | Server key of the target (ssh-keyscan) with fingerprint – for confirmation before the push. |
| GET | `/api/v1/clients/push/key` | operator | Public SSH key of syschecker (for authorized_keys on the Linux clients). |
| POST | `/api/v1/clients/push/key/rotate` | admin | Generate a new syschecker SSH key for SSH push; then replace it in authorized_keys on the clients. Returns the new public key. |
| GET | `/api/v1/clients/pushes` | viewer | Api Pushes |
| GET | `/api/v1/clients/pushes/{push_id}` | viewer | Api Push Get |
| GET | `/api/v1/clients/stats` | viewer | Key figures of the clients (like the tiles on the overview). |
| POST | `/api/v1/clients/token/rotate` | admin | New client token (the previous one becomes invalid; registered hosts are not affected). |
| GET | `/api/v1/discovery/devices` | viewer | Discovered devices. Filters: unmanaged (without agent), ad (in AD, without agent), managed, ignored, foreign. |
| PATCH | `/api/v1/discovery/devices/{device_id}` | operator | Ignore a device, mark it as foreign (never touched, no SSH push) or back to “new”. |
| POST | `/api/v1/discovery/run` | operator | Sync all enabled sources now (otherwise at the configured interval). |
| GET | `/api/v1/discovery/sources` | viewer | Last sync per source (ok, count, errors). |
| GET | `/api/v1/git-sets` | viewer | Shared projects (the same repository on several machines): settings, summary (state: current, mixed, behind, dirty, setup, error, unknown, empty; number of machines), roll (one-after-another update: state running, done,  |
| POST | `/api/v1/git-sets` | admin | Set up a repository identically on several machines: {"url": "https://github.com/firma/shop.git", "host_ids": ["…"] (IDs or host names) and/or "groups": ["Webserver"], "path" (empty = /srv/<name of the repository>), "rol |
| DELETE | `/api/v1/git-sets/{sid}` | admin | Dissolve the shared project: the projects remain as individual ones; with ?projects=true they are no longer managed either. Nothing changes on the machines. |
| GET | `/api/v1/git-sets/{sid}` | viewer | Set Get |
| PUT | `/api/v1/git-sets/{sid}` | admin | Change the settings for all machines at once (not url and path). |
| POST | `/api/v1/git-sets/{sid}/clone` | admin | Clone on all machines where the project is still missing – after adding the deploy keys or after an error. |
| POST | `/api/v1/git-sets/{sid}/hosts` | admin | Add further machines: {"host_ids": […], "groups": […]} – they are set up in the same way. |
| POST | `/api/v1/git-sets/{sid}/{action}` | operator | action: check, pull (update), run-script (start script only) or stop (stop the update). pull follows the rolling setting: one after another – the first machine fetches the newest version, all others exactly that commit;  |
| GET | `/api/v1/health` | viewer | Operating status of all hosts like the page Status → Operating status: alerts (without ignored ones), counters per kind (kinds: disk, unit, cert, resource, patch, eol) and VMs without a recent backup. |
| GET | `/api/v1/inventory` | viewer | Inventory of all machines (filters role, os, search q). format=csv: table like the page (semicolon), dates as YYYY-MM-DD for other programs. |
| POST | `/api/v1/inventory/import` | admin | {"csv": "Name;Inventory number;Supplier;Purchase;Warranty until\npc-0815;INV-123;Example IT;2024-03-01;2027-03-01"} – matched by name or serial number. |
| GET | `/api/v1/ipam` | viewer | Last sync with the IPAM: ``configured``, ``provider``, ``fetched_at``, ``error`` and ``networks`` (id, prefix, family 4/6, name, vlan, vlan_name, gateway, site, reserved, addresses [ip, name, description, mac]). |
| GET | `/api/v1/ipam/lookup` | viewer | Reverse lookup from the last sync: name, description and network of an IPv4 or IPv6 address (``found: false`` if it is not in the IPAM; ``network`` = IPAM network it belongs to). |
| GET | `/api/v1/ipam/networks/{network_id}/free` | operator | Next free addresses of an IPv4 or IPv6 network (fresh from the IPAM, excluding those used in syschecker), plus ``family``, prefix length, gateway and VLAN – for build plans: ``network.ipv4.address`` or ``network.ipv6.add |
| POST | `/api/v1/ipam/sync` | operator | Sync networks and addresses now (otherwise at the configured interval) – shows up under Jobs. |
| GET | `/api/v1/oncall` | viewer | Who is on duty (``now``: person, until when, backup), the next shifts, overrides, number of open alerts and the settings (ntfy topics for admins only). ``can_handle``: may the caller acknowledge. |
| PUT | `/api/v1/oncall` | admin | Set up on call (only the given fields change). |
| POST | `/api/v1/oncall/overrides` | viewer | Add an override (operators and members of the rotation). |
| DELETE | `/api/v1/oncall/overrides/{oid}` | viewer | Delete an override: admins, whoever added it, or the covering person. |
| GET | `/api/v1/pbs` | viewer | Backup servers with their latest state: datastores (usage, forecast, verify status, groups with latest backup), verify and sync jobs, problems. The token secret is never returned. |
| POST | `/api/v1/pbs` | admin | Add a backup server: name, url (https://pbs:8007), token_id (user@pbs!name), token_secret, optional fingerprint (otherwise taken from the server) and stale_days (warning when a VM has not been backed up for that many day |
| DELETE | `/api/v1/pbs/{sid}` | admin | Api Pbs Delete |
| PUT | `/api/v1/pbs/{sid}` | admin | Change; an empty token_secret keeps the stored one, fetch_fingerprint=true takes the fingerprint again. |
| POST | `/api/v1/pbs/{sid}/check` | operator | Check now (otherwise every 5 minutes with the Proxmox monitoring). |
| GET | `/api/v1/seclog` | viewer | Security log entries of the hosts (newest first). Filters: host_id, kind, days (1, 7, 30). |
| POST | `/api/v1/service-access/template` | admin | Check a template (format “syschecker-service-access”, version 1, see docs/dienstzugang.md) and return its fields: `spec`, `packages`, `files`. Stores nothing; syschecker only shows `files`. |
| GET | `/api/v1/setup` | admin | Setup: steps with their detected state (``done``), optional steps, progress of the required steps and whether the dashboard hint is hidden. |
| GET | `/api/v1/system/nodes` | viewer | Servers and database: SQLite or PostgreSQL, all syschecker servers with role, version and heartbeat, which of them is active (runs schedules and backups) and – with PostgreSQL – the replication to the standby database. |
| GET | `/api/v1/system/sbom` | admin | Software bill of materials (SBOM, CycloneDX 1.5 JSON) of this installation: Python packages of the runtime, operating system packages (Debian in the Docker image) and the shipped agents with SHA-256 – for Grype, Trivy, D |
| GET | `/api/v1/system/update` | admin | Installed version, newer releases with changelog, whether the updater is running, state of an update. |
| POST | `/api/v1/system/update` | admin | Request an update to a newer release: {"version": "0.14.0"}. The updater picks it up within a minute (back up the database, check out the tag, restart, verify – on failure back to the previous version). While backups, re |
| PUT | `/api/v1/system/update/signers` | admin | Store release keys: {"keys": "ssh-ed25519 AAAA…"} (public SSH keys, one per line). The updater adopts them on its next run and from then on only installs releases signed with them. If the host already has keys, only ``to |
| POST | `/api/v1/system/updater-token` | admin | New token for the updater (replaces an old one) – shown in plain text only once; for tools/install-updater.sh. |
| GET | `/api/v1/tasks` | viewer | Server tasks: what syschecker runs itself (VM backup plans, “back up now”, restores, moves, VM actions, snapshots, backup of syschecker, updates) – without log; ``status`` = running / success / failed / cancelled. Shown  |
| DELETE | `/api/v1/tasks/{task_id}` | admin | Delete a failed or cancelled server task with its log (admin). 409 while it is running, if it succeeded, or while something still has to be cleaned up for it (test VM, fetched file). |
| GET | `/api/v1/tasks/{task_id}` | viewer | A server task with its log: ``output`` as text (times in the account's time zone) and ``lines`` per line ``{ts, text, level}`` (ts = Unix time or null, level = error / warning / info) – for a display of your own. ``param |
| POST | `/api/v1/tasks/{task_id}/cancel` | operator | Cancel a running server task – backup plans, "Back up now", snapshot plans, restore tests. A running Proxmox backup (vzdump) is stopped; snapshots and restores finish, then the task stops. 409 if it is not (or no longer) |
| POST | `/api/v1/tasks/{task_id}/resolve` | operator | Mark a failed server task as done (``resolved_by`` = who). 409 if not failed or already done. |
| GET | `/api/v1/team-rules` | viewer | Automatic assignment in its order: for machines without their own team and without a group with a team, the first matching rule applies. Within one criterion a single match is enough; several criteria must all match. |
| POST | `/api/v1/team-rules` | admin | Create a rule (added at the end), e.g. default team for clients: {"team": "IT-Support", "roles": ["client"]}. |
| PUT | `/api/v1/team-rules/order` | admin | Set the order: {"ids": [3, 1, 2]}; rules not listed stay behind them. |
| DELETE | `/api/v1/team-rules/{rid}` | admin | Team Rule Delete |
| PUT | `/api/v1/team-rules/{rid}` | admin | Team Rule update |
| GET | `/api/v1/update-guards` | viewer | Checked Docker/Git updates (newest first): state = snapshot / update / verify / rollback / recheck / ok / rolled_back / failed / cancelled, plus snapshot, checks, job IDs (update, check, check after rollback), message an |
| POST | `/api/v1/updater/backup` | signed in | For the updater: back up the database before the update (like Administration → Backup). |
| GET | `/api/v1/updater/poll` | signed in | For the updater: has an update been requested? -> {"update": "0.14.0" / null, "current": "0.13.0"} (with ``signers`` if release keys are stored) |
| POST | `/api/v1/updater/status` | signed in | For the updater: mode, available releases with changelog and progress of an update ({"state": "running" / "ok" / "failed" / "rolled_back", "target", "message", "log"}). |
| GET | `/api/v1/vm-restore-tests` | viewer | Restore tests (newest first), optionally for one VM: ok, backup (volid, time), duration, result. |
| GET | `/api/v1/windows/prepare-template.ps1` | viewer | Script that prepares a Windows VM as a template (edition: win11 or server) – like the download under Administration → Windows → Prepare template. |
| GET | `/api/v1/windows/unattend.xml` | viewer | Answer file for sysprep (edition: win11 or server) – like the download under Administration → Windows → Prepare template. |
| GET | `/ca.crt` | public | Public CA certificate (if SYSCHECKER_CA_FILE is set). |
| GET | `/install.sh` | enrollment token (parameter) | Install Sh |
| POST | `/provision/firstboot` | provisioning/blueprint token in the path | Report from the firstboot script of a Proxmox VM: “start” (first boot reached, with network data) or “failed” (agent not installed, with the script's output). Only with a valid build plan token; written to the build plan |
| POST | `/provision/{token}/base-done` | provisioning/blueprint token in the path | Result of the base installation of a machine without agent; uses up the one-time token. |
| GET | `/provision/{token}/cloud-init/{profile}` | provisioning/blueprint token in the path | Cloud Init |
| POST | `/provision/{token}/done` | provisioning/blueprint token in the path | Install Done |
| GET | `/provision/{token}/hostname` | provisioning/blueprint token in the path | Hostname |
| GET | `/provision/{token}/installer/{profile}` | provisioning/blueprint token in the path | Installer type of a profile (for tools/build-autoinstall-iso.sh). With seed=plan-<id> additionally the kernel parameters for a static IP from the blueprint (so the installer can load the configuration). |
| GET | `/provision/{token}/ipxe` | provisioning/blueprint token in the path | Entry point for PXE: decides by MAC whether to install or boot locally. |
| GET | `/provision/{token}/ipxe/{profile}` | provisioning/blueprint token in the path | Ipxe Profile |
| GET | `/provision/{token}/kickstart/{profile}/{mac}` | provisioning/blueprint token in the path | Kickstart for Rocky/Alma/RHEL/Fedora (inst.ks=...). |
| GET | `/provision/{token}/late.sh` | provisioning/blueprint token in the path | Late Sh |
| GET | `/provision/{token}/nocloud/{profile}/{mac}/meta-data` | provisioning/blueprint token in the path | Nocloud Meta Data |
| GET | `/provision/{token}/nocloud/{profile}/{mac}/user-data` | provisioning/blueprint token in the path | Nocloud User Data |
| GET | `/provision/{token}/nocloud/{profile}/{mac}/vendor-data` | provisioning/blueprint token in the path | Nocloud Vendor Data |
| GET | `/provision/{token}/preseed/{profile}/{mac}` | provisioning/blueprint token in the path | Debian-Preseed (preseed/url=...). |
