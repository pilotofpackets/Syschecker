# Proxmox: VMs via cloud-init, VM backup, monitoring

*German original: [../proxmox.md](../proxmox.md). Labels in the web interface are shown as they appear in English.*

Two ways to create VMs:

1. **Directly from syschecker (recommended):** "New host → Proxmox VM". syschecker clones the template via the Proxmox
   API, sets CPU/RAM/disk, network (VLAN tag, IP, gateway, DNS) and users, and starts the VM.
2. **Manually** with `qm clone` (further below) – without API access.

## Directly from syschecker

### 1. Create an API token

In Proxmox under *Datacenter → Permissions → API Tokens → Add*:

- user e.g. `root@pam`, token ID `syschecker`
- **Privilege Separation** on (recommended) and give the token, under *Permissions → Add → API Token Permission* on
  path `/`, the roles `PVEVMAdmin`, `PVEDatastoreUser` and `PVEAuditor` – or Privilege Separation off (the token then
  has all rights of the user)
- the secret is shown only once

Required: VM.Allocate, VM.Clone, VM.Config.*, VM.PowerMgmt, VM.Audit, VM.Snapshot, VM.Backup, Datastore.AllocateSpace,
Datastore.Audit, Sys.Audit (node/network list, Proxmox health), for the guest system view VM.Monitor (PVE 8) or
VM.GuestAgent.Audit (PVE 9), with SDN additionally SDN.Use. `Sys.Audit` is **not** part of
`PVEVMAdmin`/`PVEDatastoreUser` – give the role `PVEAuditor` on path `/` in addition (read-only).

### 2. Store it in syschecker

Menu **Administration → Proxmox environments** (admins only). The page shows one card per environment, "Add
environment" and the cards *Safety net* and *Setup in Proxmox* (firstboot snippet, cloud image template). Clicking an
environment opens its form: connection and defaults for new VMs at the top, expandable *Cluster with several nodes*,
*Certificate* and *More settings* (backup storage, snippet). Several **environments** are possible (e.g. "Site A",
"Site B" or separate clusters) – each with its own token, fingerprint and default node/bridge/storage. The build plan
selects the environment; nodes, templates, bridges and storages are then loaded from exactly that environment.

Per environment: URL (`https://pve.lan:8006`, in a cluster also the addresses of the other nodes – see below), token
ID (`root@pam!syschecker`), secret and the purpose (production, test, development). Proxmox mostly uses a self-signed
certificate, so the **SHA-256 fingerprint is pinned**: "Take over fingerprint" reads it from the server – compare it
with *Node → System → Certificates*. Alternatively store a CA. "Save & test" shows version, nodes, templates, bridges
and storages.

**Create a cloud image template:** *Setup in Proxmox → 2 · Cloud image template* generates the commands for the
environment: node, storage and bridge come from Proxmox; as system you can choose Ubuntu 26.04/24.04/22.04 LTS,
Debian 13/12, Rocky Linux 10/9 and AlmaLinux 10/9 (always the latest state of that version) or your own image URL. The
VMID is checked against all VMs and templates in the cluster; if the desired one is taken, syschecker proposes the next
free one from 9000. The commands are one block in parentheses that stops at the first error without closing the shell:
it first checks that the VMID is free in the cluster (`/etc/pve/nodes/*/…`), downloads the image to `/var/tmp` (if the
download fails, e.g. because of DNS, no VM is created at all), imports it via `import-from` (Proxmox 7.2 and later,
independent of the storage type), deletes the image again at the end and removes the half-created VM on a later error.

Broken templates – **without a system disk** (e.g. from an earlier, half-failed attempt) or without a cloud-init
drive – are detected in several places: Proxmox monitoring checks all templates on every run and reports them under
*Proxmox → State* (with notification), the template choice in the build plan marks them "⚠ broken" with an explanation,
the cards under *VM templates* warn, *Setup in Proxmox* lists them with the matching `qm destroy` command, and the
pre-check before cloning aborts – a VM from such a template would never boot.

The secret is never shown again; leave it empty = unchanged.

### Cluster with several nodes

An environment is a whole Proxmox cluster: VM list, templates, free VM IDs, quorum and storages are cluster-wide,
actions run on the node the VM is currently on. To keep that working while a node is down:

1. **Store several node addresses.** The first node in *Proxmox URL*, the others under *More node addresses in the
   cluster* (section *Cluster with several nodes*, one per line, e.g. `https://pve2.lan:8006`). If a node is not
   reachable, syschecker takes the next one and stays with it until it fails. The connection test shows every address.
2. **Certificates: preferably the cluster CA.** Every node has its own certificate, signed by the cluster CA. Set
   *Certificate check: against CA* and paste the content of `/etc/pve/pve-root-ca.pem` (on any node,
   `cat /etc/pve/pve-root-ca.pem`) into *CA certificate* (section *Certificate*) – then all nodes are trusted, also ones
   added later. The addresses must match the certificate (node name, FQDN or IP of the node – that is how Proxmox issues
   them). Alternatively with fingerprint pinning: "Take over fingerprint" fetches the fingerprints of **all** addresses,
   one per node. When a node is added, press the button again.
3. **One token for the cluster.** Tokens are cluster-wide (`/etc/pve` is replicated) – create it once.
4. **Templates.** A template always lives on exactly one node. If the build plan chooses a different node, syschecker
   takes what fits:
   - a **template with the same name on the target node** (e.g. `ubuntu-2404` as 9000 on pve1 and 9001 on pve2) – or
   - if the template is on **shared storage** (Ceph, NFS …), it is cloned on its node and the VM is placed on the target
     node (`clone` with `target`).
   - Otherwise the pre-check aborts with an explanation (template on local storage) – no VM is created.
   The template choice shows the node.
5. **Firstboot snippet:** must exist on **every** node VMs are created on – either in `local` per node or once on a
   shared storage with content type "Snippets" (e.g. CephFS, NFS), entered as *Snippet storage*. The connection test
   checks all nodes.
6. **Backups on shared storage** (PBS, NFS) are visible to every node; syschecker still shows each backup only once.
7. **Live migration:** CPU type `x86-64-v2-AES` (default in the build plan), see [CPU type](#cpu-type).

When Proxmox moves a VM (HA, maintenance, migration), syschecker asks for the current node before every action
(snapshot, backup, start, delete …) – jobs therefore run on the right node even right after a migration.

### Production, test, development

Every environment has a **purpose**: production (default), test or development. Single nodes can differ – field
*Single nodes with a different purpose*, one line each like `pve-test = test` or `pve9 = dev` (a node without a value
counts as test). This marks a test node in a production cluster just like a separate test cluster. It is shown in the
VM list (with a filter as soon as there are several kinds), on VM and host pages, in the environment list and in the
build plan for environment and node. API: fields `stage` and `node_stages` of the environment; `/proxmox/choices`
returns `node_stages` per node, VMs have `stage`.

### 3. Store the firstboot snippet (once per node)

Proxmox does not allow uploading snippets via the API. The Proxmox page in syschecker shows the ready-made command. The
snippet is the same for all VMs: on first boot it loads `install.sh` from syschecker and installs the agent – the VM
needs **only a connection to syschecker, no internet** (`curl` and `python3` are part of the cloud images). Afterwards
it installs `qemu-guest-agent` from the package sources; without internet or a mirror that gives up after 5 minutes,
the agent runs anyway.

**The VM reports its own progress:** the snippet creates the script `/usr/local/sbin/syschecker-firstboot` and runs it.
On first boot it immediately reports "first boot reached" with addresses, route and DNS to syschecker
(`POST /provision/firstboot`, only with the one-time token). If the installation fails, it also sends the end of its
output – shown in the build plan log ("ERROR in the VM").

**Without network it waits:** if the VM cannot reach syschecker (VLAN not yet on switch/router, gateway missing,
firewall …), the script keeps trying without a time limit (every 5 s, then every minute) – as systemd service
`syschecker-firstboot` also across reboots. As soon as the network works, the VM reports within a minute and setup
continues by itself; the build plan log then shows how long it waited. When done, the service switches itself off
(`/var/lib/syschecker/firstboot.done`). If the installation itself fails, the script retries three times, 2 minutes
apart, and then reports the error. **Before building**, syschecker pings the gateway for a fixed IPv4 address; if it
does not answer, the log and the build plan page show a warning ("is the VLAN set up?") – the VM is built anyway,
because some firewalls block ping. The build plan page shows the steps *VM created → first boot → install script
loaded → agent registered* and, after 5 minutes without progress, the matching diagnosis. Inside the VM everything is
in `/var/log/syschecker-firstboot.log`.

**After a syschecker update run the snippet command on every node again** – older snippets do not report. The snippet
contains **no secret**: syschecker sets the one-time token of the build plan as SMBIOS serial number of the VM
(`smbios1`, readable inside the VM only by root under `/sys/class/dmi/id/product_serial`). The token is valid only for
this build plan and expires at registration. Rotating the global registration token does not affect the snippet.

### 4. Template

A cloud image as template with a cloud-init drive. *Setup in Proxmox → 2 · Cloud image template* generates the
commands for node, system, storage and bridge, with a free VMID (see above).

### 5. New host → Proxmox VM

Choose node, template, cores, RAM, disk, bridge, storage; network and users as in every build plan. Flow:

`nextid` → clone (full) → configuration (`net0` with MAC/bridge/VLAN tag, `ipconfig0`, `nameserver`, `searchdomain`,
`ciuser`/`sshkeys`/`cipassword` for the first user, `cicustom vendor=…`) → resize disk → start. Progress is in the
build plan log. When the agent reports, the host is connected; the agent then creates further users and packages once.

**VLAN:** set as tag on the virtual network card – the VM itself sees an untagged network.

**Start right after cloning:** Proxmox runs configuration and disk resizing partly as separate tasks and locks the VM
meanwhile. syschecker waits for these tasks and starts only when the VM is no longer locked. If Proxmox still answers
"got no worker upid - start worker failed" or "VM is locked" – common when several VMs of a series are created at the
same time – syschecker retries the start up to five times within about a minute (shown in the build plan log). The same
applies to restore, restore test and rolling back a checked update.

**Template from the profile:** if the profile has a template for the environment under *Proxmox template*, it is
preselected in the build plan (can be changed); a build plan via API without template also uses it.

### 6. Watching and controlling VMs

Menu **Proxmox → VMs**: all VMs and containers of all environments – status, CPU, RAM, disk, node, uptime (every minute
directly from Proxmox, even when the agent is not reachable), snapshots and backups (vzdump/PBS; the list is read every
30 minutes – regular backups are still done by Proxmox or PBS; syschecker only creates the safety-net snapshots and
backups from section 7 and the backups of its own plans). Each VM is matched to its host by MAC address; the host page
then shows the box "Proxmox VM".

**System:** the column shows the actual operating system – from the syschecker agent, otherwise from the QEMU guest
agent (e.g. "Ubuntu 24.04.1 LTS"). Only if both are missing, the Proxmox "OS type" (`ostype`) is used. syschecker sets
it when creating a VM from a build plan (`l26` or `win11`) if the template has none – cloud image templates often have
none.

Actions: start, shut down, reboot, hard stop (operator); delete and – for VMs with a build plan – rebuild completely
(admin, the VM name must be typed). Templates are never controlled or deleted.

**Guest system (QEMU guest agent, read-only):** if the QEMU guest agent runs in a VM (Linux: `qemu-guest-agent`,
Windows: `virtio-win-guest-tools`; enabled in Proxmox under Options), the VM page shows every 30 minutes or on "read
now" operating system, host name, network cards with MAC and addresses, drives with usage, logged-in users and time
zone. syschecker only uses read-only commands (`network-get-interfaces`, `get-osinfo`, `get-host-name`, `get-fsinfo`,
`get-users`, `get-timezone`) – **no** `exec`, no file access. That is why this also applies to **third-party VMs**: it
is part of the Proxmox side. Right: `VM.Monitor` (PVE 8) or `VM.GuestAgent.Audit` (PVE 9), both in `PVEVMAdmin`.

**IP addresses:** the "Proxmox VM" box lists the VM's addresses – also for third-party VMs without the syschecker
agent: a manually set IP for ping first, then the addresses from the QEMU guest agent (for containers Proxmox reads them
directly from the container, no agent needed). Loopback, link-local (`fe80::`) and internal bridges (Docker, `veth…`,
`br-…`) are left out on purpose. If the VM is off, the last known state is shown with its time; without a guest agent it
says "unknown" instead of a guessed address.

Additional token rights: `VM.Audit` (status), `VM.Snapshot` for snapshots, `VM.Snapshot.Rollback` only for rolling
back (section 7); for backups `Datastore.Audit` on the backup storages; for deleting `VM.Allocate`.

### 7. Safety net: snapshot before updates, backup before rebuilding

Setting under *Administration → Proxmox environments → Safety net* (applies to all environments, default: both on).

**Snapshot before updates.** If a host is a Proxmox VM (matched by MAC) and an update job is due for it – updates, full
upgrade, install/remove packages, clean up; manually, scheduled or via API – then syschecker

1. holds the job back (shown as "Creating snapshot …"),
2. creates the snapshot `sc-auto-YYYYMMDD-HHMMSS` in Proxmox (description: job number and kind, without RAM; with the
   QEMU guest agent Proxmox briefly freezes the file system),
3. delivers the job to the agent only afterwards. The job shows the snapshot ("Snapshot before: …").

Further update jobs of the same host within 30 minutes reuse that snapshot. Maintenance windows and update locks apply
as before – the snapshot is only created when the job is really allowed to run.

Retention: per VM at most *n* automatic snapshots (default 3) and at most *x* days (default 14, checked during the sync
every 30 minutes). **Only** snapshots whose name starts with `sc-auto-` are cleaned up.

**Clean up snapshots (hint, no automatic deletion):** *Proxmox → Health* ("Clean up snapshots") and the VM page flag
snapshots nobody removes any more: **orphaned** – snapshot of a snapshot plan (`auto<plan>_…`) that no longer exists,
no longer takes snapshots or no longer selects this VM; **left over** – `sc-auto-`/`sc-guard-` snapshots beyond
retention; **backup left behind** – `vzdump` older than a day; **old** – any other snapshot older than 30 days. Delete
on the VM page. API: `GET /api/v1/proxmox/snapshots/cleanup`.

**VM locked (backup running):** if the VM is locked at that moment – usually because a backup is running (vzdump/PBS,
also syschecker's VM backup), otherwise snapshot, move, clone –, the job does **not** fail. syschecker asks Proxmox for
the lock before the snapshot, holds the job back ("waiting: VM locked (Backup running) since 02:45 – the update follows
automatically …") and tries again every 2 minutes. As soon as the lock is gone, the snapshot is taken and the update
runs – backup and update do not get in each other's way. Maintenance windows still apply: if the window ends first,
the update runs in the next window. After 8 hours of lock syschecker gives up with an explanation (job "failed",
notification). The same applies to checked Docker/Git updates. Update jobs that failed earlier because of a locked VM
("VM is locked (backup)", up to 7 days back) are **created again once automatically** (maintenance windows apply); the
old job shows "Retried automatically with job #…" and counts as resolved after success. Nothing is retried if the
same job has already run or is pending since.

If the snapshot fails (e.g. storage without snapshot support like LVM-thick or raw on directory storage, not enough
space), the update is **not** run by default: the job fails with the reason and the notification "Job failed" is sent.
Alternatively "run the update anyway".

Rolling back: on the VM (*Proxmox → VMs → VM → Snapshots*) via "roll back …" (admin, confirm the VM name, optionally
start afterwards) – or in Proxmox itself. You can also create your own snapshots there (operator, optionally with RAM)
and delete them (admin). Token right: `VM.Snapshot.Rollback` (part of `PVEVMAdmin`).

**Backup before rebuilding.** A snapshot would disappear together with the deleted VM. That is why syschecker backs up
the VM once via vzdump (mode snapshot, VM keeps running) before "Rebuild completely" (web interface and
`POST /api/v1/vms/{id}/rebuild`), to the backup storage of the environment – field "Backup storage before rebuild",
empty = the first storage of the node with backup content (also PBS). `prune-backups=keep-all` makes sure no other
backups are removed. If the backup fails, the old VM is **not** deleted (shown in the build plan log). Can be turned off
per run (checkbox or `{"backup": false}`).

Rights: `VM.Snapshot` (create/delete snapshots), `VM.Backup` and `Datastore.AllocateSpace` on the backup storage – part
of the roles `PVEVMAdmin` + `PVEDatastoreUser`.

#### Checked update for Docker and Git (snapshot, function check, roll back)

For **Compose updates** (`compose_update`: pull + up) and **Git projects** (`git_pull`: pull + start script) syschecker
goes one step further – a real function check of the update (setting *Check Docker and Git updates*, default on):

1. **Record what must run:** all services that are running and start at boot; for Compose the running containers of
   the project; for Git projects also the checks entered at the project (*function check*: `url …`, `service …`,
   `port …`, `container …`).
2. **Snapshot:** if the host is a Proxmox VM, a **separate** snapshot `sc-guard-YYYYMMDD-HHMMSS` is created (never
   shared with other updates). If it fails, *If it fails* from above applies.
3. **Update** as usual.
4. **Function check:** afterwards – even if the update itself failed – the agent checks everything from step 1 and
   repeats until the *check wait time* (default 180 s). Containers are fine if they run and – if they have a
   healthcheck – are not "unhealthy" or still "starting" (Linux agent 0.11.13 and later).
5. **Passed → delete the snapshot.** If only the update failed but everything works (e.g. registry not reachable, old
   containers keep running), the normal "Job failed" notification is sent.
6. **Failed → roll back the snapshot** (checkbox *Roll back snapshot automatically*): reset the VM to the snapshot,
   start it again if it was running, and **check again**. Notification **"Update rolled back"** (critical) with what was
   missing and whether everything runs afterwards. The snapshot stays until the clean-up after *at most days*.

**The syschecker server itself** (e.g. syschecker updates itself as a Git project with `tools/test-install.sh`) gets
**no** snapshot and is **never** rolled back – syschecker would otherwise reset itself including its database in the
middle of the process and start the update again afterwards. There it is only checked and reported. The own server is
recognised by its public address (`SYSCHECKER_PUBLIC_URL` or *Notifications → Address*: IP or name matches the host)
and – without Docker – by the machine-id.

Without *roll back* only a notification is sent ("Function check after update failed"), the snapshot stays for a manual
reset. Hosts that are **not Proxmox VMs** are checked and reported the same way – rolling back is not possible there.

**Git:** a commit that was rolled back is **not** pulled again by *update automatically* (otherwise: pull, error, roll
back, pull …). There is one notification "will not be updated automatically"; only a newer commit or a manual *Update*
lifts the lock (project card: "commit … locked").

**Caution:** rolling back resets the **whole VM**. Anything it wrote since the snapshot is lost – usually only the
minutes of update and check, but for databases also their new entries from that time. If you do not want that, untick
*roll back* and decide yourself.

Flow and result are shown on the job (*Checked update* with links to update, check and check after rollback) and
collected under *Safety net → Checked updates*. API: `GET /api/v1/update-guards` (optional `host_id`), settings via
`PUT /api/v1/proxmox/safety` with `guard`, `guard_rollback`, `guard_wait`.

### 8. Monitoring Proxmox itself (nodes, storage, ZFS, Ceph)

**Proxmox → State** shows per environment how Proxmox itself is doing – read via the Proxmox API every 5 minutes,
read-only (no agent needed on the nodes):

| What | Source (API) | Problem if … |
|---|---|---|
| Nodes: online, CPU, RAM, load, uptime, PVE and kernel version | `/nodes`, `/nodes/{node}/status` | node offline (critical); RAM ≥ 95 %; RAM overbooked: running VMs may use more in total than there is (warning, critical when swap is full); load > 2 × CPUs (warning) |
| Updates of the nodes | `/nodes/{node}/apt/update` | note with count and an expandable package list (old → new version). Marked are a **new kernel** (reboot the node afterwards, migrate VMs first) and **QEMU** (running VMs use the new version only after a restart or migration). Display only, no notification: syschecker never installs updates on Proxmox nodes (see [Protected Proxmox nodes](#protected-proxmox-nodes)). Proxmox refreshes the list itself (daily `pveupdate`), syschecker triggers nothing |
| Node certificates | `/nodes/{node}/certificates/info` | expires in < 30 days (warning), < 7 days or expired (critical) |
| Storages incl. Proxmox Backup Server, NFS, Ceph RBD …; shared storages only once | `/cluster/resources?type=storage` | not available (critical); ≥ 85 % (warning), ≥ 95 % (critical); **expected full in < 14 days** (warning) |
| Node disks: model, serial, type, SMART result, wearout (SSD/NVMe) | `/nodes/{node}/disks/list` | SMART reports an error (critical); SSD wearout ≥ 80 % (warning), ≥ 95 % (critical) – thresholds adjustable |
| ZFS pools | `/nodes/{node}/disks/zfs` | state not `ONLINE` (e.g. `DEGRADED`, `FAULTED`) – critical |
| Ceph (only if set up) | `/cluster/ceph/status` | `HEALTH_WARN` (warning), `HEALTH_ERR` (critical), with the first cause |
| Quorum | `/cluster/status` | cluster without quorum (critical) |
| API | – | Proxmox API not reachable (critical) |

The **forecast** works like for host disks: usage is stored hourly, after a few days you get "full in ~N days".

**Directory storages on the same disk:** for directory storages (type `dir`) Proxmox reports the usage of the whole
file system, not of the folder. A storage such as `cloud-backup` under `/var/lib/vz/cloud-backup` therefore shows exactly
the same numbers as `local`. syschecker recognises this (same node, same size and usage), adds "same disk as local",
takes over the forecast of `local` and warns only once. Directory storages with content type "Backup" also show what is
actually in them: "Contents: N backups · size" (read via `GET /nodes/{node}/storage/{storage}/content?content=backup`).

Admins set all thresholds at the bottom of the page (or via `PUT /api/v1/proxmox/health/settings`); monitoring can also be
switched off there.

**Memory and cores:** at the bottom of *Proxmox → VMs* you see per node and in total how much RAM the running VMs use, how
much is assigned to them and how much there is (API: `GET /api/v1/proxmox/capacity`). "Overbooked" means more is assigned
than available. When memory runs out, Linux on the node ends the largest VM.

**VM suddenly off:** if a VM was running a moment ago and is now off, syschecker checks the reason after a minute. If
syschecker switched it off or Proxmox has a shutdown task, there is no alert; the VM page shows who it was. Otherwise you
get **"VM unexpectedly stopped running"** (critical) with the tasks syschecker was running at that time. This covers all
VMs without an agent, even without a known IP; machines with an agent report "Host no longer reports". Once it runs
again, an all-clear follows. To find the cause on the node: `journalctl -k | grep -iE "oom|killed process"`.

**Automatic start:** if you want, syschecker starts a VM again after it went off unexpectedly. Switch it on per VM under
*Virtual machines → Automatic start* or on the VM page; nothing happens without a selection. Rules:

- only after an **unexpected** outage: VMs switched off via syschecker or Proxmox stay off. If someone shuts down the guest
  itself (e.g. `poweroff` inside the VM), this cannot be told apart from outside – the VM starts again.
- **one attempt per outage**, and the next automatic start of the same VM after 6 hours at the earliest.
- only if the node has the VM's assigned memory plus a reserve (2 GB or 5 %) free. Otherwise syschecker waits and starts it
  once there is room. VMs started a moment ago count with their full memory.
- not in maintenance mode, not while a task works on the VM and not while it is locked in Proxmox.

Every start is listed under *Jobs*; the message and the VM page show the result or what it is waiting for. If the whole
node was down, Proxmox starts the VMs itself when *Start at boot* is set there.

**Without agent in the server list:** VMs that must not run an agent (appliances, third-party systems) can be taken over:
*Servers → Add server → Without agent*, or on the VM page under "Assignment". They then appear in the server list with
status, uptime, IP, ping and last backup. Nothing changes on the VM; syschecker only sees updates and vulnerabilities with
an agent. API: `PUT /api/v1/proxmox/vms/{cluster}/{vmid}/adopted` with `{"adopted": true}`.

**Team for VMs without an agent:** on the VM page under "Assignment", or for all at once under *Machines → Teams → Assign
VMs*. The team receives the notifications about outage, ping and backup of the VM and can be paged on call as the
"machine's team". Groups and rules only apply to machines with an agent. If an agent registers later, the machine takes
over the team. API: `PUT /api/v1/proxmox/vms/{cluster}/{vmid}/team` with `{"team": "Network"}`.

**Notifications:** new problems and deteriorations (warning → critical) trigger the event "Proxmox: problem", resolved
ones "Proxmox: problem resolved" – both selectable under *Notifications*. The very first run after setup reports
nothing (the current state is on the page). Notes (updates available) are only displayed. The dashboard shows the
number of open Proxmox problems as a tile.

**API:** `GET /api/v1/proxmox/health` (state of all environments), `POST /api/v1/proxmox/health/check` (check now,
operator), `GET`/`PUT /api/v1/proxmox/health/settings` (thresholds, admin to change); the count is also in
`GET /api/v1/summary` (`proxmox_problems`).

**Token rights:** `Sys.Audit` (node status, updates, certificates, ZFS, Ceph, quorum) and `Datastore.Audit` (storages)
– easiest is to also give the role `PVEAuditor` on path `/`. If a right is missing, the affected columns stay empty
("–"), the other checks continue.

### 8a. Monitoring Proxmox Backup Server (PBS)

Proxmox itself only shows the storage usage of a PBS. Whether backups are **verified**, whether prune/GC and sync run
and when a VM was last backed up, syschecker reads directly from the API of the backup server – read-only, together
with Proxmox monitoring every 5 minutes.

**Connect:** *Proxmox → State → ＋ Backup Server*. If the PBS is configured as a storage in Proxmox, syschecker proposes
address and fingerprint. Then create a read-only API token – in the PBS web interface (*Configuration → Access Control
→ API Token*, then under *Permissions* on `/` the role **Audit**) or in the PBS shell:

```
proxmox-backup-manager user generate-token root@pam syschecker
proxmox-backup-manager acl update / Audit --auth-id 'root@pam!syschecker'
```

Enter the token ID (`root@pam!syschecker`) and the secret shown once. Without a fingerprint syschecker takes it from the
server when saving – compare it with the PBS dashboard (*Show fingerprint*); afterwards only exactly this certificate is
accepted. The syschecker server needs access to the PBS on **port 8007**.

| What | Source (PBS API) | Problem if … |
|---|---|---|
| Datastores: usage and PBS forecast ("full on …") | `/status/datastore-usage` | ≥ 85 % (warning), ≥ 95 % (critical), full in ≤ 14 days (warning) – thresholds as for Proxmox; datastore not available (critical) |
| Backups with verify state, also in namespaces | `/admin/datastore/{store}/namespace`, `…/snapshots` | verification failed (**critical**, with the affected VMs); unverified backups older than 7 days or no verify job for the datastore (note) |
| Last backup per VM/container | from the backups | a VM was not backed up for more than *N days* (warning, per backup server, default 2). Groups without a backup for more than 30 days count as retired |
| Verify jobs, sync jobs, garbage collection | `/admin/verify`, `/admin/sync`, `/admin/gc` | last run with an error (warning) |
| Version, CPU, RAM, system disk | `/version`, `/nodes/localhost/status` | – (display); API not reachable or fingerprint mismatch (critical) |

New and resolved problems arrive as "Proxmox: problem" / "Proxmox: problem resolved" (title starts with "PBS …"). The
page of each VM also shows when it was last backed up on which backup server and whether that backup is verified.

**API:** `GET /api/v1/pbs` (state of all backup servers, the token secret is never returned), `POST /api/v1/pbs`
(create and check immediately), `PUT`/`DELETE /api/v1/pbs/{id}` (admin), `POST /api/v1/pbs/{id}/check` (check now,
operator).

**Recommendation:** PBS as first backup target (Proxmox storage of type PBS – incremental, deduplicated, client-side
encrypted, with verify jobs), plus a second place off-site (second PBS via sync job, or Borg/Restic, see below).

### 9. Moving VMs (other node, other environment)

On the VM page under **Move**:

- **To another node** (same environment, operator and above): Proxmox migration. Running VMs are moved **live**, local
  disks are copied along (`with-local-disks`); containers are restarted briefly. API:
  `POST /api/v1/proxmox/vms/{cluster}/{vmid}/migrate` with `{"node": "pve2"}`.
- **To another environment**, e.g. from test to production (admin only, confirm the VM name): choose target
  environment, node, storage (for all disks) and bridge (for all network cards). API:
  `POST /api/v1/proxmox/vms/{cluster}/{vmid}/move` with `{"cluster": 2, "node": "pve1", "storage": "ceph",
  "bridge": "vmbr0", "delete_source": false, "confirm_name": "app01"}`.

How moving between environments works:

- syschecker uses Proxmox **remote migration** (`remote_migrate`, Proxmox VE 7.3 and later, marked **experimental** by
  Proxmox). The **source cluster connects to the target node itself** (8006/tcp) – the firewall must allow that.
- For this job syschecker passes the source cluster the address, **API token and certificate fingerprint of the target
  environment**. The fingerprint comes from the already verified connection to the target (fingerprint or CA). A target
  environment without certificate check is rejected. Recommendation: a separate token for the target environment with
  only the required rights.
- **Rights at the target:** as for build plans (create VMs, use storage, use bridge) plus **`Sys.Incoming`** on `/` –
  the right for incoming migrations; it is in none of the standard roles except `Administrator`, so e.g. create your
  own role with `Sys.Incoming` and give it to the token. In the source cluster the token needs `VM.Migrate` (part of
  `PVEVMAdmin`). If something is missing, the Proxmox message is shown under *Previous moves*.
- The VM lands on the **node whose address** the source cluster contacts. Every target node must therefore be stored as
  a node address of the target environment (see [Cluster with several nodes](#cluster-with-several-nodes)).
- **VM ID:** the same if it is free at the target, otherwise the next free one.
- **MAC addresses and hardware UUID stay**, so does the IP address inside the guest – if the network changes (other
  VLAN, other subnet), it must be adjusted in the system.
- **Source VM:** stays **powered off** in the source cluster by default (way back) and is marked "moved to …" in the VM
  list; with *Delete source VM after a successful move* Proxmox removes it.
- **Afterwards** syschecker switches build plan and backup plans (selection of single VMs) to the VM in the target
  environment and syncs both environments; the host (agent) then belongs to the new VM. Snapshots of the source VM do
  not move along.

Moves run in the background – depending on disk size this takes a while. State and result: section *Previous moves* on
the VM page, notification "VM moved" or "Moving VM failed", API `GET /api/v1/proxmox/vm-moves`. Also works for
third-party VMs without agent (pure Proxmox side).

## VM backup and backup targets

**Proxmox → Backup.** First create the **backup targets**, then **plans** that choose a target (and optionally a second
place).

- **Every target can be target 1** – also an external one (S3, SFTP, FTP, Borg, Restic, Rclone), e.g. *only* Restic on
  a Hetzner Storage Box. Proxmox then backs up to the staging storage of the target and the hook on the node uploads; a
  second place is optional. The retention in the plan applies to Proxmox storages, for external targets that of the
  target.
- **Which VMs:** all, one Proxmox environment, a host group, a Proxmox tag (`tag:production`) or **single VMs** – in
  the plan under *Or select single VMs* (searchable list; stored as `vms:<environment>/<VMID>,…`). A plan for exactly
  one VM is therefore no special case.
- **Back up one VM now:** on the VM page (*Proxmox → VMs → VM*) section **Back up → 💾 Back up now**: choose any target
  (also external, e.g. straight to the cloud) and optionally a second place. The backup is one-off: on Proxmox storages
  syschecker removes nothing (`prune-backups keep-all`), external targets keep the last N per VM as always. The state is
  shown on the VM page (refreshes itself) and under *Last runs*. API:
  `POST /api/v1/proxmox/vms/{cluster}/{vmid}/backup` with `{"target1_id": …, "target2_id": …}`, state under
  `backup_job` in `GET /api/v1/proxmox/vms/{cluster}/{vmid}` (with `progress` and `progress_percent`). Operator and
  above.
- **Where do I see the result?** After *▶ Now* the page shows **⏳ Running** at the top with progress ("VM 2 of 5: 104
  db02" and a progress bar); the page fetches the state every 10 seconds. The result per VM (✓/✕ with message) is in
  the tab **Last runs**, the overall result in the plan's column (*Plans*) with the link **Log of the run**. API:
  `running` and `progress_percent` per plan in `GET /api/v1/vm-policies`.
- **Everything also under Jobs:** every plan run, "Back up now", restore, move, VM action and snapshot is a **server
  task** under *Updates & jobs → Jobs* (filter *Server tasks*), with state, who triggered it and the full log. If
  something fails in Proxmox, the reason from the Proxmox log is shown right there (e.g. "ERROR: Backup of VM 101
  failed – no space left on device"). API: `GET /api/v1/tasks`, `GET /api/v1/tasks/{id}`.
- **Notification "VM backup finished"** (push, e-mail …) with the transferred amount per VM; failures list the VMs.

| Type | How it is backed up | Retention |
|---|---|---|
| **Proxmox storage** (PBS, NFS, SMB, directory) | vzdump writes directly to the storage | `prune-backups keep-last=N` per plan |
| **S3** (AWS, Wasabi, MinIO, Ceph, Hetzner …) | vzdump writes to a *staging storage* (Proxmox storage), a hook script uploads with `rclone` | the last N per VM, set at the target |
| **SFTP** (SSH key, server key pinned) | like S3 | like S3 |
| **FTP / FTPS** (explicit TLS recommended) | like S3 | like S3 |
| **Borg** (SSH, e.g. Hetzner Storage Box, BorgBase, own server) | vzdump writes **uncompressed** to the staging storage, the hook creates an archive with `borg create` (zstd compression, encryption `repokey-blake2`) and deletes the file afterwards | `borg prune --keep-last N` per VM; **deduplicated** |
| **Restic** (`sftp:`, `s3:`, `rest:`, `b2:` …) | like Borg, with `restic backup` – **always encrypted** | `restic forget --keep-last N --prune` per VM; **deduplicated** |
| **Rclone** (any rclone remote: B2, Google Drive, OneDrive, WebDAV …) | like S3, configuration from `rclone config show` | like S3 |

**Save space with Borg or Restic:** both encrypt before uploading and **deduplicate** – after the first backup each
further run transfers and stores only the changed parts, not the full VM every time. For that to work, vzdump writes
uncompressed for these targets (compressed archives hardly deduplicate); Borg and Restic compress themselves. With
S3/SFTP/FTP/Rclone each backup is transferred and stored completely. The target card shows which applies
(*Transfers*), and every run writes `syschecker-stats: …` into the Proxmox task log (in German, e.g. "neu übertragen 1,2 GiB von
32 GiB (nur Änderungen)" = newly transferred 1.2 GiB of 32 GiB, changes only).

**Even less per run: VM disks as raw images** (switch on the target, preselected for new Borg/Restic targets, agent
0.11.31 or later): a `.vma` file mixes the disk blocks with header data that differs on every backup – so the target
does not always recognise unchanged parts. With raw images the hook unpacks the backup (`vma extract`, low priority)
and backs up every disk as a file of its own (`disk-drive-scsi0.raw` …, plus `qemu-server.conf`): unchanged blocks are
at the same position every time, so each run usually transfers only what really changed inside the VM. Borg uses fixed
4 MiB chunks (Borg 1.2 or later), Restic its normal chunking. At the target the snapshot is called
`vzdump-qemu-<VMID>-<time>.raw`.
- **Space:** during the backup the `.vma` file and the unpacked disks sit side by side in the staging storage (thin,
  so about twice the size of the backup). If there is not enough room (free less than backup + 2 GiB), the hook backs
  up the `.vma` file as before and says so in the log. Both are deleted after the upload; leftovers of an aborted run
  are removed by the VM's next run.
- **Fetching back and restore tests** reassemble the disks with `vma create` into a normal Proxmox backup (`.vma`) –
  restoring works as usual. The agent checks the space first (disks + `.vma` file + reserve).
- Containers (LXC) are always backed up as an archive (files deduplicate well there anyway). The **first** backup after
  switching transfers everything once; older `.vma` snapshots stay until pruned (`keep`) and can still be fetched.
- After switching, set the target up on the nodes again (*Set up on all nodes*) – update the agent to 0.11.37 first
  (*Update the agent only* on the node's host page).

**Hetzner Storage Box:** enable *SSH support* and *External reachability* for the Storage Box (Hetzner Robot or
Console).

- **Borg** – server `uXXXXXX.your-storagebox.de`, port `23`, user `uXXXXXX`, path e.g. `backups/proxmox`. Borg needs an
  SSH key: `ssh-keygen -t ed25519 -N "" -f proxmox-borg`, install the public part with
  `cat proxmox-borg.pub | ssh -p 23 uXXXXXX@uXXXXXX.your-storagebox.de install-ssh-key`, paste the private part into
  the field.
- **Restic** – repository `sftp://uXXXXXX@uXXXXXX.your-storagebox.de:23//home/restic`. Log in **either** with an SSH key
  (as for Borg, recommended) **or** with the **Storage Box password** in the field *Password for SSH access*. With a
  password Restic talks to the Storage Box via rclone (Restic backend `rclone:`); setting up the nodes also installs
  rclone and stores the password obscured in `/etc/syschecker/rclone.conf` (readable by root only). The Storage Box
  password is **not** the repository password from step 4 – that one encrypts the data and must be kept safe.
- In both cases then *Fetch server key* and compare the fingerprint with the ones published by Hetzner.

If saving fails, the panel shows the error at the top and keeps all input – also passwords and keys the browser would
otherwise not keep. Every field has a short explanation with examples.

### Backup overview: is every VM really backed up?

**Proxmox → Backup overview** rates every VM by the **3-2-1 rule** (3 copies – original and two backups –, on 2
different storages, 1 of them off-site) and shows six points per VM:

| Point | green if … | otherwise |
|---|---|---|
| **Plan** | in an active backup plan | yellow if there are only Proxmox's own backups; red without any backup |
| **Current** | last backup younger than the warning threshold (*State → Thresholds → VM backups*) | yellow from the warning threshold, red from the critical threshold or never backed up |
| **2 places** | backups on at least two storages (or storage and second place). The **staging storage** of an external target (e.g. `cloud-backup`, the dump before upload) does not count: neither as a place nor as the last backup. If it holds a newer backup than the target, *Current* says it did not arrive at the target. Storage Box alone = 1 place | yellow |
| **Off-site** | an external target (target 1 or second place of a plan, "Back up now") had a successful run | yellow (no external target, or never / not for too long successful) |
| **Verified** | backup verified on a connected Proxmox Backup Server | red if verification failed, otherwise only a note |
| **Tested** | restore successfully tested within the last 90 days | red if the test failed, otherwise only a note |

Backups that exist only at an external target (Restic/Borg as target 1, "Back up now") count as well. The top shows
the share of fully backed-up VMs and how many have an off-site copy, are verified and tested; the tiles filter by
*complete*, *with gaps*, *unprotected/critical* and *exempt* (Proxmox tag `no-backup` or exception pattern). VMs
without a plan have the button *Add to a plan*. API: `GET /api/v1/backups/coverage`.

### Monthly backup report (PDF)

*Administration → Reports → Backup report* (choose month, PDF or JSON) or automatically by e-mail: under *Schedules*
create the action **Monthly backup report** (e.g. weekdays 07:00 – it is sent once a month, at the first run after the
month changes; failed channels are retried at the next run). The report contains the rating of each VM by the 3-2-1
rule (state at creation, like the backup overview), the plan runs in the month (successful/failed per VM), checks of the
off-site copies and restore tests – failed ones listed individually. E-mails go to each recipient in their language,
the PDF as well. API: `GET /api/v1/reports/backup?month=YYYY-MM&format=json|pdf`.

### Setting up external targets (S3, SFTP, FTP, Borg, Restic, Rclone)

1. Choose a **staging storage**: a Proxmox storage only for this target, e.g. `offsite-upload`. **Setup (step 3)
   creates it** if it does not exist yet – as directory `/var/lib/vz/<name>`, content "VZDump backup file", only the
   last backup per VM (`pvesm add dir … --prune-backups keep-last=1`); the storage list applies to the whole cluster.
   If it should live on another disk or an NFS/SMB share, create it yourself beforehand (Datacenter → Storage → Add,
   content "VZDump backup file") – an existing storage is left unchanged. Not a Proxmox Backup Server – the hook needs a
   file. Space for the largest backup is enough: the file there is deleted again after every backup.
2. In syschecker **New target** → type, credentials, staging storage, retention, and in step **🔒 Encryption** *Encrypt
   (recommended)* with a passphrase (at least 12 characters, enter twice or *Generate a secure passphrase*) – the node
   encrypts before uploading with `openssl enc -aes-256-cbc -pbkdf2 -iter 200000`, files end in `.enc`, the provider
   only sees encrypted data. *Unencrypted* only for targets in your own protected network. The target cards show
   *🔒 encrypted* or *unencrypted*. Via API: `encrypt_pass` (empty = unencrypted).

   **Staging storage:** it is empty again after every backup – even if the upload fails (see
   [Staging storage](#staging-storage-checking-space-and-emptying)). With encryption an encrypted copy exists next to it
   during the upload – space needed is about twice the largest VM backup.
   SFTP, Borg and Restic via SFTP: paste a private key without passphrase (Restic via SFTP alternatively user and
   password, see Storage Box above), *Fetch server key* and compare the fingerprint with the server.
   **Borg** encrypts itself (`repokey-blake2`, key in the repository, protected by the passphrase; setup also exports
   it to `/etc/syschecker/borg-key-<staging>.txt` – keep it safe together with the passphrase). **Restic** always
   encrypts, the password is mandatory; credentials for S3/B2 etc. as environment variables (`AWS_ACCESS_KEY_ID=…`).
   **Rclone**: set up the remote on any machine with `rclone config`, paste the section from `rclone config show NAME`;
   encryption with openssl as for S3.
   With Borg and Restic the file in the staging storage is uncompressed – space for
   the largest VM is enough there (with raw images about twice that, otherwise the hook falls back to the `.vma` file).
3. After saving, the page **Set up nodes** opens. Two ways:
   - **Automatic** (recommended) if the syschecker agent runs on the Proxmox nodes (0.11.39 and later, see
     [Protected Proxmox nodes](#protected-proxmox-nodes)): **Set up on all nodes** or **Set up** per node. The agent does
     the same as the commands below. The page and the target card show the state per node: *set up*, *running*,
     *error* (with log under Jobs) or *outdated*. Outdated means: the target was changed or syschecker has a new upload
     script, so *Set up again* once. Credentials are never stored in the job; the server only adds them when handing the
     job to the agent. When the target is deleted, the agent removes it from the node again. Via API:
     `POST /api/v1/vm-backup-targets/{id}/nodes`, state under `GET …/setup` → `nodes`.
   - **Manually:** run the **setup commands** on **every** Proxmox node as root (Node → Shell, button *Copy* at the top
     right of the box). They
     - install `rclone`, `borgbackup` or `restic` (Debian packages),
     - create the hook script `/usr/local/lib/syschecker/vzdump-upload.sh` and the target settings under
       `/etc/syschecker/` (readable by root only),
     - add `script: /usr/local/lib/syschecker/vzdump-upload.sh` to `/etc/vzdump.conf` (if another hook script is
       already there, the command reports it – merge by hand then),
     - create the Borg/Restic repository if it is missing,
     - finally test the connection from the node to the target.
4. Choose the target in the plan as **target 1** (alone) or as **second place**. If the staging storage is the same
   storage as target 1, the hook uploads during the first run (no second vzdump). If the staging storage is itself a
   backup target, syschecker removes nothing there (`keep-all`), otherwise it is emptied after every
   backup.

**Important:**
- The hook uploads **every** backup that finishes on the staging storage – also those from Proxmox's own backup jobs.
- syschecker checks the Proxmox task log after every run. If "syschecker-upload: OK" is missing, the run counts as
  failed and is reported (e.g. hook not set up on a node, target not reachable).
- syschecker itself needs no access to the target, only the Proxmox nodes do.
- After changes to the target (credentials, retention, passphrase) set it up again – with the button or by running the
  commands on all nodes again.
- If a program (`rclone`, `restic`, `borg`) is missing during a backup run, the node installs it itself
  (`apt-get install`, never updates). If that fails, the top of the error message says what is missing and what to do.
- During a run *VM backup* shows the progress: first the backup ("Backup 45 % (2.0 GiB of 4.5 GiB)"), then the upload
  ("Upload 15 %" or "Restic 40 % checked (transfers changes only)") with a bar. The same applies to *Back up now* on the
  VM page.
- **Duration and upload in the log:** at the start a plan writes how long the run will probably take and how much will be
  uploaded, after each VM its duration, the remaining time and the amount uploaded so far, and at the end the totals with
  estimate and result side by side. Estimates use the last three successful runs of the plan per VM, new VMs go by disk
  size; if a run is faster or slower, the remaining time adapts. After the first backup to an empty target the estimate is
  still too high, because later runs transfer changes only. Amounts exist only for external targets. API: `duration`,
  `uploaded` and `total` in `GET /api/v1/vm-policies/{id}/runs`.
- For S3 use either a separate bucket or a prefix; versioning/object lock of the bucket are left alone.

### Bandwidth and upload window

Per external target (step 3 of the target form, via API `bwlimit` and `window`):

- **Limit bandwidth (Mbit/s):** the node uploads at most this fast – rclone with `--bwlimit`, Restic with
  `--limit-upload`, Borg with `--upload-ratelimit` (Borg before 1.2: `--remote-ratelimit`). Empty = unlimited. The
  Proxmox log then shows "Upload beginnt – höchstens 50 Mbit/s".
- **Upload window for scheduled runs**, e.g. `22:00-06:00` (across midnight works): a plan with this target only starts
  within this period. If its time is earlier, the run waits ("⏸ waiting for the upload window") and starts as soon as
  the window opens. A run that has started is not interrupted, even if it takes longer. Backups started by hand
  (*▶ Now*, *Back up now*) run immediately. Backups Proxmox itself writes to the staging storage (its own backup jobs)
  are uploaded by the hook right away as always – with the bandwidth limit.

The target card shows both under *Limits*. The bandwidth applies only after the target has been **set up again** on the
nodes (the card then shows the nodes as *outdated*). Automatic setup needs agent 0.11.39 or later on the node – first
use *Update the agent only* on the node's host page.

### Staging storage: checking space and emptying

For external targets vzdump first writes every backup to the staging storage, from there it goes to the target. So that
the node's disk never fills up (agent 0.11.37 or later, then set the target up on the nodes once more):

- **Before every backup** syschecker checks the free space on the staging storage (size of this VM's last backup plus a
  reserve), the hook also checks the target. If either is too small, the VM is **not backed up** and the run is reported
  as an error ("too little space" or "Target full"). If the target is full, the hook first removes data no longer needed
  there (at most every 6 hours). If a target does not reveal its space (e.g. S3), the backup runs.
- **After every backup** the file is gone, including log, note and unpacked disks – also after a failed upload.
  syschecker checks once more after every run.
- **Leftovers of aborted runs** (power failure, restart) are deleted by the hook at the end of the next run once they are
  older than a day; syschecker also looks for them regularly (server task *Empty staging storage* under *Jobs*).
- **Never deleted automatically:** whatever syschecker did not create – backups fetched back by hand and your own backup
  jobs whose upload failed. The target card shows what is there; **Empty staging storage** deletes everything.
- If the staging storage is **also a backup target itself**, everything stays there – the plan's retention applies.

Via API: `staging` in `GET /api/v1/vm-backup-targets`, empty it with
`POST /api/v1/vm-backup-targets/{id}/staging/clear`.

The safety net *before rebuild/restore* uses, if no backup storage is configured, the one with the most free space
(staging storages last) and aborts before the disk fills up.

### Space at the target

At the end of every backup run the node reports how much space is used at the target (agent or setup 0.11.24 or
later):

- **Backups take** – for Borg the deduplicated, compressed space (`borg info`), for Restic
  `restic stats --mode raw-data`, otherwise the sum of the files at the target (`rclone size`).
- **Storage at the target** (total, free, percent) – only if the target reports it (`rclone about`: SFTP, many
  cloud storages; for Borg/Restic over SFTP with a key the node asks the server directly). S3 does not report free
  space – then only the usage is shown. The **source** of the numbers is shown below the bar.
- **Also used** – used, but not by these backups (difference): e.g. files outside the repository or metadata. Only shown
  if it is more than 1 GB and more than 2 % of the size.

#### Hetzner Storage Box

For Storage Boxes syschecker shows **only exact values** – rather no number than a wrong one:

- The **SFTP query** (`rclone about`, statvfs) does not know the booked size (it only reports "used + free" of the
  file system). It is never used for Storage Boxes; older stored values without a known source are not shown either.
- **Hetzner API (recommended):** fill in the *Hetzner API token* field of the target. Create the token in the
  [Hetzner Console](https://console.hetzner.com) in the Storage Box's project under *Security → API tokens*;
  permission **Read** is enough. syschecker then queries `GET /v1/storage_boxes` and
  `GET /v1/storage_boxes/{id}/snapshots` (`https://api.hetzner.com`): **booked size**, total **used**, **of which
  files** and **of which snapshots** – exactly as Hetzner bills it – plus the **list of snapshots** (name, created,
  automatic or manual, space used only by this snapshot). Snapshots also retain data that Restic/Borg has already
  deleted; they can only be deleted in the Hetzner Console – syschecker changes nothing at the box.
  The query runs right after saving, then every 30 minutes and with *Query Storage Box now* (*Fetch back → Space at
  the target*). Manual queries (and the one after saving) appear as the task **"Query Storage Box"** under *Jobs*. If
  the last successful query is older than 3 hours, syschecker shows no size any more, but the error (e.g. "token
  invalid or expired").
  The token stays on the syschecker server: it is neither in the API nor in the form and is not copied to the Proxmox
  nodes (the setup there does not become "outdated" because of the token). Sub-accounts (`u123456-sub1`) belong to
  the main account's box. *Remove Hetzner API token* deletes the token and the stored state.
- **Without a token:** `df -m` over SSH on port 23 – as documented by Hetzner. This needs "SSH support" enabled in
  the Hetzner Console and Linux agent 0.11.35 or later on the node (afterwards renew the setup on the nodes: "Fix"
  button or *Set up on the nodes*). Without either, size and free show "unknown".

The target card shows the state with a bar and a **forecast** ("full in ~40 days", same method as for disks, from 3
days of data). *Fetch back → Space at the target* shows the **history** (latest value per day, kept for 400 days) and
the **need per VM** (backups, size of the latest backup, sum; for Borg/Restic the original sizes – thanks to
deduplication less is stored at the target). Thresholds are those of Proxmox monitoring (*Proxmox → State →
Thresholds*: usage warning/critical, days until full). When it gets worse, the notification **"Backup target filling
up"** is sent (selectable under *Notifications*). API: `space` per target in `GET /api/v1/vm-backup-targets`, details
under `GET /api/v1/vm-backup-targets/{id}/space`.

### Checking the off-site copies

So that a broken copy is not noticed only in an emergency, the hook script on the node checks the copy at the target:

- **After every upload** (S3, SFTP, FTP, Rclone): the file at the target must be exactly as large as the uploaded one –
  otherwise the upload counts as failed ("file at target incomplete").
- **Thoroughly every N days** (per target, default 7; at the next backup run after that): Borg with
  `borg check --repository-only` and `borg check --archives-only --last 3`, Restic with
  `restic check --read-data-subset=5%` (reads a different part each time, all data over the weeks; before that – as
  before every backup and prune – `restic unlock` removes stale locks of an aborted run, running backups of other
  nodes stay untouched; agent 0.11.37 or later), for
  S3/SFTP/FTP/Rclone whether the backups exist at the target and are readable.

The result is written to the Proxmox task log (`syschecker-check: OK …` or `FEHLER …`); syschecker takes it over, shows
it on the target card (*Checked at the target*) and in the backup overview (*Off-site* turns red when the check fails).
Errors trigger the event "Backup or backup copy failed", the fix "Off-site copy OK again". Older setups only check after
*setting up the nodes* again.

### Restoring from syschecker

On the page of each VM under **Restore → ↺ Restore from backup**: choose a backup (all backups Proxmox knows for the
VM – Proxmox storages and Proxmox Backup Server), then:

- **As a new VM** (operator): next to the existing one, with the next free VMID, its own name (default
  `<name>-restore`), new MAC addresses and a new hardware UUID. The network cards are disconnected and the VM stays off
  unless you choose otherwise – no IP appears twice in the network. Good for getting files out or looking at an old
  state.
- **Replace the existing VM** (admin only, VM name to confirm): optionally backs up the current state first (safety
  net, default on – so the restore can be undone), shuts the VM down (stops it if it does not react), restores the
  backup over the same VMID and starts it again if it was running. Everything on the VM after the backup is lost.

The restore runs in the background; steps and result are on the VM page (refreshes itself), notifications "VM restored
from a backup" or "Restoring a VM failed". API: `POST /api/v1/proxmox/vms/{cluster_id}/{vmid}/restore` (202, runs in
the background), `GET /api/v1/proxmox/restores/{id}`, `GET /api/v1/proxmox/vms/{cluster_id}/{vmid}/restores`. Required
token rights: `VM.Allocate`, `VM.Config.*`, `VM.PowerMgmt`, `Datastore.AllocateSpace` and `Datastore.Audit` on the
backup storage.

Backups that exist only off-site (S3, Borg, Restic …) must first be fetched back to a Proxmox storage (next section) –
then they appear in the list.

### Restoring from an external target

*Proxmox → Backup → target → **Fetch back*** shows what is stored at the target – all backups per VM with time and size
(VM filter at the top). The Proxmox node reports the list after **every** backup run with this target (hook, end of the
run: `restic snapshots`, `borg list` or `rclone lsjson`); after a syschecker update set up the nodes once again. Via
API: `GET /api/v1/vm-backup-targets/{id}/items?vmid=100`.

A backup is restored in two steps:

1. Expand **Fetch back** at the desired backup and run the commands shown on a Proxmox node as root (*Node → Shell*).
   syschecker cannot do this itself: the Proxmox API does not run commands. The commands are ready for exactly this
   target – repository or bucket, key, password file, for Restic with password the rclone configuration, for encrypted
   S3/SFTP/FTP/Rclone targets the decryption with openssl. The file lands in the staging storage (`…/dump/`).
2. **Re-read backups in Proxmox** – opens *Restore from backup* on the VM page. Choose the backup there: as a new VM or
   in place of the existing one (see above). Then delete the fetched file: *Proxmox → Backup → Targets → Empty staging
   storage*. syschecker never deletes what was fetched by hand on its own.

Without syschecker (e.g. if the syschecker server itself is gone), on a node with the target set up – the values are in
`/etc/syschecker/vzdump-upload.d/<staging>.conf`:
```
# S3, SFTP, FTP, Rclone: fetch the file (name from "rclone lsf")
rclone --config /etc/syschecker/rclone.conf lsf syscheckerN:bucket/prefix
rclone --config /etc/syschecker/rclone.conf copyto syscheckerN:bucket/prefix/FILE /var/lib/vz/STAGING/dump/FILE
# only for encrypted targets:
openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 -pass file:/etc/syschecker/vzdump-upload.d/STAGING.pass \
  -in FILE.enc -out FILE
# Borg: list archives and extract one (puts the file at its original path)
export BORG_REPO='ssh://…' BORG_RSH='ssh -i /etc/syschecker/vzdump-upload.d/STAGING.key' BORG_PASSCOMMAND='cat /etc/syschecker/vzdump-upload.d/STAGING.pass'
borg list
cd / && borg extract ::vzdump-qemu-100-2026_11_10-01_30_00
# Restic: list the backups of a VM and restore the newest
export RESTIC_REPOSITORY='…' RESTIC_PASSWORD_FILE=/etc/syschecker/vzdump-upload.d/STAGING.pass
set -a; . /etc/syschecker/vzdump-upload.d/STAGING.env; set +a     # if present (S3 access, rclone with password)
restic snapshots --tag vmid-100
restic restore latest --tag vmid-100 --target /
```
For Restic with password login, `REPO=` in the `.conf` file contains `rclone:syscheckerN:/path`. Without a Proxmox
node you need the repository password and the access to the target (password or SSH key) – keep both outside of
Proxmox.

### Restore test (does the backup really work?)

A backup is only worth something if it can be restored. The plan kind **"Restore test"** (*Proxmox → Backup → New
plan*, or `POST /api/v1/vm-policies` with `"kind": "restore_test"`) checks this regularly and automatically – also for
third-party VMs, because it is purely the Proxmox side:

1. Each run checks the VMs from the selection whose last test is the longest ago ("VMs per run", default 1 – so every
   VM gets its turn; **"all backed-up VMs per run"** tests all of them every run). Only VMs (qemu), no containers, and
   only VMs with a backup at the **source** ("Backups from": the backups on Proxmox incl. PBS, or one external target –
   one source per plan; test both = two plans). Skipped VMs are listed in the log.
2. The **newest backup** of the VM (all backup storages of the node, also PBS) is restored as a **new VM** with the first
   free number from **900** (900–999, far away from the real VMs; taken ones are skipped, if all are taken the next
   free one) – on the "storage for the test VM" (empty = the storages from the backup, i.e. usually the production ones).
   Test VMs are **not real VMs**: they do not appear under *VMs* and no plan picks them up (backup, snapshot, "all
   VMs"), not even during the seconds in which Proxmox is still restoring and the VM has neither name nor tag. In
   addition every plan asks Proxmox right before each VM: if it no longer exists, is a template or a test VM, it is
   skipped ("skipped" in the log, not an error).
   **Memory:** the test VM is a second running copy. Before fetching and restoring, and again right before the start,
   syschecker checks that the node has enough free memory – the VM's RAM plus a reserve (2 GB, at least 5 % of the
   node's RAM). It does not start on an **overbooked** node either: when the running VMs and the test VM together may use
   more RAM than the node has. Nothing is fetched or restored then, and the result gives the numbers. Otherwise Linux on
   the node could end running VMs to make room. The ZFS cache (ARC) counts as used.
3. Before starting: **all network cards disconnected** (`link_down=1`), new MAC addresses (`unique=1`) and a new
   hardware UUID, no autostart, tag `syschecker-restoretest`. The test VM never sees the network; the original is not
   touched.
4. Start and check: if the **QEMU guest agent** is enabled in the VM, syschecker waits until the guest answers (agent
   ping) – the system has really booted. Without agent it only checks that the VM keeps running for the wait time.
5. Afterwards the test VM is stopped and deleted – only a VM with the test tag, otherwise it is left and the result says
   it must be cleaned up by hand.

**Detailed log** per step (backup chosen with date and size, fetch duration and MB/s, test VM number, isolation,
hardware, the check and what the guest reports – OS, kernel, mounted file systems –, cleanup). **No leftovers:** test
VMs and fetched files are recorded before they are created and verified as gone after deletion; if syschecker is
restarted mid-run, it cleans up afterwards (every 2 minutes, only clearly own VMs/files – anything else is reported).
From an external target the agent (from **0.11.29**) always really downloads, under its own test file name, and never
touches a local copy; older agents used a local copy – the test then reports it and deletes nothing. Short connection
losses to Proxmox (up to 5 minutes) are tolerated; there is no endless wait. Running backups and restore tests can be
**cancelled** (Jobs, task page, "Running now"; `POST /api/v1/tasks/{id}/cancel`).

Result per VM: page *VM backup* ("Restore tests", last test per VM), on the VM page ("Restore") and via
`GET /api/v1/vm-restore-tests`. Failures trigger the notification **"Restore test failed"**; successful tests can also
be reported (event "… successful", off by default).

**Testing from an external target** (Restic, Borg, S3, SFTP, FTP, Rclone): in the plan choose the target under
*Backups from* (API: `restore_source` = ID of the target). Per VM, a Proxmox node with syschecker agent (0.11.23 or
later, target set up there – preferably the VM's node) fetches the **newest backup** from the target into the staging
storage (job *Fetch backup from the external target*, visible under Jobs). The agent checks the space first: if at
least 5 GiB or 10 % of the file system would not stay free afterwards, it fetches nothing and the test fails with the
reason. It runs at low priority (`nice`/`ionice`), the node keeps running normally. Restic snapshots are fetched with
`restic restore` (several parts at once, much faster than `restic dump`; agent 0.11.31 or later). If the repository at the target is locked right now (the cleanup or check of the nightly backup is running), the agent waits up to 45 minutes for the lock to be released and removes stale locks meanwhile (Borg: `--lock-wait`; agent 0.11.32 or later); if the lock stays, the result says who holds it and since when. The test VM is created from the
fetched file as above, afterwards syschecker deletes the file again via the Proxmox API. Credentials are never part of
the job – the agent uses the setup on the node. syschecker knows the available backups from the list the node reports
after every backup run.

Notes: the test needs space for a full copy of the VM on the test storage and loads backup server and storage while
restoring – choose the time accordingly. Token rights: `VM.Allocate`, `VM.Config.*`, `VM.PowerMgmt`,
`Datastore.AllocateSpace` on the test storage, `Datastore.Audit` on the backup storages and for the agent ping
`VM.Monitor` (PVE 8) or `VM.GuestAgent.Audit` (PVE 9) – all in `PVEVMAdmin` + `PVEDatastoreUser`.

### Protected Proxmox nodes

You can also install the syschecker agent on the Proxmox nodes themselves (*Deploy → Add machines*, as on any Debian
server). syschecker recognises a node by the agent (it reports `/etc/pve`) or by the package `pve-manager` and shows it
as **🛡 Proxmox node**. Because the node runs the VMs, possibly syschecker itself, it is **strictly protected**:

- **Fixed category instead of a profile:** a node gets no target profile – syschecker only compares there. It shows
  as *Proxmox node* everywhere (assignment, "Profiles" distribution, deviations); a profile can be set neither on the
  host page nor via the API (`PATCH /api/v1/hosts/{id}` → 400) nor via the agent configuration; a previously assigned
  profile is removed on detection or on upgrade.
- syschecker **never** runs updates, reboots, package or system changes there: not via schedules, rollouts, bulk
  actions, not from the host page and not via the API.
- Allowed are read-only jobs (inventory, function check, diagnostic log) and the **update of the syschecker agent**
  itself – also via the *Update agent* schedule or a bulk action, as on every machine. It only replaces the (signature
  checked) agent file and restarts the agent service; system, packages and VMs stay unchanged, a running backup keeps
  running (the upload hook does not depend on the agent). By hand: *Update the agent only* (host page). Only
  explicitly by an admin for this node: *Set up backup target* (VM backup → target → Set up nodes).
- In addition, a restore test with an external source (set up as a plan by an admin) may automatically *fetch one
  backup from the target*: the agent writes exactly one file into the staging storage – only if at least 5 GiB or 10 %
  of the file system stay free afterwards, at low priority. Nothing is installed, updated or restarted, the node keeps
  running normally.
- The lock applies three times: the server does not create forbidden jobs at all. If one was already queued, it is not
  delivered. And the agent itself refuses everything else on a Proxmox node, whatever the server sends. Every refused
  job is listed under **Jobs** as "Not run" with the reason.
- The host page is display-only (no buttons for updates or reboot). Update the node directly in Proxmox.

### Older plans

Plans from earlier versions with a freely entered storage name are converted to backup targets automatically on first
access (one target of type Proxmox storage per storage).

## Manually (without API)

### Once: allow snippets

The firstboot snippet lives on a storage that allows the content type "Snippets". Easiest in the web interface:
*Datacenter → Storage → local → Edit → Content* → additionally select **Snippets** → OK.

Via shell: first look at what is already allowed, then set **all previous entries plus `snippets`** (otherwise e.g.
`import` or `images` are lost):

```bash
grep -A3 '^dir: local' /etc/pve/storage.cfg          # e.g. "content iso,vztmpl,backup,import"
pvesm set local --content iso,vztmpl,backup,import,snippets
pvesm list local --content snippets                  # afterwards shows local:snippets/syschecker-firstboot.yaml
```

### Create a template

On the Proxmox host (script in `tools/`):

```bash
./proxmox-create-template.sh --server https://syschecker.example.lan --token <TOKEN> \
    --profile ubuntu-24.04 --vmid 9000 --storage local-lvm --bridge vmbr0
```

The script

1. downloads the Ubuntu cloud image (default: 24.04 "noble", own image with `--image`),
2. fetches the cloud-init user-data of the profile from the server to `local:snippets/syschecker-<profile>.yaml`,
3. creates the VM (virtio, qemu-guest-agent, normal graphics, DHCP), attaches the snippets via `cicustom` and turns it
   into a template.

**No serial console:** many guides for cloud images set `--serial0 socket --vga serial0`. Kernel and cloud-init then
write to the serial port on first boot, and boot waits until someone opens the console in Proxmox – the VM seemingly
never reports. syschecker therefore removes the serial console from the clone when creating every Linux VM (normal
graphics, note in the build plan log); the generated template commands do not add it in the first place. The firstboot
script also runs as its own systemd unit without console output.

## CPU type

syschecker creates new VMs with the CPU type from the build plan (default `x86-64-v2-AES`):

| Type | AES (fast SSH/TLS) | Live migration between nodes | When |
|---|---|---|---|
| `x86-64-v2-AES` | yes | yes (all CPUs since ~2010) | default, clusters with mixed hardware |
| `host` | yes | only on nodes with the same CPU | single node or identical hardware, maximum performance |
| `kvm64` (old default) | **no** | yes | not recommended – encryption runs in software |

syschecker does not change existing VMs. To switch in Proxmox: VM → **Hardware → Processors → Type**, then restart the
VM completely (shut down + start, a reboot inside the guest is not enough). The VM page in syschecker shows the type and
warns about `kvm64`/`qemu64`.

## Creating VMs (manually)

```bash
qm clone 9000 123 --name web01 --full
qm set 123 --memory 4096 --cores 4          # optional
qm start 123
```

The VM name becomes the host name. On first boot: update packages, install packages from the profile, create users and
SSH keys, install the agent. Shortly after, the VM appears in syschecker.

Fixed IP instead of DHCP: `qm set 123 --ipconfig0 ip=10.0.0.50/24,gw=10.0.0.1`. Network and host name still come from
Proxmox. `cicustom user=` only replaces the user-data.

## Profile changed?

The snippet is a copy. After changing the profile:

```bash
./proxmox-create-template.sh --server … --token … --profile ubuntu-24.04 --update-snippet
```

VMs that are already running are not affected. For them the drift check against the profile applies.

## Other distributions

The cloud-init user-data is distribution-neutral (user group `sudo` or `wheel` depending on `os_id` in the profile).
With `--image` you can use e.g. a Debian, Rocky or Alma cloud image.
