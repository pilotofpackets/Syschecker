# Installation

German original: [../../INSTALL.md](../../INSTALL.md). Menu names below are those of the English interface (switch
under the user menu → *Display → Language*, or *My account*).

This guide has two parts:

- **[Part A – Try it on a test VM](#part-a--try-it-on-a-test-vm)**: step by step, no prior knowledge needed. In about
  15 minutes syschecker runs and monitors the first machine.
- **[Part B – Production](#part-b--production-with-https)**: with an encrypted connection (HTTPS) and your company's
  certificate.

After installing, **Administration → Setup (step by step)** shows what is still to do (two-factor sign-in, server
address, notifications, first machine, backup, updater …) and detects by itself what is already done.

---

## In short: what is what?

| Term | Meaning |
|---|---|
| **Server** | The syschecker program with the web interface. It runs on **one** machine (here: your test VM) and collects all data. |
| **Agent** | A small program on **every machine to be monitored**. It contacts the server every few seconds, sends information (packages, updates, disks …) and runs jobs (e.g. "install updates"). |
| **Terminal / console** | The black window where you type commands. |
| **Command** | A line in a grey box in this guide. Copy it, paste it into the terminal, press **Enter**. |
| **`sudo`** | "Run as administrator". May ask for your user's password on the VM. You **don't** see any characters while typing – that is normal. |

> **Pasting into the terminal:** usually **right click** or **Ctrl + Shift + V** (not just Ctrl + V). Pasting often
> does not work in the Proxmox console (noVNC) – better work via SSH (see step A2).

---

## Part A – Try it on a test VM

### A1. What you need

- A **test VM** with **Ubuntu 24.04** or **Debian 12/13** (others usually work too)
  - at least 2 CPU cores, 2 GB RAM (4 GB is better), 20 GB disk
  - internet access (for downloads)
  - a user allowed to use `sudo` (the first user created during the Ubuntu installation)
- Your **PC** with a browser in the same network
- A **GitHub account** with access to the project (the project is private, see A3)

> **Important:** Part A runs **without encryption** (http instead of https). This is meant for a test network only,
> not for production.

### A2. Sign in on the test VM and find its IP address

1. In Proxmox click the VM → **Console** → sign in with user and password.
2. Show the IP address of the VM:

   ```bash
   hostname -I
   ```

   The first number, e.g. `192.168.1.50`, is the address of the VM. **Write it down** – you will need it shortly.

3. **Recommended:** from now on work from your PC via SSH – copy and paste work there. On Windows: start menu →
   open "**Terminal**" or "**PowerShell**"; on macOS/Linux: "Terminal". Then (adjust user and address):

   ```bash
   ssh youruser@192.168.1.50
   ```

   The first time you are asked `Are you sure you want to continue connecting?` → type `yes`, Enter, then the
   password.

   If SSH does not work (error *Connection refused*), the SSH service is missing on the VM. Install it in the Proxmox
   console with `sudo apt install -y openssh-server` and try again.

### A3. Create an access token on GitHub

The project is **private** on GitHub. To download it, the VM needs a key (a "token") – like a password that may only
read.

1. On your PC, sign in at **github.com**.
2. Top right: your **profile picture** → **Settings**.
3. At the bottom left: **Developer settings** → **Personal access tokens** → **Fine-grained tokens** → **Generate new
   token**.
4. Fill in:
   - **Token name:** `syschecker-test`
   - **Expiration:** e.g. 30 days
   - **Repository access:** *Only select repositories* → select **System-Checker**
   - **Permissions** → **Repository permissions** → **Contents** → **Read-only**
5. Click **Generate token** at the bottom.
6. **Copy** the token shown (starts with `github_pat_…`) and keep it in an editor for a moment – GitHub shows it only
   this once.

### A4. Download syschecker

On the VM (in the terminal or via SSH), one after the other:

```bash
sudo apt update
sudo apt install -y git curl
```

```bash
git clone https://github.com/pilotofpackets/System-Checker.git
```

git now asks twice:

- `Username:` → type your **GitHub user name**, Enter
- `Password:` → **not** your GitHub password, but paste the **token from A3** (right click or Ctrl + Shift + V),
  Enter. You see nothing while pasting – that is normal.

Afterwards there is a folder `System-Checker`.

> **Error `Authentication failed`?** Usually the token was not pasted correctly or the project was not selected under
> "Repository access". Simply run the `git clone` command again.

### A5. Install and start syschecker – a single command

```bash
cd System-Checker
sudo sh tools/test-install.sh
```

The script does everything by itself:

1. installs **Docker** (a program that runs syschecker in an isolated environment) if it is missing,
2. finds out the address of the VM and creates an **admin password**,
3. builds syschecker and starts it.

The first time this takes **3 to 10 minutes** (a lot is downloaded). At the end there is a box like this:

```
  ┌──────────────────────────────────────────────────────────────┐
     syschecker läuft!

     Im Browser öffnen:  http://192.168.1.50:8000
     Benutzer:           admin
     Passwort:           (shown here)
  └──────────────────────────────────────────────────────────────┘
```

(*syschecker is running – open in the browser – user – password.*) **Note the password.** It is also in the file
`deploy/.env.test` (show it with `sudo cat deploy/.env.test`).

### A6. Open the web interface

On your **PC**, open the address from the box in the browser, e.g. `http://192.168.1.50:8000` (exactly like this,
with `http://` and `:8000` at the end).

Sign in with user **admin** and the password. Done – you see the dashboard, still without hosts. Switch the language to
English in the user menu (top right) → *Display → Language*.

> **Page does not load?** Check that you use the right address and `:8000`. If a firewall runs on the VM
> (`sudo ufw status` shows "active"), open the port: `sudo ufw allow 8000/tcp`.

### A7. Monitor the first machine

The easiest is to monitor the **test VM itself** first. Further VMs work the same way.

1. In syschecker open **Deploy → Add machines** in the menu.
2. The tab **"Existing machine"** contains ready-made commands, one per profile. They look like this:
   `curl -fsSL 'http://…/install.sh?token=…&profile=ubuntu-24.04' | sudo sh`. Take the command with the matching
   profile (for Ubuntu 24.04: the line with `profile=ubuntu-24.04`) and **copy the whole line**.
3. On the machine to be monitored (e.g. the test VM), **paste** it into the terminal and press Enter.
4. After about 10–30 seconds the machine appears in syschecker under **Machines → All machines → Servers**. A click
   shows everything: packages, updates, disks, services, accounts, performance …

More machines: run the same command there. The machines only need to reach the test VM at `http://<IP>:8000`.

> **Machine does not appear?** Check on the machine:
> ```bash
> sudo systemctl status syschecker-agent        # should show "active (running)"; quit with q
> sudo journalctl -u syschecker-agent -n 30     # the last messages of the agent
> ```
> Most common cause: the machine cannot reach the test VM (different networks, firewall). Test on the machine:
> `curl http://192.168.1.50:8000/healthz` must return `{"ok":true}`.

### A8. Connect Proxmox (optional, but worth it)

Then you see all VMs of your test Proxmox in syschecker – including those without an agent – and can control
snapshots, backups and new VMs.

**In Proxmox** (web interface, usually `https://<proxmox-ip>:8006`):

1. On the left click **Datacenter** → **Permissions** → **API Tokens** → **Add**.
2. **User:** `root@pam`, **Token ID:** `syschecker`, **untick** **Privilege Separation** (simplest for the test) →
   **Add**.
3. **Token ID** (e.g. `root@pam!syschecker`) and **Secret** appear. Copy both – the secret is shown only once.

**In syschecker:**

1. Menu **Administration → Proxmox environments**.
2. Enter a name (e.g. "Test"), **URL** `https://<proxmox-ip>:8006`, **token ID** and **secret**.
3. Click **"Take over fingerprint"** (Proxmox has a self-signed certificate; this way syschecker remembers exactly this
   one), then save and test.
4. After about a minute all VMs are listed under **Proxmox → VMs**.

> **Important before syschecker creates new VMs:** Proxmox needs the **firstboot snippet** and a **cloud image
> template** once – see [A8b](#a8b-let-syschecker-create-new-vms-optional). Without the snippet the new VM starts but
> gets **no agent**.

### A8b. Let syschecker create new VMs (optional)

For a newly created VM to **install its agent by itself**, Proxmox needs two things once. If one is missing, the VM
starts but never reports to syschecker. syschecker checks this before creating a VM and says in the log what is
missing.

Everything is in syschecker under **Administration → Proxmox environments → Setup in Proxmox** – the commands are
ready to copy there. Run them in the **shell of the Proxmox server**: in Proxmox click the node on the left (e.g.
`pve`) → **Shell**.

1. **Allow snippets** (once, **don't forget**): in Proxmox **Datacenter → Storage → local → Edit** → under
   **Content** additionally select **Snippets** → OK. Without this tick Proxmox ignores the snippet file – even if it
   is in the folder.
2. **Store the firstboot snippet** (section "1 · Firstboot snippet"): copy the whole grey box and paste it into the
   Proxmox shell. It is a small script that installs the agent on the first boot of every new VM.
3. **Create a cloud image template** (section "2 · Cloud image template"): choose node and system (e.g. Ubuntu 26.04
   LTS, 24.04, Debian 13, Rocky/Alma 9/10 or your own image URL), plus storage and bridge of this node. syschecker
   proposes a **free VMID** from 9000 – checked against all VMs in the cluster. Copy the five commands and run them in
   the shell of **this node**. This downloads the official cloud image and turns it into a template.
   **Important:** a VM installed normally from the ISO is **not** suitable as a template – it must be a *cloud
   image* (only that runs the snippet on first boot).
4. Click **"Test only"**. It must show: template with a green **cloud-init** and "firstboot snippet is present on all
   nodes".
5. Now **Deploy → New host (blueprint)** → way **Proxmox VM**, choose the new template, network simplest via **DHCP**,
   create a user with a password (so you can sign in on the console if needed) → save. After 2–5 minutes the VM
   appears under the servers.

> **Tip CPU type:** in the blueprint the CPU type defaults to `x86-64-v2-AES`. This way the VM uses the AES
> instructions of the processor – SSH and HTTPS are noticeably faster than with the old Proxmox default `kvm64`, and
> the VM can still be moved between Proxmox servers. `host` is a bit faster still, but then moving (live migration)
> to servers with a different CPU no longer works. syschecker does not change **existing VMs**: in Proxmox click the
> VM → **Hardware → Processors → Edit → Type** and restart the VM completely once. The VM page in syschecker warns if
> a VM still uses `kvm64`.

If a VM does not report after 10 minutes, the blueprint page shows help with troubleshooting commands and the button
**"Delete and recreate VM"**.

> **Careful when deleting:** "Delete VM", "Rebuild completely" and "Delete and recreate VM" remove the VM **including
> disk and snapshots** – everything you stored or set up on it is gone afterwards. For safety you have to type the
> name of the VM each time. If you still need the data, tick **"backup first"**: Proxmox then backs up the VM first
> (the backup is kept and can be restored in Proxmox). More details: [proxmox.md](proxmox.md).

### A9. What to try next

- **Machines → Servers** → click a host → **Updates**: install updates with a button; **Performance**: CPU, memory,
  disk and response time over time
- **Machines → Groups**: create a group (e.g. all hosts with nginx), then **Updates & Jobs → Rollouts in waves**
- **Security → Baseline security**: score of your machines
- If the baseline check shows "time synchronised: not met", the public time server is often blocked: **Show log**
  shows why; **Set NTP servers** enters your internal time server. For new machines enter it once in the **profile**
  (field "NTP servers", next to it the DNS servers)
- **Administration → Notifications**: enter e-mail or Slack and send a test
- **Overview → On call & alerts**: rotation and escalation for critical events ([oncall.md](oncall.md))
- **Overview → Reports & export**: patch report as PDF

### A10. Useful commands for the test installation

Run all of them in the folder `System-Checker` on the test VM (`cd System-Checker` first):

| What | Command |
|---|---|
| Show the syschecker log (quit with Ctrl + C) | `sudo docker compose -f deploy/docker-compose.test.yml logs -f` |
| Stop syschecker | `sudo docker compose -f deploy/docker-compose.test.yml down` |
| Start again | `sudo sh tools/test-install.sh` |
| Forgot the admin password | `sudo docker compose -f deploy/docker-compose.test.yml exec syschecker syschecker-server reset-password admin` |
| Update to the latest version | `git pull` (asks for user and token again), then `sudo sh tools/test-install.sh` |
| Delete everything (**all data gone**) | `sudo docker compose -f deploy/docker-compose.test.yml down -v` |

**Update automatically with syschecker itself** (tab *Git* of the test VM, see [../git.md](../git.md), German): bind
the repository as a Git project, start script `tools/test-install.sh`, tick **"run as root"**, time limit 1200 s (the
rebuild takes a few minutes). After that "Update" (or the automatic pull) rebuilds and restarts syschecker.

Remove an agent from a machine: `sudo systemctl disable --now syschecker-agent` and click **Delete** at the host in
syschecker.

---

## Part B – Production (with HTTPS)

In production syschecker runs encrypted (HTTPS) behind **Caddy**, a small web server. Please read
[security.md](security.md) first: what the agent may do, which ports are needed and where it communicates to.

**You need:**
- a Linux server (or VM) for syschecker, e.g. Ubuntu 24.04 – the script installs Docker by itself
- ideally a **name** for the server in DNS, e.g. `syschecker.example.lan` (the IP address works too)
- machines that reach this server via HTTPS (the server does **not** need to reach the machines)

### B0. The easy way: one command

Download as described in [A3](#a3-create-an-access-token-on-github) and [A4](#a4-download-syschecker), then:

```bash
cd System-Checker
sudo sh tools/install.sh
```

The script only asks for the server's **name** (press Enter to accept the suggestion) and does the rest:

1. installs Docker if it is missing,
2. creates `deploy/.env` with an admin password,
3. **certificate:** if `deploy/tls/` already contains one (`server.crt` + `server.key`, e.g. from your company CA,
   plus `ca.crt`), it uses it. Otherwise it creates a **small CA of its own** and issues the certificate with it –
   syschecker hands this CA to new machines automatically,
4. builds and starts syschecker and waits until it answers.

At the end the box shows address, user and password. With its own CA it also shows how to import the CA certificate in
the browser once (`https://<name>/ca.crt`) so that it does not warn. **Keep `deploy/tls/ca.key` safe** – the script
issues new certificates with it later.

Continue with [B3. Set up](#b3-set-up). **Update** later with the update button ([B6](#b6-update-syschecker)) or by
hand: `git pull && sudo sh tools/install.sh` – running it again is harmless, settings, password and data stay; its own
certificate is renewed when it expires soon.

Special cases: Let's Encrypt (public DNS name only) with `sudo SYSCHECKER_TLS=auto sh tools/install.sh`. Switching to a
certificate from your company CA later: put `server.crt`, `server.key`, `ca.crt` into `deploy/tls/`, delete
`deploy/tls/.syschecker-ca` and run the script again.

Steps B1 and B2 describe the same **by hand** – only needed if you want to configure everything yourself.

### B1. By hand: download and configure

```bash
git clone https://github.com/pilotofpackets/System-Checker.git    # user + token as in A3/A4
cd System-Checker
cp deploy/.env.example deploy/.env
nano deploy/.env
```

`nano` is a simple editor: move with the arrow keys, edit, **Ctrl + O** and Enter saves, **Ctrl + X** quits.

Adjust at least these lines:

```ini
SYSCHECKER_PUBLIC_URL=https://syschecker.example.lan   # address under which your machines reach the server
SYSCHECKER_DOMAIN=syschecker.example.lan
SYSCHECKER_TLS_MODE=files                       # certificate is in deploy/tls/ (see below)
SYSCHECKER_CA_FILE=/tls/ca.crt                  # root certificate of your internal CA (remove the hash at the start)
SYSCHECKER_ADMIN_PASSWORD=a-long-password       # only used on the very first start
SYSCHECKER_LANGUAGE=en                          # default language for users, channels and e-mails (optional)
```

Store the certificate – three files in `deploy/tls/`:

| File | Content |
|---|---|
| `server.crt` | certificate for `syschecker.example.lan` (with intermediate certificates if needed) |
| `server.key` | the matching private key |
| `ca.crt` | root certificate of your internal CA |

Other ways (Let's Encrypt, existing reverse proxy with certbot, Caddy's own CA) are described in
[../tls.md](../tls.md) (German).

### B2. Start

```bash
sudo docker compose -f deploy/docker-compose.yml build --pull
sudo docker compose -f deploy/docker-compose.yml up -d --remove-orphans
sudo docker compose -f deploy/docker-compose.yml ps                  # worker, web, ingest, caddy are running
sudo docker compose -f deploy/docker-compose.yml logs -f worker web ingest   # check, Ctrl + C quits
```

Three syschecker containers start from the same image: `web` (interface and API), `ingest` (only for agents and
installers) and `worker` (background tasks). Caddy runs in front. Why and how: [architecture.md](architecture.md). The
interface is reachable only from private networks (LAN, VPN). Narrow it further with `SYSCHECKER_ADMIN_NETS` in
`deploy/.env`.

Open `https://syschecker.example.lan` in the browser and sign in with `admin` and the password. Forgot the password:

```bash
sudo docker compose -f deploy/docker-compose.yml exec web syschecker-server reset-password admin
```

### B3. Set up

**Administration → Setup (step by step)** guides you through the rest and shows what is done. In short:

1. **Deploy → Profiles** → open the profile `ubuntu-24.04`, enter an SSH key, check language/time zone, save. More
   profiles (Debian, Rocky …) via **New profile**.
2. **Administration → Users & roles** → create colleagues (viewer / operator / admin) – or set up sign-in via
   LDAP/SSO ([../anmeldung.md](../anmeldung.md), German). Protect admin accounts with two-factor sign-in
   (*My account*).
3. **Administration → Notifications** → enter SMTP and/or Slack, Teams, Matrix, Telegram, ntfy, webhook; press the
   test button.
4. **Administration → Backup** → set up a copy at a second location.
5. Connect machines as in [A7](#a7-monitor-the-first-machine).

### B4. Install new machines automatically

**Recommended: "New host"** in the web interface. There you set name, network (VLAN, IP, mask, gateway, IPv6, DNS),
users and packages and choose the way (Proxmox, PXE, USB/ISO). → [../bauplan.md](../bauplan.md) (German)

| You have … | Then … | Guide |
|---|---|---|
| Proxmox VMs | store an API token under **Administration → Proxmox environments**, create template + snippet once, then "New host → Proxmox VM" | [proxmox.md](proxmox.md) |
| single physical computers | build a zero-touch USB stick | below |
| many physical computers in the LAN | PXE network boot | [../pxe.md](../pxe.md) |

**USB stick in 3 commands:**

```bash
sudo apt install -y xorriso                       # for Rocky/Alma/Fedora instead: dnf install lorax
./tools/build-autoinstall-iso.sh --iso ubuntu-24.04.3-live-server-amd64.iso \
    --server https://syschecker.example.lan --token <TOKEN> --profile ubuntu-24.04
sudo dd if=syschecker-ubuntu-24.04.iso of=/dev/sdX bs=4M status=progress oflag=sync
```

Plug in the stick and boot. **The disk is wiped without asking.** After the installation the computer switches off.
Remove the stick, switch it on again – then the computer appears in syschecker. For Debian use the *netinst* ISO and a
Debian profile, for Rocky the *DVD* or *boot* ISO with a Rocky profile; the script detects the type by itself.

### B5. Without Docker (advanced)

```bash
sudo apt install -y python3-venv git
sudo git clone https://github.com/pilotofpackets/System-Checker.git /opt/syschecker-src
sudo python3 -m venv /opt/syschecker
sudo /opt/syschecker/bin/pip install /opt/syschecker-src
sudo cp -r /opt/syschecker-src/agent /opt/syschecker/agent
sudo useradd -r -d /var/lib/syschecker syschecker
sudo mkdir -p /var/lib/syschecker /etc/syschecker && sudo chown syschecker /var/lib/syschecker
printf 'SYSCHECKER_PUBLIC_URL=https://syschecker.example.lan\nSYSCHECKER_ADMIN_PASSWORD=a-long-password\n' \
    | sudo tee /etc/syschecker/server.env
sudo cp /opt/syschecker-src/deploy/syschecker-server.service /etc/systemd/system/
sudo systemctl enable --now syschecker-server
```

HTTPS then via an existing reverse proxy or directly in the server (`SYSCHECKER_TLS_CERT`/`SYSCHECKER_TLS_KEY`), see
[../tls.md](../tls.md).

### B5b. PostgreSQL and a second server as standby (optional)

By default everything is kept in an SQLite file – enough for one server. If a second syschecker server should take
over when the first one fails, add PostgreSQL as the database (`SYSCHECKER_DATABASE_URL`). Setup, moving the existing
data (`syschecker-server migrate-db`), virtual IP and failure test: [standby.md](standby.md).

### B6. Update syschecker

syschecker is published as **releases** (Git tags `v0.14.0`, `v0.14.1` …, changes in
[../../CHANGELOG.md](../../CHANGELOG.md)).

**With the update button (recommended):** set up the updater once – *Administration → Update syschecker → Set up
updater* shows the command with address and token:

```bash
cd System-Checker
sudo sh tools/install-updater.sh --url https://syschecker.example.lan --token upd_…
```

It then runs as a systemd timer every minute (`systemctl status syschecker-updater.timer`), fetches the tags from the
repository (with the Git access of the installation) and reports new releases with their changelog. On the page then
**Update to 0.14.1**: the updater backs up the database, checks out the release, rebuilds and restarts and waits until
syschecker reports the new version. If that does not work within 5 minutes, it automatically goes back to the
previous version. Progress and result are shown on the page and as an event ("syschecker updated" or "update
failed"). It detects by itself whether syschecker runs with Docker Compose or as a systemd service (B5); otherwise
pass `--mode compose|systemd`. Log: `journalctl -u syschecker-updater`.

**Install signed releases only (recommended):** on the same page under *Signatures → Set up …*. syschecker shows the
command that creates the key; paste the public part, done. From then on the updater only installs tags with a valid
signature.

**By hand:**

```bash
cd System-Checker && git fetch --tags && git checkout v0.14.1
sudo docker compose -f deploy/docker-compose.yml pull --ignore-buildable
sudo docker compose -f deploy/docker-compose.yml build --pull
sudo docker compose -f deploy/docker-compose.yml up -d --remove-orphans
```

The database is migrated automatically on start. Then roll out new agent versions under **Deploy → Add machines →
Agent updates → Update all** (or in waves via **Updates & Jobs → Rollouts in waves**). The agent installs a new
version only with a valid signature. Agents older than 0.6.0 need the `install.sh` command once.
