# Netzwerkzugriffe: was Server und Agent brauchen

Grundsatz: **Agents bauen die Verbindung immer selbst auf** (Pull). Auf den überwachten Hosts muss kein Port eingehend geöffnet werden. Alles läuft über HTTPS; HTTP nur, wenn du für PXE ausdrücklich eine Provisionierungs-URL einrichtest.

```
                        ┌────────── eingehend 443 ──────────┐
 Admin-Browser ─────────┤                                   │
 Bestellportal (API) ───┤        syschecker-Server          ├──► Proxmox-API :8006
 Agents (Hosts) ────────┤   (Web, REST-API, Agent-API)      ├──► Mailserver :587/465/25
 VMs/Installer ─────────┘                                   ├──► hooks.slack.com :443
                        └──── ICMP-Ping zu den Hosts ───────┼──► osv-vulnerabilities.storage.googleapis.com :443
                                                            └──► DNS :53
```

## 1. syschecker-Server

### Eingehend

| Port | von | wofür | Pflicht? |
|---|---|---|---|
| **443/tcp** | Admins, Agents, Installer, neue VMs, Bestellportal | Weboberfläche und REST-API (Docker: nur aus `SYSCHECKER_ADMIN_NETS`, Standard private Netze), Agent-API, `install.sh`, Agent-Datei (überall) – [architektur.md](architektur.md) | **ja** |
| 80/tcp | LAN | nur Weiterleitung auf HTTPS (Caddy); aus dem Internet nur bei Let's Encrypt | nein |
| (443/tcp) | Prometheus | Metriken `/api/v1/metrics` mit API-Token ([monitoring.md](monitoring.md)) – derselbe Port | nein |
| (443/tcp) | iPhone/iPad mit der App (WLAN/VPN) | REST-API, Meldungs-Feed und Live-Stream (dauerhafte Verbindung im Firmen-WLAN), siehe [app.md](app.md) – derselbe Port, nur aus `SYSCHECKER_ADMIN_NETS` | nein |
| 8000/tcp | Installationsnetz | nur wenn `SYSCHECKER_PROVISIONING_URL` gesetzt ist: Boot-Dateien und Installer-Konfiguration für PXE per HTTP (Docker: Container `ingest`, nur Agent-/Installer-Pfade) | nur für PXE |

### Ausgehend

| Ziel | Port | wofür | abschaltbar |
|---|---|---|---|
| **Proxmox-API** jeder Umgebung (`https://pve…:8006`) | 8006/tcp | VMs erstellen; Inventar: Status jede Minute, alle 30 min die **Liste** vorhandener Snapshots/Backups; Snapshot vor Updates und Backup vor dem Neu-Aufsetzen (Sicherheitsnetz); Start/Stopp/Löschen | nur nötig mit Proxmox |
| **osv-vulnerabilities.storage.googleapis.com** | 443/tcp | Sicherheitsmeldungen der Distributionen, 1× täglich, nur Download (erster Abgleich einige tausend kleine Dateien, danach nur Änderungen) | Sicherheitslücken → Datenquelle → „täglich abgleichen“ aus, oder interner Spiegel (`https://…` / `file:///…`) |
| Backup-Ziel (optional) | 22 (SFTP) / 445 (SMB) / 443 (S3) | Kopie jedes Backups an einen zweiten Ort | nur wenn unter Backup eingerichtet |
| `formulae.brew.sh` | 443/tcp | Homebrew-Katalog: aktuelle Versionen der Mac-Programme (veraltete Programme), standardmäßig alle 2 h (einstellbar), nur Download, nur wenn es Macs gibt | *Veraltete Programme* → „Homebrew-Katalog täglich laden“ aus |
| `github.com`, `objects.githubusercontent.com` | 443/tcp | CIS-Prüfinhalt (Release von ComplianceAsCode, ~175 MB, SHA-512 geprüft) – nur wenn ein Admin „Prüfinhalt laden“ drückt, siehe [cis.md](cis.md) | Archiv hochladen oder eigenen Spiegel eintragen |
| `endoflife.date` | 443/tcp | Support-Ende der Betriebssysteme, 1× täglich, nur Download | Verwaltung → Grenzwerte → „täglich abgleichen“ aus (dann eingebaute Tabelle) |
| LDAP-/AD-Server (optional) | 636/tcp (ldaps) bzw. 389 mit StartTLS | Anmeldung mit Firmenkonto, siehe [anmeldung.md](anmeldung.md) | nur wenn LDAP eingeschaltet |
| Identity Provider (optional) | 443/tcp | SSO (OpenID Connect): Discovery, Token, Userinfo | nur wenn SSO eingeschaltet |
| Syslog / Splunk / SIEM (optional) | 514/udp, 514/tcp, 6514/tcp (TLS), 8088/tcp (Splunk HEC), 443/tcp | Weiterleitung von Audit-Log und Ereignissen, siehe [log-weiterleitung.md](log-weiterleitung.md) | nur wenn eingeschaltet |
| Mailserver | 587 (STARTTLS) / 465 / 25 | E-Mail-Benachrichtigungen, 2FA-Codes per E-Mail | nur wenn E-Mail eingerichtet |
| `hooks.slack.com` | 443/tcp | Slack-Benachrichtigungen | nur wenn Slack eingerichtet |
| `api.push.apple.com` (Entwicklungs-Builds: `api.sandbox.push.apple.com`) | 443/tcp (HTTP/2) | Apple Push an die syschecker-App – nur „N neue Meldungen“, keine Inhalte ([app.md](app.md)) | nur wenn unter Benachrichtigungen → Apple Push eingeschaltet |
| Domain Controller | 636/tcp (LDAPS) bzw. 389/tcp (StartTLS) | AD-Abgleich für Gefundene Geräte (nur lesend) | nur wenn eingerichtet |
| Kea Control Agent | wie eingetragen (meist 8000/tcp) | DHCP-Leases | nur wenn eingerichtet; je Instanz (Standort) |
| OPNsense | 443/tcp | DHCP-Leases über die API | nur wenn eingerichtet; je Firewall (Standort) |
| IPAM: NetBox oder Intranet-API | 443/tcp (bzw. Port der Adresse) | Netze und Adressen lesen (Standard alle 15 min), freie Adressen und Prüfung vor dem Erstellen einer VM, optional Adressen eintragen – siehe [ipam.md](ipam.md) | nur wenn unter *IPAM* eingeschaltet |
| Linux-Clients | 22/tcp | SSH-Push des Agents (nur auf Knopfdruck) | nur beim Aufnehmen |
| Teams-Workflow-URL (z. B. `*.logic.azure.com`, `*.environment.api.powerplatform.com`) | 443/tcp | Microsoft-Teams-Benachrichtigungen | nur wenn Teams eingerichtet |
| `api.telegram.org` (oder eigener Bot-API-Server) | 443/tcp | Telegram-Benachrichtigungen | nur wenn Telegram eingerichtet |
| Matrix-Homeserver, ntfy-Server, Webhook-Ziel | wie eingetragen (meist 443/tcp) | Matrix-, ntfy-, Webhook-Benachrichtigungen | nur wenn eingerichtet |
| `acme-v02.api.letsencrypt.org` | 443/tcp | **nur** bei Let's Encrypt über Caddy (`SYSCHECKER_TLS_MODE=auto`) – mit interner CA (empfohlen, [tls.md](tls.md)) **nicht nötig** | ja: interne CA |
| DNS-Server | 53 | Namensauflösung | – |
| **ICMP Echo** zu allen Hosts | – | Ping-Anzeige und Offline-Erkennung | Host ohne Ping wird nur am HTTPS-Lebenszeichen gemessen |

Nicht nötig: Verbindungen vom Server zu den Hosts per SSH oder auf irgendeinen Agent-Port – den gibt es nicht.

Proxy: Für osv.dev und die Benachrichtigungs-Kanäle (Slack, Teams, Matrix, Telegram, ntfy, Webhook) beachtet der Server `HTTPS_PROXY`/`NO_PROXY`. Proxmox wird immer **direkt** angesprochen (kein Proxy).

## 2. Überwachte Hosts (Agent)

| Richtung | Ziel | Port | wofür |
|---|---|---|---|
| ausgehend | **syschecker-Server** | **443/tcp** | Lebenszeichen/Jobs alle 10 s, Inventar alle 5 min, Agent-Updates. **Die einzige neue Verbindung.** |
| ausgehend | Paketquellen (archive/security.ubuntu.com, deb.debian.org, Rocky-/Alma-/SUSE-/Arch-Mirror oder eigener Mirror) | 80/443 | gab es schon vorher; der Agent löst `apt-get update` usw. aus |
| ausgehend | Container-Registries (registry-1.docker.io, ghcr.io, …) | 443 | nur mit Docker: der **Docker-Daemon** prüft alle 6 h auf neue Images (`image_check_interval = 0` schaltet ab) |
| ausgehend | Git-Server (z. B. `github.com`) | 22 (SSH) bzw. 443 | nur mit [Git-Projekten](git.md): `git fetch`/`pull`/`clone` als Besitzer des Repositorys |
| lokal | eigene TLS-Ports (443, 8443, 636, 993 …) | – | stündlich ein TLS-Handshake über die eigene Adresse, um das ausgelieferte Zertifikat zu lesen (nur Ports, an denen etwas lauscht; abschaltbar mit `cert_ports =`) |
| eingehend | syschecker-Server | ICMP Echo | optional, für Ping/Offline-Erkennung |
| eingehend | sonst | – | **nichts** |

Hinter einem Proxy: `sudo systemctl edit syschecker-agent` → `Environment=HTTPS_PROXY=http://proxy.lan:3128`.

## 3. Proxmox

| Wer | Ziel | Port | wofür |
|---|---|---|---|
| syschecker-Server | Proxmox-API | 8006/tcp | siehe oben (API-Token, Fingerprint gepinnt oder Cluster-CA) – im Cluster zu **jeder** hinterlegten Node-Adresse (Ausweich-Adressen) |
| syschecker-Server | Proxmox Backup Server (PBS) | 8007/tcp | nur wenn unter *Proxmox → Zustand* ein Backup Server angebunden ist: alle 5 Minuten lesend (Belegung, Prüf-Status, Aufträge), API-Token mit Rolle Audit, Fingerprint gepinnt |
| Proxmox-Nodes der Quell-Umgebung | Proxmox-Nodes der Ziel-Umgebung | 8006/tcp | nur für „VM in andere Umgebung verschieben“ (Proxmox-Remote-Migration, z. B. Test → Produktion); die Platten laufen über diese Verbindung |
| neue VM (cloud-init) | syschecker-Server | 443/tcp | Firstboot: `install.sh` mit Einmal-Token aus der SMBIOS-Seriennummer, danach Agent bzw. Grundinstallation |
| neue VM | Paketquellen (Internet oder eigener Spiegel) | 80/443 | **nicht nötig für den Agent**: `qemu-guest-agent` beim ersten Start (nach dem Agent, bricht nach 5 min ab) und später Pakete/Updates aus dem Bauplan bzw. Profil |
| neue Windows-VM | syschecker-Server | 443/tcp | Einrichtung beim ersten Start (`/api/v1/windows/setup` mit Bauplan-Token) |
| Windows-Agent | syschecker-Server | 443/tcp | Lebenszeichen alle 10 s, Report alle 5 min, Jobs (wie der Linux-Agent) |
| Windows-Agent | Windows Update / WSUS, winget/Chocolatey-Quellen | 443 | Updates und Programme (nur bei Jobs) |
| Windows-Agent | winget-Quelle (`cdn.winget.microsoft.com`) und Download-Server der Hersteller | 443 | veraltete Programme abfragen (standardmäßig alle 2 h, einstellbar) und aktualisieren (nur bei Jobs) |
| macOS-Agent | syschecker-Server | 443/tcp | Lebenszeichen alle 10 s, Report alle 5 min, Jobs – auch über VPN |
| macOS-Agent | Apple-Softwareupdate (`swscan.apple.com`, `swdist.apple.com`, `updates.cdn-apple.com` u. a.) | 443 | `softwareupdate -l` alle 6 h und Update-Jobs (wie macOS selbst) |
| neue Windows-VM | Domain Controller | 53, 88, 135, 389, 445, 464, 49152–65535 | Domänenbeitritt (nur mit Domäne) |
| neue Windows-VM | winget/Chocolatey-Quellen (cdn.winget.microsoft.com, Hersteller-Downloads, community.chocolatey.org) | 443 | Programme aus dem Bauplan |
| Proxmox-Host (einmalig) | cloud-images.ubuntu.com usw. | 443 | Cloud-Image für das Template |
| Proxmox-Nodes (optional) | externes Sicherungsziel | 443 (S3) / 22 (SFTP) / 21 + Passiv-Ports (FTP/FTPS) | Upload der VM-Sicherungen per Hook (VM-Sicherung → Ziel S3/SFTP/FTP); syschecker selbst braucht dorthin **keinen** Zugang |
| Proxmox-Nodes (einmalig, optional) | Debian-Paketquellen | 80/443 | `apt install rclone` für externe Sicherungsziele |

Proxmox selbst braucht **keine** Verbindung zu syschecker – das Snippet liegt lokal auf dem Node.

## 4. Fremde Maschinen ohne Agent

| Wer | Ziel | Port | wann |
|---|---|---|---|
| VM | syschecker-Server | 443/tcp | **nur beim ersten Start**: Skript laden und Ergebnis melden; das Token verfällt danach |
| syschecker-Server | Proxmox-API | 8006/tcp | Status und Aktionen, dauerhaft |

Danach gibt es keine Verbindung mehr zwischen Maschine und syschecker.

## 5. Zero-Touch per PXE/USB

| Wer | Ziel | Port | wofür |
|---|---|---|---|
| Installer | syschecker-Server | 443 (bzw. 8000) | Konfiguration (Autoinstall/Preseed/Kickstart), `late.sh`, Agent |
| Installer (Ubuntu PXE) | syschecker-Server | 8000 bzw. 443 | ISO (~3 GB) aus `/boot/` |
| Installer | Paketquellen | 80/443 | Pakete |
| PXE-Client | DHCP / Proxy-DHCP | 67/udp, 4011/udp | Netzwerkboot |
| PXE-Client | TFTP | 69/udp | iPXE-Binary |

Vorbereitungs-Tools (`prepare-netboot.sh`, `build-ipxe.sh`) laden einmalig von releases.ubuntu.com, deb.debian.org, dl.rockylinux.org, repo.almalinux.org, dl.fedoraproject.org und github.com.

## 6. Andere Systeme, die syschecker nutzen

| Wer | Ziel | Port | wofür |
|---|---|---|---|
| Bestellportal / Skripte | syschecker-Server | 443/tcp | REST-API mit persönlichem API-Token |
| Prometheus | syschecker-Server | 443/tcp | `/api/v1/metrics` |

## Firewall-Kurzfassung

**syschecker-Server:** eingehend 443 (+ 8000 nur für PXE); ausgehend 8006 zu den Proxmox-Nodes, 443 zu osv-vulnerabilities.storage.googleapis.com (+ hooks.slack.com, api.push.apple.com bei Apple Push), 587/465/25 zum Mailserver, 53 DNS, ICMP zu den Hosts.

**Jeder Host:** ausgehend 443 zum syschecker-Server (+ wie bisher zu den Paketquellen); eingehend nichts (ICMP vom Server optional).
