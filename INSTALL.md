# Installation – Schritt für Schritt

Diese Anleitung bringt dich von null zu einer ersten überwachten Maschine. Details zu allen Funktionen stehen in der [README](README.md). Bitte vorher kurz [docs/sicherheit.md](docs/sicherheit.md) lesen: Was der Agent darf, welche Firewall-Ports nötig sind und wohin kommuniziert wird.

**Du brauchst:**
- einen Linux-Server (oder eine VM) für syschecker, z. B. Ubuntu 24.04 mit Docker
- Maschinen, die diesen Server per HTTP(S) erreichen (der Server muss die Maschinen **nicht** erreichen)

---

## 1. Server installieren

### Variante A: Docker (empfohlen)

```bash
git clone https://github.com/pilotofpackets/System-Checker.git
cd System-Checker
cp deploy/.env.example deploy/.env
nano deploy/.env
```

In `deploy/.env` mindestens anpassen:

```ini
SYSCHECKER_PUBLIC_URL=https://syschecker.firma.lan   # Adresse, unter der deine Maschinen den Server erreichen
SYSCHECKER_DOMAIN=syschecker.firma.lan
SYSCHECKER_TLS_MODE=files                       # Zertifikat aus eurer CA in deploy/tls/, siehe docs/tls.md
SYSCHECKER_CA_FILE=/tls/ca.crt                  # Root-Zertifikat eurer internen CA
SYSCHECKER_ADMIN_PASSWORD=ein-langes-passwort   # gilt nur beim allerersten Start
SYSCHECKER_SECURE_COOKIES=true
```

Starten:

```bash
docker compose -f deploy/docker-compose.yml up -d
docker compose -f deploy/docker-compose.yml logs -f syschecker   # Kontrolle, Strg+C beendet
```

**Nur zum Ausprobieren ohne HTTPS** (Testnetz): Caddy-Block in `deploy/docker-compose.yml` auskommentieren und in `deploy/.env` setzen – sonst antwortet der Server auf HTTP mit 403 „HTTPS erforderlich“:

```ini
SYSCHECKER_PUBLIC_URL=http://10.0.0.10:8000
SYSCHECKER_REQUIRE_HTTPS=false
SYSCHECKER_SECURE_COOKIES=false
```

`install.sh` trägt beim Agent dann automatisch `allow_http = true` ein. Für den Betrieb immer HTTPS.

**HTTPS mit eurer internen CA** (empfohlen): Serverzertifikat (`server.crt`, `server.key`) und Root-Zertifikat (`ca.crt`) nach `deploy/tls/` legen, `SYSCHECKER_PUBLIC_URL=https://…`, `SYSCHECKER_CA_FILE=/tls/ca.crt` und `SYSCHECKER_SECURE_COOKIES=true` setzen. Alles Weitere – auch Let's Encrypt oder ein vorhandener Reverse-Proxy mit certbot – in [docs/tls.md](docs/tls.md).

### Variante B: ohne Docker

```bash
sudo apt install -y python3-venv git
git clone https://github.com/pilotofpackets/System-Checker.git /opt/syschecker-src
sudo python3 -m venv /opt/syschecker
sudo /opt/syschecker/bin/pip install /opt/syschecker-src
sudo cp -r /opt/syschecker-src/agent /opt/syschecker/agent
sudo useradd -r -d /var/lib/syschecker syschecker
sudo mkdir -p /var/lib/syschecker /etc/syschecker && sudo chown syschecker /var/lib/syschecker
printf 'SYSCHECKER_PUBLIC_URL=https://syschecker.firma.lan\nSYSCHECKER_ADMIN_PASSWORD=ein-langes-passwort\n' \
    | sudo tee /etc/syschecker/server.env
sudo cp /opt/syschecker-src/deploy/syschecker-server.service /etc/systemd/system/
sudo systemctl enable --now syschecker-server
```

## 2. Erster Login

Browser öffnen: `http://<server>:8000` (bzw. `https://<SYSCHECKER_DOMAIN>`). Anmelden mit `admin` und dem Passwort aus Schritt 1.

Ohne gesetztes Passwort steht ein generiertes im Log (`docker compose … logs syschecker` bzw. `journalctl -u syschecker-server`). Passwort vergessen?

```bash
docker compose -f deploy/docker-compose.yml exec syschecker syschecker-server reset-password admin
```

Danach empfohlen:
1. **Profile** → Profil `ubuntu-24.04` öffnen, SSH-Key eintragen, Sprache/Zeitzone prüfen, speichern. Weitere Profile (Debian, Rocky …) über **Neues Profil**.
2. **Benutzer** → Kolleg:innen anlegen (Betrachter / Operator / Admin).
3. **Benachrichtigungen** → SMTP und/oder Slack-Webhook eintragen, Test-Button drücken.

## 3. Erste Maschine anbinden (bestehender Rechner)

Unter **Provisionierung** steht der fertige Befehl mit deinem Token. Auf der Maschine ausführen:

```bash
curl -fsSL 'https://syschecker.firma.lan/install.sh?token=<TOKEN>&profile=ubuntu-24.04' | sudo sh
```

Nach wenigen Sekunden erscheint die Maschine unter **Hosts**. Läuft dort Docker oder Podman, siehst du die Container automatisch unter **Container**.

Prüfen, falls nichts ankommt:

```bash
sudo systemctl status syschecker-agent
sudo journalctl -u syschecker-agent -n 50
sudo syschecker-agent collect | head -40     # zeigt, was der Agent sammeln würde
```

Häufigste Ursache: `SYSCHECKER_PUBLIC_URL` ist von der Maschine aus nicht erreichbar.

## 4. Neue Maschinen automatisch installieren

**Empfohlen: „Neuer Host“** in der Weboberfläche. Dort legst du Name, Netzwerk (VLAN, IP, Maske, Gateway, IPv6, DNS), Benutzer und Pakete fest und wählst den Weg (Proxmox, PXE, USB/ISO). → [docs/bauplan.md](docs/bauplan.md)

| Du hast … | Dann … | Anleitung |
|---|---|---|
| Proxmox-VMs | API-Token unter **Proxmox** hinterlegen, Template + Snippet einmalig anlegen, danach „Neuer Host → Proxmox-VM“ | [docs/proxmox.md](docs/proxmox.md) |
| einzelne physische Rechner | Zero-Touch-USB-Stick bauen | unten |
| viele physische Rechner im LAN | PXE-Netzwerkboot | [docs/pxe.md](docs/pxe.md) |

### USB-Stick in 3 Befehlen

```bash
sudo apt install -y xorriso                       # für Rocky/Alma/Fedora stattdessen: dnf install lorax
./tools/build-autoinstall-iso.sh --iso ubuntu-24.04.3-live-server-amd64.iso \
    --server https://syschecker.firma.lan --token <TOKEN> --profile ubuntu-24.04
sudo dd if=syschecker-ubuntu-24.04.iso of=/dev/sdX bs=4M status=progress oflag=sync
```

Stick einstecken und booten. **Die Festplatte wird ohne Rückfrage gelöscht.** Nach der Installation schaltet sich der Rechner aus. Dann den Stick abziehen und wieder einschalten. Danach erscheint der Rechner in syschecker.

Für Debian nimmst du das *netinst*-ISO und ein Profil mit Distribution „Debian“, für Rocky das *DVD*- oder *boot*-ISO mit einem Rocky-Profil. Das Skript erkennt den Typ selbst.

### Proxmox in Kurzform

**Mit API (empfohlen):** In syschecker unter **Proxmox** URL und API-Token eintragen, „Fingerprint übernehmen“, „Speichern & testen“. Die Seite zeigt das Firstboot-Snippet, das du einmalig auf den Proxmox-Node kopierst. Danach: **Neuer Host → Proxmox-VM**.

**Ohne API**, auf dem Proxmox-Host:

```bash
pvesm set local --content iso,vztmpl,backup,snippets       # einmalig
./tools/proxmox-create-template.sh --server https://syschecker.firma.lan --token <TOKEN> \
    --profile ubuntu-24.04 --vmid 9000
qm clone 9000 123 --name web01 --full && qm start 123
```

## 5. Im Alltag

- **Hosts**: Übersicht mit Updates, Sicherheitsupdates, Neustart, Abweichungen, Containern
- **Massenaktion** (Hosts-Seite unten): z. B. „Hosts mit Sicherheitsupdates → Updates installieren“
- **Pakete / Kernel / Container**: wo welche Version läuft
- **Abweichungen**: was nicht dem Profil entspricht (fehlende/verbotene Pakete, Pflicht-Container)
- **Jobs**: Ausgabe jeder Aktion
- **Zeitpläne**: z. B. Sicherheitsupdates jede Nacht, Neustarts nur sonntags im Wartungsfenster
- **Host → Soll-Zustand**: Netzwerk, Benutzer und Pakete gegen Profil + Bauplan; anwenden nur per Knopfdruck

## Update von syschecker

```bash
cd System-Checker && git pull
docker compose -f deploy/docker-compose.yml up -d --build
```

Die Datenbank wird beim Start automatisch migriert. Neue Agent-Versionen verteilst du danach unter **Provisionierung → Agent-Updates → Alle aktualisieren** (oder einzeln am Host). Der Agent installiert die neue Version nur mit gültiger Signatur. Agents älter als 0.6.0 kennen den Update-Schlüssel noch nicht und brauchen einmalig den `install.sh`-Befehl.
