# Installation

English version: [docs/en/INSTALL.md](docs/en/INSTALL.md).

Diese Anleitung hat zwei Teile:

- **[Teil A – Ausprobieren auf einer Test-VM](#teil-a--ausprobieren-auf-einer-test-vm)**: Schritt für Schritt, ohne Vorkenntnisse. In etwa 15 Minuten läuft syschecker und überwacht die erste Maschine.
- **[Teil B – Echter Betrieb](#teil-b--echter-betrieb-mit-https)**: mit verschlüsselter Verbindung (HTTPS) – ebenfalls mit einem einzigen Befehl ([B0](#b0-der-einfache-weg-ein-befehl)).

---

## Kurz erklärt: Was ist was?

| Begriff | Bedeutung |
|---|---|
| **Server** | Das Programm syschecker mit der Weboberfläche. Es läuft auf **einer** Maschine (hier: deiner Test-VM) und sammelt alle Daten. |
| **Agent** | Ein kleines Programm auf **jeder Maschine, die überwacht werden soll**. Es meldet sich alle paar Sekunden beim Server, schickt Infos (Pakete, Updates, Festplatte …) und führt Aufträge aus (z. B. „Updates installieren“). |
| **Terminal / Konsole** | Das schwarze Fenster, in das man Befehle tippt. |
| **Befehl** | Eine Zeile in einem grauen Kasten in dieser Anleitung. Kopieren, im Terminal einfügen, **Enter** drücken. |
| **`sudo`** | „Als Administrator ausführen“. Fragt evtl. nach dem Passwort deines Benutzers auf der VM. Beim Tippen siehst du **keine** Zeichen – das ist normal. |

> **Einfügen im Terminal:** meist **Rechtsklick** oder **Strg + Umschalt + V** (nicht nur Strg + V). In der Proxmox-Konsole (noVNC) geht Einfügen oft nicht – dann besser per SSH arbeiten (siehe Schritt A2).

---

## Teil A – Ausprobieren auf einer Test-VM

### A1. Was du brauchst

- Eine **Test-VM** mit **Ubuntu 24.04** oder **Debian 12/13** (andere gehen meist auch)
  - mindestens 2 CPU-Kerne, 2 GB Arbeitsspeicher (besser 4 GB), 20 GB Festplatte
  - Internetzugang (zum Herunterladen)
  - ein Benutzer, der `sudo` darf (bei der Ubuntu-Installation automatisch der erste Benutzer)
- Deinen **PC** mit Browser im selben Netz
- Ein **GitHub-Konto** mit Zugriff auf das Projekt (das Projekt ist privat, siehe A3)

> **Wichtig:** Teil A läuft **ohne Verschlüsselung** (http statt https). Das ist nur für ein Testnetz gedacht, nicht für den echten Betrieb.

### A2. Auf der Test-VM anmelden und ihre IP-Adresse herausfinden

1. In Proxmox die VM anklicken → **Console** → mit Benutzer und Passwort anmelden.
2. Die IP-Adresse der VM anzeigen:

   ```bash
   hostname -I
   ```

   Die erste Zahl, z. B. `192.168.1.50`, ist die Adresse der VM. **Aufschreiben** – du brauchst sie gleich.

3. **Empfohlen:** Ab jetzt von deinem PC aus per SSH arbeiten – dort funktioniert Kopieren und Einfügen. Unter Windows: Startmenü → „**Terminal**“ oder „**PowerShell**“ öffnen, unter macOS/Linux: „Terminal“. Dann (Benutzer und Adresse anpassen):

   ```bash
   ssh deinbenutzer@192.168.1.50
   ```

   Beim ersten Mal kommt eine Frage `Are you sure you want to continue connecting?` → `yes` tippen, Enter, dann das Passwort.

   Klappt SSH nicht (Fehlermeldung *Connection refused*), fehlt der SSH-Dienst auf der VM. In der Proxmox-Konsole installieren mit `sudo apt install -y openssh-server` und es nochmal versuchen.

### A3. Zugangsschlüssel bei GitHub erstellen

Das Projekt liegt **privat** auf GitHub. Damit die VM es herunterladen darf, braucht sie einen Schlüssel (ein „Token“) – so etwas wie ein Passwort, das nur lesen darf.

1. Am PC im Browser auf **github.com** anmelden.
2. Oben rechts auf dein **Profilbild** → **Settings**.
3. Ganz unten links: **Developer settings** → **Personal access tokens** → **Fine-grained tokens** → **Generate new token**.
4. Ausfüllen:
   - **Token name:** `syschecker-test`
   - **Expiration:** z. B. 30 Tage
   - **Repository access:** *Only select repositories* → **System-Checker** auswählen
   - **Permissions** → **Repository permissions** → **Contents** → **Read-only**
5. Unten **Generate token** klicken.
6. Den angezeigten Schlüssel (beginnt mit `github_pat_…`) **kopieren** und kurz in einem Editor zwischenspeichern – GitHub zeigt ihn nur dieses eine Mal.

### A4. syschecker herunterladen

Auf der VM (im Terminal bzw. per SSH) nacheinander:

```bash
sudo apt update
sudo apt install -y git curl
```

```bash
git clone https://github.com/pilotofpackets/System-Checker.git
```

Jetzt fragt git zweimal nach:

- `Username:` → deinen **GitHub-Benutzernamen** eintippen, Enter
- `Password:` → **nicht** dein GitHub-Passwort, sondern den **Schlüssel aus A3** einfügen (Rechtsklick bzw. Strg + Umschalt + V), Enter. Du siehst beim Einfügen nichts – das ist normal.

Danach gibt es einen Ordner `System-Checker`.

> **Fehler `Authentication failed`?** Meist wurde der Schlüssel nicht richtig eingefügt oder bei „Repository access“ das Projekt nicht ausgewählt. Einfach den `git clone`-Befehl nochmal ausführen.

### A5. syschecker installieren und starten – ein einziger Befehl

```bash
cd System-Checker
sudo sh tools/test-install.sh
```

Das Skript erledigt alles von selbst:

1. installiert **Docker** (ein Programm, das syschecker in einer abgeschotteten Umgebung laufen lässt), falls es noch fehlt,
2. findet die Adresse der VM heraus und erzeugt ein **Admin-Passwort**,
3. baut syschecker und startet es.

Das dauert beim ersten Mal **3 bis 10 Minuten** (es wird einiges heruntergeladen). Am Ende steht ein Kasten wie dieser:

```
  ┌──────────────────────────────────────────────────────────────┐
     syschecker läuft!

     Im Browser öffnen:  http://192.168.1.50:8000
     Benutzer:           admin
     Passwort:           (wird hier angezeigt)
  └──────────────────────────────────────────────────────────────┘
```

**Passwort notieren.** Es steht außerdem in der Datei `deploy/.env.test` (anzeigen mit `sudo cat deploy/.env.test`).

### A6. Weboberfläche öffnen

Am **PC** im Browser die Adresse aus dem Kasten öffnen, z. B. `http://192.168.1.50:8000` (genau so, mit `http://` und `:8000` am Ende).

Anmelden mit Benutzer **admin** und dem Passwort. Fertig – du siehst das Dashboard, noch ohne Hosts.

> **Seite lädt nicht?** Prüfen, ob du die richtige Adresse und `:8000` verwendest. Läuft auf der VM eine Firewall (`sudo ufw status` zeigt „active“), Port freigeben: `sudo ufw allow 8000/tcp`.

### A7. Die erste Maschine überwachen

Am einfachsten überwachst du zuerst die **Test-VM selbst**. Danach gehen weitere VMs genauso.

1. In syschecker oben im Menü **Bereitstellen → Maschinen aufnehmen** öffnen.
2. Im Reiter **„Bestehende Maschine“** stehen fertige Befehle, je einer pro Profil. Sie sehen so aus: `curl -fsSL 'http://…/install.sh?token=…&profile=ubuntu-24.04' | sudo sh`. Den Befehl mit dem passenden Profil nehmen (für Ubuntu 24.04: die Zeile mit `profile=ubuntu-24.04`) und die **ganze Zeile kopieren**.
3. Auf der Maschine, die überwacht werden soll (z. B. die Test-VM), im Terminal **einfügen** und Enter drücken.
4. Nach etwa 10–30 Sekunden erscheint die Maschine in syschecker unter **Hosts → Alle Hosts**. Ein Klick darauf zeigt alles: Pakete, Updates, Festplatte, Dienste, Konten …

Weitere Maschinen: denselben Befehl dort ausführen. Die Maschinen müssen nur die Test-VM unter `http://<IP>:8000` erreichen können.

> **Maschine erscheint nicht?** Auf der Maschine prüfen:
> ```bash
> sudo systemctl status syschecker-agent        # sollte "active (running)" zeigen; mit q beenden
> sudo journalctl -u syschecker-agent -n 30     # die letzten Meldungen des Agents
> ```
> Häufigste Ursache: Die Maschine erreicht die Test-VM nicht (andere Netze, Firewall). Test auf der Maschine: `curl http://192.168.1.50:8000/healthz` muss `{"ok":true}` zurückgeben.

### A8. Proxmox anbinden (optional, aber spannend)

Dann siehst du alle VMs deines Test-Proxmox in syschecker – auch solche ohne Agent – und kannst Snapshots, Backups und neue VMs steuern.

**In Proxmox** (Weboberfläche, meist `https://<proxmox-ip>:8006`):

1. Links **Datacenter** anklicken → **Permissions** → **API Tokens** → **Add**.
2. **User:** `root@pam`, **Token ID:** `syschecker`, Haken bei **Privilege Separation** **entfernen** (für den Test am einfachsten) → **Add**.
3. Es erscheinen **Token ID** (z. B. `root@pam!syschecker`) und **Secret**. Beides kopieren – das Secret wird nur einmal angezeigt.

**In syschecker:**

1. Menü **Verwaltung → Proxmox-Umgebungen**.
2. Name (z. B. „Test“), **URL** `https://<proxmox-ip>:8006`, **Token-ID** und **Secret** eintragen.
3. **„Fingerprint übernehmen“** klicken (Proxmox hat ein selbst ausgestelltes Zertifikat; damit merkt sich syschecker genau dieses), dann **„Speichern & testen“**.
4. Nach etwa einer Minute stehen unter **Bereitstellen → Proxmox-VMs** alle VMs.

> **Wichtig, bevor du mit syschecker neue VMs anlegst:** Proxmox braucht vorher einmalig das **Firstboot-Snippet** und ein **Cloud-Image-Template** – siehe [A8b](#a8b-neue-vms-von-syschecker-anlegen-lassen-optional). Ohne Snippet startet die neue VM zwar, bekommt aber **keinen Agent**.

### A8b. Neue VMs von syschecker anlegen lassen (optional)

Damit eine neu angelegte VM **ihren Agent selbst installiert**, braucht Proxmox einmalig zwei Dinge. Fehlt eins davon, startet die VM zwar, meldet sich aber nie bei syschecker. Seit dieser Version prüft syschecker das vor dem Anlegen und sagt im Protokoll, was fehlt.

Alles in syschecker unter **Verwaltung → Proxmox-Umgebungen → Einrichtung in Proxmox** – dort stehen die Befehle fertig zum Kopieren. Ausführen in der **Shell des Proxmox-Servers**: in Proxmox links den Node (z. B. `pve`) anklicken → **Shell**.

1. **Snippets erlauben** (einmalig, **nicht vergessen**): in Proxmox **Datacenter → Storage → local → Edit** → bei **Content** zusätzlich **Snippets** auswählen → OK. Ohne diesen Haken ignoriert Proxmox die Snippet-Datei – auch wenn sie im Ordner liegt.
2. **Firstboot-Snippet ablegen** (Abschnitt „1 · Firstboot-Snippet“): den ganzen grauen Kasten kopieren und in der Proxmox-Shell einfügen. Das ist ein kleines Skript, das beim ersten Start jeder neuen VM den Agent installiert.
3. **Cloud-Image-Template anlegen** (Abschnitt „2 · Cloud-Image-Template“): Node und System wählen (z. B. Ubuntu 26.04 LTS, 24.04, Debian 13, Rocky/Alma 9/10 oder eine eigene Image-URL), dazu Storage und Bridge aus diesem Node. syschecker schlägt eine **freie VMID** ab 9000 vor – geprüft gegen alle VMs im Cluster. Die fünf Befehle mit „Kopieren“ übernehmen und in der Shell **dieses Nodes** ausführen. Das lädt das offizielle Cloud-Abbild herunter und macht daraus ein Template.
   **Wichtig:** Eine normal von der ISO installierte VM eignet sich **nicht** als Template – es muss ein *Cloud-Image* sein (nur das führt das Snippet beim ersten Start aus).
4. Auf **„Nur testen“** klicken. Es muss stehen: Template mit grünem **Cloud-Init** und „**Firstboot-Snippet** liegt auf allen Nodes“.
5. Jetzt **Bereitstellen → Neuer Host / Baupläne** → Weg **Proxmox-VM**, das neue Template wählen, Netzwerk am einfachsten **DHCP**, einen Benutzer mit Passwort anlegen (damit du dich zur Not in der Konsole anmelden kannst) → speichern. Nach 2–5 Minuten erscheint die VM unter **Hosts**.

> **Tipp CPU-Typ:** Im Bauplan steht der CPU-Typ standardmäßig auf `x86-64-v2-AES`. Damit nutzt die VM die AES-Befehle des Prozessors – SSH und HTTPS sind spürbar schneller als mit dem alten Proxmox-Standard `kvm64`, und die VM lässt sich weiter zwischen Proxmox-Servern verschieben. `host` ist noch etwas schneller, dann geht das Verschieben (Live-Migration) auf Server mit anderer CPU aber nicht mehr. Für **schon bestehende VMs** ändert syschecker nichts: in Proxmox die VM anklicken → **Hardware → Prozessoren → Bearbeiten → Typ** umstellen und die VM einmal komplett neu starten. Die VM-Seite in syschecker warnt, wenn eine VM noch `kvm64` nutzt.

Meldet sich eine VM nach 10 Minuten nicht, zeigt die Seite des Bauplans eine Hilfe mit Befehlen zur Fehlersuche und den Knopf **„VM löschen und neu erstellen“**.

> **Achtung beim Löschen:** „VM löschen“, „Komplett neu aufsetzen“ und „VM löschen und neu erstellen“ entfernen die VM **samt Festplatte und Snapshots** – alles, was du auf ihr gespeichert oder eingerichtet hast, ist danach weg. Zur Sicherheit musst du jeweils den Namen der VM eintippen. Brauchst du die Daten noch, setze den Haken **„vorher Backup“**: Dann sichert Proxmox die VM zuerst (das Backup bleibt erhalten und lässt sich in Proxmox wiederherstellen). Mehr Details: [docs/proxmox.md](docs/proxmox.md).

### A9. Was du als Nächstes ausprobieren kannst

- **Hosts → Alle Hosts** → Host anklicken → **Updates**: Updates per Knopf installieren
- **Hosts → Gruppen**: Gruppe anlegen (z. B. alle Hosts mit nginx), dann **Änderungen → Rollouts**: Updates in Wellen
- **Sicherheit → Grundschutz**: Punktzahl deiner Maschinen
- Steht im Grundcheck „Zeit synchronisiert: nicht erfüllt“, ist oft der öffentliche Zeitserver gesperrt: **Log anzeigen** zeigt, woran es liegt; mit **NTP-Server setzen** trägst du den internen Zeitserver ein. Für neue Maschinen trägst du ihn einmal im **Profil** ein (Feld „NTP-Server“, daneben auch DNS-Server)
- **Verwaltung → Benachrichtigungen**: E-Mail oder Slack eintragen und Test schicken
- **Berichte → Berichte & Export**: Patch-Bericht als PDF

### A10. Nützliche Befehle für die Test-Installation

Alle im Ordner `System-Checker` auf der Test-VM ausführen (vorher `cd System-Checker`):

| Was | Befehl |
|---|---|
| Protokoll von syschecker ansehen (Beenden mit Strg + C) | `sudo docker compose -f deploy/docker-compose.test.yml logs -f` |
| syschecker stoppen | `sudo docker compose -f deploy/docker-compose.test.yml down` |
| wieder starten | `sudo sh tools/test-install.sh` |
| Admin-Passwort vergessen | `sudo docker compose -f deploy/docker-compose.test.yml exec syschecker syschecker-server reset-password admin` |
| auf neueste Version aktualisieren | `git pull` (fragt wieder nach Benutzer und Schlüssel), dann `sudo sh tools/test-install.sh` |
| alles löschen (**alle Daten weg**) | `sudo docker compose -f deploy/docker-compose.test.yml down -v` |

**Automatisch aktualisieren mit syschecker selbst** (Reiter *Git* der Test-VM, siehe [docs/git.md](docs/git.md)): Das Repository als Git-Projekt binden, Startskript `tools/test-install.sh`, Haken **„als root ausführen“**, Zeitlimit 1200 s (der Neubau dauert einige Minuten). Danach baut „Aktualisieren“ (oder der automatische Pull) syschecker neu und startet es.

Ein Agent auf einer Maschine lässt sich so entfernen: `sudo systemctl disable --now syschecker-agent` und in syschecker beim Host auf **Löschen**.

---

## Teil B – Echter Betrieb (mit HTTPS)

Für den Betrieb läuft syschecker verschlüsselt (HTTPS) hinter **Caddy**, einem kleinen Webserver. Bitte vorher kurz [docs/sicherheit.md](docs/sicherheit.md) lesen: was der Agent darf, welche Ports nötig sind und wohin kommuniziert wird.

**Du brauchst:**
- einen Linux-Server (oder eine VM) für syschecker, z. B. Ubuntu 24.04 – Docker installiert das Skript selbst
- am besten einen **Namen** für den Server im DNS, z. B. `syschecker.firma.lan` (die IP-Adresse geht auch)
- Maschinen, die diesen Server per HTTPS erreichen (der Server muss die Maschinen **nicht** erreichen)

### B0. Der einfache Weg: ein Befehl

Herunterladen wie in [A3](#a3-zugangsschlüssel-bei-github-erstellen) und [A4](#a4-syschecker-herunterladen) beschrieben, dann:

```bash
cd System-Checker
sudo sh tools/install.sh
```

Das Skript fragt nur nach dem **Namen** des Servers (Vorschlag mit Enter übernehmen) und erledigt den Rest:

1. installiert Docker, falls es fehlt,
2. legt `deploy/.env` mit einem Admin-Passwort an,
3. **Zertifikat:** Liegt in `deploy/tls/` schon eines (`server.crt` + `server.key`, z. B. aus eurer Firmen-CA, dazu `ca.crt`), nimmt es dieses. Sonst legt es eine **eigene kleine CA** an und stellt damit das Zertifikat aus – neue Maschinen bekommen diese CA von syschecker automatisch mit,
4. baut und startet syschecker und wartet, bis es antwortet.

Am Ende stehen Adresse, Benutzer und Passwort im Kasten. Mit eigener CA steht dort auch, wie du deren Zertifikat einmal im Browser importierst (`https://<name>/ca.crt`), damit er nicht warnt. **`deploy/tls/ca.key` gut aufheben** – damit stellt das Skript später neue Zertifikate aus.

Weiter mit [B3. Einrichten](#b3-einrichten). **Aktualisieren** später mit dem Update-Knopf ([B6](#b6-syschecker-aktualisieren)) oder von Hand: `git pull && sudo sh tools/install.sh` – erneut ausführen ist harmlos, Einstellungen, Passwort und Daten bleiben; ein eigenes Zertifikat, das bald abläuft, wird dabei erneuert.

Sonderfälle: Let's Encrypt (nur mit öffentlichem DNS-Namen) mit `sudo SYSCHECKER_TLS=auto sh tools/install.sh`. Später auf ein Zertifikat der Firmen-CA wechseln: `server.crt`, `server.key`, `ca.crt` nach `deploy/tls/` legen, die Datei `deploy/tls/.syschecker-ca` löschen und das Skript erneut ausführen.

Die folgenden Schritte B1 und B2 beschreiben dasselbe **von Hand** – nur nötig, wenn du alles selbst einstellen willst.

### B1. Von Hand: herunterladen und einstellen

```bash
git clone https://github.com/pilotofpackets/System-Checker.git    # Benutzer + Schlüssel wie in A3/A4
cd System-Checker
cp deploy/.env.example deploy/.env
nano deploy/.env
```

`nano` ist ein einfacher Editor: mit den Pfeiltasten bewegen, ändern, **Strg + O** und Enter speichern, **Strg + X** beenden.

Mindestens diese Zeilen anpassen:

```ini
SYSCHECKER_PUBLIC_URL=https://syschecker.firma.lan   # Adresse, unter der eure Maschinen den Server erreichen
SYSCHECKER_DOMAIN=syschecker.firma.lan
SYSCHECKER_TLS_MODE=files                       # Zertifikat liegt in deploy/tls/ (siehe unten)
SYSCHECKER_CA_FILE=/tls/ca.crt                  # Root-Zertifikat eurer internen CA (Raute am Anfang entfernen)
SYSCHECKER_ADMIN_PASSWORD=ein-langes-passwort   # gilt nur beim allerersten Start
```

Zertifikat ablegen – drei Dateien nach `deploy/tls/`:

| Datei | Inhalt |
|---|---|
| `server.crt` | Zertifikat für `syschecker.firma.lan` (ggf. mit Zwischenzertifikaten) |
| `server.key` | der zugehörige private Schlüssel |
| `ca.crt` | Root-Zertifikat eurer internen CA |

Andere Wege (Let's Encrypt, vorhandener Reverse-Proxy mit certbot, Caddys eigene CA) stehen in [docs/tls.md](docs/tls.md).

### B2. Starten

```bash
sudo docker compose -f deploy/docker-compose.yml build --pull
sudo docker compose -f deploy/docker-compose.yml up -d --remove-orphans
sudo docker compose -f deploy/docker-compose.yml ps                  # worker, web, ingest, caddy laufen
sudo docker compose -f deploy/docker-compose.yml logs -f worker web ingest   # Kontrolle, Strg + C beendet
```

Es starten drei syschecker-Container aus demselben Image: `web` (Oberfläche und API), `ingest` (nur für Agents und Installer) und `worker` (Hintergrundaufgaben). Davor läuft Caddy. Warum und wie: [docs/architektur.md](docs/architektur.md). Die Oberfläche ist nur aus privaten Netzen (LAN, VPN) erreichbar. Enger fassen geht mit `SYSCHECKER_ADMIN_NETS` in `deploy/.env`.

Im Browser `https://syschecker.firma.lan` öffnen, mit `admin` und dem Passwort anmelden. Passwort vergessen:

```bash
sudo docker compose -f deploy/docker-compose.yml exec web syschecker-server reset-password admin
```

### B3. Einrichten

**Verwaltung → Einrichtung (Schritt für Schritt)** führt durch den Rest und zeigt, was schon erledigt ist (syschecker erkennt es selbst). Kurz:

1. **Profile** → Profil `ubuntu-24.04` öffnen, SSH-Key eintragen, Sprache/Zeitzone prüfen, speichern. Weitere Profile (Debian, Rocky …) über **Neues Profil**.
2. **Verwaltung → Benutzer & Rollen** → Kolleg:innen anlegen (Betrachter / Operator / Admin) – oder Anmeldung über LDAP/SSO einrichten ([docs/anmeldung.md](docs/anmeldung.md)).
3. **Verwaltung → Benachrichtigungen** → SMTP und/oder Slack eintragen, Test-Knopf drücken.
4. **Verwaltung → Backup** → Kopie an einen zweiten Ort einrichten.
5. Maschinen anbinden wie in [A7](#a7-die-erste-maschine-überwachen).

### B4. Neue Maschinen automatisch installieren

**Empfohlen: „Neuer Host“** in der Weboberfläche. Dort legst du Name, Netzwerk (VLAN, IP, Maske, Gateway, IPv6, DNS), Benutzer und Pakete fest und wählst den Weg (Proxmox, PXE, USB/ISO). → [docs/bauplan.md](docs/bauplan.md)

| Du hast … | Dann … | Anleitung |
|---|---|---|
| Proxmox-VMs | API-Token unter **Verwaltung → Proxmox-Umgebungen** hinterlegen, Template + Snippet einmalig anlegen, danach „Neuer Host → Proxmox-VM“ | [docs/proxmox.md](docs/proxmox.md) |
| einzelne physische Rechner | Zero-Touch-USB-Stick bauen | unten |
| viele physische Rechner im LAN | PXE-Netzwerkboot | [docs/pxe.md](docs/pxe.md) |

**USB-Stick in 3 Befehlen:**

```bash
sudo apt install -y xorriso                       # für Rocky/Alma/Fedora stattdessen: dnf install lorax
./tools/build-autoinstall-iso.sh --iso ubuntu-24.04.3-live-server-amd64.iso \
    --server https://syschecker.firma.lan --token <TOKEN> --profile ubuntu-24.04
sudo dd if=syschecker-ubuntu-24.04.iso of=/dev/sdX bs=4M status=progress oflag=sync
```

Stick einstecken und booten. **Die Festplatte wird ohne Rückfrage gelöscht.** Nach der Installation schaltet sich der Rechner aus. Stick abziehen, wieder einschalten – danach erscheint der Rechner in syschecker. Für Debian nimmst du das *netinst*-ISO und ein Debian-Profil, für Rocky das *DVD*- oder *boot*-ISO mit einem Rocky-Profil; das Skript erkennt den Typ selbst.

### B5. Ohne Docker (für Fortgeschrittene)

```bash
sudo apt install -y python3-venv git
sudo git clone https://github.com/pilotofpackets/System-Checker.git /opt/syschecker-src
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

HTTPS dann über einen vorhandenen Reverse-Proxy oder direkt im Server (`SYSCHECKER_TLS_CERT`/`SYSCHECKER_TLS_KEY`), siehe [docs/tls.md](docs/tls.md).

### B5b. PostgreSQL und zweiter Server als Standby (optional)

Standardmäßig liegt alles in einer SQLite-Datei – das reicht für einen Server. Soll ein zweiter syschecker-Server übernehmen können, wenn der erste ausfällt, kommt PostgreSQL als Datenbank dazu (`SYSCHECKER_DATABASE_URL`). Einrichtung, Umzug der bestehenden Daten (`syschecker-server migrate-db`), virtuelle IP und Ausfalltest: [docs/standby.md](docs/standby.md).

### B6. syschecker aktualisieren

syschecker erscheint in **Releases** (Git-Tags `v0.14.0`, `v0.14.1` …, Änderungen in [CHANGELOG.md](CHANGELOG.md)).

**Mit dem Update-Knopf (empfohlen):** Einmal den Updater einrichten – *Verwaltung → syschecker aktualisieren →
Updater einrichten* zeigt den Befehl mit Adresse und Token:

```bash
cd System-Checker
sudo sh tools/install-updater.sh --url https://syschecker.firma.lan --token upd_…
```

Er läuft danach als systemd-Timer jede Minute (`systemctl status syschecker-updater.timer`), holt die Tags aus dem
Repository (mit dem Git-Zugang der Installation) und meldet neue Releases samt Changelog. Auf der Seite dann
**Auf 0.14.1 aktualisieren**: Der Updater sichert die Datenbank, checkt das Release aus, baut und startet neu und
wartet, bis syschecker die neue Version meldet. Klappt das nicht innerhalb von 5 Minuten, geht er automatisch auf die
vorige Version zurück. Ablauf und Ergebnis stehen auf der Seite und als Meldung („syschecker aktualisiert“ bzw.
„Update fehlgeschlagen“). Er erkennt selbst, ob syschecker mit Docker Compose oder als systemd-Dienst läuft
(B5); sonst `--mode compose|systemd` angeben. Protokoll: `journalctl -u syschecker-updater`.

**Nur signierte Releases installieren (empfohlen):** auf derselben Seite unter *Signaturen → Einrichten …*. syschecker zeigt den Befehl zum Anlegen des Schlüssels; den öffentlichen Teil einfügen, fertig. Der Updater installiert danach nur noch Tags mit gültiger Signatur ([docs/releases.md](docs/releases.md)).

**Von Hand:**

```bash
cd System-Checker && git fetch --tags && git checkout v0.14.1
sudo docker compose -f deploy/docker-compose.yml pull --ignore-buildable
sudo docker compose -f deploy/docker-compose.yml build --pull
sudo docker compose -f deploy/docker-compose.yml up -d --remove-orphans
```

Die Datenbank wird beim Start automatisch angepasst. Neue Agent-Versionen verteilst du danach unter **Bereitstellen → Maschinen aufnehmen → Agent-Updates → Alle aktualisieren** (oder in Wellen über **Änderungen → Rollouts**). Der Agent installiert eine neue Version nur mit gültiger Signatur. Agents älter als 0.6.0 brauchen einmalig den `install.sh`-Befehl.
