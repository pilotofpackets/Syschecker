# Windows-VMs auf Proxmox

syschecker legt Windows-VMs (Windows 11 Pro, Windows Server 2022/2025) aus einem Proxmox-Template an und richtet sie beim ersten Start ein:

- Name, IP-Adresse und DNS aus dem Bauplan,
- Domänenbeitritt (mit eigenem Beitrittskonto, Ziel-OU),
- lokale Administratoren (Domänenkonten oder -gruppen),
- Remotedesktop (mit NLA),
- Windows LAPS,
- Programme per winget oder Chocolatey.

Mit dem **syschecker-Windows-Agent** (eigene VMs, Auswahl „mit Agent“ im Bauplan, oder nachträglich auf bestehenden Windows-Rechnern) meldet Windows außerdem:
- installierte Programme,
- ausstehende Windows-Updates,
- Netzwerkkarten mit Einstellungen,
- Dienste, Konten und Laufwerke,
- Defender, Firewall und Domäne.

Updates, Neustarts und Programm-Installationen laufen dann als Jobs. **Fremde VMs** (Bauplan „ohne Agent“) bekommen keinen Agent – dort gibt es nur Ping, Proxmox und die Leseinfos des QEMU-Guest-Agents.

Überwacht wird zusätzlich per Ping. Snapshots, Backups und Sicherungspläne laufen über Proxmox – wie bei allen VMs.

> **Pro-Version nötig:** Windows 11 **Home** kann keiner Domäne beitreten. Nimm Windows 11 **Pro** (oder Enterprise/Education).

## So funktioniert es

| Wo | Was | Wann |
|---|---|---|
| **Template** (einmalig, Skript `prepare-template.ps1`) | Store-Apps entfernen, schnelle erste Anmeldung, Energie, Ping und RDP frei, cloudbase-init und syschecker-Bootstrap, Antwortdatei (Deutsch), Bereinigung, sysprep | vor dem Umwandeln in ein Template |
| **Antwortdatei** (`unattend.xml`, für alle VMs gleich) | Sprache Deutsch, OOBE ohne Rückfragen, Ping, RDP, QEMU-Guest-Agent, Administrator-Passwort | sysprep beim ersten Start |
| **Je VM** (aus dem Bauplan) | Name, Netzwerk (cloudbase-init), dann Domäne, lokale Admins, RDP, LAPS, Programme (syschecker-Bootstrap) | erster Start, nach dem Domänenbeitritt ein Neustart |

**Ablauf beim ersten Start der VM:**

1. Proxmox schreibt das **Einmal-Token** des Bauplans in die SMBIOS-Seriennummer der VM.
2. cloudbase-init setzt Name, Netzwerk und Plattengröße.
3. Danach ruft cloudbase-init das **syschecker-Bootstrap** auf.
4. Das Bootstrap liest das Token und holt per HTTPS die Einrichtung **dieser** VM:
   ```
   POST /api/v1/windows/setup
   ```
5. Jeder Schritt landet im Protokoll des Bauplans.

Das Passwort des Beitrittskontos liegt nur in syschecker. Es geht einmalig verschlüsselt an die VM. Nach der Einrichtung ist das Token verbraucht.

## 1. Voreinstellungen in syschecker

### Verwaltung → Windows → Domäne & neue VMs

- **Domäne** – z. B. `firma.local`.
- **Beitrittskonto** – z. B. `FIRMA\svc-domjoin`.
- **Passwort des Beitrittskontos.**
- **Standard-OU** – z. B. `OU=Server,DC=firma,DC=local`.
- **Lokale Administratoren** – Voreinstellung, im Bauplan änderbar.
- **RDP** und **LAPS** an oder aus.
- **Zeitzone.**
- **Lokales Admin-Konto für Windows 11.**

### Beitrittskonto anlegen

Nimm **kein** Domänen-Admin-Konto. Lege ein eigenes Konto an, das nur Computer in der Ziel-OU anlegen darf:

1. Ein normales Benutzerkonto anlegen, z. B. `svc-domjoin` mit einem langen Passwort.
2. In *Active Directory-Benutzer und -Computer* einen Rechtsklick auf die Ziel-OU → **Objektverwaltung zuweisen**.
3. Das Konto wählen.
4. Eine benutzerdefinierte Aufgabe wählen: „Folgenden Objekten in diesem Ordner“ → **Computer-Objekte** → **Erstellen** und **Löschen**.
5. Berechtigungen: **Alle Eigenschaften lesen/schreiben** und **Kennwort zurücksetzen**.

### Windows LAPS vorbereiten

Windows LAPS ist ab dem Update von April 2023 in Windows 11 und Server 2022 eingebaut. Ohne LAPS haben alle Klone dasselbe lokale Administrator-Passwort.

Einmalig auf einem Domain Controller (PowerShell als Domänen-Admin):

```powershell
Update-LapsADSchema
Set-LapsADComputerSelfPermission -Identity "OU=Server,DC=firma,DC=local"
```

syschecker setzt die LAPS-Richtlinie lokal:
- Sicherung in AD,
- 20 Zeichen,
- alle 30 Tage neu.

Eine LAPS-GPO hat Vorrang. Passwort lesen:

```powershell
Get-LapsADPassword -Identity WIN-APP01 -AsPlainText
```

### Programmkatalog

Unter **Bereitstellen → Paketkatalog → Windows-Programme** legst du die Programme an, die Baupläne wählen dürfen:

| Quelle | Wofür | Paket-ID finden | Beispiel |
|---|---|---|---|
| **winget** | Windows 11 | `winget search firefox` | `Mozilla.Firefox` |
| **Chocolatey** | Windows Server 2022 – winget gibt es dort nicht offiziell; Server 2025 hat winget | [community.chocolatey.org](https://community.chocolatey.org/packages) | `firefox` |

Bequemer: **In Paketquellen suchen** im Paketkatalog, dann einen Windows-Host wählen. Der Agent (ab **0.14.4-win**) führt
dafür nur lesend `winget search` aus (Job `pkg_search`, unter *Jobs* zu sehen); die gefundenen winget-IDs übernimmt man mit
Anzeigename und Kategorie in den Programmkatalog. Für Chocolatey gibt es keine Suche – die ID von der Webseite eintragen.

## 2. Template vorbereiten (einmal je Edition)

1. **Windows-VM in Proxmox installieren** (von der ISO):
   - Betriebssystem-Typ **Microsoft Windows** (11/2022/2025), Maschine `q35`.
   - BIOS **OVMF (UEFI)** mit EFI-Disk. Für Windows 11 zusätzlich **TPM 2.0**.
   - Festplatte und Netzwerk als **VirtIO**. Die ISO [virtio-win](https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/stable-virtio/) als zweites CD-Laufwerk einhängen und bei der Installation den Treiber `vioscsi` laden.
   - **CPU-Typ** `x86-64-v2-AES` (oder `host`, siehe [proxmox.md](proxmox.md#cpu-typ)).
   - In den VM-Optionen **QEMU Guest Agent** einschalten.
   - Unter **Hardware → Hinzufügen → CloudInit-Laufwerk** ein Cloud-Init-Laufwerk hinzufügen.
2. **In Windows** (als Administrator):
   - Alle **Updates** installieren. Danach den Store für Updates pausieren oder das Netz trennen – Store-Updates während sysprep sind der häufigste Grund für Fehler.
   - Von der virtio-win-ISO **`virtio-win-guest-tools.exe`** ausführen. Das installiert die Treiber und den QEMU-Guest-Agent.
   - **[cloudbase-init](https://cloudbase.it/cloudbase-init/)** installieren (Continuous-Build, 64 Bit):
     - Benutzername egal;
     - „Run Cloudbase-Init service as LocalSystem“ **an**;
     - am Ende **kein** sysprep und **nicht** herunterfahren.
   - Programme, die **alle** VMs haben sollen, jetzt installieren – z. B. Office oder ein PDF-Programm.
     - Nicht ins Template gehören Programme mit einer eindeutigen Geräte-ID wie Virenschutz- oder Monitoring-Agenten. Die kommen über den Katalog in den Bauplan.
3. **Vorbereitungsskript laden** – unter *Verwaltung → Windows → Template vorbereiten*:
   - `prepare-template-win11.ps1` oder `prepare-template-server.ps1`;
   - das Skript enthält die Adresse des syschecker-Servers und, falls genutzt, dessen interne CA;
   - es auf die Template-VM kopieren und in einer **Administrator-PowerShell** ausführen:
   ```powershell
   powershell.exe -ExecutionPolicy Bypass -File .\prepare-template-server.ps1
   # optional: -ProductKey XXXXX-XXXXX-XXXXX-XXXXX-XXXXX   (z. B. KMS-Client-Schlüssel)
   # optional: -NoSysprep                                     (sysprep später selbst starten)
   ```
4. **Das Skript fragt das Passwort für das lokale Administrator-Konto ab.** Bei Windows 11 gilt es auch für das lokale Konto `lokaladmin`.
   - Mit Domäne und LAPS ersetzt LAPS dieses Passwort nach dem Beitritt durch eines je VM.
   - Danach arbeitet das Skript diese Schritte ab:
   - **Store-Apps entfernen** (für alle Benutzer und neue Profile): Xbox, Bing, Solitaire, Clipchamp, Teams (privat), Outlook (neu), Copilot, Feedback-Hub, Office-Hub, Your Phone, Kurzanleitung …
     - Die Liste steht oben im Skript (`$RemoveApps`) und ist anpassbar.
     - Es bleiben: App Installer (winget), Store, Rechner, Editor, Fotos, Paint, Snipping Tool, Terminal und die Windows-Sicherheit.
   - **Erste Anmeldung beschleunigen**: keine Begrüßungsanimation, keine Werbe- und Vorschlags-Apps (Content Delivery), kein OneDrive-Setup im Standardprofil, Datenschutz-Seite und Edge-Ersteinrichtung aus, Copilot und Teams-Chat-Symbol aus. Server: der Server-Manager öffnet sich nicht bei jeder Anmeldung.
   - **Energie**: Höchstleistung, kein Ruhezustand, kein Standby.
   - **Firewall und Agent**: Ping (ICMPv4/v6) und **Remotedesktop mit NLA** frei (sprachunabhängig); QEMU-Guest-Agent startet automatisch.
   - **CA**: die interne CA von syschecker als vertrauenswürdig eintragen (falls `SYSCHECKER_CA_FILE` genutzt wird).
   - **cloudbase-init einrichten**:
     - Plugins: Hostname, Netzwerk, MTU, Partition vergrößern, LocalScripts – **kein** zusätzliches Konto „Admin“;
     - das **syschecker-Bootstrap** liegt in `LocalScripts\syschecker.ps1`.
   - **Antwortdatei schreiben** (`C:\ProgramData\syschecker\unattend.xml`):
     - Deutsch, Zeitzone, OOBE ohne Rückfragen, Ping, RDP;
     - `SetupComplete.cmd` löscht sie nach der Einrichtung wieder (sie enthält das Passwort).
   - **Bereinigen**: `DISM /StartComponentCleanup /ResetBase` und Temp-Dateien löschen. Das macht jeden Klon kleiner.
   - **sysprep starten** (nach Rückfrage):
     ```
     sysprep /generalize /oobe /shutdown /unattend:…
     ```
5. Die VM fährt herunter. In Proxmox: **Rechtsklick → In Vorlage umwandeln**. **Nicht mehr starten** – sonst ist sysprep verbraucht.

**sysprep schlägt fehl?** In `C:\Windows\System32\Sysprep\Panther\setupact.log` steht meist ein Paket, das „für einen Benutzer installiert, aber nicht bereitgestellt“ ist. Dieses mit `Get-AppxPackage -AllUsers *Name* | Remove-AppxPackage -AllUsers` entfernen und sysprep erneut starten.

## 3. VMs anlegen

**Bereitstellen → Neuer Host (Bauplan)** → Weg **Proxmox-VM** → **Betriebssystem: Windows** → Windows-Template wählen. Im Abschnitt **Windows**:

- **Edition** – Windows 11 Pro oder Windows Server.
- **Domäne beitreten** – nur auswählbar, wenn die Domäne unter *Verwaltung → Windows* hinterlegt ist. Die OU ist optional, Standard ist die OU aus den Einstellungen.
- **Remotedesktop** an oder aus.
- **Lokale Administratoren** – Domänenkonten oder -gruppen, eins pro Zeile, z. B. `FIRMA\admin1`.
- **Programme** aus dem Windows-Programmkatalog.

Der Computername darf höchstens **15 Zeichen** haben (NetBIOS). Netzwerk wie bei Linux: DHCP oder statisch. Benutzer, Linux-Pakete, NTP und root gibt es bei Windows nicht.

Fortschritt und Fehler stehen im **Protokoll des Bauplans**, z. B. „Windows Domäne: … beigetreten – Neustart“ oder „Programme: Firefox … installiert“.

Auf der VM selbst stehen sie unter `C:\ProgramData\syschecker\setup.log`. Das Log von cloudbase-init liegt unter `C:\Program Files\Cloudbase Solutions\Cloudbase-Init\log\`.

**Benutzerprofile:** Ein Profil entsteht bei der ersten Anmeldung eines Benutzers. Vorab anlegen lässt es sich nicht sauber. Mit dem vorbereiteten Template dauert die erste Anmeldung aber nur noch Sekunden statt Minuten.

## 4. syschecker-Windows-Agent

Der Agent ist **kein Dienst**, sondern ein PowerShell-Skript (`C:\Program Files\syschecker\syschecker-agent.ps1`). Es läuft als geplante Aufgabe **„syschecker-agent“** unter SYSTEM: beim Systemstart und als Wächter alle 5 Minuten (läuft er schon, startet keine zweite Instanz). Er fragt den Server per HTTPS ab, alle 10 Sekunden als Lebenszeichen und alle 5 Minuten mit einem Report – **kein offener Port** in der VM.

- **Installation:**
  - VMs aus einem Bauplan „mit Agent“ bekommen ihn automatisch (letzter Schritt der Einrichtung, mit dem Bauplan-Token).
  - Bestehende Windows-Rechner (Windows 10/11, Server 2016–2025) in einer Administrator-PowerShell aufnehmen:
    ```powershell
    Invoke-WebRequest https://<syschecker>/windows/install-agent.ps1 -OutFile $env:TEMP\install-agent.ps1 -UseBasicParsing
    powershell.exe -ExecutionPolicy Bypass -File $env:TEMP\install-agent.ps1 -Token <Registrierungs-Token>
    ```
    Nutzt syschecker eine interne CA, muss sie vorher vertrauenswürdig sein (per GPO oder `certutil -addstore Root ca.crt`). Danach trägt das Skript sie selbst ein.
- **Aktualisieren (signiert, wie beim Linux-Agent):** Auf der Host-Seite „Agent aktualisieren“, für alle auf einmal *Bereitstellen → Maschinen aufnehmen → Agent-Updates → Alle aktualisieren* (oder in Wellen, per Zeitplan oder `POST /api/v1/jobs/bulk` mit `{"type": "agent_update", "target": "agent_outdated"}`). Der Agent lädt `syschecker-agent.ps1` samt Signatur, prüft die **Ed25519-Signatur** gegen den Schlüssel, den er bei der Installation bekommen hat (in PowerShell, ohne Zusatzmodule), installiert **nie eine ältere Version**, prüft die neue Datei auf Syntaxfehler, behält die vorige als `.bak` und startet sich neu. Mit Offline-Schlüssel (`SYSCHECKER_AGENT_PUBKEY`) auch die Windows-Datei signieren: `syschecker-server sign-agent <schlüssel> agent/syschecker-agent.ps1`.
  Agents, die vor dieser Funktion installiert wurden, kennen den Schlüssel noch nicht: einmal `install-agent.ps1` **ohne** `-Token` ausführen (die Registrierung bleibt), danach geht es per Knopf.
- **Entfernen:** `install-agent.ps1 -Uninstall`, danach den Host in syschecker löschen.
- **Gemeldet** (Host-Seite mit eigenen Reitern für Windows):
  - Programme (Registry „Programme und Features“, 64 und 32 Bit; mit Größe laut Installer ab 0.14.3-win);
  - ausstehende Windows-Updates mit Sicherheits-Kennzeichnung, Schweregrad und CVE-Nummern (Windows-Update-Abfrage höchstens alle 6 Stunden);
  - Neustart nötig;
  - Netzwerkkarten mit Adressen, DHCP/statisch, MTU, Gateway, DNS; lauschende Ports (TCP/UDP) mit Prozess, Pfad und Dienst; eingeschaltete Eingangsregeln der Firewall (ab 0.12.0-win);
  - Dienste (Fehler: automatisch gestartet, aber mit Fehler beendet);
  - lokale Konten und Mitglieder der Administratoren;
  - Laufwerke;
  - Defender (Echtzeitschutz, Signatur-Alter), Firewall-Profile mit Standard-Richtlinie eingehend, RDP/NLA, SMBv1, UAC, Secure Boot, LAPS-Richtlinie, BitLocker, Domäne, letzter Hotfix.
- **Jobs** (nur diese, alles andere lehnt der Agent ab):

  | Job | Wirkung |
  |---|---|
  | Inventar melden | sofort einen Report senden |
  | Windows-Updates installieren | alle oder nur Sicherheitsupdates, per Windows-Update-API; Neustart danach als eigener Job |
  | Neustart | mit Verzögerung in Minuten |
  | Funktionsprüfung | Dienste laufen, Ports offen, URLs antworten (nach Updates, für Rollouts) |
  | Automatische OS-Updates ein/aus | Windows-Update-Richtlinie „automatisch installieren“ bzw. „nur melden“ |
  | Agent aktualisieren | signiertes Selbstupdate (siehe oben) |
  | Windows-Programme installieren | aus dem Windows-Programmkatalog (winget/Chocolatey) |
  | Log abrufen (Diagnose) | nur lesend, fest vorgegebene Befehle (siehe „Sicherheit und Diagnose“) |
  | Windows härten | genau eine der Härtungen aus dem Grundschutz (siehe unten), nur als Fix-Entwurf mit „Ausführen“ |

  Jeder Job läuft in einem eigenen PowerShell-Prozess, damit das Lebenszeichen weiterläuft. Wartungsfenster und Update-Sperren gelten wie bei Linux.
- **Ablage:**
  - Zugangsdaten liegen in `C:\ProgramData\syschecker\agent.json`. Das Token ist mit DPAPI (LocalMachine) verschlüsselt, das Verzeichnis nur für SYSTEM und Administratoren lesbar.
  - Das Protokoll steht in `C:\ProgramData\syschecker\agent.log`.
- **Nicht für Windows:** Profile/Soll-Zustand (Pakete, Dienste, Konten nach Profil), Konfigdatei-Überwachung und Cron sind Linux-spezifisch.

### Sicherheit und Diagnose (wie bei Linux)

Neue Felder (Ports, SMBv1, UAC, Secure Boot, CVEs) meldet der Agent ab **0.10.0-win** – ältere Agents per „Agent aktualisieren“ hochziehen; bis dahin stehen die betroffenen Prüfungen auf „nicht anwendbar“.

- **Grundschutz** (Reiter „Sicherheit“, Punktzahl 0–100 wie bei Linux, auch in *Sicherheit → Grundschutz* und per `GET /api/v1/hosts/{id}/baseline`):

  | Prüfung | erfüllt, wenn … | Fix-Knopf |
  |---|---|---|
  | Firewall aktiv | Windows-Firewall in allen Profilen an, eingehend standardmäßig blockiert | Firewall in allen Profilen einschalten (vorhandene Regeln bleiben; ist Remotedesktop an, wird dessen Regelgruppe freigegeben) |
  | Virenschutz mit Echtzeitschutz | Defender an, Echtzeitschutz an, Signaturen höchstens 3 Tage alt („nicht anwendbar“ bei anderem Virenschutz) | Echtzeitschutz an, Signaturen aktualisieren |
  | SMBv1 aus | SMBv1-Server abgeschaltet | SMBv1 abschalten |
  | Remotedesktop nur mit NLA | RDP aus oder nur mit Netzwerkebenen-Authentifizierung | NLA einschalten |
  | Benutzerkontensteuerung an | UAC (`EnableLUA`) an | UAC einschalten (wirkt nach Neustart) |
  | Gastkonto deaktiviert | Konto mit RID 501 aus | Gastkonto deaktivieren |
  | Eingebauter Administrator aus oder LAPS | Konto mit RID 500 deaktiviert oder Passwort von LAPS verwaltet | – |
  | Automatische Sicherheitsupdates | Windows installiert selbst **oder** ein aktiver Zeitplan „Updates installieren“ erfasst den Host | automatische Updates einschalten |
  | Sicherheitsupdates eingespielt, kein Neustart ausstehend, Betriebssystem mit Support, keine bekannten Lücken, kein Telnet/FTP/rsh offen | wie bei Linux | Sicherheitsupdates installieren / Neustart |
  | BitLocker, Secure Boot | Systemlaufwerk verschlüsselt, Secure Boot an (Gewicht 1; „nicht anwendbar“ ohne BitLocker/UEFI) | – |

  Jeder Fix-Knopf baut einen **Job-Entwurf**; ausgeführt wird erst nach „Ausführen“. Ausnahmen mit Begründung und das globale Abschalten einzelner Prüfungen funktionieren wie bei Linux; die Windows-Prüfungen tragen das Präfix `win_`.
- **Sicherheitslücken:** Jede ausstehende **Sicherheitsaktualisierung** gilt als offene Lücke – mit den CVE-Nummern und dem Schweregrad (Critical/Important/…), die Windows Update dazu liefert, und dem Link zum KB-Artikel. Sie erscheinen im Reiter „Sicherheit“, unter *Sicherheit → Sicherheitslücken*, in der Meldung „neue Sicherheitslücken“ und per `GET /api/v1/hosts/{id}/vulns`. Ist das Update installiert, verschwindet die Lücke mit dem nächsten Report. Wie lange Sicherheitsupdates schon offen sind („überfällig“), zeigt *Zustand* wie bei Linux.
- **Support-Ende:** eingebaute Daten nach Microsoft-Lebenszyklus (Windows 10 22H2, Windows 11 22H2–25H2 Home/Pro und Enterprise/Education, Server 2016–2025, ohne kostenpflichtige ESU). Schlüssel z. B. `windows-11 24h2`, `windows-11-e 24h2`, `windows-server 2022`; mit ESU unter *Verwaltung → Grenzwerte → Support-Ende* einen eigenen Eintrag setzen, z. B. `windows-10 22h2 = 2026-10-13`.
- **Diagnose** (Reiter „Jobs“ → „＋ Neuer Job“ → „Log abrufen“, oder `POST /api/v1/hosts/{id}/diagnose`), nur lesend: Fehler aus der Ereignisanzeige (System/Anwendung, 24 h), Windows Update (Dienst, Richtlinie, ausstehend, zuletzt installiert, Update-Ereignisse), Netzwerk inkl. Verbindungstest zum Server, DNS inkl. Auflösung des Servers, Firewall-Profile und Erlauben-Regeln, Zeit (`w32tm`), Agent (Aufgabe, Log), Laufwerke, ein einzelner Dienst (`unit`, z. B. `Spooler`), Defender (Status, letzte Erkennungen), Remotedesktop.
- **Veraltete Programme** (Agent ab **0.13.0-win**): der Agent fragt `winget upgrade` ab – standardmäßig alle 2 Stunden, einstellbar unter *Veraltete Programme* (ab 0.13.1-win); Reiter „Updates“ listet die Programme mit neuerer Version und aktualisiert ausgewählte oder alle per winget (Job `app_update`). Riskante Programme (Browser, PDF-Reader, Java …) zählen als Sicherheitslücke – siehe [clients.md](clients.md#veraltete-programme).
- **Sicherheitsprotokoll** (Agent ab 0.13.0-win, wenn am Server eingeschaltet): ausgewählte Ereignisse der Ereignisanzeige (4625 Fehlanmeldung, 4624 RDP, 4740 Sperre, 4720/4726 Konto angelegt/gelöscht, 4732 Administratoren, 1102 Protokoll gelöscht, 7045 Dienst installiert, Defender-Funde) – siehe [log-weiterleitung.md](log-weiterleitung.md#sicherheitsprotokolle-der-hosts).
- **Lauschende Ports und Firewall-Regeln** (Reiter „Netzwerk“, Agent ab **0.12.0-win**): Der Agent meldet alle eingeschalteten Eingangsregeln aus dem *ActiveStore* (lokale Regeln + Gruppenrichtlinie) mit Profil, Protokoll, lokalen Ports, Gegenstellen (*RemoteAddress*), Programm und Dienst sowie die Profile der verbundenen Netze. syschecker wertet daraus je Port aus, ob er **von außen erreichbar** ist:
  - ausgewertet werden die Profile der **verbundenen Netze** (Domäne/Privat/Öffentlich, `Get-NetConnectionProfile`); bei mehreren zählt das offenste Ergebnis,
  - Profil aus → **offen**; eine passende **Blockieren**-Regel (von überall) gewinnt → **blockiert**; „Alle eingehenden Verbindungen blockieren“ → **blockiert**,
  - passende **Zulassen**-Regel von überall → **offen**, nur von bestimmten Adressen (`LocalSubnet`, `10.0.0.0/8` …) → **eingeschränkt**,
  - sonst die **Standardaktion** des Profils (normalerweise blockieren).
  Programmregeln passen über den Prozesspfad, Dienstregeln über die Dienste des Prozesses (z. B. `TermService` in `svchost`). `RPCEPMap` = Port 135, `RPC` = dynamische RPC-Ports 49152–65535; andere Schlüsselwörter (z. B. `IPHTTPSIn`) nur zusammen mit Programm/Dienst. Nicht berücksichtigt: „Blockierregeln außer Kraft setzen“ (IPsec), Schnittstellentypen, Edge Traversal – das Ergebnis ist eine gute Näherung, keine Port-Messung von außen.
  Die Zahl „offen“ fließt wie bei Linux in die Übersicht, in „erlaubte Ports“ der Profile und in die Änderungshistorie: neue oder entfernte Regeln stehen unter Änderungen (Ereignis „Firewall-Regeln geändert“; beim ersten Bericht mit Regeln nicht). Ältere Agents zeigen weiter „Firewall-Regeln“ ohne Auswertung.

### Windows-Updates nach Plan (wie bei Linux)

- **Sofort:** Host-Seite → „Windows-Updates installieren“ bzw. Reiter „Updates“ → „nur Sicherheitsupdates“ / „alle installieren“.
- **Nach Plan:** *Updates & Jobs → Zeitpläne & Wartungsfenster* → Zeitplan „Updates installieren“ (z. B. Sonntag 02:00, Ziel „mit Sicherheitsupdates“ oder eine Hostgruppe) und ein zweiter Zeitplan „Neustart“ für Hosts „mit ausstehendem Neustart“ (z. B. 03:00). Wartungsfenster und Update-Sperren gelten wie bei Linux.
- **Snapshot vorher:** Ist der Windows-Host einer Proxmox-VM zugeordnet (über Bauplan, Hardware-UUID oder MAC – passiert automatisch), legt syschecker vor jedem Update-Job einen Snapshot an und liefert den Job erst danach aus (*Verwaltung → Proxmox-Umgebungen → Sicherheitsnetz*). Mit QEMU-Guest-Agent friert Proxmox dabei das Dateisystem über VSS kurz ein.
- **In Wellen:** *Updates & Jobs → Rollouts in Wellen* – z. B. erst die Test-Gruppe, 24 h später der Rest; die **Funktionsprüfung** danach (laufende Dienste, Ports, URLs) führt der Windows-Agent ebenfalls aus und hält den Rollout bei Fehlern an.
- **Windows soll nicht selbst installieren:** Reiter „Updates“ → „ausschalten (nur nach Plan)“ bzw. für alle Hosts *Updates & Jobs → Zeitpläne & Wartungsfenster → Automatische OS-Updates*. Technisch setzt der Agent die Richtlinie `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU` auf „nur melden“ (`AUOptions = 2`); einschalten setzt „automatisch installieren, täglich 03:00, kein Neustart bei angemeldeten Benutzern“. Eine Domänen-GPO für Windows Update hat Vorrang – dann dort einstellen (oder WSUS).
- Jobs, die es für Windows nicht gibt (z. B. „Unbenutzte Pakete entfernen“), lassen Zeitpläne, Rollouts und Massen-Jobs bei Windows-Hosts aus.

## 5. Was über die Domäne (GPO) besser geht

- **Standardprogramme** (Browser, PDF, Mail):
  1. Auf einem Referenzrechner die gewünschten Standardprogramme einstellen.
  2. Die Zuordnungen exportieren:
     ```
     Dism /Online /Export-DefaultAppAssociations:\\firma.local\NETLOGON\DefaultApps.xml
     ```
  3. Per GPO verteilen: *Computerkonfiguration → Administrative Vorlagen → Windows-Komponenten → Datei-Explorer → **Standardzuordnungs-Konfigurationsdatei festlegen*** und dort den Pfad zur XML-Datei eintragen.
  4. Die Zuordnung gilt ab der nächsten Anmeldung.
- **Windows Update** (WSUS/Intune/Update-Ringe), **Kennwortrichtlinien**, **BitLocker**, **Laufwerkszuordnungen**, **Drucker**.
- **LAPS per GPO** statt der lokalen Richtlinie von syschecker.
- **„Microsoft-Konsumentenfeatures deaktivieren“** wirkt laut Microsoft vollständig nur in Enterprise/Education. syschecker setzt die Richtlinie trotzdem, und die Store-Apps sind ohnehin entfernt.

## 6. Überwachung und Betrieb

- **Ping**: syschecker pingt VMs ohne Agent.
  - Die IP kommt in dieser Reihenfolge aus der festen Angabe auf der VM-Seite, vom QEMU-Guest-Agent oder aus der Cloud-Init-IP des Bauplans.
  - Antwortet eine VM, die schon einmal geantwortet hat, länger als 60 s nicht, gibt es die Meldung „VM ohne Agent antwortet nicht mehr auf Ping“. Ist sie zurück, folgt eine Entwarnung.
- **Ping kommt nicht an?** Das betrifft VMs ohne das syschecker-Template. In Windows einmalig als Administrator ausführen:
  ```
  netsh advfirewall firewall add rule name="syschecker: Ping (ICMPv4)" protocol=icmpv4:8,any dir=in action=allow profile=any
  ```
- **Gastsystem** (VM-Seite): Windows-Version, Rechnername, Netzwerkkarten mit Adressen, Laufwerke, angemeldete Benutzer – vom QEMU-Guest-Agent, nur lesend, auch für fremde VMs.
- **Snapshots, Backups, Start/Stopp, Löschen, Sicherungspläne** wie bei allen Proxmox-VMs (Proxmox → VMs bzw. Proxmox → Sicherung). In VM-Liste, VM-Seite und Bauplan sind Windows- und Linux-VMs farbig gekennzeichnet.

## Lizenz und Aktivierung

- **Mit KMS-Server oder AD-basierter Aktivierung:** den passenden **KMS-Client-Schlüssel** (GVLK, bei Microsoft veröffentlicht) per `-ProductKey` mitgeben. Die VM aktiviert sich dann nach dem Domänenbeitritt.
- **Sonst:** den eigenen Schlüssel eintragen oder nach dem Start aktivieren.
- Die automatische VM-Aktivierung (AVMA) gibt es nur unter Hyper-V, nicht unter Proxmox.
