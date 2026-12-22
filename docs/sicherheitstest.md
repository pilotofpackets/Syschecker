# Unterlagen für einen Sicherheitstest (Penetrationstest)

Diese Seite ist für die Prüferinnen und Prüfer und für die Person, die den Test beauftragt. Sie beschreibt, was
syschecker ist, wo die Vertrauensgrenzen liegen, wie eine Testumgebung entsteht und was besonders lohnt. Ergänzend:

- [angriffsflaeche.md](angriffsflaeche.md) – **jede HTTP-Route** mit Container, Anmeldung und Rolle (automatisch
  erzeugt, ein Test hält sie aktuell),
- [sicherheit.md](sicherheit.md) – Sicherheitsanalyse: Rechte des Agents, Jobs, Geheimnisse, Schutzmechanismen,
  bekannte Risiken (englisch: [en/security.md](en/security.md)),
- [netzwerk.md](netzwerk.md) – alle Netzwerkverbindungen, [architektur.md](architektur.md) – Container,
- [api.md](api.md) – alle REST-Endpunkte mit Zweck; interaktiv unter `/api/docs`,
- [releases.md](releases.md) – signierte Releases und SBOM (für Abhängigkeits-Prüfungen),
- [../SECURITY.md](../SECURITY.md) – wie Schwachstellen gemeldet werden.

## 1. Was ist zu testen?

syschecker verwaltet Linux-, Windows- und macOS-Maschinen und Proxmox-VMs: Inventar, Updates per Job, Neuinstallation
(PXE, ISO, Proxmox), Sicherungen. **Wer den Server oder ein Admin-/Operator-Konto übernimmt, kann auf allen
angebundenen Maschinen Pakete installieren, Container steuern und neu starten** – das ist das Kronjuwel.

| Komponente | Technik | Wo |
|---|---|---|
| Server (`web`, `ingest`, `worker`) | Python 3.14, FastAPI, Jinja2, SQLite (WAL) oder PostgreSQL | Docker hinter Caddy (TLS) |
| Linux-Agent | eine Python-Datei, läuft als root, nur ausgehend | `agent/syschecker_agent.py` |
| Windows-Agent | PowerShell, geplante Aufgabe als SYSTEM | `agent/syschecker-agent.ps1` |
| macOS-Agent | JavaScript for Automation, LaunchDaemon als root | `agent/syschecker-agent-macos.js` |
| App | iPhone/iPad (eigenes Repository), nur REST-API | Gerät im LAN/VPN |
| Updater | Python, systemd-Timer auf dem syschecker-Host | `tools/syschecker-updater.py` |

## 2. Vertrauensgrenzen

```
 Admins (Browser, App, Skripte) ──HTTPS──► web  (nur aus SYSCHECKER_ADMIN_NETS)  ─┐
 Maschinen (Agents, Installer)  ──HTTPS──► ingest (nur Agent-/Installer-Pfade)    ─┼─► Datenbank ◄─ worker ──► Proxmox-API,
 PXE/Installer                  ──HTTP───► ingest :8000 (nur Installationsnetz)  ─┘                            Mail, ntfy, APNs …
```

1. **Maschinennetz → ingest:** Agents und Installer sind nicht vertrauenswürdig. Ein übernommener Host darf nur seine
   eigenen Daten melden und seine eigenen Jobs abholen; er darf weder Daten anderer Hosts sehen noch die Oberfläche
   erreichen. Alle Agent-Daten gelten als feindlich (Ausgaben werden escaped, nie in JavaScript eingesetzt).
2. **Admin-Netz → web:** Rollen viewer < operator < admin, zusätzlich Rechte pro Hostgruppe.
3. **Server → Maschinen:** Der Server kann nur fest definierte Jobs auslösen (Liste in
   [sicherheit.md](sicherheit.md#was-der-server-auslösen-kann-jobs)), **keine beliebigen Befehle**. Agent-Updates nur mit
   gültiger Ed25519-Signatur.
4. **Server → Proxmox:** API-Token mit Fingerprint-Pinning; der Server löscht/erstellt VMs.
5. **Updater:** eigenes Token, darf nur Releases melden und angeforderte Updates abholen; optional nur signierte Tags.

## 3. Testumgebung aufsetzen

**Nie gegen die Produktion** – eine eigene Installation mit Test-Proxmox und Test-VMs.

1. syschecker wie in [INSTALL.md](../INSTALL.md) Teil A (Test-VM, ein Befehl) oder Teil B (mit HTTPS, getrennte
   Container – empfohlen, weil so auch die Trennung web/ingest geprüft wird).
2. Testkonten je Rolle anlegen (*Verwaltung → Benutzer & Rollen*), z. B. `pt-viewer`, `pt-operator`, `pt-admin`, dazu
   ein Operator mit Hostgruppen-Beschränkung (`pt-gruppe`). Persönliche API-Tokens je Konto unter *Mein Konto →
   API-Tokens*.
3. Zwei Linux-Hosts mit Agent anbinden (*Bereitstellen → Maschinen aufnehmen*), optional ein Windows- und ein
   macOS-Client; eine Proxmox-Testumgebung mit Token anbinden.
4. Agent-Token eines Hosts für Tests: `/var/lib/syschecker/state.json` auf dem Host (Feld `agent_token`).
5. **Anmeldesperren:** nach 5 Fehlversuchen wird ein Konto 15 min gesperrt, nach 10 Fehlversuchen je Adresse die
   Adresse 30 min. Für automatisierte Tests in der Testumgebung höher setzen (`SYSCHECKER_LOCK_AFTER`,
   `SYSCHECKER_IP_LOCK_AFTER` in `deploy/.env`) oder unter *Benutzer & Rollen* entsperren.
6. Hinter einem anderen Reverse-Proxy als Caddy: `SYSCHECKER_TRUSTED_PROXIES` richtig setzen, sonst sehen alle
   Anfragen gleich aus.
7. Optional die Abnahme-Prüfung laufen lassen, damit Daten da sind: [abnahme.md](abnahme.md).

## 4. Wo es sich lohnt

| Bereich | Was prüfen | Hinweise |
|---|---|---|
| Rollen und Hostgruppen | Kann viewer etwas auslösen? Kann ein Operator mit Gruppe Hosts außerhalb steuern (Web **und** API)? | Rollen serverseitig in `deps.py` (`web_role`, `api_role`), Gruppen in `permissions.py` |
| Agent-Isolation | Mit dem Token von Host A Daten oder Jobs von Host B lesen/ändern; Registrierung mit fremder Machine-ID | bekannte Machine-ID nur mit bisherigem Token, sonst Freigabeliste |
| Öffentliche Routen | alle Routen im Abschnitt „Ohne Benutzer-Anmeldung“ von [angriffsflaeche.md](angriffsflaeche.md) | Tokens in Pfad/Parameter, Updater-Token, Login |
| Bereitstellung | Bauplan-Token: nur der eigene Bauplan? Nach Registrierung verbraucht? Installer-Konfiguration anderer Profile abrufbar? | `provisioning.py`; Passwort-Hashes in Installer-Dateien sind gewollt |
| Injection | Paketnamen, Containernamen, Cron-Zeilen, Git-URLs, Dateipfade, Netzwerkwerte (Bauplan) | Prüfmuster auf Server **und** Agent; Agent ruft nie eine Shell |
| XSS | Daten von Agents/Proxmox (Hostnamen, VM-Namen, Cron-Befehle, Zertifikatsnamen, Ereignistexte) | Jinja-Autoescape; Bestätigungsdialoge über `data-confirm` |
| CSRF | schreibende Web-Anfragen von fremden Seiten | POST mit fremdem `Origin` (auch `null`, auch ohne Cookie) wird abgelehnt; Cookie `SameSite=Strict` |
| Sitzungen und 2FA | Sitzung nach Passwortwechsel/Abmelden, 2FA-Pflicht auch für API-Tokens, Umgehung des zweiten Faktors | `session_gen` beendet alle Sitzungen |
| Geheimnisse | Taucht ein Passwort, Token oder Schlüssel in UI, API, Exporten, Logs oder der Log-Weiterleitung auf? | API liefert nur `…_set: true/false` |
| SSRF | Felder mit Adressen: Proxmox-URL, Webhooks, ntfy, S3-Endpunkt, LDAP/SSO, Git-URL | nur Admins dürfen sie setzen; Ziel-Adressen sind gewollt frei |
| Dateien | Pfad-Durchlauf bei Downloads (Agent-Dateien, Backups, Berichte) | feste Dateilisten bzw. Namensmuster |
| Signaturen | Manipulierten Agent oder unsignierten Release-Tag einschleusen | Ed25519 für Agents, SSH-Signatur für Releases ([releases.md](releases.md)) |
| Abhängigkeiten | SBOM (*Über syschecker → SBOM herunterladen*) mit Grype/Trivy prüfen | Docker-Image mit Debian-Paketen |

## 5. Bekannte Grenzen (kein Befund nötig)

Diese Punkte sind bewusst so und in [sicherheit.md](sicherheit.md#6-bekannte-risiken-und-grenzen) beschrieben:

- Der Agent läuft als root bzw. SYSTEM; Admins/Operatoren können auf allen Hosts Pakete installieren und neu starten.
- Der Server kennt Zugangsdaten zu Proxmox, Mail, Benachrichtigungs- und Sicherungszielen im Klartext (verschlüsselt
  nur, wenn die Datenbank-Backups verschlüsselt werden); die Datenbank ist das wertvollste Ziel.
- Registrierungs-Token und Installer-Konfiguration (inkl. Passwort-Hashes aus Profilen) über HTTP nur im
  Installationsnetz (Port 8000); mit Freigabe neuer Hosts und Einmal-Tokens eingeschränkt.
- Ein Git-Projekt mit „Startskript als root“ gibt jedem, der ins Repository pushen darf, root auf dem Host (nur für
  Admins, im Audit-Log).
- `/api/docs` und `/openapi.json` sind ohne Anmeldung lesbar – aber nur aus den Admin-Netzen.
- Ein Host kann falsche Inventardaten melden (Hostname, Pakete); syschecker zeigt, was der Agent meldet.

## 6. Spielregeln

- Zeitraum, Ansprechpartner und Notfallnummer vorher festlegen; Tests gegen Proxmox nur in der Test-Umgebung.
- Denial-of-Service und Lasttests nur nach Absprache.
- Gefundene Zugangsdaten nicht außerhalb der Testumgebung verwenden.
- Befunde mit Schritten zum Nachvollziehen, betroffener Route/Datei, Auswirkung und Vorschlag – am besten als
  privater Sicherheitshinweis auf GitHub ([../SECURITY.md](../SECURITY.md)).
- Nach dem Test: Testkonten, Tokens und Test-Hosts entfernen (*Verwaltung → Benutzer & Rollen*, *Mein Konto →
  API-Tokens*, Host löschen), Sperren-Einstellungen zurücksetzen.

## 7. Was syschecker selbst prüft (Regressionstests)

Die Testsuite (`cd tests && python -m pytest`) enthält u. a. Tests für Rollen und Hostgruppen-Rechte, CSRF, Sperren,
2FA, Agent-Isolation, Escaping, Signaturprüfung von Agents und Releases, Geheimnisse in Antworten und dass
[angriffsflaeche.md](angriffsflaeche.md) zu den echten Routen passt – **jede neue Route ohne Anmelde-Abhängigkeit
muss dort bewusst eingeordnet werden**, sonst schlägt der Test fehl.
