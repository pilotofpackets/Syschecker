# Releases: signieren, prüfen, SBOM

Ein Release ist ein Git-Tag `vX.Y.Z` mit Abschnitt in [CHANGELOG.md](../CHANGELOG.md), erstellt mit
`tools/release.sh`. Installierte Server zeigen neue Releases unter *Verwaltung → syschecker aktualisieren* und spielen
sie über den Updater ein ([INSTALL.md → B6](../INSTALL.md#b6-syschecker-aktualisieren)).

**Kein Update mitten in einer Sicherung:** Ein Update startet syschecker neu – laufende Sicherungen, Wiederherstellungen und Umzüge brächen dabei ab. Ein angefordertes Update **wartet deshalb**, bis sie fertig sind (die Seite *syschecker aktualisieren* zeigt, worauf es wartet), und startet danach von selbst. Per API übergeht `{"version": "…", "force": true}` das. Dasselbe gilt für **„Aktualisieren“ beim Git-Projekt von syschecker selbst** (erkannt an Repository, Pfad oder Name „System-Checker“/„syschecker“): Es wird eingereiht, solange etwas läuft (Hinweis, worauf es wartet; unter *Jobs* als „geplant“) und startet danach von selbst; API-Override `{"force": true}`.

## Was zu einem Release gehört

| Datei | Inhalt |
|---|---|
| Tag `vX.Y.Z` | Commit des Releases, Text = Changelog-Abschnitt; **SSH-signiert** mit `--sign-key` |
| `dist/syschecker-X.Y.Z.tar.gz` | Quellarchiv (`git archive`, reproduzierbar ohne Zeitstempel im gzip) |
| `dist/syschecker-X.Y.Z.cdx.json` | **SBOM** im Format CycloneDX 1.5: alle Python-Pakete, Betriebssystem-Pakete des Images, Agents mit SHA-256 |
| `dist/SHA256SUMS` | Prüfsummen von Archiv und SBOM |
| `dist/SHA256SUMS.sig` | SSH-Signatur der Prüfsummen (Namensraum `syschecker-release`) |
| Docker-Image `syschecker:X.Y.Z` | nur wenn Docker läuft; mit `--image`/`--push` in eine Registry |

## Kurzfassung: alles über die Oberfläche

*Verwaltung → syschecker aktualisieren → Signaturen → Einrichten …* führt durch die Einrichtung: Schlüssel mit einem
Befehl anlegen, den öffentlichen Teil einfügen, speichern. Der Updater übernimmt ihn innerhalb einer Minute nach
`/etc/syschecker-release-signers` und bietet ab dann nur noch signierte Releases an. **Release signieren …** auf
derselben Seite zeigt den fertigen Befehl (`tools/sign-release.sh`): Er legt den Tag für die Version auf `main` an oder
signiert einen Tag nach, den es ohne Signatur schon gibt, und lädt ihn hoch.

Übernommen wird der Schlüssel nur **einmal**. Hat der Host einen, ändert ihn nur noch root auf dem Host – ein
übernommener syschecker-Server kann ihn also nicht austauschen:

```bash
sudo sh tools/install-updater.sh --signer "ssh-ed25519 AAAA…"
```

Per API: `PUT /api/v1/system/update/signers` mit `{"keys": "ssh-ed25519 AAAA…"}`; den Stand zeigt `signature_state` in
`GET /api/v1/system/update` (`missing`, `pending`, `active`, `mismatch`, `problem`). Der Host braucht Git ab 2.34 und
`ssh-keygen`; fehlt etwas, steht es auf der Seite.

## Release-Schlüssel einrichten (einmalig)

Signiert wird mit einem **SSH-Schlüssel** (Ed25519) – kein GPG nötig, OpenSSH ab 8.2 und Git ab 2.34 reichen.
Den Schlüssel auf dem Rechner erzeugen, auf dem Releases entstehen – **nicht** auf dem syschecker-Server:

```bash
ssh-keygen -t ed25519 -C "syschecker-release" -f ~/.ssh/syschecker-release   # mit Passphrase
```

Den öffentlichen Teil als **allowed_signers**-Datei weitergeben (an alle, die prüfen, und an die Updater):

```bash
printf 'release@syschecker namespaces="git,syschecker-release" %s\n' "$(cat ~/.ssh/syschecker-release.pub)" \
    > syschecker-release-signers
```

Mehrere Personen dürfen signieren: je Person eine Zeile. Der private Schlüssel bleibt beim Release-Verantwortlichen
(Passwort-Manager/Hardware-Token); geht er verloren, neuen erzeugen und die Datei auf allen Updatern ersetzen.

## Release erstellen

```bash
sh tools/release.sh 0.14.0 --sign-key ~/.ssh/syschecker-release --tests
git push origin HEAD --tags
```

Danach auf GitHub ein Release zum Tag anlegen und `dist/*` anhängen, z. B.
`gh release create v0.14.0 dist/* --title "syschecker 0.14.0" --notes-file <(…Changelog-Abschnitt…)`.
Ein mit `gh release create` **ohne** vorhandenen Tag angelegtes Release erzeugt einen **unsignierten** Tag – deshalb
zuerst `release.sh` mit `--sign-key` und den Tag pushen, dann das GitHub-Release.

## Release prüfen

```bash
sh tools/verify-release.sh dist syschecker-release-signers           # Signatur + Prüfsummen
git -c gpg.ssh.program=ssh-keygen -c gpg.ssh.allowedSignersFile=syschecker-release-signers verify-tag v0.14.0
```

## Updater: nur signierte Releases installieren

Von Hand geht es auch, z. B. für mehrere Schlüssel oder automatisierte Installationen:

```bash
cd System-Checker
sudo sh tools/install-updater.sh --url https://syschecker.firma.lan --token upd_… --signers syschecker-release-signers
```

Die Datei landet in `/etc/syschecker-release-signers` (nicht im Repository – wer das Repository verändert, kann sie
nicht austauschen). Der Updater

- prüft jeden Tag mit `git verify-tag` gegen diese Datei und ob der signierte Name zum Tag passt (ein altes Release
  lässt sich so nicht unter neuer Nummer anbieten),
- **meldet nur gültig signierte Releases** (die anderen stehen als Hinweis auf *Verwaltung → syschecker aktualisieren*),
- prüft vor dem Installieren erneut und checkt **genau den geprüften Commit** aus; ist die Signatur ungültig, bricht
  er ab („Update abgelehnt“), ohne etwas zu verändern.

Die Seite zeigt *Signaturen: nur signierte Releases* und an jedem Release *signiert*. Solange kein Schlüssel
hinterlegt ist, wird nichts geprüft (Hinweis „nicht geprüft“). Erneutes Einrichten des Updaters behält den Schlüssel.

Zusätzlich gilt weiterhin: Agents installieren neue Agent-Versionen nur mit gültiger **Ed25519-Signatur** – optional
mit einem Offline-Schlüssel ([sicherheit.md → Agent-Updates](sicherheit.md#agent-updates-agent_update)).

## Abhängigkeiten auf Lücken prüfen

Die Untergrenzen in `pyproject.toml` sind aktuelle Versionen ohne bekannte Sicherheitslücke – ein Update per
`pip install .` hebt ältere Pakete dadurch an. Prüfen (neueste und niedrigste erlaubte Auflösung):

```bash
pip install pip-audit uv
python3 -m venv /tmp/neu && /tmp/neu/bin/pip install . && /tmp/neu/bin/pip freeze | grep -v syschecker > /tmp/neu.txt
pip-audit -r /tmp/neu.txt
uv venv /tmp/alt && uv pip install -p /tmp/alt/bin/python --resolution lowest-direct .
uv pip freeze -p /tmp/alt/bin/python | grep -v syschecker > /tmp/alt.txt && pip-audit -r /tmp/alt.txt --no-deps --disable-pip
```

Die API-Doku bringt Swagger UI mit (`static/swagger/`, Version in der SBOM); neue Versionen kommen aus dem
npm-Paket `swagger-ui-dist` (`swagger-ui-bundle.js`, `swagger-ui.css`, `favicon-32x32.png`, `LICENSE`).

## SBOM

Die Software-Stückliste gibt es nicht nur je Release, sondern für **jede Installation** – sie beschreibt, was dort
tatsächlich läuft:

- *Über syschecker → SBOM herunterladen* (Admin),
- `GET /api/v1/system/sbom` (Admin),
- `docker compose -f deploy/docker-compose.yml exec web syschecker-server sbom > sbom.cdx.json`
  (`--no-os` ohne Betriebssystem-Pakete, `--out datei`).

Prüfen auf bekannte Lücken, z. B. `grype sbom:sbom.cdx.json` oder `trivy sbom sbom.cdx.json`; für die Übersicht über
viele Stände eignet sich Dependency-Track. Die Pakete der **überwachten Maschinen** prüft syschecker selbst
(Sicherheitslücken, täglich).
