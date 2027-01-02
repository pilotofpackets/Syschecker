# Dienstzugang

Ein Dienstzugang ist ein eingeschränktes Linux-Konto. Ein anderes System meldet sich damit per SSH an und darf genau
einen festgelegten Befehl ausführen, sonst nichts. Beispiel: Ein Intranet holt sich Zertifikate von einem Webserver.

Anlegen, ändern und entfernen können nur Admins. Es geht ab Linux-Agent 0.11.40, nicht unter Windows und macOS und nie
auf Proxmox-Nodes.

## Anlegen

*Host → Konten → Dienstzugang anlegen*:

1. Felder ausfüllen oder oben eine [Vorlage](#aufbau-der-vorlage) einfügen.
2. **Prüfen und Vorschau:** Der Agent liest den Stand auf dem Host. Geändert wird dabei nichts.
3. Vorschau ansehen: Konto, Schlüsselzeile, sudo-Regel, Skript mit Unterschieden und SHA-256, Schlüssel, die entfernt
   werden.
4. **Anwenden.** Hat sich der Host seit der Vorschau geändert, bricht der Agent ab.

| Feld | Regel |
|---|---|
| Kontoname | Kleinbuchstaben, Ziffern, `_` und `-`, höchstens 32 Zeichen. Gibt es das Konto schon, lehnt der Agent ab |
| SSH-Schlüssel | 1 bis 10 öffentliche Schlüssel, ohne Optionen davor |
| Befehl | Pfad direkt unter `/usr/local/sbin` oder `/usr/local/bin`, ohne Argumente |
| Als root ausführen | sudo ohne Passwort, nur für diesen Pfad |
| Anfrage an das Skript weitergeben | Das Skript bekommt den angefragten Text (`$SSH_ORIGINAL_COMMAND`) als **ein** Argument `$1` |
| Erlaubte Absender | Adressen oder Netze, leer = von überall |

Für mehrere Maschinen steht dasselbe Formular im **Profil** und im **Bauplan**. Neue Maschinen bekommen den Zugang nach
Paketen und Benutzern. Vorhandene bekommen ihn unter *Host → Soll-Zustand → Dienstzugänge anwenden*. Dort ersetzt der
Agent nichts Fremdes, sondern bricht ab; dann den Zugang einmal am Host selbst prüfen und bestätigen.

## Was auf dem Host entsteht

Für ein Konto `intranet` mit sudo und weitergegebener Anfrage:

```
# /home/intranet/.ssh/authorized_keys
restrict,from="192.0.2.10",command="sudo /usr/local/sbin/intranet-certs \"$SSH_ORIGINAL_COMMAND\"" ssh-ed25519 AAAA… intranet

# /etc/sudoers.d/95-syschecker-dienst-intranet   (root:root, 0440, mit visudo geprüft)
intranet ALL=(root) NOPASSWD: /usr/local/sbin/intranet-certs
```

- Systemkonto ohne Passwort, Shell `/bin/sh`, in keiner Admin-Gruppe. `restrict` schaltet Terminal, Weiterleitungen und
  `~/.ssh/rc` ab.
- Ohne weitergegebene Anfrage endet die sudo-Regel mit `""`. Dann sind auch über sudo keine Argumente erlaubt.
- Andere Schlüssel in diesem Konto entfernt der Agent nach der Bestätigung in der Vorschau.
- Erlaubt eine andere sudo-Datei dem Konto mehr, legt der Agent nichts an. Fremde sudo-Dateien löscht er nie.

**Entfernen** löscht Schlüssel, sudo-Regel und Konto. Das Skript bleibt, außer du wählst *Skript auch löschen* und
syschecker hat es installiert.

## Das Skript

Steht das Skript im Formular oder in der Vorlage, legt syschecker es beim Anwenden selbst ab: `root:root 0755`, geprüft
mit SHA-256. Inhalt und Unterschiede siehst du vorher in der Vorschau. Eine fremde oder von Hand geänderte Datei ersetzt
der Agent nur nach deiner Bestätigung dort.

Ohne Inhalt prüft der Agent nur, ob das Skript da ist. Fehlt es, kannst du den Inhalt nachtragen oder den angezeigten
Befehl einmal als root ausführen. In jedem Fall gilt: Weder das Skript noch ein Ordner darüber darf für andere
beschreibbar sein, sonst legt der Agent den Zugang nicht an.

> **Achtung:** Das entspricht root auf dem Host, wie Benutzer mit sudo. Wer den syschecker-Server oder ein Admin-Konto
> übernimmt, kann so eigenen Code als root ausführen. Auf Proxmox-Nodes geht es nie.

Auf einzelnen Hosts abschalten, danach `systemctl restart syschecker-agent`. Der Server kann das nicht aufheben:

```ini
# /etc/syschecker/agent.conf
allow_service_scripts = false
```

Mit *Als root ausführen* darf das andere System alles, was das Skript zulässt. Reicht das Skript `$1` ungeprüft an
Programme weiter, ist das eine Lücke. Deshalb nur feste Werte annehmen:

```bash
#!/bin/bash
set -eu
case "${1:-}" in
  list)            exec ls /etc/beispiel/certs ;;
  "get web.pem")   exec cat /etc/beispiel/certs/web.pem ;;
  *)               echo "nicht erlaubt" >&2; exit 1 ;;
esac
```

Aufruf vom anderen System: `ssh intranet@web01 list`

## Abweichungen

Der Agent meldet mit jedem Bericht, ob alles noch so ist wie bestätigt. Abweichungen stehen am Host und im Sicherheits-
Grundcheck. Kritisch sind drei Fälle:

- derselbe Schlüssel steht auf dem Host auch ohne Einschränkung,
- Skript oder ein Ordner darüber ist für andere beschreibbar,
- das Konto ist in einer Admin-Gruppe.

Ist alles in Ordnung, gilt das Konto nicht als Administrator. CIS-Prüfungen (OpenSCAP) werten trotzdem jede
`NOPASSWD`-Regel als Abweichung, auch diese. Dort bei Bedarf eine Ausnahme mit Begründung eintragen.

## Aufbau der Vorlage

Andere Systeme können die Vorlage selbst erzeugen und anzeigen. syschecker füllt damit nur das Formular aus; gespeichert
wird erst, was du prüfst.

```json
{
  "format": "syschecker-service-access",
  "version": 1,
  "name": "intranet",
  "comment": "Zertifikate holen",
  "packages": ["sudo"],
  "ssh_keys": ["ssh-ed25519 AAAA… intranet"],
  "from": ["192.0.2.10"],
  "command": {
    "path": "/usr/local/sbin/intranet-certs",
    "sudo": true,
    "pass_original_command": true,
    "sha256": "64 Zeichen, klein geschrieben",
    "script": "#!/bin/bash\n…"
  },
  "files": [
    {"path": "/etc/beispiel/certs.conf", "content": "…", "only_if_missing": true}
  ]
}
```

| Feld | Pflicht | Regel |
|---|---|---|
| `format`, `version` | ja | genau diese Werte |
| `name`, `ssh_keys`, `command.path` | ja | wie im Formular |
| `comment`, `from`, `packages` | nein | Text bzw. Listen; Kommentar höchstens 100 Zeichen, höchstens 20 Absender |
| `command.sudo`, `command.pass_original_command` | nein | `true` oder `false`, Standard `false` |
| `command.sha256` | mit `script` | SHA-256 des Skripts. Ohne `script`: Nur dieses Skript ist erlaubt |
| `command.script` | nein | Text, erste Zeile `#!/…`, Zeilenenden `\n`, höchstens 64 KB |
| `files` | nein | nur Anzeige. syschecker legt diese Dateien nicht an |

Unbekannte Felder, doppelte Felder und andere Versionen lehnt syschecker ab. `sha256` gilt für die UTF-8-Bytes des
Skripts, auch für den Zeilenumbruch am Ende.

## API

Alle Felder in der [API-Referenz](api.md). Bis auf die Liste ist ein Admin-Token nötig:

| Methode | Pfad | Zweck |
|---|---|---|
| GET | `/api/v1/hosts/{id}/service-access` | Dienstzugänge des Hosts mit Abweichungen |
| POST | `/api/v1/hosts/{id}/service-access/check` | prüfen, liefert `check` |
| GET | `/api/v1/hosts/{id}/service-access/checks/{check}` | Ergebnis der Prüfung (Vorschau) |
| POST | `/api/v1/hosts/{id}/service-access/checks/{check}/recheck` | neu prüfen |
| POST | `/api/v1/hosts/{id}/service-access` | geprüften Stand anwenden: `{"check": 12}` |
| DELETE | `/api/v1/hosts/{id}/service-access/{name}` | entfernen, mit `?remove_script=true` auch das Skript |
| POST | `/api/v1/service-access/template` | Vorlage prüfen, speichert nichts |

In Profil und Bauplan stehen die Zugänge als Liste `service_access` (beim Profil unter `install`).

Wer das auf einem Host ganz ausschließen will, lässt `service_access` in `allowed_jobs` weg
([sicherheit.md](sicherheit.md)).
