# Zustand: Speicherplatz, Dienste, Zertifikate, Last/RAM

Jeder Agent meldet alle 5 Minuten Datenträger (inkl. Inodes), fehlgeschlagene systemd-Units, Last und Arbeitsspeicher sowie stündlich die gefundenen TLS-Zertifikate. Der Server bewertet das gegen die **Grenzwerte** (Menü *Verwaltung → Grenzwerte*).

| Prüfung | Standard | Schwere |
|---|---|---|
| Festplatte belegt (wie `df`) | ab 85 % Warnung, ab 95 % kritisch | |
| Inodes belegt | ab 85 % / 95 % | |
| Fehlgeschlagene systemd-Unit (`systemctl --failed`) | an, auf allen Hosts | kritisch |
| TLS-Zertifikat läuft ab | 21 Tage vorher Warnung, 7 Tage vorher kritisch, abgelaufen kritisch | |
| Arbeitsspeicher belegt (Spalte „available“ wie `free`) | ab 90 %, erst wenn es 15 min anhält | Warnung |
| Last je CPU-Kern (5-min-Mittel) | aus | Warnung, erst nach 15 min |

Ausnahmen: Mounts wie `/snap/*` und `/boot/efi` sowie Units per Muster (z. B. `e2scrub_*`) lassen sich global ausnehmen; einzelne Probleme auf einem Host mit **ignorieren** (Host → Tab *Zustand*). Ignorierte Probleme bleiben sichtbar (blass), lösen aber nichts aus.

## Wo sehe ich was?

- **Host → Zustand**: aktive Probleme, Datenträger mit Balken, Last/RAM/Swap, fehlgeschlagene Dienste, alle Zertifikate des Hosts
- **Hosts → Zustand** (`/health`): alle aktiven Probleme aller Hosts, filterbar nach Art
- **Sicherheit → Zertifikate** (`/certs`): alle Zertifikate aller Hosts, zuerst die, die am frühesten ablaufen
- Dashboard: Kachel „mit Zustandsproblemen“ und Spalte *Zustand* in der Hostliste; die Probleme erscheinen auch in der Übersicht jedes Hosts

## Benachrichtigungen

Neue Ereignisarten unter *Verwaltung → Benachrichtigungen*: „Festplatte fast voll“, „Dienst fehlgeschlagen“, „TLS-Zertifikat läuft ab“, „Arbeitsspeicher knapp / hohe Last“ (alle an) und „Zustandsproblem behoben“ (aus).

Gemeldet wird einmal beim Auftreten und noch einmal, wenn es schlimmer wird (Warnung → kritisch) – nicht bei jedem Report. Geht ein Problem weg und kommt wieder, wird es erneut gemeldet.

## Wie findet der Agent Zertifikate?

1. **Dateien** an üblichen Orten: `/etc/letsencrypt/live/*/cert.pem`, nginx, Apache/httpd, HAProxy, Postfix, Dovecot, Traefik, Caddy, `/etc/pki/tls/certs`, `/etc/ssl/*.crt|pem`, `/etc/pve/local` – plus eigene Muster in `cert_paths` (agent.conf). Ketten- und CA-Dateien werden übersprungen, der Systemspeicher `/etc/ssl/certs` ebenfalls.
2. **Lokale TLS-Ports**: Lauscht auf dem Host etwas an 443, 465, 636, 993, 995, 5986, 6443, 8006, 8443 oder 9443 (`cert_ports`), baut der Agent stündlich eine TLS-Verbindung zu sich selbst auf und liest das ausgelieferte Zertifikat (SNI = FQDN des Hosts). So fallen auch Zertifikate in Containern auf.

Liegt dasselbe Zertifikat als Datei vor und wird an einem Port ausgeliefert, zählt es als **ein** Problem. Zertifizierungsstellen (CA) werden nicht überwacht; selbst signierte Serverzertifikate schon.

Die Auswertung braucht keine Zusatzpakete (X.509 wird im Agent selbst gelesen), Python ab 3.6.
