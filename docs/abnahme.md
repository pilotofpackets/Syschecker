# Abnahmetest mit echtem Test-Proxmox

Die Testsuite (`tests/`) prüft syschecker gegen nachgebaute Proxmox- und Agent-Umgebungen. Manche Fehler zeigen sich
aber nur in echt – etwa ein Host, der mitten im Job kurz weg ist. Dafür gibt es `tools/abnahme.py`: Es spielt über
die API einer **Test-Installation** die wichtigsten Abläufe gegen ein **Test-Proxmox** einmal komplett durch, mit
einer eigenen Test-VM, die es am Ende wieder löscht.

| Schritt | Was geprüft wird |
|---|---|
| 1 Verbindung | syschecker antwortet, die Proxmox-Umgebung ist erreichbar (Verbindungstest) |
| 2 Bauplan | neue VM aus Profil und Template bis „Agent verbunden“; das Bauplan-Protokoll läuft live mit |
| 3 Einrichtung | alle Einrichtungs-Jobs (Updates, Neustart, alte Kernel) fertig, keine offenen Fehlschläge, keine kritischen Auffälligkeiten |
| 4 Job | „Inventar melden“ läuft in kurzer Zeit durch |
| 5 Abbrechen | ein laufender Job lässt sich abbrechen, ein späteres Ergebnis wird verworfen, der Agent arbeitet weiter |
| 6 Neustart | die VM wird mitten in einem Job neu gestartet – der Job bleibt nicht hängen |
| 7 Sicherung | optional: Sicherung der Test-VM auf `--target1`, mit `--target2` (S3, Restic …) auch „Zurückholen“ |
| 8 Aufräumen | Test-VM, Host und Bauplan löschen (nicht mit `--keep`) |

## Ausführen

Auf einem beliebigen Rechner mit Python 3, der syschecker erreicht (z. B. dem Mac):

```bash
git clone git@github.com:pilotofpackets/System-Checker.git && cd System-Checker
export SYSCHECKER_TOKEN=sc_…        # Mein Konto → API-Tokens, Rolle admin
python3 tools/abnahme.py --url http://10.20.1.124:8000 --cluster 1 --profile ubuntu-26.04.01 \
    --ip 10.20.38.60/24 --gateway 10.20.38.254 --vlan 38
```

- `--cluster`: ID der Test-Umgebung (*Verwaltung → Proxmox-Umgebungen*, steht in der Adresse beim Bearbeiten).
- Ohne `--ip` bekommt die VM ihre Adresse per DHCP. `--template`, `--node`, `--bridge`, `--storage` nur, wenn sie
  vom Profil bzw. den Voreinstellungen der Umgebung abweichen sollen.
- Sicherung mitprüfen: `--target1 <ID>` (Proxmox-Storage-Ziel) und optional `--target2 <ID>` (externes Ziel); die
  IDs stehen unter *Proxmox → Sicherung → Ziele*.
- `--keep` lässt die Test-VM stehen (zum Nachsehen), `--skip-reboot` lässt den Neustart-Test aus.

Dauer: meist 15–40 Minuten, vor allem für die Einrichtung (alle Updates). Ergebnis: ✓/✗ je Schritt, Rückgabewert 0
bei Erfolg. Alles steht zusätzlich in `abnahme-<Zeitpunkt>.log` – diese Datei bei Problemen mitschicken.
