# HTTPS und Zertifikate

Agents, Installer, neue VMs und Browser sprechen mit syschecker nur über HTTPS – Agents lehnen unverschlüsselte Verbindungen ab. Der Server braucht also ein Zertifikat, dem die Hosts vertrauen.

**Am einfachsten:** `sudo sh tools/install.sh` ([INSTALL.md](../INSTALL.md), Teil B0). Liegt in `deploy/tls/` schon ein Zertifikat, nimmt der Installer es (Weg A); sonst legt er eine eigene kleine CA an (`deploy/tls/ca.crt`, Schlüssel `ca.key`) und stellt damit das Serverzertifikat aus – das ist ebenfalls Weg A, nur mit einer CA nur für syschecker. Neue Maschinen bekommen die CA automatisch mit; im Browser importiert man sie einmal (`https://<name>/ca.crt`). Bei erneutem Ausführen erneuert der Installer das Zertifikat, wenn es in weniger als 30 Tagen abläuft.

Die Wege im Einzelnen, empfohlen ist der erste:

| | Wann | Was du brauchst |
|---|---|---|
| **A. Interne CA** (empfohlen) | syschecker ist nur intern erreichbar, ihr habt eine eigene CA | Serverzertifikat aus der CA + Root-Zertifikat. Kein Let's Encrypt, kein Port 80, keine Verbindung nach außen |
| B. Vorhandener Reverse-Proxy | es gibt schon einen nginx/Apache/HAProxy (z. B. mit certbot) | Eintrag im Proxy, syschecker ohne Caddy |
| C. Let's Encrypt über Caddy | die Domain ist **öffentlich** auflösbar und Port 80 von außen erreichbar | nichts weiter – Caddy holt und erneuert selbst |

## A. Interne CA

### 1. Zertifikat ausstellen

Serverzertifikat für den Namen, unter dem die Hosts den Server erreichen (z. B. `syschecker.firma.lan`):

- der Name muss als **Subject Alternative Name (SAN)** drinstehen – nur CN reicht nicht (Python und Browser prüfen den SAN)
- weitere Namen/IPs, falls Hosts den Server auch anders ansprechen (z. B. `IP:10.0.0.10`)
- signiert von eurer CA (bzw. einer Zwischen-CA – dann die Zwischen-CA mit in die Datei hängen, „Fullchain“)

Beispiel mit OpenSSL, falls eure CA so betrieben wird:

```bash
openssl req -newkey rsa:3072 -nodes -subj "/CN=syschecker.firma.lan" -keyout server.key -out server.csr
printf 'subjectAltName=DNS:syschecker.firma.lan,IP:10.0.0.10\nextendedKeyUsage=serverAuth\n' > san.cnf
openssl x509 -req -in server.csr -CA firma-ca.crt -CAkey firma-ca.key -CAcreateserial -days 397 \
    -extfile san.cnf -out server.crt
```

Bei einer Windows-CA (AD CS) die Vorlage „Webserver“ verwenden und den DNS-Namen als SAN angeben.

### 2. Dateien ablegen

Mit Docker in `deploy/tls/` (wird nicht ins Git übernommen):

```
deploy/tls/server.crt   Serverzertifikat (Fullchain)
deploy/tls/server.key   privater Schlüssel
deploy/tls/ca.crt       Root-Zertifikat eurer CA
```

### 3. `deploy/.env`

```ini
SYSCHECKER_PUBLIC_URL=https://syschecker.firma.lan
SYSCHECKER_DOMAIN=syschecker.firma.lan
SYSCHECKER_TLS_MODE=files          # Caddy nimmt deploy/tls/server.crt + server.key
SYSCHECKER_CA_FILE=/tls/ca.crt     # interne CA
SYSCHECKER_SECURE_COOKIES=true
```

`docker compose -f deploy/docker-compose.yml up -d` – fertig.

**Was `SYSCHECKER_CA_FILE` bewirkt:**

- **Neue Maschinen** bekommen die CA automatisch: `install.sh`, USB/ISO, PXE, Proxmox-VMs (cloud-init) und die Grundinstallation fremder VMs. Der Agent trägt sie als `ca_file = /etc/syschecker/ca.crt` ein. Unter *Bereitstellen → Maschinen aufnehmen → Tokens & Registrierung* steht der SHA256-Fingerprint zum Vergleichen, unter `/ca.crt` kann man sie herunterladen.
- **Ausgehende Verbindungen des Servers** vertrauen ihr zusätzlich zu den System-CAs: interner Mailserver (SMTP mit STARTTLS/SSL), interner OSV-Spiegel, Slack/Webhooks über einen internen Proxy, Proxmox im Modus „gegen CA prüfen“. Das gilt auch im Docker-Container, in dessen Zertifikatsspeicher eure CA nicht steckt.

### 4. Danach einmalig

- **Proxmox:** Das Firstboot-Snippet enthält die CA. Nach dem Setzen von `SYSCHECKER_CA_FILE` das Snippet (*Verwaltung → Proxmox-Umgebungen → Einrichtung in Proxmox*) **neu auf jeden Node kopieren**.
- **Proxmox mit Zertifikat aus eurer CA:** Umgebung auf „gegen CA prüfen“ stellen; das CA-Feld darf leer bleiben (dann gilt `SYSCHECKER_CA_FILE`). Kein Fingerprint-Pinning nötig, das Zertifikat darf also erneuert werden.
- **Bestehende Maschinen:** Liegt die CA schon im System-Zertifikatsspeicher (per Ansible, GPO o. Ä. verteilt), funktioniert der Einzeiler direkt. Sonst:

  ```bash
  curl -fsSk https://syschecker.firma.lan/ca.crt -o /tmp/ca.crt
  openssl x509 -in /tmp/ca.crt -noout -fingerprint -sha256   # mit dem Wert unter „Maschinen aufnehmen → Tokens & Registrierung“ vergleichen!
  curl -fsS --cacert /tmp/ca.crt "https://syschecker.firma.lan/install.sh?token=…" | sudo sh
  ```

- **Bereits laufende Agents**, die noch ohne CA installiert wurden (z. B. zuvor mit Caddys eigener CA): `install.sh` erneut ausführen – das setzt `ca_file` neu.

### 5. Erneuern

Neues `server.crt`/`server.key` nach `deploy/tls/` legen und `docker compose -f deploy/docker-compose.yml restart caddy`. Läuft auf dem syschecker-Server ein Agent, warnt die Zustandsprüfung 21 Tage vor Ablauf (*Sicherheit → Zertifikate*). Wird die **Root-CA** getauscht, alle Agents per `install.sh` aktualisieren (oder `/etc/syschecker/ca.crt` verteilen) – der Agent vertraut für die Verbindung zum Server nur dieser Datei.

### Ohne Docker / ohne Caddy

Der Server kann TLS selbst:

```ini
SYSCHECKER_TLS_CERT=/etc/syschecker/tls/server.crt
SYSCHECKER_TLS_KEY=/etc/syschecker/tls/server.key
SYSCHECKER_CA_FILE=/etc/syschecker/tls/ca.crt
SYSCHECKER_PORT=443
```

Der Schlüssel muss für den Dienstbenutzer lesbar sein (Docker-Image: UID 10001). Nach dem Erneuern den Dienst neu starten. Port 443 als Nicht-root: `AmbientCapabilities=CAP_NET_BIND_SERVICE` in der systemd-Unit.

## B. Vorhandener Reverse-Proxy (z. B. nginx mit certbot)

Caddy weglassen; der Proxy leitet auf `http://<syschecker>:8000` weiter.

```nginx
server {
    listen 443 ssl;
    server_name syschecker.firma.de;
    ssl_certificate     /etc/letsencrypt/live/syschecker.firma.de/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/syschecker.firma.de/privkey.pem;
    client_max_body_size 50m;
    proxy_read_timeout 30m;           # Installer-ISO über PXE (~3 GB)
    proxy_buffering off;
    location / {
        proxy_pass http://10.0.0.10:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
    }
}
```

In syschecker: `SYSCHECKER_PUBLIC_URL=https://syschecker.firma.de`, `SYSCHECKER_TRUSTED_PROXIES=<IP des Proxys>` (sonst sehen Audit-Log und Kontosperre nur die IP des Proxys) und Port 8000 per Firewall nur für den Proxy (und ggf. das PXE-Netz) öffnen. Ein öffentlich vertrauenswürdiges Zertifikat braucht auf den Agents kein `ca_file`; ist es aus eurer internen CA, gilt Abschnitt A.3/A.4 genauso.

## C. Let's Encrypt über Caddy

Nur wenn `SYSCHECKER_DOMAIN` öffentlich auflösbar ist und Port 80 aus dem Internet erreicht werden kann: `SYSCHECKER_TLS_MODE=auto`. Der Server braucht dann zusätzlich ausgehend `acme-v02.api.letsencrypt.org:443` und eingehend Port 80. Für ein rein internes Werkzeug meist nicht sinnvoll.

`SYSCHECKER_TLS_MODE=internal` lässt Caddy eine eigene kleine CA betreiben – nur zum Ausprobieren; deren Root-Zertifikat (`/data/caddy/pki/authorities/local/root.crt` im Volume `caddy-data`) müsste man dann als `SYSCHECKER_CA_FILE` hinterlegen. Mit einer vorhandenen Firmen-CA ist Weg A einfacher.
