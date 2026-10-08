# PXE-Installation

## 1. Netboot-Dateien bereitstellen

Auf dem syschecker-Server (bzw. im Docker-Volume, Pfad `SYSCHECKER_BOOT_DIR`):

```bash
./tools/prepare-netboot.sh --release 24.04 --dir /var/lib/syschecker/boot
# Docker: --dir in ein gemountetes Verzeichnis legen oder ins Volume kopieren
```

Das Skript lädt das aktuelle Ubuntu-Server-ISO, prüft die SHA256-Summe und legt `vmlinuz`, `initrd` und `live-server.iso` unter `boot/ubuntu-24.04/` ab. Der Server liefert sie unter `/boot/ubuntu-24.04/` aus. Im Profil steht das Netboot-Verzeichnis `ubuntu-24.04`, so ist es voreingestellt.

> Der Installer lädt das ISO komplett in den RAM. Zielmaschinen brauchen daher **mindestens ca. 4 GB RAM**.

## 2. DHCP / TFTP

Beim PXE-Boot passiert Folgendes:

```
PXE-ROM ──DHCP──► bekommt iPXE (undionly.kpxe / ipxe.efi) per TFTP
iPXE    ──HTTP──► http://SERVER/provision/TOKEN/ipxe?mac=…
syschecker ─────► iPXE-Skript: installieren | lokal booten | Menü
```

### Variante A: eigener DHCP-Server im Installationsnetz (dnsmasq, ISC, Kea, OPNsense …)

- Clients **ohne** iPXE bekommen die Bootdatei `undionly.kpxe` (BIOS) bzw. `ipxe.efi` (UEFI), etwa aus dem Paket `ipxe`
- Clients **mit** iPXE (DHCP-Option 77 user-class = `iPXE` bzw. Option 175) bekommen als Bootdatei
  `http://SERVER/provision/TOKEN/ipxe`

Beispiel für dnsmasq: `deploy/pxe/dnsmasq.conf` (Variante A).

### Variante B: vorhandenen DHCP-Server nicht anfassen (Proxy-DHCP)

dnsmasq ergänzt nur die PXE-Informationen, die IP-Adresse kommt weiter vom bestehenden DHCP-Server. Hier ist ein iPXE mit eingebettetem Skript am einfachsten:

```bash
./tools/build-ipxe.sh --server http://SERVER --token TOKEN --out /srv/tftp
```

Dann `deploy/pxe/dnsmasq.conf` (Variante B) mit passendem Netz verwenden.

## 3. Maschinen zuordnen

Web-UI, **Provisionierung → Maschinen**: MAC, Hostname und Profil eintragen. Danach die Maschine einschalten (per IPMI/iDRAC/iLO auch remote), und sie installiert sich selbst.

- Installierte Maschinen erscheinen dort automatisch mit Installationszeitpunkt.
- **Neu installieren** merkt eine Maschine für den nächsten PXE-Boot vor. Danach Netzwerkboot auslösen, z. B. `ipmitool chassis bootdev pxe && ipmitool power reset`.

## HTTPS

Standard-iPXE-Builds können meist kein HTTPS. Für PXE daher entweder den HTTP-Port 8000 im Installationsnetz freigeben (Standard in `docker-compose.yml`) oder iPXE per `build-ipxe.sh --ca root.crt` mit HTTPS und eigener CA bauen. Die Installation selbst (user-data, Agent) kann über HTTP laufen. Der Agent nutzt danach die in `SYSCHECKER_PUBLIC_URL` konfigurierte Adresse.
