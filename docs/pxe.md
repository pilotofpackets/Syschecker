# PXE-Installation

## 1. Netboot-Dateien bereitstellen

Auf dem syschecker-Server (bzw. im Docker-Volume, Pfad `SYSCHECKER_BOOT_DIR`):

```bash
./tools/prepare-netboot.sh --distro ubuntu    --release 24.04 --dir /var/lib/syschecker/boot
./tools/prepare-netboot.sh --distro debian    --release 13    --dir /var/lib/syschecker/boot
./tools/prepare-netboot.sh --distro rocky     --release 9     --dir /var/lib/syschecker/boot
# Docker: --dir in ein gemountetes Verzeichnis legen oder ins Volume kopieren
```

Das Skript legt `vmlinuz` und `initrd` unter `boot/<distro>-<release>/` ab, bei Ubuntu zusätzlich das ISO. Der Server liefert sie unter `/boot/...` aus. Im Profil das passende Netboot-Verzeichnis eintragen (z. B. `debian-13`).

> Ubuntu lädt das ISO komplett in den RAM, Zielmaschinen brauchen daher **mindestens ca. 4 GB RAM**. Debian und Rocky laden die Pakete direkt vom Mirror.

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

Web-UI, **Bereitstellen → PXE & USB-Installation → Maschinen**: MAC, Hostname und Profil eintragen. Danach die Maschine einschalten (per IPMI/iDRAC/iLO auch remote), und sie installiert sich selbst.

- Installierte Maschinen erscheinen dort automatisch mit Installationszeitpunkt.
- **Neu installieren** merkt eine Maschine für den nächsten PXE-Boot vor. Danach Netzwerkboot auslösen, z. B. `ipmitool chassis bootdev pxe && ipmitool power reset`.

## HTTPS

Standard-iPXE-Builds können meist kein HTTPS. Für PXE daher entweder den HTTP-Port 8000 im Installationsnetz freigeben (Standard in `docker-compose.yml`) oder iPXE per `build-ipxe.sh --ca root.crt` mit HTTPS und eigener CA bauen. Die Installation selbst (user-data, Agent) kann über HTTP laufen. Der Agent nutzt danach die in `SYSCHECKER_PUBLIC_URL` konfigurierte Adresse.
