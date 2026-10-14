# Windows-VMs auf Proxmox

syschecker legt Windows-VMs aus einem Proxmox-Template an und überwacht sie **ohne Agent**: per Ping, über den Status in Proxmox, mit Snapshots, Backups und Sicherungsplänen. Software-Inventar, Updates und Jobs wie bei Linux gibt es für Windows nicht.

## 1. Template einmalig vorbereiten

1. **Windows-VM in Proxmox installieren** (normal von der ISO):
   - Betriebssystem-Typ **Microsoft Windows** (z. B. 11/2022), Maschine `q35`, BIOS **OVMF (UEFI)** mit EFI-Disk und – für Windows 11 – **TPM 2.0**.
   - Festplatte und Netzwerk als **VirtIO** (schneller); dazu die ISO [virtio-win](https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/stable-virtio/) als zweites CD-Laufwerk einhängen und bei der Installation den Treiber `vioscsi` laden.
   - **CPU-Typ** `x86-64-v2-AES` (oder `host`, siehe [proxmox.md](proxmox.md#cpu-typ)).
   - In den VM-Optionen **QEMU Guest Agent** einschalten.
2. **In Windows** (als Administrator):
   - Updates installieren.
   - Von der virtio-win-ISO **`virtio-win-guest-tools.exe`** ausführen – installiert alle Treiber und den **QEMU-Guest-Agent**. Damit kennt Proxmox (und syschecker) die IP der VM.
   - Optional **[cloudbase-init](https://cloudbase.it/cloudbase-init/)** installieren (bei der Frage nach dem Konto „Administrator“, „Run as LocalSystem“ anhaken; am Ende **nicht** „Run sysprep“ wählen – das macht der nächste Schritt). Dann übernimmt Windows **Computername, IP-Adresse und DNS** aus dem syschecker-Bauplan (über das Cloud-Init-Laufwerk von Proxmox). Ohne cloudbase-init bekommt die VM ihre Adresse per DHCP.
     Wichtig: in Proxmox der VM unter **Hardware → Hinzufügen → CloudInit-Laufwerk** ein Cloud-Init-Laufwerk geben.
3. **Antwortdatei holen**: in syschecker unter **Bereitstellen → Neuer Host / Baupläne** (Weg Proxmox, Betriebssystem Windows) auf „unattend.xml-Vorlage“ klicken oder direkt `https://<syschecker>/static/windows-unattend.xml` laden.
   - Passwort (`BITTE-ANPASSEN`) und bei Bedarf Sprache/Zeitzone ändern.
   - Windows 10/11: den kommentierten Block `LocalAccounts` aktivieren.
   - Die Vorlage gibt **Ping (ICMPv4 und ICMPv6) in der Windows-Firewall frei** – sprachunabhängig, ohne dass man die (übersetzten) Regelnamen kennen muss – und stellt den QEMU-Guest-Agent auf automatischen Start.
   - Als `C:\Windows\System32\Sysprep\unattend.xml` speichern.
4. **sysprep ausführen** (Administrator-Eingabeaufforderung):
   ```
   C:\Windows\System32\Sysprep\sysprep.exe /generalize /oobe /shutdown /unattend:C:\Windows\System32\Sysprep\unattend.xml
   ```
   Mit cloudbase-init stattdessen dessen Datei verwenden: `/unattend:"C:\Program Files\Cloudbase Solutions\Cloudbase-Init\conf\Unattend.xml"` – dann die Firewall-Befehle aus der syschecker-Vorlage (Abschnitt `RunSynchronous`) dort im Abschnitt `specialize` ergänzen.
5. Die VM fährt herunter. In Proxmox: **Rechtsklick → In Vorlage umwandeln** (Convert to template). **Nicht mehr starten** – sonst ist sysprep verbraucht.

## 2. VMs anlegen

**Bereitstellen → Neuer Host / Baupläne** → Weg **Proxmox-VM** → **Betriebssystem: Windows** → Windows-Template wählen. Netzwerk wie bei Linux (DHCP oder statisch; statisch wirkt nur mit cloudbase-init). Benutzer, Pakete, NTP und root gibt es bei Windows nicht – Konten kommen aus der `unattend.xml`.

## 3. Überwachung und Betrieb

- **Ping**: syschecker pingt VMs ohne Agent. Die IP kommt – in dieser Reihenfolge – aus der festen Angabe auf der VM-Seite, vom QEMU-Guest-Agent oder aus der Cloud-Init-IP des Bauplans. Antwortet eine VM, die schon einmal geantwortet hat, länger als 60 s nicht, gibt es die Meldung „VM ohne Agent antwortet nicht mehr auf Ping“ (und eine Entwarnung, wenn sie zurück ist).
- **Ping kommt nicht an?** Bei VMs ohne die syschecker-Vorlage in Windows einmalig (Administrator):
  ```
  netsh advfirewall firewall add rule name="syschecker: Ping (ICMPv4)" protocol=icmpv4:8,any dir=in action=allow profile=any
  ```
  oder in der Firewall die vorhandene Regel „Datei- und Druckerfreigabe (Echoanforderung – ICMPv4 eingehend)“ aktivieren.
- **Snapshots, Backups, Start/Stopp, Löschen, Sicherungspläne** wie bei allen Proxmox-VMs (Bereitstellen → Proxmox-VMs bzw. VM-Sicherung). In VM-Liste, VM-Seite und Bauplan sind Windows- und Linux-VMs farbig gekennzeichnet.
