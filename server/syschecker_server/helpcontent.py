"""Eingebaute Hilfe: Erklärung je Seite (Hilfe-Knopf „?“ oben rechts), Begriffe, häufige Fragen, erste Schritte.

Die Texte stehen hier zweisprachig nebeneinander (Deutsch, Englisch) – jede Seite der Oberfläche hat einen Eintrag
(``PAGES``, Schlüssel = Pfad bzw. Pfad-Anfang). Ein Test prüft, dass jeder Menüpunkt eine Hilfe hat.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class T:
    de: str
    en: str

    def get(self, lang: str) -> str:
        return self.en if lang == "en" else self.de


@dataclass(frozen=True)
class Page:
    area: str                      # Schlüssel aus AREAS
    title: T
    what: T                        # Worum geht es?
    steps: tuple = ()              # So gehst du vor (T …)
    tips: tuple = ()               # Gut zu wissen (T …)
    terms: tuple = ()              # Begriffe (Schlüssel aus GLOSSARY)
    role: str = "viewer"           # ab welcher Rolle die Seite erreichbar ist
    links: tuple = field(default=())   # ((T, Pfad), …)


AREAS = {
    "start": T("Übersicht", "Overview"),
    "machines": T("Maschinen", "Machines"),
    "software": T("Software", "Software"),
    "security": T("Sicherheit", "Security"),
    "jobs": T("Updates & Jobs", "Updates & jobs"),
    "proxmox": T("Proxmox", "Proxmox"),
    "deploy": T("Bereitstellen", "Deploy"),
    "admin": T("Verwaltung", "Administration"),
}

P = Page

PAGES: dict[str, Page] = {
    # --- Übersicht -------------------------------------------------------------------------------------------
    "/dashboard": P("start", T("Dashboard", "Dashboard"),
        T("Die Startseite: wie es der ganzen Flotte geht. Oben steht, was Aufmerksamkeit braucht (Sicherheitsupdates, "
          "Neustarts, Firewall), darunter der Bestand und wie er sich verteilt.",
          "The start page: how the whole fleet is doing. At the top you see what needs attention (security updates, "
          "reboots, firewall), below that the inventory and how it is distributed."),
        steps=(T("Rote und gelbe Zahlen zuerst ansehen – ein Klick darauf zeigt die betroffenen Maschinen.",
                 "Look at red and yellow numbers first – a click shows the machines affected."),
               T("Unter „Häufigste ausstehende Updates“ siehst du, welches Paket auf den meisten Maschinen wartet.",
                 "“Most common pending updates” shows which package is waiting on the most machines."),
               T("Ist alles grün, ist nichts zu tun.", "If everything is green, there is nothing to do.")),
        tips=(T("Solange die Einrichtung nicht fertig ist, zeigt das Dashboard oben den nächsten Schritt.",
                "As long as setup is not finished, the dashboard shows the next step at the top."),),
        terms=("host", "security_update", "reboot")),
    "/reports": P("start", T("Berichte & Export", "Reports & export"),
        T("Fertige Berichte als PDF (Patch-Bericht, Sicherungsbericht) und Rohdaten als CSV oder JSON – für Audits, die "
          "Geschäftsführung oder eigene Auswertungen.",
          "Ready-made reports as PDF (patch report, backup report) and raw data as CSV or JSON – for audits, management "
          "or your own analysis."),
        steps=(T("Monat wählen und „Bericht ansehen“ oder „PDF“ klicken.", "Pick a month and click “View report” or “PDF”."),
               T("Monatlich per E-Mail: unter Zeitpläne die Aktion „Patch-Bericht“ bzw. „Sicherungsbericht“ anlegen.",
                 "Monthly by e-mail: create the action “Patch report” or “Backup report” under Schedules.")),
        links=((T("Zeitpläne", "Schedules"), "/schedules"),)),
    "/about": P("start", T("Über syschecker", "About syschecker"),
        T("Versionen von Server und Agents, welche Agent-Versionen im Einsatz sind, die Datenbank und die Neuerungen "
          "der installierten Version.",
          "Versions of the server and agents, which agent versions are in use, the database and what is new in the "
          "installed version."),
        tips=(T("Die SBOM (Liste aller Bestandteile) hilft bei Sicherheitsprüfungen.",
                "The SBOM (list of all components) helps with security reviews."),
              T("syschecker ist freie Software unter der AGPL-3.0: benutzen und ändern darf es jeder. Wer eine geänderte "
                "Fassung weitergibt oder als Dienst anbietet, muss deren Quellcode mitgeben.",
                "syschecker is free software under the AGPL-3.0: everybody may use and change it. Whoever passes on a "
                "changed version or offers it as a service must provide its source code.")),
        terms=("agent",)),
    "/oncall": P("start", T("Bereitschaft & Alarme", "On-call & alerts"),
        T("Aus kritischen Meldungen werden Alarme, die jemand bestätigen muss. Bestätigt niemand, ruft syschecker nach "
          "und nach die Vertretung und dann die Admins.",
          "Critical notifications become alerts that someone has to acknowledge. If nobody does, syschecker calls the "
          "deputy and then the admins, step by step."),
        steps=(T("„Bereitschaft einrichten“: Personen, Reihenfolge und Wartezeiten festlegen.",
                 "“Set up on-call”: define people, order and waiting times."),
               T("Kommt ein Alarm: öffnen, „Bestätigen“ klicken, Problem lösen.",
                 "When an alert comes in: open it, click “Acknowledge”, fix the problem.")),
        terms=("alert",)),
    # --- Maschinen -------------------------------------------------------------------------------------------
    "/servers": P("machines", T("Server", "Servers"),
        T("Alle Server mit ihrem Zustand. Die Farbe am linken Rand sagt alles: grün = in Ordnung, gelb = etwas offen "
          "(z. B. Updates), rot = offline oder kritisch, grau = Wartung.",
          "All servers and their state. The colour at the left edge says it all: green = fine, yellow = something open "
          "(e.g. updates), red = offline or critical, grey = maintenance."),
        steps=(T("Auf einen Namen klicken, um alles zu einer Maschine zu sehen.", "Click a name to see everything about a machine."),
               T("Mit „Verwalten“ mehrere Maschinen auf einmal bearbeiten (Updates, Neustart, Gruppe …).",
                 "Use “Manage” to act on several machines at once (updates, reboot, group …)."),
               T("Neue Maschine: „Server aufnehmen“.", "New machine: “Add server”.")),
        tips=(T("Die Kacheln oben sind Filter – ein Klick zeigt nur die betroffenen Maschinen.",
                "The tiles at the top are filters – a click shows only the machines affected."),
              T("Maschinen, auf die kein Agent darf (Appliances, fremde Systeme): „Server aufnehmen → Ohne Agent“. Sie "
                "stehen dann mit Status, Ping und Backup aus Proxmox in der Liste.",
                "Machines that must not run an agent (appliances, third-party systems): “Add server → Without agent”. They "
                "then appear in the list with status, ping and backup from Proxmox.")),
        terms=("host", "agent", "server_client")),
    "/hosts/": P("machines", T("Eine Maschine", "A machine"),
        T("Alles zu einer Maschine: Zustand, offene Updates, Sicherheit, Software, Leistung und alle Aufträge. Oben "
          "stehen die Schnellaktionen.",
          "Everything about one machine: state, pending updates, security, software, performance and all jobs. The "
          "quick actions are at the top."),
        steps=(T("Updates installieren: oben auf „Updates installieren“ – der Auftrag erscheint unter Jobs.",
                 "Install updates: click “Install updates” at the top – the job appears under Jobs."),
               T("Neustart: „Neustart“ – auf Wunsch mit Wartezeit, damit Benutzer speichern können.",
                 "Reboot: “Reboot” – optionally with a delay so users can save their work."),
               T("Die Reiter zeigen Details; rote Zahlen an einem Reiter bedeuten: hier ist etwas offen.",
                 "The tabs show details; red numbers on a tab mean something is open there.")),
        tips=(T("Wartung einschalten, wenn du an der Maschine arbeitest – dann kommen keine Meldungen.",
                "Turn on maintenance while you work on the machine – then no notifications are sent."),),
        terms=("job", "security_update", "reboot", "maintenance")),
    "/clients": P("machines", T("Clients", "Clients"),
        T("Arbeitsplätze und Laptops (Windows, macOS, Linux). Sie sind nicht immer an – „nicht verbunden“ ist normal. "
          "Gemeldet wird erst, wenn sich ein Client sehr lange nicht meldet (verwaist).",
          "Workstations and laptops (Windows, macOS, Linux). They are not always on – “not connected” is normal. A "
          "notification only comes when a client has not reported for a long time (orphaned)."),
        steps=(T("Neue Clients: „Clients aufnehmen“ – einzeln oder per GPO für die ganze Domäne.",
                 "New clients: “Add clients” – one by one or via GPO for the whole domain."),
               T("Aufträge an Clients warten, bis der Rechner wieder online ist.",
                 "Jobs for clients wait until the computer is online again.")),
        terms=("server_client", "agent")),
    "/inventory": P("machines", T("Inventar", "Inventory"),
        T("Hardware, Seriennummern, Betriebssystem und Support-Ende aller Rechner – dazu Inventarnummer, Garantie und "
          "Standort, die du selbst pflegst.",
          "Hardware, serial numbers, operating system and end of support of all computers – plus inventory number, "
          "warranty and location that you maintain yourself."),
        steps=(T("Felder direkt in der Zeile bearbeiten oder per CSV-Import übernehmen.",
                 "Edit fields directly in the row or import them via CSV."),
               T("Export als CSV z. B. für Snipe-IT oder GLPI.", "Export as CSV, e.g. for Snipe-IT or GLPI.")),
        terms=("eol",)),
    "/groups": P("machines", T("Hostgruppen", "Host groups"),
        T("Gruppen fassen Maschinen nach Regeln zusammen (z. B. alle Webserver). Sie werden für Updates in Wellen und "
          "für Rechte je Gruppe benutzt; die Mitglieder ergeben sich laufend neu.",
          "Groups combine machines by rules (e.g. all web servers). They are used for updates in waves and for "
          "permissions per group; members are recalculated continuously."),
        steps=(T("„Neue Gruppe“: Name und Regeln wählen (Tags, System, Name …).",
                 "“New group”: choose a name and rules (tags, system, name …)."),
               T("Die Vorschau zeigt sofort, welche Maschinen dazugehören.", "The preview shows right away which machines belong to it.")),
        terms=("group", "rollout"), role="viewer"),
    "/teams": P("machines", T("Teams & Verantwortliche", "Teams & owners"),
        T("Wer kümmert sich um welche Maschinen? Ein Team bekommt die Meldungen „seiner“ Maschinen – per E-Mail oder in "
          "eigene Kanäle.",
          "Who looks after which machines? A team receives the notifications of “its” machines – by e-mail or in its "
          "own channels."),
        steps=(T("„Neues Team“ anlegen, Mitglieder, Kanäle und Ansprechpartner eintragen.",
                 "Create a “New team”, add members, channels and a contact."),
               T("An der Maschine oder per Gruppe das Team zuordnen.", "Assign the team on the machine or via a group.")),
        terms=("team",)),
    "/git": P("machines", T("Git-Projekte", "Git projects"),
        T("Anwendungen, die auf Servern als Git-Repository liegen: Stand vergleichen, mit „git pull“ aktualisieren und "
          "danach ein Startskript ausführen – von Hand oder automatisch.",
          "Applications that live on servers as a Git repository: compare the state, update with “git pull” and then run "
          "a start script – manually or automatically."),
        steps=(T("Dasselbe Projekt auf mehreren Maschinen: oben „Projekt auf mehreren Maschinen“ – einmal ausfüllen, "
                 "syschecker richtet es überall gleich ein.",
                 "The same project on several machines: “Project on several machines” at the top – fill it in once, "
                 "syschecker sets it up identically everywhere."),
               T("Für eine einzelne Maschine: dort im Reiter „Git“ hinzufügen.", "For a single machine: add it there in the “Git” tab."),
               T("Hier siehst du dann für alle Projekte, ob sie aktuell sind.", "Here you then see for all projects whether they are up to date.")),
        terms=("job",)),
    "/health": P("machines", T("Betriebszustand", "Health"),
        T("Volle Platten, ausgefallene Dienste, ablaufende Zertifikate, knapper Speicher – was die Maschinen alle 5 "
          "Minuten melden.",
          "Full disks, failed services, expiring certificates, low memory – what the machines report every 5 minutes."),
        steps=(T("Rote Einträge zuerst lösen.", "Solve red entries first."),
               T("Ein Problem, das bewusst so ist, an der Maschine ignorieren.", "Ignore a problem that is intentional on the machine."),
               T("Ab wann gewarnt wird, steht unter „Grenzwerte“.", "When a warning is raised is set under “Thresholds”.")),
        links=((T("Grenzwerte", "Thresholds"), "/settings/health"),)),
    "/drift": P("machines", T("Abweichungen vom Soll", "Drift"),
        T("Wo Maschinen von ihrem Profil abweichen, wo dieselbe Systemversion unterschiedliche Paketstände hat und wo "
          "Dienste innerhalb einer Gruppe aus der Reihe tanzen.",
          "Where machines differ from their profile, where the same system version has different package versions and "
          "where services within a group are out of line."),
        terms=("profile", "drift")),
    "/network": P("machines", T("Netzwerk & IP-Adressen", "Network & IP addresses"),
        T("IP-Adressen nach Subnetz, Firewalls, DNS und offene Ports über alle Maschinen.",
          "IP addresses by subnet, firewalls, DNS and open ports across all machines."),
        tips=(T("„Offene Ports“ zeigt, welche Dienste von außen erreichbar wären.", "“Open ports” shows which services could be reached from outside."),
              T("Mit angebundenem IPAM (Verwaltung → IPAM) steht zu jeder Adresse der Name von dort; „fehlt“ heißt: "
                "die Adresse ist in Benutzung, im IPAM aber nicht eingetragen.",
                "With an IPAM connected (Administration → IPAM) every address shows its name from there; “missing” means: "
                "the address is in use but not registered in the IPAM.")),
        links=((T("IPAM anbinden", "Connect IPAM"), "/settings/ipam"),)),
    "/discovery": P("machines", T("Gefundene Geräte", "Discovered devices"),
        T("Rechner ohne Agent – aus dem Active Directory und aus DHCP. So siehst du, welche Geräte noch nicht von "
          "syschecker betreut werden.",
          "Computers without an agent – from Active Directory and DHCP. This shows which devices are not yet managed by "
          "syschecker."),
        steps=(T("Unter „Quellen einrichten“ mindestens eine Quelle einschalten.", "Turn on at least one source under “Set up sources”."),),
        links=((T("Erkennung einrichten", "Set up discovery"), "/settings/discovery"),)),
    # --- Software --------------------------------------------------------------------------------------------
    "/software": P("software", T("Software", "Software"),
        T("Welche Server-Software wo läuft und in welchen Versionen – Pakete und Container, nach Kategorien geordnet.",
          "Which server software runs where and in which versions – packages and containers, ordered by category.")),
    "/packages": P("software", T("Pakete", "Packages"),
        T("Alle installierten Pakete: wo sie laufen, in welcher Version und wo ein Update wartet.",
          "All installed packages: where they run, in which version and where an update is waiting."),
        steps=(T("Paketnamen suchen, z. B. „openssl“.", "Search for a package name, e.g. “openssl”."),
               T("„Pakete gezielt aktualisieren“ spielt nur dieses eine Update auf ausgewählten Maschinen ein.",
                 "“Update packages selectively” installs just this one update on selected machines.")),
        terms=("security_update",)),
    "/apps/outdated": P("software", T("Veraltete Programme", "Outdated programs"),
        T("Programme auf Windows- und macOS-Rechnern, für die es eine neuere Version gibt (z. B. Chrome, Zoom, VLC).",
          "Programs on Windows and macOS computers that have a newer version (e.g. Chrome, Zoom, VLC)."),
        steps=(T("„Benutzer erinnern“ schickt eine Mitteilung auf den Rechner.", "“Remind user” sends a notification to the computer."),)),
    "/kernels": P("software", T("Kernel", "Kernels"),
        T("Welche Linux-Kernel laufen, wo ein neuer bereitliegt und welche Maschinen dafür neu starten müssen.",
          "Which Linux kernels are running, where a new one is ready and which machines need a reboot for it."),
        terms=("reboot",)),
    "/containers": P("software", T("Container", "Containers"),
        T("Docker- und Podman-Container aller Maschinen: was läuft, was hängt und wo ein neueres Image bereitliegt.",
          "Docker and Podman containers of all machines: what runs, what is stuck and where a newer image is ready."),
        terms=("container",)),
    "/cron": P("software", T("Cronjobs & Timer", "Cron jobs & timers"),
        T("Geplante Aufgaben aller Maschinen. Gleiche Einträge auf mehreren Maschinen stehen zusammen.",
          "Scheduled tasks of all machines. Identical entries on several machines are grouped.")),
    # --- Sicherheit ------------------------------------------------------------------------------------------
    "/baseline": P("security", T("Grundschutz", "Baseline"),
        T("Sind die Maschinen gegen typische Angriffe abgesichert? Jede Maschine bekommt Punkte von 0 bis 100. "
          "syschecker prüft nur – geändert wird nichts von selbst.",
          "Are the machines protected against typical attacks? Every machine gets a score from 0 to 100. syschecker only "
          "checks – nothing is changed by itself."),
        steps=(T("Maschinen mit wenig Punkten zuerst öffnen.", "Open machines with a low score first."),
               T("Bei einem offenen Punkt gibt es meist „Fix vorbereiten“ – du siehst vorher, was passiert.",
                 "An open item usually has “Prepare fix” – you see beforehand what will happen.")),
        terms=("baseline",)),
    "/cis": P("security", T("CIS-Abgleich", "CIS check"),
        T("Erfüllen die Linux-Maschinen den CIS-Benchmark, einen bekannten Härtungs-Standard? Nur prüfen, nichts ändern.",
          "Do the Linux machines meet the CIS benchmark, a well-known hardening standard? Check only, nothing is changed."),
        steps=(T("Einmal den Prüfinhalt laden (Einstellungen & Inhalt).", "Load the check content once (Settings & content)."),
               T("„Alle jetzt prüfen“ oder auf den automatischen Lauf warten.", "Click “Check all now” or wait for the automatic run.")),
        terms=("cis",)),
    "/vulns": P("security", T("Sicherheitslücken", "Vulnerabilities"),
        T("Bekannte Schwachstellen (CVEs) in der installierten Software – und ob es schon ein Update dagegen gibt.",
          "Known vulnerabilities (CVEs) in the installed software – and whether an update already fixes them."),
        steps=(T("Lücken mit verfügbarem Update: Updates installieren schließt sie.", "Vulnerabilities with an available update: installing updates closes them."),
               T("„noch kein Update“ heißt: der Hersteller hat noch keine Korrektur – beobachten.",
                 "“no update yet” means: the vendor has no fix yet – keep an eye on it.")),
        terms=("cve", "security_update")),
    "/min-versions": P("security", T("Mindestversionen", "Minimum versions"),
        T("Eigene Vorgaben wie „openssl mindestens 3.0.13“ – z. B. nach einer Warnung des Herstellers. Maschinen darunter "
          "werden gemeldet.",
          "Your own rules like “openssl at least 3.0.13” – e.g. after a vendor warning. Machines below are reported."),
        steps=(T("„Neue Vorgabe“: Paket, Version und optional das System angeben.", "“New rule”: give package, version and optionally the system."),)),
    "/seclog": P("security", T("Anmeldungen & Ereignisse", "Logins & events"),
        T("Was auf den Maschinen sicherheitsrelevant passiert: Anmeldungen, fehlgeschlagene Versuche, neue Konten, "
          "Admin-Rechte, Virenschutz.",
          "What security-relevant things happen on the machines: logins, failed attempts, new accounts, admin rights, "
          "antivirus."),
        tips=(T("Rot markierte Ereignisse verdienen einen Blick.", "Events marked red deserve a look."),)),
    "/accounts": P("security", T("Benutzerkonten", "User accounts"),
        T("Wer kann sich auf welcher Maschine anmelden – und wer hat Administrator-Rechte? Dazu die hinterlegten "
          "SSH-Schlüssel.",
          "Who can log in to which machine – and who has administrator rights? Plus the stored SSH keys."),
        tips=(T("Geht ein Mitarbeiter, zeigt „SSH-Schlüssel“, wo sein Schlüssel noch hinterlegt ist.",
                "When an employee leaves, “SSH keys” shows where their key is still stored."),)),
    "/certs": P("security", T("Zertifikate", "Certificates"),
        T("Zertifikate sorgen für verschlüsselte Verbindungen (das Schloss im Browser). Läuft eines ab, gibt es "
          "Warnungen oder Dienste verbinden sich nicht mehr.",
          "Certificates provide encrypted connections (the lock in the browser). If one expires, there are warnings or "
          "services stop connecting."),
        steps=(T("Gelbe und rote Zertifikate rechtzeitig erneuern.", "Renew yellow and red certificates in time."),)),
    "/files": P("security", T("Dateiänderungen", "File changes"),
        T("Wichtige Einstellungsdateien werden beobachtet. Ändert sich eine, steht hier was, wann und wo.",
          "Important configuration files are watched. If one changes, you see what, when and where."),
        tips=(T("Passwörter und Schlüssel werden nie übertragen – nur, dass sich etwas geändert hat.",
                "Passwords and keys are never transferred – only the fact that something changed."),)),
    # --- Updates & Jobs --------------------------------------------------------------------------------------
    "/jobs": P("jobs", T("Jobs", "Jobs"),
        T("Hier findest du alle Aktivitäten: jeden Auftrag an eine Maschine (Updates, Neustart, Pakete, Skripte) und "
          "alles, was syschecker selbst erledigt (Sicherungen, Snapshots, Umzüge). Jeder Eintrag hat ein Protokoll.",
          "Here you find all activities: every job for a machine (updates, reboot, packages, scripts) and everything "
          "syschecker does itself (backups, snapshots, migrations). Every entry has a log."),
        steps=(T("Auf „Details“ klicken, um die Ausgabe zu sehen.", "Click “Details” to see the output."),
               T("Fehlgeschlagen? Ausgabe lesen, Ursache beheben, „erneut“ klicken.", "Failed? Read the output, fix the cause, click “retry”."),
               T("„Massenaktion“ startet einen Auftrag auf vielen Maschinen.", "“Bulk action” starts a job on many machines.")),
        terms=("job", "maintenance_window")),
    "/rollouts": P("jobs", T("Rollouts in Wellen", "Rollouts in waves"),
        T("Aufträge nicht überall gleichzeitig, sondern Welle für Welle – erst eine Testgruppe, später der Rest. Geht "
          "etwas schief, hält der Rollout an.",
          "Jobs not everywhere at once but wave by wave – first a test group, later the rest. If something goes wrong, "
          "the rollout stops."),
        steps=(T("„Neuer Rollout“: Auftrag wählen, Wellen aus Gruppen bilden, Wartezeit festlegen.",
                 "“New rollout”: choose the job, build waves from groups, set the waiting time."),),
        terms=("rollout", "group")),
    "/changes": P("jobs", T("Änderungen", "Changes"),
        T("Zeitserver, DNS oder Benutzer nachträglich auf vielen Maschinen ändern – mit Protokoll je Maschine.",
          "Change time servers, DNS or users on many machines afterwards – with a log per machine."),
        steps=(T("„Neue Änderung“: was ändern, auf welchen Maschinen.", "“New change”: what to change, on which machines."),)),
    "/schedules": P("jobs", T("Zeitpläne & Wartungsfenster", "Schedules & maintenance windows"),
        T("Was automatisch passiert (z. B. jede Nacht Sicherheitsupdates) und wann es passieren darf "
          "(Wartungsfenster).",
          "What happens automatically (e.g. security updates every night) and when it may happen (maintenance windows)."),
        steps=(T("„Zeitplan“: Aktion, Maschinen und Uhrzeit wählen.", "“Schedule”: choose action, machines and time."),
               T("„Wartungsfenster“: Zeiten, in denen Updates und Neustarts erlaubt sind.",
                 "“Maintenance window”: times when updates and reboots are allowed."),
               T("Die Wochenansicht zeigt, wann was läuft.", "The week view shows when what runs.")),
        tips=(T("Empfehlung: Sicherheitsupdates jede Nacht, alle Updates einmal pro Woche.",
                "Recommendation: security updates every night, all updates once a week."),),
        terms=("schedule", "maintenance_window")),
    # --- Proxmox ---------------------------------------------------------------------------------------------
    "/vms": P("proxmox", T("Virtuelle Maschinen", "Virtual machines"),
        T("Alle VMs und Container aus Proxmox mit Status, Snapshots und Backups.",
          "All VMs and containers from Proxmox with state, snapshots and backups."),
        steps=(T("VM anklicken für Details, Snapshot, Backup oder Wiederherstellen.", "Click a VM for details, snapshot, backup or restore."),),
        terms=("proxmox", "vm", "snapshot")),
    "/proxmox-health": P("proxmox", T("Proxmox-Zustand", "Proxmox health"),
        T("Nodes, Speicher, ZFS, Ceph, Quorum, Zertifikate und Updates der Proxmox-Server – nur lesend.",
          "Nodes, storage, ZFS, Ceph, quorum, certificates and updates of the Proxmox servers – read-only."),
        tips=(T("Proxmox-Nodes bekommen von syschecker nie Updates oder automatische Aufträge – das ist Absicht.",
                "Proxmox nodes never get updates or automatic jobs from syschecker – this is intentional."),),
        terms=("proxmox",)),
    "/backups": P("proxmox", T("Sicherungs-Übersicht", "Backup overview"),
        T("Ist jede VM wirklich gesichert? Plan, Alter, zweiter Ort, Prüfung und Test-Wiederherstellung je VM.",
          "Is every VM really backed up? Plan, age, second location, verification and test restore per VM."),
        steps=(T("Rote VMs zuerst: ein Plan fehlt oder die Sicherung ist zu alt.", "Red VMs first: a plan is missing or the backup is too old."),),
        terms=("rule_321", "backup_target")),
    "/vm-policies": P("proxmox", T("VM-Sicherung", "VM backup"),
        T("Backups und Snapshots für Proxmox-VMs. Erst ein Ziel anlegen (wohin), dann einen Plan (was und wann).",
          "Backups and snapshots for Proxmox VMs. First create a target (where to), then a plan (what and when)."),
        steps=(T("„Neues Ziel“: z. B. Proxmox Backup Server, Restic oder Borg.", "“New target”: e.g. Proxmox Backup Server, Restic or Borg."),
               T("„Neuer Plan“: VMs, Uhrzeit und wie viele Stände behalten werden.", "“New plan”: VMs, time and how many versions to keep."),
               T("Ein Wiederherstellungstest prüft regelmäßig, ob sich ein Backup zurückspielen lässt.",
                 "A restore test regularly checks whether a backup can be restored.")),
        terms=("backup_target", "snapshot", "rule_321")),
    "/vm-templates": P("proxmox", T("VM-Vorlagen", "VM templates"),
        T("Was bestellt werden darf: jede Vorlage legt Umgebung, Abbild und Größe fest (z. B. „Ubuntu – klein“).",
          "What may be ordered: each template sets environment, image and size (e.g. “Ubuntu – small”)."),
        role="operator"),
    # --- Bereitstellen ---------------------------------------------------------------------------------------
    "/plans": P("deploy", T("Baupläne", "Build plans"),
        T("Ein Bauplan beschreibt eine neue Maschine vollständig – Name, Netzwerk, Benutzer, Pakete. syschecker baut sie "
          "dann auf Proxmox, per PXE oder USB.",
          "A build plan fully describes a new machine – name, network, users, packages. syschecker then builds it on "
          "Proxmox, via PXE or USB."),
        steps=(T("„Neuer Host“: Profil wählen, Name und Netzwerk eintragen.", "“New host”: choose a profile, enter name and network."),
               T("Den Fortschritt siehst du im Protokoll des Bauplans.", "You see the progress in the build plan log.")),
        terms=("build_plan", "profile"), role="operator"),
    "/profiles": P("deploy", T("Profile", "Profiles"),
        T("Ein Profil ist die Vorlage für Maschinen: wie sie installiert werden und wie sie sein sollen.",
          "A profile is the template for machines: how they are installed and how they should be."),
        terms=("profile",)),
    "/package-catalog": P("deploy", T("Paketkatalog", "Package catalog"),
        T("Pakete, die installiert werden dürfen. Profile, Baupläne und Aufträge wählen nur daraus aus.",
          "Packages that may be installed. Profiles, build plans and jobs only choose from this list."),
        steps=(T("Pakete anlegen oder „Aus dem Bestand übernehmen“.", "Add packages or use “Take over from inventory”."),
               T("„In Paketquellen suchen“: Name eingeben, einen Host wählen, Treffer ankreuzen und aufnehmen.",
                 "“Search package sources”: enter a name, choose a host, tick the results and add them.")),
        tips=(T("Die Suche ist ein nur lesender Job auf dem gewählten Host und steht unter Jobs.",
                "The search is a read-only job on the chosen host and is listed under Jobs."),)),
    "/provisioning": P("deploy", T("Maschinen aufnehmen", "Add machines"),
        T("So kommt eine Maschine in syschecker: den Agent auf einer bestehenden Maschine installieren oder eine neue "
          "Maschine automatisch installieren lassen.",
          "This is how a machine gets into syschecker: install the agent on an existing machine or have a new machine "
          "installed automatically."),
        steps=(T("Linux: den angezeigten Befehl kopieren und auf der Maschine als root ausführen.",
                 "Linux: copy the command shown and run it on the machine as root."),
               T("Windows: den PowerShell-Befehl „Als Administrator“ ausführen.", "Windows: run the PowerShell command “as administrator”."),
               T("Nach einer Minute erscheint die Maschine unter Server bzw. Clients.", "After a minute the machine appears under Servers or Clients.")),
        terms=("agent", "token"), role="operator"),
    # --- Verwaltung ------------------------------------------------------------------------------------------
    "/users": P("admin", T("Benutzer & Rollen", "Users & roles"),
        T("Wer syschecker benutzen darf und was: Betrachter sehen nur, Operatoren dürfen Aufträge starten, Admins "
          "dürfen alles.",
          "Who may use syschecker and what for: viewers only look, operators may start jobs, admins may do everything."),
        steps=(T("„Neuer Benutzer“: Name, Rolle und Passwort festlegen.", "“New user”: set name, role and password."),
               T("Konto nur ausschalten: „Deaktivieren“ in der Liste, später „Aktivieren“ – Rolle, Hostgruppen und Tokens "
                 "bleiben erhalten.",
                 "Only switch an account off: “Disable” in the list, “Enable” later – role, host groups and tokens "
                 "are kept."),
               T("Zugang auf Zeit: beim Anlegen oder Bearbeiten unter „Läuft ab“ Tag und Uhrzeit setzen – das Konto wird dann "
                 "deaktiviert oder gelöscht.",
                 "Temporary access: when creating or editing, set a date and time under “Expires” – the account is then "
                 "disabled or deleted."),
               T("Für Skripte persönliche API-Tokens mit Ablaufdatum nutzen.", "For scripts use personal API tokens with an expiry date.")),
        terms=("role", "token", "mfa"), role="admin"),
    "/settings/auth": P("admin", T("Anmeldung (LDAP, SSO)", "Login (LDAP, SSO)"),
        T("Mitarbeiter melden sich mit ihrem Firmenkonto an; Rolle und Gruppen kommen aus dem Verzeichnis. Lokale Konten "
          "bleiben als Notfallzugang.",
          "Employees log in with their company account; role and groups come from the directory. Local accounts remain "
          "as emergency access."),
        steps=(T("Daten eintragen, „Testen“ klicken, erst dann einschalten.", "Enter the data, click “Test”, only then turn it on."),),
        terms=("role",), role="admin"),
    "/settings/devices": P("admin", T("App-Geräte", "App devices"),
        T("iPhones und iPads mit der syschecker-App. Gekoppelt wird unter „Mein Konto“ per QR-Code.",
          "iPhones and iPads with the syschecker app. Pairing is done under “My account” with a QR code."),
        role="admin"),
    "/settings/notifications": P("admin", T("Benachrichtigungen", "Notifications"),
        T("Über welche Wege syschecker meldet, wenn etwas passiert: E-Mail, Slack, Microsoft Teams, Matrix, Telegram, "
          "ntfy, SMS, Webhook oder die App.",
          "Which channels syschecker uses to report events: e-mail, Slack, Microsoft Teams, Matrix, Telegram, ntfy, "
          "SMS, webhook or the app."),
        steps=(T("Einen Dienst anklicken und die Daten eintragen.", "Click a service and enter the data."),
               T("„Test senden“ – kommt die Nachricht an?", "“Send test” – does the message arrive?"),
               T("Einschalten. Unter „Ereignisse je Dienst“ wählst du, was wohin geht.",
                 "Turn it on. Under “Events per service” you choose what goes where.")),
        tips=(T("Kam nichts an? Das Versandprotokoll nennt den Grund.", "Nothing arrived? The delivery log tells you why."),),
        links=((T("Versandprotokoll", "Delivery log"), "/notifications"),), role="admin"),
    "/notifications": P("admin", T("Versandprotokoll", "Delivery log"),
        T("Was wann an wen verschickt wurde – und falls es nicht geklappt hat, warum. Fehlgeschlagenes wird mehrmals "
          "wiederholt.",
          "What was sent when to whom – and if it failed, why. Failed deliveries are retried several times."),
        role="admin"),
    "/settings/log-forwarding": P("admin", T("Log-Weiterleitung", "Log forwarding"),
        T("Audit-Log, Ereignisse und auf Wunsch die Sicherheitsprotokolle der Maschinen zusätzlich an ein zentrales "
          "System (Syslog, Splunk, SIEM).",
          "Audit log, events and optionally the security logs of the machines additionally to a central system "
          "(syslog, Splunk, SIEM)."),
        role="admin"),
    "/settings/clients": P("admin", T("Einstellungen für Clients", "Client settings"),
        T("Welche Netze zu Arbeitsplätzen gehören, wann ein Client als verwaist gilt und wie lange Aufträge warten.",
          "Which networks belong to workstations, when a client counts as orphaned and how long jobs wait."),
        terms=("server_client",), role="admin"),
    "/settings/health": P("admin", T("Grenzwerte", "Thresholds"),
        T("Ab wann syschecker ein Problem meldet – z. B. Platte ab 85 % belegt als Warnung, ab 95 % kritisch.",
          "When syschecker reports a problem – e.g. disk 85 % full as warning, 95 % as critical."),
        role="admin"),
    "/settings/proxmox": P("admin", T("Proxmox-Umgebungen", "Proxmox environments"),
        T("Hier verbindest du syschecker mit Proxmox (Adresse und API-Token). Danach erscheinen VMs, Sicherungen und der "
          "Zustand der Nodes.",
          "Here you connect syschecker to Proxmox (address and API token). Then VMs, backups and node health appear."),
        steps=(T("„Umgebung hinzufügen“: Adresse und Token eintragen, verbinden.", "“Add environment”: enter address and token, connect."),),
        terms=("proxmox", "token"), role="admin"),
    "/settings/windows": P("admin", T("Windows", "Windows"),
        T("Voreinstellungen für neue Windows-VMs aus Bauplänen: Domäne, lokale Administratoren, Remotedesktop.",
          "Defaults for new Windows VMs from build plans: domain, local administrators, remote desktop."),
        role="admin"),
    "/settings/discovery": P("admin", T("Erkennung (AD, DHCP)", "Discovery (AD, DHCP)"),
        T("Quellen für „Gefundene Geräte“. syschecker liest nur – an AD und DHCP wird nichts geändert.",
          "Sources for “Discovered devices”. syschecker only reads – nothing is changed in AD or DHCP."),
        role="admin"),
    "/settings/ipam": P("admin", T("IPAM (NetBox, eigene API)", "IPAM (NetBox, custom API)"),
        T("Netze und vergebene Adressen aus NetBox oder einer eigenen API. Die Netzwerk-Seite zeigt dann zu jeder "
          "Adresse den Namen aus dem IPAM, im Bauplan wählst du das Netz statt die IP einzutippen.",
          "Networks and assigned addresses from NetBox or your own API. The network page then shows the name from "
          "the IPAM for every address, and in the build plan you pick the network instead of typing the IP."),
        steps=(T("System wählen, Adresse und Token eintragen, „Speichern & testen“.",
                 "Choose the system, enter address and token, “Save & test”."),
               T("Im Bauplan unter Netzwerk „Netz aus dem IPAM“ wählen – Maske, Gateway und freie IP kommen von dort.",
                 "In the build plan under Network choose “Network from IPAM” – mask, gateway and a free IP come from there.")),
        tips=(T("Mit „im IPAM eintragen“ trägt syschecker die Adresse beim Erstellen der VM ein. Steht sie dort schon "
                "unter einem anderen Namen, entsteht keine VM.",
                "With “register in IPAM” syschecker registers the address when the VM is created. If it is already "
                "there under another name, no VM is created."),),
        role="admin"),
    "/settings/server": P("admin", T("Server-Adresse & Umzug", "Server address & move"),
        T("Unter welcher Adresse syschecker erreichbar ist. Agents, App und Links in Nachrichten nutzen sie. Bei einem "
          "Umzug stellt syschecker alle Agents automatisch um.",
          "The address syschecker is reachable at. Agents, app and links in messages use it. When moving, syschecker "
          "switches all agents over automatically."),
        steps=(T("Neue Adresse eintragen, „Erreichbarkeit testen“, dann übernehmen.", "Enter the new address, “Test reachability”, then apply."),),
        role="admin"),
    "/settings/backup": P("admin", T("Backup", "Backup"),
        T("Sicherung von syschecker selbst: Datenbank und Schlüssel, täglich und auf Wunsch an einen zweiten Ort.",
          "Backup of syschecker itself: database and keys, daily and optionally to a second location."),
        steps=(T("Tägliche Sicherung einschalten.", "Turn on the daily backup."),
               T("Unter „Zweiter Ort“ ein Ziel eintragen (SFTP, SMB, S3 …) und testen.",
                 "Enter a target under “Second location” (SFTP, SMB, S3 …) and test it.")),
        tips=(T("Die Sicherung enthält Geheimnisse – nur an einem geschützten Ort ablegen.",
                "The backup contains secrets – only store it in a protected place."),),
        role="admin"),
    "/settings/update": P("admin", T("syschecker aktualisieren", "Update syschecker"),
        T("Neue Versionen spielt der Updater auf Knopfdruck ein – mit Sicherung vorher und automatischem Zurückgehen, "
          "wenn etwas nicht klappt.",
          "The updater installs new versions at the push of a button – with a backup beforehand and automatic rollback "
          "if something fails."),
        steps=(T("Einmal „Updater einrichten“ und den angezeigten Befehl auf dem syschecker-Server ausführen.",
                 "Click “Set up updater” once and run the command shown on the syschecker server."),
               T("Unter „Signaturen“ auf „Einrichten …“ klicken: Schlüssel anlegen, den öffentlichen Teil einfügen, fertig.",
                 "Under “Signatures” click “Set up …”: create a key, paste the public part, done."),
               T("Ein neues Release gibst du mit „Release signieren …“ frei; der fertige Befehl steht dort.",
                 "Approve a new release with “Sign release …”; the finished command is shown there.")),
        tips=(T("Die Signatur stellt sicher, dass nur Versionen installiert werden, die mit deinem Schlüssel freigegeben "
                "sind – selbst wenn jemand das Repository verändert.",
                "The signature makes sure that only versions approved with your key are installed – even if someone "
                "tampers with the repository."),
              T("Den Schlüssel, dem der Host einmal vertraut, kann nur noch root auf dem Host ändern.",
                "Once the host trusts a key, only root on the host can change it.")),
        role="admin"),
    "/setup": P("admin", T("Einrichtung", "Setup"),
        T("Führt nach der Installation durch alles Wichtige: Sprache, zweiter Faktor, Adresse, Benachrichtigungen, erste "
          "Maschine, Proxmox, Sicherung und Updates.",
          "Guides you through everything important after installation: language, second factor, address, notifications, "
          "first machine, Proxmox, backup and updates."),
        steps=(T("Jeder Schritt wird direkt auf der Seite erledigt und sofort geprüft, z. B. mit einer Testnachricht.",
                 "Each step is done right on the page and checked immediately, e.g. with a test message."),
               T("Was du gerade nicht brauchst, überspringst du. Beim nächsten Öffnen geht es an derselben Stelle weiter.",
                 "Skip what you do not need right now. Next time you open the page, you continue in the same place."),
               T("„Übersicht“ zeigt zum Schluss, was erledigt ist und was noch fehlt.",
                 "“Overview” shows at the end what is done and what is still missing.")),
        tips=(T("syschecker erkennt selbst, was eingerichtet ist – auch wenn du es an anderer Stelle eingestellt hast.",
                "syschecker recognizes by itself what is set up – even if you configured it elsewhere."),),
        role="admin"),
    # --- ohne Menüeintrag ------------------------------------------------------------------------------------
    "/account": P("start", T("Mein Konto", "My account"),
        T("Passwort, Zwei-Faktor-Anmeldung, persönliche API-Tokens, Zeitzone und die App koppeln.",
          "Password, two-factor login, personal API tokens, time zone and pairing the app."),
        terms=("mfa", "token")),
    "/search": P("start", T("Suche", "Search"),
        T("Sucht über alles: Maschinen, IP- und MAC-Adressen, Pakete, Konten, Seriennummern.",
          "Searches everything: machines, IP and MAC addresses, packages, accounts, serial numbers.")),
    "/help": P("start", T("Hilfe", "Help"),
        T("Erste Schritte, Erklärungen zu allen Bereichen, Begriffe und häufige Fragen.",
          "First steps, explanations of all areas, terms and frequently asked questions.")),
}

GLOSSARY: dict[str, tuple[T, T]] = {
    "agent": (T("Agent", "Agent"),
              T("Ein kleines Programm auf jeder Maschine. Es meldet alle 5 Minuten den Zustand und führt Aufträge aus. "
                "Ohne Agent sieht syschecker die Maschine nicht.",
                "A small program on every machine. It reports the state every 5 minutes and runs jobs. Without an "
                "agent syschecker cannot see the machine.")),
    "host": (T("Host / Maschine", "Host / machine"),
             T("Ein Rechner, den syschecker betreut – Server, Arbeitsplatz oder virtuelle Maschine.",
               "A computer managed by syschecker – server, workstation or virtual machine.")),
    "server_client": (T("Server und Client", "Server and client"),
                      T("Server laufen immer – fallen sie aus, gibt es eine Meldung. Clients (Arbeitsplätze, Laptops) "
                        "sind oft aus; das ist normal und wird nicht gemeldet.",
                        "Servers always run – if one goes down, you get a notification. Clients (workstations, laptops) "
                        "are often off; that is normal and not reported.")),
    "job": (T("Job / Auftrag", "Job"),
            T("Eine Aktion auf einer Maschine, z. B. Updates installieren oder neu starten. Jeder Job steht mit Ausgabe "
              "unter Updates & Jobs → Jobs.",
              "An action on a machine, e.g. installing updates or rebooting. Every job is listed with its output "
              "under Updates & jobs → Jobs.")),
    "security_update": (T("Sicherheitsupdate", "Security update"),
                        T("Ein Update, das eine Sicherheitslücke schließt. Sollte zügig installiert werden – am besten "
                          "automatisch jede Nacht per Zeitplan.",
                          "An update that closes a security hole. It should be installed quickly – ideally "
                          "automatically every night via a schedule.")),
    "reboot": (T("Neustart nötig", "Reboot required"),
               T("Manche Updates (z. B. ein neuer Kernel) wirken erst nach einem Neustart.",
                 "Some updates (e.g. a new kernel) only take effect after a reboot.")),
    "maintenance": (T("Wartung", "Maintenance"),
                    T("Eine Maschine „in Wartung“ meldet keine Probleme – praktisch, während du daran arbeitest.",
                      "A machine “in maintenance” reports no problems – handy while you work on it.")),
    "maintenance_window": (T("Wartungsfenster", "Maintenance window"),
                           T("Zeitraum, in dem Updates und Neustarts erlaubt sind, z. B. sonntags 4–6 Uhr. Aufträge "
                             "außerhalb warten bis zum nächsten Fenster.",
                             "Period in which updates and reboots are allowed, e.g. Sundays 4–6 am. Jobs outside of it "
                             "wait for the next window.")),
    "schedule": (T("Zeitplan", "Schedule"),
                 T("Etwas, das regelmäßig von selbst passiert, z. B. jede Nacht Sicherheitsupdates installieren.",
                   "Something that happens regularly by itself, e.g. installing security updates every night.")),
    "rollout": (T("Rollout", "Rollout"),
                T("Ein Auftrag in Wellen: erst wenige Maschinen, dann die nächsten – geht etwas schief, stoppt er.",
                  "A job in waves: first a few machines, then the next ones – if something goes wrong, it stops.")),
    "group": (T("Gruppe", "Group"),
              T("Maschinen, die nach Regeln zusammengefasst sind (z. B. alle Webserver).",
                "Machines combined by rules (e.g. all web servers).")),
    "team": (T("Team", "Team"),
             T("Personen, die für bestimmte Maschinen zuständig sind und deren Meldungen bekommen.",
               "People responsible for certain machines who receive their notifications.")),
    "profile": (T("Profil", "Profile"),
                T("Vorlage für Maschinen: wie sie installiert werden und welche Pakete sie haben sollen.",
                  "Template for machines: how they are installed and which packages they should have.")),
    "drift": (T("Abweichung", "Drift"),
              T("Eine Maschine ist anders als ihr Profil vorgibt, z. B. ein Paket fehlt.",
                "A machine differs from what its profile specifies, e.g. a package is missing.")),
    "build_plan": (T("Bauplan", "Build plan"),
                   T("Beschreibung einer neuen Maschine, aus der syschecker sie automatisch installiert.",
                     "Description of a new machine from which syschecker installs it automatically.")),
    "baseline": (T("Grundschutz", "Baseline"),
                 T("Prüfung auf typische Schwachstellen (Firewall, Passwort-Anmeldung, offene Updates …) mit Punkten "
                   "von 0 bis 100.",
                   "Check for typical weaknesses (firewall, password login, pending updates …) with a score from 0 to 100.")),
    "cis": (T("CIS-Benchmark", "CIS benchmark"),
            T("Ein anerkannter Standard, wie Systeme sicher eingestellt werden.",
              "A recognised standard for configuring systems securely.")),
    "cve": (T("CVE / Sicherheitslücke", "CVE / vulnerability"),
            T("Eine öffentlich bekannte Schwachstelle mit Nummer (z. B. CVE-2025-1234). Meist schließt ein Update sie.",
              "A publicly known weakness with a number (e.g. CVE-2025-1234). Usually an update fixes it.")),
    "eol": (T("Support-Ende", "End of support"),
            T("Ab diesem Datum gibt es für ein Betriebssystem keine Sicherheitsupdates mehr – rechtzeitig umsteigen.",
              "From this date an operating system gets no more security updates – upgrade in time.")),
    "container": (T("Container", "Container"),
                  T("Eine abgeschlossene Anwendung (Docker, Podman), die auf einer Maschine läuft.",
                    "A self-contained application (Docker, Podman) running on a machine.")),
    "proxmox": (T("Proxmox", "Proxmox"),
                T("Software für virtuelle Maschinen. Die Proxmox-Server (Nodes) werden von syschecker nur gelesen und "
                  "nie automatisch verändert.",
                  "Software for virtual machines. The Proxmox servers (nodes) are only read by syschecker and never "
                  "changed automatically.")),
    "vm": (T("VM (virtuelle Maschine)", "VM (virtual machine)"),
           T("Ein Rechner, der als Software auf einem Proxmox-Server läuft.", "A computer that runs as software on a Proxmox server.")),
    "snapshot": (T("Snapshot", "Snapshot"),
                 T("Ein Zwischenstand einer VM, zu dem man schnell zurückkehren kann – kein Ersatz für ein Backup.",
                   "A saved state of a VM you can quickly return to – not a replacement for a backup.")),
    "rule_321": (T("3-2-1-Regel", "3-2-1 rule"),
                 T("3 Kopien der Daten, auf 2 verschiedenen Speichern, 1 davon außer Haus.",
                   "3 copies of the data, on 2 different storages, 1 of them off-site.")),
    "backup_target": (T("Sicherungsziel", "Backup target"),
                      T("Wohin gesichert wird, z. B. Proxmox Backup Server, Restic, Borg oder S3.",
                        "Where backups go, e.g. Proxmox Backup Server, Restic, Borg or S3.")),
    "alert": (T("Alarm", "Alert"),
              T("Eine kritische Meldung, die jemand bestätigen muss. Bleibt sie unbestätigt, wird die nächste Person "
                "gerufen.",
                "A critical notification that someone has to acknowledge. If it stays unacknowledged, the next person "
                "is called.")),
    "role": (T("Rolle", "Role"),
             T("Was ein Benutzer darf: Betrachter (nur ansehen), Operator (Aufträge starten), Admin (alles).",
               "What a user may do: viewer (look only), operator (start jobs), admin (everything).")),
    "token": (T("Token", "Token"),
              T("Ein langes Passwort für Programme – z. B. damit sich ein Agent anmelden oder ein Skript die API nutzen "
                "kann. Wie ein Passwort geheim halten.",
                "A long password for programs – e.g. so an agent can register or a script can use the API. Keep it "
                "secret like a password.")),
    "mfa": (T("Zwei-Faktor-Anmeldung (2FA)", "Two-factor login (2FA)"),
            T("Zusätzlich zum Passwort ein Code aus einer App oder per E-Mail. Schützt, falls das Passwort bekannt wird.",
              "In addition to the password, a code from an app or by e-mail. Protects you if the password leaks.")),
}

FAQ: tuple = (
    (T("Wie nehme ich die erste Maschine auf?", "How do I add the first machine?"),
     T("Bereitstellen → Maschinen aufnehmen. Den Befehl kopieren und auf der Maschine als root (Linux) bzw. in einer "
       "PowerShell „Als Administrator“ (Windows) ausführen. Nach einer Minute ist sie da.",
       "Deploy → Add machines. Copy the command and run it on the machine as root (Linux) or in a PowerShell “as "
       "administrator” (Windows). After a minute it shows up."), "/provisioning"),
    (T("Wie installiere ich Updates auf allen Servern?", "How do I install updates on all servers?"),
     T("Maschinen → Server → „Verwalten“ → Maschinen auswählen → „Updates installieren“. Oder Updates & Jobs → Jobs → "
       "„Massenaktion“.",
       "Machines → Servers → “Manage” → select machines → “Install updates”. Or Updates & jobs → Jobs → “Bulk action”."),
     "/servers"),
    (T("Wie laufen Updates automatisch?", "How do updates run automatically?"),
     T("Updates & Jobs → Zeitpläne → „Zeitplan“: Aktion „Updates installieren“, nur Sicherheitsupdates, jede Nacht. "
       "Mit einem Wartungsfenster legst du fest, wann Neustarts erlaubt sind.",
       "Updates & jobs → Schedules → “Schedule”: action “Install updates”, security updates only, every night. A "
       "maintenance window defines when reboots are allowed."), "/schedules"),
    (T("Wie bekomme ich Meldungen per E-Mail oder aufs Handy?", "How do I get notifications by e-mail or on my phone?"),
     T("Verwaltung → Benachrichtigungen: einen Dienst wählen (E-Mail, Telegram, ntfy, App …), einrichten, „Test senden“, "
       "einschalten.",
       "Administration → Notifications: choose a service (e-mail, Telegram, ntfy, app …), set it up, “Send test”, "
       "turn it on."), "/settings/notifications"),
    (T("Was bedeuten die Farben?", "What do the colors mean?"),
     T("Grün: alles in Ordnung. Gelb: etwas ist offen (z. B. Updates). Rot: offline, kritisch oder dringend. Grau: in "
       "Wartung oder nicht verbunden (bei Clients normal).",
       "Green: all fine. Yellow: something is open (e.g. updates). Red: offline, critical or urgent. Grey: in "
       "maintenance or not connected (normal for clients)."), ""),
    (T("Ein Server wird als „offline“ gemeldet – was tun?", "A server is reported as “offline” – what now?"),
     T("Prüfen, ob die Maschine läuft und im Netz ist. Läuft sie, den Agent-Dienst prüfen: „systemctl status "
       "syschecker-agent“. Geplante Neustarts über syschecker lösen keine Meldung aus.",
       "Check whether the machine is running and on the network. If it is, check the agent service: “systemctl status "
       "syschecker-agent”. Reboots planned via syschecker do not trigger a notification."), ""),
    (T("Ein Job ist fehlgeschlagen.", "A job has failed."),
     T("Updates & Jobs → Jobs → den Job öffnen und die Ausgabe lesen – dort steht der Grund. Ursache beheben, dann "
       "„erneut“ klicken.",
       "Updates & jobs → Jobs → open the job and read the output – it shows the reason. Fix the cause, then click "
       "“retry”."), "/jobs"),
    (T("Wo sehe ich, was passiert ist?", "Where do I see what happened?"),
     T("Alle Aktivitäten stehen unter Updates & Jobs → Jobs. Wer was in syschecker getan hat, steht im Audit-Log unter "
       "Verwaltung → Benutzer & Rollen.",
       "All activities are under Updates & jobs → Jobs. Who did what in syschecker is in the audit log under "
       "Administration → Users & roles."), "/jobs"),
    (T("Ändert syschecker Maschinen von selbst?", "Does syschecker change machines by itself?"),
     T("Nein. Geändert wird nur, was du startest oder per Zeitplan festlegst. Prüfungen (Grundschutz, CIS, Lücken) "
       "lesen nur. Proxmox-Nodes bekommen nie Updates oder automatische Aufträge.",
       "No. Only what you start or define in a schedule is changed. Checks (baseline, CIS, vulnerabilities) only read. "
       "Proxmox nodes never get updates or automatic jobs."), ""),
    (T("Wie gebe ich Kollegen Zugriff?", "How do I give colleagues access?"),
     T("Verwaltung → Benutzer & Rollen → „Neuer Benutzer“. Rolle „Betrachter“ darf nur ansehen, „Operator“ darf "
       "Aufträge starten, „Admin“ darf alles. Mit LDAP/SSO melden sich Kollegen mit dem Firmenkonto an. Für Zugang "
       "auf Zeit gibt es „Läuft ab“: Das Konto wird zu Tag und Uhrzeit deaktiviert oder gelöscht.",
       "Administration → Users & roles → “New user”. Role “viewer” may only look, “operator” may start jobs, “admin” "
       "may do everything. With LDAP/SSO colleagues log in with their company account. For temporary "
       "access use “Expires”: the account is disabled or deleted on the given date and time."), "/users"),
    (T("Wie sichere ich syschecker selbst?", "How do I back up syschecker itself?"),
     T("Verwaltung → Backup: tägliche Sicherung einschalten und einen zweiten Ort eintragen (SFTP, SMB, S3 …).",
       "Administration → Backup: turn on the daily backup and add a second location (SFTP, SMB, S3 …)."),
     "/settings/backup"),
    (T("Kann ich syschecker im Internet betreiben?", "Can I run syschecker on the internet?"),
     T("Ja – nur über HTTPS (Caddy aus der Installation holt ein Zertifikat), mit Zwei-Faktor-Anmeldung für alle Admins "
       "und starken Passwörtern. Fehlversuche bei der Anmeldung werden gebremst. Besser bleibt ein VPN davor.",
       "Yes – only via HTTPS (Caddy from the installation gets a certificate), with two-factor login for all admins and "
       "strong passwords. Failed login attempts are throttled. A VPN in front is still better."), ""),
)

START: tuple = (
    (T("Maschinen aufnehmen", "Add machines"),
     T("Den Agent auf deinen Servern und Rechnern installieren – ein Befehl je Maschine.",
       "Install the agent on your servers and computers – one command per machine."), "/provisioning"),
    (T("Benachrichtigungen einrichten", "Set up notifications"),
     T("Damit du erfährst, wenn etwas ausfällt oder Updates warten.", "So you find out when something fails or updates wait."),
     "/settings/notifications"),
    (T("Updates automatisch einspielen", "Install updates automatically"),
     T("Einen Zeitplan für nächtliche Sicherheitsupdates anlegen.", "Create a schedule for nightly security updates."),
     "/schedules"),
    (T("Täglich aufs Dashboard schauen", "Look at the dashboard daily"),
     T("Rot und gelb zuerst – ein Klick führt zu den betroffenen Maschinen.", "Red and yellow first – a click leads to the machines affected."),
     "/dashboard"),
    (T("syschecker sichern", "Back up syschecker"),
     T("Tägliches Backup mit Kopie an einem zweiten Ort.", "Daily backup with a copy at a second location."), "/settings/backup"),
)

ROLE_RANK = {"viewer": 0, "operator": 1, "admin": 2}


def key_for(path: str) -> str | None:
    """Hilfe-Eintrag zu einem Pfad: genauer Treffer, sonst der längste passende Anfang (``/settings/backup/…``)."""
    if path in PAGES:
        return path
    if path == "/":                       # Startseite = Serverliste
        return "/servers"
    best = None
    for key in PAGES:
        if (path.startswith(key.rstrip("/") + "/") or (key.endswith("/") and path.startswith(key))):
            if best is None or len(key) > len(best):
                best = key
    return best


def _page(key: str, p: Page, lang: str) -> dict:
    return {"key": key, "area": AREAS[p.area].get(lang), "title": p.title.get(lang), "what": p.what.get(lang),
            "steps": [s.get(lang) for s in p.steps], "tips": [t.get(lang) for t in p.tips],
            "terms": [{"key": k, "term": GLOSSARY[k][0].get(lang), "text": GLOSSARY[k][1].get(lang)} for k in p.terms],
            "links": [{"text": t.get(lang), "href": h} for t, h in p.links], "role": p.role,
            "href": "" if key.endswith("/") else key}


def for_path(path: str, lang: str = "de") -> dict | None:
    key = key_for(path)
    return _page(key, PAGES[key], lang) if key else None


def center(lang: str = "de", role: str = "viewer") -> dict:
    """Alles für die Hilfeseite – Bereiche nur mit Seiten, die die Rolle öffnen darf."""
    rank = ROLE_RANK.get(role or "viewer", 0)
    areas = []
    for area, title in AREAS.items():
        pages = [_page(k, p, lang) for k, p in PAGES.items()
                 if p.area == area and ROLE_RANK[p.role] <= rank and k not in ("/help", "/search")]
        if pages:
            areas.append({"key": area, "title": title.get(lang), "pages": pages})
    return {
        "areas": areas,
        "glossary": sorted(({"key": k, "term": t.get(lang), "text": d.get(lang)} for k, (t, d) in GLOSSARY.items()),
                           key=lambda g: g["term"].lower()),
        "faq": [{"q": q.get(lang), "a": a.get(lang), "href": h} for q, a, h in FAQ],
        "start": [{"title": t.get(lang), "text": x.get(lang), "href": h} for t, x, h in START],
    }


# Symbol je Bereich und je Seite (Seitenkopf, Menü) – Namen aus templates/_icons.html
AREA_ICONS = {"start": "grid", "machines": "server", "software": "package", "security": "shield", "jobs": "refresh",
              "proxmox": "cloud", "deploy": "zap", "admin": "settings"}
ICONS = {
    "/dashboard": "grid", "/reports": "file", "/about": "info", "/oncall": "bell", "/servers": "server", "/hosts/": "server",
    "/clients": "laptop", "/inventory": "clipboard", "/groups": "folder", "/teams": "users", "/git": "terminal",
    "/health": "chart", "/drift": "list", "/network": "network", "/discovery": "search", "/software": "package",
    "/packages": "package", "/apps/outdated": "arrow-up", "/kernels": "terminal", "/containers": "box", "/cron": "clock",
    "/baseline": "shield", "/cis": "clipboard", "/vulns": "bug", "/min-versions": "arrow-up", "/seclog": "list",
    "/accounts": "user", "/certs": "lock", "/files": "file", "/jobs": "list", "/rollouts": "send", "/changes": "edit",
    "/schedules": "clock", "/vms": "monitor", "/proxmox-health": "chart", "/backups": "hdd", "/vm-policies": "database",
    "/vm-templates": "box", "/plans": "plus", "/profiles": "file", "/package-catalog": "package", "/provisioning": "plus",
    "/users": "users", "/settings/auth": "key", "/settings/devices": "phone", "/settings/notifications": "bell",
    "/notifications": "mail", "/settings/log-forwarding": "send", "/settings/clients": "laptop",
    "/settings/health": "chart", "/settings/proxmox": "cloud", "/settings/windows": "monitor",
    "/settings/discovery": "search", "/settings/ipam": "network", "/settings/server": "globe", "/settings/backup": "hdd",
    "/settings/update": "refresh", "/setup": "settings", "/account": "user", "/search": "search", "/help": "help",
}


def page_meta(path: str) -> tuple[str, str]:
    """(Bereich, Symbol) zur Seite – für Farbe und Symbol im Seitenkopf; unbekannte Seiten: Übersicht."""
    key = key_for(path)
    if not key:
        return "start", ""
    area = PAGES[key].area
    return area, ICONS.get(key, AREA_ICONS[area])
