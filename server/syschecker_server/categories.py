"""Software-Kategorien: ordnet Pakete und Container-Images Kategorien zu (Webserver, Datenbank …),
damit sich vergleichen lässt, welche Software einer Kategorie wo in welcher Version läuft.

Muster (eins pro Zeile, Shell-Wildcards):
    nginx              Paketname
    postgresql-[0-9]*  Paketname mit Wildcard
    image:*frigate*    Container-Image (Repository ohne Tag)
"""

from __future__ import annotations

import fnmatch
import re

DEFAULT_CATEGORIES = [
    ("Webserver / Proxy", "nginx\napache2\nhttpd\ncaddy\nlighttpd\nhaproxy\ntraefik\nsquid\nvarnish\n"
     "image:*nginx*\nimage:*traefik*\nimage:*caddy*\nimage:*haproxy*\nimage:httpd"),
    ("Datenbank", "postgresql-[0-9]*\npostgresql-server\nmysql-server*\nmariadb-server*\nredis-server\nredis\n"
     "mongodb-org-server\nmongod*\ninfluxdb*\nvalkey*\nmemcached\nimage:*postgres*\nimage:*mariadb*\n"
     "image:*mysql*\nimage:*redis*\nimage:*mongo*\nimage:*influxdb*\nimage:*valkey*"),
    ("Container / Virtualisierung", "docker-ce\ndocker.io\nmoby-engine\npodman\ncontainerd\ncontainerd.io\n"
     "qemu-kvm\nqemu-system-x86\nlibvirt-daemon*\nlxc\nlxd\nincus\nkubelet\nk3s*\nproxmox-ve\npve-manager"),
    ("Monitoring / Logging", "prometheus\nprometheus-node-exporter\nnode_exporter\nzabbix-agent*\ntelegraf\n"
     "grafana\nnetdata\nicinga2\ncheckmk-agent\ncheck-mk-agent\nfilebeat\nfluent-bit\npromtail\nalloy\n"
     "wazuh-agent\nimage:*grafana*\nimage:*prometheus*\nimage:*loki*\nimage:*uptime-kuma*"),
    ("Sicherheit / Firewall", "fail2ban\nufw\nfirewalld\nnftables\ncrowdsec*\nclamav*\naide\nauditd\naudit\n"
     "apparmor\nselinux-policy*\nrkhunter\nlynis\nunattended-upgrades\ndnf-automatic"),
    ("Fernzugriff / VPN", "openssh-server\nxrdp\nwireguard*\nwireguard-tools\nopenvpn\ntailscale\n"
     "zerotier-one\nnetbird\ntigervnc*\nx11vnc\ncockpit\nimage:*wireguard*\nimage:*headscale*"),
    ("Backup", "borgbackup\nborg\nrestic\nrsnapshot\nbacula*\nbareos*\nduplicity\nveeam*\nproxmox-backup-client\n"
     "rclone\nimage:*restic*\nimage:*borg*\nimage:*duplicati*"),
    ("Mail", "postfix\nexim4*\nsendmail\ndovecot-core\ndovecot\nopendkim\nrspamd\nimage:*mailcow*\nimage:*postfix*"),
    ("Laufzeiten / Sprachen", "python3\nnodejs\nopenjdk-*-jre*\nopenjdk-*-jdk\njava-*-openjdk\ngolang*\nphp[0-9]*-cli\n"
     "php-cli\nphp-fpm\nphp[0-9]*-fpm\nruby\ndotnet-runtime-*\naspnetcore-runtime-*"),
    ("Verzeichnisdienst / Auth", "sssd\nrealmd\nwinbind\nsamba\nfreeipa-client\nipa-client\nkrb5-user\n"
     "krb5-workstation\nslapd\nopenldap-servers\nimage:*keycloak*\nimage:*authentik*"),
    ("Zeit / NTP", "chrony\nntp\nntpsec\nsystemd-timesyncd\nopenntpd"),
    ("Video / NVR / Smart Home", "frigate\nmotion\nzoneminder\nmosquitto\nimage:*frigate*\nimage:*mosquitto*\n"
     "image:*home-assistant*\nimage:*homeassistant*\nimage:*zigbee2mqtt*\nimage:*scrypted*\nimage:*shinobi*"),
]


def parse_patterns(text: str) -> tuple[re.Pattern | None, re.Pattern | None]:
    pkgs, imgs = [], []
    for line in (text or "").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("image:"):
            imgs.append(fnmatch.translate(line[6:].strip()))
        else:
            pkgs.append(fnmatch.translate(line))
    return (re.compile("|".join(pkgs)) if pkgs else None, re.compile("|".join(imgs)) if imgs else None)


def image_repo(ref: str) -> str:
    ref = (ref or "").split("@", 1)[0]
    last = ref.rsplit("/", 1)[-1]
    if ":" in last:
        ref = ref[: len(ref) - len(last)] + last.split(":", 1)[0]
    for prefix in ("docker.io/library/", "docker.io/"):
        if ref.startswith(prefix):
            ref = ref[len(prefix):]
    return ref


def image_tag(ref: str) -> str:
    last = (ref or "").split("@", 1)[0].rsplit("/", 1)[-1]
    return last.split(":", 1)[1] if ":" in last else "latest"


def match_host(categories: list[dict], packages: list[dict], containers: list[dict]) -> list[tuple]:
    """Liefert (Kategorie, Software, Version, Quelle) für einen Host."""
    rows = []
    for cat in categories:
        pkg_re, img_re = parse_patterns(cat["patterns"])
        if pkg_re:
            for p in packages:
                if pkg_re.fullmatch(p["name"]):
                    rows.append((cat["name"], p["name"], p["version"], "package"))
        if img_re:
            for c in containers:
                repo = image_repo(c.get("image") or "")
                if repo and img_re.fullmatch(repo):
                    rows.append((cat["name"], repo, image_tag(c.get("image") or ""), "container:" + c["name"]))
    return rows


def recompute(db, host_id: str | None = None) -> None:
    """Berechnet die Kategorie-Zuordnung für einen oder alle Hosts neu."""
    cats = db.query("SELECT name, patterns FROM categories ORDER BY sort_order, name")
    hosts = [host_id] if host_id else [h["id"] for h in db.query("SELECT id FROM hosts")]
    for hid in hosts:
        pkgs = db.query("SELECT name, version FROM packages WHERE host_id = ?", (hid,))
        cts = db.query("SELECT name, image FROM containers WHERE host_id = ?", (hid,))
        rows = match_host(cats, pkgs, cts)
        with db.tx() as c:
            c.execute("DELETE FROM host_software WHERE host_id = ?", (hid,))
            c.executemany("INSERT OR IGNORE INTO host_software(host_id, category, name, version, source) "
                          "VALUES(?, ?, ?, ?, ?)", [(hid, *r) for r in rows])


def seed_defaults(db) -> None:
    if db.one("SELECT COUNT(*) AS n FROM categories")["n"]:
        return
    for i, (name, patterns) in enumerate(DEFAULT_CATEGORIES):
        db.execute("INSERT INTO categories(name, patterns, sort_order) VALUES(?, ?, ?)", (name, patterns, i * 10))
