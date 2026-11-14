#!/usr/bin/env python3
"""Abnahmetest gegen eine echte syschecker-Installation mit Test-Proxmox.

Spielt die wichtigsten Abläufe einmal komplett durch – so, wie sie im Betrieb vorkommen:

  1. Verbindung     syschecker antwortet, Proxmox-Umgebung erreichbar
  2. Bauplan        neue VM aus Profil + Template bauen, bis der Agent verbunden ist
  3. Einrichtung    alle Einrichtungs-Jobs (Updates, Neustart, Aufräumen) laufen durch, keine offenen Fehler
  4. Job            „Inventar melden“ läuft in kurzer Zeit erfolgreich
  5. Abbrechen      laufender Job lässt sich abbrechen, der Agent arbeitet danach normal weiter
  6. Neustart       VM wird während eines Jobs neu gestartet – der Job bleibt nicht hängen
  7. Sicherung      (optional, --target1) Sicherung der Test-VM, bei externem Ziel (--target2) auch die Liste
                    „Zurückholen“ mit Befehlen
  8. Aufräumen      Test-VM, Host und Bauplan löschen (außer mit --keep)

Nur Python-Standardbibliothek. Braucht ein persönliches API-Token mit Rolle admin (Mein Konto → API-Tokens):

  export SYSCHECKER_TOKEN=sc_…
  python3 tools/abnahme.py --url http://10.20.1.124:8000 --cluster 1 --profile ubuntu-26.04.01 \\
      --ip 10.20.38.60/24 --gateway 10.20.38.254 --vlan 38

Die Ausgabe steht zusätzlich in abnahme-<Zeitpunkt>.log – diese Datei an den Entwickler schicken.
"""

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request


class Api:
    def __init__(self, url, token, insecure=False):
        self.url, self.token = url.rstrip("/"), token
        self.ctx = None
        if insecure:
            import ssl
            self.ctx = ssl._create_unverified_context()  # noqa: S323 – nur für Test-Installationen mit eigener CA

    def call(self, method, path, body=None, timeout=60):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.url + path, data=data, method=method, headers={
            "Authorization": "Bearer " + self.token, "Content-Type": "application/json",
            "Accept-Language": "de", "User-Agent": "syschecker-abnahme"})
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=self.ctx) as resp:
                raw = resp.read()
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", "replace")[:500]
            raise RuntimeError("HTTP %s bei %s %s: %s" % (e.code, method, path, detail)) from None

    get = lambda self, p, **k: self.call("GET", p, **k)            # noqa: E731
    post = lambda self, p, b=None, **k: self.call("POST", p, b if b is not None else {}, **k)  # noqa: E731
    delete = lambda self, p, **k: self.call("DELETE", p, **k)      # noqa: E731


class Failed(Exception):
    pass


class Abnahme:
    def __init__(self, args, api, out):
        self.a, self.api, self.out = args, api, out
        self.results = []
        self.plan_id = self.host_id = self.vmid = None
        self.hostname = args.hostname or "abn%s" % time.strftime("%m%d%H%M")
        self.cluster = args.cluster

    # -- Ausgabe ---------------------------------------------------------------
    def say(self, text):
        line = time.strftime("%H:%M:%S ") + text
        print(line, flush=True)
        self.out.write(line + "\n")
        self.out.flush()

    def step(self, name, func):
        t0 = time.time()
        self.say("▶ %s" % name)
        try:
            detail = func() or ""
            ok = True
        except Failed as e:
            ok, detail = False, str(e)
        except Exception as e:  # noqa: BLE001 – jeder Fehler ist ein Befund
            ok, detail = False, "%s: %s" % (type(e).__name__, e)
        dur = time.time() - t0
        self.results.append((name, ok, dur, detail))
        self.say("%s %s (%ds)%s" % ("✓" if ok else "✗", name, dur, " – " + detail if detail else ""))
        return ok

    def wait(self, what, check, timeout, every=10):
        """check() -> Ergebnis (truthy = fertig) oder None; wirft Failed bei endgültigem Fehler."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            res = check()
            if res:
                return res
            time.sleep(every)
        raise Failed("%s: nach %d min nicht erreicht" % (what, timeout // 60))

    # -- 1. Verbindung -----------------------------------------------------------
    def connection(self):
        about = self.api.get("/api/v1/about")
        ver = about.get("server", {}).get("version")
        clusters = self.api.get("/api/v1/proxmox/clusters")
        ids = {c.get("id"): c.get("name") for c in clusters}
        if self.cluster not in ids:
            raise Failed("Proxmox-Umgebung %s nicht gefunden – vorhanden: %s" % (self.cluster, ids))
        test = self.api.post("/api/v1/proxmox/clusters/%s/test" % self.cluster, timeout=120)
        if test.get("ok") is False:
            raise Failed("Proxmox-Verbindungstest: %s" % (test.get("error") or test))
        return "syschecker %s, Proxmox-Umgebung „%s“, Linux-Agent %s" % (
            ver, ids[self.cluster], about.get("linux_agent", {}).get("version"))

    # -- 2. Bauplan ----------------------------------------------------------------
    def build(self):
        net = {"ipv4": {"mode": "dhcp"}}
        if self.a.ip:
            net = {"ipv4": {"mode": "static", "address": self.a.ip, "gateway": self.a.gateway or ""}}
            if self.a.dns:
                net["dns"] = self.a.dns.split(",")
        if self.a.vlan:
            net["vlan"] = int(self.a.vlan)
        px = {"cluster": self.cluster}
        for key in ("node", "template", "bridge", "storage"):
            if getattr(self.a, key):
                px[key] = int(getattr(self.a, key)) if key == "template" else getattr(self.a, key)
        body = {"hostname": self.hostname, "method": "proxmox", "profile": self.a.profile, "network": net,
                "proxmox": px}
        res = self.api.post("/api/v1/plans", body, timeout=120)
        self.plan_id = res["plan_id"]
        self.say("  Bauplan #%s für %s angelegt" % (self.plan_id, self.hostname))
        shown = [0]

        def connected():
            p = self.api.get("/api/v1/plans/%s" % self.plan_id)
            lines = (p.get("log") or "").splitlines()
            for line in lines[shown[0]:]:
                self.say("  │ " + line)
            shown[0] = len(lines)
            self.vmid = ((p.get("plan") or {}).get("proxmox") or {}).get("vmid") or self.vmid
            if p.get("status") in ("fehlgeschlagen", "Fehler"):
                raise Failed("Bauplan fehlgeschlagen (Status %s)" % p.get("status"))
            if p.get("host_id"):
                self.host_id = p["host_id"]
                return p
            return None
        self.wait("Agent verbunden", connected, self.a.build_timeout * 60, every=15)
        return "VM %s, Host %s verbunden" % (self.vmid, self.host_id)

    # -- 3. Einrichtung --------------------------------------------------------------
    def setup(self):
        def done():
            jobs = self.api.get("/api/v1/jobs?host_id=%s&limit=100" % self.host_id)
            open_ = [j for j in jobs if j["status"] in ("pending", "running", "draft")]
            return jobs if not open_ else None
        jobs = self.wait("Einrichtungs-Jobs fertig", done, self.a.setup_timeout * 60, every=20)
        failed = [j for j in jobs if j["status"] == "failed" and not j.get("resolved_by")]
        summary = ", ".join("%s %s" % (j["type"], j["status"]) for j in reversed(jobs))
        self.say("  Jobs: " + summary)
        host = self.api.get("/api/v1/hosts/%s" % self.host_id)
        issues = [i.get("message") for i in host.get("issues") or [] if i.get("severity") == "critical"]
        if failed:
            raise Failed("fehlgeschlagen: %s" % ", ".join("#%s %s" % (j["id"], j["type"]) for j in failed))
        if issues:
            raise Failed("kritische Auffälligkeiten nach der Einrichtung: %s" % "; ".join(issues))
        return "%d Jobs erfolgreich, Agent %s, keine kritischen Auffälligkeiten" % (
            len(jobs), host.get("agent_version"))

    # -- Jobs ----------------------------------------------------------------------------
    def job(self, jtype, params=None):
        return self.api.post("/api/v1/hosts/%s/jobs" % self.host_id,
                             {"type": jtype, "params": params or {}, "immediate": True})["job_id"]

    def job_state(self, jid):
        return self.api.get("/api/v1/jobs/%s" % jid)

    def refresh_job(self):
        jid = self.job("refresh")
        j = self.wait("Inventar-Job fertig", lambda: (lambda x: x if x["status"] in ("success", "failed",
                                                                                       "cancelled") else None)(
            self.job_state(jid)), 300, every=5)
        if j["status"] != "success":
            raise Failed("Job #%s: %s – %s" % (jid, j["status"], (j.get("output") or "")[-300:]))
        return "Job #%s erfolgreich" % jid

    def cancel_job(self):
        # Funktionsprüfung auf einen Dienst, den es nicht gibt, mit Wartezeit: läuft garantiert eine Weile
        jid = self.job("verify", {"services": ["syschecker-abnahme-gibt-es-nicht"], "wait_seconds": 120})
        self.wait("Job läuft", lambda: self.job_state(jid)["status"] == "running" or None, 180, every=3)
        time.sleep(20)                                   # ein, zwei Lebenszeichen abwarten
        beat = self.job_state(jid).get("heartbeat_at")
        self.api.post("/api/v1/jobs/%s/cancel" % jid)
        j = self.job_state(jid)
        if j["status"] != "cancelled":
            raise Failed("Status nach dem Abbrechen: %s" % j["status"])
        # der Agent muss danach weiterarbeiten: ein neuer Job läuft durch
        nxt = self.job("refresh")
        j2 = self.wait("Agent arbeitet weiter", lambda: (lambda x: x if x["status"] in ("success", "failed")
                                                         else None)(self.job_state(nxt)), 300, every=5)
        if j2["status"] != "success":
            raise Failed("Folge-Job #%s: %s" % (nxt, j2["status"]))
        if self.job_state(jid)["status"] != "cancelled":
            raise Failed("abgebrochener Job #%s hat später doch ein Ergebnis bekommen" % jid)
        return "Job #%s abgebrochen%s, Folge-Job #%s erfolgreich" % (
            jid, "" if beat else " (Agent meldet keine Lebenszeichen je Job – älter als 0.11.19?)", nxt)

    def reboot_during_job(self):
        if not self.vmid:
            raise Failed("VM-ID unbekannt")
        jid = self.job("verify", {"services": ["syschecker-abnahme-gibt-es-nicht"], "wait_seconds": 240})
        self.wait("Job läuft", lambda: self.job_state(jid)["status"] == "running" or None, 180, every=3)
        self.api.post("/api/v1/proxmox/vms/%s/%s/actions" % (self.cluster, self.vmid), {"action": "reboot"})
        self.say("  VM %s wird während Job #%s neu gestartet" % (self.vmid, jid))
        j = self.wait("Job beendet (nicht hängengeblieben)", lambda: (lambda x: x if x["status"] != "running"
                                                                       else None)(self.job_state(jid)),
                      15 * 60, every=15)
        self.wait("Agent wieder online", lambda: self.api.get("/api/v1/hosts/%s" % self.host_id)
                  .get("status") == "online" or None, 10 * 60, every=15)
        why = (j.get("output") or "").strip().splitlines()[-1:] or [""]
        return "Job #%s endete als „%s“ – %s" % (jid, j["status"], why[0][:200])

    # -- Sicherung ---------------------------------------------------------------------
    def backup(self):
        body = {"name": "Abnahme %s" % self.hostname, "kind": "backup", "target": "vms:%s/%s" % (self.cluster,
                                                                                               self.vmid),
                "target1_id": int(self.a.target1), "keep": 1, "time": "03:33", "days": ["1"], "enabled": False}
        if self.a.target2:
            body["target2_id"] = int(self.a.target2)
            body["keep2"] = 1
        pid = self.api.post("/api/v1/vm-policies", body)["id"]
        try:
            self.api.post("/api/v1/vm-policies/%s/run" % pid)
            runs = self.wait("Sicherungslauf fertig", lambda: self.api.get("/api/v1/vm-policies/%s/runs" % pid)
                             or None, self.a.backup_timeout * 60, every=20)
            run = runs[0]
            if not run.get("ok"):
                raise Failed("Sicherung fehlgeschlagen: %s" % run.get("message"))
            detail = run.get("message") or "ok"
            if self.a.target2:
                inv = self.api.get("/api/v1/vm-backup-targets/%s/items?vmid=%s" % (self.a.target2, self.vmid))
                items = inv.get("items") or []
                if not items:
                    raise Failed("Zurückholen: das externe Ziel meldet keinen Stand dieser VM (Einrichtung auf den "
                                 "Nodes aktuell?)")
                if not items[0].get("restore_commands"):
                    raise Failed("Zurückholen: keine Befehle zum Stand %s" % items[0].get("id"))
                detail += "; am externen Ziel %d Stand/Stände, Befehle zum Zurückholen vorhanden" % len(items)
            return detail
        finally:
            try:
                self.api.delete("/api/v1/vm-policies/%s" % pid)
            except RuntimeError:
                pass

    # -- Aufräumen -------------------------------------------------------------------------
    def cleanup(self):
        done = []
        if self.vmid:
            q = urllib.parse.urlencode({"confirm_name": self.hostname, "delete_host": "true"})
            self.api.delete("/api/v1/proxmox/vms/%s/%s?%s" % (self.cluster, self.vmid, q), timeout=300)
            done.append("VM %s und Host gelöscht" % self.vmid)
        if self.plan_id:
            self.api.delete("/api/v1/plans/%s" % self.plan_id)
            done.append("Bauplan #%s gelöscht" % self.plan_id)
        return ", ".join(done)

    # -- Ablauf ----------------------------------------------------------------------------
    def run(self):
        ok = self.step("1 Verbindung", self.connection)
        if ok and self.step("2 Bauplan bis Agent verbunden", self.build):
            self.step("3 Einrichtung komplett", self.setup)
            self.step("4 Job „Inventar melden“", self.refresh_job)
            self.step("5 Laufenden Job abbrechen", self.cancel_job)
            if not self.a.skip_reboot:
                self.step("6 Neustart während eines Jobs", self.reboot_during_job)
            if self.a.target1:
                self.step("7 Sicherung%s" % (" mit externem Ziel" if self.a.target2 else ""), self.backup)
        if (self.plan_id or self.vmid) and not self.a.keep:
            self.step("8 Aufräumen", self.cleanup)
        elif self.a.keep:
            self.say("Test-VM bleibt stehen (--keep): %s, VM %s, Bauplan #%s" % (self.hostname, self.vmid,
                                                                                self.plan_id))
        self.say("")
        self.say("Ergebnis:")
        for name, ok, dur, detail in self.results:
            self.say("  %s %-38s %5ds  %s" % ("✓" if ok else "✗", name, dur, detail[:160]))
        failed = sum(1 for r in self.results if not r[1])
        self.say("%d von %d Schritten bestanden" % (len(self.results) - failed, len(self.results)))
        return failed == 0


def main(argv=None):
    p = argparse.ArgumentParser(description="Abnahmetest gegen eine echte syschecker-Installation mit "
                                            "Test-Proxmox (legt eine Test-VM an und löscht sie danach).")
    p.add_argument("--url", required=True, help="Adresse von syschecker, z. B. http://10.20.1.124:8000")
    p.add_argument("--token", default=os.environ.get("SYSCHECKER_TOKEN", ""),
                   help="API-Token (Rolle admin); besser über die Umgebungsvariable SYSCHECKER_TOKEN")
    p.add_argument("--cluster", type=int, required=True, help="ID der Test-Proxmox-Umgebung in syschecker")
    p.add_argument("--profile", required=True, help="Profil für die Test-VM, z. B. ubuntu-26.04.01")
    p.add_argument("--template", help="Template-VMID (leer = aus dem Profil)")
    p.add_argument("--node", help="Proxmox-Node (leer = Standard der Umgebung)")
    p.add_argument("--bridge", help="Bridge (leer = Standard der Umgebung)")
    p.add_argument("--storage", help="Storage für die Platte (leer = Standard der Umgebung)")
    p.add_argument("--vlan", help="VLAN-Tag")
    p.add_argument("--ip", help="feste IPv4 mit Präfix, z. B. 10.20.38.60/24 (leer = DHCP)")
    p.add_argument("--gateway", help="Gateway bei fester IPv4")
    p.add_argument("--dns", help="DNS-Server, mit Komma getrennt")
    p.add_argument("--hostname", help="Name der Test-VM (Standard: abnMMTTHHMM)")
    p.add_argument("--target1", help="ID eines Sicherungsziels (Proxmox-Storage) – sonst kein Sicherungstest")
    p.add_argument("--target2", help="ID eines externen Ziels (S3, Restic …) als zweiter Ort")
    p.add_argument("--skip-reboot", action="store_true", help="Neustart-Test auslassen")
    p.add_argument("--keep", action="store_true", help="Test-VM, Host und Bauplan nicht löschen")
    p.add_argument("--insecure", action="store_true", help="TLS-Zertifikat nicht prüfen (nur Testnetz)")
    p.add_argument("--build-timeout", type=int, default=30, help="Minuten bis der Agent verbunden sein muss")
    p.add_argument("--setup-timeout", type=int, default=60, help="Minuten für die Einrichtungs-Jobs")
    p.add_argument("--backup-timeout", type=int, default=60, help="Minuten für den Sicherungslauf")
    a = p.parse_args(argv)
    if not a.token:
        p.error("API-Token fehlt: export SYSCHECKER_TOKEN=sc_… (Mein Konto → API-Tokens, Rolle admin)")
    logname = "abnahme-%s.log" % time.strftime("%Y%m%d-%H%M%S")
    with open(logname, "w") as out:
        ok = Abnahme(a, Api(a.url, a.token, a.insecure), out).run()
    print("\nProtokoll: %s" % os.path.abspath(logname))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
