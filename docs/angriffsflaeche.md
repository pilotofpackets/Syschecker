# Angriffsfläche – alle HTTP-Routen

Automatisch erzeugt aus den Routen des Servers (`python tools/gen_attack_surface.py`) – nicht von Hand ändern. Gehört zu [sicherheitstest.md](sicherheitstest.md).

*erreichbar über*: In Docker beantwortet der Container **ingest** nur die Agent- und Installer-Pfade (von überall, auch aus dem Maschinennetz), **web** alles – aber nur aus `SYSCHECKER_ADMIN_NETS` ([architektur.md](architektur.md)). *Rolle*: viewer < operator < admin; zusätzlich gelten die Rechte pro Hostgruppe. Schreibende Web-Anfragen (POST) mit fremdem `Origin` lehnt der Server ab (CSRF).

**821 Routen**, davon 481 schreibend · 6 für Agents · 51 ohne Benutzer-Anmeldung (eigene Prüfung oder öffentlich) · 426 API · 338 Weboberfläche.

## Ohne Benutzer-Anmeldung (eigene Prüfung oder öffentlich) – besonders genau testen

| Methode | Pfad | erreichbar über | Prüfung |
|---|---|---|---|
| POST | `/account/language` | web | wirkt nur mit Sitzung (ohne: nur Cookie für die Anmeldeseite bzw. 401) |
| POST | `/account/theme` | web | wirkt nur mit Sitzung (ohne: nur Cookie für die Anmeldeseite bzw. 401) |
| POST | `/account/timezone` | web | wirkt nur mit Sitzung (ohne: nur Cookie für die Anmeldeseite bzw. 401) |
| GET | `/agent/syschecker_agent.py.sig` | ingest + web | öffentlich: feste Dateiliste, Agent-Code und Signatur ohne Geheimnisse |
| GET | `/agent/{filename}` | ingest + web | öffentlich: feste Dateiliste, Agent-Code und Signatur ohne Geheimnisse |
| GET | `/api/docs` | web | öffentlich (nur aus Admin-Netzen): API-Beschreibung |
| POST | `/api/v1/agent/enroll` | ingest + web | Registrierungs-, Einmal- oder Bauplan-Token im Body |
| GET | `/api/v1/app/info` | web | öffentlich: Name und Version für die Kopplung der App |
| POST | `/api/v1/auth/login` | web | Benutzername + Passwort (+ 2FA), Sperren nach Fehlversuchen |
| POST | `/api/v1/updater/backup` | web | Updater-Token (`upd_…`, nur SHA-256 gespeichert) |
| GET | `/api/v1/updater/poll` | web | Updater-Token (`upd_…`, nur SHA-256 gespeichert) |
| POST | `/api/v1/updater/status` | web | Updater-Token (`upd_…`, nur SHA-256 gespeichert) |
| DELETE | `/api/v1/vms/{plan_id}` | web | API-Token, Prüfung im Code: Admin oder Besteller (operator) |
| POST | `/api/v1/vms/{plan_id}/rebuild` | web | API-Token, Prüfung im Code: Admin oder Besteller (operator) |
| POST | `/api/v1/windows/setup` | ingest + web | Bauplan-Token (SMBIOS-Seriennummer der VM) |
| POST | `/api/v1/windows/setup/log` | ingest + web | Bauplan-Token (SMBIOS-Seriennummer der VM) |
| GET | `/boot` | web | öffentlich (Boot-Dateien, nur Lesen; Installationsnetz) |
| GET | `/ca.crt` | ingest + web | öffentlich: CA-Zertifikat (öffentlicher Teil) |
| GET | `/healthz` | ingest + web | öffentlich: Lebenszeichen ohne Inhalt |
| GET | `/install.sh` | ingest + web | Registrierungs-Token als Parameter (Skript ohne Geheimnisse) |
| GET | `/login` | web | Anmeldeseite: Passwort, 2FA, LDAP, SSO; Sperren nach Fehlversuchen |
| POST | `/login` | web | Anmeldeseite: Passwort, 2FA, LDAP, SSO; Sperren nach Fehlversuchen |
| POST | `/login/2fa` | web | Anmeldeseite: Passwort, 2FA, LDAP, SSO; Sperren nach Fehlversuchen |
| GET | `/login/sso` | web | Anmeldeseite: Passwort, 2FA, LDAP, SSO; Sperren nach Fehlversuchen |
| GET | `/login/sso/callback` | web | Anmeldeseite: Passwort, 2FA, LDAP, SSO; Sperren nach Fehlversuchen |
| POST | `/logout` | web | beendet die eigene Sitzung |
| GET | `/macos/agent-version` | ingest + web | öffentlich: Installer/Agent/Signatur ohne Geheimnisse (Token nur im Aufruf des Admins) |
| GET | `/macos/install.sh` | ingest + web | öffentlich: Installer/Agent/Signatur ohne Geheimnisse (Token nur im Aufruf des Admins) |
| GET | `/macos/syschecker-agent.js` | ingest + web | öffentlich: Installer/Agent/Signatur ohne Geheimnisse (Token nur im Aufruf des Admins) |
| GET | `/macos/syschecker-agent.js.sig` | ingest + web | öffentlich: Installer/Agent/Signatur ohne Geheimnisse (Token nur im Aufruf des Admins) |
| GET | `/openapi.json` | web | öffentlich (nur aus Admin-Netzen): API-Beschreibung |
| POST | `/provision/firstboot` | ingest + web | Bereitstellungs-/Bauplan-Token im Pfad |
| POST | `/provision/{token}/base-done` | ingest + web | Bereitstellungs-/Bauplan-Token im Pfad |
| GET | `/provision/{token}/cloud-init/{profile}` | ingest + web | Bereitstellungs-/Bauplan-Token im Pfad |
| POST | `/provision/{token}/done` | ingest + web | Bereitstellungs-/Bauplan-Token im Pfad |
| GET | `/provision/{token}/hostname` | ingest + web | Bereitstellungs-/Bauplan-Token im Pfad |
| GET | `/provision/{token}/installer/{profile}` | ingest + web | Bereitstellungs-/Bauplan-Token im Pfad |
| GET | `/provision/{token}/ipxe` | ingest + web | Bereitstellungs-/Bauplan-Token im Pfad |
| GET | `/provision/{token}/ipxe/{profile}` | ingest + web | Bereitstellungs-/Bauplan-Token im Pfad |
| GET | `/provision/{token}/kickstart/{profile}/{mac}` | ingest + web | Bereitstellungs-/Bauplan-Token im Pfad |
| GET | `/provision/{token}/late.sh` | ingest + web | Bereitstellungs-/Bauplan-Token im Pfad |
| GET | `/provision/{token}/nocloud/{profile}/{mac}/meta-data` | ingest + web | Bereitstellungs-/Bauplan-Token im Pfad |
| GET | `/provision/{token}/nocloud/{profile}/{mac}/user-data` | ingest + web | Bereitstellungs-/Bauplan-Token im Pfad |
| GET | `/provision/{token}/nocloud/{profile}/{mac}/vendor-data` | ingest + web | Bereitstellungs-/Bauplan-Token im Pfad |
| GET | `/provision/{token}/preseed/{profile}/{mac}` | ingest + web | Bereitstellungs-/Bauplan-Token im Pfad |
| GET | `/static` | web | statische Dateien |
| GET | `/static/app-{lang}.js` | web | statische Dateien |
| GET | `/windows/agent-version` | ingest + web | öffentlich: Installer/Agent/Signatur ohne Geheimnisse (Token nur im Aufruf des Admins) |
| GET | `/windows/install-agent.ps1` | ingest + web | öffentlich: Installer/Agent/Signatur ohne Geheimnisse (Token nur im Aufruf des Admins) |
| GET | `/windows/syschecker-agent.ps1` | ingest + web | öffentlich: Installer/Agent/Signatur ohne Geheimnisse (Token nur im Aufruf des Admins) |
| GET | `/windows/syschecker-agent.ps1.sig` | ingest + web | öffentlich: Installer/Agent/Signatur ohne Geheimnisse (Token nur im Aufruf des Admins) |

## Agents (Agent-Token je Host)

| Methode | Pfad | erreichbar über | Rolle |
|---|---|---|---|
| POST | `/api/v1/agent/cis` | ingest + web | Host |
| GET | `/api/v1/agent/cis/content/{product}` | ingest + web | Host |
| GET | `/api/v1/agent/jobs` | ingest + web | Host |
| POST | `/api/v1/agent/jobs/{job_id}` | ingest + web | Host |
| GET | `/api/v1/agent/ping` | ingest + web | Host |
| POST | `/api/v1/agent/report` | ingest + web | Host |

## REST-API (API-Token `sc_…`, App-Geräte-Token oder Sitzung)

| Methode | Pfad | erreichbar über | Rolle |
|---|---|---|---|
| GET | `/api/v1/about` | web | viewer |
| GET | `/api/v1/account` | web | angemeldet |
| PATCH | `/api/v1/account` | web | angemeldet |
| GET | `/api/v1/account/2fa` | web | angemeldet |
| POST | `/api/v1/account/2fa/disable` | web | angemeldet |
| POST | `/api/v1/account/2fa/email/confirm` | web | angemeldet |
| POST | `/api/v1/account/2fa/email/start` | web | angemeldet |
| POST | `/api/v1/account/2fa/recovery-codes` | web | angemeldet |
| POST | `/api/v1/account/2fa/totp/confirm` | web | angemeldet |
| POST | `/api/v1/account/2fa/totp/start` | web | angemeldet |
| GET | `/api/v1/account/devices` | web | angemeldet |
| DELETE | `/api/v1/account/devices/{device_id}` | web | angemeldet |
| GET | `/api/v1/account/pairing` | web | angemeldet |
| GET | `/api/v1/account/tokens` | web | angemeldet |
| POST | `/api/v1/account/tokens` | web | angemeldet |
| DELETE | `/api/v1/account/tokens/{token_id}` | web | angemeldet |
| GET | `/api/v1/accounts` | web | viewer |
| GET | `/api/v1/alerts` | web | viewer |
| GET | `/api/v1/alerts/{aid}` | web | viewer |
| POST | `/api/v1/alerts/{aid}/ack` | web | viewer |
| POST | `/api/v1/alerts/{aid}/resolve` | web | viewer |
| GET | `/api/v1/app/device` | web | angemeldet |
| PATCH | `/api/v1/app/device` | web | angemeldet |
| GET | `/api/v1/app/events` | web | angemeldet |
| GET | `/api/v1/app/feed` | web | angemeldet |
| GET | `/api/v1/app/stream` | web | angemeldet |
| POST | `/api/v1/apps/catalog/sync` | web | admin |
| GET | `/api/v1/apps/outdated` | web | viewer |
| POST | `/api/v1/apps/outdated/remind` | web | operator |
| POST | `/api/v1/apps/outdated/update` | web | operator |
| GET | `/api/v1/audit` | web | admin |
| POST | `/api/v1/auth/logout` | web | angemeldet |
| GET | `/api/v1/backups` | web | admin |
| POST | `/api/v1/backups` | web | admin |
| GET | `/api/v1/backups/coverage` | web | viewer |
| DELETE | `/api/v1/backups/{name}` | web | admin |
| GET | `/api/v1/backups/{name}` | web | admin |
| GET | `/api/v1/baseline` | web | viewer |
| GET | `/api/v1/certs` | web | viewer |
| GET | `/api/v1/changes` | web | viewer |
| POST | `/api/v1/changes` | web | operator |
| GET | `/api/v1/changes/{cid}` | web | viewer |
| GET | `/api/v1/cis` | web | viewer |
| GET | `/api/v1/cis.csv` | web | viewer |
| POST | `/api/v1/cis/content/download` | web | admin |
| POST | `/api/v1/cis/content/upload` | web | admin |
| DELETE | `/api/v1/cis/content/{product}` | web | admin |
| GET | `/api/v1/cis/exceptions` | web | viewer |
| DELETE | `/api/v1/cis/exceptions/{rule}` | web | admin |
| PUT | `/api/v1/cis/exceptions/{rule}` | web | admin |
| GET | `/api/v1/cis/rules/{product}/{rule}` | web | viewer |
| POST | `/api/v1/cis/scan-all` | web | operator |
| GET | `/api/v1/clients` | web | viewer |
| GET | `/api/v1/clients/enroll` | web | admin |
| GET | `/api/v1/clients/gpo-script` | web | admin |
| POST | `/api/v1/clients/push` | web | operator |
| POST | `/api/v1/clients/push/hostkey` | web | operator |
| GET | `/api/v1/clients/push/key` | web | operator |
| POST | `/api/v1/clients/push/key/rotate` | web | admin |
| GET | `/api/v1/clients/pushes` | web | viewer |
| GET | `/api/v1/clients/pushes/{push_id}` | web | viewer |
| GET | `/api/v1/clients/stats` | web | viewer |
| POST | `/api/v1/clients/token/rotate` | web | admin |
| GET | `/api/v1/containers` | web | viewer |
| GET | `/api/v1/cron` | web | viewer |
| GET | `/api/v1/devices` | web | admin |
| DELETE | `/api/v1/devices/{device_id}` | web | admin |
| GET | `/api/v1/diagnose-topics` | web | viewer |
| GET | `/api/v1/discovery/devices` | web | viewer |
| PATCH | `/api/v1/discovery/devices/{device_id}` | web | operator |
| POST | `/api/v1/discovery/run` | web | operator |
| GET | `/api/v1/discovery/sources` | web | viewer |
| GET | `/api/v1/drift` | web | viewer |
| GET | `/api/v1/exports` | web | viewer |
| GET | `/api/v1/exports/{kind}` | web | viewer |
| GET | `/api/v1/files` | web | viewer |
| DELETE | `/api/v1/files/patterns` | web | admin |
| GET | `/api/v1/files/patterns` | web | viewer |
| PUT | `/api/v1/files/patterns` | web | admin |
| GET | `/api/v1/git-projects` | web | viewer |
| POST | `/api/v1/git-projects/bulk` | web | operator |
| DELETE | `/api/v1/git-projects/{pid}` | web | admin |
| GET | `/api/v1/git-projects/{pid}` | web | viewer |
| PUT | `/api/v1/git-projects/{pid}` | web | admin |
| POST | `/api/v1/git-projects/{pid}/check` | web | operator |
| POST | `/api/v1/git-projects/{pid}/clone` | web | admin |
| POST | `/api/v1/git-projects/{pid}/detach` | web | admin |
| POST | `/api/v1/git-projects/{pid}/keygen` | web | admin |
| POST | `/api/v1/git-projects/{pid}/pull` | web | operator |
| POST | `/api/v1/git-projects/{pid}/run-script` | web | operator |
| GET | `/api/v1/git-sets` | web | viewer |
| POST | `/api/v1/git-sets` | web | admin |
| DELETE | `/api/v1/git-sets/{sid}` | web | admin |
| GET | `/api/v1/git-sets/{sid}` | web | viewer |
| PUT | `/api/v1/git-sets/{sid}` | web | admin |
| POST | `/api/v1/git-sets/{sid}/clone` | web | admin |
| POST | `/api/v1/git-sets/{sid}/hosts` | web | admin |
| POST | `/api/v1/git-sets/{sid}/{action}` | web | operator |
| GET | `/api/v1/groups` | web | viewer |
| POST | `/api/v1/groups` | web | admin |
| POST | `/api/v1/groups/preview` | web | admin |
| DELETE | `/api/v1/groups/{gid}` | web | admin |
| GET | `/api/v1/groups/{gid}` | web | viewer |
| PUT | `/api/v1/groups/{gid}` | web | admin |
| DELETE | `/api/v1/groups/{gid}/maintenance` | web | operator |
| POST | `/api/v1/groups/{gid}/maintenance` | web | operator |
| PUT | `/api/v1/groups/{gid}/team` | web | admin |
| GET | `/api/v1/health` | web | viewer |
| GET | `/api/v1/hosts` | web | viewer |
| DELETE | `/api/v1/hosts/{host_id}` | web | admin |
| GET | `/api/v1/hosts/{host_id}` | web | viewer |
| PATCH | `/api/v1/hosts/{host_id}` | web | operator |
| GET | `/api/v1/hosts/{host_id}/accounts` | web | viewer |
| POST | `/api/v1/hosts/{host_id}/apply/{what}` | web | operator |
| GET | `/api/v1/hosts/{host_id}/apps/outdated` | web | viewer |
| PATCH | `/api/v1/hosts/{host_id}/asset` | web | operator |
| GET | `/api/v1/hosts/{host_id}/baseline` | web | viewer |
| POST | `/api/v1/hosts/{host_id}/baseline/exceptions` | web | operator |
| DELETE | `/api/v1/hosts/{host_id}/baseline/exceptions/{check_id}` | web | operator |
| GET | `/api/v1/hosts/{host_id}/cis` | web | viewer |
| GET | `/api/v1/hosts/{host_id}/cis.csv` | web | viewer |
| DELETE | `/api/v1/hosts/{host_id}/cis/exceptions/{rule}` | web | operator |
| PUT | `/api/v1/hosts/{host_id}/cis/exceptions/{rule}` | web | operator |
| POST | `/api/v1/hosts/{host_id}/cis/scan` | web | operator |
| GET | `/api/v1/hosts/{host_id}/cron` | web | viewer |
| POST | `/api/v1/hosts/{host_id}/cron/{entry_id}` | web | operator |
| GET | `/api/v1/hosts/{host_id}/desired` | web | viewer |
| GET | `/api/v1/hosts/{host_id}/diagnose` | web | viewer |
| POST | `/api/v1/hosts/{host_id}/diagnose` | web | operator |
| POST | `/api/v1/hosts/{host_id}/dns` | web | operator |
| GET | `/api/v1/hosts/{host_id}/events` | web | viewer |
| GET | `/api/v1/hosts/{host_id}/export` | web | angemeldet |
| GET | `/api/v1/hosts/{host_id}/files` | web | viewer |
| POST | `/api/v1/hosts/{host_id}/fix` | web | operator |
| GET | `/api/v1/hosts/{host_id}/git-projects` | web | viewer |
| POST | `/api/v1/hosts/{host_id}/git-projects` | web | admin |
| POST | `/api/v1/hosts/{host_id}/git-projects/clone` | web | admin |
| PUT | `/api/v1/hosts/{host_id}/git-roots` | web | admin |
| GET | `/api/v1/hosts/{host_id}/groups` | web | viewer |
| PUT | `/api/v1/hosts/{host_id}/groups` | web | admin |
| GET | `/api/v1/hosts/{host_id}/health` | web | viewer |
| POST | `/api/v1/hosts/{host_id}/health/ignore` | web | operator |
| GET | `/api/v1/hosts/{host_id}/history` | web | viewer |
| GET | `/api/v1/hosts/{host_id}/inventory-events` | web | viewer |
| GET | `/api/v1/hosts/{host_id}/issues` | web | viewer |
| DELETE | `/api/v1/hosts/{host_id}/issues/ack` | web | operator |
| POST | `/api/v1/hosts/{host_id}/issues/ack` | web | operator |
| POST | `/api/v1/hosts/{host_id}/jobs` | web | operator |
| DELETE | `/api/v1/hosts/{host_id}/maintenance` | web | operator |
| POST | `/api/v1/hosts/{host_id}/maintenance` | web | operator |
| GET | `/api/v1/hosts/{host_id}/network` | web | viewer |
| POST | `/api/v1/hosts/{host_id}/nics` | web | operator |
| POST | `/api/v1/hosts/{host_id}/nics/remove` | web | operator |
| GET | `/api/v1/hosts/{host_id}/owner` | web | viewer |
| PUT | `/api/v1/hosts/{host_id}/owner` | web | operator |
| GET | `/api/v1/hosts/{host_id}/packages` | web | viewer |
| POST | `/api/v1/hosts/{host_id}/remind` | web | operator |
| POST | `/api/v1/hosts/{host_id}/role` | web | operator |
| POST | `/api/v1/hosts/{host_id}/root` | web | operator |
| GET | `/api/v1/hosts/{host_id}/services` | web | viewer |
| GET | `/api/v1/hosts/{host_id}/software` | web | viewer |
| POST | `/api/v1/hosts/{host_id}/ssh-password` | web | operator |
| POST | `/api/v1/hosts/{host_id}/time` | web | operator |
| GET | `/api/v1/hosts/{host_id}/trends` | web | viewer |
| GET | `/api/v1/hosts/{host_id}/vulns` | web | viewer |
| GET | `/api/v1/inventory` | web | viewer |
| POST | `/api/v1/inventory/import` | web | admin |
| GET | `/api/v1/ipam` | web | viewer |
| GET | `/api/v1/ipam/lookup` | web | viewer |
| GET | `/api/v1/ipam/networks/{network_id}/free` | web | operator |
| POST | `/api/v1/ipam/sync` | web | operator |
| GET | `/api/v1/jobs` | web | viewer |
| POST | `/api/v1/jobs/bulk` | web | operator |
| POST | `/api/v1/jobs/resolve-failed` | web | operator |
| DELETE | `/api/v1/jobs/{job_id}` | web | admin |
| GET | `/api/v1/jobs/{job_id}` | web | viewer |
| POST | `/api/v1/jobs/{job_id}/cancel` | web | operator |
| POST | `/api/v1/jobs/{job_id}/now` | web | operator |
| POST | `/api/v1/jobs/{job_id}/resolve` | web | operator |
| POST | `/api/v1/jobs/{job_id}/retry` | web | operator |
| POST | `/api/v1/jobs/{job_id}/run` | web | operator |
| GET | `/api/v1/kernels` | web | viewer |
| GET | `/api/v1/login-blocks` | web | admin |
| POST | `/api/v1/login-blocks/unlock` | web | admin |
| GET | `/api/v1/maintenance-windows` | web | viewer |
| POST | `/api/v1/maintenance-windows` | web | operator |
| DELETE | `/api/v1/maintenance-windows/{wid}` | web | operator |
| GET | `/api/v1/maintenance-windows/{wid}` | web | viewer |
| PUT | `/api/v1/maintenance-windows/{wid}` | web | operator |
| POST | `/api/v1/maintenance-windows/{wid}/disable` | web | operator |
| POST | `/api/v1/maintenance-windows/{wid}/enable` | web | operator |
| GET | `/api/v1/metrics` | web | viewer |
| GET | `/api/v1/min-versions` | web | viewer |
| POST | `/api/v1/min-versions` | web | admin |
| DELETE | `/api/v1/min-versions/{rule_id}` | web | admin |
| POST | `/api/v1/min-versions/{rule_id}/upgrade` | web | operator |
| GET | `/api/v1/network` | web | viewer |
| GET | `/api/v1/notifications` | web | admin |
| GET | `/api/v1/oncall` | web | viewer |
| PUT | `/api/v1/oncall` | web | admin |
| POST | `/api/v1/oncall/overrides` | web | viewer |
| DELETE | `/api/v1/oncall/overrides/{oid}` | web | viewer |
| GET | `/api/v1/package-catalog` | web | viewer |
| POST | `/api/v1/package-catalog-import` | web | admin |
| POST | `/api/v1/package-catalog-settings` | web | admin |
| GET | `/api/v1/package-catalog-suggestions` | web | viewer |
| POST | `/api/v1/package-catalog/search` | web | admin |
| GET | `/api/v1/package-catalog/search/hosts` | web | viewer |
| GET | `/api/v1/package-catalog/search/{job_id}` | web | viewer |
| POST | `/api/v1/package-catalog/search/{job_id}/add` | web | admin |
| DELETE | `/api/v1/package-catalog/{name}` | web | admin |
| PUT | `/api/v1/package-catalog/{name}` | web | admin |
| GET | `/api/v1/packages` | web | viewer |
| GET | `/api/v1/packages/{name}` | web | viewer |
| GET | `/api/v1/pbs` | web | viewer |
| POST | `/api/v1/pbs` | web | admin |
| DELETE | `/api/v1/pbs/{sid}` | web | admin |
| PUT | `/api/v1/pbs/{sid}` | web | admin |
| POST | `/api/v1/pbs/{sid}/check` | web | operator |
| GET | `/api/v1/pending` | web | admin |
| POST | `/api/v1/pending/{pid}/{action}` | web | admin |
| GET | `/api/v1/plans` | web | viewer |
| POST | `/api/v1/plans` | web | operator |
| GET | `/api/v1/plans/series/preview` | web | viewer |
| DELETE | `/api/v1/plans/{plan_id}` | web | operator |
| GET | `/api/v1/plans/{plan_id}` | web | viewer |
| PUT | `/api/v1/plans/{plan_id}` | web | operator |
| POST | `/api/v1/plans/{plan_id}/ipam` | web | operator |
| POST | `/api/v1/plans/{plan_id}/more` | web | operator |
| POST | `/api/v1/plans/{plan_id}/rebuild` | web | operator |
| POST | `/api/v1/plans/{plan_id}/reinstall` | web | operator |
| GET | `/api/v1/profiles` | web | angemeldet |
| DELETE | `/api/v1/profiles/{name}` | web | admin |
| GET | `/api/v1/profiles/{name}` | web | angemeldet |
| PUT | `/api/v1/profiles/{name}` | web | admin |
| POST | `/api/v1/profiles/{name}/apply-time` | web | admin |
| POST | `/api/v1/profiles/{name}/clear-password` | web | admin |
| GET | `/api/v1/provisioning/machines` | web | operator |
| POST | `/api/v1/provisioning/machines` | web | operator |
| DELETE | `/api/v1/provisioning/machines/{mac}` | web | operator |
| POST | `/api/v1/provisioning/machines/{mac}/reinstall` | web | operator |
| POST | `/api/v1/provisioning/mobile-enroll` | web | operator |
| GET | `/api/v1/provisioning/tokens` | web | admin |
| POST | `/api/v1/provisioning/tokens` | web | admin |
| POST | `/api/v1/provisioning/tokens/global/reveal` | web | admin |
| POST | `/api/v1/provisioning/tokens/rotate` | web | admin |
| DELETE | `/api/v1/provisioning/tokens/{token_id}` | web | admin |
| GET | `/api/v1/proxmox/choices` | web | operator |
| GET | `/api/v1/proxmox/clusters` | web | admin |
| POST | `/api/v1/proxmox/clusters` | web | admin |
| DELETE | `/api/v1/proxmox/clusters/{cluster_id}` | web | admin |
| GET | `/api/v1/proxmox/clusters/{cluster_id}` | web | admin |
| PUT | `/api/v1/proxmox/clusters/{cluster_id}` | web | admin |
| POST | `/api/v1/proxmox/clusters/{cluster_id}/test` | web | admin |
| GET | `/api/v1/proxmox/firstboot-snippet` | web | admin |
| GET | `/api/v1/proxmox/health` | web | viewer |
| POST | `/api/v1/proxmox/health/check` | web | operator |
| GET | `/api/v1/proxmox/health/settings` | web | viewer |
| PUT | `/api/v1/proxmox/health/settings` | web | admin |
| GET | `/api/v1/proxmox/restores/{rid}` | web | viewer |
| GET | `/api/v1/proxmox/safety` | web | admin |
| PUT | `/api/v1/proxmox/safety` | web | admin |
| GET | `/api/v1/proxmox/snapshots/cleanup` | web | viewer |
| GET | `/api/v1/proxmox/sync` | web | viewer |
| POST | `/api/v1/proxmox/sync` | web | operator |
| GET | `/api/v1/proxmox/vm-moves` | web | viewer |
| GET | `/api/v1/proxmox/vm-moves/{move_id}` | web | viewer |
| GET | `/api/v1/proxmox/vm-templates` | web | operator |
| POST | `/api/v1/proxmox/vm-templates` | web | admin |
| DELETE | `/api/v1/proxmox/vm-templates/{tid}` | web | admin |
| GET | `/api/v1/proxmox/vm-templates/{tid}` | web | operator |
| PUT | `/api/v1/proxmox/vm-templates/{tid}` | web | admin |
| GET | `/api/v1/proxmox/vms` | web | viewer |
| DELETE | `/api/v1/proxmox/vms/{cluster_id}/{vmid}` | web | admin |
| GET | `/api/v1/proxmox/vms/{cluster_id}/{vmid}` | web | viewer |
| POST | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/actions` | web | operator |
| POST | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/backup` | web | operator |
| POST | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/guest` | web | operator |
| PUT | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/ip` | web | operator |
| POST | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/migrate` | web | operator |
| POST | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/move` | web | admin |
| POST | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/rebuild` | web | admin |
| POST | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/restore` | web | operator |
| GET | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/restores` | web | viewer |
| POST | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/snapshots` | web | operator |
| DELETE | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/snapshots/{name}` | web | admin |
| POST | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/snapshots/{name}/rollback` | web | admin |
| GET | `/api/v1/proxmox/vms/{cluster_id}/{vmid}/trends` | web | viewer |
| GET | `/api/v1/reports/backup` | web | viewer |
| GET | `/api/v1/reports/patch` | web | viewer |
| GET | `/api/v1/rollouts` | web | viewer |
| POST | `/api/v1/rollouts` | web | operator |
| GET | `/api/v1/rollouts/{rid}` | web | viewer |
| POST | `/api/v1/rollouts/{rid}/cancel` | web | operator |
| POST | `/api/v1/rollouts/{rid}/resume` | web | operator |
| GET | `/api/v1/schedules` | web | viewer |
| POST | `/api/v1/schedules` | web | operator |
| GET | `/api/v1/schedules/timezone` | web | viewer |
| PUT | `/api/v1/schedules/timezone` | web | admin |
| DELETE | `/api/v1/schedules/{sid}` | web | operator |
| GET | `/api/v1/schedules/{sid}` | web | viewer |
| PUT | `/api/v1/schedules/{sid}` | web | operator |
| POST | `/api/v1/schedules/{sid}/disable` | web | operator |
| POST | `/api/v1/schedules/{sid}/enable` | web | operator |
| POST | `/api/v1/schedules/{sid}/run` | web | operator |
| GET | `/api/v1/search` | web | viewer |
| GET | `/api/v1/seclog` | web | viewer |
| GET | `/api/v1/services/{name}` | web | viewer |
| GET | `/api/v1/settings/app-push` | web | admin |
| PUT | `/api/v1/settings/app-push` | web | admin |
| POST | `/api/v1/settings/app-push/test` | web | admin |
| GET | `/api/v1/settings/appupdates` | web | admin |
| PUT | `/api/v1/settings/appupdates` | web | admin |
| GET | `/api/v1/settings/auth` | web | admin |
| PUT | `/api/v1/settings/auth` | web | admin |
| POST | `/api/v1/settings/auth/test` | web | admin |
| GET | `/api/v1/settings/backup` | web | admin |
| PUT | `/api/v1/settings/backup` | web | admin |
| GET | `/api/v1/settings/backup/offsite` | web | admin |
| PUT | `/api/v1/settings/backup/offsite` | web | admin |
| POST | `/api/v1/settings/backup/offsite/{action}` | web | admin |
| GET | `/api/v1/settings/baseline` | web | admin |
| PUT | `/api/v1/settings/baseline` | web | admin |
| GET | `/api/v1/settings/cis` | web | viewer |
| PUT | `/api/v1/settings/cis` | web | admin |
| GET | `/api/v1/settings/clients` | web | viewer |
| PUT | `/api/v1/settings/clients` | web | admin |
| GET | `/api/v1/settings/discovery` | web | admin |
| PUT | `/api/v1/settings/discovery` | web | admin |
| POST | `/api/v1/settings/discovery/test/{source}` | web | admin |
| GET | `/api/v1/settings/eol` | web | admin |
| PUT | `/api/v1/settings/eol` | web | admin |
| POST | `/api/v1/settings/eol/sync` | web | admin |
| GET | `/api/v1/settings/forward` | web | admin |
| PUT | `/api/v1/settings/forward` | web | admin |
| POST | `/api/v1/settings/forward/fingerprint/{target}` | web | admin |
| POST | `/api/v1/settings/forward/test/{target}` | web | admin |
| GET | `/api/v1/settings/health` | web | admin |
| PUT | `/api/v1/settings/health` | web | admin |
| GET | `/api/v1/settings/ipam` | web | admin |
| PUT | `/api/v1/settings/ipam` | web | admin |
| POST | `/api/v1/settings/ipam/test` | web | admin |
| GET | `/api/v1/settings/notify` | web | admin |
| PUT | `/api/v1/settings/notify` | web | admin |
| POST | `/api/v1/settings/notify/test/{channel}` | web | admin |
| GET | `/api/v1/settings/provisioning` | web | admin |
| PUT | `/api/v1/settings/provisioning` | web | admin |
| GET | `/api/v1/settings/seclog` | web | admin |
| PUT | `/api/v1/settings/seclog` | web | admin |
| GET | `/api/v1/settings/server` | web | admin |
| PUT | `/api/v1/settings/server` | web | admin |
| POST | `/api/v1/settings/server/reset` | web | admin |
| POST | `/api/v1/settings/server/test` | web | admin |
| GET | `/api/v1/settings/users` | web | admin |
| PUT | `/api/v1/settings/users` | web | admin |
| GET | `/api/v1/settings/vulns` | web | admin |
| PUT | `/api/v1/settings/vulns` | web | admin |
| GET | `/api/v1/settings/windows` | web | admin |
| PUT | `/api/v1/settings/windows` | web | admin |
| GET | `/api/v1/setup` | web | admin |
| GET | `/api/v1/software` | web | viewer |
| GET | `/api/v1/software/added` | web | viewer |
| GET | `/api/v1/software/categories` | web | viewer |
| POST | `/api/v1/software/categories` | web | admin |
| DELETE | `/api/v1/software/categories/{name}` | web | admin |
| GET | `/api/v1/summary` | web | viewer |
| GET | `/api/v1/system/nodes` | web | viewer |
| GET | `/api/v1/system/sbom` | web | admin |
| GET | `/api/v1/system/update` | web | admin |
| POST | `/api/v1/system/update` | web | admin |
| PUT | `/api/v1/system/update/signers` | web | admin |
| POST | `/api/v1/system/updater-token` | web | admin |
| GET | `/api/v1/tasks` | web | viewer |
| DELETE | `/api/v1/tasks/{task_id}` | web | admin |
| GET | `/api/v1/tasks/{task_id}` | web | viewer |
| POST | `/api/v1/tasks/{task_id}/cancel` | web | operator |
| POST | `/api/v1/tasks/{task_id}/resolve` | web | operator |
| GET | `/api/v1/teams` | web | viewer |
| POST | `/api/v1/teams` | web | admin |
| DELETE | `/api/v1/teams/{tid}` | web | admin |
| GET | `/api/v1/teams/{tid}` | web | viewer |
| PUT | `/api/v1/teams/{tid}` | web | admin |
| GET | `/api/v1/tokens` | web | admin |
| DELETE | `/api/v1/tokens/{token_id}` | web | admin |
| GET | `/api/v1/update-guards` | web | viewer |
| GET | `/api/v1/updates/lock` | web | viewer |
| PUT | `/api/v1/updates/lock` | web | admin |
| GET | `/api/v1/updates/os-autoupdate` | web | viewer |
| POST | `/api/v1/updates/os-autoupdate` | web | operator |
| GET | `/api/v1/updates/packages` | web | viewer |
| POST | `/api/v1/updates/packages` | web | operator |
| GET | `/api/v1/users` | web | admin |
| POST | `/api/v1/users` | web | admin |
| DELETE | `/api/v1/users/{username}` | web | admin |
| GET | `/api/v1/users/{username}` | web | admin |
| PATCH | `/api/v1/users/{username}` | web | admin |
| POST | `/api/v1/users/{username}/reset-2fa` | web | admin |
| POST | `/api/v1/users/{username}/unlock` | web | admin |
| GET | `/api/v1/vm-backup-targets` | web | admin |
| POST | `/api/v1/vm-backup-targets` | web | admin |
| DELETE | `/api/v1/vm-backup-targets/{tid}` | web | admin |
| PUT | `/api/v1/vm-backup-targets/{tid}` | web | admin |
| GET | `/api/v1/vm-backup-targets/{tid}/items` | web | admin |
| POST | `/api/v1/vm-backup-targets/{tid}/nodes` | web | admin |
| GET | `/api/v1/vm-backup-targets/{tid}/setup` | web | admin |
| GET | `/api/v1/vm-backup-targets/{tid}/space` | web | admin |
| GET | `/api/v1/vm-policies` | web | viewer |
| POST | `/api/v1/vm-policies` | web | admin |
| DELETE | `/api/v1/vm-policies/{pid}` | web | admin |
| PUT | `/api/v1/vm-policies/{pid}` | web | admin |
| POST | `/api/v1/vm-policies/{pid}/run` | web | operator |
| GET | `/api/v1/vm-policies/{pid}/runs` | web | viewer |
| GET | `/api/v1/vm-restore-tests` | web | viewer |
| GET | `/api/v1/vm-templates` | web | viewer |
| GET | `/api/v1/vms` | web | viewer |
| POST | `/api/v1/vms` | web | operator |
| GET | `/api/v1/vms/{plan_id}` | web | viewer |
| POST | `/api/v1/vms/{plan_id}/actions` | web | operator |
| GET | `/api/v1/vulns` | web | viewer |
| POST | `/api/v1/vulns/sync` | web | operator |
| GET | `/api/v1/vulns/{advisory_id}` | web | viewer |
| GET | `/api/v1/windows/prepare-template.ps1` | web | viewer |
| GET | `/api/v1/windows/programs` | web | viewer |
| POST | `/api/v1/windows/programs` | web | admin |
| DELETE | `/api/v1/windows/programs/{manager}/{package_id}` | web | admin |
| GET | `/api/v1/windows/unattend.xml` | web | viewer |

## Weboberfläche (Sitzungs-Cookie)

| Methode | Pfad | erreichbar über | Rolle |
|---|---|---|---|
| GET | `/` | web | viewer |
| GET | `/about` | web | viewer |
| GET | `/about/license` | web | viewer |
| GET | `/about/sbom.json` | web | admin |
| GET | `/account` | web | viewer |
| POST | `/account` | web | viewer |
| POST | `/account/2fa/disable` | web | viewer |
| POST | `/account/2fa/email/confirm` | web | viewer |
| POST | `/account/2fa/email/start` | web | viewer |
| POST | `/account/2fa/recovery` | web | viewer |
| POST | `/account/2fa/totp/confirm` | web | viewer |
| POST | `/account/2fa/totp/start` | web | viewer |
| POST | `/account/devices/{device_id}/revoke` | web | viewer |
| POST | `/account/tokens` | web | viewer |
| POST | `/account/tokens/{token_id}/revoke` | web | viewer |
| GET | `/accounts` | web | viewer |
| POST | `/apps/catalog/sync` | web | admin |
| GET | `/apps/outdated` | web | viewer |
| POST | `/apps/outdated/remind` | web | operator |
| POST | `/apps/outdated/update` | web | operator |
| GET | `/backups` | web | viewer |
| GET | `/baseline` | web | viewer |
| POST | `/baseline/settings` | web | admin |
| POST | `/bulk` | web | operator |
| GET | `/bulk/preview` | web | operator |
| GET | `/certs` | web | viewer |
| GET | `/changes` | web | viewer |
| POST | `/changes` | web | operator |
| GET | `/changes/new` | web | operator |
| GET | `/changes/{cid}` | web | viewer |
| GET | `/changes/{cid}/protokoll.md` | web | viewer |
| GET | `/cis` | web | viewer |
| POST | `/cis/content/download` | web | admin |
| POST | `/cis/content/remove` | web | admin |
| POST | `/cis/content/upload` | web | admin |
| POST | `/cis/exception/remove` | web | operator |
| POST | `/cis/scan-all` | web | operator |
| POST | `/cis/settings` | web | admin |
| GET | `/clients` | web | viewer |
| GET | `/clients/gpo` | web | admin |
| GET | `/clients/gpo/syschecker-gpo.ps1` | web | admin |
| GET | `/clients/push` | web | operator |
| POST | `/clients/push` | web | operator |
| POST | `/clients/push/hostkey` | web | operator |
| POST | `/clients/push/key/rotate` | web | admin |
| POST | `/clients/settings` | web | admin |
| POST | `/clients/token/rotate` | web | admin |
| GET | `/containers` | web | viewer |
| GET | `/cron` | web | viewer |
| GET | `/dashboard` | web | viewer |
| GET | `/discovery` | web | viewer |
| POST | `/discovery/run` | web | operator |
| POST | `/discovery/{device_id}/status` | web | operator |
| GET | `/drift` | web | viewer |
| GET | `/export/{kind}.{fmt}` | web | viewer |
| GET | `/files` | web | viewer |
| POST | `/files/patterns` | web | admin |
| GET | `/git` | web | viewer |
| POST | `/git/bulk` | web | operator |
| POST | `/git/sets` | web | admin |
| GET | `/git/sets/{sid}` | web | viewer |
| POST | `/git/sets/{sid}/clone` | web | admin |
| POST | `/git/sets/{sid}/delete` | web | admin |
| POST | `/git/sets/{sid}/hosts` | web | admin |
| POST | `/git/sets/{sid}/run/{action}` | web | operator |
| POST | `/git/sets/{sid}/settings` | web | admin |
| POST | `/git/{pid}` | web | admin |
| POST | `/git/{pid}/check` | web | operator |
| POST | `/git/{pid}/clone` | web | admin |
| POST | `/git/{pid}/delete` | web | admin |
| POST | `/git/{pid}/detach` | web | admin |
| POST | `/git/{pid}/keygen` | web | admin |
| POST | `/git/{pid}/pull` | web | operator |
| POST | `/git/{pid}/run-script` | web | operator |
| GET | `/groups` | web | viewer |
| POST | `/groups` | web | admin |
| POST | `/groups/preview` | web | admin |
| POST | `/groups/{gid}/delete` | web | admin |
| POST | `/groups/{gid}/maintenance` | web | operator |
| POST | `/groups/{gid}/team` | web | admin |
| GET | `/health` | web | viewer |
| GET | `/help` | web | viewer |
| GET | `/help/handbuch/{slug}` | web | viewer |
| GET | `/help/panel` | web | viewer |
| GET | `/hosts/{host_id}` | web | viewer |
| POST | `/hosts/{host_id}/apply/{what}` | web | operator |
| POST | `/hosts/{host_id}/baseline/exception` | web | operator |
| POST | `/hosts/{host_id}/cis/exception` | web | operator |
| POST | `/hosts/{host_id}/cis/scan` | web | operator |
| POST | `/hosts/{host_id}/cron/{entry_id}` | web | operator |
| POST | `/hosts/{host_id}/delete` | web | admin |
| POST | `/hosts/{host_id}/diagnose` | web | operator |
| POST | `/hosts/{host_id}/dns` | web | operator |
| GET | `/hosts/{host_id}/export.json` | web | viewer |
| GET | `/hosts/{host_id}/export/{kind}.{fmt}` | web | viewer |
| POST | `/hosts/{host_id}/fix` | web | operator |
| POST | `/hosts/{host_id}/git` | web | admin |
| POST | `/hosts/{host_id}/git/add` | web | admin |
| POST | `/hosts/{host_id}/git/clone` | web | admin |
| POST | `/hosts/{host_id}/git/roots` | web | admin |
| POST | `/hosts/{host_id}/groups` | web | admin |
| POST | `/hosts/{host_id}/health/ignore` | web | operator |
| POST | `/hosts/{host_id}/issues/ack` | web | operator |
| POST | `/hosts/{host_id}/jobs` | web | operator |
| POST | `/hosts/{host_id}/maintenance` | web | operator |
| POST | `/hosts/{host_id}/meta` | web | operator |
| POST | `/hosts/{host_id}/nics` | web | operator |
| POST | `/hosts/{host_id}/nics/remove` | web | operator |
| POST | `/hosts/{host_id}/owner` | web | operator |
| POST | `/hosts/{host_id}/remind` | web | operator |
| POST | `/hosts/{host_id}/role` | web | operator |
| POST | `/hosts/{host_id}/root` | web | operator |
| POST | `/hosts/{host_id}/ssh-password` | web | operator |
| POST | `/hosts/{host_id}/time` | web | operator |
| GET | `/hosts/{host_id}/trends.json` | web | viewer |
| POST | `/hosts/{host_id}/update-lock` | web | operator |
| GET | `/inventory` | web | viewer |
| GET | `/inventory.csv` | web | viewer |
| POST | `/inventory/import` | web | admin |
| POST | `/inventory/{host_id}/asset` | web | operator |
| GET | `/ipam/free` | web | operator |
| POST | `/ipam/sync` | web | operator |
| GET | `/jobs` | web | viewer |
| POST | `/jobs/hide-git` | web | viewer |
| GET | `/jobs/package-update` | web | viewer |
| POST | `/jobs/package-update` | web | operator |
| POST | `/jobs/resolve-failed` | web | operator |
| GET | `/jobs/{job_id}` | web | viewer |
| POST | `/jobs/{job_id}/cancel` | web | operator |
| POST | `/jobs/{job_id}/delete` | web | admin |
| GET | `/jobs/{job_id}/live` | web | viewer |
| POST | `/jobs/{job_id}/now` | web | operator |
| POST | `/jobs/{job_id}/resolve` | web | operator |
| POST | `/jobs/{job_id}/retry` | web | operator |
| POST | `/jobs/{job_id}/run` | web | operator |
| GET | `/kernels` | web | viewer |
| POST | `/login-blocks/unlock` | web | admin |
| GET | `/min-versions` | web | viewer |
| POST | `/min-versions` | web | admin |
| POST | `/min-versions/{rule_id}/delete` | web | admin |
| POST | `/min-versions/{rule_id}/upgrade` | web | operator |
| GET | `/network` | web | viewer |
| GET | `/notifications` | web | admin |
| GET | `/oncall` | web | viewer |
| GET | `/oncall/alerts/{aid}` | web | viewer |
| POST | `/oncall/alerts/{aid}/ack` | web | viewer |
| POST | `/oncall/alerts/{aid}/resolve` | web | viewer |
| POST | `/oncall/overrides` | web | viewer |
| POST | `/oncall/overrides/{oid}/delete` | web | viewer |
| POST | `/oncall/settings` | web | admin |
| GET | `/package-catalog` | web | viewer |
| POST | `/package-catalog` | web | admin |
| POST | `/package-catalog/import` | web | admin |
| POST | `/package-catalog/search` | web | admin |
| GET | `/package-catalog/search/{job_id}` | web | viewer |
| POST | `/package-catalog/search/{job_id}/add` | web | admin |
| POST | `/package-catalog/settings` | web | admin |
| POST | `/package-catalog/windows` | web | admin |
| POST | `/package-catalog/windows/delete` | web | admin |
| POST | `/package-catalog/{name}/delete` | web | admin |
| GET | `/packages` | web | viewer |
| GET | `/packages/{name}` | web | viewer |
| POST | `/pbs-servers` | web | admin |
| POST | `/pbs-servers/{sid}/delete` | web | admin |
| POST | `/pending/{pid}/{action}` | web | admin |
| GET | `/plans` | web | viewer |
| POST | `/plans` | web | operator |
| GET | `/plans/new` | web | operator |
| GET | `/plans/series-preview` | web | operator |
| GET | `/plans/{plan_id}` | web | viewer |
| POST | `/plans/{plan_id}/delete` | web | operator |
| GET | `/plans/{plan_id}/edit` | web | operator |
| POST | `/plans/{plan_id}/ipam` | web | operator |
| GET | `/plans/{plan_id}/live` | web | viewer |
| POST | `/plans/{plan_id}/more` | web | operator |
| POST | `/plans/{plan_id}/rebuild` | web | operator |
| POST | `/plans/{plan_id}/reinstall` | web | operator |
| GET | `/profiles` | web | viewer |
| GET | `/profiles/{name}` | web | viewer |
| POST | `/profiles/{name}` | web | admin |
| POST | `/profiles/{name}/apply-time` | web | admin |
| POST | `/profiles/{name}/clear-password` | web | admin |
| POST | `/profiles/{name}/delete` | web | admin |
| GET | `/provisioning` | web | operator |
| POST | `/provisioning/approval` | web | admin |
| POST | `/provisioning/machines` | web | operator |
| POST | `/provisioning/machines/{mac}/delete` | web | operator |
| POST | `/provisioning/machines/{mac}/reinstall` | web | operator |
| POST | `/provisioning/mobile-qr` | web | operator |
| POST | `/provisioning/mobile-settings` | web | admin |
| POST | `/provisioning/settings` | web | admin |
| POST | `/provisioning/tokens` | web | admin |
| POST | `/provisioning/tokens/global` | web | admin |
| POST | `/provisioning/tokens/rotate` | web | admin |
| POST | `/provisioning/tokens/{token_id}/revoke` | web | admin |
| GET | `/proxmox-health` | web | viewer |
| POST | `/proxmox-health/check` | web | operator |
| POST | `/proxmox-health/settings` | web | admin |
| GET | `/proxmox/choices` | web | operator |
| GET | `/reports` | web | viewer |
| GET | `/reports/backup` | web | viewer |
| GET | `/reports/patch` | web | viewer |
| GET | `/rollouts` | web | viewer |
| POST | `/rollouts` | web | operator |
| GET | `/rollouts/{rid}` | web | viewer |
| POST | `/rollouts/{rid}/{action}` | web | operator |
| GET | `/schedules` | web | viewer |
| POST | `/schedules` | web | operator |
| POST | `/schedules-timezone` | web | admin |
| POST | `/schedules/{sid}/{action}` | web | operator |
| GET | `/search` | web | viewer |
| GET | `/seclog` | web | viewer |
| GET | `/services/{name}` | web | viewer |
| POST | `/settings/appupdates` | web | admin |
| GET | `/settings/auth` | web | admin |
| POST | `/settings/auth` | web | admin |
| POST | `/settings/auth/test` | web | admin |
| GET | `/settings/backup` | web | admin |
| POST | `/settings/backup` | web | admin |
| GET | `/settings/backup/file/{name}` | web | admin |
| POST | `/settings/backup/file/{name}/delete` | web | admin |
| POST | `/settings/backup/now` | web | admin |
| POST | `/settings/backup/offsite` | web | admin |
| GET | `/settings/clients` | web | admin |
| POST | `/settings/clients` | web | admin |
| GET | `/settings/devices` | web | admin |
| POST | `/settings/devices/{device_id}/revoke` | web | admin |
| GET | `/settings/discovery` | web | admin |
| POST | `/settings/discovery` | web | admin |
| POST | `/settings/discovery/test/{source}` | web | admin |
| GET | `/settings/discovery/{page}` | web | admin |
| POST | `/settings/eol` | web | admin |
| GET | `/settings/health` | web | admin |
| POST | `/settings/health` | web | admin |
| GET | `/settings/ipam` | web | admin |
| POST | `/settings/ipam` | web | admin |
| GET | `/settings/log-forwarding` | web | admin |
| POST | `/settings/log-forwarding` | web | admin |
| GET | `/settings/log-forwarding/{target}` | web | admin |
| POST | `/settings/log-forwarding/{target}` | web | admin |
| GET | `/settings/notification-events` | web | admin |
| POST | `/settings/notification-events` | web | admin |
| GET | `/settings/notifications` | web | admin |
| POST | `/settings/notifications` | web | admin |
| POST | `/settings/notifications-routing` | web | admin |
| GET | `/settings/notifications/app-push` | web | admin |
| POST | `/settings/notifications/app-push` | web | admin |
| GET | `/settings/notifications/{channel}` | web | admin |
| POST | `/settings/notifications/{channel}` | web | admin |
| POST | `/settings/notifications/{channel}/test` | web | admin |
| GET | `/settings/proxmox` | web | admin |
| POST | `/settings/proxmox` | web | admin |
| GET | `/settings/proxmox/safety` | web | admin |
| POST | `/settings/proxmox/safety` | web | admin |
| GET | `/settings/proxmox/setup` | web | admin |
| POST | `/settings/proxmox/{cluster_id}/delete` | web | admin |
| POST | `/settings/seclog` | web | admin |
| GET | `/settings/server` | web | admin |
| POST | `/settings/server` | web | admin |
| GET | `/settings/update` | web | admin |
| POST | `/settings/update` | web | admin |
| POST | `/settings/update/signers` | web | admin |
| POST | `/settings/update/token` | web | admin |
| GET | `/settings/windows` | web | admin |
| POST | `/settings/windows` | web | admin |
| GET | `/settings/windows/agent` | web | admin |
| GET | `/settings/windows/template` | web | admin |
| GET | `/setup` | web | admin |
| POST | `/setup/backup` | web | admin |
| POST | `/setup/dismiss` | web | admin |
| POST | `/setup/finish` | web | admin |
| POST | `/setup/later` | web | admin |
| POST | `/setup/mfa` | web | admin |
| POST | `/setup/notify` | web | admin |
| POST | `/setup/pending/{pid}/approve` | web | admin |
| POST | `/setup/proxmox` | web | admin |
| POST | `/setup/server` | web | admin |
| POST | `/setup/show` | web | admin |
| POST | `/setup/updater` | web | admin |
| POST | `/setup/welcome` | web | admin |
| GET | `/software` | web | viewer |
| POST | `/software/categories` | web | admin |
| POST | `/software/categories/delete` | web | admin |
| GET | `/tasks/{task_id}` | web | viewer |
| POST | `/tasks/{task_id}/cancel` | web | operator |
| POST | `/tasks/{task_id}/delete` | web | admin |
| POST | `/tasks/{task_id}/resolve` | web | operator |
| GET | `/teams` | web | viewer |
| POST | `/teams` | web | admin |
| POST | `/teams/{tid}/delete` | web | admin |
| POST | `/updates/lock` | web | admin |
| POST | `/updates/os-autoupdate` | web | operator |
| GET | `/users` | web | admin |
| POST | `/users` | web | admin |
| POST | `/users/settings/api-token` | web | admin |
| POST | `/users/settings/language` | web | admin |
| POST | `/users/settings/mfa` | web | admin |
| POST | `/users/tokens/{token_id}/revoke` | web | admin |
| POST | `/users/{username}` | web | admin |
| POST | `/users/{username}/delete` | web | admin |
| POST | `/users/{username}/enabled` | web | admin |
| POST | `/users/{username}/reset-2fa` | web | admin |
| POST | `/users/{username}/unlock` | web | admin |
| POST | `/vm-backup-targets` | web | admin |
| POST | `/vm-backup-targets/{tid}/delete` | web | admin |
| POST | `/vm-backup-targets/{tid}/nodes` | web | admin |
| GET | `/vm-backup-targets/{tid}/restore` | web | admin |
| GET | `/vm-backup-targets/{tid}/setup` | web | admin |
| POST | `/vm-backup-targets/{tid}/storagebox` | web | admin |
| GET | `/vm-policies` | web | viewer |
| POST | `/vm-policies` | web | admin |
| POST | `/vm-policies/{pid}/delete` | web | admin |
| POST | `/vm-policies/{pid}/run` | web | operator |
| GET | `/vm-templates` | web | operator |
| POST | `/vm-templates` | web | admin |
| POST | `/vm-templates/{tid}/delete` | web | admin |
| GET | `/vms` | web | viewer |
| POST | `/vms/sync` | web | operator |
| GET | `/vms/{cluster_id}/{vmid}` | web | viewer |
| POST | `/vms/{cluster_id}/{vmid}/action` | web | operator |
| POST | `/vms/{cluster_id}/{vmid}/backup` | web | operator |
| POST | `/vms/{cluster_id}/{vmid}/delete` | web | admin |
| POST | `/vms/{cluster_id}/{vmid}/guest` | web | operator |
| POST | `/vms/{cluster_id}/{vmid}/ip` | web | operator |
| POST | `/vms/{cluster_id}/{vmid}/migrate` | web | operator |
| POST | `/vms/{cluster_id}/{vmid}/move` | web | admin |
| POST | `/vms/{cluster_id}/{vmid}/rebuild` | web | admin |
| POST | `/vms/{cluster_id}/{vmid}/restore` | web | operator |
| POST | `/vms/{cluster_id}/{vmid}/snapshot` | web | operator |
| GET | `/vms/{cluster_id}/{vmid}/trends.json` | web | viewer |
| GET | `/vulns` | web | viewer |
| POST | `/vulns/settings` | web | admin |
| POST | `/vulns/sync` | web | operator |
| GET | `/vulns/{advisory_id}` | web | viewer |
| POST | `/windows` | web | operator |
| GET | `/windows/prepare-template.ps1` | web | viewer |
| GET | `/windows/unattend.xml` | web | viewer |
| POST | `/windows/{wid}/{action}` | web | operator |
