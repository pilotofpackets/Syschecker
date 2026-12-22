# CIS check for Linux

syschecker checks Linux machines against the **CIS benchmark** – with **OpenSCAP** and the CIS profiles of the open
project [ComplianceAsCode](https://github.com/ComplianceAsCode/content) (SCAP Security Guide). The check **only
checks**: it changes nothing on the system. The one exception: if `openscap-scanner` is missing, the agent installs it
from the configured package sources.

Find it under **Security → CIS check** (fleet, most common deviations, exceptions, settings) and on the **CIS** tab of
every Linux machine (compliance, rules, details, exceptions, history).

> ComplianceAsCode maps the CIS benchmarks rule by rule and refers to the number in the benchmark, but it is not an
> official tool of the Center for Internet Security. For an audit, the report with profile and content version counts
> (CSV export). Rule texts (description, rationale, script) come from ComplianceAsCode and are in English.

## Supported systems

Ubuntu 22.04/24.04 (20.04 if included in the content), Debian 12/13, RHEL 8/9 and AlmaLinux 9 – CIS Level 1/2,
server and workstation. Other systems show the reason. **Proxmox nodes are always excluded** (syschecker installs
nothing there and starts no jobs). Windows and macOS use the built-in baseline.

## Setup

1. **Load the content** (admin, once and for new versions): *Security → CIS check → Settings & content → "Load
   content 0.1.83"*. syschecker downloads `scap-security-guide-<version>.zip` (~175 MB) from GitHub, verifies the
   **SHA-512** against the release checksum, keeps only the datastreams of the supported systems and stores them in
   the database (so all syschecker servers share them). Progress under *Jobs → Server*. Without internet: upload the
   same archive (or a single `ssg-<system>-ds.xml`); or set your own mirror (`{v}` = version, `….zip.sha512` next to it).
2. **Choose the profile:** Level 1 (recommended) or Level 2 (strict). Machines with the role **client** use the
   workstation profile by default, servers the server profile.
3. **Check:** "Check all now" or "Check now" on a machine's *CIS* tab. After that automatically every **7 days** at
   about **2:00** (server time zone; configurable, can be switched off).

## What happens during a check

The job **`cis_scan`** (visible under *Jobs*): the agent installs `openscap-scanner` if needed, downloads the
datastream for its system from the syschecker server (SHA-256 must match, kept under `/var/lib/syschecker/cis`), runs
`oscap xccdf eval` with `nice -n 19` and `ionice -c3` (usually 2–5 minutes, **never** `--remediate`) and sends result,
severity and CIS number per rule to `POST /api/v1/agent/cis`. Requires Linux agent **0.11.25**.

## Reading the result

- **Compliance** = met / (met + not met); not applicable rules and rules with an exception do not count. Fresh
  installations are often at 50–70 %.
- **Check by hand:** rules OpenSCAP cannot check automatically or that ended with an error.
- **Open a rule:** what is checked, why, and a **remediation script** from ComplianceAsCode. syschecker does **not**
  run it – some hardening (mount options, disabling services, firewall) can disturb applications; try it on a test
  machine first.
- **Exceptions** with a reason per machine (operator) or for all machines (admin); they do not count and appear in the
  CSV report and audit log.
- **Notification** "CIS check: rule no longer met" for rules that were met at the previous check.

## API

`GET /api/v1/cis`, `GET /api/v1/hosts/{id}/cis`, `POST /api/v1/hosts/{id}/cis/scan`, `POST /api/v1/cis/scan-all`,
`GET /api/v1/cis/rules/{product}/{rule}`, `PUT|DELETE /api/v1/hosts/{id}/cis/exceptions/{rule}`,
`GET|PUT|DELETE /api/v1/cis/exceptions[/{rule}]`, `GET /api/v1/hosts/{id}/cis.csv`, `GET /api/v1/cis.csv`,
`GET|PUT /api/v1/settings/cis`, `POST /api/v1/cis/content/download`, `POST /api/v1/cis/content/upload`,
`DELETE /api/v1/cis/content/{product}`; agent: `GET /api/v1/agent/cis/content/{product}`, `POST /api/v1/agent/cis`.
Details in the German guide [../cis.md](../cis.md) and in [api.md](api.md).
