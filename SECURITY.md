# Sicherheit / Security

## Schwachstelle melden / Reporting a vulnerability

Bitte **nicht** als öffentliches Issue. Melde Schwachstellen vertraulich über GitHub:
*Security → Report a vulnerability* (privater Sicherheitshinweis) in diesem Repository.

Please do **not** open a public issue. Report vulnerabilities privately via GitHub: *Security → Report a
vulnerability* in this repository.

Hilfreich sind / Helpful:
- betroffene Version (*Über syschecker* bzw. `GET /api/v1/about`) und Komponente (Server, Linux-/Windows-/macOS-Agent,
  App, Updater) / affected version and component,
- Schritte zum Nachvollziehen, betroffene Route oder Datei / steps to reproduce, affected route or file,
- Auswirkung und ggf. Vorschlag zur Behebung / impact and, if possible, a suggested fix.

Wir bestätigen den Eingang, bewerten den Befund und veröffentlichen die Behebung als Release mit Eintrag im
[CHANGELOG.md](CHANGELOG.md) („Sicherheit“). Wer meldet, wird – wenn gewünscht – genannt.

## Unterstützte Versionen / Supported versions

Sicherheitskorrekturen gibt es für das **jeweils neueste Release** (Updates per Knopf: *Verwaltung → syschecker
aktualisieren*). Agents aktualisieren sich signiert über den Server.

Security fixes are provided for the **latest release**.

## Unterlagen / Documentation

- [docs/sicherheit.md](docs/sicherheit.md) – Sicherheitsanalyse (English: [docs/en/security.md](docs/en/security.md))
- [docs/sicherheitstest.md](docs/sicherheitstest.md) – Unterlagen für einen Sicherheitstest
- [docs/angriffsflaeche.md](docs/angriffsflaeche.md) – alle HTTP-Routen mit Anmeldung und Rolle
- [docs/releases.md](docs/releases.md) – signierte Releases, Prüfen, SBOM
