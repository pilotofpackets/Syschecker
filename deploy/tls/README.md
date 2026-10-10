# Zertifikate für syschecker (wird nicht ins Git übernommen)

Hier ablegen – Details in [docs/tls.md](../../docs/tls.md):

| Datei | Inhalt |
|---|---|
| `server.crt` | Serverzertifikat für `SYSCHECKER_DOMAIN` (SAN!), bei Zwischen-CA inklusive Kette (Fullchain) |
| `server.key` | privater Schlüssel dazu (nur für root lesbar) |
| `ca.crt` | Root-Zertifikat eurer internen CA → `SYSCHECKER_CA_FILE=/tls/ca.crt` |
