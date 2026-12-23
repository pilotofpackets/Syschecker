# Anmeldung über LDAP / Active Directory und SSO

Menü **Verwaltung → Anmeldung (LDAP, SSO)** (Admin). Mitarbeiter melden sich mit ihrem Firmenkonto an; beim ersten Anmelden wird das Konto in syschecker automatisch angelegt. **Rolle und Hostgruppen ergeben sich bei jeder Anmeldung neu** aus den Gruppen im Verzeichnis – wer aus der Gruppe fliegt, hat beim nächsten Login die neuen (oder keine) Rechte. Laufende Sitzungen enden spätestens nach 12 Stunden; sofort sperren: Konto unter *Benutzer* deaktivieren.

**Lokale Konten bleiben als Notfallzugang.** Gibt es ein lokales Konto mit demselben Namen (z. B. `admin`), gilt nur dessen Passwort – ein gleichnamiges Verzeichniskonto kann es nicht übernehmen. Ist das Verzeichnis nicht erreichbar, kommen lokale Admins weiter hinein.

## LDAP (OpenLDAP, FreeIPA, Active Directory)

Ablauf: Verbindung (TLS) → Anmeldung mit dem **Dienstkonto** (oder anonym) → Benutzer suchen → **Bind als dieser Benutzer** mit seinem Passwort (das Passwort prüft also der Verzeichnisserver, syschecker speichert es nie) → Gruppen lesen.

| Feld | OpenLDAP | Active Directory |
|---|---|---|
| Server | `ldaps://ldap1.firma.lan ldaps://ldap2.firma.lan` | `ldaps://dc1.firma.lan ldaps://dc2.firma.lan` |
| Dienstkonto | `cn=syschecker,ou=dienste,dc=firma,dc=lan` | `CN=svc-syschecker,OU=Dienste,DC=firma,DC=lan` (oder `svc-syschecker@firma.lan`) |
| Suchbasis Benutzer | `ou=people,dc=firma,dc=lan` | `OU=Mitarbeiter,DC=firma,DC=lan` |
| Benutzerfilter | `(&(objectClass=inetOrgPerson)(uid={username}))` | Vorlage „Active Directory“ (sAMAccountName, deaktivierte Konten ausgeschlossen) |
| Gruppen | `memberOf` (Overlay) oder Suchbasis Gruppen + Filter | Vorlage „Active Directory“: auch **verschachtelte** Gruppen |

- **Nur verschlüsselt:** `ldaps://` (Port 636) oder `ldap://` mit StartTLS (389). Unverschlüsseltes LDAP lässt sich nicht speichern. Geprüft wird gegen die System-CAs und die interne CA (`SYSCHECKER_CA_FILE`, siehe [tls.md](tls.md)); zusätzlich lässt sich eine CA im Feld einfügen. Der Servername muss im Zertifikat stehen.
- **Mehrere Server** mit Leerzeichen trennen – ist der erste nicht erreichbar, wird der nächste versucht (Timeout 5 s).
- Das Dienstkonto braucht nur **Leserechte** auf Benutzer und Gruppen.
- Eingaben werden für den Filter maskiert (`*`, `(`, `)` …); ein Filter, der mehrere Einträge findet, gilt als „nicht gefunden“.
- **Knopf „LDAP testen“** zeigt Schritt für Schritt: Verbindung, Dienstkonto, gefundener DN, Gruppen und welche Rolle/Hostgruppen sich ergeben würden.
- Zwei-Faktor-Anmeldung (TOTP/E-Mail) gilt auch für LDAP-Konten, wenn sie für die Rolle Pflicht ist.

## SSO (OpenID Connect)

Für Keycloak, Authentik, Microsoft Entra ID, Google Workspace, Zitadel u. a.:

1. Beim Identity Provider einen **vertraulichen Client** (Authorization Code Flow) anlegen, Rücksprung-Adresse: `https://<syschecker>/login/sso/callback` (steht auch auf der Einstellungsseite; Basis ist `SYSCHECKER_PUBLIC_URL`).
2. Gruppen ins Token bringen – Keycloak: Mapper „Group Membership“ (Token Claim Name `groups`, *Full group path* aus); Entra ID: „groups“-Claim bzw. App-Rollen; Authentik: Scope `groups`.
3. In syschecker Aussteller (Issuer-URL), Client-ID und Secret eintragen, **SSO testen** (lädt die Discovery-Daten), einschalten. Auf der Anmeldeseite erscheint ein Knopf.

Sicherheit: PKCE (S256), `state` und `nonce`; das ID-Token kommt direkt vom Token-Endpunkt über geprüftes TLS, geprüft werden Aussteller, Zielgruppe (`aud`/`azp`), Ablauf und nonce (OpenID Connect Core 3.1.3.7). Userinfo muss zum selben Benutzer (`sub`) gehören. Der zweite Faktor liegt beim Identity Provider – die 2FA-Pflicht von syschecker gilt für SSO-Konten nicht.

## Gruppen → Rechte

- **Rollen:** je Zeile eine Gruppe – als Name (`linux-admins`, passt auf den CN) oder als vollständiger DN (passt nur genau auf diese Gruppe). Es gilt die höchste passende Rolle. Ohne passende Gruppe: *kein Zugang* (Standard) oder eine Standardrolle.
- **Hostgruppen** (Rechte pro Gruppe, siehe *Maschinen → Gruppen*): je Zeile `Verzeichnisgruppe | Hostgruppe`, `*` = alle Hosts. Beispiel:

  ```
  team-web   | Webserver
  team-proxy | Reverse-Proxys
  linux-ops  | *
  ```

  Ist die Liste leer, dürfen Operatoren alle Hosts steuern. Sobald Zeilen eingetragen sind, steuert ein Konto **nur** die Hostgruppen seiner Verzeichnisgruppen – ohne Treffer keine (ansehen darf es weiterhin alles). Admins sind nie eingeschränkt.

Rolle, Hostgruppen und Passwort von Verzeichniskonten lassen sich unter *Benutzer* nicht von Hand ändern (sie würden beim nächsten Login überschrieben); deaktivieren (auch zu einem Ablaufdatum) und löschen geht. Ein gelöschtes Verzeichniskonto entsteht beim nächsten Anmelden neu – zum Sperren also deaktivieren. Ein lokales Konto in ein Verzeichniskonto umwandeln: lokales Konto löschen, dann mit dem Firmenkonto anmelden.

Benötigte Verbindungen: syschecker-Server → LDAP-Server 636/tcp (bzw. 389 mit StartTLS), → Identity Provider 443/tcp. Die Browser der Benutzer müssen den Identity Provider erreichen.
