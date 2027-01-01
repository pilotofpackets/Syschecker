"""Sicherungsziele für VM-Sicherungspläne – einmal definieren, in Plänen nur noch auswählen.

Typen:
- ``pve``  – ein Proxmox-Backup-Storage (Proxmox Backup Server, NFS, SMB/CIFS, Verzeichnis …): vzdump schreibt direkt
  dorthin, Proxmox räumt mit prune-backups keep-last=N auf.
- ``s3``, ``sftp``, ``ftp``, ``rclone`` (beliebiges rclone-Ziel), ``borg`` (Borg-Repository per SSH), ``restic``
  (Restic-Repository: SFTP, S3, REST-Server, B2 …) – externe Ziele. Proxmox kann dorthin nicht selbst sichern; vzdump schreibt deshalb in einen
  Proxmox-Storage als Zwischenablage (``via_storage``, Verzeichnis-Typ, nicht PBS), und ein Hook-Skript auf den
  Proxmox-Nodes lädt die fertige Datei per rclone hoch (optional mit openssl verschlüsselt) und behält am Ziel je VM
  die letzten ``keep`` Sicherungen. Das Hook-Skript schreibt eine Zeile ins Aufgabenprotokoll; syschecker prüft sie
  und meldet einen Fehler, wenn der Upload fehlt (z. B. Hook auf einem Node nicht eingerichtet).

syschecker selbst braucht keinen Zugang zum externen Ziel – nur die Proxmox-Nodes.
"""

from __future__ import annotations

import json
import re
import shlex

from . import storagebox
from .db import Database, now
from .plural import count as pl_count

TYPES = {"pve": "Proxmox-Storage (PBS, NFS, SMB …)", "s3": "S3-kompatibel", "sftp": "SFTP", "ftp": "FTP / FTPS",
         "borg": "Borg-Repository", "restic": "Restic-Repository", "rclone": "Rclone (beliebiges Ziel)"}
REMOTE = ("s3", "sftp", "ftp", "borg", "restic", "rclone")
# Eigene Verschlüsselung des Werkzeugs (Borg: repokey, Restic: immer); sonst openssl vor dem Upload
NATIVE_CRYPT = ("borg", "restic")
SECRETS = ("s3_secret_key", "sftp_key", "ftp_pass", "encrypt_pass", "borg_key", "restic_key", "restic_env",
           "rclone_config", "restic_sftp_pass", "hetzner_token")
FIELDS = {
    "pve": ("storage",),
    "s3": ("s3_endpoint", "s3_region", "s3_bucket", "s3_prefix", "s3_access_key", "s3_secret_key"),
    "sftp": ("sftp_host", "sftp_port", "sftp_user", "sftp_path", "sftp_key", "sftp_known_host"),
    "ftp": ("ftp_host", "ftp_port", "ftp_user", "ftp_pass", "ftp_path", "ftp_tls"),
    "borg": ("borg_host", "borg_port", "borg_user", "borg_path", "borg_key", "borg_known_host"),
    "restic": ("restic_repo", "restic_env", "restic_key", "restic_sftp_pass", "restic_known_host"),
    "rclone": ("rclone_config", "rclone_path"),
}
RESTIC_REPO_RE = re.compile(r"^(sftp:|s3:|rest:|b2:|azure:|gs:|swift:|rclone:)[^\s'\"`$;|&<>]{2,300}$")
ENV_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}=[^\n'`$]{0,500}$")
MULTILINE = ("sftp_key", "borg_key", "restic_key", "restic_env", "rclone_config", "sftp_known_host",
             "borg_known_host", "restic_known_host")
STORAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")
HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$|^\[?[0-9A-Fa-f:]{2,45}\]?$")
USER_RE = re.compile(r"^[A-Za-z0-9._@\\-]{1,128}$")
PATH_RE = re.compile(r"^[A-Za-z0-9._/ -]{0,200}$")
HOOK_PATH = "/usr/local/lib/syschecker/vzdump-upload.sh"
CONF_DIR = "/etc/syschecker/vzdump-upload.d"
RCLONE_CONF = "/etc/syschecker/rclone.conf"


def _pkg(cmd: str, package: str) -> str:
    """Programm auf dem Node installieren – notfalls mit aktualisierten Paketlisten; klappt es nicht, klar abbrechen."""
    apt = "DEBIAN_FRONTEND=noninteractive apt-get -q -y -o DPkg::Lock::Timeout=300"
    return (f"command -v {cmd} >/dev/null || {apt} install {package} || {{ {apt} update || true; "
            f"{apt} install {package} || true; }}\n"
            f"command -v {cmd} >/dev/null || {{ echo 'syschecker: FEHLER – {cmd} konnte nicht installiert werden "
            f"(apt-get install {package} von Hand prüfen)'; exit 1; }}\n")


OK_MARK = "syschecker-upload: OK"
CHECK_OK = "syschecker-check: OK"
CHECK_FAIL = ("syschecker-check: FEHLER", "syschecker-check: ERROR")
FAIL_MARK = "syschecker-upload: FEHLER"
FAIL_MARKS = (FAIL_MARK, "syschecker-upload: ERROR")        # auch englisch eingerichtete Nodes

HOOK_SCRIPT = r"""#!/bin/bash
# syschecker: vzdump-Hook (von syschecker erzeugt – nicht von Hand ändern).
# Lädt Sicherungen der Storages, für die es /etc/syschecker/vzdump-upload.d/<Storage>.conf gibt, per rclone an ein
# externes Ziel (S3, SFTP, FTP, Rclone, Borg, Restic) – optional verschlüsselt –, behält dort je VM die letzten KEEP
# und prüft die Kopien am Ziel (nach jedem Upload die Größe, alle CHECKDAYS Tage gründlich). Vor jeder Sicherung prüft
# er den freien Platz am Ziel; danach löscht er die Datei aus der Zwischenablage – auch wenn der Upload scheitert.
phase="${1:-}"; vmid="${3:-}"
case "$phase" in backup-start|backup-end|log-end|job-end) ;; *) exit 0 ;; esac
conf="/etc/syschecker/vzdump-upload.d/${STOREID:-none}.conf"
[ -f "$conf" ] || exit 0
REMOTE=""; KEEP=7; PASSFILE=""; MODE=rclone; REPO=""; SSHKEY=""; KNOWN=""; ENVFILE=""; CHECKDAYS=7; BWLIMIT=0; RAW=0; KEEPLOCAL=0
# shellcheck source=/dev/null
. "$conf"
case "$BWLIMIT" in ''|*[!0-9]*) BWLIMIT=0 ;; esac   # Bandbreite in KiB/s (0 = unbegrenzt)
plain=yes; [ -n "$PASSFILE" ] && plain=no           # Borg mit Passphrase: nie in ein unverschlüsseltes Repository (am Ziel ausgetauscht)
lim=""; [ "$BWLIMIT" -gt 0 ] && lim=" – höchstens $((BWLIMIT * 8192 / 1000000)) Mbit/s"
export PATH="${PATH:+$PATH:}/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"   # fehlende Systempfade hinten anhängen
# Zwischenablage leeren. KEEPLOCAL=1: der Storage ist zugleich selbst ein Sicherungsziel – dann bleibt alles liegen.
# Fremde Sicherungen (nicht von syschecker gestartet, erkennbar an der Notiz) bleiben, wenn ihr Upload scheitert.
file="${TARGET:-${TARFILE:-}}"; raw=""; tmp=""; uploaded=""
own() { grep -qs '^syschecker-Plan' "$1.notes"; }
base_of() { local n="${1##*/}"; printf '%s/%s' "$(dirname "$1")" "${n%%.*}"; }
clean() {
  [ -n "$raw" ] && rm -rf "$raw"
  [ -n "$tmp" ] && rm -f "$tmp"
  [ "$KEEPLOCAL" = 1 ] && return 0
  case "${file##*/}" in *1970_01_01-00_00_00*) return 0 ;; vzdump-*) ;; *) return 0 ;; esac
  if [ -n "$uploaded" ] || own "$file" || grep -qs '^syschecker: vor ' "$file.notes"; then rm -rf "$(base_of "$file")".*; fi
  return 0
}
if [ "$phase" = log-end ]; then          # Protokoll und Notiz zu einer schon gelöschten Sicherung
  case "${file##*/}" in vzdump-*) ;; *) exit 0 ;; esac
  if [ "$KEEPLOCAL" != 1 ] && [ ! -e "$file" ]; then b="$(base_of "$file")"; rm -f "$b.log" "$b"*.notes; fi
  exit 0
fi
[ "$phase" = backup-end ] && trap clean EXIT
if [ "$phase" = job-end ] && [ "$KEEPLOCAL" != 1 ]; then
  # Reste abgebrochener Läufe (Stromausfall, Neustart), älter als ein Tag: nur eigene Sicherungen, halbe Dateien,
  # Rohabbilder und Protokolle ohne Sicherung – nie Dateien, die jemand zurückgeholt hat
  dd="${DUMPDIR:-}"
  [ -n "$dd" ] || dd="$(dirname "$(pvesm path "$STOREID:backup/vzdump-qemu-1-2000_01_01-00_00_00.vma" 2>/dev/null)")"
  if [ "${dd#/}" != "$dd" ] && [ -d "$dd" ]; then
    find "$dd" -maxdepth 1 -name 'vzdump-*' ! -name '*1970_01_01-00_00_00*' -cmin +1440 2>/dev/null | while IFS= read -r f; do
      case "$f" in
        *.notes) own "${f%.notes}" && rm -rf "$(base_of "$f")".* ;;
        *.raw|*.dat|*.tmp) rm -rf "$f" ;;
        *.log) ls "${f%.log}".vma* "${f%.log}".tar* >/dev/null 2>&1 || rm -f "$f" ;;
      esac
    done
    find "$dd" -maxdepth 1 \( -name '.syschecker-upload.*' -o -name '.syschecker-fetch-*' \) -cmin +1440 \
      -exec rm -rf {} + 2>/dev/null
  fi
fi
need=""
case "$MODE" in borg) need="borg" ;; restic) need="restic"; case "$REPO" in rclone:*) need="restic rclone" ;; esac ;;
  *) need="rclone" ;; esac
for p in $need; do                      # fehlt ein Programm, installiert der Node es selbst nach
  if ! command -v "$p" >/dev/null 2>&1; then
    pkg="$p"; [ "$p" = borg ] && pkg=borgbackup
    echo "syschecker-upload: $p fehlt auf Node $(hostname) – wird installiert"
    export DEBIAN_FRONTEND=noninteractive
    apt="apt-get -q -y -o DPkg::Lock::Timeout=300"
    $apt install "$pkg" >/dev/null 2>&1 || { $apt update >/dev/null 2>&1; $apt install "$pkg" >/dev/null 2>&1; }
    if ! command -v "$p" >/dev/null 2>&1; then
      echo "syschecker-upload: FEHLER $p fehlt auf Node $(hostname) und ließ sich nicht installieren (apt-get install $pkg)"
      exit 1
    fi
  fi
done
rc="rclone --config /etc/syschecker/rclone.conf --retries 3 --low-level-retries 10"
[ "$BWLIMIT" -gt 0 ] && rc="$rc --bwlimit=${BWLIMIT}K"
ssh_opts="-i $SSHKEY -o UserKnownHostsFile=$KNOWN -o StrictHostKeyChecking=yes -o BatchMode=yes"
num='s/.*:[[:space:]]*//'
target_space() {                         # -> total, free, src (leer = das Ziel verrät es nicht, z. B. S3)
  about=""; case "$MODE" in borg|restic) ;; *) about="$REMOTE" ;; esac
  case "$REPO" in rclone:*) about="${REPO#rclone:}" ;; esac
  sh_user=""; sh_host=""; sh_port=""
  if [ -z "$about" ] && [ -n "$SSHKEY" ]; then        # SFTP mit Schlüssel: Server direkt fragen (nur gültige Teile)
    re_borg='^ssh://([A-Za-z0-9._-]+)@([A-Za-z0-9.-]+)(:([0-9]+))?/(\./)?([A-Za-z0-9._/~-]*)$'
    re_restic='^sftp:(//)?([A-Za-z0-9._-]+)@([A-Za-z0-9.-]+):(([0-9]+)/)?([A-Za-z0-9._/~-]*)$'
    if [[ "$REPO" =~ $re_borg ]]; then
      p="${BASH_REMATCH[6]}"; [ -z "${BASH_REMATCH[5]}" ] && p="/$p"          # ssh://u@h/abs, ssh://u@h/./rel
      sh_user="${BASH_REMATCH[1]}"; sh_host="${BASH_REMATCH[2]}"; sh_port="${BASH_REMATCH[4]:-22}"
      about=":sftp,host=$sh_host,user=$sh_user,port=$sh_port,key_file=$SSHKEY,known_hosts_file=$KNOWN:$p"
    elif [[ "$REPO" =~ $re_restic ]]; then
      sh_user="${BASH_REMATCH[2]}"; sh_host="${BASH_REMATCH[3]}"; sh_port="${BASH_REMATCH[5]:-22}"
      about=":sftp,host=$sh_host,user=$sh_user,port=$sh_port,key_file=$SSHKEY,known_hosts_file=$KNOWN:${BASH_REMATCH[6]}"
    fi
  fi
  total=""; free=""; src=""
  # Hetzner Storage Box: Größe und freien Platz so abfragen, wie Hetzner es dokumentiert (df über SSH, Port 23) –
  # die SFTP-Abfrage (statvfs) kennt die gebuchte Größe nicht und wird hier nie genommen (lieber keine Zahl)
  case "$sh_host" in
    *.your-storagebox.de)
      about=""
      d="$(timeout 60 ssh $ssh_opts -p 23 "$sh_user@$sh_host" df -m 2>/dev/null | awk 'NR == 2 { print $2, $4 }')"
      sb_total=""; sb_free=""; read -r sb_total sb_free <<< "$d"
      if [[ "$sb_total" =~ ^[0-9]+$ && "$sb_free" =~ ^[0-9]+$ ]] && [ "$sb_total" -gt 0 ]; then
        total=$(( sb_total * 1048576 )); free=$(( sb_free * 1048576 )); src=df
      fi ;;
  esac
  if [ -n "$about" ] && command -v rclone >/dev/null 2>&1; then
    a="$(timeout 120 $rc about --json "$about" 2>/dev/null | tr -d '\n')"
    total="$(printf '%s' "$a" | grep -o '"total": *[0-9]*' | sed "$num")"
    free="$(printf '%s' "$a" | grep -o '"free": *[0-9]*' | sed "$num")"
    [ -n "$total" ] && src=about
  fi
}
use_repo() {                             # Zugang zu Borg/Restic für die folgenden Befehle
  if [ "$MODE" = borg ]; then
    export BORG_REPO="$REPO" BORG_RSH="ssh $ssh_opts" BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK=$plain
    [ -n "$PASSFILE" ] && export BORG_PASSCOMMAND="cat $PASSFILE"
  elif [ "$MODE" = restic ]; then
    export RESTIC_REPOSITORY="$REPO" RESTIC_PASSWORD_FILE="$PASSFILE"
    if [ -n "$ENVFILE" ]; then set -a; . "$ENVFILE"; set +a; fi
    ro=(); [ -n "$SSHKEY" ] && ro=(-o "sftp.args=$ssh_opts")
  fi
  return 0
}
gib() { awk -v b="${1:-0}" 'BEGIN { if (b < 1073741824) printf "%.0f MiB", b / 1048576; else printf "%.1f GiB", b / 1073741824 }'; }
if [ "$phase" = backup-start ]; then
  # Reicht der Platz am Ziel? Gebraucht wird etwa so viel wie beim letzten Mal für diese VM, dazu 1 GiB Reserve.
  # Reicht er nicht, wird gar nicht erst gesichert (exit 1 bricht nur diese VM ab). Bleibt die Sicherung ohnehin lokal
  # liegen (KEEPLOCAL=1), entsteht sie trotzdem – dann scheitert höchstens der Upload.
  [ "$KEEPLOCAL" = 1 ] && exit 0
  target_space
  [[ "$free" =~ ^[0-9]+$ ]] || exit 0
  use_repo; last=""
  if [ "$MODE" = restic ]; then
    last="$(restic "${ro[@]}" snapshots --tag "vmid-$vmid" --json 2>/dev/null | grep -o '"data_added_packed": *[0-9]*' | tail -n 1 | sed "$num")"
  elif [ "$MODE" = borg ]; then
    last="$(borg info --last 1 --glob-archives "vzdump-*-$vmid-*" --json 2>/dev/null | grep -o '"deduplicated_size": *[0-9]*' | head -n 1 | sed "$num")"
  else
    last="$($rc lsjson --files-only --include "vzdump-{qemu,lxc}-$vmid-*" "$REMOTE" 2>/dev/null | grep -o '"Size": *[0-9]*' | tail -n 1 | sed "$num")"
  fi
  want=$(( ${last:-0} + 1073741824 ))
  if [ "$free" -lt "$want" ]; then       # erst Reste abgebrochener Uploads am Ziel entfernen (höchstens alle 6 h)
    stamp="/var/lib/syschecker/prune-${STOREID}"; mkdir -p /var/lib/syschecker
    if [ "$MODE" = restic ] || [ "$MODE" = borg ]; then
      if [ ! -f "$stamp" ] || [ -n "$(find "$stamp" -mmin +360 2>/dev/null)" ]; then
        touch "$stamp"
        echo "syschecker-progress: Ziel fast voll (frei $(gib "$free")) – nicht mehr benötigte Daten werden dort entfernt"
        if [ "$MODE" = restic ]; then
          restic "${ro[@]}" unlock >/dev/null 2>&1; restic "${ro[@]}" prune --quiet --max-repack-size 0 2>&1 | tail -n 3
        else borg compact 2>&1 | tail -n 3; fi
        target_space
      fi
    fi
    if [[ "$free" =~ ^[0-9]+$ ]] && [ "$free" -lt "$want" ]; then
      echo "syschecker-upload: FEHLER Ziel voll: frei $(gib "$free"), gebraucht werden etwa $(gib "$want") – nicht gesichert"
      exit 1
    fi
  fi
  exit 0
fi
if [ "$phase" = job-end ]; then
  # Inhalt am Ziel für syschecker (Seite „Zurückholen“): nach jedem Lauf, als JSON in Stücken – Fehler stören nicht
  echo "syschecker-list-begin $MODE"
  if [ "$MODE" = borg ]; then
    ( export BORG_REPO="$REPO" BORG_RSH="ssh $ssh_opts" BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK=$plain
      [ -n "$PASSFILE" ] && export BORG_PASSCOMMAND="cat $PASSFILE"
      borg list --json 2>/dev/null )
  elif [ "$MODE" = restic ]; then
    ( export RESTIC_REPOSITORY="$REPO" RESTIC_PASSWORD_FILE="$PASSFILE"
      if [ -n "$ENVFILE" ]; then set -a; . "$ENVFILE"; set +a; fi
      ro=(); [ -n "$SSHKEY" ] && ro=(-o "sftp.args=$ssh_opts")
      restic "${ro[@]}" snapshots --tag syschecker --json 2>/dev/null )
  else
    $rc lsjson --files-only "$REMOTE" 2>/dev/null
  fi | tr -d '\n' | fold -w 2000 | sed 's/^/syschecker-list: /'
  echo; echo "syschecker-list-end"
  # Platz am Ziel: belegt von den Sicherungen, dazu gesamt und frei, wenn das Ziel es verrät (rclone about)
  used=""
  if [ "$MODE" = borg ]; then
    used="$( (export BORG_REPO="$REPO" BORG_RSH="ssh $ssh_opts" BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK=$plain
      [ -n "$PASSFILE" ] && export BORG_PASSCOMMAND="cat $PASSFILE"
      borg info --json 2>/dev/null) | grep -o '"unique_csize": *[0-9]*' | head -n 1 | sed "$num")"
  elif [ "$MODE" = restic ]; then
    used="$( (export RESTIC_REPOSITORY="$REPO" RESTIC_PASSWORD_FILE="$PASSFILE"
      if [ -n "$ENVFILE" ]; then set -a; . "$ENVFILE"; set +a; fi
      ro=(); [ -n "$SSHKEY" ] && ro=(-o "sftp.args=$ssh_opts")
      restic "${ro[@]}" stats --mode raw-data --json 2>/dev/null) | grep -o '"total_size": *[0-9]*' | head -n 1 | sed "$num")"
  else
    used="$($rc size --json "$REMOTE" 2>/dev/null | grep -o '"bytes": *[0-9]*' | head -n 1 | sed "$num")"
  fi
  target_space
  echo "syschecker-space: used=${used:--} total=${total:--} free=${free:--} src=${src:--}"
  # gründliche Prüfung am Ziel – höchstens alle CHECKDAYS Tage, nie ein Abbruch
  state="/var/lib/syschecker/check-${STOREID}"
  mkdir -p /var/lib/syschecker
  [ -f "$state" ] && [ -z "$(find "$state" -mmin +$((CHECKDAYS * 1440 - 60)) 2>/dev/null)" ] && exit 0
  if [ "$MODE" = borg ]; then
    export BORG_REPO="$REPO" BORG_RSH="ssh $ssh_opts" BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK=$plain
    [ -n "$PASSFILE" ] && export BORG_PASSCOMMAND="cat $PASSFILE"
    if out="$(borg check --repository-only 2>&1 && borg check --archives-only --last 3 2>&1)"; then
      n="$(borg list --short 2>/dev/null | grep -c .)"
      echo "syschecker-check: OK Borg-Repository geprüft ($n Archive, Datenblöcke und die letzten 3 Archive)"; touch "$state"
    else echo "syschecker-check: FEHLER Borg: $(printf '%s' "$out" | tail -n 1)"; fi
  elif [ "$MODE" = restic ]; then
    export RESTIC_REPOSITORY="$REPO" RESTIC_PASSWORD_FILE="$PASSFILE"
    if [ -n "$ENVFILE" ]; then set -a; . "$ENVFILE"; set +a; fi
    ro=(); [ -n "$SSHKEY" ] && ro=(-o "sftp.args=$ssh_opts")
    restic "${ro[@]}" unlock >/dev/null 2>&1 || true    # nur veraltete Sperren (abgebrochener Lauf), laufende bleiben
    if out="$(restic "${ro[@]}" check --read-data-subset=5% 2>&1)"; then
      echo "syschecker-check: OK Restic-Repository geprüft (Struktur und 5 % der Daten gelesen)"; touch "$state"
    else echo "syschecker-check: FEHLER Restic: $(printf '%s' "$out" | tail -n 1)"; fi
  else
    if list="$($rc lsjson --files-only "$REMOTE" 2>&1)"; then
      n="$(printf '%s' "$list" | grep -o '"Size": *[0-9]*' | grep -vc ' *0$')"
      if [ "$n" -gt 0 ]; then echo "syschecker-check: OK $n Sicherung(en) am Ziel vorhanden und lesbar"; touch "$state"
      else echo "syschecker-check: FEHLER keine Sicherungen am Ziel gefunden"; fi
    else echo "syschecker-check: FEHLER Ziel nicht lesbar: $(printf '%s' "$list" | tail -n 1)"; fi
  fi
  exit 0
fi
if [ -z "$file" ] || [ ! -f "$file" ]; then echo "syschecker-upload: FEHLER Sicherungsdatei nicht gefunden"; exit 1; fi
# Rohabbilder (RAW=1, nur Borg/Restic und unkomprimierte VM-Sicherungen .vma): die Platten als einzelne Dateien
# entpacken und diese sichern – Blöcke stehen dann jedes Mal an derselben Stelle, unveränderte Teile erkennt das
# Ziel sicher wieder. Braucht vorübergehend so viel Platz wie die Sicherung selbst; reicht er nicht, wird wie bisher
# die .vma-Datei gesichert. Das entpackte Verzeichnis löscht clean am Ende.
src="$file"; vmasize=0
if [ "$RAW" = 1 ] && { [ "$MODE" = borg ] || [ "$MODE" = restic ]; }; then
  case "$file" in
    *.vma)
      dir="$(dirname "$file")"
      find "$dir" -maxdepth 1 -type d -name "vzdump-qemu-$vmid-*.raw" -exec rm -rf {} + 2>/dev/null   # Reste
      vmasize="$(stat -c %s "$file")"
      avail="$(df -P -k "$dir" | awk 'NR == 2 { print $4 }')"; avail=$(( ${avail:-0} * 1024 ))
      reserve=$(( 2 * 1024 * 1024 * 1024 ))
      if ! command -v vma >/dev/null 2>&1; then
        echo "syschecker-raw: vma fehlt auf Node $(hostname) – sichere die .vma-Datei"
      elif [ "$avail" -lt $(( vmasize + reserve )) ]; then
        echo "syschecker-raw: zu wenig Platz in der Zwischenablage für Rohabbilder (frei $(( avail >> 30 )) GiB," \
          "nötig $(( (vmasize + reserve) >> 30 )) GiB) – sichere die .vma-Datei"
      else
        raw="${file%.vma}.raw"
        echo "syschecker-progress: Platten werden als Rohabbilder entpackt (bessere Deduplizierung)"
        nio=(nice -n 10); command -v ionice >/dev/null 2>&1 && nio+=(ionice -c2 -n7)
        if out="$("${nio[@]}" vma extract "$file" "$raw" 2>&1)"; then src="$raw"
        else
          echo "syschecker-raw: Entpacken fehlgeschlagen ($(printf '%s' "$out" | tail -n 1)) – sichere die .vma-Datei"
          rm -rf "$raw"; raw=""
        fi
      fi ;;
    *.vma.*) echo "syschecker-raw: Sicherung ist komprimiert – Rohabbilder nur bei unkomprimierter Sicherung" ;;
  esac
fi
if [ "$MODE" = borg ]; then            # Borg: eigenes Archiv je Sicherung, verschlüsselt mit repokey (falls Passphrase)
  export BORG_REPO="$REPO" BORG_RSH="ssh $ssh_opts" BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK=$plain
  [ -n "$PASSFILE" ] && export BORG_PASSCOMMAND="cat $PASSFILE"
  arch="$(basename "$file")"; arch="${arch%%.*}"
  echo "syschecker-progress: Upload läuft (Borg, $(du -h "$file" | cut -f1))$lim"
  bl=()                                  # Bandbreite: Borg 1.2+ --upload-ratelimit, ältere --remote-ratelimit
  if [ "$BWLIMIT" -gt 0 ]; then
    if borg create --help 2>/dev/null | grep -q -- --upload-ratelimit; then bl=(--upload-ratelimit "$BWLIMIT")
    else bl=(--remote-ratelimit "$BWLIMIT"); fi
  fi
  if [ -n "$raw" ]; then                 # Rohabbilder: Archiv „….raw“, feste 4-MiB-Blöcke (Borg 1.2+) passen zu Platten
    arch="$arch.raw"; bl+=(--comment "syschecker-raw vma-size=$vmasize")
    borg create --help 2>/dev/null | grep -q 'fixed' && bl+=(--chunker-params fixed,4194304)
  fi
  borg create "${bl[@]}" --stats --compression auto,zstd,3 "::$arch" "$src" 2>&1 | awk '
    /^This archive:/ { print "syschecker-stats: neu übertragen " $(NF-1) " " $NF " von " $3 " " $4 " (nur Änderungen)"; fflush() }
    { print; fflush() }'
  if [ "${PIPESTATUS[0]}" != 0 ]; then echo "syschecker-upload: FEHLER Borg-Sicherung nach $REPO"; exit 1; fi
  borg prune --keep-last "$KEEP" --glob-archives "vzdump-*-$vmid-*" || true
  borg compact >/dev/null 2>&1 || true
  uploaded=1
  echo "syschecker-upload: OK $arch -> $REPO (Borg, ${raw:+Rohabbilder, }dedupliziert)"; exit 0
fi
if [ "$MODE" = restic ]; then          # Restic: verschlüsselt immer, je VM die letzten KEEP Stände
  export RESTIC_REPOSITORY="$REPO" RESTIC_PASSWORD_FILE="$PASSFILE"
  if [ -n "$ENVFILE" ]; then set -a; . "$ENVFILE"; set +a; fi
  ro=(); [ -n "$SSHKEY" ] && ro=(-o "sftp.args=$ssh_opts")
  [ "$BWLIMIT" -gt 0 ] && ro+=(--limit-upload "$BWLIMIT")
  echo "syschecker-progress: Upload beginnt$lim"
  # Fortschritt alle 10 s als „syschecker-progress: Restic 15 % geprüft …“ (syschecker zeigt ihn beim laufenden Plan an).
  # Restic liest die ganze Sicherung, überträgt aber nur Blöcke, die am Ziel fehlen; die Menge steht danach in
  # „syschecker-stats: neu übertragen … von …“.
  tags=(--tag syschecker --tag "vmid-$vmid")
  vmname="$(printf '%s' "${HOSTNAME:-}" | tr -cd 'A-Za-z0-9._-' | cut -c1-60)"   # VM-Name (setzt vzdump)
  [ -n "$vmname" ] && tags+=(--tag "name-$vmname")
  [ -n "$raw" ] && tags+=(--tag raw --tag "vmasize-$vmasize")
  restic "${ro[@]}" unlock >/dev/null 2>&1 || true    # veraltete Sperren eines abgebrochenen Laufs entfernen
  RESTIC_PROGRESS_FPS=0.1 restic "${ro[@]}" backup --json "${tags[@]}" "$src" 2>&1 | awk '
    /"message_type":"status"/ { if (match($0, /"percent_done":[0-9.eE+-]+/)) { p = int(substr($0, RSTART + 15, RLENGTH - 15) * 100)
        if (p != last) { print "syschecker-progress: Restic " p " % geprüft (überträgt nur Änderungen)"; fflush(); last = p } } next }
    /"message_type":"summary"/ { a = t = -1
      if (match($0, /"data_added":[0-9]+/)) a = substr($0, RSTART + 13, RLENGTH - 13)
      if (match($0, /"total_bytes_processed":[0-9]+/)) t = substr($0, RSTART + 24, RLENGTH - 24)
      if (a >= 0 && t >= 0) { print "syschecker-stats: neu übertragen " h(a) " von " h(t) " (nur Änderungen)"; fflush() }
      next }
    { print; fflush() }
    function h(b,  u, i) { split("B KiB MiB GiB TiB", u, " "); i = 1; while (b >= 1024 && i < 5) { b /= 1024; i++ }
      return sprintf("%.1f %s", b, u[i]) }'
  if [ "${PIPESTATUS[0]}" != 0 ]; then
    echo "syschecker-upload: FEHLER Restic-Sicherung nach $REPO"; exit 1
  fi
  # alle Stände dieser VM als eine Gruppe (der Name-Tag kann sich ändern, ältere Stände haben keinen)
  restic "${ro[@]}" unlock >/dev/null 2>&1 || true
  restic "${ro[@]}" forget --quiet --tag "vmid-$vmid" --group-by '' --keep-last "$KEEP" --prune || true
  uploaded=1
  echo "syschecker-upload: OK $(basename "$src") -> $REPO (Restic, ${raw:+Rohabbilder, }dedupliziert)"; exit 0
fi
name="$(basename "$file")"
if [ -n "$PASSFILE" ]; then
  tmp="$(mktemp "$(dirname "$file")/.syschecker-upload.XXXXXX")"
  if ! openssl enc -aes-256-cbc -pbkdf2 -iter 200000 -salt -pass "file:$PASSFILE" -in "$file" -out "$tmp"; then
    echo "syschecker-upload: FEHLER Verschlüsselung"; exit 1
  fi
  src="$tmp"; name="$name.enc"
fi
dir="$REMOTE"; case "$dir" in *:) ;; *) dir="$dir/" ;; esac
echo "syschecker-progress: Upload beginnt$lim"
$rc copyto --stats=10s --stats-one-line --stats-log-level=NOTICE "$src" "$dir$name" 2>&1 | awk '
  /[0-9]+%,/ { if (match($0, /[0-9.]+ ?[KMGT]?i?B \/ [0-9.]+ ?[KMGT]?i?B, [0-9]+%/)) { s = substr($0, RSTART, RLENGTH)
      n = split(s, a, ", "); print "syschecker-progress: Upload " a[n] " (" a[1] ")"; fflush() } next }
  { print; fflush() }'
if [ "${PIPESTATUS[0]}" != 0 ]; then echo "syschecker-upload: FEHLER Upload nach $REMOTE"; exit 1; fi
echo "syschecker-stats: ganze Sicherung übertragen ($(du -h "$src" | cut -f1))"
want="$(stat -c %s "$src")"            # Kopie am Ziel vollständig? (gleiche Größe)
got="$($rc lsjson --files-only "$dir$name" 2>/dev/null | grep -o '"Size": *[0-9]*' | head -n 1 | grep -o '[0-9]*$')"
if [ "$got" != "$want" ]; then echo "syschecker-upload: FEHLER Datei am Ziel unvollständig (${got:-0} von $want Bytes)"; exit 1; fi
old="$($rc lsf --files-only --include "vzdump-{qemu,lxc}-$vmid-*" "$REMOTE" | sort | head -n -"$KEEP")"
for f in $old; do $rc deletefile "$dir$f" || true; done
echo "syschecker-upload: OK $name -> $REMOTE ($(printf '%s' "$old" | grep -c .) alte entfernt)"
"""


def targets(db: Database) -> list[dict]:
    rows = db.query("SELECT * FROM vm_backup_targets ORDER BY name")
    for r in rows:
        r["cfg"] = json.loads(r["config"] or "{}")
    own = {r["cfg"].get("storage") for r in rows if r["type"] == "pve"}
    for r in rows:
        r["keep_local"] = r["type"] in REMOTE and r["cfg"].get("via_storage") in own
    return rows


def get(db: Database, tid) -> dict | None:
    if not tid:
        return None
    r = db.one("SELECT * FROM vm_backup_targets WHERE id = ?", (int(tid),))
    if r:
        r["cfg"] = json.loads(r["config"] or "{}")
        r["keep_local"] = r["type"] in REMOTE and keep_local(db, r["cfg"].get("via_storage") or "")
    return r


def keep_local(db: Database, storage: str) -> bool:
    """Ist die Zwischenablage zugleich selbst ein Sicherungsziel? Dann bleiben die Sicherungen dort liegen."""
    return any(json.loads(r["config"] or "{}").get("storage") == storage
               for r in db.query("SELECT config FROM vm_backup_targets WHERE type = 'pve'"))


def by_name(db: Database, name: str) -> dict | None:
    r = db.one("SELECT * FROM vm_backup_targets WHERE name = ?", (name,))
    return get(db, r["id"]) if r else None


def remote_name(t: dict) -> str:
    return f"syschecker{t['id']}"


def remote_path(t: dict) -> str:
    c = t["cfg"]
    if t["type"] == "rclone":
        return f"{remote_name(t)}:{c.get('rclone_path', '').strip('/')}"
    if t["type"] in ("borg", "restic"):
        return repo(t)
    if t["type"] == "s3":
        return f"{remote_name(t)}:{c['s3_bucket']}/{c.get('s3_prefix', '').strip('/')}".rstrip("/")
    return f"{remote_name(t)}:{c.get(t['type'] + '_path', '').rstrip('/')}"


def repo(t: dict) -> str:
    """Repository-Adresse für Borg/Restic."""
    c = t["cfg"]
    if t["type"] == "borg":
        path = c.get("borg_path") or "."
        return f"ssh://{c['borg_user']}@{c['borg_host']}:{c['borg_port']}/{path if path.startswith(('/', '~', '.')) else './' + path}"
    return c.get("restic_repo", "")


def encrypted(t: dict) -> bool:
    return t["type"] == "restic" or bool(t["cfg"].get("encrypt_pass"))


def describe(t: dict) -> str:
    c = t["cfg"]
    if t["type"] == "pve":
        return f"Proxmox-Storage {c['storage']}"
    if t["type"] in ("borg", "restic", "rclone"):
        where = repo(t) if t["type"] != "rclone" else f"rclone {_rclone_type(c)}:{c.get('rclone_path', '')}"
        return f"{where} über {c['via_storage']}, letzte {c['keep']} je VM" + (", verschlüsselt" if encrypted(t) else "")
    where = {"s3": lambda: f"s3://{c['s3_bucket']}/{c.get('s3_prefix', '')}",
             "sftp": lambda: f"sftp://{c['sftp_user']}@{c['sftp_host']}/{c.get('sftp_path', '')}",
             "ftp": lambda: f"ftp{'s' if c.get('ftp_tls') else ''}://{c['ftp_user']}@{c['ftp_host']}/"
                            f"{c.get('ftp_path', '')}"}[t["type"]]()
    return f"{where} über {c['via_storage']}, letzte {c['keep']} je VM" + (", verschlüsselt" if c.get("encrypt_pass") else "")


def masked(t: dict | None) -> dict:
    if not t:
        return {}
    return {k: (bool(v) if k in SECRETS else v) for k, v in t["cfg"].items()}


WINDOW_RE = re.compile(r"^([01]?\d|2[0-3]):([0-5]\d)\s*[-–]\s*([01]?\d|2[0-3]):([0-5]\d)$")


def normalize_window(value: str) -> str:
    """Upload-Zeitfenster „22:00-06:00“ (leer = jederzeit) prüfen und einheitlich schreiben."""
    value = (value or "").strip()
    if not value:
        return ""
    m = WINDOW_RE.match(value)
    if not m:
        raise ValueError("Upload-Zeitfenster: von–bis wie 22:00-06:00 (leer = jederzeit)")
    h1, m1, h2, m2 = (int(x) for x in m.groups())
    if (h1, m1) == (h2, m2):
        raise ValueError("Upload-Zeitfenster: Anfang und Ende müssen verschieden sein (leer = jederzeit)")
    return f"{h1:02d}:{m1:02d}-{h2:02d}:{m2:02d}"


def window_open(t: dict | None, local) -> bool:
    """Liegt die Ortszeit ``local`` (datetime) im Upload-Zeitfenster des Ziels? Ohne Fenster immer."""
    w = ((t or {}).get("cfg") or {}).get("window") or ""
    if t is None or t.get("type") not in REMOTE or not w:
        return True
    a, b = ((int(x[:2]) * 60 + int(x[3:])) for x in w.split("-"))
    cur = local.hour * 60 + local.minute
    return a <= cur < b if a < b else cur >= a or cur < b          # über Mitternacht


def bw_kib(t: dict) -> int:
    """Bandbreiten-Grenze des Ziels in KiB/s für rclone/restic/borg (0 = unbegrenzt); im Formular Mbit/s."""
    mbit = int((t.get("cfg") or {}).get("bwlimit") or 0)
    return max(1, round(mbit * 1_000_000 / 8 / 1024)) if mbit > 0 else 0


def limits_text(t: dict) -> str:
    """„max. 50 Mbit/s, geplante Uploads 22:00–06:00 Uhr“ für API und Protokolle (leer ohne Grenzen)."""
    c = t.get("cfg") or {}
    bw, w = int(c.get("bwlimit") or 0), (c.get("window") or "").replace("-", "–")
    if bw and w:
        return f"max. {bw} Mbit/s, geplante Uploads {w} Uhr"
    if bw:
        return f"max. {bw} Mbit/s"
    return f"geplante Uploads {w} Uhr" if w else ""


def clean(db: Database, form, tid: int | None = None) -> dict:
    """Formular prüfen -> {name, type, cfg}. Leere Geheimnisse behalten beim Bearbeiten den alten Wert."""
    old = get(db, tid) if tid else None
    name = str(form.get("name") or "").strip()[:60]
    if not re.match(r"^[\w .()-]{1,60}$", name):
        raise ValueError("Name: Buchstaben, Ziffern, Leerzeichen, . _ - ( )")
    other = db.one("SELECT id FROM vm_backup_targets WHERE name = ?", (name,))
    if other and other["id"] != tid:
        raise ValueError(f"Ein Ziel „{name}“ gibt es schon")
    typ = str(form.get("type") or "")
    if typ not in TYPES:
        raise ValueError("Typ wählen")
    if old and old["type"] != typ:
        raise ValueError("Der Typ eines Ziels lässt sich nicht ändern – neues Ziel anlegen")
    prev = old["cfg"] if old else {}
    cfg: dict = {}
    for key in FIELDS[typ] + (("via_storage", "keep", "encrypt_pass", "check_days", "bwlimit", "window",
                               "hetzner_token") if typ in REMOTE else ()):
        val = str(form.get(key) or "").strip()
        if key in SECRETS and not val:
            val = prev.get(key, "")
        if "\n" in val and key not in MULTILINE:
            raise ValueError(f"{key}: keine Zeilenumbrüche")
        cfg[key] = val
    if typ == "pve":
        if not STORAGE_RE.match(cfg["storage"]):
            raise ValueError("Proxmox-Storage: Name wie in Proxmox (z. B. pbs, nas-backup)")
    else:
        if not STORAGE_RE.match(cfg["via_storage"]):
            raise ValueError("Zwischenablage: Proxmox-Storage (Verzeichnis/NFS/SMB) angeben, auf den vzdump schreibt")
        for t in targets(db):
            if t["id"] != tid and t["type"] in REMOTE and t["cfg"].get("via_storage") == cfg["via_storage"]:
                raise ValueError(f"Storage {cfg['via_storage']} ist schon Zwischenablage für „{t['name']}“")
        try:
            cfg["keep"] = int(cfg["keep"] or 7)
        except ValueError:
            raise ValueError("Aufbewahrung: Zahl")
        if not 1 <= cfg["keep"] <= 365:
            raise ValueError("Aufbewahrung: 1–365")
        try:
            cfg["check_days"] = int(cfg.get("check_days") or 7)
        except ValueError:
            raise ValueError("Prüfung am Ziel: Zahl (Tage)")
        if not 1 <= cfg["check_days"] <= 90:
            raise ValueError("Prüfung am Ziel: alle 1–90 Tage")
        try:
            cfg["bwlimit"] = int(cfg.get("bwlimit") or 0)
        except ValueError:
            raise ValueError("Bandbreite: Zahl in Mbit/s (leer = unbegrenzt)")
        if not 0 <= cfg["bwlimit"] <= 100000:
            raise ValueError("Bandbreite: 1–100000 Mbit/s (leer = unbegrenzt)")
        cfg["window"] = normalize_window(cfg.get("window") or "")
        if form.get("hetzner_token_clear"):
            cfg["hetzner_token"] = ""
        if cfg.get("hetzner_token") and not storagebox.TOKEN_RE.match(cfg["hetzner_token"]):
            raise ValueError("Hetzner-API-Token: so einfügen, wie die Hetzner Console es anzeigt (ohne Leerzeichen)")
        if cfg.get("hetzner_token") and not storagebox.is_box({"type": typ, "cfg": cfg}):
            raise ValueError("Hetzner-API-Token: nur für Ziele auf einer Hetzner Storage Box (…your-storagebox.de)")
        if "encrypt" in form:                # Formular mit Schalter „Verschlüsseln / Unverschlüsselt“
            if form.get("encrypt") == "off":
                cfg["encrypt_pass"] = ""
            else:
                new_pass = str(form.get("encrypt_pass") or "")
                if new_pass and new_pass != str(form.get("encrypt_pass2") or ""):
                    raise ValueError("Die beiden Passphrasen stimmen nicht überein")
                if not cfg["encrypt_pass"]:
                    raise ValueError("Verschlüsselung: Passphrase angeben (mindestens 12 Zeichen) – oder „Unverschlüsselt“ "
                                     "wählen")
        if cfg["encrypt_pass"] and len(cfg["encrypt_pass"]) < 12:
            raise ValueError("Passphrase zum Verschlüsseln: mindestens 12 Zeichen")
    if typ == "s3":
        if cfg["s3_endpoint"] and not cfg["s3_endpoint"].startswith("https://"):
            raise ValueError("S3-Endpunkt muss mit https:// beginnen (leer = AWS)")
        if not re.match(r"^[a-z0-9][a-z0-9.-]{1,62}$", cfg["s3_bucket"]):
            raise ValueError("S3-Bucket: Kleinbuchstaben, Ziffern, . und -")
        cfg["s3_region"] = cfg["s3_region"] or "us-east-1"
        if not re.match(r"^[a-z0-9-]{1,40}$", cfg["s3_region"]):
            raise ValueError("S3-Region ungültig")
        if not PATH_RE.match(cfg["s3_prefix"]) or ".." in cfg["s3_prefix"]:
            raise ValueError("Präfix: nur Buchstaben, Ziffern, . _ - /")
        if not cfg["s3_access_key"] or not cfg["s3_secret_key"]:
            raise ValueError("S3: Access-Key und Secret-Key angeben")
    if typ in ("sftp", "ftp"):
        p = typ + "_"
        if not HOST_RE.match(cfg[p + "host"]):
            raise ValueError("Server: Hostname oder IP")
        if not USER_RE.match(cfg[p + "user"]):
            raise ValueError("Benutzer ungültig")
        try:
            cfg[p + "port"] = int(cfg[p + "port"] or (22 if typ == "sftp" else 21))
        except ValueError:
            raise ValueError("Port: Zahl")
        if not 1 <= cfg[p + "port"] <= 65535:
            raise ValueError("Port: 1–65535")
        if not PATH_RE.match(cfg[p + "path"]) or ".." in cfg[p + "path"]:
            raise ValueError("Pfad: nur Buchstaben, Ziffern, . _ - / und Leerzeichen")
    if typ == "sftp":
        cfg["sftp_key"] = cfg["sftp_key"].replace("\r\n", "\n").strip() + "\n" if cfg["sftp_key"].strip() else ""
        if "PRIVATE KEY" not in cfg["sftp_key"]:
            raise ValueError("SFTP: privaten SSH-Schlüssel (ohne Passphrase) einfügen")
        _pin(cfg, "sftp_known_host")
    if typ in NATIVE_CRYPT:              # Rohabbilder der VM-Platten statt der .vma-Datei (bessere Deduplizierung)
        cfg["raw"] = str(form.get("raw") or "").strip().lower() in ("1", "true", "on", "yes")
    if typ == "ftp":
        cfg["ftp_tls"] = bool(form.get("ftp_tls"))
        if not cfg["ftp_pass"]:
            raise ValueError("FTP: Passwort angeben")
    if typ == "borg":
        if not HOST_RE.match(cfg["borg_host"]):
            raise ValueError("Borg: Server (Hostname oder IP) angeben")
        if not USER_RE.match(cfg["borg_user"]):
            raise ValueError("Borg: Benutzer ungültig")
        try:
            cfg["borg_port"] = int(cfg["borg_port"] or 22)
        except ValueError:
            raise ValueError("Port: Zahl")
        if not PATH_RE.match(cfg["borg_path"]) or ".." in cfg["borg_path"] or not cfg["borg_path"].strip():
            raise ValueError("Borg: Pfad des Repositorys angeben (z. B. backups/proxmox)")
        _check_ssh(cfg, "borg")
    if typ == "restic":
        if not RESTIC_REPO_RE.match(cfg["restic_repo"]):
            raise ValueError("Restic: Repository wie „sftp:benutzer@server:/pfad“, „s3:https://…/bucket“, "
                             "„rest:https://…“ oder „b2:bucket:pfad“")
        env = [x.strip() for x in cfg["restic_env"].replace("\r", "").split("\n") if x.strip()]
        if any(not ENV_RE.match(x) for x in env):
            raise ValueError("Restic: Umgebungsvariablen je Zeile als NAME=Wert (z. B. AWS_ACCESS_KEY_ID=…)")
        cfg["restic_env"] = "\n".join(env)
        if cfg["restic_repo"].startswith("sftp:"):
            if cfg["restic_key"].strip() or not cfg["restic_sftp_pass"]:
                cfg["restic_sftp_pass"] = ""                 # Schlüssel hat Vorrang
                _check_ssh(cfg, "restic")
            else:                                            # Benutzer + Passwort (z. B. Storage Box) über rclone
                if not sftp_parts(cfg["restic_repo"])[0]:
                    raise ValueError("Restic mit Passwort: Benutzer in die Adresse schreiben, z. B. "
                                     "sftp://u123456@u123456.your-storagebox.de:23//home/restic")
                _pin(cfg, "restic_known_host")
        else:
            cfg["restic_key"] = cfg["restic_sftp_pass"] = ""
        if not cfg["encrypt_pass"]:
            raise ValueError("Restic verschlüsselt immer: Passwort für das Repository angeben (mindestens 12 Zeichen)")
    if typ == "rclone":
        cfg["rclone_config"] = cfg["rclone_config"].replace("\r\n", "\n").strip()
        lines = [x.strip() for x in cfg["rclone_config"].split("\n") if x.strip() and not x.strip().startswith(("#", ";"))]
        if lines and lines[0].startswith("["):
            lines = lines[1:]                          # Abschnittsname vergibt syschecker selbst
        if not lines or any(not re.match(r"^[a-z0-9_]{1,64}\s*=\s*[^\n]{0,2000}$", x) for x in lines) \
                or not any(re.match(r"^type\s*=\s*[a-z0-9]+$", x) for x in lines):
            raise ValueError("Rclone: Abschnitt aus „rclone config show“ einfügen (Zeilen „schlüssel = wert“, mit „type = …“)")
        cfg["rclone_config"] = "\n".join(lines)
        if not PATH_RE.match(cfg["rclone_path"]) or ".." in cfg["rclone_path"]:
            raise ValueError("Pfad: nur Buchstaben, Ziffern, . _ - / und Leerzeichen")
    return {"name": name, "type": typ, "cfg": cfg}


def _check_ssh(cfg: dict, p: str) -> None:
    """SSH-Schlüssel und geprüfter Server-Schlüssel für Borg/Restic per SFTP."""
    cfg[p + "_key"] = cfg[p + "_key"].replace("\r\n", "\n").strip() + "\n" if cfg[p + "_key"].strip() else ""
    if "PRIVATE KEY" not in cfg[p + "_key"]:
        raise ValueError("Privaten SSH-Schlüssel (ohne Passphrase) einfügen")
    _pin(cfg, p + "_known_host")


def known_keys(value: str) -> list[str]:
    """Server-Schlüssel aus dem Feld: je Zeile „typ schlüssel“ (auch „host typ schlüssel“ aus ssh-keyscan)."""
    keys = []
    for line in (value or "").replace("\r", "").split("\n"):
        parts = line.split()
        if len(parts) >= 2 and parts[-2].startswith(("ssh-", "ecdsa-")) and re.match(r"^[A-Za-z0-9+/=]{4,}$", parts[-1]):
            k = f"{parts[-2]} {parts[-1]}"
            if k not in keys:
                keys.append(k)
    return keys


def _pin(cfg: dict, field: str) -> None:
    keys = known_keys(cfg[field])
    if not keys:
        raise ValueError("Server-Schlüssel fehlt – „Server-Schlüssel abrufen“ klicken und Fingerabdruck prüfen")
    cfg[field] = "\n".join(keys)


def missing_key_types(t: dict) -> bool:
    """Ziel über rclone (SFTP, Restic mit Passwort) mit nur einem Server-Schlüssel – rclone (Go) handelt oft einen
    anderen Typ aus und meldet „knownhosts: key mismatch“. Dann Server-Schlüssel neu abrufen."""
    c = t.get("cfg") or {}
    field = "sftp_known_host" if t.get("type") == "sftp" else \
        "restic_known_host" if t.get("type") == "restic" and restic_password_mode(c) else ""
    return bool(field) and len(known_keys(c.get(field, ""))) < 2


def _known_file(hostname: str, value: str) -> str:
    """Inhalt der known_hosts-Datei: alle hinterlegten Schlüssel (rclone/Go handelt einen anderen Typ aus als
    OpenSSH – mit allen Typen passt jeder)."""
    return "\n".join(f"{hostname} {k}" for k in known_keys(value))


def _rclone_type(c: dict) -> str:
    m = re.search(r"^type\s*=\s*([a-z0-9]+)$", c.get("rclone_config") or "", re.M)
    return m.group(1) if m else "?"


def sftp_parts(repo_url: str) -> tuple[str, str, int, str]:
    """(Benutzer, Server, Port, Pfad) aus „sftp:user@host:/pfad“ oder „sftp://user@host:port//pfad“."""
    m = re.match(r"^sftp://(?:([^@/:]+)@)?([^:/]+)(?::(\d+))?/(.*)$", repo_url or "")
    if m:
        return m.group(1) or "", m.group(2), int(m.group(3) or 22), m.group(4)
    m = re.match(r"^sftp:(?:([^@/:]+)@)?([^:/]+):(.*)$", repo_url or "")
    if m:
        return m.group(1) or "", m.group(2), 22, m.group(3)
    return "", "", 22, ""


def restic_password_mode(c: dict) -> bool:
    """Restic per SFTP mit Benutzer und Passwort statt Schlüssel – läuft über rclone (Restic-Backend rclone:)."""
    return (c.get("restic_repo") or "").startswith("sftp:") and bool(c.get("restic_sftp_pass")) \
        and not c.get("restic_key")


def form_state(stored: dict | None, form) -> tuple[dict, dict, dict]:
    """Abgeschicktes Formular für die erneute Anzeige -> (t, tcfg, tin): t wie ein Ziel, tcfg die sichtbaren Werte,
    tin die eingetippten Geheimnisse (Passwörter, Schlüssel), damit nach einem Fehler nichts neu einzugeben ist."""
    get = (lambda k: str(form.get(k) or ""))
    typ = stored["type"] if stored else get("type") or "pve"
    t = {"id": stored["id"] if stored else None, "type": typ, "name": get("name")}
    tcfg = masked(stored)
    for key in {k for keys in FIELDS.values() for k in keys} | {"via_storage", "keep", "check_days", "bwlimit",
                                                                "window"}:
        if key not in SECRETS and key in form:
            tcfg[key] = get(key)
    tcfg["ftp_tls"] = bool(form.get("ftp_tls"))
    tcfg["raw"] = bool(form.get("raw"))
    tin = {k: get(k) for k in SECRETS + ("encrypt_pass2", "encrypt")}
    return t, tcfg, tin


def ssh_target(typ: str, form) -> tuple[str, int]:
    """(Server, Port) für „Server-Schlüssel abrufen“ je Zieltyp."""
    if typ == "restic":
        _, host, port, _ = sftp_parts(str(form.get("restic_repo") or ""))
        if not host:
            raise ValueError("Restic: Server-Schlüssel gibt es nur für sftp:-Repositorys")
        return host, port
    p = "borg" if typ == "borg" else "sftp"
    return str(form.get(p + "_host") or ""), int(form.get(p + "_port") or 22)


def save(db: Database, data: dict, tid: int | None = None) -> int:
    if tid:
        db.execute("UPDATE vm_backup_targets SET name = ?, config = ? WHERE id = ?",
                   (data["name"], json.dumps(data["cfg"]), tid))
        return tid
    return int(db.execute("INSERT INTO vm_backup_targets(name, type, config, created_at) VALUES(?, ?, ?, ?)",
                          (data["name"], data["type"], json.dumps(data["cfg"]), now())).lastrowid)


def used_by(db: Database, tid: int) -> list[str]:
    return [r["name"] for r in db.query("SELECT name FROM vm_policies WHERE target1_id = ? OR target2_id = ? OR "
                                        "restore_source = ?", (tid, tid, tid))]


def delete(db: Database, tid: int) -> None:
    users = used_by(db, tid)
    if users:
        raise ValueError("Ziel wird noch verwendet von: " + ", ".join(users))
    db.execute("DELETE FROM vm_backup_targets WHERE id = ?", (tid,))
    from . import targetspace
    targetspace.delete(db, tid)


def ensure_pve(db: Database, storage: str) -> int:
    """Proxmox-Storage-Ziel finden oder anlegen (Übernahme alter Pläne mit frei eingetragenem Storage)."""
    for t in targets(db):
        if t["type"] == "pve" and t["cfg"].get("storage") == storage:
            return t["id"]
    name, n = storage, 1
    while db.one("SELECT 1 FROM vm_backup_targets WHERE name = ?", (name,)):
        n += 1
        name = f"{storage} ({n})"
    return save(db, {"name": name, "type": "pve", "cfg": {"storage": storage}})


def migrate(db: Database) -> None:
    for p in db.query("SELECT id, storage, storage2 FROM vm_policies WHERE kind = 'backup' AND target1_id IS NULL "
                      "AND storage != ''"):
        t1 = ensure_pve(db, p["storage"])
        t2 = ensure_pve(db, p["storage2"]) if p["storage2"] else None
        db.execute("UPDATE vm_policies SET target1_id = ?, target2_id = ?, storage = '', storage2 = '' WHERE id = ?",
                   (t1, t2, p["id"]))


# --------------------------------------------------------------------------
# Einrichtung auf den Proxmox-Nodes
# --------------------------------------------------------------------------

def _heredoc(path: str, content: str, mode: str) -> str:
    marker = "SYSCHECKER_EOF"
    assert marker not in content
    return f"cat > {path} <<'{marker}'\n{content.rstrip(chr(10))}\n{marker}\nchmod {mode} {path}\n"


def install_script(t: dict) -> str:
    """Shell-Befehle für jeden Proxmox-Node (als root). Enthält Zugangsdaten – nur Admins zeigen."""
    if t["type"] not in REMOTE:
        return ""
    if t["type"] in NATIVE_CRYPT:
        return _install_repo(t)
    c, rn, q = t["cfg"], remote_name(t), shlex.quote
    conf = f"{CONF_DIR}/{c['via_storage']}"
    rcl = f"rclone config create --config {RCLONE_CONF} --non-interactive {rn}"
    if t["type"] == "s3":
        create = (f"{rcl} s3 provider={'Other' if c['s3_endpoint'] else 'AWS'} env_auth=false "
                  f"access_key_id={q(c['s3_access_key'])} secret_access_key={q(c['s3_secret_key'])} "
                  f"region={q(c['s3_region'])} no_check_bucket=true"
                  + (f" endpoint={q(c['s3_endpoint'])}" if c["s3_endpoint"] else "") + " >/dev/null\n")
        files = ""
    elif t["type"] == "sftp":
        files = (_heredoc(f"{conf}.key", c["sftp_key"], "600")
                 + _heredoc(f"{conf}.known_hosts", _known_file(_known_host_name(c), c["sftp_known_host"]), "600"))
        create = (f"{rcl} sftp host={q(c['sftp_host'])} port={c['sftp_port']} user={q(c['sftp_user'])} "
                  f"key_file={conf}.key known_hosts_file={conf}.known_hosts >/dev/null\n")
    elif t["type"] == "rclone":
        files = ""
        lines = c["rclone_config"].split("\n")
        create = (f"cat >> {RCLONE_CONF} <<'SYSCHECKER_EOF'\n[{rn}]\n" + "\n".join(lines) + "\nSYSCHECKER_EOF\n")
        assert "SYSCHECKER_EOF" not in c["rclone_config"]
    else:
        files = ""
        create = (f"{rcl} ftp host={q(c['ftp_host'])} port={c['ftp_port']} user={q(c['ftp_user'])} "
                  f"pass={q(c['ftp_pass'])} explicit_tls={'true' if c['ftp_tls'] else 'false'} --obscure >/dev/null\n")
    if c.get("encrypt_pass"):
        files += _heredoc(f"{conf}.pass", c["encrypt_pass"], "600")
    settings = (f"REMOTE={q(remote_path(t))}\nKEEP={int(c['keep'])}\nCHECKDAYS={int(c.get('check_days') or 7)}\n"
                f"BWLIMIT={bw_kib(t)}\n"
                + ("KEEPLOCAL=1\n" if t.get("keep_local") else "")
                + (f"PASSFILE={conf}.pass\n" if c.get("encrypt_pass") else ""))
    return (
        f"# syschecker: Upload-Hook für Ziel „{t['name']}“ – auf JEDEM Proxmox-Node als root ausführen\n"
        "set -e\n"
        + _pkg("rclone", "rclone")
        + storage_setup(c) + 
        f"install -d -m 700 /etc/syschecker {CONF_DIR}\n"
        "install -d -m 755 /usr/local/lib/syschecker\n"
        + _heredoc(HOOK_PATH, HOOK_SCRIPT, "755")
        + files
        + f"touch {RCLONE_CONF} && chmod 600 {RCLONE_CONF}\n"
        + f"rclone config delete --config {RCLONE_CONF} {rn} 2>/dev/null || true\n"
        + create
        + _heredoc(f"{conf}.conf", settings, "600")
        + "if grep -q '^script:' /etc/vzdump.conf 2>/dev/null; then\n"
        f"  grep -q '^script: {HOOK_PATH}$' /etc/vzdump.conf || "
        "echo 'ACHTUNG: /etc/vzdump.conf hat schon ein anderes Hook-Skript (script:) – bitte zusammenführen'\n"
        f"else\n  echo 'script: {HOOK_PATH}' >> /etc/vzdump.conf\nfi\n"
        f"rclone --config {RCLONE_CONF} lsf --max-depth 1 {q(remote_path(t))} >/dev/null "
        f"&& echo 'syschecker: Verbindung zu „{t['name']}“ ok' || echo 'syschecker: Ziel nicht erreichbar – Angaben prüfen'\n")


def storage_setup(c: dict) -> str:
    """Zwischenablage anlegen, falls es den Proxmox-Storage noch nicht gibt: Verzeichnis-Storage unter
    /var/lib/vz/<Name>, Inhalt „VZDump backup file“ (keep-last=1 nur als Netz – der Hook löscht nach dem Upload). Ein vorhandener Storage (z. B.
    NFS/SMB) bleibt unverändert. Die Storage-Liste gilt im ganzen Cluster – auf weiteren Nodes ist er dann schon da."""
    name = c["via_storage"]
    return (f"if ! pvesm status --storage {name} >/dev/null 2>&1; then\n"
            f"  install -d -m 700 /var/lib/vz/{name}\n"
            f"  pvesm add dir {name} --path /var/lib/vz/{name} --content backup --prune-backups keep-last=1 "
            f"&& echo 'syschecker: Proxmox-Storage „{name}“ angelegt (/var/lib/vz/{name})'\n"
            "fi\n")


def _known_host_name(c: dict, p: str = "sftp") -> str:
    return c[p + "_host"] if int(c[p + "_port"]) == 22 else f"[{c[p + '_host']}]:{c[p + '_port']}"


def _install_repo(t: dict) -> str:
    """Borg/Restic: Werkzeug installieren, Schlüssel und Passwort ablegen, Repository bei Bedarf anlegen."""
    c, q = t["cfg"], shlex.quote
    conf = f"{CONF_DIR}/{c['via_storage']}"
    borg = t["type"] == "borg"
    pw_mode = not borg and restic_password_mode(c)
    repo_url = repo(t)
    rclone_setup = ""
    if pw_mode:                     # Benutzer + Passwort: Restic spricht über rclone (sftp mit Passwort) mit dem Ziel
        user, host, port, path = sftp_parts(c["restic_repo"])
        rn = remote_name(t)
        repo_url = f"rclone:{rn}:{path}"
        known = _known_file(host if port == 22 else f"[{host}]:{port}", c["restic_known_host"])
        rclone_setup = (_heredoc(f"{conf}.known_hosts", known, "600")
                        + f"touch {RCLONE_CONF} && chmod 600 {RCLONE_CONF}\n"
                        + f"rclone config delete --config {RCLONE_CONF} {rn} 2>/dev/null || true\n"
                        + f"rclone config create --config {RCLONE_CONF} --non-interactive {rn} sftp host={q(host)} "
                          f"port={port} user={q(user)} pass={q(c['restic_sftp_pass'])} "
                          f"known_hosts_file={conf}.known_hosts --obscure >/dev/null\n")
    files, settings = rclone_setup, (f"MODE={t['type']}\nREPO={q(repo_url)}\nKEEP={int(c['keep'])}\n"
                                     f"CHECKDAYS={int(c.get('check_days') or 7)}\nBWLIMIT={bw_kib(t)}\n"
                                     + ("RAW=1\n" if c.get("raw") else "")
                                     + ("KEEPLOCAL=1\n" if t.get("keep_local") else ""))
    key = c.get("borg_key" if borg else "restic_key") or ""
    if key:
        if borg:
            known = _known_file(_known_host_name(c, "borg"), c["borg_known_host"])
        else:
            host, port = ssh_target("restic", c)
            known = _known_file(host if port == 22 else f"[{host}]:{port}", c["restic_known_host"])
        files += _heredoc(f"{conf}.key", key, "600") + _heredoc(f"{conf}.known_hosts", known, "600")
        settings += f"SSHKEY={conf}.key\nKNOWN={conf}.known_hosts\n"
    if c.get("encrypt_pass"):
        files += _heredoc(f"{conf}.pass", c["encrypt_pass"], "600")
        settings += f"PASSFILE={conf}.pass\n"
    env_lines = (c.get("restic_env") or "") if not borg else ""
    if pw_mode:
        env_lines = (env_lines + "\n" if env_lines else "") + f"RCLONE_CONFIG={RCLONE_CONF}"
    if env_lines:
        files += _heredoc(f"{conf}.env", env_lines, "600")
        settings += f"ENVFILE={conf}.env\n"
    ssh = f"ssh -i {conf}.key -o UserKnownHostsFile={conf}.known_hosts -o StrictHostKeyChecking=yes -o BatchMode=yes"
    if borg:
        env = (f"export BORG_REPO={q(repo(t))} BORG_RSH={q(ssh)} "
               f"BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK={'no' if c.get('encrypt_pass') else 'yes'}"
               + (f" BORG_PASSCOMMAND={q('cat ' + conf + '.pass')}" if c.get("encrypt_pass") else "") + "\n")
        init = ("borg info >/dev/null 2>&1 || borg init --encryption="
                + ("repokey-blake2" if c.get("encrypt_pass") else "none") + "\n"
                + ("borg info --json 2>/dev/null | grep -q '\"mode\": *\"none\"' && { echo 'syschecker: FEHLER – Repository ist "
                   "unverschlüsselt, obwohl eine Passphrase gesetzt ist – neuen Pfad angeben'; exit 1; }\n" if c.get("encrypt_pass") else "")
                + "borg info >/dev/null && echo 'syschecker: Verbindung zu „" + t["name"] + "“ ok' "
                "|| echo 'syschecker: Repository nicht erreichbar – Angaben prüfen'\n"
                + ("borg key export :: /etc/syschecker/borg-key-" + c["via_storage"] + ".txt 2>/dev/null && "
                   "echo 'syschecker: Borg-Schlüssel gesichert in /etc/syschecker/borg-key-" + c["via_storage"]
                   + ".txt – zusätzlich zur Passphrase sicher aufheben'\n" if c.get("encrypt_pass") else ""))
        pkg = _pkg("borg", "borgbackup")
    else:
        sftp = f" -o sftp.args={q(ssh[4:])}" if key else ""
        env = (f"export RESTIC_REPOSITORY={q(repo_url)} RESTIC_PASSWORD_FILE={conf}.pass\n"
               + (f"set -a; . {conf}.env; set +a\n" if env_lines else ""))
        init = (f"restic{sftp} cat config >/dev/null 2>&1 || restic{sftp} init\n"
                f"restic{sftp} cat config >/dev/null && echo 'syschecker: Verbindung zu „{t['name']}“ ok' "
                "|| echo 'syschecker: Repository nicht erreichbar – Angaben prüfen'\n")
        pkg = _pkg("restic", "restic") + (_pkg("rclone", "rclone") if pw_mode else "")
    return (
        f"# syschecker: {TYPES[t['type']]} „{t['name']}“ – auf JEDEM Proxmox-Node als root ausführen\n"
        "set -e\n" + pkg + storage_setup(c)
        + f"install -d -m 700 /etc/syschecker {CONF_DIR}\n"
        "install -d -m 755 /usr/local/lib/syschecker\n"
        + _heredoc(HOOK_PATH, HOOK_SCRIPT, "755")
        + files
        + _heredoc(f"{conf}.conf", settings, "600")
        + "if grep -q '^script:' /etc/vzdump.conf 2>/dev/null; then\n"
        f"  grep -q '^script: {HOOK_PATH}$' /etc/vzdump.conf || "
        "echo 'ACHTUNG: /etc/vzdump.conf hat schon ein anderes Hook-Skript (script:) – bitte zusammenführen'\n"
        f"else\n  echo 'script: {HOOK_PATH}' >> /etc/vzdump.conf\nfi\n"
        "set +e\n" + env + init)


def uninstall_script(t: dict) -> str:
    if t["type"] not in REMOTE:
        return ""
    conf = f"{CONF_DIR}/{t['cfg']['via_storage']}"
    return (f"rm -f {conf}.conf {conf}.key {conf}.known_hosts {conf}.pass {conf}.env\n"
            f"rclone config delete --config {RCLONE_CONF} {remote_name(t)} 2>/dev/null || true\n")


STATS_RE = re.compile(r"syschecker-stats: (.+)$")


def upload_stats(log_lines: list[str]) -> str:
    """„neu übertragen 120.0 MiB von 4.5 GiB (nur Änderungen)“ bzw. „ganze Sicherung übertragen (4.5G)“."""
    for line in reversed(log_lines or []):
        m = STATS_RE.search(line)
        if m:
            return _stats_text(m.group(1).strip())[:160]
    return ""


# Restic schreibt KiB/MiB …, Borg dezimal kB/MB/GB
_UNITS = {"B": 1, "KiB": 1024, "MiB": 1024 ** 2, "GiB": 1024 ** 3, "TiB": 1024 ** 4,
          "kB": 1000, "MB": 1000 ** 2, "GB": 1000 ** 3, "TB": 1000 ** 4}
_UNIT_RE = "|".join(_UNITS)
_NEW_RE = re.compile(rf"^neu übertragen ([\d.]+) ({_UNIT_RE}) von ([\d.]+) ({_UNIT_RE})\b")


_FULL_RE = re.compile(r"^ganze Sicherung übertragen \(([\d.,]+) ?([KMGT]?)i?B?\)")        # du -h: „4.5G“, „512M“


def upload_numbers(log_lines: list[str]) -> tuple[int | None, int | None]:
    """(hochgeladen, Größe der Sicherung) in Byte aus der Hook-Zeile „syschecker-stats: …“, sonst (None, None)."""
    text = next((m.group(1).strip() for m in map(STATS_RE.search, reversed(log_lines or [])) if m), "")
    if m := _NEW_RE.match(text):
        return round(float(m.group(1)) * _UNITS[m.group(2)]), round(float(m.group(3)) * _UNITS[m.group(4)])
    if m := _FULL_RE.match(text):
        size = round(float(m.group(1).replace(",", ".")) * 1024 ** " KMGT".index(m.group(2) or " "))
        return size, size
    return None, None


def _human(n: float) -> str:
    for unit in ("B", "KiB", "MiB", "GiB"):
        if abs(n) < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TiB"


def _stats_text(text: str) -> str:
    """Hook-Zeile Borg/Restic verständlich machen: Beim ersten Lauf ist fast alles neu – dann nicht „nur Änderungen“,
    sondern was wirklich passiert ist. Den Rest kannte das Ziel schon (gleiche Blöcke, auch von anderen VMs)."""
    m = _NEW_RE.match(text)
    if not m:
        return text
    new, total = float(m.group(1)) * _UNITS[m.group(2)], float(m.group(3)) * _UNITS[m.group(4)]
    a, b = _human(new), _human(total)          # einheitlich lesbar – der Node meldet mal „10070919680.0 B“
    if total <= 0:
        return text
    share = new / total
    if share >= 0.9:
        return f"{a} von {b} neu übertragen – fast alles neu (erste Sicherung oder viel verändert)"
    return f"neu übertragen {a} von {b} – {round((1 - share) * 100)} % lagen schon am Ziel"


def transfer_mode(t: dict) -> str:
    """Was bei jedem Lauf zum Ziel geht."""
    if t["type"] in NATIVE_CRYPT:
        if (t.get("cfg") or {}).get("raw"):
            return ("nur Änderungen (dedupliziert, VM-Platten als Rohabbilder) – nach der ersten Sicherung meist nur "
                    "die tatsächlich geänderten Blöcke")
        return "nur Änderungen (dedupliziert) – nach der ersten Sicherung meist nur ein Bruchteil der VM"
    if t["type"] in REMOTE:
        return "jedes Mal die ganze Sicherung (komprimiert)"
    return ""


def check_upload(log_lines: list[str]) -> str:
    """Aufgabenprotokoll von vzdump prüfen -> '' bei Erfolg, sonst Fehlertext."""
    text = "\n".join(log_lines)
    if OK_MARK in text:
        return ""
    for line in log_lines:
        for mark in FAIL_MARKS:
            if mark in line:
                return line.split(mark, 1)[1].strip() or "Upload fehlgeschlagen"
    return ("kein Upload – Hook-Skript auf diesem Proxmox-Node nicht eingerichtet? "
            "(Proxmox → Sicherung → Ziel → Einrichtung)")


# --------------------------------------------------------------------------
# Prüfung der Kopien am Ziel (das Hook-Skript prüft auf dem Node, syschecker liest das Aufgabenprotokoll)
# --------------------------------------------------------------------------

def check_result(log_lines: list[str]) -> tuple[bool, str] | None:
    """Ergebnis einer Prüfung am Ziel aus dem Aufgabenprotokoll -> (ok, Text) oder None (keine Prüfung fällig)."""
    for line in log_lines:
        if CHECK_OK in line:
            # der Upload-Hook auf dem Node schreibt „N Sicherung(en)“ – nicht dort ändern (sonst gälten alle Nodes
            # als veraltet), sondern hier: „1 Sicherung“ / „3 Sicherungen“
            text = line.split(CHECK_OK, 1)[1].strip()
            return True, re.sub(r"^(\d+) Sicherung\(en\)", lambda m: pl_count(m.group(1), "Sicherung|Sicherungen"),
                                text)
        for mark in CHECK_FAIL:
            if mark in line:
                return False, line.split(mark, 1)[1].strip() or "Prüfung fehlgeschlagen"
    return None


LIST_BEGIN, LIST_LINE, LIST_END = "syschecker-list-begin", "syschecker-list: ", "syschecker-list-end"
DUMP_RE = re.compile(r"vzdump-(qemu|lxc)-(\d+)-(\d{4})_(\d\d)_(\d\d)-(\d\d)_(\d\d)_(\d\d)")


def _iso_ts(value) -> int:
    """ISO-Zeit (Restic, Borg, rclone) -> Unixzeit. Restic/Go schreiben 0–9 Nachkommastellen (ohne Nullen am Ende) –
    auf Mikrosekunden kürzen, die Zeitzone bleibt erhalten. Unlesbar -> 0."""
    from datetime import datetime, timezone
    text = re.sub(r"(\.\d{1,6})\d*", r"\1", str(value or "").strip().replace("Z", "+00:00"))
    try:
        d = datetime.fromisoformat(text)
    except ValueError:
        return 0
    return int((d if d.tzinfo else d.replace(tzinfo=timezone.utc)).timestamp())


def _dump_info(name: str) -> tuple[int | None, int, str]:
    """(VMID, Zeitpunkt, Art) aus einem vzdump-Dateinamen."""
    m = DUMP_RE.search(name or "")
    if not m:
        return None, 0, ""
    from datetime import datetime
    try:
        ts = int(datetime(*(int(x) for x in m.groups()[2:])).timestamp())
    except ValueError:
        ts = 0
    return int(m.group(2)), ts, m.group(1)


def parse_inventory(log_lines: list[str]) -> list[dict] | None:
    """Inhalt am Ziel aus dem Aufgabenprotokoll (Hook, job-end) -> [{vmid, id, ts, name, size, kind}], neueste zuerst;
    None, wenn der Lauf keine Liste enthält."""
    mode, chunks, inside = "", [], False
    for line in log_lines:
        if LIST_BEGIN in line:
            mode, chunks, inside = line.split(LIST_BEGIN, 1)[1].strip(), [], True
        elif inside and LIST_LINE in line:
            chunks.append(line.split(LIST_LINE, 1)[1])
        elif inside and LIST_END in line:
            inside = False
            break
    else:
        if not mode:
            return None
    raw = "".join(chunks).strip()
    if not raw:
        return [] if mode else None
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    items = []
    if mode == "restic":
        for s in data if isinstance(data, list) else []:
            vmid = next((int(t[5:]) for t in s.get("tags") or [] if str(t).startswith("vmid-") and t[5:].isdigit()), None)
            path = (s.get("paths") or [""])[0]
            tags = [str(t) for t in s.get("tags") or []]
            # Rohabbilder: belegt ist so viel wie die .vma-Datei (Tag vmasize-…), nicht die volle Plattengröße
            vmasize = next((int(t[8:]) for t in tags if t.startswith("vmasize-") and t[8:].isdigit()), None)
            items.append({"vmid": vmid, "id": s.get("id") or s.get("short_id") or "",
                          "ts": _iso_ts(s.get("time")) or _dump_info(path)[1],
                          "name": path.rsplit("/", 1)[-1], "path": path, "kind": _dump_info(path)[2],
                          "size": vmasize or ((s.get("summary") or {}).get("total_bytes_processed")),
                          "raw": "raw" in tags or path.endswith(".raw")})
    elif mode == "borg":
        for a in (data.get("archives") if isinstance(data, dict) else None) or []:
            vmid, ts, kind = _dump_info(a.get("name") or a.get("archive") or "")
            items.append({"vmid": vmid, "id": a.get("name") or a.get("archive") or "", "kind": kind,
                          "ts": _iso_ts(a.get("start") or a.get("time")) or ts, "name": a.get("name") or "",
                          "size": None, "raw": str(a.get("name") or "").endswith(".raw")})
    else:
        for f in data if isinstance(data, list) else []:
            name = f.get("Name") or f.get("Path") or ""
            vmid, ts, kind = _dump_info(name)
            if vmid is None:
                continue
            items.append({"vmid": vmid, "id": f.get("Path") or name, "name": name, "kind": kind,
                          "ts": ts or _iso_ts(f.get("ModTime")), "size": f.get("Size")})
    items = [i for i in items if i["id"]]
    items.sort(key=lambda i: (-(i["ts"] or 0), i["vmid"] or 0))
    return items


def save_inventory(db: Database, tid: int, items: list[dict]) -> None:
    db.execute("INSERT INTO backup_target_items(target_id, ts, items_json) VALUES(?, ?, ?) ON CONFLICT(target_id) "
               "DO UPDATE SET ts = excluded.ts, items_json = excluded.items_json", (tid, now(), json.dumps(items)))


def inventory(db: Database, tid: int) -> dict | None:
    """{"ts": Stand, "items": [...]} – oder None, wenn das Ziel noch nichts gemeldet hat."""
    row = db.one("SELECT ts, items_json FROM backup_target_items WHERE target_id = ?", (tid,))
    if not row:
        return None
    items = json.loads(row["items_json"] or "[]")
    for i in items:                   # ältere Listen: Zeit fehlte bei manchen Restic-Ständen -> aus dem Dateinamen
        if not i.get("ts"):
            i["ts"] = _dump_info(i.get("name") or i.get("path") or "")[1] or None
    items.sort(key=lambda i: (-(i.get("ts") or 0), i.get("vmid") or 0))
    return {"ts": row["ts"], "items": items}


# Rohabbilder (Verzeichnis „vzdump-qemu-…raw“ mit qemu-server.conf und disk-drive-*.raw) wieder zu einer
# .vma-Datei daneben zusammensetzen – die kennt Proxmox als Sicherung. Danach wird das Verzeichnis gelöscht.
RAW_TO_VMA = r"""set --; for f in "$D"/disk-*.raw; do n="$(basename "$f" .raw)"; set -- "$@" "${n#disk-}=$f"; done
fw=(); [ -f "$D/qemu-server.fw" ] && fw=(-c "$D/qemu-server.fw")
vma create "${D%.raw}.vma" -c "$D/qemu-server.conf" "${fw[@]}" "$@" && rm -rf "$D"
ls -l "${D%.raw}.vma"
"""


def restore_commands(t: dict, item: dict) -> str:
    """Befehle für einen Proxmox-Node (root): diesen Stand vom Ziel in die Zwischenablage zurückholen. Danach kennt
    Proxmox die Sicherung und sie lässt sich in syschecker auf der VM-Seite zurückspielen. Rohabbilder werden dabei
    wieder zu einer .vma-Datei zusammengesetzt."""
    c, q = t["cfg"], shlex.quote
    raw = bool(item.get("raw")) or str(item.get("name") or "").endswith(".raw")
    via = c["via_storage"]
    conf = f"{CONF_DIR}/{via}"
    head = f"# syschecker: Stand „{item.get('name') or item['id']}“ von „{t['name']}“ zurückholen – auf einem Proxmox-Node als root\n"
    if t["type"] == "restic":
        pw = restic_password_mode(c)
        repo_url = f"rclone:{remote_name(t)}:{sftp_parts(c['restic_repo'])[3]}" if pw else repo(t)
        lines = [f"export RESTIC_REPOSITORY={q(repo_url)} RESTIC_PASSWORD_FILE={conf}.pass"]
        if c.get("restic_env") or pw:
            lines.append(f"set -a; . {conf}.env; set +a")
        ssh = (f"-i {conf}.key -o UserKnownHostsFile={conf}.known_hosts -o StrictHostKeyChecking=yes "
               "-o BatchMode=yes") if c.get("restic_key") else ""
        sparse = " $(restic restore --help 2>/dev/null | grep -q -- --sparse && echo --sparse)" if raw else ""
        lines.append("restic" + (f" -o {q('sftp.args=' + ssh)}" if ssh else "")
                     + f" restore {q(item['id'])} --target /{sparse}")
        if raw and item.get("path"):
            lines += [f"D={q(item['path'])}", RAW_TO_VMA.rstrip("\n")]
        elif item.get("path"):
            lines.append(f"ls -l {q(item['path'])}")
        return head + "\n".join(lines) + "\n"
    if t["type"] == "borg":
        ssh = f"ssh -i {conf}.key -o UserKnownHostsFile={conf}.known_hosts -o StrictHostKeyChecking=yes -o BatchMode=yes"
        lines = [f"export BORG_REPO={q(repo(t))} BORG_RSH={q(ssh)} "
                 f"BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK={'no' if c.get('encrypt_pass') else 'yes'}"]
        if c.get("encrypt_pass"):
            lines.append(f"export BORG_PASSCOMMAND={q('cat ' + conf + '.pass')}")
        lines.append(f"cd / && borg extract{' --sparse' if raw else ''} ::{q(item['id'])}")
        if raw:
            lines += [f"D=\"/$(borg list --short ::{q(item['id'])} | grep -E '/vzdump-qemu-[0-9]+-[0-9_-]+\\.raw$' "
                      "| head -n 1)\"", RAW_TO_VMA.rstrip("\n")]
        return head + "\n".join(lines) + "\n"
    name = item["name"]
    plain = name[:-4] if name.endswith(".enc") else name
    lines = [f"DIR=\"$(pvesh get /storage/{via} --output-format json | sed -n 's/.*\"path\":\"\\([^\"]*\\)\".*/\\1/p')/dump\"",
             f"rclone --config {RCLONE_CONF} copyto {q(remote_path(t) + ('' if remote_path(t).endswith(':') else '/') + item['id'])} \"$DIR/{name}\""]
    if name.endswith(".enc"):
        lines += [f"openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 -pass file:{conf}.pass -in \"$DIR/{name}\" "
                  f"-out \"$DIR/{plain}\" && rm -f \"$DIR/{name}\""]
    lines.append(f"ls -l \"$DIR/{plain}\"")
    return head + "\n".join(lines) + "\n"


def record_check(db: Database, t: dict, ok: bool, message: str, notifier=None) -> None:
    prev = last_check(db, t["id"])
    db.execute("INSERT INTO backup_target_checks(target_id, ts, ok, message) VALUES(?, ?, ?, ?)",
               (t["id"], now(), 1 if ok else 0, message[:500]))
    db.execute("DELETE FROM backup_target_checks WHERE target_id = ? AND ts < ?", (t["id"], now() - 400 * 86400))
    if notifier and not ok and (prev is None or prev["ok"]):
        notifier.emit("backup_failed", f"Kopie außer Haus „{t['name']}“: Prüfung am Ziel fehlgeschlagen", message)
    elif notifier and ok and prev is not None and not prev["ok"]:
        notifier.emit("backup_check_ok", f"Kopie außer Haus „{t['name']}“: Prüfung am Ziel wieder in Ordnung", message)


def external_times(db: Database) -> tuple[dict, dict]:
    """Letzte erfolgreiche Sicherung je VM an ein externes Ziel – für „VM ohne aktuelles Backup“ und die
    Sicherungs-Übersicht. Bei Restic/Borg liegt sie nur am Ziel (die Datei in der Zwischenablage wird gelöscht).
    -> ({(cluster_id, vmid): ts} aus Plan-Läufen und „Jetzt sichern“, {vmid: ts} aus dem Inhalt der Ziele)"""
    remote = {t["id"] for t in targets(db) if t["type"] in REMOTE}
    by_vm: dict = {}
    if remote:
        clusters = {r["name"]: r["id"] for r in db.query("SELECT id, name FROM proxmox_clusters")}
        pols = {p["id"] for p in db.query("SELECT id, target1_id, target2_id FROM vm_policies")
                if p["target1_id"] in remote or p["target2_id"] in remote}
        for r in db.query("SELECT policy_id, vm, MAX(ts) AS ts FROM vm_policy_runs WHERE ok = 1 "
                          "GROUP BY policy_id, vm"):
            m = re.match(r"^(.*?)/(\d+)(?: |$)", r["vm"] or "")
            if r["policy_id"] in pols and m and m.group(1) in clusters:
                k = (clusters[m.group(1)], int(m.group(2)))
                by_vm[k] = max(by_vm.get(k, 0), r["ts"])
        for o in db.query("SELECT cluster_id, vmid, target1_id, target2_id, MAX(finished_at) AS ts FROM vm_backup_now "
                          "WHERE state = 'ok' GROUP BY cluster_id, vmid, target1_id, target2_id"):
            if o["target1_id"] in remote or o["target2_id"] in remote:
                k = (o["cluster_id"], o["vmid"])
                by_vm[k] = max(by_vm.get(k, 0), o["ts"] or 0)
    stored: dict = {}
    for tid in remote:
        for it in (inventory(db, tid) or {}).get("items") or []:
            if it.get("vmid") is not None and it.get("ts"):
                stored[int(it["vmid"])] = max(stored.get(int(it["vmid"]), 0), int(it["ts"]))
    return by_vm, stored


def staging_only(db: Database) -> set[str]:
    """Storages, die nur Zwischenablage vor dem Upload sind (z. B. „cloud-backup“): Was dort liegt, ist kein
    Sicherungsort – es ist entweder schon am Ziel oder der Upload ist gescheitert."""
    names = {str(t["cfg"].get("via_storage") or "") for t in targets(db) if t["type"] in REMOTE and not t.get("keep_local")}
    return names - {""}


def last_backups(db: Database):
    """Funktion (cluster_id, vmid, backups) -> letzte gültige Sicherung {"time", "storage", "size", "external"} oder
    None: aus Proxmox ohne Zwischenablagen, dazu was am externen Ziel liegt."""
    skip, (by_vm, _) = staging_only(db), external_times(db)
    ext: dict[int, dict] = {}
    for t in targets(db):
        if t["type"] in REMOTE:
            for i in (inventory(db, t["id"]) or {}).get("items") or []:
                if i.get("vmid") is not None and (i.get("ts") or 0) > ext.get(int(i["vmid"]), {}).get("time", 0):
                    ext[int(i["vmid"])] = {"time": int(i["ts"]), "storage": t["name"], "size": i.get("size"),
                                           "external": True}

    def find(cluster_id: int, vmid: int, backups: list[dict]) -> dict | None:
        got = [{"time": b["time"], "storage": b.get("storage") or "", "size": b.get("size"), "external": False}
               for b in backups if b.get("time") and b.get("storage") not in skip]
        there = ext.get(int(vmid))
        run = by_vm.get((cluster_id, vmid)) or 0
        if there:
            got.append(there)
        if run > (there or {}).get("time", 0) + 86400:       # Liste vom Ziel älter als der letzte gelungene Lauf
            got.append({"time": run, "storage": "externes Ziel", "size": None, "external": True})
        return max(got, key=lambda b: b["time"], default=None)
    return find


def last_check(db: Database, tid: int) -> dict | None:
    r = db.one("SELECT * FROM backup_target_checks WHERE target_id = ? ORDER BY id DESC LIMIT 1", (tid,))
    if r and r.get("message"):
        from .proxmox import fix_mojibake          # ältere Einträge: Umlaute aus dem Proxmox-Protokoll reparieren
        r["message"] = fix_mojibake(r["message"])
    return r
