#!/bin/sh
# Startskript für „Git-Projekte“: die Testinstallation nach einem git pull neu bauen und starten.
#
# Startskripte laufen als Besitzer des Repositorys, nicht als root. Dieses Skript ruft deshalb
# tools/test-install.sh per sudo ohne Passwort auf – dafür einmalig auf dem Server (als root) erlauben:
#
#   echo "$(stat -c %U .) ALL=(root) NOPASSWD: /bin/sh $(pwd)/tools/test-install.sh" \
#       | sudo tee /etc/sudoers.d/syschecker-test && sudo chmod 440 /etc/sudoers.d/syschecker-test
#
# (im Ordner System-Checker ausführen). In syschecker: Startskript „tools/test-update.sh“, Zeitlimit 1200 s –
# der erste Bau dauert einige Minuten.
set -eu

cd "$(dirname "$0")/.."
DIR=$(pwd)

if [ "$(id -u)" = 0 ]; then
    exec /bin/sh "$DIR/tools/test-install.sh"
fi
if ! sudo -n /bin/sh "$DIR/tools/test-install.sh"; then
    cat >&2 <<HINT

FEHLER: tools/test-install.sh braucht root, sudo ohne Passwort ist aber nicht erlaubt.
Einmalig auf dem Server erlauben:

  echo "$(id -un) ALL=(root) NOPASSWD: /bin/sh $DIR/tools/test-install.sh" | sudo tee /etc/sudoers.d/syschecker-test
  sudo chmod 440 /etc/sudoers.d/syschecker-test
HINT
    exit 1
fi
