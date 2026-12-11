#!/usr/bin/env bash
# Lance les tests du schéma Supabase sur un PostgreSQL local jetable.
# Usage : bash supabase/tests/run.sh [fichiers.sql…]   (PostgreSQL 15+ installé, binaires dans PG_BIN)
set -euo pipefail
ICI="$(cd "$(dirname "$0")" && pwd)"; RACINE="$(cd "$ICI/.." && pwd)"
PG_BIN="${PG_BIN:-$(ls -d /usr/lib/postgresql/*/bin 2>/dev/null | sort -V | tail -1)}"
DATA="$(mktemp -d)"; SOCK="$(mktemp -d)"; PORT=55432
QUI=""; if [ "$(id -u)" = 0 ]; then QUI="runuser -u postgres --"; chown postgres "$DATA" "$SOCK"; fi
nettoyer() { $QUI "$PG_BIN/pg_ctl" -D "$DATA" stop -m immediate >/dev/null 2>&1 || true; rm -rf "$DATA" "$SOCK"; }
trap nettoyer EXIT
$QUI "$PG_BIN/initdb" -D "$DATA" -U postgres -A trust >/dev/null
$QUI "$PG_BIN/pg_ctl" -D "$DATA" -o "-k $SOCK -p $PORT -c listen_addresses=''" -w start >/dev/null
PSQL=(psql -h "$SOCK" -p "$PORT" -U postgres -d postgres -v ON_ERROR_STOP=1 -q -X)
"${PSQL[@]}" -f "$ICI/bootstrap.sql"
for f in "$RACINE"/migrations/*.sql; do "${PSQL[@]}" -f "$f"; done
# Sans argument : tests d'accès et de calcul. Avec arguments : fichiers SQL à exécuter dans l'ordre.
if [ "$#" -eq 0 ]; then set -- "$ICI/acces_et_calculs.sql"; fi
for f in "$@"; do "${PSQL[@]}" -f "$f"; done
