#!/usr/bin/env bash
# Exporte le(s) tableau(x) de bord Kibana et tout ce dont ils dépendent (visualisations, data view)
# vers kibana/securelog-dashboard.ndjson, fichier à versionner dans Git.
set -euo pipefail
KIBANA="${KIBANA_URL:-http://localhost:5601}"
OUT="$(dirname "$0")/../kibana/securelog-dashboard.ndjson"

curl -sf -X POST "$KIBANA/api/saved_objects/_export" \
  -H 'kbn-xsrf: true' -H 'Content-Type: application/json' \
  -d '{"type":["dashboard"],"includeReferencesDeep":true,"excludeExportDetails":true}' -o "$OUT"
echo "Export écrit dans $OUT ($(grep -c . "$OUT") objets)."
