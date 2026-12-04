#!/usr/bin/env bash
# Importe kibana/securelog-dashboard.ndjson : recrée la data view, les visualisations et le tableau de bord
# sur une installation neuve de Kibana (par exemple sur une autre machine).
set -euo pipefail
KIBANA="${KIBANA_URL:-http://localhost:5601}"
FILE="$(dirname "$0")/../kibana/securelog-dashboard.ndjson"
[ -f "$FILE" ] || { echo "Fichier introuvable : $FILE (lancez d'abord scripts/kibana_export.sh)"; exit 1; }

echo "Attente de Kibana sur $KIBANA ..."
for _ in $(seq 1 60); do
  curl -s "$KIBANA/api/status" | grep -q '"level":"available"' && break
  sleep 2
done
# La data view (id security_logs) doit exister avant les visualisations qui la référencent
"$(dirname "$0")/kibana_setup.sh"
curl -sf -X POST "$KIBANA/api/saved_objects/_import?overwrite=true" -H 'kbn-xsrf: true' -F "file=@$FILE"
echo
echo "Import terminé."
