#!/usr/bin/env bash
# Crée (ou remplace) la « data view » Kibana sur les index security_logs*.
# À lancer une fois, avant de construire les visualisations. Sans danger si on le relance.
set -euo pipefail
KIBANA="${KIBANA_URL:-http://localhost:5601}"

echo "Attente de Kibana sur $KIBANA ..."
for _ in $(seq 1 60); do
  curl -s "$KIBANA/api/status" | grep -q '"level":"available"' && break
  sleep 2
done

code=$(curl -s -o /tmp/kibana_setup.out -w '%{http_code}' -X POST "$KIBANA/api/data_views/data_view" \
  -H 'kbn-xsrf: true' -H 'Content-Type: application/json' \
  -d '{"override":true,"data_view":{"id":"security_logs","name":"Security logs","title":"security_logs*","timeFieldName":"@timestamp"}}')
if [ "$code" = "200" ]; then
  echo "Data view « Security logs » prête (identifiant : security_logs)."
else
  echo "Échec (code $code) :"; cat /tmp/kibana_setup.out; echo; exit 1
fi
