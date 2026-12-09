#!/usr/bin/env bash
# Déploiement d'une version sur le serveur courant, avec retour arrière automatique.
# Usage : ./scripts/deploy.sh <branche ou tag>      (exemples : ./scripts/deploy.sh main, ./scripts/deploy.sh v1.0.0)
# Étapes : mémoriser la version actuelle, récupérer la nouvelle, reconstruire, attendre /health ; en cas d'échec,
# revenir à la version précédente et la reconstruire.
set -euo pipefail

TARGET="${1:?Usage: $0 <branche-ou-tag>}"
URL="${HEALTH_URL:-http://localhost:8000/health}"
WAIT_SECONDS="${WAIT_SECONDS:-180}"

cd "$(dirname "$0")/.."
PREVIOUS="$(git rev-parse HEAD)"

wait_healthy() {
  local deadline=$((SECONDS + WAIT_SECONDS))
  until curl -sf "$URL" > /dev/null; do
    [ "$SECONDS" -ge "$deadline" ] && return 1
    sleep 5
  done
}

echo "Version actuelle : $PREVIOUS"
git fetch --tags origin
git checkout --quiet "$TARGET"
git pull --quiet --ff-only origin "$TARGET" 2>/dev/null || true
docker compose up -d --build

if wait_healthy; then
  echo "Déploiement réussi : $(git rev-parse --short HEAD)"
  exit 0
fi

echo "Échec du déploiement : retour à $PREVIOUS" >&2
docker compose logs --tail=60 webapp >&2 || true
git checkout --quiet "$PREVIOUS"
docker compose up -d --build
wait_healthy && echo "Retour arrière effectué." >&2 || echo "Retour arrière : l'application ne répond toujours pas." >&2
exit 1
