#!/usr/bin/env bash
#
# Builds the PENM test bundle for SNT: the backend, frontend and sensor images
# plus the database image, saved into one archive with the compose file, the
# settings template, the alert replay script, the sample alerts and the guide.
#
#   deploy/snt/scripts/make-bundle.sh [output-dir]      # default: deploy/snt/build
#   SKIP_BUILD=1 deploy/snt/scripts/make-bundle.sh      # reuse the :snt images already built
#
# Needs Docker and about 3 GB free (images, then the archive). The frontend is
# built for http://localhost:5555: SNT opens the UI on the machine that runs it.
# Writes <output-dir>/penm-snt-<date>.tar.gz.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
OUT_DIR="${1:-$REPO/deploy/snt/build}"
DB_IMAGE="${DB_IMAGE:-timescale/timescaledb:latest-pg14}"
API_BASE_URL="http://localhost:5555"
WS_URL="ws://localhost:5002"
IMAGES=(penm-backend:snt penm-frontend:snt penm-sensor:snt "$DB_IMAGE")
STAMP="$(date +%Y%m%d)"
NAME="penm-snt-$STAMP"
STAGE="$OUT_DIR/$NAME"

fail() { echo "ERROR: $*" >&2; exit 1; }
command -v docker >/dev/null || fail "docker is not installed"
docker info >/dev/null 2>&1 || fail "the Docker daemon is not reachable"

cd "$REPO"
if [ -n "$(git status --porcelain 2>/dev/null)" ]; then
    echo "WARNING: the working tree has uncommitted changes; they go into the images."
fi

if [ "${SKIP_BUILD:-}" != "1" ]; then
    echo "== backend"
    docker build -t penm-backend:snt server
    echo "== frontend (API $API_BASE_URL)"
    docker build --build-arg API_BASE_URL="$API_BASE_URL" --build-arg WS_URL="$WS_URL" \
        -t penm-frontend:snt .
    echo "== sensor"
    docker build -f deploy/k8s/images/sensor/Dockerfile -t penm-sensor:snt .
    echo "== database image"
    docker pull "$DB_IMAGE"
fi
for image in "${IMAGES[@]}"; do
    docker image inspect "$image" >/dev/null 2>&1 || fail "image $image is missing (build without SKIP_BUILD=1)"
done

rm -rf "$STAGE"
mkdir -p "$STAGE/assets"
echo "== saving images"
docker save "${IMAGES[@]}" | gzip > "$STAGE/penm-images.tar.gz"

cp deploy/snt/docker-compose.yml deploy/snt/.env.example deploy/snt/replay_alerts.py "$STAGE/"
cp tests/backend/fixtures/xtrust_alerts_received.jsonl "$STAGE/"
cp docs/alerts-integration.html "$STAGE/"
cp docs/assets/guide.css "$STAGE/assets/"
{
    echo "PENM test bundle for SNT, built $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "git: $(git rev-parse --short HEAD 2>/dev/null || echo unknown)$( [ -n "$(git status --porcelain 2>/dev/null)" ] && echo ' (with uncommitted changes)')"
    echo "frontend API_BASE_URL: $API_BASE_URL"
    for image in "${IMAGES[@]}"; do
        echo "$image $(docker image inspect --format '{{.Id}}' "$image")"
    done
} > "$STAGE/VERSION.txt"

echo "== packing"
tar -C "$OUT_DIR" -czf "$OUT_DIR/$NAME.tar.gz" "$NAME"
rm -rf "$STAGE"
echo "Bundle: $OUT_DIR/$NAME.tar.gz ($(du -h "$OUT_DIR/$NAME.tar.gz" | cut -f1))"
echo "Guide inside: $NAME/alerts-integration.html"
