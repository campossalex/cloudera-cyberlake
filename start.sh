#!/usr/bin/env bash
# Start the cybersec prototype.
#
#   ./start.sh                   download JARs, build HBase, start everything, deploy every stage
#   ./start.sh --services-only   start everything, deploy nothing (deploy from the console)
#   ./start.sh --reset           wipe all data first (any mode)
set -euo pipefail
cd "$(dirname "$0")"

DEPLOY=true
RESET=false
for arg in "$@"; do
  case "$arg" in
    --services-only) DEPLOY=false ;;
    --reset) RESET=true ;;
    *) echo "unknown option: $arg" >&2; exit 1 ;;
  esac
done

command -v docker >/dev/null || { echo "Docker is required." >&2; exit 1; }
docker compose version >/dev/null || { echo "Docker Compose v2 is required." >&2; exit 1; }

./scripts/download-jars.sh

if $RESET; then
  echo "==> Removing containers and volumes"
  docker compose down -v --remove-orphans
fi

echo "==> Building the HBase image (first run only takes a few minutes)"
docker compose build hbase

echo "==> Starting services"
docker compose up -d

echo "==> Waiting for the console"
for _ in $(seq 1 120); do
  if curl -fs http://localhost:8090/ >/dev/null 2>&1; then break; fi
  sleep 3
done
curl -fs http://localhost:8090/ >/dev/null || { echo "The console did not come up: docker compose logs console" >&2; exit 1; }

if $DEPLOY; then
  echo "==> Deploying every stage (threat intel ingest, each source's jobs, profiles)"
  curl -fs -o /dev/null -X POST -d keep_state=on http://localhost:8090/deploy \
    || echo "Deploy returned an error: open http://localhost:8090 to see which stage failed."
fi

cat <<'EOF'

Ready.
  cyber-console      http://localhost:8090
  Grafana            http://localhost:3000   (Cybersec overview dashboard, no login)
  Flink UI           http://localhost:8081
  Redpanda Console   http://localhost:8082
  Trino              http://localhost:8080
  CloudBeaver        http://localhost:8978   (SQL on Trino, no login)
  MinIO console      http://localhost:9001   (admin / password)
  Lakekeeper UI      http://localhost:8181/ui
  HBase master UI    http://localhost:16010

Stop:  docker compose down        Wipe:  docker compose down -v
EOF
