#!/usr/bin/env bash
# The cdp-profile lab (docker-compose.cdp-lab.yml): the console with CYBER_PROFILE=cdp on
# port 8091, against a Hive Metastore, with the Docker Kafka, Flink and HBase.
#
#   ./scripts/cdp-lab.sh up     stop the oss console and its jobs, start the lab, deploy
#   ./scripts/cdp-lab.sh down   stop the lab's jobs and services (then ./start.sh for oss)
#
# The two consoles would fight over the same Flink job names, so only one runs at a time.
# Trino, Grafana, CloudBeaver, Lakekeeper and MinIO are stopped while the lab runs: the cdp
# profile does not use them, and the Docker VM needs their memory for the metastore.
set -euo pipefail
cd "$(dirname "$0")/.."

LAB="-f docker-compose.yml -f docker-compose.cdp-lab.yml"
HIVE_CONNECTOR="flink-sql-connector-hive-3.1.3_2.12-1.20.5.jar"

cancel_all_jobs() {
  for jid in $(curl -s localhost:8081/jobs/overview | python3 -c \
      "import json,sys; [print(j['jid']) for j in json.load(sys.stdin)['jobs'] if j['state'] not in ('FINISHED','CANCELED','FAILED')]"); do
    curl -s -X PATCH "localhost:8081/jobs/$jid?mode=cancel" >/dev/null
  done
}

case "${1:-}" in
  up)
    mkdir -p lib-cdp-lab
    [ -f "lib-cdp-lab/$HIVE_CONNECTOR" ] || curl -fsSL -o "lib-cdp-lab/$HIVE_CONNECTOR" \
      "https://repo1.maven.org/maven2/org/apache/flink/flink-sql-connector-hive-3.1.3_2.12/1.20.5/$HIVE_CONNECTOR"
    echo "==> Stopping the oss console, its jobs, and the services the cdp profile does not use"
    docker compose stop console grafana trino cloudbeaver lakekeeper minio
    cancel_all_jobs
    docker compose exec -T catalog-db psql -U lakekeeper -tc "SELECT 1 FROM pg_database WHERE datname = 'cyber_cdp'" \
      | grep -q 1 || docker compose exec -T catalog-db psql -U lakekeeper -c "CREATE DATABASE cyber_cdp"
    echo "==> Starting the lab (the Flink services restart with the Hive connector)"
    docker compose $LAB up -d hive-metastore jobmanager taskmanager sql-gateway console-cdp
    for _ in $(seq 1 90); do curl -fs localhost:8091/ >/dev/null 2>&1 && break; sleep 3; done
    echo "==> Deploying every stage through the cdp console"
    curl -fs -o /dev/null -X POST -d keep_state=on -d scope=all localhost:8091/deploy \
      || echo "Deploy returned an error: open http://localhost:8091"
    echo "Lab ready: http://localhost:8091 (cdp profile)"
    ;;
  down)
    cancel_all_jobs
    docker compose $LAB stop console-cdp hive-metastore
    docker compose $LAB rm -f console-cdp hive-metastore lab-warehouse-init
    echo "Lab stopped. ./start.sh brings the oss stack back (its Flink services restart without the Hive connector)."
    ;;
  *) echo "usage: $0 up|down" >&2; exit 1 ;;
esac
