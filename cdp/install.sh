#!/usr/bin/env bash
# Deploy CyberLake on a running single-node CDP 7.3.2 cluster, in one command, from a clone
# of this repository on the cluster node:
#
#   git clone <repo-url> cybersec-tk && cd cybersec-tk && ./cdp/install.sh
#
# Run it as a user with sudo (ec2-user on the AWS nodes). Idempotent: rerun it after a
# `git pull` to upgrade; running jobs are restarted from a savepoint.
#
# What it does, in order:
#   1. finds the cluster's services on this node (Kafka, ZooKeeper, Hive Metastore, HDFS,
#      HBase and its REST server, Schema Registry, PostgreSQL) and writes
#      $CYBER_HOME/console.env (kept if it exists: edit it, then rerun);
#   2. copies the console, the generator and the scripts to $CYBER_HOME (default /opt/cyber);
#   3. prepares the cluster: HDFS home and /cyber directories (with ACLs for hive), Kafka
#      topics, the HBase table, the console's PostgreSQL role and database;
#   4. starts the Flink YARN session and SQL Gateway, the console (on 0.0.0.0:8090) and the
#      data generator;
#   5. deploys every stage (Deploy everything) and waits for the jobs to run.
#
# Options (environment):
#   CYBER_HOME=/opt/cyber   where it runs from
#   GENERATOR=0             do not start the synthetic data generator
#   CONSOLE_HOST=127.0.0.1  serve the console on localhost only (default: all interfaces)
#   CONSOLE_DB=postgresql://user:pass@host:5432/db   an existing database instead of a local one
#
# Prerequisites: Kafka, HDFS, YARN, Hive Metastore and the Flink (CSA) parcel installed and
# running; Python 3.9+; internet access to Maven Central (Flink connectors) and PyPI.
# Optional: HBase (live threat-intel lookup), HBase REST, Schema Registry (the Avro source).
set -euo pipefail

REPO=$(cd "$(dirname "$0")/.." && pwd)
CYBER_HOME=${CYBER_HOME:-/opt/cyber}
GENERATOR=${GENERATOR:-1}
FQDN=$(hostname -f)
step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
open_port() { timeout 3 bash -c "</dev/tcp/$FQDN/$1" 2>/dev/null; }
die() { echo "error: $*" >&2; exit 1; }

# ── 1. The cluster's services ─────────────────────────────────────────────────
step "Checking the cluster's services on $FQDN"
for need in "Kafka:9092" "ZooKeeper:2181" "Hive Metastore:9083" "HDFS NameNode:8020"; do
  open_port "${need#*:}" || die "${need%:*} does not answer on $FQDN:${need#*:}"
  echo "  ${need%:*}: ok"
done
[ -d /opt/cloudera/parcels/FLINK/lib/flink ] || die "the Flink (CSA) parcel is not activated"
yarn node -list >/dev/null 2>&1 || die "YARN does not answer"
HBASE_ON=0; open_port 16000 && open_port 16020 && HBASE_ON=1
HBASE_REST_ON=0; open_port 20550 && HBASE_REST_ON=1
SR_ON=0; open_port 7788 && SR_ON=1
echo "  HBase: $([ $HBASE_ON = 1 ] && echo ok || echo 'not running: no live threat-intel lookup')"
echo "  HBase REST: $([ $HBASE_REST_ON = 1 ] && echo ok || echo 'not running: Threat intel lists from Kafka')"
echo "  Schema Registry: $([ $SR_ON = 1 ] && echo ok || echo 'not running: the Avro source iot_devices will not get data')"
PY=$(command -v python3.11 || command -v python3.12 || command -v python3) || die "no python3"
"$PY" -c 'import sys; sys.exit(sys.version_info < (3, 9))' || die "$PY is older than 3.9"

# ── 2. Files ──────────────────────────────────────────────────────────────────
step "Installing into $CYBER_HOME"
sudo mkdir -p "$CYBER_HOME" && sudo chown "$(id -un):$(id -gn)" "$CYBER_HOME"
rsync -a --delete --exclude __pycache__ --exclude .pytest_cache --exclude tests "$REPO/console" "$REPO/datagen" "$CYBER_HOME/"
cp "$REPO/cdp/console.sh" "$REPO/cdp/flink-session.sh" "$CYBER_HOME/"
chmod +x "$CYBER_HOME"/*.sh
ENV=$CYBER_HOME/console.env
if [ -f "$ENV" ]; then
  echo "  keeping $ENV (delete it to detect the services again)"
else
  {
    echo "# Written by cdp/install.sh for $FQDN on $(date -u +%F). Edit, then rerun install.sh."
    echo "KAFKA_BOOTSTRAP=$FQDN:9092"
    echo "HIVE_METASTORE_URI=thrift://$FQDN:9083"
    echo "ICEBERG_WAREHOUSE=hdfs://$FQDN:8020/cyber/warehouse"
    echo "# HBase: the live threat-intel lookup. Empty = none (pipelines leave ti_* NULL)."
    echo "HBASE_ZK_QUORUM=$([ $HBASE_ON = 1 ] && echo "$FQDN:2181")"
    [ $HBASE_REST_ON = 1 ] && echo "HBASE_REST_URL=http://$FQDN:20550"
    [ $SR_ON = 1 ] && echo "SCHEMA_REGISTRY_URL=http://$FQDN:7788/api/v1/confluent"
    echo "# The console has no login: restrict port 8090 in the security group."
    echo "CONSOLE_HOST=${CONSOLE_HOST:-0.0.0.0}"
    [ -n "${CONSOLE_DB:-}" ] && echo "CONSOLE_DB=$CONSOLE_DB"
    echo "PYTHON=$PY"
  } > "$ENV"
  echo "  wrote $ENV"
fi
set -a; . "$ENV"; set +a

# ── 3. The cluster ────────────────────────────────────────────────────────────
step "Preparing HDFS"
U=$(id -un)
sudo -u hdfs hdfs dfs -mkdir -p "/user/$U" /cyber/warehouse /cyber/checkpoints /cyber/savepoints
sudo -u hdfs hdfs dfs -chown "$U" "/user/$U"
sudo -u hdfs hdfs dfs -chown -R "$U:hadoop" /cyber
# The metastore (hive) creates table directories that Flink ($U) writes, and vice versa.
sudo -u hdfs hdfs dfs -setfacl -R -m "user:hive:rwx,user:$U:rwx,default:user:hive:rwx,default:user:$U:rwx" /cyber
echo "  /user/$U, /cyber/{warehouse,checkpoints,savepoints}"

step "Creating Kafka topics"
# Raw topics the generator writes (raw.firewall is the onboarding exercise), the scored
# topic of each seeded source, threat intel and profiles. One partition: a single node.
TOPICS="raw.proxy raw.netflow raw.dns raw.firewall iot_devices.sensors iot_devices.gateways
        scored.proxy scored.netflow scored.dns scored.iot_devices ti.updates profiles"
have=$(kafka-topics --bootstrap-server "$KAFKA_BOOTSTRAP" --list 2>/dev/null)
for t in $TOPICS; do
  grep -qx "$t" <<<"$have" && continue
  kafka-topics --bootstrap-server "$KAFKA_BOOTSTRAP" --create --topic "$t" --partitions 1 \
    --replication-factor 1 >/dev/null 2>&1 && echo "  created $t"
done
echo "  topics ready"

if [ -n "${HBASE_ZK_QUORUM:-}" ]; then
  step "Creating the HBase table"
  out=$(echo "create '${HBASE_TABLE:-enrichment}', 'e'" | timeout 120 hbase shell -n 2>&1 || true)
  grep -qE "Created table|already exists" <<<"$out" || { echo "$out" | tail -5; die "could not create the HBase table"; }
  echo "  ${HBASE_TABLE:-enrichment} (family e)"
fi

step "Preparing the console database"
if [ -n "${CONSOLE_DB:-}" ]; then
  echo "  using CONSOLE_DB"
elif sudo -u postgres psql -Atc "select 1" >/dev/null 2>&1; then
  sudo -u postgres psql -Atc "select 1 from pg_roles where rolname='cyber'" | grep -q 1 \
    || sudo -u postgres psql -qc "CREATE ROLE cyber LOGIN PASSWORD 'cyber'"
  sudo -u postgres psql -Atc "select 1 from pg_database where datname='cyber'" | grep -q 1 \
    || sudo -u postgres psql -qc "CREATE DATABASE cyber OWNER cyber"
  echo "  role and database cyber on the local PostgreSQL"
else
  die "no local PostgreSQL to create the console's database in: set CONSOLE_DB"
fi

# ── 4. Flink, console, generator ──────────────────────────────────────────────
step "Starting the Flink session and SQL Gateway"
"$CYBER_HOME/flink-session.sh" start
step "Starting the console"
# Restarted, so it reads the session's current REST address (run/flink_url).
"$CYBER_HOME/console.sh" stop >/dev/null || true
"$CYBER_HOME/console.sh" start 2>&1 | grep -v -e '^\[notice\]' -e '^$'
if [ "$GENERATOR" = 1 ]; then
  step "Starting the data generator"
  "$CYBER_HOME/console.sh" generator-start 2>&1 | grep -v -e '^\[notice\]' -e '^$'
fi

# ── 5. Deploy ─────────────────────────────────────────────────────────────────
step "Deploying every stage"
curl -fsS -o /dev/null -m 900 -X POST -d scope=all -d keep_state=on localhost:8090/deploy \
  || die "the deploy request failed: see $CYBER_HOME/run/console.log"
FLINK=$(cat "$CYBER_HOME/run/flink_url")
job_states() { curl -fs "$FLINK/jobs/overview" | "$PY" -c '
import json, sys
for j in sorted(json.load(sys.stdin)["jobs"], key=lambda j: j["name"]):
    print("  %-12s %s" % (j["state"], j["name"]))'; }
for _ in $(seq 1 36); do
  bad=$(job_states | grep -vc " RUNNING " || true)
  [ "$bad" = 0 ] && break
  sleep 5
done
job_states
running=$(job_states | grep -c " RUNNING " || true)
deployed=$(PGPASSWORD=cyber psql "${CONSOLE_DB:-postgresql://cyber:cyber@127.0.0.1:5432/cyber}" -Atc "select count(*) from deployment" 2>/dev/null || echo "?")

PUBLIC=$(TOKEN=$(curl -fs -m 2 -X PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' || true);
         curl -fs -m 2 -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/public-hostname || true)
step "Done: $running jobs running ($deployed stages deployed)"
echo "  Console     http://${PUBLIC:-$FQDN}:8090"
echo "  Flink       $FLINK"
echo "  Iceberg     Hive databases cyber_raw, cyber_scored, cyber_profiles, cyber_threatintel"
echo "              (Impala: impala-shell -i $FQDN:21050 --protocol=hs2, after INVALIDATE METADATA)"
echo "  Manage      $CYBER_HOME/console.sh status|stop|start, $CYBER_HOME/flink-session.sh status|stop|start"
[ "$running" -gt 0 ] && [ "$bad" = 0 ] || { echo "Some jobs are not running yet: check the console's Pipelines page." >&2; exit 1; }
