#!/usr/bin/env bash
# Start the HBase master, a region server and the REST server, create the tables the
# pipeline uses, then stay in the foreground following the logs. ZooKeeper runs in its
# own container (hbase.zookeeper.quorum = zookeeper).
set -euo pipefail

mkdir -p /data/hbase /data/tmp "$HBASE_HOME/logs"
rm -f /tmp/hbase-ready
export HBASE_MANAGES_ZK=false

"$HBASE_HOME/bin/hbase-daemon.sh" start master
"$HBASE_HOME/bin/hbase-daemon.sh" start regionserver

echo "Waiting for HBase to accept requests..."
for _ in $(seq 1 90); do
  if echo "list" | hbase shell -n >/dev/null 2>&1; then break; fi
  sleep 2
done

# enrichment: one row per indicator, key "<type>:<value>" (domain:evil.com, ip:1.2.3.4),
# column family e. A single version: history lives in Iceberg, not in HBase cell versions.
# Create it and accept "already exists". Do not check with `exists` first: on a restart over
# existing data, the shell answers before the master has loaded the table descriptors, so
# `exists` says no and the create then fails.
out=$(echo "create 'enrichment', 'e'" | hbase shell -n 2>&1) \
  || grep -q "Table already exists" <<<"$out" \
  || { echo "$out"; exit 1; }

"$HBASE_HOME/bin/hbase-daemon.sh" start rest -p 8070

touch /tmp/hbase-ready
echo "HBase is ready."
exec tail -F "$HBASE_HOME"/logs/*.log
