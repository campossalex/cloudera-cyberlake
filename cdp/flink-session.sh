#!/usr/bin/env bash
# On the CDP node: start (or show) the Flink YARN session the pipelines run in, and a Flink
# SQL Gateway in front of it. Idempotent: an existing session or gateway is reused.
#
#   ./flink-session.sh start | status | stop
#
# Everything lives under $CYBER_HOME (default /opt/cyber):
#   flink-lib/   Iceberg, the Hive connector and client, the Kafka SQL connector (none of them
#                is in CSA's lib/), and the HBase connector, unbundled (flink-connector-hbase-2.2 + -base), with the
#                cluster's own HBase client (hbase-shaded-mapreduce): the upstream bundled
#                connector shades a ZooKeeper 3.4 client that cannot resolve hosts on Java 17+
#                (ZOOKEEPER-3779), and CDP's Flink runs on Java 17. Shipped to YARN with -t.
#   flink-conf/  /etc/flink/conf plus the session's settings (below)
#   run/         application id, gateway pid and logs
set -euo pipefail
CYBER_HOME=${CYBER_HOME:-/opt/cyber}
FLINK_HOME=${FLINK_HOME:-/opt/cloudera/parcels/FLINK/lib/flink}
MAVEN=https://repo1.maven.org/maven2/org/apache/flink
HBASE_CONNECTOR=4.0.0-1.19
KAFKA_CONNECTOR=3.3.0-1.20
GATEWAY_PORT=${GATEWAY_PORT:-8083}
NAME=cyber-session
LIB=$CYBER_HOME/flink-lib CONF=$CYBER_HOME/flink-conf RUN=$CYBER_HOME/run
mkdir -p "$LIB" "$CONF" "$RUN"

prepare() {
  # Avro sources: CSA's Cloudera Schema Registry format (avro-cloudera), from the parcel's
  # optional connectors. Not the upstream flink-sql-avro-confluent-registry: it clashes with
  # CSA's own flink-avro (NoSuchMethodError on AvroSchemaConverter, found live).
  rm -f "$LIB"/flink-sql-avro-confluent-registry-*.jar
  cp -u "$FLINK_HOME"/opt/cloudera/connectors/flink-connector-cloudera-registry-*-shaded.jar "$LIB/"
  # Iceberg and the Hive Metastore catalog (CSA keeps them under opt/, out of lib/), the Hive
  # client they need from CDH, and the Kafka SQL connector (not in CSA's lib/).
  cp -u "$FLINK_HOME"/opt/cloudera/iceberg/iceberg-flink-runtime-1.20-*.jar \
        "$FLINK_HOME"/opt/cloudera/connectors/flink-connector-hive_2.12-*.jar "$LIB/"
  local cdh=/opt/cloudera/parcels/CDH/jars
  for j in hive-exec hive-metastore libfb303 hadoop-mapreduce-client-core hadoop-mapreduce-client-common; do
    cp -u "$(ls "$cdh/$j"-[0-9]*.jar | grep -v -e '-core\.jar$' | head -1)" "$LIB/"
  done
  [ -f "$LIB/flink-sql-connector-kafka-$KAFKA_CONNECTOR.jar" ] || curl -fsSL -o "$LIB/flink-sql-connector-kafka-$KAFKA_CONNECTOR.jar" \
    "$MAVEN/flink-sql-connector-kafka/$KAFKA_CONNECTOR/flink-sql-connector-kafka-$KAFKA_CONNECTOR.jar"
  for a in flink-connector-hbase-2.2 flink-connector-hbase-base; do
    [ -f "$LIB/$a-$HBASE_CONNECTOR.jar" ] || curl -fsSL -o "$LIB/$a-$HBASE_CONNECTOR.jar" \
      "$MAVEN/$a/$HBASE_CONNECTOR/$a-$HBASE_CONNECTOR.jar"
  done
  # The cluster's HBase client, without the logging JARs Flink already has.
  for j in $(hbase mapredcp 2>/dev/null | tr ':' '\n' | grep -v -e slf4j -e jul-to -e jcl-over); do
    cp -u "$j" "$LIB/"
  done
  cp -u /etc/flink/conf/* "$CONF/" 2>/dev/null || true
  # The session's settings, rewritten on every start (the block is last; the last value of a
  # key wins over /etc/flink/conf's).
  sed -i '/^# cyber-session/,$d' "$CONF/flink-conf.yaml"
  cat >> "$CONF/flink-conf.yaml" <<EOF
# cyber-session
jobmanager.memory.process.size: 2g
taskmanager.memory.process.size: 6g
# 24 slots: every stage is one job at parallelism 1 (17 with the seeded sources and profiles).
taskmanager.numberOfTaskSlots: 24
# YARN gives a container one vcore per slot by default; the node has 8. Streaming jobs at
# parallelism 1 mostly wait on Kafka, so the slots share 2 cores.
yarn.containers.vcores: 2
parallelism.default: 1
table.local-time-zone: UTC
execution.checkpointing.interval: 30s
state.backend.type: hashmap
state.checkpoints.dir: hdfs:///cyber/checkpoints
state.savepoints.dir: hdfs:///cyber/savepoints
restart-strategy.type: exponential-delay
restart-strategy.exponential-delay.initial-backoff: 10s
restart-strategy.exponential-delay.max-backoff: 2min
classloader.check-leaked-classloader: false
EOF
}

app_id() {
  yarn application -list -appStates RUNNING,ACCEPTED 2>/dev/null | awk -v n="$NAME" '$2 == n {print $1}' | head -1
}

rest_url() {   # the session JobManager's REST address, from YARN
  yarn application -status "$1" 2>/dev/null | awk -F' : ' '/Tracking-URL/ {print $2}' | tr -d ' '
}

start_session() {
  local id; id=$(app_id)
  if [ -z "$id" ]; then
    export HADOOP_CLASSPATH=${HADOOP_CLASSPATH:-$(hadoop classpath)}
    FLINK_CONF_DIR=$CONF "$FLINK_HOME/bin/yarn-session.sh" -d -nm "$NAME" -t "$LIB" >"$RUN/session.log" 2>&1
    for _ in $(seq 1 60); do id=$(app_id); [ -n "$id" ] && break; sleep 3; done
  fi
  [ -n "$id" ] || { echo "the YARN session did not start: see $RUN/session.log" >&2; exit 1; }
  for _ in $(seq 1 60); do curl -fs "$(rest_url "$id")/overview" >/dev/null 2>&1 && break; sleep 3; done
  echo "$id" > "$RUN/app_id"
  rest_url "$id" > "$RUN/flink_url"
}

start_gateway() {
  if [ -f "$RUN/gateway.pid" ] && kill -0 "$(cat "$RUN/gateway.pid")" 2>/dev/null; then return; fi
  local id; id=$(cat "$RUN/app_id")
  # CSA ships the gateway JAR (opt/) but no sql-gateway.sh: start its main class with Flink's
  # classpath, the HBase connector, and Hadoop's.
  local gw; gw=$(ls "$FLINK_HOME"/opt/flink-sql-gateway-*.jar | head -1)
  FLINK_CONF_DIR=$CONF nohup java -Xmx1g \
    -Dlog.file="$RUN/gateway.log" -Dlog4j.configurationFile="file:$CONF/log4j-cli.properties" \
    -cp "$FLINK_HOME/lib/*:$gw:$LIB/*:$(hadoop classpath)" \
    org.apache.flink.table.gateway.SqlGateway \
    -Dsql-gateway.endpoint.rest.address=0.0.0.0 -Dsql-gateway.endpoint.rest.port="$GATEWAY_PORT" \
    -Dsql-gateway.session.idle-timeout=30min \
    -Dexecution.target=yarn-session -Dyarn.application.id="$id" \
    </dev/null >"$RUN/gateway.out" 2>&1 &
  echo $! > "$RUN/gateway.pid"
  for _ in $(seq 1 40); do curl -fs "localhost:$GATEWAY_PORT/v1/info" >/dev/null 2>&1 && return; sleep 2; done
  echo "the SQL Gateway did not answer: see $RUN/gateway.out" >&2; exit 1
}

case "${1:-}" in
  start)
    prepare; start_session; start_gateway
    echo "YARN session $(cat "$RUN/app_id")  Flink REST $(cat "$RUN/flink_url")  SQL Gateway http://localhost:$GATEWAY_PORT"
    ;;
  status)
    echo "session: $(app_id || true)  flink: $(cat "$RUN/flink_url" 2>/dev/null || true)"
    curl -fs "localhost:$GATEWAY_PORT/v1/info" && echo || echo "gateway: down"
    ;;
  stop)
    [ -f "$RUN/gateway.pid" ] && kill "$(cat "$RUN/gateway.pid")" 2>/dev/null || true
    id=$(app_id); [ -n "$id" ] && yarn application -kill "$id" >/dev/null 2>&1 || true
    rm -f "$RUN/gateway.pid" "$RUN/app_id" "$RUN/flink_url"
    echo "stopped"
    ;;
  *) echo "usage: $0 start|status|stop" >&2; exit 1 ;;
esac
