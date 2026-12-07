#!/usr/bin/env bash
# On the CDP node: run the console (cdp profile) and, optionally, the data generator, as
# background processes under $CYBER_HOME (default /opt/cyber). Run flink-session.sh first:
# it writes the Flink REST address of the YARN session to run/flink_url.
#
#   ./console.sh start | stop | status
#   ./console.sh generator-start | generator-stop
#
# The console listens on CONSOLE_HOST:8090: 127.0.0.1 by default (reach it with an SSH
# tunnel, ssh -i key.pem -L 8090:localhost:8090 ec2-user@<node>), or 0.0.0.0 to serve it on
# the node's addresses. It has no login: open port 8090 in the security group to your own
# addresses only.
set -euo pipefail
CYBER_HOME=${CYBER_HOME:-/opt/cyber}
RUN=$CYBER_HOME/run
HOST=$(hostname -f)
mkdir -p "$RUN"

# The cluster's endpoints, for this single-node lab cluster. Override any of them in
# $CYBER_HOME/console.env (sourced last).
export CYBER_PROFILE=cdp
export CONSOLE_DB=${CONSOLE_DB:-postgresql://cyber:cyber@127.0.0.1:5432/cyber}
export GATEWAY_URL=${GATEWAY_URL:-http://localhost:8083}
export FLINK_URL=${FLINK_URL:-$(cat "$RUN/flink_url" 2>/dev/null)}
export SAVEPOINT_DIR=${SAVEPOINT_DIR:-hdfs:///cyber/savepoints}
export KAFKA_BOOTSTRAP=${KAFKA_BOOTSTRAP:-$HOST:9092}
export HBASE_ZK_QUORUM=${HBASE_ZK_QUORUM:-$HOST:2181}
export HBASE_ZNODE_PARENT=${HBASE_ZNODE_PARENT:-/hbase}
export HIVE_METASTORE_URI=${HIVE_METASTORE_URI:-thrift://$HOST:9083}
export ICEBERG_WAREHOUSE=${ICEBERG_WAREHOUSE:-hdfs://$HOST:8020/cyber/warehouse}
export HIVE_CONF_DIR=${HIVE_CONF_DIR:-/etc/hive/conf}
export LINK_FLINK=${LINK_FLINK:-$FLINK_URL}
# set -a: every variable in console.env is exported, not only those set above.
if [ -f "$CYBER_HOME/console.env" ]; then set -a; . "$CYBER_HOME/console.env"; set +a; fi
export CONSOLE_HOST=${CONSOLE_HOST:-127.0.0.1}

venv() {
  [ -x "$CYBER_HOME/venv/bin/python" ] || "${PYTHON:-python3.11}" -m venv "$CYBER_HOME/venv"
  "$CYBER_HOME/venv/bin/pip" install -q -r "$CYBER_HOME/console/requirements.txt" -r "$CYBER_HOME/datagen/requirements.txt"
}

running() { [ -f "$RUN/$1.pid" ] && kill -0 "$(cat "$RUN/$1.pid")" 2>/dev/null; }

case "${1:-}" in
  start)
    venv
    if ! running console; then
      # cd first, then background python itself: `cd && nohup … &` would background a
      # subshell that keeps the caller's output open (an SSH session never returns), and
      # $! would be that subshell, not the console.
      cd "$CYBER_HOME/console"
      nohup "$CYBER_HOME/venv/bin/python" app.py </dev/null >"$RUN/console.log" 2>&1 &
      echo $! > "$RUN/console.pid"
      cd - >/dev/null
    fi
    for _ in $(seq 1 30); do curl -fs localhost:8090/ >/dev/null 2>&1 && break; sleep 2; done
    curl -fs localhost:8090/ >/dev/null && echo "console: listening on $CONSOLE_HOST:8090" || { echo "console did not start: $RUN/console.log"; exit 1; }
    ;;
  stop) running console && kill "$(cat "$RUN/console.pid")"; rm -f "$RUN/console.pid"; echo stopped ;;
  status) running console && echo "console: up" || echo "console: down"; running generator && echo "generator: up" || echo "generator: down" ;;
  generator-start)
    venv
    if ! running generator; then
      cd "$CYBER_HOME/datagen"
      nohup "$CYBER_HOME/venv/bin/python" generator.py </dev/null >"$RUN/generator.log" 2>&1 &
      echo $! > "$RUN/generator.pid"
      cd - >/dev/null
    fi
    echo "generator: writing to $KAFKA_BOOTSTRAP"
    ;;
  generator-stop) running generator && kill "$(cat "$RUN/generator.pid")"; rm -f "$RUN/generator.pid"; echo stopped ;;
  *) echo "usage: $0 start|stop|status|generator-start|generator-stop" >&2; exit 1 ;;
esac
