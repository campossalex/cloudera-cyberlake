#!/usr/bin/env bash
# Download the Flink connector JARs into ./lib (mounted into every Flink container).
# Run once; start.sh calls it. Re-running skips what is already there.
set -euo pipefail

MAVEN="https://repo1.maven.org/maven2"
FLINK_VERSION="1.20"
ICEBERG_VERSION="1.10.1"
KAFKA_CONNECTOR_VERSION="3.3.0-1.20"
HBASE_CONNECTOR_VERSION="4.0.0"
JDBC_CONNECTOR_VERSION="3.3.0-1.20"
POSTGRES_DRIVER_VERSION="42.7.15"
AVRO_REGISTRY_VERSION="1.20.5"

LIB_DIR="$(cd "$(dirname "$0")/.." && pwd)/lib"
mkdir -p "$LIB_DIR"

download() {   # download <file name> <url> [fallback url]
  local name="$1" url="$2" fallback="${3:-}"
  if [ -f "$LIB_DIR/$name" ]; then echo "  [skip] $name"; return; fi
  echo "  [download] $name"
  if curl -fsSL -o "$LIB_DIR/$name.part" "$url"; then
    mv "$LIB_DIR/$name.part" "$LIB_DIR/$name"
  elif [ -n "$fallback" ]; then
    echo "    not found, trying $(basename "$fallback")"
    curl -fsSL -o "$LIB_DIR/$name.part" "$fallback"
    mv "$LIB_DIR/$name.part" "$LIB_DIR/$name"
  else
    rm -f "$LIB_DIR/$name.part"; echo "    FAILED: $url" >&2; exit 1
  fi
}

echo "==> Kafka connector"
download "flink-sql-connector-kafka-${KAFKA_CONNECTOR_VERSION}.jar" \
  "$MAVEN/org/apache/flink/flink-sql-connector-kafka/${KAFKA_CONNECTOR_VERSION}/flink-sql-connector-kafka-${KAFKA_CONNECTOR_VERSION}.jar"

echo "==> Iceberg (Flink runtime, S3FileIO for MinIO, Hadoop classes)"
download "iceberg-flink-runtime-${FLINK_VERSION}-${ICEBERG_VERSION}.jar" \
  "$MAVEN/org/apache/iceberg/iceberg-flink-runtime-${FLINK_VERSION}/${ICEBERG_VERSION}/iceberg-flink-runtime-${FLINK_VERSION}-${ICEBERG_VERSION}.jar"
download "iceberg-aws-bundle-${ICEBERG_VERSION}.jar" \
  "$MAVEN/org/apache/iceberg/iceberg-aws-bundle/${ICEBERG_VERSION}/iceberg-aws-bundle-${ICEBERG_VERSION}.jar"
download "hadoop-apache-3.3.5-2.jar" \
  "$MAVEN/io/trino/hadoop/hadoop-apache/3.3.5-2/hadoop-apache-3.3.5-2.jar"

# The HBase connector is released per Flink minor version. If there is no build for 1.20,
# the 1.19 build is used: the connector APIs did not change between the two.
echo "==> HBase connector"
download "flink-sql-connector-hbase-2.2.jar" \
  "$MAVEN/org/apache/flink/flink-sql-connector-hbase-2.2/${HBASE_CONNECTOR_VERSION}-1.20/flink-sql-connector-hbase-2.2-${HBASE_CONNECTOR_VERSION}-1.20.jar" \
  "$MAVEN/org/apache/flink/flink-sql-connector-hbase-2.2/${HBASE_CONNECTOR_VERSION}-1.19/flink-sql-connector-hbase-2.2-${HBASE_CONNECTOR_VERSION}-1.19.jar"

# The dashboards job writes per-minute rollups to PostgreSQL for Grafana. The umbrella
# connector JAR includes the Postgres dialect; the driver is separate.
echo "==> JDBC connector and PostgreSQL driver"
download "flink-connector-jdbc-${JDBC_CONNECTOR_VERSION}.jar" \
  "$MAVEN/org/apache/flink/flink-connector-jdbc/${JDBC_CONNECTOR_VERSION}/flink-connector-jdbc-${JDBC_CONNECTOR_VERSION}.jar"
download "postgresql-${POSTGRES_DRIVER_VERSION}.jar" \
  "$MAVEN/org/postgresql/postgresql/${POSTGRES_DRIVER_VERSION}/postgresql-${POSTGRES_DRIVER_VERSION}.jar"

# Avro sources: Flink's avro-confluent format (Confluent wire format, schemas by id from a
# registry with the Confluent API: Redpanda's, or Cloudera Schema Registry's).
echo "==> Avro with a schema registry"
download "flink-sql-avro-confluent-registry-${AVRO_REGISTRY_VERSION}.jar" \
  "$MAVEN/org/apache/flink/flink-sql-avro-confluent-registry/${AVRO_REGISTRY_VERSION}/flink-sql-avro-confluent-registry-${AVRO_REGISTRY_VERSION}.jar"

echo "Done: $(ls "$LIB_DIR" | wc -l | tr -d ' ') JARs in lib/"
