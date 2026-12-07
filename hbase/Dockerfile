# Apache HBase for the demo: master, region server and REST server in one container, data
# on a local volume, ZooKeeper in its own container. Apache publishes no official image, so
# this builds one from the release tarball. eclipse-temurin is multi-arch, so it runs
# natively on Apple Silicon.
FROM eclipse-temurin:11-jre

ARG HBASE_VERSION=2.5.10
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl procps \
 && rm -rf /var/lib/apt/lists/* \
 && curl -fsSL "https://archive.apache.org/dist/hbase/${HBASE_VERSION}/hbase-${HBASE_VERSION}-bin.tar.gz" \
    | tar -xz -C /opt \
 && ln -s "/opt/hbase-${HBASE_VERSION}" /opt/hbase

ENV HBASE_HOME=/opt/hbase \
    PATH=/opt/hbase/bin:$PATH \
    JAVA_HOME=/opt/java/openjdk \
    HBASE_MANAGES_ZK=false

COPY hbase-site.xml /opt/hbase/conf/hbase-site.xml
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

# 16000/16020 master and region server RPC, 16010 master web UI, 16030 region server UI,
# 8070 REST server (the console reads live enrichments through it).
EXPOSE 16000 16010 16020 16030 8070
VOLUME /data
ENTRYPOINT ["/entrypoint.sh"]
