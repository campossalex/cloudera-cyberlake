"""Where the pipeline runs: the services the generated SQL and the console connect to.

Two profiles, chosen with CYBER_PROFILE:

  oss  (default)  the Docker stack: Redpanda, Flink + SQL Gateway, Iceberg over Lakekeeper
                  REST on MinIO, Trino (tables, views, retroactive update, Explore,
                  maintenance), HBase, PostgreSQL rollups for Grafana.
  cdp             Cloudera CDP 7.3.2: Kafka, Flink (CSA) + a Flink SQL Gateway, Iceberg in
                  the Hive Metastore catalog on HDFS, HBase. Covers the sources, parse,
                  enrich, score, profiles, the archive and threat-intel ingest, all writing
                  Iceberg. Tables are created by Flink (no Trino on CDP). Not yet in this
                  profile: everything built on Trino (retroactive update, on-demand
                  enrichment, Explore, maintenance, the all_sources views) and the
                  PostgreSQL rollups for Grafana.

Everything is read from the environment once, at import. Tests switch with use(load({...})).
Pure: no I/O.
"""
import os
from dataclasses import dataclass, field

OSS, CDP = "oss", "cdp"


@dataclass(frozen=True)
class Deployment:
    name: str
    kafka_bootstrap: str
    kafka_properties: dict = field(default_factory=dict)   # extra Kafka client properties (security)
    hbase_connector: str = "hbase-2.2"
    hbase_zk_quorum: str = "zookeeper:2181"
    hbase_znode_parent: str = ""                             # "" = the connector's default (/hbase)
    hbase_table: str = "enrichment"
    catalog: str = "cyberlake"
    catalog_options: dict = field(default_factory=dict)     # CREATE CATALOG options
    database_prefix: str = ""                               # Iceberg namespace = prefix + stage
    kafka_group_prefix: str = "cyberlake"                   # consumer groups and client ids: <prefix>.<job>.<name>
    schema_registry_url: str = ""                           # Confluent-compatible API, for Avro sources

    @property
    def avro_format(self):
        """Flink's format for Avro sources: avro-confluent (upstream, Redpanda's registry) in
        Docker; CSA's avro-cloudera (Cloudera Schema Registry, native client) on CDP. Upstream
        avro-confluent clashes with CSA's own flink-avro on the classpath (found live)."""
        return "avro-cloudera" if self.cdp else "avro-confluent"

    @property
    def registry_native_url(self):
        """Cloudera Schema Registry's own API (…/api/v1), from the Confluent one (…/api/v1/confluent)."""
        u = self.schema_registry_url.rstrip("/")
        return u[: -len("/confluent")] if u.endswith("/confluent") else u

    @property
    def hbase(self):
        """HBase holds the live indicators the pipelines look up. Without it (cdp with no
        HBASE_ZK_QUORUM) pipelines leave ti_* NULL and threat-intel ingest writes only the
        Iceberg history."""
        return bool(self.hbase_zk_quorum)

    @property
    def cdp(self):
        return self.name == CDP

    # What runs in this profile. The cdp profile has no Trino and no Grafana rollups yet.
    @property
    def lakehouse_sql(self):
        """Trino: tables and views, retroactive update, on-demand, Explore, maintenance."""
        return not self.cdp

    @property
    def dashboards(self):
        """The cyber.dashboards job and the PostgreSQL rollups behind Grafana."""
        return not self.cdp


def _props(text):
    """'security.protocol=SASL_SSL;sasl.kerberos.service.name=kafka' -> dict."""
    out = {}
    for part in (text or "").split(";"):
        if part.strip():
            k, _, v = part.partition("=")
            out[k.strip()] = v.strip()
    return out


def load(env=None):
    env = os.environ if env is None else env
    name = (env.get("CYBER_PROFILE") or OSS).strip().lower()
    if name not in (OSS, CDP):
        raise ValueError(f"CYBER_PROFILE must be {OSS} or {CDP}, not {name!r}")
    if name == OSS:
        return Deployment(
            name=OSS,
            kafka_bootstrap=env.get("KAFKA_BOOTSTRAP", "redpanda:9092"),
            kafka_properties=_props(env.get("KAFKA_PROPERTIES")),
            hbase_zk_quorum=env.get("HBASE_ZK_QUORUM", "zookeeper:2181"),
            kafka_group_prefix=env.get("KAFKA_GROUP_PREFIX", "cyberlake"),
            schema_registry_url=env.get("SCHEMA_REGISTRY_URL", "http://redpanda:8081"),
            catalog_options={
                "type": "iceberg", "catalog-type": "rest",
                "uri": "http://lakekeeper:8181/catalog", "warehouse": "cyberlake",
                "io-impl": "org.apache.iceberg.aws.s3.S3FileIO",
                "s3.endpoint": "http://minio:9000", "s3.access-key-id": "admin",
                "s3.secret-access-key": "password", "s3.path-style-access": "true",
                "client.region": "us-east-1",
            },
        )
    missing = [k for k in ("KAFKA_BOOTSTRAP", "HIVE_METASTORE_URI", "ICEBERG_WAREHOUSE")
               if not env.get(k)]
    if missing:
        raise ValueError(f"the cdp profile needs {', '.join(missing)}")
    options = {"type": "iceberg", "catalog-type": "hive", "uri": env["HIVE_METASTORE_URI"],
               "warehouse": env["ICEBERG_WAREHOUSE"]}
    if env.get("HIVE_CONF_DIR"):
        options["hive-conf-dir"] = env["HIVE_CONF_DIR"]
    return Deployment(
        name=CDP,
        kafka_bootstrap=env["KAFKA_BOOTSTRAP"],
        kafka_properties=_props(env.get("KAFKA_PROPERTIES")),
        hbase_connector=env.get("HBASE_CONNECTOR", "hbase-2.2"),
        hbase_zk_quorum=env.get("HBASE_ZK_QUORUM", ""),            # "" = no HBase (no live TI lookup)
        hbase_znode_parent=env.get("HBASE_ZNODE_PARENT", "/hbase"),
        hbase_table=env.get("HBASE_TABLE", "enrichment"),
        catalog=env.get("ICEBERG_CATALOG", "cyberlake"),
        catalog_options=options,
        # Hive databases are shared by everyone on a CDP cluster: prefix them (cyber_scored).
        database_prefix=env.get("DATABASE_PREFIX", "cyber_"),
        kafka_group_prefix=env.get("KAFKA_GROUP_PREFIX", "cyberlake"),
        # Cloudera Schema Registry's Confluent-compatible API: http://<host>:7788/api/v1/confluent
        schema_registry_url=env.get("SCHEMA_REGISTRY_URL", ""),
    )


CURRENT = load()


def use(d):
    """Switch the active deployment (tests)."""
    global CURRENT
    CURRENT = d
    return d


def current():
    return CURRENT
