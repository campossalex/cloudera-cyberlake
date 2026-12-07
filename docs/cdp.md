# Running on Cloudera CDP 7.3.2 (the `cdp` profile)

The console and the pipeline it generates run against a CDP cluster's own services instead
of the Docker stack: **Kafka** for the sources and scored topics, **Flink** (Cloudera
Streaming Analytics) for every job, **Iceberg tables in the Hive Metastore catalog on
HDFS** for everything written, and **HBase** for the threat-intel lookups. One setting
switches it: `CYBER_PROFILE=cdp`. The Docker stack is the `oss` profile, the default.

## One-command install

On a running single-node CDP 7.3.2 cluster, from a clone of this repository on the node, as
a user with sudo (`ec2-user` on AWS):

```bash
git clone <repo-url> cybersec-tk && cd cybersec-tk && ./cdp/install.sh
```

[`cdp/install.sh`](../cdp/install.sh) does everything the sections below describe by hand:

1. **Finds the services** on the node: Kafka (9092), ZooKeeper, the Hive Metastore, HDFS
   (required); HBase, HBase REST (20550) and Schema Registry (7788) (optional). It writes
   `/opt/cyber/console.env`, and keeps it on later runs: edit it, then rerun. Without HBase,
   pipelines run without the live threat-intel lookup (`ti_*` NULL) and threat-intel ingest
   writes only the Iceberg history. Without Schema Registry, the Avro source gets no data.
2. **Installs** the console, the generator and the scripts into `/opt/cyber` (`CYBER_HOME`).
3. **Prepares the cluster:** HDFS `/user/<you>` and `/cyber/{warehouse,checkpoints,savepoints}`
   with ACLs for `hive`; the Kafka topics; the HBase table `enrichment`; the PostgreSQL role and
   database `cyber` on the node's PostgreSQL (or `CONSOLE_DB=postgresql://…`).
4. **Starts** the Flink YARN session and SQL Gateway (`flink-session.sh`, which ships Iceberg,
   Hive, Kafka, HBase and Schema Registry connectors with the session), the console on
   `0.0.0.0:8090` (`CONSOLE_HOST=127.0.0.1` for localhost only) and the generator
   (`GENERATOR=0` to skip it).
5. **Deploys every stage** and waits until the jobs run, then prints the console's address.

It is idempotent: rerun it after a `git pull` to upgrade (jobs restart from a savepoint).
Needs Python 3.9+ and internet access to Maven Central and PyPI. **The console has no login:
open port 8090 in the security group to your own addresses only.** For a wipe and fresh
start, see [Reset from scratch](#reset-from-scratch-done-2026-12-04).

## What the cdp profile covers

| Covered | Not yet (needs a SQL engine over the lakehouse, or the Grafana rollups) |
| --- | --- |
| Kafka sources, parse, enrich (HBase), score: one pipeline job per source | Retroactive threat-intel update (a `MERGE`; Impala on CDP) |
| Iceberg `parsed`, `enriched`, `raw` (archive) tables per source | On-demand enrichment |
| `scored.<source>` topics | Explore page, the `all_sources` views |
| Profiles (one job each, one, several or ANY source) and `profiles.all_profiles` | Iceberg maintenance (compaction, snapshot expiry) |
| Threat-intel ingest: HBase + the Iceberg indicator history; publishing indicators | The PostgreSQL rollups and the Grafana dashboard |
| Tables created by Flink, columns added when a source gains an attribute | |

The console hides what is not covered, and says so if you reach it. In the meantime, query
the Iceberg tables with Impala or Hive: they are ordinary Iceberg tables in the Hive
Metastore.

## What changes compared to Docker

| Docker (`oss`) | CDP (`cdp`) |
| --- | --- |
| Iceberg catalog: Lakekeeper (REST) on MinIO | Hive Metastore catalog (`thrift://…:9083`) on HDFS |
| Tables created by Trino | Tables created by Flink through the SQL Gateway (`CREATE TABLE IF NOT EXISTS`, `ALTER TABLE … ADD`) |
| Namespaces `raw`, `parsed`, `enriched`, `profiles`, `threatintel` | Hive databases with a prefix: `cyber_raw`, `cyber_scored`… (`DATABASE_PREFIX`), since a cluster's Hive is shared |
| Indicators published through Redpanda's HTTP proxy | A Kafka client in the console |
| HBase REST for the live view on Threat intel | Optional (`HBASE_REST_URL`, the HBase REST Server role, port 20550). The page always lists the published changes from `ti.updates`; without REST, the current values are the newest message per indicator |

## Prerequisites on the cluster

1. **Flink with a SQL Gateway.** The console submits every job through the Flink SQL Gateway
   REST API and manages them through the Flink REST API (status, stop with savepoint). Run a
   SQL Gateway against the CSA Flink session (on YARN), and note its URL and the JobManager's
   REST URL.
2. **Flink can reach the Hive Metastore and HBase.** CSA ships the Iceberg, Hive and HBase
   connectors; the Hive Metastore client must be on Flink's classpath (CSA's Hive connector),
   and checkpoints and savepoints need an HDFS directory.
3. **Kafka topics.** Each source's raw topic, plus `ti.updates` and `profiles`; and
   `scored.<source>` for each source unless the brokers auto-create topics.
4. **HBase table** `enrichment` with column family `e` (or set `HBASE_TABLE`, e.g.
   `cyber:enrichment` in a namespace).
5. **A PostgreSQL database for the console's configuration** (sources, rules, profiles,
   audit). CDP's own PostgreSQL or any other.
6. **The Iceberg warehouse** directory on HDFS, writable by the Flink user.

## Configuration

| Variable | Example | Purpose |
| --- | --- | --- |
| `CYBER_PROFILE` | `cdp` | Selects this profile |
| `CONSOLE_DB` | `postgresql://cyber:…@pg:5432/cyber` | The console's configuration database |
| `GATEWAY_URL` | `http://edge1:8083` | Flink SQL Gateway |
| `FLINK_URL` | `http://…:8081` | Flink REST (JobManager of the session) |
| `SAVEPOINT_DIR` | `hdfs:///user/flink/savepoints` | Where stop-with-savepoint writes |
| `KAFKA_BOOTSTRAP` | `kafka1:9092,kafka2:9092` | Kafka brokers |
| `KAFKA_PROPERTIES` | `security.protocol=SASL_SSL;sasl.kerberos.service.name=kafka` | Extra Kafka client settings, added to every Kafka table (and the console's producer) |
| `HBASE_ZK_QUORUM` | `zk1:2181,zk2:2181` | ZooKeeper of HBase |
| `HBASE_ZNODE_PARENT` | `/hbase` | HBase's znode (default `/hbase`) |
| `HBASE_TABLE` | `enrichment` | The lookup table |
| `HBASE_CONNECTOR` | `hbase-2.2` | The Flink connector name |
| `HBASE_REST_URL` | `http://hbase-rest:20550` | Optional: the live view on Threat intel |
| `HIVE_METASTORE_URI` | `thrift://hms:9083` | The Hive Metastore |
| `ICEBERG_WAREHOUSE` | `hdfs://nn:8020/warehouse/tablespace/external/hive` | Where new tables go |
| `HIVE_CONF_DIR` | `/etc/hive/conf` | Optional: hive-site.xml for Flink |
| `DATABASE_PREFIX` | `cyber_` | Prefix of the Hive databases |
| `ICEBERG_CATALOG` | `cyberlake` | The Flink catalog name in generated SQL |
| `LINK_FLINK`, `LINK_KAFKA`, `LINK_HBASE`… | `https://…` | Links in the console's sidebar; only those set are shown |

Run the console on an edge node (or in a container) with these set:

```bash
cd console && pip install -r requirements.txt && python3 app.py
```

Then **Deploy everything** on Pipelines: the console creates the Hive databases and Iceberg
tables through Flink, then starts the threat-intel ingest, one pipeline per source, the
archive where switched on, and one job per profile.

## Security

This first version targets an unsecured (lab) cluster. `KAFKA_PROPERTIES` already passes
any Kafka client setting through, so SASL/TLS can be added without code changes; Kerberos
for HBase, the Hive Metastore and HDFS comes from the Flink session's own configuration
(keytab, `hive-site.xml`) rather than from the generated SQL.

## Trying it without a cluster: the cdp lab

`docker-compose.cdp-lab.yml` runs the console in the cdp profile (port 8091) against a real
Hive Metastore 3.1.3, with the Iceberg warehouse on a shared volume instead of HDFS, and the
Docker Kafka, Flink and HBase:

```bash
./scripts/cdp-lab.sh up      # stops the oss console and jobs; starts the lab and deploys
./scripts/cdp-lab.sh down    # stops it; ./start.sh brings the oss stack back
```

The lab console is the cdp profile exactly as it runs on a cluster (port 8091, its own
configuration database `cyber_cdp`); only the services around it are stand-ins. Verified
there (2026-12-03): every stage deploys (threat-intel ingest, three pipelines, the proxy
archive, six profiles); the console creates the `cyber_*` Hive databases and the Iceberg
tables through Flink; data, threat-intel tags (HBase lookups) and profile rows are read back
through Flink in the Hive catalog; `parsed` and `enriched` join on `event_id`; default
indicators are published through the Kafka client; and a source gaining an attribute
becomes an `ALTER TABLE … ADD` that Flink applies in the Hive catalog.

### Found in the lab, and what it means on a cluster

- **Warehouse permissions.** The metastore creates each table's directory, and Flink writes
  the data inside it. In the lab they run as different users, so the metastore needed an open
  umask. On a cluster: the Flink user must be able to write the tables' directories under
  `ICEBERG_WAREHOUSE` (HDFS permissions or Ranger).
- **The metastore's hostname must be a valid DNS name.** The Hive client turns the
  metastore's address into its canonical hostname. Docker's (`<container>.<network>`) had an
  underscore from Compose's network name, which a URI cannot hold; the lab puts the metastore
  on a network named `cyberlab`. A cluster's FQDNs are fine.
- **Iceberg versions.** The lab's Flink uses Apache Iceberg 1.10; CDP 7.3.2 ships 1.5.2 with
  CSA's own Flink connector. Creating tables and writing are the same; if CSA's catalog
  refuses `ALTER TABLE … ADD`, the deploy stops and tells you the statement to run in Impala
  or Hive instead.
- **The lab's metastore keeps its tables only while its container lives** (embedded Derby):
  `cdp-lab.sh up` deploys, which creates them again.

## Deployed on a real cluster (2026-12-03)

A single-node CDP 7.3.2 SP2 cluster (RHEL 9.6, unsecured) with the Flink parcel
1.20.5-csa1.18.1. Everything runs from `/opt/cyber` on the node, as `ec2-user`, set up by
the two scripts in [`cdp/`](../cdp):

```bash
./flink-session.sh start      # YARN session "cyber-session" + Flink SQL Gateway on :8083
./console.sh start            # the console, cdp profile, on :8090
./console.sh generator-start  # synthetic proxy, netflow, DNS and firewall logs into Kafka
```

The cluster's endpoints are in `/opt/cyber/console.env`, by their internal DNS names
(`KAFKA_BOOTSTRAP=acampos-node-01.cldr.arpa:9092`, the ZooKeeper quorum, the metastore,
`ICEBERG_WAREHOUSE=hdfs://…/cyber/warehouse`) plus `CONSOLE_HOST=0.0.0.0` to serve the
console on the node's public address. **The console has no login: keep port 8090 in the
security group open to your own addresses only.**

Created on the cluster: Kafka topics `raw.*`, `scored.*`, `ti.updates`, `profiles`; HBase
table `enrichment` (family `e`); HDFS `/cyber/{warehouse,checkpoints,savepoints}` with an
ACL (and default ACL) giving `hive` and the Flink user `rwx`, so directories the metastore
creates stay writable by Flink; PostgreSQL role and database `cyber` on the server on 5432.

Verified: all 11 jobs running with checkpoints completing; the tables queried from
**Impala** (`impala-shell -i <node>:21050`, after `INVALIDATE METADATA`): events per source,
threat-intel tags from HBase, all six profiles, the indicator history, the archive, and an
event joined to its raw line on `event_id`.

### What CDP needed that Docker did not

- **No SQL Gateway script in CSA**, but the JAR is there (`opt/flink-sql-gateway-*.jar`):
  `flink-session.sh` starts its main class with Flink's, Hadoop's and the HBase connector's
  classpath, `execution.target=yarn-session` and the session's application id. The console
  reaches the session's JobManager REST through the address YARN reports.
- **No HBase connector in CSA's Flink, and Java 17.** The upstream bundled
  `flink-sql-connector-hbase-2.2` shades a ZooKeeper 3.4 client that cannot resolve hosts on
  Java 17 (the reason the Docker Flink is pinned to Java 11). Instead: the unbundled
  `flink-connector-hbase-2.2` and `-base` (4.0.0-1.19) with the cluster's own HBase client
  (`hbase mapredcp`: `hbase-shaded-mapreduce.jar` and friends), shipped to YARN with
  `yarn-session.sh -t`.
- **YARN vcores.** A container asks one vcore per slot by default; 16 slots exceeded the
  node's 8. `yarn.containers.vcores: 2`.
- **The console's configuration database** cannot create roles: the Grafana rollup schema
  (and its `grafana` role) is only set up in profiles that use it.
- **The generator** writes with a Kafka client when `KAFKA_BOOTSTRAP` is set (CDP has no
  Redpanda HTTP proxy).

### Threat intel page on CDP

The history list reads the `ti.updates` topic (the last 500 messages, no consumer group),
since there is no SQL engine over the Iceberg history in this profile: every published
change, newest first. The current values come from HBase through its REST server when
`HBASE_REST_URL` is set (on this cluster the **HBase REST Server** role had to be added and
started in Cloudera Manager, port 20550), else from the newest message per indicator, which
is what HBase holds. Variables in `/opt/cyber/console.env` are exported to the console
(`set -a`): add one there and run `./console.sh stop && ./console.sh start`.

## Since 2026-12-03: raw and scored only, topic patterns, Avro, Kafka names

- **Tables:** per source only `cyber_scored.<source>` (the final events) and
  `cyber_raw.<source>` (the archive, when on). No `cyber_parsed`; `cyber_enriched` became
  `cyber_scored`. A scored event joins its raw record on `event_id`.
- **Consumer groups** are `cyberlake.<job>.<name>` (Streams Messaging Manager shows them by
  that name); the prefix is `KAFKA_GROUP_PREFIX`.
- **Avro source `iot_devices`** reads `iot_devices.sensors` and `iot_devices.gateways` by the
  pattern `iot_devices\..*`. On CDP it uses **CSA's own Cloudera Schema Registry format,
  `avro-cloudera`** (`flink-connector-cloudera-registry-*-shaded.jar` from the parcel's
  `opt/cloudera/connectors`, shipped by `cdp/flink-session.sh`): the reader schema by name
  (`schema_name` in the source, here `iot_devices.sensors-value`), each record's writer schema
  by the id in its header, through the registry's native API (`…:7788/api/v1`, derived from
  `SCHEMA_REGISTRY_URL=http://<node>:7788/api/v1/confluent` in `/opt/cyber/console.env`). The
  generator registers the schema through the Confluent-compatible API and writes the Confluent
  wire format, which Cloudera's serdes read. **Not the upstream
  `flink-sql-avro-confluent-registry`:** it bundles its own `flink-avro` classes, which clash
  with CSA's (`NoSuchMethodError … AvroSchemaConverter.convertToSchema`, found live). Docker
  keeps `avro-confluent` against Redpanda's registry. The Schema Registry role must be
  running; until it answers, the generator skips the IoT topics and the IoT jobs restart.
- **No `all_sources` view on CDP** (views are made by Trino in Docker): query the
  `cyber_scored.<source>` tables, or create a view in Impala.
- **Impala on this single node** has little memory: a query with several distinct counts can
  fail with "Memory limit exceeded"; split it, or raise Impala's memory in Cloudera Manager.
- **Moving an existing deployment to this layout** (no migration): cancel the `cyber.*` jobs,
  drop the `cyber_parsed`, `cyber_enriched`, `cyber_raw`, `cyber_profiles` and
  `cyber_threatintel` databases (`DROP DATABASE … CASCADE` in Impala or Hive) and their
  directories under `/warehouse/tablespace/external/hive`, delete the old consumer groups (`cyber-*`), create the
  topics `iot_devices.sensors`, `iot_devices.gateways`, `scored.iot_devices`, restart the
  session (`./flink-session.sh stop && ./flink-session.sh start`) so it ships the Avro JAR, and
  **Deploy everything**.

## Reset from scratch (done 2026-12-04)

Wipes the data and the runtime state, keeps the configuration (sources, rules, profiles).
Needed after the session's ApplicationMaster restarts (a ResourceManager restart moves the
Flink REST port, and the console's saved job ids point at a dead JobManager).

1. `./console.sh generator-stop; ./console.sh stop`; cancel the jobs; `./flink-session.sh stop`.
2. Kafka: delete and recreate the topics (`raw.*`, `iot_devices.*`, `scored.*`, `profiles`,
   `ti.updates`, one partition each) and delete the `cyberlake.*` consumer groups.
3. Iceberg: `DROP DATABASE … CASCADE` for `cyber_raw`, `cyber_scored`, `cyber_profiles`,
   `cyber_threatintel` (Impala: `impala-shell -i <node>:21050 --protocol=hs2`; port 21000
   answers "Invalid method name: 'OpenSession'"), then
   `sudo -u hdfs hdfs dfs -rm -r -skipTrash` their directories under
   `/warehouse/tablespace/external/hive` (the Hive catalog's default location, not
   `ICEBERG_WAREHOUSE`), and `/cyber/checkpoints/*`, `/cyber/savepoints/*`.
4. HBase: `truncate 'enrichment'`.
5. Console database: `TRUNCATE deployment, ondemand, audit, view` (clearing `audit` also
   lets the default indicators be seeded again). Back up `config` first with PostgreSQL 14's
   `pg_dump` (the node's default `pg_dump` is 13 and refuses the 14 server).
6. `./flink-session.sh start; ./console.sh start; ./console.sh generator-start`, then
   **Deploy everything**.

The session has **24 slots** (`flink-session.sh` rewrites its settings block on each start):
the seeded sources and profiles plus Alex's own make 17 jobs, which did not fit in 16.

## Second node: `onenode-node-01` (2026-12-05)

Single node, CDP 7.3.2 SP2, Flink parcel **1.20.5-csa1.18.2**, public
`<public-dns>` (key `onenode-ssh-key.pem`, never
commit it). Console on 0.0.0.0:8090. Fresh setup, all from `/opt/cyber`:

- **`flink-session.sh` now ships Iceberg, Hive and Kafka itself.** CSA keeps
  `iceberg-flink-runtime` and `flink-connector-hive` under `opt/`, and has no Kafka SQL
  connector; on the first node they had been symlinked into the parcel's `lib/` by hand.
  `prepare()` copies them into `flink-lib/` (shipped with `-t`, on the gateway's classpath),
  with `hive-exec`, `hive-metastore`, `libfb303` and the MapReduce client from CDH's `jars/`,
  and downloads `flink-sql-connector-kafka-3.3.0-1.20`. Without them: "Could not find any
  factory for identifier 'iceberg'".
- **HDFS home for the session's user:** `/user/ec2-user` (created as `hdfs`); YARN stages the
  session's files there ("Permission denied: user=ec2-user … inode=/user").
- **HBase was not installed** at first; Alex added it (Master, RegionServer, REST on 20550).
  HBase is now optional in the cdp profile: with no `HBASE_ZK_QUORUM`, pipelines leave `ti_*`
  NULL and threat-intel ingest writes only the Iceberg history.
- Also created: PostgreSQL role and database `cyber`, Kafka topics, HDFS `/cyber/*` with ACLs
  for `hive` and `ec2-user`, HBase table `enrichment` (family `e`).

Verified: the 14 default jobs RUNNING with checkpoints, rows in every `cyber_scored`,
`cyber_raw`, profile and history table from Impala, TI tags in proxy, netflow and IoT.
