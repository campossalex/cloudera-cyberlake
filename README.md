# cybersec-tk: a self-service cybersec pipeline on open source

A Docker prototype of the Cloudera Cybersec Toolkit's pipeline, run on Kafka, Flink, HBase
and Iceberg, and operated entirely from a web console. It also includes the two new
features from the design doc: **retroactive threat intelligence updates** and **on-demand
enrichment of historical data**.

Every source runs as its own set of Flink jobs, so a noisy or broken source stays
contained, and each source can be sized and fixed on its own. Each stage is Flink SQL that
the console generates from configuration. The real toolkit jobs need Cloudera's Maven
repository and the CDP port described in the design doc; see
[What's different from the toolkit](#whats-different-from-the-toolkit).

## How the pipeline is built

The same shape for every source: the diagrams use `<source>` for any of them. Colours:
Kafka topics orange, Flink jobs yellow, Iceberg tables teal, HBase purple, PostgreSQL blue,
Trino work grey, and what people use pink.

**Streaming, always running.** Each source has its own pipeline job (and optionally an
archive job), so a noisy or broken source stays contained. The pipeline looks every event up
in HBase, the current value of each threat-intel indicator, as it goes. Profiles and the
dashboards job are shared: they read the scored topics of every source.

```mermaid
flowchart TB
  %% Streaming: what runs all the time
  subgraph SRC["Per source &lt;source&gt; (proxy, netflow, dns, iot_devices, and any source you add)"]
    direction LR
    RAW(["Kafka<br/>a topic, or a pattern<br/>(iot_devices\\..*)"])
    PIPE["<b>Pipeline job</b><br/>cyber.pipeline.&lt;source&gt;<br/>parse → enrich → score"]
    ARCH["<b>Archive job</b> (optional)<br/>cyber.archive.&lt;source&gt;"]
    SCOREDT[("Iceberg<br/>scored.&lt;source&gt;")]
    RAWT[("Iceberg<br/>raw.&lt;source&gt;")]
    SCORED(["Kafka<br/>scored.&lt;source&gt;"])
    RAW --> PIPE
    RAW --> ARCH --> RAWT
    PIPE --> SCOREDT
    PIPE --> SCORED
  end

  subgraph TI["Threat intelligence"]
    direction LR
    TIU(["Kafka<br/>ti.updates"])
    TING["<b>TI ingest job</b><br/>cyber.ti-ingest"]
    HB[("HBase<br/>enrichment<br/>current value")]
    HIST[("Iceberg<br/>threatintel.<br/>indicator_history<br/>every version")]
    TIU --> TING
    TING --> HB
    TING --> HIST
  end

  subgraph SH["Shared jobs"]
    direction LR
    PROF["<b>Profile jobs</b><br/>cyber.profile.&lt;name&gt;<br/>one per profile:<br/>1, several or ANY source"]
    PTOP(["Kafka<br/>profiles"])
    PTAB[("Iceberg<br/>profiles.all_profiles")]
    DASH["<b>Dashboards job</b><br/>cyber.dashboards<br/>1-minute rollups"]
    PG[("PostgreSQL<br/>schema dash")]
    PROF --> PTOP
    PROF --> PTAB
    DASH --> PG
  end

  CONSOLE{{"<b>cyber-console</b><br/>configures and deploys<br/>every job"}}
  GRAF[/"Grafana<br/>Cybersec overview"/]

  CONSOLE -. "publish indicator" .-> TIU
  HB -. "lookup per event<br/>domain / dst_ip" .-> PIPE
  SCORED --> PROF
  SCORED --> DASH
  PTOP --> DASH
  TIU --> DASH
  PG --> GRAF

  classDef kafka fill:#fbe3cf,stroke:#a64f00,color:#3a1c00
  classDef flink fill:#f7ecc2,stroke:#7d5f00,color:#2e2300
  classDef iceberg fill:#cfeaf0,stroke:#0b6a7f,color:#04303a
  classDef hbase fill:#e7dcfa,stroke:#7a45c9,color:#2a1252
  classDef pg fill:#d6e6f7,stroke:#155fa6,color:#0a2a4d
  classDef app fill:#fde1e7,stroke:#c2405c,color:#4a0f1c
  class RAW,SCORED,TIU,PTOP kafka
  class PIPE,ARCH,TING,PROF,DASH flink
  class SCOREDT,RAWT,HIST,PTAB iceberg
  class HB hbase
  class PG pg
  class CONSOLE,GRAF app
```

**On request and on schedule.** What the console runs against the lakehouse: the
retroactive threat-intel update, on-demand enrichment of a past time range, and the
maintenance that keeps the tables fast to query.

```mermaid
flowchart TB
  %% On demand and scheduled: what the console runs on the lakehouse
  CONSOLE{{"<b>cyber-console</b>"}}

  RETRO["<b>Retroactive update</b><br/>Trino MERGE per source<br/>LIVE → MODIFIED / CANCELLED, re-score"]
  ONDEM["<b>On-demand enrichment</b><br/>Flink batch job after approval<br/>≤ 24 h, chosen sources"]
  MAINT["<b>Maintenance</b> (every 15 min)<br/>Trino: optimize, expire snapshots,<br/>remove orphan files"]

  CONSOLE -- "Apply retroactively" --> RETRO
  CONSOLE -- "Approve request" --> ONDEM
  CONSOLE -- "schedule · Compact now" --> MAINT

  subgraph LAKE["Iceberg lakehouse (catalog cyberlake)"]
    direction LR
    HIST[("threatintel.<br/>indicator_history")]
    SCOREDT[("scored.&lt;source&gt;<br/>+ view all_sources")]
    OD[("ondemand.<br/>&lt;request id&gt;")]
    OTHER[("raw.&lt;source&gt;<br/>profiles.all_profiles")]
  end

  PG[("PostgreSQL<br/>schema dash")]
  QUERY[/"Explore · CloudBeaver<br/>(Trino SQL)"/]

  HIST -- "pending changes" --> RETRO
  RETRO -- "rewrites tagged events" --> SCOREDT
  RETRO -- "rebuilds changed minutes" --> PG
  SCOREDT --> ONDEM
  HIST -- "version valid at each event" --> ONDEM
  ONDEM --> OD
  MAINT -. "compacts every table" .-> LAKE
  LAKE --> QUERY

  classDef iceberg fill:#cfeaf0,stroke:#0b6a7f,color:#04303a
  classDef flink fill:#f7ecc2,stroke:#7d5f00,color:#2e2300
  classDef trino fill:#e2e8f0,stroke:#475569,color:#0f172a
  classDef pg fill:#d6e6f7,stroke:#155fa6,color:#0a2a4d
  classDef app fill:#fde1e7,stroke:#c2405c,color:#4a0f1c
  class SCOREDT,HIST,OD,OTHER iceberg
  class ONDEM flink
  class RETRO,MAINT trino
  class PG pg
  class CONSOLE,QUERY app
```

**Deploy on a CDP 7.3.2 node in one command.** On the cluster node (Kafka, HDFS, YARN, the
Hive Metastore and the Flink parcel running; HBase and Schema Registry optional), as a user
with sudo:

```bash
git clone <repo-url> cybersec-tk && cd cybersec-tk && ./cdp/install.sh
```

It finds the services, prepares HDFS, Kafka, HBase and the console's database, starts the
Flink session, the console (port 8090, all interfaces) and the generator, and deploys every
stage. Rerun it after a `git pull` to upgrade. Details in
[docs/cdp.md](docs/cdp.md#one-command-install).

**Running on Cloudera CDP 7.3.2** instead of Docker: the `cdp` profile (Kafka, CSA Flink,
Iceberg in the Hive Metastore on HDFS, HBase) covers the sources, parse, enrich, score,
profiles and the Iceberg tables. See [docs/cdp.md](docs/cdp.md), including a lab that tries it
against a real Hive Metastore without a cluster.

Every job is Flink SQL generated by the console from configuration (`console/sqlgen.py`);
the console creates the tables through Trino (Iceberg) and directly (PostgreSQL) before it
deploys a job. The console's **Diagram** page draws the same thing live, per source, with
each job's state.

### Events: a shared envelope plus each source's own fields

Every source maps its records to the same **envelope**: `event_id`, `ts`, `source`,
`event_class`, `src_ip`, `dst_ip`, `dst_port`, `domain`, `user_name`, `host_name`,
`byte_count` and `action`. That is what cross-source rules, profiles and consumers rely on.
Whatever is specific to a source is an **attribute** (a DNS `qtype`, a proxy `url`):

- In the source's own table (`scored.dns`), each attribute is a typed column.
- On `scored.<source>` and in the `all_sources` views, attributes travel as one
  `attributes` map of text values, so every source fits the same shape.
- A global rule reads them safely through the map (`attributes['qtype'] = 'TXT'` is simply
  null on other sources). A source's own rules can use the typed columns directly.

### The lakehouse: one schema per stage

The Iceberg tables live in the catalog **`cyberlake`** (a Lakekeeper warehouse of the same
name), organized by pipeline stage: one schema per stage, each source's table named after
the source. In Trino, CloudBeaver and Explore, name a table `<stage>.<table>`:

| Stage | Tables | Written by |
| --- | --- | --- |
| `raw` | `<source>`: the Kafka records as they arrived (Avro decoded to JSON text), with topic, partition, offset and `event_id` | the source's archive job, when its archive is on |
| `scored` | `<source>`: the final events, parsed, enriched (threat intel) and scored; view `all_sources` | the source's pipeline; the retroactive update rewrites it |
| `profiles` | `all_profiles`: every profile's results, partitioned by `profile` (see [Profiles](#profiles)) | each profile's job |
| `threatintel` | `indicator_history`: every version of every indicator | the threat-intel ingest |
| `ondemand` | `<request id>` | each approved on-demand request |

Only these two per source: no intermediate parsed table. A scored event joins its raw record
on `event_id` (`SELECT s.*, r.raw_value FROM scored.proxy s JOIN raw.proxy r ON r.event_id =
s.event_id`), when the source's archive is on.

One source name is taken by the layout (`all_sources`), and so are Iceberg's metadata-table
names (`history`, `snapshots`, `files`…).

### Sources: topics, formats, event ids, Kafka names

- **One topic, or a pattern.** A source reads one Kafka topic, or every topic matching a
  regex (`iot_devices\..*`): new matching topics are picked up within a minute.
- **Formats:** text lines parsed with a regex (proxy, firewall), JSON (netflow, DNS), or
  **Avro** from a schema registry (`iot_devices`): Flink's `avro-confluent` format, each
  record's schema fetched by id. `SCHEMA_REGISTRY_URL` is Redpanda's registry in Docker
  (`http://redpanda:8081`) and Cloudera Schema Registry's Confluent-compatible API on CDP
  (`http://<host>:7788/api/v1/confluent`). Scored events are always JSON.
- **`event_id` = `<topic>-<partition>-<offset>`** (`raw.proxy-0-6186`): the record's place in
  Kafka, unique across a source's topics, the same in every table, the topic and the archive.
- **Consumer groups and client ids** are `cyberlake.<job>.<name>`: `cyberlake.pipeline.proxy`,
  `cyberlake.archive.iot_devices`, `cyberlake.profile.pair_bytes_5m`, `cyberlake.ti-ingest`,
  `cyberlake.dashboards`, `cyberlake.preview.dns`; the console and the generator are
  `cyberlake.console` and `cyberlake.datagen`. The prefix is `KAFKA_GROUP_PREFIX`.

### Profiles

A profile follows the toolkit's `profile.json`: it reads **one source, several, or ANY**
(every source, including ones added later); groups their scored events by **one or more key
fields** (several make a composite key); over a tumbling **period** (5 seconds to 24 hours),
waiting a **lateness tolerance** (0 to 1 hour) for late events; and computes **one
aggregation**: `COUNT`, `SUM`, `MIN`, `MAX` (of a numeric field: `byte_count`, `dst_port`,
`cyberscore`) or `COUNT_DISTINCT` (of any envelope or threat-intel field). For a second
aggregation over the same sources, add a second profile. `FIRST_SEEN` is not available yet.

Each profile is its own Flink job, `cyber.profile.<name>`. All of them write one Kafka topic,
`profiles`, and one Iceberg table, `profiles.all_profiles` (partitioned by `profile`). Each
row and message names its `profile`, `sources`, `key_field` (`src_ip+dst_ip`), `profile_key`
(`10.0.0.23|203.0.113.66`), `aggregation`, `field`, `value`, `window_size`, `lateness` and
window, then the fixed aggregates every profile keeps: `events`, `bytes_total`,
`distinct_dst`, `distinct_sources`, `max_score`, `ti_hits`.

## Run it

Requirements: Docker with Compose v2, about 10 GB of memory for Docker, and internet
access on the first run (images, JARs from Maven Central, HBase from archive.apache.org).

```bash
./start.sh                  # download JARs, build HBase, start everything, deploy every stage
./start.sh --services-only  # same, but deploy nothing: do it from the console
./start.sh --reset          # wipe all data first (do this once after upgrading from the
                            # single-triage layout: its jobs and rules would linger)
docker compose down -v      # stop and delete everything
```

Then open **http://localhost:8090**.

Four sources are configured and running: proxy, netflow, dns, and `iot_devices` (Avro, on two
topics read by one pattern). A fifth, `raw.firewall`, is
produced but deliberately not configured: onboard it yourself with
[Onboard a new source: the firewall](#onboard-a-new-source-the-firewall).

| UI | URL |
| --- | --- |
| cyber-console | http://localhost:8090 |
| Grafana (Cybersec overview) | http://localhost:3000 |
| Flink | http://localhost:8081 |
| Redpanda Console (Kafka) | http://localhost:8082 |
| Trino | http://localhost:8080 |
| CloudBeaver (SQL on Trino) | http://localhost:8978 |
| MinIO | http://localhost:9001 (admin / password) |
| Lakekeeper | http://localhost:8181/ui |
| HBase master | http://localhost:16010 |

CloudBeaver opens without a login, with the connection **Trino — cyberlake** ready: the
stages show as schemas under `cyberlake`. Query them by stage, for example
`SELECT * FROM scored.all_sources ORDER BY cyberscore DESC LIMIT 50`. Its admin is
`cbadmin` / `Admin123`. The console's **Explore** page runs the same Trino queries.

### Grafana

Grafana (http://localhost:3000, no login) opens on the **Cybersec overview** dashboard:

- **Overview:** events, high-score events (cyberscore ≥ 70), threat-intel hits, peak hosts
  per minute, indicators valid now, indicator changes not yet applied retroactively.
- **Volume and score:** events and high-score events per minute by source, score bands,
  the rules that fired most, events by source, the riskiest events.
- **Threat intel:** hits per minute by tag, by severity and by status (LIVE, MODIFIED,
  CANCELLED), the most tagged hosts, each indicator with its hits, every indicator change.
- **Profiles:** hosts reaching the most destinations (`host_activity_5m`), the riskiest
  netflow hosts, the busiest domains by bytes, the top host → destination pairs
  (`pair_bytes_5m`).

**Where the data comes from: PostgreSQL, not the lakehouse.** A shared Flink job,
`cyber.dashboards`, reads every `scored.<source>` topic, the `profiles` topic and
`ti.updates`, and writes small per-minute rollups into schema `dash` of the console's
database (`catalog-db`, database `cyber`), through Flink's JDBC connector:

| Table | One row per |
| --- | --- |
| `dash.events_minute` | minute and source: events, high-score events, TI hits, bytes, distinct hosts |
| `dash.scores_minute`, `dash.rules_minute` | minute, source and score band / scoring rule |
| `dash.ti_minute` | minute, source, indicator, host and status (LIVE, MODIFIED, CANCELLED): tagged events |
| `dash.high_events` | event with cyberscore ≥ 70 |
| `dash.profiles` | profile, key and window (every profile row) |
| `dash.indicators`, `dash.indicator_changes` | indicator (newest version) / published change |
| `dash.retro_runs` | retroactive update: MODIFIED and CANCELLED totals per source (a record, written by the console) |

Every write is an upsert on the row's key, so a job that replays after a restart rewrites
rows instead of doubling them.

**After a retroactive update** the rollups are rebuilt from the lakehouse for the minutes it
changed: the Flink job counted those events as they arrived, before they became MODIFIED or
CANCELLED or were re-scored. The console queries `scored.<source>` for those minutes
(through Trino, well under a second on compacted tables) and swaps them into `dash` in one
transaction, so hits per minute, the status pie and the indicator tables show the past as it
is now. CANCELLED tags stay in `ti_minute` as a record but no longer count as hits. **Rebuild
dashboards** on Pipelines does the same for the whole 7-day window, after a reset or a replay.
The two newest minutes are always left to the Flink job, which may still be writing them. Rollups older than 7 days are deleted. Panels answer in a
few milliseconds; the dashboard refreshes every 30 seconds, and a minute appears once it
closes plus 30 seconds for late events.

Why not Trino over Iceberg: the first version did that, and Trino was OOM-killed under the
dashboard's ~20 simultaneous queries. Flink commits to Iceberg every 30 seconds from every
job, so each table had hundreds of tiny files and snapshots, and every query planned over
all of them. Trino stays the engine for ad-hoc SQL (Explore, CloudBeaver, the Trino data
source in Grafana's own Explore), and the lakehouse is compacted (below).

**Your own panels.** Add a panel on the data source **Cyber dashboards (PostgreSQL)**
(read-only user `grafana`). Use Grafana's macros, `$__timeFilter(minute)` and
`$__timeGroupAlias(minute, '1m')`, a `metric` column to split a time series, and
`source IN ($source)` for the variable. Panels edited in Grafana last until Grafana restarts.
To keep one, put it in `grafana/build_dashboard.py`, which writes
`grafana/dashboards/cyber_overview.json`. `python3 grafana/build_dashboard.py --check` runs
every panel's query against the running stack and times it.

### Lakehouse maintenance

Every 15 minutes, and with **Compact now** on Pipelines, the console runs for each Iceberg
table, through Trino: `optimize` (rewrites small files into large ones),
`expire_snapshots` and `remove_orphan_files` (older than an hour). On the first run each
table went from about 260 files to one per partition. It never runs at the same time as the
retroactive update (an optimize racing a MERGE's deletes would fail one of them); Flink's
appends are safe alongside it. Each run is in **Audit** with the file counts.

## A five-minute demo

1. **Pipelines.** Each source has its own group of jobs, and the shared jobs sit at the
   bottom. Proxy has its archive and three profiles (events per host every minute, bytes
   per domain every 5 minutes, clients per destination every 15), netflow one (the riskiest
   flow per host), DNS none. Under Shared, two profiles read several sources: one over ANY
   source (destinations per host), one over proxy and netflow with a composite key (bytes
   per host and destination pair). **Profiles** lists and edits them all.
   Open **SQL** on any row for the Flink SQL and the Iceberg tables behind it.
2. **Explore → Highest-scoring events, all sources.** `scored.all_sources` holds events from all
   four sources, scored by the global rules plus each source's own (denied proxy
   requests, outbound SSH, DNS TXT and long queries).
3. **Threat intel.** Two indicators are already there: the first deploy of the threat-intel
   ingest publishes `cdn-update.example.net` (domain, malware) and `198.51.100.200` (IP, c2),
   valid from an hour before, so proxy, netflow and DNS events to them are tagged from the
   start (`ti_ref` `ti_seed_cdn` and `ti_seed_c2`; they are `defaults.INDICATORS`, published
   once per database). **Publish** `zhuodashufa.com`, valid from one hour ago. Within seconds
   new proxy events to that domain, and DNS queries for any of its subdomains, carry
   `ti_tag = malware`: every pipeline looks the indicator up in the same HBase table. Older
   events are unchanged.
4. **Threat intel → Apply retroactively.** A Trino `MERGE` per source tags the past events
   inside the indicator's window (`ti_status = MODIFIED`). Publish the same reference id
   again with an earlier end time, apply again, and the events after the end become
   `CANCELLED`. Changed events are re-scored with the current rules: MODIFIED events get
   the threat-intel score, CANCELLED ones lose it but keep their tag as a record. Events
   already tagged LIVE with the same values stay LIVE, and nothing else that would not
   change is rewritten.
   **Explore → Events changed retroactively** shows both.
5. **Explore → One host across sources** shows `10.0.0.23`'s proxy, netflow and DNS
   activity together; **Hosts across every source** is the same picture from the ANY
   profile, every five minutes, and **Composite key over two sources** shows bytes per
   host and destination pair.
6. **On-demand → Request** the last hour for proxy and DNS, then **Approve and run**. A
   Flink batch job re-enriches those sources' scored events with what is known now about
   each indicator and writes `ondemand.<id>`.
7. **Sources → dns.** Add an attribute `query_len`, type `INT`, expression
   ``CHAR_LENGTH(`query`)``, and tick **Archive**. Saving asks Flink to validate the whole
   pipeline. On **Pipelines**, restart the DNS pipeline (the new column is added to its
   tables through Trino) and deploy its archive. Proxy and netflow keep running throughout.
8. **Global rules.** Try `qtype = 'TXT'`: it is refused, because netflow has no `qtype`.
   `attributes['qtype'] = 'TXT'` is accepted. Then **Restart all source pipelines**.
9. **Grafana** (http://localhost:3000, or **Dashboards** on the console's Home). The
   Cybersec overview shows everything above at a glance: the threat-intel hits from steps 3
   and 4 by tag and status (MODIFIED and CANCELLED appear after **Apply retroactively**),
   and the profiles' top hosts and pairs. It reads PostgreSQL rollups, so it stays fast.

## Onboard a new source: the firewall

The generator also writes **`raw.firewall`**: FortiGate-style traffic logs, one key=value
line per connection. Nothing reads it. There is no firewall source in the console, so no
parser, tables or jobs. This walkthrough builds the whole pipeline for it from scratch, in
the console only. Each step says what to do and what to check; the answers are folded
away, so try first. (They are the tested reference in `console/tests/firewall_solution.py`.)

**1. Look at the raw data.** Open Redpanda Console (**Components → Redpanda Console**),
topic `raw.firewall`. A record looks like this:

```
date=2026-11-30 time=18:21:04 devname="fw-edge-01" logid="0000000013" type="traffic" subtype="forward" level="notice" srcip=10.0.0.42 srcport=51544 dstip=203.0.113.66 dstport=4444 proto=6 action="deny" policyid=12 service="tcp/4444" sentbyte=0 rcvdbyte=0 user=""
```

Nothing else knows about it yet: no `firewall` on **Pipelines**, the **Diagram** or in
**Explore → Tables by stage**.

**2. Create the source.** **Sources → Add a source**, name `firewall`. The name becomes its
table name in every stage (`scored.firewall`, `raw.firewall`). Lowercase letters,
digits and `_`; `all_sources` and Iceberg metadata-table names (`history`, `snapshots`,
`files`…) are taken.

**3. Input.** The Kafka topic, the format, and the event class.

<details><summary>Solution</summary>

Topic `raw.firewall`, format **regex (raw text lines)**: the lines are text, not JSON.
Event class **network**.
</details>

**4. The pattern.** One Java regular expression for the whole line; each capture group
becomes a column `g1`, `g2`… and the raw text is `line`. A line the pattern does not match
is dropped. Iterate with **Preview**: it runs your parser over what is on the topic now,
without saving. Capture what you will need: the date and time, the device, source and
destination IP and port, protocol, action, policy, service, bytes sent and received, user.

<details><summary>Solution</summary>

```
^date=(\S+) time=(\S+) devname="([^"]*)" .*?srcip=(\S+) srcport=(\d+) dstip=(\S+) dstport=(\d+) proto=(\d+) action="([^"]*)" policyid=(\d+) service="([^"]*)" sentbyte=(\d+) rcvdbyte=(\d+) user="([^"]*)"$
```

14 groups: `g1` date, `g2` time, `g3` devname, `g4` srcip, `g5` srcport, `g6` dstip,
`g7` dstport, `g8` proto, `g9` action, `g10` policyid, `g11` service, `g12` sentbyte,
`g13` rcvdbyte, `g14` user. `.*?` skips the fields nobody needs (logid, type, level).
</details>

**5. Envelope fields.** Map the fields every source shares, with Flink SQL expressions over
the groups (empty means none). `ts` is required and must be a timestamp. Think about which
fields threat intel and the profiles use: lookups match `domain` and `dst_ip`.

<details><summary>Solution</summary>

`event_id` is not mapped: the console sets it to `firewall-<partition>-<offset>`.

| Field | Expression |
| --- | --- |
| `ts` | `TO_TIMESTAMP(CONCAT(g1, ' ', g2))` |
| `src_ip` | `g4` |
| `dst_ip` | `g6` |
| `dst_port` | `CAST(g7 AS INT)` |
| `domain` | *(empty: a firewall sees IPs)* |
| `user_name` | `NULLIF(g14, '')`: an empty user is no user |
| `host_name` | `g3`: the firewall that logged it |
| `byte_count` | `CAST(g12 AS BIGINT) + CAST(g13 AS BIGINT)` |
| `action` | `g9` |
| `raw_line` | `line` |
</details>

**6. Attributes.** The firewall's own fields (one row each: **+ Add attribute** adds
rows, × drops a row you have not saved). Each becomes a typed column in
`scored.firewall`, and an entry in the `attributes` map on
`scored.firewall` and in the `all_sources` views.

<details><summary>Solution</summary>

| Name | Type | Expression |
| --- | --- | --- |
| `src_port` | INT | `CAST(g5 AS INT)` |
| `proto` | INT | `CAST(g8 AS INT)` |
| `policy_id` | INT | `CAST(g10 AS INT)` |
| `service` | STRING | `g11` |
| `sent_bytes` | BIGINT | `CAST(g12 AS BIGINT)` |
| `rcvd_bytes` | BIGINT | `CAST(g13 AS BIGINT)` |
</details>

**7. Source rules.** The global rules (threat-intel hit, large transfer…) already apply to
every source. Add what is specific to a firewall; a source rule can use the attributes.

<details><summary>Solution</summary>

| Name | Condition | Score |
| --- | --- | --- |
| `fw_deny` | `action = 'deny'` | 10 |
| `fw_c2_port` | `dst_port = 4444` | 30 |
| `fw_remote_admin` | `dst_port IN (22, 3389) AND action = 'accept'` | 15 |
</details>

**8. Archive.** Tick **Archive** to keep the raw records in the lakehouse (`raw.firewall`).
Profiles come after the save (step 10b): they are configured on their own, since one can
read several sources.

<details><summary>Solution</summary>

Archive on.
</details>

**9. Save.** Saving asks Flink to validate the whole pipeline, and Trino to check that the
retroactive update can re-score with your rules. A mistake comes back with the engine's
message, and nothing is saved.

**10. Deploy.** On **Pipelines**, the source `firewall` now has its stages, not deployed:
pipeline, archive, and one row per profile.
Deploy the **pipeline**: the console creates `scored.firewall` through Trino, refreshes the
`all_sources` view, and starts the Flink job (which also
writes `scored.firewall` to Kafka). Then deploy the **archive** (`raw.firewall`).

**10b. A profile.** On the source's **Profiles** tab (it lists the profiles reading
`firewall`, so far only the ANY one), **+ New profile for firewall** opens the editor with
the source ticked. Pick the key fields, period, lateness and one aggregation (see
[Profiles](#profiles)); for a second aggregation, add a second profile. Save (Flink
validates it), then deploy `cyber.profile.<name>` on Pipelines: its rows land in
`profiles.all_profiles` and its messages on the `profiles` topic. Switching a profile off,
or a job no profile produces any more, shows as **off** or **removed** on Pipelines: stop it
there, or **Deploy everything** stops it.

<details><summary>Solution</summary>

`fw_src_5m`: source `firewall`, key `src_ip`, 5 minutes, lateness 30 seconds,
`COUNT_DISTINCT` of `dst_ip`. The internal sweeps the generator makes now and then show up
as one host with a high `value`. (A second, say `COUNT` by `dst_ip` every 15 minutes, shows
the busiest destinations.)
</details>

**11. Check it.**

- **Diagram → View: Source: firewall**: its band with the three jobs running, the HBase
  lookup, its profile, and the ANY profile reading `scored.firewall`.
- **Explore**: `SELECT * FROM scored.firewall` (scores and `score_details`), its raw lines
  joined from `raw.firewall` on `event_id`, and `SELECT source, count(*) FROM
  scored.all_sources GROUP BY 1`, which now shows five sources.
- The ANY profile reads `scored.*` by topic pattern: within about a minute it picks
  up `scored.firewall` with no restart. **Hosts across every source** shows hosts with
  `distinct_sources` = 4.

**12. Threat intel.** **Threat intel → Publish** an indicator of type **ip**,
`203.0.113.66`, valid from one hour ago. New firewall events to it are tagged within
seconds (`ti_status = LIVE`), as are netflow's. **Apply retroactively**: the MERGE now covers
`scored.firewall` too. An **On-demand** request offers `firewall` among the sources.

**Starting over.** The console has no delete for a source. To redo the walkthrough,
`./start.sh --reset` wipes all data and configuration and brings back the four seeded
sources, with `raw.firewall` flowing and unread.

## What the console does

| Page | What the operator does | How |
| --- | --- | --- |
| Home | Get started links; **Recents** (what this browser opened last; ★ favourites first) and **Popular** (what everyone opened most in 30 days); a jobs summary. Every page has a sidebar of grouped pages, **+ New**, and a search box (⌘K) over sources, profiles, jobs and tables | Page openings recorded in PostgreSQL (table `view`), per browser cookie; favourites in the browser |
| Pipelines | Deploy, restart from savepoint, or stop each source's jobs and the shared ones (threat-intel ingest, multi-source profiles, the dashboards job); see status and drift from config; **Compact now** | Flink SQL Gateway (submit), Flink REST (status, stop-with-savepoint), Trino (tables, views) |
| Sources | Add a source; map its records to the envelope; define its attributes and its own rules (**+ Add** buttons); switch its archive on or off; see the profiles reading it; preview | Bounded batch query through the SQL Gateway; Flink validates the pipeline before saving |
| Global rules | Edit the rules every source runs | Checked against every source's pipeline before saving |
| Profiles | Add or edit profiles: sources (one, several, ANY), key fields, period, lateness, one aggregation | One Flink job each, reading a topic, a topic list or the `scored.*` pattern; Flink validates before saving |
| Threat intel | Publish or expire indicators; see live HBase values and history; apply retroactively | Redpanda HTTP proxy, HBase REST, a Trino `MERGE` per source |
| On-demand | Request a time range and sources, approve, follow the batch job, open the result | Flink batch job; guardrails: 24 hours maximum, approval required |
| Explore | Query everything with SQL | Trino over Iceberg |
| Audit | See every save, deploy, update and approval | PostgreSQL |

Configuration lives in PostgreSQL (database `cyber` in the `catalog-db` container), with a
new version on every save. Nothing is edited on disk and no shell scripts run.

## Layout

```
docker-compose.yml       the whole stack
start.sh                 one-command start
scripts/download-jars.sh Flink connectors: Kafka, Iceberg, HBase
hbase/                   HBase image (master, region server, REST), built locally
console/                 the web console (Flask)
  sqlgen.py              configuration → Flink SQL and Trino SQL (pure functions)
  deployment.py          the deployment profile: oss (Docker) or cdp (CYBER_PROFILE)
  defaults.py            the configuration seeded on first start
  app.py, clients.py, store.py, templates/, static/
  tests/                 checks that run without Docker (see below)
datagen/generator.py     synthetic squid proxy lines, netflow records, DNS queries and
                         firewall logs (raw.firewall: not configured, for the walkthrough)
cloudbeaver/             the pre-created Trino connection for CloudBeaver
docs/cdp.md              running on Cloudera CDP 7.3.2 (the cdp profile)
cdp/                     scripts for a CDP node: Flink YARN session + SQL Gateway, console, generator
docker-compose.cdp-lab.yml, scripts/cdp-lab.sh   the cdp profile against a Hive Metastore, in Docker
grafana/                 data sources (PostgreSQL for the dashboard, Trino for ad hoc) and
                         dashboard provisioning; build_dashboard.py writes
                         dashboards/cyber_overview.json from its panel SQL
lakekeeper/, trino/, postgres/   catalog and database bootstrap
```

## Tests

These run without Docker; they are what was used to check the prototype before its first
start.

```bash
cd console
pip install apache-flink==1.20.* duckdb pytest flask "psycopg[binary]" trino pgserver
python ../datagen/generator.py --sample /tmp/val   # sample events for the harness
python tests/flink_harness.py /tmp/val     # runs the generated SQL on a local Flink 1.20
python tests/flink_parse_check.py          # parses every generated statement with Flink's parser
pytest tests/test_retro_merge.py           # the retroactive MERGE, on the design doc's Scenario 1
pytest tests/test_sqlgen_layout.py tests/test_diagram.py   # the lakehouse layout, the diagram graph
pytest tests/test_firewall_solution.py     # the walkthrough's answer against the generated lines
python tests/smoke_console.py              # every page and action, with Flink/Trino faked
```

## What's different from the toolkit

- **Stages are Flink SQL, not the toolkit's Java jobs.** Parser chains become a regex or
  JSON parser plus SQL expressions. Scoring rules are SQL conditions instead of JavaScript,
  Python or Stellar. Profiles follow `profile.json` (sources or ANY, key fields, period,
  lateness, aggregation) but take one aggregation each and have no `FIRST_SEEN` yet;
  `COUNT_DISTINCT` is exact here, where the toolkit estimates it with a sketch.
- **Per-source jobs instead of shared parse and triage jobs.** The toolkit runs one parse
  job per parser but a single triage job and a single index job for all sources.
- **Lookups are HBase, as in the toolkit,** but only two lookup types are wired (domain and
  destination IP, keys `domain:<value>` and `ip:<value>`). Geo, CIDR, REST and Stellar
  enrichments are not in the prototype.
- **Rules apply on restart** of the pipelines, not at runtime through a command topic.
- **One Flink session cluster for every job.** Per-source jobs are isolated from each other's
  failures and restarts, but they share TaskManagers. Per-source resources need Flink
  application mode (the Flink Kubernetes Operator, or YARN on CDP).
- **Event time:** each profile waits its own lateness tolerance for out-of-order events,
  and a profile reading several sources treats one as idle after 30 seconds without
  events, so a quiet source does not hold back the others.

## Known issues from the first run

The full stack was first started and the demo above walked end to end on 2026-11-30.

- **A table can't be named like an Iceberg metadata table** (`history`, `snapshots`,
  `files`, `manifests`…). When such a table doesn't exist yet, the Iceberg client looks for
  that metadata table of a base table named after the schema, Lakekeeper rejects the lookup,
  and `CREATE TABLE` fails. That is why the indicator history is
  `threatintel.indicator_history`, and why those names are refused as source names.
- **Flink must run on Java 11.** The HBase connector (there is no Flink 1.20 build;
  `download-jars.sh` uses the 4.0.0-1.19 one) shades a ZooKeeper 3.4 client that cannot
  resolve hostnames on Java 14 or later (ZOOKEEPER-3779). On Java 17 triage stays RUNNING
  but emits nothing, and the TaskManager log shows `CONNECTIONLOSS` for `zookeeper:2181`.
- **Trino `MERGE` while Flink is appending to the same table:** Iceberg can reject one of
  the two commits. No conflict was seen in the demo; run **Apply retroactively** again if
  it reports one.
- **Scoring rules must also work in Trino.** The retroactive update re-scores the events it
  changes in Trino, with the source's current rules. The console translates `CHAR_LENGTH`
  and `attributes['k']`; a rule using another Flink-only function (`REGEXP`, for example)
  is refused when it is saved, with Trino's error.
