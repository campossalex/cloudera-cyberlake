"""Synthetic security events for the cybersec prototype.

Writes four raw sources, each with its own format, through Redpanda's HTTP proxy, so it
needs no Kafka client:
  raw.proxy     squid access.log lines (plain text)
  raw.netflow   flow records (JSON)
  raw.dns       DNS queries and answers (JSON, a different schema)
  raw.firewall  FortiGate-style traffic logs (key=value text)
  iot_devices.sensors, iot_devices.gateways
                IoT device telemetry in Avro (Confluent wire format), its schema registered
                in the schema registry (SCHEMA_REGISTRY_URL: Redpanda's, or Cloudera Schema
                Registry's Confluent-compatible API); one source reads both topics by pattern

raw.firewall is deliberately not configured in the console: nothing reads it until someone
onboards it as a new source (README, "Onboard a new source: the firewall").

A few hosts talk to suspicious domains and IPs now and then. None of them is flagged
until someone publishes an indicator in the console, which is the point of the demo:
publish one, watch new events get tagged, then apply it retroactively to the past ones.
"""
import base64
import io
import json
import os
import random
import sys
import time
from datetime import datetime, timedelta, timezone

import requests

PROXY = os.environ.get("PANDAPROXY_URL", "http://redpanda:8082").rstrip("/")
# Without an HTTP proxy (a CDP cluster), write with a Kafka client to these brokers.
KAFKA = os.environ.get("KAFKA_BOOTSTRAP", "")
_producer = None
# The schema registry's Confluent-compatible API: Redpanda's in Docker; on CDP, Cloudera
# Schema Registry's http://<host>:7788/api/v1/confluent. Without one, the IoT topics are skipped.
REGISTRY = os.environ.get("SCHEMA_REGISTRY_URL", "" if KAFKA else "http://redpanda:8081").rstrip("/")
IOT_TOPICS = ["iot_devices.sensors", "iot_devices.gateways"]
IOT_SCHEMA = {
    "type": "record", "name": "IotEvent", "namespace": "cyberlake.iot",
    "fields": [{"name": "ts", "type": "string"}, {"name": "device_id", "type": "string"},
               {"name": "device_ip", "type": "string"}, {"name": "endpoint_ip", "type": "string"},
               {"name": "endpoint_port", "type": "int"}, {"name": "bytes_out", "type": "long"},
               {"name": "status", "type": "string"}, {"name": "temperature", "type": "double"},
               {"name": "firmware", "type": "string"}],
}
_schema_ids = {}            # topic -> schema id, once registered
_registry_retry = 0.0
RATE = float(os.environ.get("EVENTS_PER_SECOND", "5"))

HOSTS = [f"10.0.0.{i}" for i in range(10, 60)]
RISKY_HOSTS = ["10.0.0.23", "10.0.0.42"]

NORMAL_DOMAINS = {
    "www.google.com": "142.250.184.196", "github.com": "140.82.121.4",
    "outlook.office365.com": "52.97.146.2", "slack.com": "34.226.36.50",
    "s3.amazonaws.com": "52.217.12.48", "www.cloudera.com": "104.18.26.33",
    "pypi.org": "151.101.0.223", "registry.npmjs.org": "104.16.24.34",
}
SUSPICIOUS_DOMAINS = {
    "zhuodashufa.com": "198.51.100.23",
    "cdn-update.example.net": "198.51.100.77",
    "login-verify.example.org": "203.0.113.45",
}
SUSPICIOUS_IPS = ["203.0.113.66", "198.51.100.200"]


def post(topic, content_type, records):
    if KAFKA:
        return _send_kafka(topic, content_type, records)
    r = requests.post(f"{PROXY}/topics/{topic}", headers={"Content-Type": content_type},
                      data=json.dumps({"records": records}), timeout=10)
    r.raise_for_status()


def _send_kafka(topic, content_type, records):
    """The same records as the HTTP proxy takes: base64 values for binary, objects for JSON."""
    global _producer
    from kafka import KafkaProducer
    if _producer is None:
        _producer = KafkaProducer(bootstrap_servers=KAFKA.split(","), linger_ms=50,
                                  client_id=os.environ.get("KAFKA_CLIENT_ID", "cyberlake.datagen"))
    binary = "binary" in content_type
    for r in records:
        v = base64.b64decode(r["value"]) if binary else json.dumps(r["value"]).encode()
        _producer.send(topic, v)
    _producer.flush(timeout=10)


def schema_id(topic):
    """Register IOT_SCHEMA under <topic>-value (the Confluent topic-name strategy, which
    Flink's avro-confluent format and Cloudera Schema Registry both use); its id, or None
    while the registry is unreachable (retried every minute)."""
    global _registry_retry
    if topic in _schema_ids:
        return _schema_ids[topic]
    if not REGISTRY or time.time() < _registry_retry:
        return None
    try:
        r = requests.post(f"{REGISTRY}/subjects/{topic}-value/versions",
                          headers={"Content-Type": "application/vnd.schemaregistry.v1+json"},
                          data=json.dumps({"schema": json.dumps(IOT_SCHEMA)}), timeout=10)
        r.raise_for_status()
        _schema_ids[topic] = r.json()["id"]
        print(f"registered {topic}-value as schema id {_schema_ids[topic]}")
        return _schema_ids[topic]
    except (requests.RequestException, ValueError, KeyError) as e:
        print(f"schema registry not reachable at {REGISTRY} ({e}); IoT topics skipped for a minute")
        _registry_retry = time.time() + 60
        return None


SENSORS = [(f"sensor-{i:02d}", f"10.1.0.{i}") for i in range(1, 21)]
GATEWAYS = [(f"gw-{i:02d}", f"10.1.1.{i}") for i in range(1, 6)]
IOT_ENDPOINTS = ["52.217.12.48", "34.226.36.50", "104.18.26.33"]


def iot_record(now, topic):
    """One telemetry record; now and then a hot device, or one talking to a suspicious IP."""
    device, ip = random.choice(GATEWAYS if topic.endswith("gateways") else SENSORS)
    hot = random.random() < 0.03
    return {"ts": ms(now), "device_id": device, "device_ip": ip,
            "endpoint_ip": random.choice(SUSPICIOUS_IPS) if random.random() < 0.02 else random.choice(IOT_ENDPOINTS),
            "endpoint_port": random.choice([443, 8883, 1883]), "bytes_out": random.randint(200, 50_000),
            "status": random.choices(["OK", "WARN", "ERROR"], [90, 8, 2])[0],
            "temperature": round(random.uniform(82, 95) if hot else random.uniform(20, 60), 1),
            "firmware": random.choice(["1.4.2", "1.4.2", "1.3.9"])}


def avro_value(sid, record):
    """The Confluent wire format: magic byte 0, the 4-byte schema id, the Avro body."""
    import fastavro
    buf = io.BytesIO()
    fastavro.schemaless_writer(buf, fastavro.parse_schema(IOT_SCHEMA), record)
    return b"\x00" + sid.to_bytes(4, "big") + buf.getvalue()


def proxy_line(now):
    host = random.choice(RISKY_HOSTS) if random.random() < 0.15 else random.choice(HOSTS)
    if host in RISKY_HOSTS and random.random() < 0.3:
        domain, ip = random.choice(list(SUSPICIOUS_DOMAINS.items()))
    else:
        domain, ip = random.choice(list(NORMAL_DOMAINS.items()))
    denied = random.random() < 0.04
    action, code = ("TCP_DENIED", 403) if denied else (random.choice(["TCP_MISS", "TCP_HIT"]), 200)
    size = random.randint(300, 80_000)
    if host in RISKY_HOSTS and random.random() < 0.05:
        size = random.randint(6_000_000, 40_000_000)          # a large upload
    method = "POST" if size > 1_000_000 else random.choice(["GET", "GET", "GET", "POST"])
    path = random.choice(["/", "/index.html", "/api/v1/sync", "/update.bin", "/login", "/static/app.js"])
    return (f"{now.timestamp():.3f} {random.randint(5, 900)} {host} {action}/{code} {size} "
            f"{method} https://{domain}{path} - DIRECT/{ip} text/html")


def netflow_record(now):
    src = random.choice(HOSTS)
    if random.random() < 0.06:
        dst, port = random.choice(SUSPICIOUS_IPS), random.choice([22, 443, 4444])
    else:
        dst, port = random.choice(list(NORMAL_DOMAINS.values())), random.choice([443, 443, 443, 80, 53, 22])
    size = random.randint(60, 200_000)
    if random.random() < 0.01:
        size = random.randint(6_000_000, 50_000_000)
    return {"ts": ms(now), "src_ip": src, "dst_ip": dst, "dst_port": port,
            "proto": "UDP" if port == 53 else "TCP", "byte_count": size,
            "packets": max(1, size // random.randint(500, 1400)), "duration_ms": random.randint(1, 30_000)}


FIREWALLS = ["fw-edge-01", "fw-dc-01"]
USERS = ["jdoe", "asmith", "mlopez", "kchen", "svc-backup"]
SERVICES = {22: "SSH", 53: "DNS", 80: "HTTP", 443: "HTTPS", 3389: "RDP", 4444: "tcp/4444", 445: "SMB"}


def firewall_line(now, sweep=None):
    """A FortiGate-style traffic log line: key=value pairs in a fixed order. `sweep` is a
    (scanner, n) pair: the n-th probe of an internal sweep, denied."""
    if sweep:
        src, i = sweep
        dst, port, action = f"10.0.1.{10 + i % 200}", random.choice([445, 3389, 22]), "deny"
        user = ""
    else:
        src = random.choice(RISKY_HOSTS) if random.random() < 0.15 else random.choice(HOSTS)
        if src in RISKY_HOSTS and random.random() < 0.3:
            dst = random.choice(SUSPICIOUS_IPS + list(SUSPICIOUS_DOMAINS.values()))
            port = random.choice([4444, 22, 3389, 443])
        else:
            dst, port = random.choice(list(NORMAL_DOMAINS.values())), random.choice([443, 443, 443, 80, 53])
        action = "deny" if random.random() < 0.04 else "accept"
        user = random.choice(USERS) if random.random() < 0.4 else ""
    proto = 17 if port == 53 else 6
    sent = 0 if action == "deny" else random.randint(60, 120_000)
    rcvd = 0 if action == "deny" else random.randint(60, 900_000)
    return (f'date={now:%Y-%m-%d} time={now:%H:%M:%S} devname="{random.choice(FIREWALLS)}" '
            f'logid="0000000013" type="traffic" subtype="forward" level="notice" '
            f"srcip={src} srcport={random.randint(1024, 65535)} dstip={dst} dstport={port} proto={proto} "
            f'action="{action}" policyid={random.choice([1, 4, 12, 31])} service="{SERVICES.get(port, f"tcp/{port}")}" '
            f'sentbyte={sent} rcvdbyte={rcvd} user="{user}"')


def firewall_lines(now, n):
    """n lines; now and then one host sweeps the internal network (many denied probes)."""
    if random.random() < 0.02:
        scanner = random.choice(RISKY_HOSTS)
        return [firewall_line(now, sweep=(scanner, i)) for i in range(max(n, 20))]
    return [firewall_line(now) for _ in range(n)]


def ms(now):
    return now.strftime("%Y-%m-%d %H:%M:%S.") + f"{now.microsecond // 1000:03d}"


def dns_record(now):
    host = random.choice(RISKY_HOSTS) if random.random() < 0.2 else random.choice(HOSTS)
    if host in RISKY_HOSTS and random.random() < 0.35:
        domain, ip = random.choice(list(SUSPICIOUS_DOMAINS.items()))
        if random.random() < 0.5:   # tunnelling-style: long random subdomains, TXT, failures
            label = "".join(random.choice("abcdef0123456789") for _ in range(random.randint(20, 48)))
            return {"ts": ms(now), "client_ip": host, "resolver_ip": "10.0.0.2", "query": f"{label}.{domain}",
                    "qtype": "TXT", "rcode": random.choice(["NOERROR", "NXDOMAIN"]), "answer": None}
        name = random.choice(["", "www.", "api.", "cdn."]) + domain
    else:
        domain, ip = random.choice(list(NORMAL_DOMAINS.items()))
        name = domain
    return {"ts": ms(now), "client_ip": host, "resolver_ip": "10.0.0.2", "query": name,
            "qtype": random.choice(["A", "A", "A", "AAAA"]), "rcode": "NOERROR", "answer": ip}


def main():
    print(f"Writing ~{RATE:g} events/s per source to raw.proxy, raw.netflow, raw.dns and raw.firewall via {KAFKA or PROXY}")
    sent = 0
    while True:
        try:
            n = max(1, int(random.gauss(RATE, RATE / 4)))
            now = datetime.now(timezone.utc)
            post("raw.proxy", "application/vnd.kafka.binary.v2+json",
                 [{"value": base64.b64encode(proxy_line(now).encode()).decode()} for _ in range(n)])
            post("raw.netflow", "application/vnd.kafka.json.v2+json",
                 [{"value": netflow_record(now)} for _ in range(n)])
            post("raw.dns", "application/vnd.kafka.json.v2+json",
                 [{"value": dns_record(now)} for _ in range(n)])
            for topic in IOT_TOPICS:
                sid = schema_id(topic)
                if sid is not None:
                    post(topic, "application/vnd.kafka.binary.v2+json",
                         [{"value": base64.b64encode(avro_value(sid, iot_record(now, topic))).decode()}
                          for _ in range(max(1, n // 2))])
            fw = firewall_lines(now, n)
            post("raw.firewall", "application/vnd.kafka.binary.v2+json",
                 [{"value": base64.b64encode(line.encode()).decode()} for line in fw])
            sent += 3 * n + len(fw)
            if sent % 600 < 4 * n:
                print(f"{sent} events sent")
        except Exception as e:          # the proxy or the brokers not reachable yet
            print(f"Kafka not reachable yet ({e}); retrying")
            time.sleep(5)
            continue
        time.sleep(1)


def write_sample(directory, n=300):
    """python generator.py --sample DIR: write proxy.txt, netflow.json, dns.json and
    firewall.txt, one event a second over the last five minutes, for the offline tests."""
    os.makedirs(directory, exist_ok=True)
    start = datetime.now(timezone.utc) - timedelta(minutes=5)
    with open(os.path.join(directory, "proxy.txt"), "w") as f:
        f.writelines(proxy_line(start + timedelta(seconds=i)) + "\n" for i in range(n))
    with open(os.path.join(directory, "netflow.json"), "w") as f:
        f.writelines(json.dumps(netflow_record(start + timedelta(seconds=i))) + "\n" for i in range(n))
    with open(os.path.join(directory, "dns.json"), "w") as f:
        f.writelines(json.dumps(dns_record(start + timedelta(seconds=i))) + "\n" for i in range(n))
    with open(os.path.join(directory, "firewall.txt"), "w") as f:
        f.writelines(firewall_line(start + timedelta(seconds=i)) + "\n" for i in range(n))
    print(f"Wrote {n} events per source (proxy, netflow, dns, firewall) to {directory}")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--sample":
        write_sample(sys.argv[2])
    else:
        main()
