#!/usr/bin/env python3
"""Render an offline, four-trust-domain Patroni/etcd deployment bundle.

No network calls, credentials, promotion, service starts or existing-file
overwrites. Three real independent VM/host members per domain are mandatory.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
from pathlib import Path

DOMAINS = ("gateway", "state", "witness", "effect")
NAME = re.compile(r"[a-z][a-z0-9_]{0,31}")
IDENT = re.compile(r"[a-z][a-z0-9_]{0,62}")


def require(ok, code):
    if not ok:
        raise ValueError(code)


def private_ipv4(value):
    require(type(value) is str, "private_ipv4_required")
    address = ipaddress.IPv4Address(value)
    require(any(address in ipaddress.IPv4Network(n) for n in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    )), "private_ipv4_required")
    return str(address)


def unique_object(pairs):
    result = {}
    for name, value in pairs:
        require(name not in result, "duplicate_inventory_key")
        result[name] = value
    return result


def validate_inventory(raw):
    require(type(raw) is dict and set(raw) == set(DOMAINS), "four_domains_required")
    all_ips, all_hosts = set(), set()
    for domain, config in raw.items():
        require(type(config) is dict and set(config) == {"members", "clients", "admins", "pg_bin"},
                "inventory_domain_fields")
        binary = config["pg_bin"]
        require(type(binary) is str and re.fullmatch(r"/[a-zA-Z0-9_./-]+", binary)
                and ".." not in Path(binary).parts, "absolute_postgres_bin_required")
        members = config["members"]
        require(type(members) is list and len(members) == 3, "three_members_required")
        zones = set()
        names = set()
        for member in members:
            require(type(member) is dict and set(member) == {"name", "address", "host_id", "failure_domain"},
                    "member_fields")
            name, host, zone = member["name"], member["host_id"], member["failure_domain"]
            require(all(type(v) is str and NAME.fullmatch(v) for v in (name, host, zone)),
                    "member_identity_invalid")
            ip = private_ipv4(member["address"])
            require(name not in names and host not in all_hosts and ip not in all_ips
                    and zone not in zones, "independent_members_required")
            names.add(name)
            zones.add(zone)
            all_hosts.add(host)
            all_ips.add(ip)
        clients = config["clients"]
        require(type(clients) is list and 1 <= len(clients) <= 64, "client_inventory_required")
        seen = set()
        for client in clients:
            require(type(client) is dict and set(client) == {"role", "database", "address"},
                    "client_fields")
            role, database = client["role"], client["database"]
            require(all(type(v) is str and IDENT.fullmatch(v) for v in (role, database))
                    and role not in ("postgres", "paca_replicator"), "client_identity_invalid")
            entry = (role, database, private_ipv4(client["address"]))
            require(entry not in seen, "duplicate_client_endpoint")
            seen.add(entry)
        if domain == "gateway":
            require(any(role == "paca_runtime" for role, _, _ in seen), "gateway_runtime_required")
        if domain == "effect":
            effect_databases = {db for role, db, _ in seen if role == "paca_effect_receiver"}
            require(len(effect_databases) == 1, "one_effect_runtime_database_required")
        admins = config["admins"]
        require(type(admins) is list and 1 <= len(admins) <= 8
                and len({private_ipv4(ip) for ip in admins}) == len(admins),
                "admin_endpoint_inventory_required")
    # No application runtime is also a database/DCS host.
    for config in raw.values():
        require(not any(private_ipv4(client["address"]) in all_ips for client in config["clients"]),
                "runtime_must_not_share_database_host")
    return raw


def configs(domain, config, member):
    name, address = member["name"], member["address"]
    base = f"/etc/paca-ha/{domain}"
    data = f"/var/lib/paca-ha/{domain}"
    peers = [m["address"] for m in config["members"]]
    initial = ",".join(f"{m['name']}=https://{m['address']}:2380" for m in config["members"])
    def tls(kind):
        return {"cert-file": f"{base}/{kind}.crt", "key-file": f"{base}/{kind}.key",
                "trusted-ca-file": f"{base}/{kind}-ca.crt", "client-cert-auth": True,
                "auto-tls": False}
    etcd = {
        "name": name, "data-dir": f"{data}/etcd",
        "listen-peer-urls": f"https://{address}:2380",
        "initial-advertise-peer-urls": f"https://{address}:2380",
        "listen-client-urls": f"https://{address}:2379",
        "advertise-client-urls": f"https://{address}:2379",
        "initial-cluster": initial, "initial-cluster-state": "new",
        "initial-cluster-token": f"paca-{domain}-v1",
        "client-transport-security": tls("etcd-client"),
        "peer-transport-security": {"cert-file": f"{base}/etcd-peer.crt",
                                    "key-file": f"{base}/etcd-peer.key",
                                    "trusted-ca-file": f"{base}/etcd-peer-ca.crt",
                                    "client-cert-auth": True, "auto-tls": False},
        "unsafe-no-fsync": False, "force-new-cluster": False,
        "auto-compaction-mode": "periodic", "auto-compaction-retention": "1h",
    }
    hba = ["local all postgres peer"]
    hba.extend(f"hostssl replication paca_replicator {ip}/32 scram-sha-256" for ip in peers)
    hba.extend(f"hostssl all postgres {ip}/32 scram-sha-256"
               for ip in sorted(set(peers + config["admins"])))
    hba.extend(f"hostssl {c['database']} {c['role']} {c['address']}/32 scram-sha-256"
               for c in config["clients"])
    hba.extend(["host all all 0.0.0.0/0 reject", "host all all ::0/0 reject"])
    db_auth = {"sslmode": "verify-full", "sslrootcert": f"{base}/pg-ca.crt", "gssencmode": "disable"}
    patroni = {
        "scope": domain, "namespace": "/paca/", "name": name,
        "etcd3": {"hosts": [f"{ip}:2379" for ip in peers], "protocol": "https",
                  "cacert": f"{base}/etcd-server-ca.crt", "cert": f"{base}/patroni-dcs.crt",
                  "key": f"{base}/patroni-dcs.key", "username": f"{domain}_patroni"},
        "restapi": {"listen": f"{address}:8008", "connect_address": f"{address}:8008",
                    "certfile": f"{base}/patroni-rest.crt", "keyfile": f"{base}/patroni-rest.key",
                    "cafile": f"{base}/patroni-rest-ca.crt", "verify_client": "required",
                    "allowlist": peers + config["admins"], "authentication": {"username": f"{domain}_admin"}},
        "ctl": {"cacert": f"{base}/patroni-rest-ca.crt", "certfile": f"{base}/patroni-rest-client.crt",
                "keyfile": f"{base}/patroni-rest-client.key"},
        "watchdog": {"mode": "required", "device": "/dev/watchdog", "safety_margin": -1},
        "bootstrap": {
            "dcs": {"ttl": 30, "loop_wait": 5, "retry_timeout": 5,
                    "maximum_lag_on_failover": 0, "check_timeline": True,
                    "synchronous_mode": True, "synchronous_mode_strict": True,
                    "synchronous_node_count": 1, "failsafe_mode": False,
                    "postgresql": {"use_pg_rewind": True,
                                   "parameters": {"fsync": "on", "full_page_writes": "on",
                                                  "synchronous_commit": "remote_apply",
                                                  "wal_log_hints": "on", "password_encryption": "scram-sha-256"}}},
            "initdb": [{"encoding": "UTF8"}, "data-checksums"], "pg_hba": hba,
        },
        "postgresql": {
            "listen": f"{address}:5432", "connect_address": f"{address}:5432",
            "data_dir": f"{data}/postgresql", "bin_dir": config["pg_bin"],
            "pgpass": f"{data}/pgpass", "pg_hba": hba,
            "authentication": {"superuser": {"username": "postgres", **db_auth},
                               "replication": {"username": "paca_replicator", **db_auth}},
            "parameters": {"ssl": "on", "ssl_cert_file": f"{base}/pg.crt",
                           "ssl_key_file": f"{base}/pg.key", "ssl_min_protocol_version": "TLSv1.2",
                           "unix_socket_directories": f"/run/paca-ha-{domain}"},
        },
    }
    return etcd, patroni


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    serialized = json.dumps(value, indent=2, sort_keys=True) + "\n" if not isinstance(value, str) else value
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.write(serialized)


def render(inventory, output):
    for domain, config in inventory.items():
        for member in config["members"]:
            target = output / domain / member["name"]
            etcd, patroni = configs(domain, config, member)
            write(target / "etcd.json", etcd)
            write(target / "patroni.json", patroni)
            # Secrets deliberately absent; the owner supplies the environment file.
            write(target / "etcd.service", f"""[Unit]
Description=PACA {domain} dedicated DCS member
After=network-online.target
Wants=network-online.target
[Service]
User=etcd
Group=etcd
ExecStart=/usr/bin/etcd --config-file=/etc/paca-ha/{domain}/etcd.json
Restart=on-failure
NoNewPrivileges=true
[Install]
WantedBy=multi-user.target
""")
            write(target / "patroni.service", f"""[Unit]
Description=PACA {domain} fenced PostgreSQL member
After=network-online.target etcd.service
Wants=network-online.target
[Service]
User=postgres
Group=postgres
RuntimeDirectory=paca-ha-{domain}
EnvironmentFile=/etc/paca-ha/{domain}/patroni.env
ExecStart=/usr/bin/patroni /etc/paca-ha/{domain}/patroni.json
Restart=on-failure
NoNewPrivileges=true
[Install]
WantedBy=multi-user.target
""")
        write(output / domain / "authority-input.json", {
            "etcd_urls": [f"https://{m['address']}:2379" for m in config["members"]],
            "prefix": f"/paca/{domain}", "members": {
                m["name"]: {"address": m["address"], "port": 5432} for m in config["members"]
            },
        })


def bind_runtime(inventory, identities, output):
    require(type(identities) is dict and set(identities) == set(DOMAINS),
            "all_observed_cluster_identities_required")
    pg_ids, etcd_ids = set(), set()
    for domain, row in identities.items():
        require(type(row) is dict and set(row) == {"system_id", "etcd_cluster_id", "timeline"},
                "observed_identity_fields")
        pg, etcd, timeline = row["system_id"], row["etcd_cluster_id"], row["timeline"]
        require(all(type(v) is str and re.fullmatch(r"[1-9][0-9]{0,19}", v)
                    for v in (pg, etcd)) and pg not in pg_ids and etcd not in etcd_ids
                and type(timeline) is str and re.fullmatch(r"[0-9A-F]{8}", timeline)
                and timeline != "00000000", "distinct_observed_cluster_ids_required")
        pg_ids.add(pg)
        etcd_ids.add(etcd)
        base = f"/run/paca-ha-{domain}"
        config = inventory[domain]
        write(output / domain / "authority.json", {
            "etcd_cluster_id": etcd,
            "etcd_urls": [f"https://{m['address']}:2379" for m in config["members"]],
            "prefix": f"/paca/{domain}", "ca_file": f"{base}/etcd-ca.crt",
            "username": f"{domain}_reader", "password_file": f"{base}/etcd-password",
            "client_cert_file": f"{base}/etcd-client.crt", "client_key_file": f"{base}/etcd-client.key",
            "members": {m["name"]: {"address": m["address"], "port": 5432}
                        for m in config["members"]},
        })
        write(output / domain / "observed-identity.json", row)
    # Record all nodes independently; never put admin/promotion credentials here.
    write(output / "observed-clusters.json", identities)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--observed-identities", type=Path,
                        help="render runtime authority after independent cluster bootstrap")
    args = parser.parse_args()
    if args.inventory.stat().st_size > 131072:
        raise SystemExit("inventory_too_large")
    try:
        inventory = validate_inventory(json.loads(args.inventory.read_text(), object_pairs_hook=unique_object))
        args.output.mkdir(mode=0o700)  # must be a new directory
        if args.observed_identities:
            require(args.observed_identities.stat().st_size <= 16384, "observed_identities_too_large")
            bind_runtime(inventory, json.loads(args.observed_identities.read_text(),
                                             object_pairs_hook=unique_object), args.output)
        else:
            render(inventory, args.output)
    except (OSError, ValueError, TypeError, KeyError) as exc:
        raise SystemExit("multi_host_render_refused") from exc
    print("PACA_MULTI_HOST_CONFIG_RENDERED_ONLY")


if __name__ == "__main__":
    main()
