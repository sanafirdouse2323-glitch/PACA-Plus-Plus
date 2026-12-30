"""Deferred source-level coverage; real fencing requires independent hosts."""
import copy
import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("render_multi_host_ha", ROOT / "scripts/render_multi_host_ha.py")
renderer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(renderer)


def inventory():
    return json.loads((ROOT / "production_service/ops/ha/inventory.example.json").read_text())


def test_four_domains_have_strict_fencing_and_separate_members():
    raw = renderer.validate_inventory(inventory())
    for domain, config in raw.items():
        for member in config["members"]:
            etcd, patroni = renderer.configs(domain, config, member)
            assert not etcd["force-new-cluster"]
            assert not etcd["unsafe-no-fsync"]
            assert etcd["client-transport-security"]["client-cert-auth"]
            dcs = patroni["bootstrap"]["dcs"]
            assert dcs["synchronous_mode_strict"] and dcs["check_timeline"]
            assert not dcs["failsafe_mode"]
            assert dcs["postgresql"]["parameters"]["synchronous_commit"] == "remote_apply"
            assert patroni["watchdog"]["mode"] == "required"


def test_co_location_and_duplicate_failure_domain_are_refused():
    raw = inventory()
    colocated = copy.deepcopy(raw)
    colocated["effect"]["members"][0]["host_id"] = raw["state"]["members"][0]["host_id"]
    with pytest.raises(ValueError, match="independent_members"):
        renderer.validate_inventory(colocated)
    raw["gateway"]["members"][1]["failure_domain"] = raw["gateway"]["members"][0]["failure_domain"]
    with pytest.raises(ValueError, match="independent_members"):
        renderer.validate_inventory(raw)


def test_runtime_authority_refuses_reused_observed_cluster_identity(tmp_path):
    raw = renderer.validate_inventory(inventory())
    identities = {domain: {"system_id": str(i + 1), "etcd_cluster_id": str(i + 100),
                           "timeline": "00000001"} for i, domain in enumerate(renderer.DOMAINS)}
    identities["effect"]["system_id"] = identities["gateway"]["system_id"]
    with pytest.raises(ValueError, match="distinct_observed_cluster_ids"):
        renderer.bind_runtime(raw, identities, tmp_path)


def test_effect_domain_accepts_one_customer_database_but_not_two():
    raw = inventory()
    for client in raw["effect"]["clients"]:
        if client["role"] == "paca_effect_receiver":
            client["database"] = "reviewed_customer_db"
    assert renderer.validate_inventory(raw) == raw
    receiver = next(c for c in raw["effect"]["clients"] if c["role"] == "paca_effect_receiver")
    raw["effect"]["clients"].append({**receiver, "database": "other_customer_db"})
    with pytest.raises(ValueError, match="one_effect_runtime_database_required"):
        renderer.validate_inventory(raw)
