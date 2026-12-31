"""Static staged-role tests. No host access or credentials."""

import copy
import hashlib
import json
import os
import subprocess
import tomllib
from pathlib import Path

import pytest
import yaml
from runner_contract import (
    candidate,
    check_packages,
    check_ranges,
    check_transaction,
    package_set,
    validate,
)

POOLS = yaml.safe_load(Path("examples/pools.yml").read_text())["forgejo_runner_pools"]
LOCK = Path("docs/candidates.toml").read_text()
IMAGE = "registry.example.invalid/ci@sha256:" + "a" * 64


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("uid", 2201),
        ("uid", True),
        ("subid_start", 300001),
        ("subid_start", 2**32),
        ("home", "/unmanaged"),
        ("key", "../../bad"),
        ("scope", "global"),
        ("mode", "host"),
        ("label", "fixture-beta"),
        ("label", "ubuntu-latest"),
        ("capacity", 8),
        ("token", "synthetic"),
        ("privileged", True),
        ("purpose", "general"),
        ("socket", "tcp://localhost"),
        ("memory_mib", 10000),
        ("tasks", 0),
        ("cpu_percent", 1100),
        ("options", "--network=host"),
    ],
)
def test_reject_unsafe_contract(field, value):
    pools = copy.deepcopy(POOLS)
    pools[0][field] = value
    with pytest.raises(ValueError):
        validate(pools, 12, 7416)


def test_require_limits():
    validate(POOLS, 12, 7416)
    pools = copy.deepcopy(POOLS)
    del pools[0]["tasks"]
    with pytest.raises(ValueError):
        validate(pools, 12, 7416)


def test_ranges():
    for lines in [
        "other:299999:2",
        "123:365535:1",
        "ci-alpha:300000:65536",
        "other:2000:1000",
        "other:300002:5",
        "ci-alpha:1:10",
    ]:
        with pytest.raises(ValueError):
            check_ranges(lines, set(), POOLS, False)
    with pytest.raises(ValueError):
        check_ranges("", {300000}, POOLS, False)
    check_ranges("other:100000:65536\n2200:300000:65536", set(), POOLS, True)
    with pytest.raises(ValueError):
        check_ranges("2200:300000:65536\nci-alpha:300000:65536", set(), POOLS, True)


def test_provenance():
    pins = package_set(LOCK)["packages"]
    for key in ["stable", "resolute", "download.docker.com", "5:29.10.2", "docker-ce-cli"]:
        with pytest.raises(ValueError):
            package_set(LOCK.replace(key, "other"))
    for name in ("docker.io", "rootlesskit", "runc", "containerd", "docker-ce"):
        with pytest.raises(ValueError):
            check_packages({name: "unknown"}, pins, False)
    versions = {k: v["version"] for k, v in pins.items() if not v.get("optional")}
    check_packages(versions, pins, True)
    for transaction in [
        "Remv app",
        "Purg other",
        "Inst app [1] (2 Ubuntu)",
        "Inst docker-ce (wrong Ubuntu)",
        "Inst rootlesskit (1 Ubuntu)",
    ]:
        with pytest.raises(ValueError):
            check_transaction(transaction, versions)


def test_partial_install_is_not_completion():
    pins = package_set(LOCK)["packages"]
    with pytest.raises(ValueError):
        check_packages({}, pins, True, complete=True)
    with pytest.raises(ValueError):
        check_ranges("", set(), POOLS, True, complete=True)
    good = "Inst docker-ce (1 Docker CE:resolute [amd64])"
    versions = {"docker-ce": "1"}
    check_transaction(good + "\nInst uidmap (1 Ubuntu:26.04/resolute [amd64])", versions)
    check_transaction("", versions, {"docker-ce"})
    for bad in ["", good + "\nInst uidmap (1 Unknown [amd64])", good + "\n" + good]:
        with pytest.raises(ValueError):
            check_transaction(bad, versions)


def test_offline_profiles():
    for pool in POOLS:
        config = candidate(pool, IMAGE)
        assert config["server"]["connections"] == {}
        assert not config["cache"]["enabled"]
        opts = config["container"]
        assert not opts["valid_volumes"] and not opts["privileged"]
        expected = f"unix:///run/user/{pool['uid']}/docker.sock"
        assert opts["docker_host"] == (expected if pool["purpose"] == "docker" else "-")


def test_pinned_parser(tmp_path):
    """Runner validate targets workflows. Exercise the daemon's no-server exit instead."""
    binary = os.environ.get("QUALIFY_RUNNER")
    if not binary:
        pytest.skip("separate signed-binary qualification")
    path = Path(binary).resolve()
    assert hashlib.sha256(path.read_bytes()).hexdigest() == tomllib.loads(LOCK)["runner"]["sha256"]
    for pool in POOLS:
        config = tmp_path / "config.yml"
        config.write_text(json.dumps(candidate(pool, IMAGE)))
        result = subprocess.run(  # noqa: S603
            [str(path), "--config", str(config), "daemon"],
            cwd=tmp_path,
            timeout=5,
            env={"HOME": str(tmp_path), "DOCKER_HOST": "unix://" + str(tmp_path / "missing")},
            capture_output=True,
            text=True,
        )
        assert result.returncode != 0
        assert "0 server connections configured" in result.stderr + result.stdout
