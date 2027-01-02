"""Exercise the gateway entry point with an inert target-side wg stub."""

import base64
import os
import runpy
import subprocess
from pathlib import Path

import yaml


def test_gateway(tmp_path):
    inventory = yaml.safe_load(Path("examples/events/gateway.yml").read_text())
    host = inventory["gateways"]["hosts"]["hub.example.invalid"]
    stage = tmp_path / "gateway-stage"
    host["gateway_stage"] = str(stage)
    gateway = host["events_gateway"]
    path = tmp_path / "hosts.yml"
    directory = stage / "etc/wireguard"
    key = directory / "wg-events.key"
    config = directory / "wg-events.conf"
    marker = "synthetic-target-only"
    pin = base64.b64encode(bytes([9]) * 32).decode()
    wrong = base64.b64encode(bytes([8]) * 32).decode()
    stub = tmp_path / "wg"
    stub.write_text(
        f"""#!/bin/sh
case "$1" in
    genkey) echo {marker};;
    pubkey) read -r value; test "$value" = {marker} && echo {pin} || echo {wrong};;
    *) exit 1;;
esac
"""
    )
    stub.chmod(0o700)
    env = {**os.environ, "ANSIBLE_NOCOLOR": "1", "PATH": f"{tmp_path}:{os.environ['PATH']}"}

    def run(command, *, success=True):
        result = subprocess.run(command, text=True, capture_output=True, env=env)  # noqa: S603
        assert marker not in result.stdout + result.stderr
        assert (result.returncode == 0) == success, result.stdout + result.stderr
        return result.stdout

    def apply(action=None, *, success=True):
        path.write_text(yaml.safe_dump(inventory))
        args = ["ansible-playbook", "-i", str(path), "ansible/gateway.yml"]
        if action:
            args.extend(["-e", f"gateway_identity_action={action}"])
        return run(args, success=success)

    apply(success=False)
    assert not key.exists()
    assert pin in apply("initialize")
    assert key.read_text().strip() == marker
    assert key.stat().st_mode & 0o777 == 0o600
    assert not config.exists()
    original = key.stat().st_ino
    gateway["server_public_key"] = pin
    apply()
    assert "changed=0" in apply()
    assert key.stat().st_ino == original
    assert config.stat().st_mode & 0o777 == 0o600
    contents = config.read_text()
    assert contents.count("AllowedIPs = ") == 4
    assert "PrivateKey" not in contents and marker not in contents
    assert "PostUp = wg set %i private-key /etc/wireguard/wg-events.key" in contents
    unit = (stage / "etc/systemd/system/wg-quick@wg-events.service.d/policy.conf").read_text()
    assert "ExecReload=\n" in unit
    assert f"ExecStartPre=/usr/local/sbin/events-identity verify {pin}" in unit
    helper = str(stage / "usr/local/sbin/events-identity")

    def identity(action, expected=pin, *, success=False):
        return run([helper, action, expected, str(directory)], success=success)

    identity("verify", wrong)
    identity("verify", success=True)
    recovery = directory / "wg-events.restore"
    recovery.write_text(marker + "\n")
    recovery.chmod(0o600)
    identity("restore")
    assert key.stat().st_ino == original
    key.unlink()
    identity("verify")
    identity("initialize", "unassigned")
    identity("restore", wrong)
    assert recovery.exists() and not key.exists()
    recovery.chmod(0o644)
    identity("restore")
    recovery.chmod(0o600)
    assert pin in apply("restore")
    assert key.read_text().strip() == marker and not recovery.exists()
    assert "changed=0" in apply()
    gateway["server_public_key"] = wrong
    apply(success=False)
    assert config.read_text() == contents
    gateway["server_public_key"] = gateway["peers"]["owner"]["key"]
    apply(success=False)
    gateway["server_public_key"] = pin
    peers = gateway["peers"]
    desktop = peers["owner"]
    laptop = {"ip": "10.61.0.6", "key": wrong}
    peers["owner-laptop"] = laptop
    # Mixed legacy/named owners are ambiguous. Unknown roles must not gain access.
    apply(success=False)
    peers["owner-desktop"] = peers.pop("owner")
    peers["owner-"] = peers.pop("owner-laptop")
    apply(success=False)
    del peers["owner-"]
    peers["owner-laptop"] = dict(laptop, key=desktop["key"])
    apply(success=False)
    peers["owner-laptop"] = dict(laptop, ip=peers["relay"]["ip"])
    apply(success=False)
    assert config.read_text() == contents
    peers["owner-laptop"] = laptop
    apply()
    assert "changed=0" in apply()
    assert config.read_text().count("AllowedIPs = ") == 5
    rules = directory / "events.nft"
    admins = "{ 10.61.0.2, 10.61.0.6, 10.61.0.3 }"
    assert rules.read_text().count(admins) == 3
    del peers["owner-desktop"]
    apply()
    assert desktop["key"] not in config.read_text()
    assert "10.61.0.2" not in rules.read_text()
    assert laptop["key"] in config.read_text()
    assert key.read_text().strip() == marker
    contents = config.read_text()
    service = {"host": gateway["web"], "port": 22}
    site = {"ip": "10.61.0.7", "ui_ports": [3000, 8080], "services": [service]}
    gateway["site"] = site
    apply()
    assert "changed=0" in apply()
    assert "AllowedIPs = 10.61.0.5/32, 10.61.0.7/32" in config.read_text()
    assert "ip saddr 10.61.0.7 ip daddr 10.60.0.3 tcp dport 22" in rules.read_text()
    assert (
        "ip saddr 10.60.0.3 ip daddr 10.61.0.7 tcp sport 22 ct state established"
        in rules.read_text()
    )
    del gateway["site"]
    apply()
    assert config.read_text() == contents and site["ip"] not in rules.read_text()
    peers["ci"]["key"] = laptop["key"]
    apply(success=False)
    assert config.read_text() == contents


def test_site_grants():
    gateway_valid = runpy.run_path("ansible/roles/events_gateway/filter_plugins/gateway.py")[
        "gateway_valid"
    ]

    gateway = yaml.safe_load(Path("examples/events/gateway.yml").read_text())["gateways"]["hosts"][
        "hub.example.invalid"
    ]["events_gateway"]
    service = {"host": "10.60.0.12", "port": 443}
    site = {"ip": "10.61.0.7", "ui_ports": [], "services": [service]}
    assert gateway_valid(dict(gateway, site=site))
    for change in [
        {"ip": gateway["peers"]["relay"]["ip"]},
        {"ip": gateway["web"]},
        {"ui_ports": [22]},
        {"ui_ports": [1514]},
        {"services": []},
        {"services": [service, service]},
        {"services": [dict(service, host=gateway["vpc"])]},
        {"services": [dict(service, host=gateway["peers"]["ci"]["ip"])]},
        {"services": [dict(service, host="192.0.2.3")]},
        {"services": [dict(service, port=True)]},
        {"services": [dict(service, port=65536)]},
        {"services": [dict(service, protocol="udp")]},
    ]:
        assert not gateway_valid(dict(gateway, site={**site, **change}))
