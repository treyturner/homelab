"""Use the real gateway playbook with disposable public inputs."""

import os
import subprocess
from pathlib import Path

import yaml


def test_gateway(tmp_path):
    inventory = yaml.safe_load(Path("examples/events/gateway.yml").read_text())
    host = inventory["gateways"]["hosts"]["hub.example.invalid"]
    stage = tmp_path / "gateway-stage"
    key = tmp_path / "synthetic"
    key.write_text("not-a-real-private-key")
    host.update(gateway_stage=str(stage), gateway_key_file=str(key))
    path = tmp_path / "hosts.yml"

    def apply():
        path.write_text(yaml.safe_dump(inventory))
        result = subprocess.run(  # noqa: S603
            ["ansible-playbook", "-i", str(path), "ansible/gateway.yml"],  # noqa: S607
            text=True,
            capture_output=True,
            env={**os.environ, "ANSIBLE_NOCOLOR": "1"},
        )
        assert key.read_text() not in result.stdout + result.stderr
        return result

    result = apply()
    assert result.returncode == 0, result.stdout
    assert "changed=0" in apply().stdout
    wg = stage / "etc/wireguard/wg-events.conf"
    assert wg.stat().st_mode & 0o777 == 0o600
    assert wg.read_text().count("AllowedIPs = ") == 4
    rules = stage / "etc/wireguard/events.nft"
    policy = rules.read_bytes()
    assert b"policy drop;" in policy
    g = host["events_gateway"]
    g["peers"]["ci"]["key"] = g["peers"]["owner"]["key"]
    assert apply().returncode != 0
    assert rules.read_bytes() == policy
