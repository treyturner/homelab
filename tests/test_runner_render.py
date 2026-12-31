"""Offline tests for the scoped daemon config and user unit."""

import hashlib
import json
import os
import subprocess
import tomllib
from pathlib import Path

import pytest
import yaml
from runner_render import render

POOLS = yaml.safe_load(Path("examples/pools.yml").read_text())["forgejo_runner_pools"]
IMAGE = "registry.example.invalid/ci@sha256:" + "a" * 64
ORIGIN = "https://forgejo.example.invalid/"
UUID = "c9e50be9-a7c3-4aee-ba35-624c4ff8c519"


@pytest.mark.parametrize("pool", POOLS, ids=[pool["key"] for pool in POOLS])
def test_scoped_render(pool):
    config, unit = render(pool, IMAGE, ORIGIN, UUID)
    key = pool["key"]
    uid = pool["uid"]
    directory = f"/etc/forgejo-runner/{key}"
    socket_url = f"unix:///run/user/{uid}/docker.sock"
    assert (config, unit) == render(pool, IMAGE, ORIGIN.rstrip("/"), UUID)
    data = json.loads(config)
    assert data["server"] == {
        "connections": {
            key: {
                "url": ORIGIN,
                "uuid": UUID,
                "token_url": "file:$CREDENTIALS_DIRECTORY/token",
                "labels": [f"{pool['label']}:docker://{IMAGE}"],
            },
        },
    }
    assert data["runner"] == {
        "capacity": 1,
        "env_file": "",
        "file": f"{directory}/legacy-registration-disabled",
        "insecure": False,
        "shutdown_timeout": "30s",
    }
    assert data["cache"] == {"enabled": False}
    assert data["container"] == {
        "docker_host": socket_url if pool["purpose"] == "docker" else "-",
        "network": "",
        "options": "",
        "privileged": False,
        "valid_volumes": [],
    }
    settings = unit.decode().splitlines()
    assert f"ConditionUser={uid}" in settings
    assert "After=docker.service" in settings
    assert "BindsTo=docker.service" in settings
    assert "WantedBy=default.target docker.service" in settings
    assert f"WorkingDirectory=/var/lib/ci-{key}" in settings
    assert "Environment=PATH=/usr/bin:/bin" in settings
    assert "UnsetEnvironment=GPG_AGENT_INFO SSH_AUTH_SOCK" in settings
    assert f"Environment=DOCKER_HOST={socket_url}" in settings
    assert f"LoadCredential=token:{directory}/token" in settings
    assert f"ExecStartPre=/usr/bin/test -S /run/user/{uid}/docker.sock" in settings
    assert f"/usr/bin/docker --host {socket_url} info" in unit.decode()
    assert "grep -Fx name=rootless" in unit.decode()
    assert (
        "ExecStart=/opt/forgejo-runner/13.3.0/forgejo-runner "
        f"--config {directory}/config.json daemon" in settings
    )
    assert {"StartLimitIntervalSec=120s", "StartLimitBurst=3", "TimeoutStartSec=20s"} <= set(
        settings
    )


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("key", "foo/../bar"),
        ("uid", "2200"),
        ("label", "fixture-alpha:host"),
        ("scope", "global"),
        ("purpose", "general"),
        ("options", "--privileged"),
    ],
)
def test_reject_unsafe_pool(key, value):
    with pytest.raises(ValueError):
        render(POOLS[0] | {key: value}, IMAGE, ORIGIN, UUID)


@pytest.mark.parametrize(
    "origin",
    [
        "http://forgejo.example.invalid/",
        "https://foo@forgejo.example.invalid/",
        "https://forgejo.example.invalid/subpath",
        "https://forgejo.example.invalid/?",
        "https://forgejo.example.invalid/#",
        "https://forgejo.example.invalid:0/",
        "https://forgejo.example.invalid:65536/",
        "https://forgejo.example.invalid./",
        "https://forgejo.example.invalid/\n",
        "https://bad..example.invalid/",
        "https://[invalid]/",
        "https://127.1/",
    ],
)
def test_reject_unclean_origins(origin):
    with pytest.raises(ValueError, match="HTTPS origin"):
        render(POOLS[0], IMAGE, origin, UUID)


@pytest.mark.parametrize("origin", ["https://127.0.0.1:8443/", "https://[::1]:8443/"])
def test_origin_with_local_address_and_port(origin):
    config, _ = render(POOLS[0], IMAGE, origin, UUID)
    assert json.loads(config)["server"]["connections"]["alpha"]["url"] == origin


@pytest.mark.parametrize(
    "image",
    [
        "registry.example.invalid/ci:latest",
        IMAGE.replace("/ci", "/ci:latest"),
        IMAGE.replace("/ci", "/../ci"),
        IMAGE.replace("/ci", "//ci"),
        IMAGE + "?platform=linux/amd64",
        IMAGE.upper(),
        None,
    ],
)
def test_reject_unpinned_or_unsafe_images(image):
    with pytest.raises(ValueError, match="image"):
        render(POOLS[0], image, ORIGIN, UUID)


@pytest.mark.parametrize(
    "uuid",
    [
        UUID.upper(),
        UUID.replace("-", ""),
        UUID.replace("c", "%"),
        "00000000-0000-0000-0000-000000000000",
        None,
    ],
)
def test_reject_invalid_registration_uuid(uuid):
    with pytest.raises(ValueError, match="UUID"):
        render(POOLS[0], IMAGE, ORIGIN, uuid)


def test_pinned_parser_reads_token_file(tmp_path):
    """Exercise credential loading and the explicit Unix endpoint without real services."""
    binary = os.environ.get("QUALIFY_RUNNER")
    if not binary:
        pytest.skip("separate signed-binary qualification")
    path = Path(binary).resolve()
    manifest = tomllib.loads(Path("docs/candidates.toml").read_text())
    assert hashlib.sha256(path.read_bytes()).hexdigest() == manifest["runner"]["sha256"]

    config = tmp_path / "config.json"
    creds = tmp_path / "synthetic-credentials"
    creds.mkdir(mode=0o700)
    endpoint = "unix://" + str(tmp_path / "missing")
    env = {
        "HOME": str(tmp_path),
        "DOCKER_HOST": endpoint,
        "CREDENTIALS_DIRECTORY": str(creds),
    }
    args = [str(path), "--config", str(config), "daemon"]
    rendered, _ = render(POOLS[0], IMAGE, "https://127.0.0.1:9", UUID)
    config.write_bytes(rendered)
    (tmp_path / ".runner").write_text("invalid legacy config\n")

    def daemon_error():
        result = subprocess.run(  # noqa: S603
            args, cwd=tmp_path, timeout=5, env=env, capture_output=True, text=True
        )
        assert result.returncode != 0
        return result.stdout + result.stderr

    assert f"{creds}/token" in daemon_error()
    (creds / "token").write_text("a" * 40)
    error = daemon_error()
    assert "cannot ping the docker daemon" in error
    assert endpoint in error
