"""Exercise the real activation files in scratch space with simulated ownership."""

import hashlib
import json
import os
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace

import ansible.module_utils
import pytest
import yaml

ansible.module_utils.__path__.append(
    str(Path("ansible/roles/forgejo_runner/module_utils").resolve())
)
from ansible.module_utils import runner_activation as pilot  # noqa: E402

POOLS = yaml.safe_load(Path("examples/pools.yml").read_text())["forgejo_runner_pools"]
REG = {
    "origin": "https://forge.example.invalid",
    "scope": "repo/example/sample",
    "owner_id": 10,
    "repo_id": 20,
    "runner_id": 30,
    "uuid": "12345678-abcd-1234-abcd-123456789abc",
    "generation": 1,
}
BINDING = {
    "key": "alpha",
    "uid": 2200,
    "label": "ci-sample",
    "registration": REG,
    "image": "example.invalid/job@sha256:" + "a" * 64,
}


@pytest.mark.parametrize(
    "change",
    [
        {"uid": 2201},
        {"key": "shared", "uid": 2202},
        {"key": "alpha-build", "uid": 2203},
        {"label": "fixture-alpha"},
        {"registration": REG | {"scope": "org/example", "repo_id": None}},
        {"registration": REG | {"generation": 2}},
        {"capacity": 2},
    ],
)
def test_only_one_explicit_ordinary_allocation(change):
    with pytest.raises(ValueError):
        pilot.select(POOLS, BINDING | change)


def test_missing_completion_stops_before_activation(monkeypatch):
    monkeypatch.setattr(pilot, "inspect_base", lambda _: ({}, True, {}))
    monkeypatch.setattr(pilot, "approved", lambda path, _: path != pilot.DONE)
    with pytest.raises(ValueError, match="incomplete"):
        pilot.baseline(None, None)


@pytest.fixture
def guest(tmp_path, monkeypatch):
    for path in ("etc/systemd/user", "opt", "state"):
        (tmp_path / path).mkdir(parents=True)
    monkeypatch.setattr(pilot, "STATE", tmp_path / "state")
    monkeypatch.setattr(pilot, "USER_UNITS", tmp_path / "etc/systemd/user")
    monkeypatch.setattr(pilot, "CONFIG_ROOT", str(tmp_path / "etc/forgejo-runner"))
    monkeypatch.setattr(pilot, "RUNNER", str(tmp_path / "opt/forgejo-runner/13.3.0/forgejo-runner"))
    # Keep real modes, links and contents. Model chown only under the scratch root.
    owners = {}
    original = Path.stat

    def status(path, **kwargs):
        info = original(path, **kwargs)
        if not path.is_relative_to(tmp_path):
            return info
        values = list(info)
        values[4:6] = owners.get(info.st_ino, (0, 0))
        return os.stat_result(values)

    def chown(item, uid, gid):
        owners[os.stat(item).st_ino] = (uid, gid)

    monkeypatch.setattr(Path, "stat", status)
    monkeypatch.setattr(Path, "lstat", lambda p: status(p, follow_symlinks=False))
    monkeypatch.setattr(os, "chown", chown)
    monkeypatch.setattr(os, "fchown", chown)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(os, "cpu_count", lambda: 12)
    monkeypatch.setattr(os, "sysconf", {"SC_PAGE_SIZE": 4096, "SC_PHYS_PAGES": 2**21}.__getitem__)
    monkeypatch.setattr(pilot, "guest_lock", nullcontext)
    monkeypatch.setattr(pilot, "baseline", lambda m, _: pilot.select(POOLS, m.params["binding"]))
    events = []
    monkeypatch.setattr(
        pilot, "pilot_ready", lambda _, p, active: events.append((p["uid"], active))
    )
    monkeypatch.setattr(
        pilot, "start_pilot", lambda _, p, fresh: events.append(("start", p["uid"]))
    )
    payload = tmp_path / "payload"
    payload.write_bytes(b"fixture")
    digest = hashlib.sha256(payload.read_bytes()).hexdigest()
    return SimpleNamespace(
        events=events,
        payload=payload,
        params=dict(
            pools=POOLS,
            binding=BINDING,
            machine_sha256="fixture",
            manifest=f'[runner]\nsha256="{digest}"',
            token="x" * 40,
            payload=str(payload),
        ),
        private=Path(pilot.CONFIG_ROOT) / "alpha",
    )


def test_readiness_install_repeat(guest):
    probe = SimpleNamespace(params=guest.params | {"token": None, "payload": None})
    assert not pilot.activate(probe, None)
    assert not guest.private.exists()
    assert pilot.activate(guest, None)
    secret = guest.private / "token"
    assert secret.stat().st_gid == 2200
    config = json.loads((guest.private / "config.json").read_bytes())
    assert config["runner"]["capacity"] == 1
    assert config["container"]["docker_host"] == "-"
    assert list(config["server"]["connections"]) == ["alpha"]
    assert guest.params["token"].encode() not in (pilot.STATE / "activation").read_bytes()
    before = secret.stat()
    assert not pilot.activate(probe, None)
    assert not pilot.activate(guest, None)
    assert before == secret.stat()
    assert guest.events == [
        (2200, False),
        (2200, False),
        ("start", 2200),
        (2200, True),
        (2200, True),
    ]


def test_corrupt_transfer_fails_before_staging(guest):
    guest.payload.write_bytes(b"other")
    with pytest.raises(ValueError, match="digest"):
        pilot.activate(guest, None)
    assert not Path(pilot.CONFIG_ROOT).exists()
    assert not Path(pilot.RUNNER).parent.exists()


@pytest.mark.parametrize(
    "drift",
    [
        lambda g: (g.private / "config.json").write_bytes(b"{}"),
        lambda g: (g.private / "token").chmod(0o644),
        lambda g: (g.private / "legacy").touch(),
        lambda g: (g.private / "alias").hardlink_to(g.private / "token"),
        lambda g: (pilot.STATE / "activation").unlink(),
        lambda g: Path(pilot.RUNNER).write_bytes(b"other"),
        lambda g: next(pilot.USER_UNITS.iterdir()).unlink(),
        lambda g: g.params.update(token="y" * 40),
        lambda g: g.params.update(binding=BINDING | {"registration": REG | {"repo_id": 21}}),
    ],
)
def test_no_repair_or_rebinding(guest, drift):
    assert pilot.activate(guest, None)
    drift(guest)
    with pytest.raises((ValueError, OSError)):
        pilot.activate(guest, None)
    assert guest.events == [(2200, False), ("start", 2200)]
