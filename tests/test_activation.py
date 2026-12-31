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
from ansible.module_utils import runner_render  # noqa: E402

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
        {"registration": REG | {"scope": "org/example"}},
        {"docker_access": True},
        {"docker_access": 0},
        {"registration": REG | {"generation": 2}},
        {"capacity": 2},
    ],
)
def test_invalid_allocation(change):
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
    monkeypatch.setattr(runner_render, "CONFIG_ROOT", str(tmp_path / "etc/forgejo-runner"))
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
        pilot, "pilot_ready", lambda _, p, active, *, secondary: events.append((p["uid"], active))
    )
    monkeypatch.setattr(
        pilot, "start_pilot", lambda _, p, *, secondary: events.append(("start", p["uid"]))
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
        private=Path(runner_render.CONFIG_ROOT) / "alpha",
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
    assert not Path(runner_render.CONFIG_ROOT).exists()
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


ORDINARY = BINDING | {
    "key": "beta",
    "uid": 2201,
    "label": "ci-other",
    "registration": REG
    | {
        "owner_id": 11,
        "repo_id": None,
        "scope": "org/other",
        "runner_id": 31,
        "uuid": "22345678-abcd-1234-abcd-123456789abc",
    },
}
BUILD = BINDING | {
    "key": "alpha-build",
    "uid": 2203,
    "label": "ci-build",
    "docker_access": True,
    "registration": REG | {"runner_id": 32, "uuid": "32345678-abcd-1234-abcd-123456789abc"},
}


ORG_BUILD = BUILD | {
    "registration": BUILD["registration"] | {"scope": "org/example", "repo_id": None}
}


GLOBAL = {"scope": "global", "owner_id": 0, "repo_id": 0}
SHARED = ORDINARY | {
    "key": "shared",
    "uid": 2202,
    "registration": ORDINARY["registration"] | GLOBAL,
}
GLOBAL_BUILD = BUILD | {"registration": BUILD["registration"] | GLOBAL}


@pytest.mark.parametrize(
    ("ordinary", "build"),
    [(ORDINARY, BUILD), (ORDINARY, ORG_BUILD), (SHARED, GLOBAL_BUILD)],
    ids=["repository", "organization", "global"],
)
def test_add_two_then_repeat_without_touching_original(guest, monkeypatch, ordinary, build):
    assert pilot.activate(guest, None)
    original = [
        guest.private / "token",
        guest.private / "config.json",
        pilot.STATE / "activation",
        pilot.USER_UNITS / "forgejo-runner-alpha.service",
        Path(pilot.RUNNER),
    ]
    before = [(p.stat().st_ino, p.read_bytes()) for p in original]
    read = Path.read_bytes

    def no_peer_secret(path):
        assert path != original[0]
        return read(path)

    monkeypatch.setattr(Path, "read_bytes", no_peer_secret)
    rows = [BINDING]
    for row, token, socket in (
        (ordinary, "b", "-"),
        (build, "c", "unix:///run/user/2203/docker.sock"),
    ):
        key = row["key"]
        rows.append(row)
        guest.params.update(binding={"target": key, "bindings": rows}, token=token * 40)
        assert not pilot.activate(
            SimpleNamespace(params=guest.params | {"token": None, "payload": None}), None
        )
        assert pilot.activate(guest, None)
        assert not pilot.activate(guest, None)
        private = guest.private.parent.with_name("forgejo-runner-" + key)
        assert private.stat().st_gid == row["uid"]
        assert private.stat().st_mode & 0o777 == 0o750
        assert (private / "token").stat().st_gid == row["uid"]
        assert (private / "token").read_text() == token * 40
        config = json.loads((private / "config.json").read_bytes())
        assert config["container"]["docker_host"] == socket
        assert not config["container"]["privileged"]
        assert list(config["server"]["connections"]) == [key]
        unit = (pilot.USER_UNITS / f"forgejo-runner-{key}.service").read_text()
        assert f"LoadCredential=token:{private}/token" in unit
        assert f"--config {private}/config.json daemon" in unit
    assert before == [(p.stat().st_ino, read(p)) for p in original]
    assert [event for event in guest.events if event[0] == "start"] == [
        ("start", 2200),
        ("start", ordinary["uid"]),
        ("start", 2203),
    ]
    monkeypatch.setattr(Path, "read_bytes", read)
    guest.params.update(binding={"target": "alpha", "bindings": rows}, token="x" * 40)
    assert not pilot.activate(guest, None)
    guest.params.update(binding=BINDING)
    with pytest.raises(ValueError, match="conflicting"):
        pilot.activate(guest, None)


@pytest.mark.parametrize(
    "change",
    [
        {"label": BINDING["label"]},
        {"uid": 2200},
        {"docker_access": 1},
        {"registration": BUILD["registration"] | {"scope": "org/example"}},
        {"registration": BUILD["registration"] | {"repo_id": None}},
        {"registration": BUILD["registration"] | {"uuid": REG["uuid"]}},
        {"registration": BUILD["registration"] | {"runner_id": REG["runner_id"]}},
    ],
)
def test_no_ambiguous_socket_binding(guest, change):
    with pytest.raises(ValueError):
        pilot.select(POOLS, {"target": "alpha-build", "bindings": [BINDING, BUILD | change]})


@pytest.mark.parametrize(
    "fields",
    [
        {"owner_id": 10},
        {"repo_id": 20},
        {"repo_id": None},
        {"owner_id": False},
        {"repo_id": False},
        {"runner_id": 0},
        {"generation": 0},
    ],
)
def test_global_requires_instance_registration(fields):
    registration = GLOBAL_BUILD["registration"] | fields
    with pytest.raises(ValueError):
        pilot.select(POOLS, GLOBAL_BUILD | {"registration": registration})


@pytest.mark.parametrize(
    "binding",
    [
        SHARED | {"docker_access": True},
        GLOBAL_BUILD | {"docker_access": False},
        BINDING | {"registration": REG | GLOBAL},
        BUILD | {"registration": BUILD["registration"] | {"owner_id": 0}},
    ],
)
def test_global_does_not_relax_other_bindings(binding):
    with pytest.raises(ValueError):
        pilot.select(POOLS, binding)


def test_organization_socket_requires_opt_in_and_cannot_rebind_repository(guest):
    with pytest.raises(ValueError):
        pilot.select(POOLS, ORG_BUILD | {"docker_access": False})
    guest.params.update(binding=BUILD)
    assert pilot.activate(guest, None)
    guest.params.update(binding=ORG_BUILD)
    with pytest.raises(ValueError, match="activation drift"):
        pilot.activate(guest, None)
    assert guest.events == [(2203, False), ("start", 2203)]


@pytest.mark.parametrize("fault", ["reorder", "peer", "alias", "foreign", "partial", "missing"])
def test_refuse_conflict_before_second_activation(guest, fault):
    assert pilot.activate(guest, None)
    rows = [BINDING, BUILD]
    if fault == "reorder":
        rows.reverse()
    elif fault == "peer":
        (guest.private / "config.json").write_bytes(b"{}")
    elif fault == "alias":
        guest.private.parent.with_name("forgejo-runner-alpha-build").symlink_to(guest.private)
    elif fault == "foreign":
        (pilot.USER_UNITS / "forgejo-runner-foreign.service").touch()
    elif fault == "partial":
        (pilot.STATE / "activation-alpha-build").touch()
    else:
        rows.append(ORDINARY)
    guest.params.update(binding={"target": "alpha-build", "bindings": rows}, token="c" * 40)
    with pytest.raises((ValueError, OSError)):
        pilot.activate(guest, None)
    assert guest.events == [(2200, False), ("start", 2200)]
    assert not (pilot.USER_UNITS / "forgejo-runner-alpha-build.service").exists()


@pytest.mark.parametrize("inherited", [False, True])
def test_refuse_peer_read_acl_before_adding_target(guest, monkeypatch, inherited):
    assert pilot.activate(guest, None)
    guest.params.update(
        binding={"target": "alpha-build", "bindings": [BINDING, BUILD]}, token="c" * 40
    )
    path = guest.private.parent.parent if inherited else guest.private / "token"
    acl = "system.posix_acl_default" if inherited else "system.posix_acl_access"
    monkeypatch.setattr(os, "listxattr", lambda item: [acl] if item == path else [])
    with pytest.raises(ValueError, match="ACL|unsafe"):
        pilot.activate(guest, None)
    assert not guest.private.parent.with_name("forgejo-runner-alpha-build").exists()


def test_memory_migration(guest, monkeypatch, tmp_path):
    from ansible.module_utils import runner_memory as resize
    from ansible.module_utils import runner_runtime as runtime

    assert pilot.activate(guest, None)
    binding = {"target": "alpha-build", "bindings": [BINDING, GLOBAL_BUILD]}
    guest.params.update(binding=binding, token="y" * 40)
    assert pilot.activate(guest, None)
    system = tmp_path / "system"
    monkeypatch.setattr(runtime, "SYSTEM", system)
    monkeypatch.setattr(resize, "SYSTEM", system)
    monkeypatch.setattr(resize, "STATE", pilot.STATE)
    monkeypatch.setattr(resize, "guest_lock", nullcontext)
    monkeypatch.setattr(resize, "pilot_ready", pilot.pilot_ready)
    monkeypatch.setattr(resize, "check_budget", lambda pool: None)
    plan = pilot.STATE / "plan"
    plan.write_bytes(pilot.plan_id(POOLS).encode())
    os.chown(plan, 0, 0)
    for folder, data in runtime.limits(POOLS[-1]).items():
        folder.mkdir(parents=True)
        (folder / "50-homelab.conf").write_bytes(data)
    unit = system / "user-2203.slice.d" / "50-homelab.conf"

    def baseline(module, run):
        pools = module.params["pools"]
        assert plan.read_bytes() == pilot.plan_id(pools).encode()
        assert unit.read_bytes() == runtime.limits(pools[-1])[unit.parent]
        return pilot.select(pools, binding)

    monkeypatch.setattr(resize, "baseline", baseline)
    desired = [*POOLS[:-1], POOLS[-1] | {"memory_mib": 3064}]
    guest.params.update(pools=desired, previous_memory_mib=2048, payload=None, token=None)
    guest.check_mode = True
    receipts = [plan, unit, pilot.STATE / "activation", pilot.STATE / "activation-alpha-build"]
    prior = [p.read_bytes() for p in receipts]
    stable = [
        *pilot.USER_UNITS.glob("*.service"),
        *tmp_path.rglob("token"),
        *tmp_path.rglob("config.json"),
        Path(pilot.RUNNER),
    ]
    inodes = [p.stat().st_ino for p in stable]
    reloads = []
    plan.write_bytes(prior[0] + b"\n")
    with pytest.raises(ValueError, match="prior plan"):
        resize.raise_memory(guest, reloads.append)
    plan.write_bytes(prior[0])
    monkeypatch.setattr(resize, "pool_user", lambda *_: "job")
    with pytest.raises(ValueError, match="busy"):
        resize.raise_memory(guest, reloads.append)
    monkeypatch.setattr(resize, "pool_user", lambda *_: "")
    assert resize.raise_memory(guest, reloads.append)
    assert not reloads and prior == [p.read_bytes() for p in receipts]
    guest.check_mode = False

    def fail_once(args):
        reloads.append(args)
        if len(reloads) == 1:
            raise ValueError("reload failed")

    with pytest.raises(ValueError, match="reload failed"):
        resize.raise_memory(guest, fail_once)
    assert prior == [p.read_bytes() for p in receipts]
    assert resize.raise_memory(guest, reloads.append)
    assert not resize.raise_memory(guest, reloads.append)
    assert reloads == [["systemctl", "daemon-reload"]] * 3
    assert [p.stat().st_ino for p in stable] == inodes
    assert all(data != path.read_bytes() for data, path in zip(prior, receipts, strict=True))
    assert b"MemoryHigh=2757M" in unit.read_bytes()
    assert b"MemoryMax=3064M" in unit.read_bytes()
    guest.params["previous_memory_mib"] = 4096
    with pytest.raises(ValueError, match="increase"):
        resize.raise_memory(guest, reloads.append)
