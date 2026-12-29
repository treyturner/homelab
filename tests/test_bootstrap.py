"""Synthetic package fixtures and policy failure tests. Never contact a guest."""

import hashlib
import os
import stat
from pathlib import Path

import ansible.module_utils
import pytest
import yaml

ansible.module_utils.__path__.append(
    str(Path("ansible/roles/forgejo_runner/module_utils").resolve())
)
from ansible.module_utils import runner_packages as packages  # noqa: E402
from ansible.module_utils import runner_runtime as runtime  # noqa: E402
from ansible.module_utils.runner_contract import package_set  # noqa: E402

POOLS = yaml.safe_load(Path("examples/pools.yml").read_text())["forgejo_runner_pools"]
DOCKER = package_set(Path("docs/candidates.toml").read_text())


def test_versions():
    assert len(packages.versions(DOCKER)) == 5
    assert "compose" not in packages.preferences(DOCKER)
    for name, version in packages.versions(DOCKER).items():
        assert f"Package: {name}\nPin: version {version}\n" in packages.preferences(DOCKER)


def test_incomplete_or_tampered_debs(tmp_path):
    archive = tmp_path / "archives"
    archive.mkdir()
    fake = {
        "packages": {"docker-ce": {"version": "1", "sha256": hashlib.sha256(b"ok").hexdigest()}}
    }
    with pytest.raises(ValueError):
        packages.verify_debs(tmp_path, fake, {})
    path = archive / "docker-ce_1_amd64.deb"
    path.write_bytes(b"bad")
    with pytest.raises(ValueError):
        packages.verify_debs(tmp_path, fake, {})
    path.write_bytes(b"ok")
    packages.verify_debs(tmp_path, fake, {})


@pytest.fixture
def policy(tmp_path, monkeypatch):
    path = tmp_path / "policy-rc.d"
    monkeypatch.setattr(packages, "POLICY", path)
    monkeypatch.setattr(packages, "BACKUP", tmp_path / "backup")
    monkeypatch.setattr(packages, "STATE", tmp_path)
    monkeypatch.setattr(packages, "safe_file", lambda f: f.is_file() and not f.is_symlink())
    return path


@pytest.mark.parametrize("prior", [True, False])
@pytest.mark.parametrize("abort", [True, False])
def test_restore_policy(policy, prior, abort):
    if prior:
        policy.write_bytes(b"prior")
        policy.chmod(0o750)
        inode = policy.stat().st_ino
    try:
        with packages.guarded():
            assert policy.read_text() == packages.GUARD
            if abort:
                raise InterruptedError
    except InterruptedError:
        assert abort
    assert not packages.BACKUP.exists()
    assert policy.exists() == prior
    if prior:
        assert policy.stat().st_ino == inode
        assert policy.read_bytes() == b"prior"
        assert stat.S_IMODE(policy.stat().st_mode) == 0o750


def test_recover_stale_guard(policy):
    packages.BACKUP.write_bytes(b"original")
    policy.write_text(packages.GUARD)
    policy.chmod(0o755)
    packages.BACKUP.chmod(0o755)
    (packages.STATE / "guard").write_bytes(packages.policy_receipt(packages.BACKUP))
    packages.validate_policy(True)
    packages.restore()
    assert policy.read_bytes() == b"original"


def test_reject_policy_link(policy):
    policy.symlink_to(os.devnull)
    with pytest.raises(ValueError):
        packages.validate_policy(True)


def test_daemon_config_rejected_before_manager():
    def run(argv):
        assert argv[0] == "runuser"
        assert argv[-1].endswith("/.config/docker/daemon.json")
        raise ValueError("unexpected file")

    with pytest.raises(ValueError, match="unexpected daemon configuration"):
        runtime.engine(run, POOLS[0], True)


def test_live_maps():
    runtime.verify_map("  0 2200 1\n1 300000 65536\n", POOLS[0])
    for invalid in ("0 2201 1 1 300000 65536", "0 2200 1", "0 2200 1 1 300001 65536"):
        with pytest.raises(ValueError):
            runtime.verify_map(invalid, POOLS[0])


def test_budget_rendering():
    for pool in POOLS:
        paths = runtime.limits(pool)
        assert len(paths) == 2
        assert all(str(pool["uid"]) in path.name for path in paths)
        text = b"".join(paths.values()).decode()
        assert f"MemoryMax={pool['memory_mib']}M" in text
        assert f"CPUQuota={pool['cpu_percent']}%" in text
        assert f"TasksMax={pool['tasks']}" in text
        assert "MemorySwapMax=0" in text and "IOWriteBandwidthMax=" in text
        assert "Delegate=cpu cpuset io memory pids" in text


@pytest.mark.parametrize("damage", ["missing", "changed", "mode", "replaced", "old-marker"])
def test_policy_recovery_requires_original(policy, damage):
    policy.write_bytes(b"original")
    policy.chmod(0o755)
    with pytest.raises(ValueError, match="prior policy evidence"):
        with packages.guarded():
            if damage == "missing":
                packages.BACKUP.unlink()
            elif damage == "changed":
                packages.BACKUP.write_bytes(b"modified")
            elif damage == "mode":
                packages.BACKUP.chmod(0o750)
            elif damage == "replaced":
                replacement = policy.parent / "replacement"
                replacement.write_bytes(b"original")
                replacement.chmod(0o755)
                replacement.replace(packages.BACKUP)
            else:
                (packages.STATE / "guard").write_bytes(b"install\n")
    assert policy.read_text() == packages.GUARD
    assert (packages.STATE / "guard").exists()
