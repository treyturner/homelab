import os
from types import SimpleNamespace

import pytest

from tools import storage_probe as probe


@pytest.fixture
def targets(tmp_path, monkeypatch):
    dev = tmp_path.stat().st_dev
    device = f"{os.major(dev)}:{os.minor(dev)}"
    targets = {}
    for pool in ("alpha", "beta"):
        path = tmp_path / pool
        path.mkdir()
        targets[pool] = {kind: {"path": str(path), "device": device} for kind in probe.KINDS}
    space = SimpleNamespace(f_bavail=16 * 2**30, f_favail=100_000, f_frsize=1, f_files=200_000)
    monkeypatch.setattr(os, "fstatvfs", lambda _: space)
    return targets, space


def test_shared_filesystem_at_floor(targets):
    paths, _ = targets
    assert list(probe.capture(paths)["filesystems"].values()) == [list(probe.RESERVE)]
    with pytest.raises(ValueError, match="reserve"):
        probe.capture(paths, (1, 0))


@pytest.mark.parametrize("field", ["f_bavail", "f_favail"])
def test_reject_one_below_floor(targets, field):
    paths, space = targets
    setattr(space, field, getattr(space, field) - 1)
    with pytest.raises(ValueError, match="reserve"):
        probe.capture(paths)


@pytest.mark.parametrize("fault", ["missing", "symlink", "ancestor", "device", "shared"])
def test_reject_wrong_target(targets, tmp_path, fault):
    paths, _ = targets
    engine = paths["alpha"]["engine"]
    target = tmp_path / "alpha"
    if fault == "device":
        engine["device"] = "-1:-1"
    elif fault == "shared":
        paths["beta"]["engine"] = engine
    elif fault == "ancestor":
        alias = tmp_path / "alias"
        alias.symlink_to(target.parent)
        engine["path"] = str(alias / target.name)
    else:
        target.rmdir()
        if fault == "symlink":
            target.symlink_to(tmp_path / "beta")
    with pytest.raises(ValueError):
        probe.capture(paths)


def test_verify_growth_cleanup_and_binding():
    def report(decline, timestamp):
        base = probe.RESERVE[0] + 20
        filesystems = {"1:1": [base - decline, 100_001], "1:2": [base + decline, 100_001]}
        return {"binding": "test", "sample_ns": timestamp, "filesystems": filesystems}

    before, after, cleanup = report(0, 1), report(10, 2), report(1, 3)
    probe.verify(before, after, cleanup, [10, 1], [1, 0])
    with pytest.raises(ValueError, match="bound"):
        probe.verify(before, after, cleanup, [9, 1], [1, 0])
    with pytest.raises(ValueError, match="bound"):
        probe.verify(before, after, cleanup, [10, 1], [0, 0])
    with pytest.raises(ValueError, match="targets"):
        probe.verify(before, after, cleanup | {"binding": "replaced"}, [10, 1], [1, 0])
