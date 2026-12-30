"""Synthetic controller exercises. No manager, registration, remote host or server."""

import json
import os
import secrets
import sys
from dataclasses import replace
from pathlib import Path
from uuid import UUID

import pytest
import yaml
from runner_artifact import install
from runner_lifecycle import (
    Observation,
    Readiness,
    Registration,
    Review,
    operator_file,
    prepare,
    stage,
)
from runner_render import RUNNER

IMAGE = "registry.example.invalid/ci@sha256:" + "a" * 64
POOLS = yaml.safe_load(Path("examples/pools.yml").read_text())["forgejo_runner_pools"]


def candidates(generation=1):
    connections = {}
    for i, p in enumerate(POOLS, start=1):
        n = 10 * generation + i
        reg = Registration(
            "https://forgejo.example.invalid",
            p["scope"],
            1 if i == 4 else i,
            i if p["scope"].startswith("repo/") else None,
            n,
            str(UUID(int=n)),
            generation,
        )
        connections[p["key"]] = reg, IMAGE
    return prepare(POOLS, connections, 12, 8192)


A = candidates()["alpha"]
B = candidates()["beta"]
NEW = candidates(2)["alpha"]


def health(r):
    return Readiness(
        r.approved,
        r.challenge,
        100,
        True,
        True,
        True,
        True,
        f"unix:///run/user/{A.uid}/docker.sock",
        True,
        True,
    )


def envelope(root, candidate):
    source = root / (candidate.registration.uuid + ".json")
    value = secrets.token_hex(32)
    source.touch(mode=0o600)
    source.write_text(json.dumps(dict(registration=vars(candidate.registration), token=value)))
    return source, value


def test_rehearsal(tmp_path, capfd):
    bundle = os.getenv("QUALIFY_RUNNER")
    if bundle:
        manifest = Path("docs/candidates.toml").read_text()
        for changed in (True, False):
            assert install(tmp_path, Path(bundle).parent, manifest) is changed
            assert os.access(tmp_path / RUNNER.lstrip("/"), os.X_OK)
    source = tmp_path / "source"
    source.mkdir(mode=0o700)
    root = tmp_path / "stage"
    root.mkdir(mode=0o700)
    for key, candidate in candidates().items():
        path, sentinel = envelope(source, candidate)

        def resolve(reg):
            return operator_file(source, reg)

        assert stage(root, candidate, resolve)
        folder = root / f"{key}-1"
        before = {p: p.stat().st_mtime_ns for p in folder.iterdir()}
        assert not stage(root, candidate, resolve)
        assert before == {p: p.stat().st_mtime_ns for p in folder.iterdir()}
        assert (folder / "token").read_text() == sentinel
        assert all(p.stat().st_mode & 0o777 == 0o600 for p in folder.iterdir())
        path.unlink()
        with pytest.raises(ValueError, match="credential unavailable") as exc:
            stage(root, candidate, resolve)
        for value in (candidate, exc.value, capfd.readouterr(), sys.argv, os.environ.copy()):
            if sentinel in repr(value):
                pytest.fail("synthetic credential escape")
        assert all(
            sentinel.encode() not in p.read_bytes()
            for p in root.rglob("*")
            if p.is_file() and p.name != "token"
        )


@pytest.mark.parametrize("case", ["uuid", "id", "scope", "repo", "owner", "origin", "absent"])
def test_connections(case):
    data = {k: (v.registration, IMAGE) for k, v in candidates().items()}
    if case == "absent":
        del data["alpha"]
    else:
        field, value = {
            "uuid": ("uuid", B.registration.uuid),
            "id": ("runner_id", B.registration.runner_id),
            "scope": ("scope", "org/beta"),
            "repo": ("repo_id", 1),
            "owner": ("owner_id", True),
            "origin": ("origin", "https://example.invalid/"),
        }[case]
        data["alpha"] = replace(A.registration, **{field: value}), IMAGE
    with pytest.raises(ValueError):
        prepare(POOLS, data, 12, 8192)


@pytest.mark.parametrize(
    "case",
    [
        "public",
        "symlink",
        "hardlink",
        "empty",
        "mismatch",
        "duplicate",
        "binary",
        "large",
        "directory",
        "pipe",
    ],
)
def test_refusal(tmp_path, case):
    p, value = envelope(tmp_path, A)
    if case == "public":
        p.chmod(0o640)
    elif case == "symlink":
        p.symlink_to(p.rename(tmp_path / "other"))
    elif case == "hardlink":
        (tmp_path / "copy").hardlink_to(p)
    elif case == "empty":
        p.write_text("")
    elif case == "mismatch":
        p.write_text(p.read_text().replace(A.registration.uuid, B.registration.uuid))
    elif case == "duplicate":
        p.write_text('{"token":"' + value + '",' + p.read_text()[1:])
    elif case == "binary":
        p.write_bytes(b"\xff")
    elif case == "large":
        p.write_text(p.read_text() + " " * 8192)
    elif case == "directory":
        tmp_path.chmod(0o750)
    else:
        p.unlink()
        os.mkfifo(p, mode=0o600)
    with pytest.raises(ValueError, match="^credential unavailable$"):
        operator_file(tmp_path, A.registration)


def test_existing_drift_and_resolver_failure(tmp_path):
    first = secrets.token_hex(32).encode()

    def failed(_):
        raise RuntimeError(first)

    assert stage(tmp_path, A, lambda _: first)
    with pytest.raises(ValueError, match="^credential unavailable$"):
        stage(tmp_path, NEW, failed)
    with pytest.raises(ValueError, match="generation drift"):
        stage(tmp_path, A, lambda _: secrets.token_hex(32).encode())
    assert not (tmp_path / "alpha-2").exists()
    assert not stage(tmp_path, A, lambda _: first)
    assert stage(tmp_path, NEW, lambda _: secrets.token_hex(32).encode())


def row(review, target=A, state="offline", **changes):
    return replace(
        Observation(target, review.challenge, 100, state, state != "offline", jobs=0), **changes
    )


def test_recovery():
    for field in vars(health(Review(A, []))):
        review = Review(A, [])
        bad = replace(
            health(review), **{field: "unix:///var/run/docker.sock" if field == "socket" else False}
        )
        with pytest.raises(ValueError, match="readiness"):
            review.decide("active", A, bad, row(review), now=100)
    for desired, state, expected in [
        ("staged", "offline", "hold"),
        ("active", "offline", "start"),
        ("active", "idle", "healthy"),
        ("active", "active", "healthy"),
    ]:
        review = Review(A, [])
        snapshot = row(review, state=state)
        assert review.decide(desired, A, health(review), snapshot, now=100) == expected
        with pytest.raises(ValueError):
            review.decide(desired, A, health(review), snapshot, now=100)


@pytest.mark.parametrize(
    "bad",
    [
        {"captured": 84},
        {"captured": 101},
        {"challenge": "other"},
        {"candidate": B},
        {"polling": True},
        {"jobs": False},
        {"rejected": True},
    ],
)
def test_stale_and_wrong_evidence(bad):
    review = Review(A, [])
    with pytest.raises(ValueError):
        review.decide("active", A, health(review), row(review, **bad), now=100)


def test_drain():
    for state, jobs, result in [
        ("active", 1, "wait"),
        ("idle", None, "wait"),
        ("idle", 0, "stop"),
        ("offline", 0, "drained"),
    ]:
        r = Review(A, [])
        assert (
            r.decide(
                "drained", A, None, row(r, A, state, paused=True, jobs=jobs), now=100, deadline=150
            )
            == result
        )
    for pause, end in [(False, 120), (True, 99), (True, 500)]:
        r = Review(A, [])
        with pytest.raises(ValueError):
            r.decide("drained", A, None, row(r, A, "idle", paused=pause), now=100, deadline=end)


def test_rotation():
    for old, new, rejected, expected in [
        ("active", "offline", False, "wait"),
        ("idle", "offline", False, "stop"),
        ("offline", "offline", False, "start"),
        ("offline", "idle", False, "revoke-previous"),
        ("offline", "idle", True, "healthy"),
    ]:
        r = Review(NEW, [], incumbent=A)
        prior = row(r, A, old, paused=True, rejected=rejected)
        current = row(r, NEW, new, assignment=r.challenge if new == "idle" else None)
        assert (
            r.decide("active", NEW, health(r), current, now=100, deadline=140, previous=prior)
            == expected
        )
    for old, paused, state in [
        (B, True, "offline"),
        (A, False, "offline"),
        (A, True, "idle"),
        (NEW, True, "offline"),
        (A, True, "offline"),
    ]:
        r = Review(NEW, [], incumbent=A)
        with pytest.raises(ValueError):
            r.decide(
                "active",
                NEW,
                health(r),
                row(r, NEW, "idle"),
                now=100,
                deadline=120,
                previous=row(r, old, state, paused=paused),
            )


def test_missing_incumbent():
    r = Review(NEW, [], incumbent=A)
    with pytest.raises(ValueError, match="incumbent"):
        r.decide("active", NEW, health(r), row(r, NEW), now=100)


def test_revocation():
    for rejected, expected in [(False, "revoke-and-isolate"), (True, "quarantine")]:
        r = Review(A, [])
        assert r.decide("revoked", A, None, row(r, rejected=rejected), now=100) == expected
    for r in [Review(A, [A.registration.uuid]), Review(NEW, [])]:
        with pytest.raises(ValueError):
            r.decide("active", A, health(r), row(r), now=100)


@pytest.mark.parametrize("jobs", [None, 1, False])
def test_revocation_cannot_prove_cleanup(jobs):
    r = Review(NEW, [], incumbent=A)
    with pytest.raises(ValueError, match="previous work"):
        r.decide(
            "active",
            NEW,
            health(r),
            row(r, NEW),
            now=100,
            deadline=130,
            previous=row(r, A, rejected=True, jobs=jobs),
        )


@pytest.mark.parametrize(
    "drift", [{"candidate": A}, {"challenge": "old"}, {"captured": 84}, {"captured": 101}]
)
def test_previous_readiness_cannot_start_replacement(drift):
    r = Review(NEW, [], incumbent=A)
    with pytest.raises(ValueError, match="readiness"):
        r.decide(
            "active",
            NEW,
            replace(health(r), **drift),
            row(r, NEW),
            now=100,
            deadline=130,
            previous=row(r, A, paused=True),
        )


def test_rejection_cannot_prove_assignment():
    r = Review(NEW, [], incumbent=A)
    with pytest.raises(ValueError, match="replacement assignment"):
        r.decide(
            "active",
            NEW,
            health(r),
            row(r, NEW, "idle"),
            now=100,
            deadline=130,
            previous=row(r, A, rejected=True),
        )
