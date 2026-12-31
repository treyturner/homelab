"""Offline controller. No Forgejo API, service manager or registration client."""

import hashlib
import json
import os
import re
import secrets
import stat
from dataclasses import dataclass, field
from pathlib import Path
from tempfile import TemporaryDirectory

if __package__:
    from ansible.module_utils.runner_contract import plan_id, require, validate
    from ansible.module_utils.runner_render import render
else:
    from runner_contract import plan_id, require, validate
    from runner_render import render


@dataclass(frozen=True)
class Registration:
    """Server-issued identity from the trusted operator, independent of the token."""

    origin: str
    scope: str
    owner_id: int
    repo_id: int | None
    runner_id: int
    uuid: str
    generation: int


@dataclass(frozen=True)
class Candidate:
    registration: Registration
    key: str
    uid: int
    revision: str
    config: bytes = field(repr=False)
    unit: bytes = field(repr=False)


def bindings(request):
    """Accept an original singleton or an ordered inventory with one explicit target."""
    require(isinstance(request, dict), "invalid binding")
    if request.keys() == {"target", "bindings"}:
        target, rows = request["target"], request["bindings"]
        require(isinstance(rows, list), "expected binding list")
    else:
        target, rows = request.get("key"), [request]
    result = {}
    fields = {"key", "uid", "label", "image", "registration"}
    for row in rows:
        require(
            isinstance(row, dict) and row.keys() - {"docker_access"} == fields, "invalid binding"
        )
        key = row["key"]
        require(key not in result, "duplicate binding")
        registration = Registration(**row["registration"])
        result[key] = (row, registration)
    require(target in result, "unknown target")
    return target, result


def prepare(pools, connections, cpus, memory_mib, *, primary=None):
    """Require one explicit connection and image per pool. Never infer scope from a label."""
    validate(pools, cpus, memory_mib)
    require(set(connections) == {p["key"] for p in pools}, "missing or extra connection")
    result = {}
    seen = set()
    for pool in pools:
        key = pool["key"]
        reg, image = connections[key]
        require(type(reg) is Registration and reg.scope == pool["scope"], "wrong scope")
        require(type(reg.origin) is str and not reg.origin.endswith("/"), "noncanonical origin")
        ids = (reg.runner_id, reg.generation)
        require(all(type(n) is int and n > 0 for n in ids), "invalid server identity")
        if reg.scope == "global":
            require(
                all(type(n) is int and n == 0 for n in (reg.owner_id, reg.repo_id)),
                "wrong global binding",
            )
        else:
            require(type(reg.owner_id) is int and reg.owner_id > 0, "invalid server identity")
            require(
                (reg.scope.startswith("org/") and reg.repo_id is None)
                or (reg.scope.startswith("repo/") and type(reg.repo_id) is int and reg.repo_id > 0),
                "wrong repository binding",
            )
        require(reg.uuid not in seen and reg.runner_id not in seen, "duplicate registration")
        config, unit = render(
            pool, image, reg.origin, reg.uuid, secondary=primary is not None and key != primary
        )
        seen.update([reg.uuid, reg.runner_id])
        # Public configuration revision only. Never hash the credential into a report.
        revision = hashlib.sha256(plan_id([pool]).encode() + config + unit).hexdigest()
        result[key] = Candidate(reg, key, pool["uid"], revision, config, unit)
    return result


def _pairs(items):
    require(len(items) == len(dict(items)), "duplicate field")
    return dict(items)


def _private(path):
    meta = path.lstat()
    require(
        path.resolve() == path
        and stat.S_ISDIR(meta.st_mode)
        and meta.st_uid == os.geteuid()
        and stat.S_IMODE(meta.st_mode) == 0o700,
        "private controller directory required",
    )


def _read(directory, filename):
    _private(directory)
    with os.fdopen(
        os.open(directory / filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
    ) as src:
        info = os.fstat(src.fileno())
        require(
            stat.S_ISREG(info.st_mode)
            and info.st_uid == os.geteuid()
            and info.st_nlink == 1
            and stat.S_IMODE(info.st_mode) == 0o600
            and 0 < info.st_size <= 8192,
            "unsafe source",
        )
        payload = src.read(8193)
        require(len(payload) == info.st_size, "unstable source")
        return payload


def operator_file(directory, registration):
    """Read a protected JSON envelope. Export no payload or resolver error details."""
    try:
        require(re.fullmatch(r"[a-f0-9-]{36}", registration.uuid), "invalid handle")
        data = json.loads(_read(directory, registration.uuid + ".json"), object_pairs_hook=_pairs)
        require(type(data) is dict and set(data) == {"registration", "token"}, "malformed record")
        require(
            json.dumps(data["registration"], sort_keys=True)
            == json.dumps(vars(registration), sort_keys=True),
            "registration mismatch",
        )
        value = data["token"]
        require(
            type(value) is str and re.fullmatch(r"[A-Za-z0-9._~-]{32,512}", value), "invalid token"
        )
        return value.encode("ascii")
    except OSError, ValueError, TypeError, RecursionError:
        raise ValueError("credential unavailable") from None


def stage(root: Path, candidate: Candidate, resolve):
    """Rehearse a generation in a private sandbox. Never write to a live config path."""
    _private(root)
    reg = candidate.registration
    require(
        re.fullmatch(r"[a-z][a-z0-9-]{1,22}", candidate.key)
        and re.fullmatch(r"[a-f0-9]{64}", candidate.revision)
        and type(reg.generation) is int
        and reg.generation > 0,
        "invalid generation",
    )
    try:
        token = resolve(reg)
        require(
            type(token) is bytes and re.fullmatch(rb"[A-Za-z0-9._~-]{32,512}", token),
            "invalid value",
        )
    except Exception:
        raise ValueError("credential unavailable") from None
    files = {
        "token": token,
        "config.json": candidate.config,
        f"forgejo-runner-{candidate.key}.service": candidate.unit,
        "identity.json": json.dumps(vars(reg), sort_keys=True).encode(),
    }
    require(
        all(token not in value for name, value in files.items() if name != "token"),
        "unsafe configuration",
    )
    target = root / f"{candidate.key}-{reg.generation}"
    if os.path.lexists(target):
        _private(target)
        require(set(os.listdir(target)) == set(files), "generation drift")
        for name, value in files.items():
            require(_read(target, name) == value, "generation drift")
        return False
    with TemporaryDirectory(dir=root) as tmp:
        pending = Path(tmp) / "pending"
        pending.mkdir(mode=0o700)
        for name, value in files.items():
            with os.fdopen(
                os.open(pending / name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb"
            ) as f:
                f.write(value)
        pending.rename(target)
    return True


@dataclass(frozen=True)
class Observation:
    """Single snapshot from a trusted observer. Never accept a workflow's self-report."""

    candidate: Candidate
    challenge: str
    captured: int
    state: str
    polling: bool
    paused: bool = False
    jobs: int | None = None
    assignment: str | None = None
    rejected: bool = False


@dataclass(frozen=True)
class Readiness:
    candidate: Candidate
    challenge: str
    captured: int
    verified_binary: bool
    identity_matches: bool
    manager_ready: bool
    engine_ready: bool
    socket: str
    credential_ready: bool
    unit_matches: bool


class Review:
    """Single-use challenge. The caller supplies the independently approved generation."""

    def __init__(self, approved, revoked, *, incumbent=None):
        self.incumbent = incumbent
        self.approved = approved
        self.revoked = frozenset(revoked)
        self.challenge = secrets.token_hex(24)

    def decide(self, desired, target, health, observed, *, now, previous=None, deadline=None):
        challenge, self.challenge = self.challenge, None
        require(self.approved == target, "unapproved generation")
        require(
            desired == "revoked" or target.registration.uuid not in self.revoked,
            "revoked registration",
        )
        if desired == "active":
            require(
                (previous is None and self.incumbent is None)
                or (type(previous) is Observation and previous.candidate == self.incumbent),
                "incumbent evidence missing or wrong",
            )
        if previous is not None and previous.candidate.registration.uuid in self.revoked:
            require(previous.rejected is True, "revocation conflict")
        return _decide(
            desired,
            target,
            health,
            observed,
            now=now,
            challenge=challenge,
            previous=previous,
            deadline=deadline,
        )


def _decide(desired, target, health, observed, *, now, challenge, previous=None, deadline=None):
    """One recommendation per observation. No side effects, retries or implicit enrollment."""
    require(desired in ("staged", "active", "drained", "revoked"), "invalid intent")
    require(
        type(now) is int and now > 0 and type(challenge) is str and len(challenge) >= 16,
        "invalid observation request",
    )

    def evidence(row):
        require(
            type(row) is Observation
            and row.challenge == challenge
            and type(row.captured) is int
            and 0 <= now - row.captured <= 15,
            "stale evidence",
        )
        require(
            row.state in ("offline", "idle", "active")
            and row.polling is (row.state != "offline")
            and type(row.paused) is bool
            and type(row.rejected) is bool,
            "unknown server state",
        )

    evidence(observed)
    require(observed.candidate == target, "unbound observation")
    if desired == "revoked":
        require(previous is None, "ambiguous revocation")
        if not observed.rejected:
            return "revoke-and-isolate"
        require(
            observed.state == "offline" and type(observed.jobs) is int and observed.jobs == 0,
            "unexpected polling",
        )
        return "quarantine"
    require(not observed.rejected, "revoked registration")
    if desired == "staged":
        require(previous is None and observed.state == "offline", "unexpected polling")
        return "hold"

    def drain(row):
        require(type(deadline) is int and 0 < deadline - now <= 300, "drain timeout")
        require(row.paused is True, "admission pause unproved")
        if row.state == "active" or type(row.jobs) is not int or row.jobs != 0:
            return "wait"
        return "stop" if row.state == "idle" else "drained"

    if desired == "drained":
        require(previous is None, "ambiguous drain")
        return drain(observed)
    require(
        type(health) is Readiness
        and health.candidate == target
        and health.challenge == challenge
        and type(health.captured) is int
        and 0 <= now - health.captured <= 15
        and health.socket == f"unix:///run/user/{target.uid}/docker.sock"
        and all(
            v is True
            for k, v in vars(health).items()
            if k not in ("socket", "candidate", "challenge", "captured")
        ),
        "readiness failed",
    )
    if previous is not None:
        evidence(previous)
        require(type(deadline) is int and 0 < deadline - now <= 300, "replacement timeout")
        require(not previous.rejected or previous.state == "offline", "revocation conflict")
        old = previous.candidate.registration
        new = target.registration
        require(
            (
                old.origin,
                old.scope,
                old.owner_id,
                old.repo_id,
                previous.candidate.uid,
                previous.candidate.key,
            )
            == (new.origin, new.scope, new.owner_id, new.repo_id, target.uid, target.key)
            and old.generation < new.generation
            and old.uuid != new.uuid
            and old.runner_id != new.runner_id,
            "unsafe replacement",
        )
        if previous.state != "offline":
            require(observed.state == "offline" and not previous.rejected, "overlapping polling")
            return drain(previous)
        require(
            (previous.paused or previous.rejected)
            and type(previous.jobs) is int
            and previous.jobs == 0,
            "previous work unknown",
        )
    if observed.state == "offline":
        require(
            not observed.paused and type(observed.jobs) is int and observed.jobs == 0,
            "unsafe start",
        )
        return "start"
    require(not observed.paused, "admission paused")
    if previous is not None:
        require(observed.assignment == challenge, "replacement assignment unproved")
        if not previous.rejected:
            return "revoke-previous"
    return "healthy"
