"""Offline joins use unrelated synthetic identifiers and no server."""

from dataclasses import replace
from uuid import UUID

import pytest

from tools.routing_evidence import (
    Canary,
    Drain,
    Event,
    Expected,
    History,
    Host,
    Registration,
    Request,
    Revocation,
    Task,
    verify,
    verify_batch,
    verify_denials,
    verify_rotation,
)


def scenario(case="success", job=41):
    r = Registration(1, 2, 3, str(UUID(int=4)), 5, 2200)
    e = Event(
        "a" * 64,
        1,
        2,
        "refs/heads/fixture",
        "b" * 40,
        "c" * 40,
        31,
        1,
        job,
        "fixture-alpha",
        f"{job:064x}",
        100,
        250,
    )
    t = Task(job + 100, r, 104, 145)
    plan = Expected(e, r, "d" * 64, case)
    server = History(
        e,
        99,
        152,
        0,
        (t,),
        case,
        r,
        e.label,
        True,
        (r.number,),
        130 if case == "cancelled" else None,
    )
    host = Host(e, t, plan.boot, 134, e.checkout)
    return plan, server, host


@pytest.mark.parametrize("case", ["success", "failure", "cancelled", "timeout"])
def test_outcome(case):
    plan, history, host = scenario(case)
    verify(plan, history, host)
    for bad in [
        replace(history, terminal="other"),
        replace(history, tasks=()),
        replace(history, tasks=history.tasks * 2),
        replace(history, gaps=1),
        replace(history, eligible=(3, 999)),
        replace(history, start=102),
        replace(history, through=251),
    ]:
        with pytest.raises(ValueError):
            verify(plan, bad, host)
    for bad in [
        None,
        replace(host, boot="e" * 64),
        replace(host, source=plan.event.workflow),
        replace(host, observed=101),
        replace(host, task=replace(host.task, number=112)),
    ]:
        with pytest.raises(ValueError):
            verify(plan, history, bad)


@pytest.mark.parametrize(
    "change",
    [
        {"owner": 9},
        {"repo": 10},
        {"trigger": "push"},
        {"attempt": 2},
        {"run": 6},
        {"job": 55},
        {"label": "legacy"},
        {"workflow": "f" * 40},
        {"server": "e" * 64},
        {"challenge": "f" * 64},
        {"checkout": "b" * 40},
        {"ref": "refs/heads/other"},
    ],
)
def test_drift(change):
    plan, history, host = scenario()
    other = replace(plan.event, **change)
    with pytest.raises(ValueError):
        verify(plan, replace(history, event=other), replace(host, event=other))


@pytest.mark.parametrize(
    "change",
    [
        {"number": 7},
        {"uuid": str(UUID(int=9))},
        {"generation": 6},
        {"uid": 2201},
        {"owner": 2},
        {"repo": None},
    ],
)
def test_wrong_registration(change):
    plan, history, host = scenario()
    t = replace(host.task, registration=replace(plan.registration, **change))
    with pytest.raises(ValueError):
        verify(plan, replace(history, tasks=(t,)), replace(host, task=t))


@pytest.mark.parametrize(
    ("case", "owner", "repo"), [("offline", 1, 2), ("wrong-owner", 8, 9), ("unlisted", 1, 10)]
)
def test_bounded_nonassignment(case, owner, repo):
    p, s, h = scenario()
    e = replace(p.event, owner=owner, repo=repo)
    p = replace(p, event=e, case=case, minimum_wait=30)
    s = replace(
        s,
        event=e,
        terminal="cancelled",
        cancelled_at=130,
        tasks=(),
        polling=case != "offline",
        eligible=(p.registration.number,) if case == "offline" else (),
    )
    verify(p, s, None)
    for bad in [
        replace(s, tasks=(h.task,)),
        replace(s, advertised="fixture-typo"),
        replace(s, polling=not s.polling),
        replace(s, eligible=(999,)),
        replace(s, cancelled_at=129),
        replace(s, gaps=1),
        replace(s, through=129),
        replace(s, terminal="queued"),
    ]:
        with pytest.raises(ValueError):
            verify(p, bad, None)


def test_batch():
    p, s, h = scenario()
    other = scenario(job=42)
    verify_batch([p, other[0]], [s, other[1]], [h, other[2]])
    with pytest.raises(ValueError):
        verify_batch([p, p], [s, s], [h, h])
    with pytest.raises(ValueError):
        verify_batch([p], [s], [])


def test_org_and_canary_denials():
    p, s, h = scenario()
    r = replace(p.registration, repo=None)
    t = replace(h.task, registration=r)
    p, s, h = replace(p, registration=r), replace(s, tasks=(t,), candidate=r), replace(h, task=t)
    approved = {
        surface: Request(f"{i:064x}", "synthetic-update", i, 10 + i)
        for i, surface in enumerate(("git", "package", "registry", "release"), 1)
    }
    rows = [
        Canary(
            p.event,
            surface,
            approved[surface],
            approved[surface],
            8,
            8,
            200,
            403,
            "permission-denied",
            "read-only",
            "e" * 64,
            "e" * 64,
            115,
        )
        for surface in ("git", "package", "registry", "release")
    ]
    verify_denials(p, s, h, 8, approved, rows)
    for change in [
        dict(observed_request=replace(approved["git"], operation="other")),
        dict(audit_request=replace(approved["git"], write_id=92)),
        dict(audit_request=approved["registry"], observed_request=approved["registry"]),
        dict(read_as=9),
        dict(write_as=6),
        dict(write_status=404),
        dict(read_status=401),
        dict(write_status=200),
        dict(surface="registry"),
        dict(audit="bad-request"),
        dict(acl="write"),
        dict(after="f" * 64),
        dict(observed=148),
    ]:
        with pytest.raises(ValueError):
            verify_denials(p, s, h, 8, approved, [replace(rows[0], **change), *rows[1:]])
    with pytest.raises(ValueError):
        verify_denials(p, s, h, 8, approved, rows[1:])


def test_rotation_requires_actual_rejection_and_new_boot():
    first = scenario()
    old = first[0].registration
    new = replace(old, number=7, uuid=str(UUID(int=8)), generation=6)

    def follow(job, start, boot):
        p, s, h = scenario(job=job)
        e = replace(p.event, run=job, submitted=start, deadline=start + 150)
        t = replace(h.task, registration=new, start=start + 3, finish=start + 30)
        return (
            replace(p, event=e, registration=new, boot=boot),
            replace(
                s,
                event=e,
                start=start - 1,
                through=start + 35,
                tasks=(t,),
                candidate=new,
                eligible=(7,),
            ),
            replace(h, event=e, task=t, boot=boot, observed=start + 10),
        )

    second = follow(42, 200, first[0].boot)
    final = follow(43, 400, "f" * 64)
    drain = Drain(second[0].event, first[0].boot, old, 155, 161, 168, 250, 179, 0, 0, 0)
    result = Revocation(
        drain, second[0].event, old, new, 250, 260, 450, "revoked", "authenticated", 0, 0
    )
    verify_rotation(first, second, final, result)
    for bad in [
        dict(gaps=1),
        dict(drain=replace(drain, remaining_jobs=1)),
        dict(drain=replace(drain, resumed_polls=1)),
        dict(drain=replace(drain, held_until=249)),
        dict(drain=replace(drain, incumbent=new)),
        dict(drain=replace(drain, replacement_started=160)),
        dict(revoked_at=225),
        dict(successful_old_polls=1),
        dict(auth_result="unreachable"),
        dict(replacement_control="denied"),
        dict(retired=new),
        dict(observed_until=420),
    ]:
        with pytest.raises(ValueError):
            verify_rotation(first, second, final, replace(result, **bad))
    with pytest.raises(ValueError):
        verify_rotation(first, second, follow(43, 400, first[0].boot), result)
