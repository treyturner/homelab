"""Offline joins for trusted private observers. No API, authorization or dispatch."""

import re
from dataclasses import dataclass
from uuid import UUID


def require(ok):
    if not ok:
        raise ValueError("incomplete or conflicting qualification evidence")


def positive(*ids):
    require(all(type(n) is int and n > 0 for n in ids))


@dataclass(frozen=True)
class Event:
    server: str  # digest of canonical origin and exact server build
    owner: int
    repo: int
    ref: str
    workflow: str
    checkout: str
    run: int
    attempt: int
    job: int
    label: str
    challenge: str
    submitted: int
    deadline: int
    trigger: str = "workflow_dispatch"


@dataclass(frozen=True)
class Registration:
    owner: int
    repo: int | None
    number: int
    uuid: str
    generation: int
    uid: int


@dataclass(frozen=True)
class Task:
    number: int
    registration: Registration
    start: int
    finish: int


@dataclass(frozen=True)
class History:
    """Complete server event stream for one job, including all assignment attempts."""

    event: Event
    start: int
    through: int
    gaps: int
    tasks: tuple[Task, ...]
    terminal: str
    candidate: Registration
    advertised: str
    polling: bool  # throughout the evidence window
    eligible: tuple[int, ...]  # union of effective matching registrations
    cancelled_at: int | None = None


@dataclass(frozen=True)
class Host:
    """Independent host mapping, collected without trusting job output."""

    event: Event
    task: Task
    boot: str
    observed: int
    source: str


@dataclass(frozen=True)
class Expected:
    event: Event
    registration: Registration
    boot: str
    case: str
    minimum_wait: int | None = None


def verify(expected, history, host):
    e, r = expected.event, expected.registration
    positive(
        e.owner,
        e.repo,
        e.run,
        e.attempt,
        e.job,
        e.submitted,
        e.deadline,
        r.owner,
        r.number,
        r.generation,
        r.uid,
    )
    if r.repo is not None:
        positive(r.repo)
    require(UUID(r.uuid).int and str(UUID(r.uuid)) == r.uuid)
    require(all(re.fullmatch("[a-f0-9]{64}", x) for x in (e.server, e.challenge, expected.boot)))
    require(all(re.fullmatch("[a-f0-9]{40}", x) for x in (e.workflow, e.checkout)))
    require(
        e.trigger == "workflow_dispatch"
        and re.fullmatch("refs/heads/[a-zA-Z0-9][a-zA-Z0-9_-]*", e.ref)
        and re.fullmatch("(?:fixture|ci)-[a-z0-9-]{1,15}", e.label)
    )
    require(e.submitted < e.deadline and history.event == e)
    positive(history.start, history.through)
    require(history.start <= e.submitted < history.through <= e.deadline)
    require(type(history.gaps) is int and history.gaps == 0)
    scope = e.owner == r.owner and (r.repo is None or r.repo == e.repo)
    require(
        history.advertised == e.label
        and history.candidate == r
        and history.polling is (expected.case != "offline")
    )
    require(type(history.eligible) is tuple)
    positive(*history.eligible)
    require(history.eligible == ((r.number,) if scope else ()))
    if expected.case in ("offline", "wrong-owner", "unlisted"):
        positive(expected.minimum_wait, history.cancelled_at)
        if expected.case == "offline":
            require(scope)
        elif expected.case == "wrong-owner":
            require(e.owner != r.owner)
        else:
            require(e.owner == r.owner and r.repo is not None and e.repo != r.repo)
        require(history.terminal == "cancelled" and history.tasks == () and host is None)
        require(e.submitted + expected.minimum_wait <= history.cancelled_at <= history.through)
        return
    require(
        scope
        and expected.minimum_wait is None
        and expected.case in ("success", "failure", "cancelled", "timeout")
    )
    require(history.terminal == expected.case and len(history.tasks) == 1 and type(host) is Host)
    task = history.tasks[0]
    positive(task.number, task.start, task.finish, host.observed)
    require(
        task.registration == r
        and host.event == e
        and host.task == task
        and host.boot == expected.boot
        and host.source == e.checkout
    )
    require(e.submitted <= task.start <= host.observed < task.finish <= history.through)
    if expected.case == "cancelled":
        positive(history.cancelled_at)
        require(task.start <= history.cancelled_at <= task.finish)
    else:
        require(history.cancelled_at is None)


def verify_batch(plans, histories, hosts):
    """Compare a nonempty ordered plan to separate authenticated channels."""
    require(len(plans) > 0 and len(plans) == len(histories) == len(hosts))
    jobs, tasks, challenges = set(), set(), set()
    for plan, history, host in zip(plans, histories, hosts, strict=True):
        verify(plan, history, host)
        e = plan.event
        require(
            e.server == plans[0].event.server
            and e.job not in jobs
            and e.challenge not in challenges
        )
        jobs.add(e.job)
        challenges.add(e.challenge)
        if host:
            require(host.task.number not in tasks)
            tasks.add(host.task.number)


@dataclass(frozen=True)
class Request:
    # The target digest binds both operations to one approved disposable object.
    target: str
    operation: str
    read_id: int
    write_id: int


@dataclass(frozen=True)
class Canary:
    """Opaque observer-side principal handle. Never record a token or its hash."""

    event: Event
    surface: str
    observed_request: Request
    audit_request: Request
    read_as: int
    write_as: int
    read_status: int
    write_status: int
    audit: str
    acl: str
    before: str
    after: str
    observed: int


def verify_denials(plan, history, host, principal, approved, receipts):
    """Check policy evidence only for an assigned disposable successful job."""
    verify(plan, history, host)
    positive(principal)
    require(plan.case == "success")
    pending = {"git", "package", "release", "registry"}
    require(set(approved) == pending)
    ids = set()
    for row in receipts:
        require(row.event == plan.event and row.surface in pending)
        pending.remove(row.surface)
        request = approved[row.surface]
        require(row.observed_request == row.audit_request == request)
        require(re.fullmatch("[a-f0-9]{64}", request.target) and request.operation.strip())
        positive(request.read_id, request.write_id)
        require(
            request.read_id != request.write_id
            and not ids.intersection((request.read_id, request.write_id))
        )
        ids.update((request.read_id, request.write_id))
        positive(row.read_as, row.write_as, row.observed, row.read_status, row.write_status)
        require(host.task.start <= row.observed < host.task.finish)
        require(
            row.read_as == principal == row.write_as
            and row.read_status == 200
            and row.write_status == 403
            and row.audit == "permission-denied"
            and row.acl == "read-only"
            and row.before == row.after
            and re.fullmatch("[a-f0-9]{64}", row.before)
        )
    require(not pending)


@dataclass(frozen=True)
class Drain:
    event: Event
    boot: str
    incumbent: Registration
    held_at: int
    empty_at: int
    stopped_at: int
    held_until: int
    replacement_started: int
    remaining_jobs: int
    resumed_polls: int
    gaps: int


@dataclass(frozen=True)
class Revocation:
    drain: Drain
    event: Event
    retired: Registration
    replacement: Registration
    revoked_at: int
    checked_at: int
    observed_until: int
    auth_result: str
    replacement_control: str
    successful_old_polls: int
    gaps: int


def verify_rotation(before, replacement, rebooted, receipt):
    """Require three separate successful assignments and independently observed rejection."""
    plans, histories, hosts = zip(before, replacement, rebooted, strict=True)
    verify_batch(plans, histories, hosts)
    old, new, final = plans
    first, second, third = hosts
    a, b = old.registration, new.registration
    require(all(p.case == "success" for p in plans))
    require(old.boot == new.boot != final.boot and b == final.registration)
    require(
        (a.owner, a.repo, a.uid) == (b.owner, b.repo, b.uid)
        and a.uuid != b.uuid
        and a.number != b.number
        and a.generation < b.generation
    )

    def workload(p):
        e = p.event
        return e.owner, e.repo, e.label, e.checkout, e.workflow, e.ref

    require(workload(old) == workload(new) == workload(final))
    drain = receipt.drain
    require(drain.event == new.event and drain.boot == old.boot and drain.incumbent == a)
    positive(
        drain.held_at, drain.empty_at, drain.stopped_at, drain.held_until, drain.replacement_started
    )
    require(
        histories[0].through
        <= drain.held_at
        <= drain.empty_at
        < drain.stopped_at
        < drain.replacement_started
        <= histories[1].start
    )
    require(receipt.revoked_at <= drain.held_until <= new.event.deadline)
    require(
        all(
            type(n) is int and n == 0
            for n in (drain.remaining_jobs, drain.resumed_polls, drain.gaps)
        )
    )
    positive(receipt.revoked_at, receipt.checked_at, receipt.observed_until)
    require(receipt.event == new.event and receipt.retired == a and receipt.replacement == b)
    require(
        first.task.finish < new.event.submitted
        and second.task.finish < receipt.revoked_at <= receipt.checked_at < final.event.submitted
        and receipt.checked_at <= new.event.deadline
        and third.task.finish <= receipt.observed_until <= final.event.deadline
    )
    require(
        receipt.auth_result == "revoked"
        and receipt.replacement_control == "authenticated"
        and type(receipt.gaps) is int
        and type(receipt.successful_old_polls) is int
        and receipt.gaps == receipt.successful_old_polls == 0
    )
