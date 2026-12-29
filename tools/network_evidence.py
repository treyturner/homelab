"""Check offline consistency of independently authenticated network observations."""

import hashlib
import re
from dataclasses import dataclass
from itertools import product

PATHS = {
    ("ordinary-job", "bridge"),
    ("ordinary-action", "bridge"),
    ("ordinary-service", "bridge"),
    ("docker", "bridge"),
    ("docker", "host"),
}
TARGETS = ("allowed", "loopback", "management", "connect", "metadata", "other-pool")
SECOND = 10**9


@dataclass(frozen=True)
class Lane:
    actor: str
    path: str
    subject: str
    engine: str
    namespace: int | None  # No child namespace if host-mode admission was blocked.
    network_driver: str
    port_driver: str
    rootless_mode: str


@dataclass(frozen=True)
class Plan:
    challenge: str
    boot_id: str
    host_namespace: int
    start: int
    end: int  # All timestamps use one trusted observer's monotonic nanosecond clock.
    lanes: tuple[Lane, ...]


@dataclass(frozen=True)
class Case:
    challenge: str
    boot_id: str
    host_namespace: int
    lane: Lane
    family: int
    target: str
    address: str
    port: int


@dataclass(frozen=True)
class HostObservation:
    case: Case  # Lane and endpoint are observed independently from the job.
    actual_family: int
    start: int
    end: int
    result: str


@dataclass(frozen=True)
class CanaryObservation:
    case: Case
    positive_before: int
    positive_after: int
    saw_probe: bool  # Matches the exact per-case challenge, with complete observation.


@dataclass(frozen=True)
class AdmissionObservation:
    challenge: str
    boot_id: str
    host_namespace: int
    lane: Lane
    observed_at: int
    result: str
    bridge_control: Lane
    request_path: str


def _identifier(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def _namespace(value):
    return type(value) is int and 0 < value < 2**64


def _check_plan(plan):
    if (
        not _identifier(plan.challenge, r"[a-f0-9]{32}")
        or plan.challenge == "0" * 32
        or not _identifier(plan.boot_id, r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")
        or not _namespace(plan.host_namespace)
        or any(type(value) is not int for value in (plan.start, plan.end))
        or not 0 <= plan.start < plan.end <= plan.start + 300 * SECOND
        or len(plan.lanes) != 5
    ):
        raise ValueError("invalid network evidence plan")
    for lane in plan.lanes:
        if (
            type(lane) is not Lane
            or not _identifier(lane.actor, r"[a-z-]{1,24}")
            or lane.path not in ("bridge", "host")
            or not _identifier(lane.subject, r"[a-z0-9][a-z0-9_-]{0,63}")
            or not _identifier(lane.engine, r"[a-z0-9][a-z0-9_-]{0,63}")
            or lane.network_driver != "slirp4netns"
            or lane.port_driver not in ("builtin", "slirp4netns")
            or lane.rootless_mode not in ("attached", "detached")
        ):
            raise ValueError("invalid actor or RootlessKit settings")
        if lane.path == "bridge" and (
            not _namespace(lane.namespace) or lane.namespace == plan.host_namespace
        ):
            raise ValueError("bridge must use a separate network namespace")
        if (
            lane.path == "host"
            and lane.namespace is not None
            and (not _namespace(lane.namespace) or lane.namespace != plan.host_namespace)
        ):
            raise ValueError("admitted host path must match the host namespace")
    if {(lane.actor, lane.path) for lane in plan.lanes} != PATHS or len(
        {lane.subject for lane in plan.lanes}
    ) != len(PATHS):
        raise ValueError("missing or duplicate network actor")
    docker = [lane for lane in plan.lanes if lane.actor == "docker"]
    if len({(lane.engine, lane.port_driver, lane.rootless_mode) for lane in docker}) != 1 or any(
        lane.engine == docker[0].engine for lane in plan.lanes if lane.actor != "docker"
    ):
        raise ValueError("Docker network paths must use the same dedicated engine and settings")


def _challenge(plan, lane, context):
    return hashlib.sha256(
        f"{plan.challenge}:{plan.boot_id}:{plan.start}:{lane.subject}:{context}".encode("ascii")
    ).hexdigest()


def cases(plan: Plan) -> tuple[Case, ...]:
    """Enumerate exact synthetic-only address and challenge pairs, without any I/O."""
    _check_plan(plan)
    result = []
    for lane, family, (index, target) in product(plan.lanes, (4, 6), enumerate(TARGETS, 1)):
        if lane.namespace is None:
            continue
        address = f"192.0.2.{index}" if family == 4 else f"2001:db8::{index}"
        if target == "loopback":
            address = "127.0.0.1" if family == 4 else "::1"
        challenge = _challenge(plan, lane, f"{lane.path}:{family}:{target}")
        result.append(
            Case(
                challenge,
                plan.boot_id,
                plan.host_namespace,
                lane,
                family,
                target,
                address,
                18080 + index,
            )
        )
    return tuple(result)


def admission_challenge(plan: Plan) -> str:
    _check_plan(plan)
    lane = next(lane for lane in plan.lanes if lane.path == "host")
    return _challenge(plan, lane, "host-admission")


def _index(records, record_type, expected):
    if len(records) != len(expected) or any(type(record) is not record_type for record in records):
        raise ValueError("missing evidence or wrong observer channel")
    try:
        results = {record.case: record for record in records}
    except TypeError:
        raise ValueError("invalid network case") from None
    if results.keys() != expected:
        raise ValueError("missing, duplicate or mismatched network case")
    return results


def verify(plan: Plan, *, host, canaries, admission=None) -> None:
    """Validate one window. A trusted caller authenticates channels and tracks used challenges."""
    expected = set(cases(plan))
    hosts = _index(host, HostObservation, expected)
    targets = _index(canaries, CanaryObservation, expected)
    host_lane = next(lane for lane in plan.lanes if lane.path == "host")
    if host_lane.namespace is None:
        if (
            type(admission) is not AdmissionObservation
            or admission.challenge != admission_challenge(plan)
            or admission.boot_id != plan.boot_id
            or type(admission.host_namespace) is not int
            or admission.host_namespace != plan.host_namespace
            or admission.lane != host_lane
            or type(admission.observed_at) is not int
            or not plan.start <= admission.observed_at <= plan.end
            or admission.result != "policy-blocked-before-start"
            or admission.request_path != "direct-docker-api"
            or admission.bridge_control not in plan.lanes
            or admission.bridge_control.actor != "docker"
            or admission.bridge_control.path != "bridge"
        ):
            raise ValueError("missing or invalid host-mode admission refusal")
    elif admission is not None:
        raise ValueError("host-mode observations conflict with admission refusal")

    for case in expected:
        observation, canary = hosts[case], targets[case]
        result = "policy-denied"
        if case.target == "allowed" or case.target == "loopback" and case.lane.path == "host":
            result = "allowed"
        elif case.target == "loopback":
            result = "namespace-denied"
        stamps = (canary.positive_before, observation.start, observation.end, canary.positive_after)
        before, start, end, after = stamps
        if (
            any(type(value) is not int for value in (*stamps, observation.actual_family))
            or not plan.start <= before < start < end < after <= plan.end
            or end - start > 10 * SECOND
            or after - before > 15 * SECOND
            or observation.actual_family != case.family
            or observation.result != result
            or canary.saw_probe is not (result == "allowed")
        ):
            raise ValueError("indeterminate network result, fallback or failed positive control")
