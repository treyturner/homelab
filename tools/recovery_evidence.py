"""Offline consistency check for one interrupted configuration. Cannot authorize repair."""

import re
from dataclasses import dataclass

from runner_contract import require


@dataclass(frozen=True)
class Window:
    # Target digest covers guest, inventory, image, harness, role and transaction.
    target: str
    boot: str
    challenge: str
    start: int
    deadline: int
    original_policy: str
    guard: str
    before: str
    interrupted: str
    complete: str
    version: str


@dataclass(frozen=True)
class Sample:
    target: str
    boot: str
    challenge: str
    at: int
    phase: str
    packages: str  # digest of the complete package/architecture/status/version vector
    ce: tuple[str, str] | None
    state: str  # observed guest digest excluding timestamps and observer output
    policy: str
    masks: bool
    status: str


@dataclass(frozen=True)
class Watch:
    target: str
    boot: str
    challenge: str
    start: int
    end: int
    exec_control: bool
    socket_control: bool
    unit_control: bool
    gaps: int
    activations: int
    hits: int


def check(window, samples, watch):
    """Consume independent private observer receipts. Check this boot only."""
    w = window
    vectors = w.before, w.interrupted, w.complete
    digests = (*vectors, w.target, w.boot, w.original_policy, w.guard, w.challenge)
    require(all(re.fullmatch("[a-f0-9]{64}", x) for x in digests), "invalid binding")
    require(
        w.original_policy != w.guard and len(set(vectors)) == 3 and w.version.strip(),
        "incomplete package plan",
    )
    require(type(w.start) is int and type(w.deadline) is int and w.start < w.deadline, "window")
    binding = w.target, w.boot, w.challenge
    require(
        (watch.target, watch.boot, watch.challenge) == binding
        and type(watch.start) is int
        and type(watch.end) is int
        and watch.start <= w.start < watch.end
        and all(x is True for x in (watch.exec_control, watch.socket_control, watch.unit_control))
        and all(type(x) is int for x in (watch.gaps, watch.activations, watch.hits))
        and (watch.gaps, watch.activations, watch.hits) == (0, 0, 1),
        "activation or observer failure",
    )
    unpacked = ("iU ", w.version)
    installed = ("ii ", w.version)
    expected = [
        ("baseline", w.before, None, "audit-clean"),
        ("masked", w.before, None, "signed-guarded-install"),
        ("configure", w.interrupted, unpacked, "hook-abort"),
        ("failed", w.interrupted, unpacked, "apt-failed"),
        ("refusal", w.interrupted, unpacked, "unhealthy-dpkg"),
        ("repair-start", w.interrupted, unpacked, "named-repair"),
        ("repair", w.complete, installed, "guarded-audit-clean"),
        ("apply", w.complete, installed, "success"),
        ("repeat", w.complete, installed, "unchanged"),
    ]
    require(len(samples) == len(expected), "missing or extra phase")
    last = w.start - 1
    for row, (phase, packages, ce, status) in zip(samples, expected, strict=True):
        require(
            (row.target, row.boot, row.challenge) == binding
            and type(row.at) is int
            and last < row.at <= min(w.deadline, watch.end)
            and (row.phase, row.packages, row.ce, row.status) == (phase, packages, ce, status)
            and row.policy
            == (w.guard if phase in ("masked", "configure", "repair-start") else w.original_policy)
            and (phase == "baseline" or row.masks is True)
            and re.fullmatch("[a-f0-9]{64}", row.state),
            "unexpected phase evidence",
        )
        last = row.at
    require(samples[3].state == samples[4].state, "refusal changed guest")
    require(samples[7].state == samples[8].state, "repeat changed guest")
