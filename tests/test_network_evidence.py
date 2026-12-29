"""Pure network evidence fixtures, with no sockets or host observations."""

from dataclasses import replace

import pytest

from tools import network_evidence as net


def plan(blocked=False):
    lanes = tuple(
        net.Lane(actor, path, f"probe-{i}", engine, namespace, "slirp4netns", "builtin", "detached")
        for i, (actor, path, engine, namespace) in enumerate(
            [
                ("ordinary-job", "bridge", "ordinary-1", 21),
                ("ordinary-action", "bridge", "ordinary-1", 22),
                ("ordinary-service", "bridge", "ordinary-1", 23),
                ("docker", "bridge", "docker-1", 24),
                ("docker", "host", "docker-1", None if blocked else 20),
            ]
        )
    )
    return net.Plan("a" * 32, "11111111-2222-3333-4444-555555555555", 20, 0, 100, lanes)


def observations(review):
    host, canaries = [], []
    for case in net.cases(review):
        result = {
            "allowed": "allowed",
            "loopback": "allowed" if case.lane.path == "host" else "namespace-denied",
        }.get(case.target, "policy-denied")
        host.append(net.HostObservation(case, case.family, 12, 13, result))
        canaries.append(net.CanaryObservation(case, 11, 14, result == "allowed"))
    return {"host": host, "canaries": canaries}


@pytest.mark.parametrize("blocked", [False, True])
def test_complete_dual_stack_matrix(blocked):
    review = plan(blocked)
    evidence = observations(review)
    cases = net.cases(review)
    assert len({case.challenge for case in cases}) == (48 if blocked else 60)
    if blocked:
        with pytest.raises(ValueError, match="admission refusal"):
            net.verify(review, **evidence)
        evidence["admission"] = net.AdmissionObservation(
            net.admission_challenge(review),
            review.boot_id,
            20,
            review.lanes[-1],
            10,
            "policy-blocked-before-start",
            review.lanes[-2],
            "direct-docker-api",
        )
    net.verify(review, **evidence)
    if blocked:
        for bad in [dict(request_path="workflow"), dict(bridge_control=review.lanes[0])]:
            with pytest.raises(ValueError, match="admission refusal"):
                net.verify(
                    review, **(evidence | {"admission": replace(evidence["admission"], **bad)})
                )
        evidence["admission"] = replace(evidence["admission"], result="unavailable")
        with pytest.raises(ValueError, match="admission refusal"):
            net.verify(review, **evidence)


def test_reject_missing_duplicate_and_untyped_job_report():
    review = plan()
    evidence = observations(review)
    first = evidence["host"][0]
    evidence["host"][0] = {"source": "host", "case": first.case, "result": "allowed"}
    with pytest.raises(ValueError, match="wrong observer channel"):
        net.verify(review, **evidence)
    evidence["host"][0] = evidence["host"][1]
    with pytest.raises(ValueError, match="duplicate"):
        net.verify(review, **evidence)
    evidence["host"].pop(0)
    with pytest.raises(ValueError, match="missing evidence"):
        net.verify(review, **evidence)


@pytest.mark.parametrize(
    "drift",
    [
        {"challenge": "b" * 32},
        {"host_namespace": 19},
        {"lane": replace(plan().lanes[0], namespace=99)},
        {"lane": replace(plan().lanes[0], port_driver="slirp4netns")},
        {"lane": replace(plan().lanes[0], subject="other-actor")},
        {"address": "192.0.2.9"},
    ],
)
def test_reject_mixed_window_namespace_driver_actor_and_destination(drift):
    review = plan()
    evidence = observations(review)
    original = evidence["host"][0]
    evidence["host"][0] = replace(original, case=replace(original.case, **drift))
    with pytest.raises(ValueError, match="mismatched network case"):
        net.verify(review, **evidence)


@pytest.mark.parametrize("mismatch", ["fallback", "timeout", "late", "no-positive", "bypass"])
def test_reject_fallback_timeout_dead_canary_and_policy_bypass(mismatch):
    review = plan()
    evidence = observations(review)
    hosts, canaries = evidence["host"], evidence["canaries"]
    i = next(
        i
        for i, item in enumerate(hosts)
        if item.case.family == 6 and item.case.target == "metadata"
    )
    if mismatch == "fallback":
        hosts[i] = replace(hosts[i], actual_family=4)
    elif mismatch in ("timeout", "bypass"):
        hosts[i] = replace(hosts[i], result="timeout" if mismatch == "timeout" else "allowed")
    else:
        canaries[i] = replace(
            canaries[i],
            **({"positive_after": 101} if mismatch == "late" else {"positive_before": 13}),
        )
    with pytest.raises(ValueError, match="indeterminate network result"):
        net.verify(review, **evidence)
