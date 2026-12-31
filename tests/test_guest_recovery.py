"""Exercise the actual module boundary with a fake inventory and no system changes."""

import hashlib
import runpy
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import ansible.module_utils
import ansible.module_utils.basic
import pytest

from tools.recovery_evidence import Sample, Watch, Window, check

ROLE = Path("ansible/roles/forgejo_runner")
ansible.module_utils.__path__.append(str((ROLE / "module_utils").resolve()))
from ansible.module_utils import runner_bootstrap, runner_state  # noqa: E402


def fixture(raw):
    def run(argv, **opts):
        assert argv[:2] == ["dpkg-query", "-W"]
        assert opts == dict(expand_user_and_vars=False)
        return 0, raw, ""

    return SimpleNamespace(run_command=run, check_mode=False, params={"operation": "bootstrap"})


def inventory(module):
    return runner_state.package_inventory(module, {"docker-ce"})


def test_alternate_arch_does_not_hide_native():
    assert inventory(fixture("other\tamd64\tii \t1\nother\ti386\tii \t2\n")) == {"other": "1"}


def test_package_discovery():
    assert inventory(
        fixture("docker-ce\tamd64\tii \t1\nother\tall\thi \t2\ngone\tall\trc \t2\n")
    ) == {"docker-ce": "1", "other": "2"}
    for raw in ["", "truncated", "docker-ce\ti386\tii \t1", "other\tall\tii \t1\n" * 2]:
        with pytest.raises(ValueError):
            inventory(fixture(raw))


@pytest.mark.parametrize("status", ["iU ", "iF ", "iH ", "iW ", "it ", "iiR", "ii", "i U", "   "])
def test_module_refuses_before_apply(monkeypatch, status):
    module = fixture(f"docker-ce\tamd64\t{status}\t1\n")

    class Refused(Exception):
        pass

    def reject(**response):
        assert response["changed"] is False
        assert "unhealthy dpkg state" in response["msg"]
        assert "docs/guest-recovery.md" in response["msg"]
        raise Refused

    module.fail_json = reject
    monkeypatch.setattr(ansible.module_utils.basic, "AnsibleModule", lambda **_: module)
    monkeypatch.setattr(runner_state, "inspect_host", inventory)
    monkeypatch.setattr(runner_bootstrap, "apply", lambda *_: pytest.fail("attempted mutation"))
    with pytest.raises(Refused):
        runpy.run_path(str(ROLE / "library/runner_preflight.py"), run_name="__main__")


def digest(i):
    return hashlib.sha256(str(i).encode()).hexdigest()


def scenario():
    binding = (digest(0), digest(1), digest(2))
    plan = Window(*binding, 10, 20, digest(3), digest(19), digest(4), digest(5), digest(6), "1")
    watch = Watch(*binding, 9, 21, True, True, True, 0, 0, 1)
    u = ("iU ", "1")
    i = ("ii ", "1")
    phases = [
        ("baseline", 4, None, 7, "audit-clean"),
        ("masked", 4, None, 12, "signed-guarded-install"),
        ("configure", 5, u, 8, "hook-abort"),
        ("failed", 5, u, 9, "apt-failed"),
        ("refusal", 5, u, 9, "unhealthy-dpkg"),
        ("repair-start", 5, u, 13, "named-repair"),
        ("repair", 6, i, 10, "guarded-audit-clean"),
        ("apply", 6, i, 11, "success"),
        ("repeat", 6, i, 11, "unchanged"),
    ]
    rows = [
        Sample(
            *binding,
            t,
            phase,
            digest(vector),
            ce,
            digest(state),
            plan.guard if t in (11, 12, 15) else plan.original_policy,
            True,
            status,
        )
        for t, (phase, vector, ce, state, status) in enumerate(phases, 10)
    ]
    return plan, rows, watch


def test_interruption_evidence():
    plan, rows, watch = scenario()
    check(plan, rows, watch)
    for change in [
        dict(gaps=1),
        dict(activations=1),
        dict(hits=0),
        dict(hits=2),
        dict(start=11),
        dict(end=16),
        dict(boot=digest(99)),
        dict(socket_control=False),
    ]:
        with pytest.raises(ValueError):
            check(plan, rows, replace(watch, **change))
    with pytest.raises(ValueError):
        check(plan, rows[1:], watch)


@pytest.mark.parametrize(
    ("index", "change"),
    [
        (1, dict(masks=False)),
        (1, dict(policy=digest(3))),
        (0, dict(challenge=digest(99))),
        (2, dict(phase="unpack")),
        (2, dict(ce=("ii ", "1"))),
        (3, dict(ce=("iU ", "2"))),
        (3, dict(masks=False)),
        (3, dict(policy="guard")),
        (4, dict(state=digest(99))),
        (4, dict(status="success")),
        (4, dict(at=12)),
        (5, dict(policy=digest(3))),
        (6, dict(policy=digest(19))),
        (5, dict(packages=digest(99))),
        (5, dict(boot=digest(99))),
        (6, dict(target=digest(99))),
        (7, dict(state=digest(99))),
        (7, dict(at=22)),
    ],
)
def test_incomplete_or_inconsistent_receipts(index, change):
    plan, rows, watch = scenario()
    rows[index] = replace(rows[index], **change)
    with pytest.raises(ValueError):
        check(plan, rows, watch)


@pytest.mark.parametrize(
    "residue",
    [
        "etc/forgejo-runner-beta",
        "etc/systemd/user/forgejo-runner-beta.service",
        "state/activation-beta",
    ],
)
def test_bootstrap_refuses_secondary_residue(tmp_path, monkeypatch, residue):
    monkeypatch.setattr(runner_state, "ETC", tmp_path / "etc")
    monkeypatch.setattr(runner_state, "STATE", tmp_path / "state")
    monkeypatch.setattr(runner_state, "inspect_base", lambda _: pytest.fail("continued bootstrap"))
    path = tmp_path / residue
    path.parent.mkdir(parents=True)
    path.symlink_to(tmp_path / "missing")
    with pytest.raises(ValueError, match="existing runner state"):
        runner_state.inspect_host(None)
