"""Offline safety checks for a disabled example. No Docker or database access."""

import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

JOB = yaml.safe_load(Path("examples/forgejo-job.yml").read_text())
CHECKOUT, GUARD, DATABASE = JOB["steps"]


def test_example_is_inert_and_pinned():
    assert set(JOB) == {"if", "runs-on", "timeout-minutes", "container", "services", "steps"}
    assert JOB["if"] == "${{ false }}" and JOB["runs-on"] == "fixture-alpha"
    assert 0 < JOB["timeout-minutes"] <= 3
    assert set(JOB["services"]) == {"postgres"}
    pg = JOB["services"]["postgres"]
    assert set(pg) == {"image", "env"} and set(JOB["container"]) == {"image"}
    for target in (pg, JOB["container"]):
        assert re.fullmatch(
            r"registry\.example\.invalid/[a-z]+@sha256:[a-f0-9]{64}", target["image"]
        )
    assert re.fullmatch(
        r"https://forgejo\.example\.invalid/actions/checkout@[a-f0-9]{40}", CHECKOUT["uses"]
    )
    assert CHECKOUT["with"]["persist-credentials"] is False
    assert CHECKOUT["with"]["github-server-url"] == "https://forgejo.example.invalid"
    assert re.fullmatch("[a-f0-9]{40}", CHECKOUT["with"]["ref"])
    assert GUARD["env"]["EXPECTED_SHA"] == CHECKOUT["with"]["ref"]
    db_input = "${{ secrets.FIXTURE_POSTGRES_PASSWORD }}"
    assert pg["env"]["POSTGRES_PASSWORD"] == DATABASE["env"]["PGPASSWORD"] == db_input


@pytest.mark.parametrize("step", [GUARD, DATABASE])
def test_shell_syntax(step):
    shellcheck = Path(sys.executable).with_name("shellcheck")
    subprocess.run(  # noqa: S603
        [shellcheck, "-s", step["shell"], "-"], input=step["run"], text=True, check=True, timeout=5
    )


def run(step, directory, **env):
    return subprocess.run(  # noqa: S603
        ["/bin/sh"],
        input=step["run"],
        env={"PATH": str(directory), **env},
        text=True,
        capture_output=True,
        timeout=5,
    )


def stub(path, script):
    path.write_text("#!/bin/sh\nset -eu\n" + script + "\n")
    path.chmod(0o700)


def test_wrong_revision_and_daemon_endpoint_fail(tmp_path):
    stub(tmp_path / "git", 'echo "$HEAD_SHA"')
    for head, endpoint, code in [
        ("wrong", "", 2),
        (GUARD["env"]["EXPECTED_SHA"], "unix:///unexpected", 3),
    ]:
        result = run(GUARD, tmp_path, **GUARD["env"], HEAD_SHA=head, DOCKER_HOST=endpoint)
        assert result.returncode == code


@pytest.mark.parametrize(
    ("reply", "status", "success"), [("1", 0, True), ("0", 0, False), ("1", 1, False)]
)
def test_database_requires_successful_readback(tmp_path, reply, status, success):
    (tmp_path / "timeout").symlink_to("/usr/bin/timeout")
    stub(tmp_path / "sleep", ":")
    stub(
        tmp_path / "psql",
        """
case " $* " in *" -h postgres "*) ;; *) exit 2 ;; esac
echo attempt >> "$TRACE"
echo "$REPLY"
exit "$STATUS"
""",
    )
    trace = tmp_path / "calls"
    result = run(DATABASE, tmp_path, REPLY=reply, STATUS=str(status), TRACE=str(trace))
    assert result.returncode == (0 if success else 1)
    assert len(trace.read_text().splitlines()) == (1 if success else 6)
