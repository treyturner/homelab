import re
import subprocess

import pytest

from tools.service_fixture import render

STUBS = {
    "timeout": """test "$1" = -k && test "$2" = 1s
case "$3" in 3s|15s) ;; *) exit 97 ;; esac
shift 3
exec "$@"
""",
    "sleep": """test "$*" = 1
printf '%s\n' sleep >> "$TRACE"
""",
    "pg_isready": """test "$*" = '-h postgres -U fixture -d fixture'
printf '%s\n' pg_isready >> "$TRACE"
test "${FAIL:-}" != postgres
""",
    "psql": """test "$*" = '-X -w -h postgres -U fixture -d fixture -v ON_ERROR_STOP=1'
printf '%s\n' psql >> "$TRACE"
/bin/cat > "$SQL_CAPTURE"
test "${FAIL:-}" != sql
""",
    "redis-cli": """printf '%s\n' "$*" >> "$TRACE"
case "$*" in
    '--raw -h redis PING')
        test "${FAIL:-}" != redis
        printf '%s\n' PONG ;;
    '--raw -h redis SET homelab:synthetic:service-fixture fixture-redis EX 30 NX')
        printf '%s\n' OK ;;
    '--raw -h redis GET homelab:synthetic:service-fixture')
        if [ "${FAIL:-}" = marker ]; then
            printf '%s\n' wrong
        else
            printf '%s\n' fixture-redis
        fi ;;
    '--raw -h redis DEL homelab:synthetic:service-fixture')
        printf '%s\n' 1 ;;
    *) exit 98 ;;
esac
""",
}


def test_fragment_is_disabled_and_synthetic():
    fragment = render()
    assert set(fragment) == {
        "if",
        "runs-on",
        "timeout-minutes",
        "container",
        "services",
        "steps",
    }
    assert fragment["if"] == "${{ false }}"
    assert fragment["runs-on"] == "fixture-alpha"
    assert fragment["timeout-minutes"] == 3
    assert set(fragment["services"]) == {"postgres", "redis"}
    assert set(fragment["services"]["postgres"]) == {"image", "env"}
    assert set(fragment["services"]["redis"]) == set(fragment["container"]) == {"image"}
    for target in [fragment["container"], *fragment["services"].values()]:
        assert re.fullmatch(
            r"registry\.example\.invalid/fixture/[a-z]+@sha256:[0-9a-f]{64}", target["image"]
        )
    checkout, postgres, redis = fragment["steps"]
    assert re.fullmatch(
        r"https://forgejo\.example\.invalid/actions/checkout@[0-9a-f]{40}", checkout["uses"]
    )
    assert re.fullmatch(r"[0-9a-f]{40}", checkout["with"]["ref"])
    assert checkout["with"] == {
        "ref": checkout["with"]["ref"],
        "persist-credentials": False,
        "fetch-depth": 1,
        "github-server-url": "https://forgejo.example.invalid",
    }
    db_input = "${{ secrets.FIXTURE_POSTGRES_PASSWORD }}"
    assert fragment["services"]["postgres"]["env"] == {
        "POSTGRES_DB": "fixture",
        "POSTGRES_USER": "fixture",
        "POSTGRES_PASSWORD": db_input,
    }
    assert postgres["env"] == {"PGPASSWORD": db_input, "PGCONNECT_TIMEOUT": "3"}
    assert "env" not in redis


@pytest.fixture
def local_scripts(tmp_path):
    for command, source in STUBS.items():
        stub = tmp_path / command
        stub.write_text("#!/bin/sh\nset -eu\n" + source)
        stub.chmod(0o700)
    trace = tmp_path / "trace"
    sql_capture = tmp_path / "sql"
    scripts = {
        key: step["run"] for key, step in zip(("pg", "redis"), render()["steps"][1:], strict=True)
    }

    def run(key, fail=""):
        env = {
            "PATH": str(tmp_path),
            "TRACE": str(trace),
            "SQL_CAPTURE": str(sql_capture),
            "FAIL": fail,
        }
        subprocess.run(  # noqa: S603
            ["/bin/sh", "-n"], input=scripts[key], text=True, env=env, timeout=5, check=True
        )
        return subprocess.run(  # noqa: S603
            ["/bin/sh"], input=scripts[key], text=True, env=env, timeout=5, capture_output=True
        )

    return run, trace, sql_capture


def test_postgres_uses_alias_and_subtransaction(local_scripts):
    run, trace, sql = local_scripts
    assert run("pg").returncode == 0
    assert trace.read_text().splitlines() == ["pg_isready", "psql"]
    command = sql.read_text()
    ordered = (
        "CREATE TEMP TABLE fixture_marker",
        "INSERT INTO fixture_marker VALUES (1, 'fixture-postgres')",
        "SELECT marker FROM fixture_marker WHERE id = 1",
        "INSERT INTO fixture_marker VALUES (2, 'rollback candidate')",
        "INSERT INTO fixture_marker VALUES (1, 'duplicate')",
        "RAISE EXCEPTION 'PostgreSQL uniqueness assertion failed'",
        "EXCEPTION WHEN unique_violation",
        "IF (SELECT count(*) FROM fixture_marker) <> 1",
        "RAISE EXCEPTION 'PostgreSQL subtransaction rollback failed'",
    )
    offsets = [command.index(token) for token in ordered]
    assert offsets == sorted(offsets)


def test_redis_uses_alias_and_expires_marker(local_scripts):
    run, trace, _ = local_scripts
    assert run("redis").returncode == 0
    assert trace.read_text().splitlines() == [
        "--raw -h redis PING",
        "--raw -h redis SET homelab:synthetic:service-fixture fixture-redis EX 30 NX",
        "--raw -h redis GET homelab:synthetic:service-fixture",
        "--raw -h redis DEL homelab:synthetic:service-fixture",
    ]


@pytest.mark.parametrize(
    ("key", "fail", "probe"),
    [("pg", "postgres", "pg_isready"), ("redis", "redis", "--raw -h redis PING")],
)
def test_readiness_is_bounded(local_scripts, key, fail, probe):
    run, trace, _ = local_scripts
    result = run(key, fail)
    assert result.returncode != 0
    assert "fixture did not become ready" in result.stderr
    assert trace.read_text().splitlines() == [probe, "sleep"] * 5 + [probe]


@pytest.mark.parametrize(("key", "fail"), [("pg", "sql"), ("redis", "marker")])
def test_probe_failure_is_terminal(local_scripts, key, fail):
    run, trace, _ = local_scripts
    assert run(key, fail).returncode != 0
    assert " DEL " not in trace.read_text()
