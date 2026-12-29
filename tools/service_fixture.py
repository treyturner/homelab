"""Render one disabled synthetic Forgejo job fragment to stdout as JSON.

Private qualification requires per-run unique markers and an approved delivery
mechanism for the isolated database password.
"""

import json

REGISTRY = "registry.example.invalid"
DB_INPUT = "${{ secrets.FIXTURE_POSTGRES_PASSWORD }}"
ACTION_SHA = "0123456789abcdef0123456789abcdef01234567"
FIXTURE_SHA = "89abcdef0123456789abcdef0123456789abcdef"

POSTGRES = """set -eu
attempt=0
until timeout -k 1s 3s pg_isready -h postgres -U fixture -d fixture >/dev/null 2>&1; do
    attempt=$((attempt + 1))
    if [ "$attempt" -ge 6 ]; then
        echo "PostgreSQL fixture did not become ready" >&2
        exit 1
    fi
    sleep 1
done
timeout -k 1s 15s psql -X -w -h postgres -U fixture -d fixture -v ON_ERROR_STOP=1 <<'SQL'
SET statement_timeout = '3s';
CREATE TEMP TABLE fixture_marker (id integer PRIMARY KEY, marker text NOT NULL);
INSERT INTO fixture_marker VALUES (1, 'fixture-postgres');
DO $fixture$
BEGIN
    IF (SELECT marker FROM fixture_marker WHERE id = 1) IS DISTINCT FROM 'fixture-postgres' THEN
        RAISE EXCEPTION 'PostgreSQL marker readback failed';
    END IF;
    BEGIN
        INSERT INTO fixture_marker VALUES (2, 'rollback candidate');
        INSERT INTO fixture_marker VALUES (1, 'duplicate');
        RAISE EXCEPTION 'PostgreSQL uniqueness assertion failed';
    EXCEPTION WHEN unique_violation THEN
        NULL;
    END;
    IF (SELECT count(*) FROM fixture_marker) <> 1
       OR (SELECT marker FROM fixture_marker WHERE id = 1) IS DISTINCT FROM 'fixture-postgres' THEN
        RAISE EXCEPTION 'PostgreSQL subtransaction rollback failed';
    END IF;
END;
$fixture$;
SQL
"""

REDIS = """set -eu
redis_command() {
    timeout -k 1s 3s redis-cli --raw -h redis "$@"
}
attempt=0
until reply=$(redis_command PING 2>/dev/null) && [ "$reply" = PONG ]; do
    attempt=$((attempt + 1))
    if [ "$attempt" -ge 6 ]; then
        echo "Redis fixture did not become ready" >&2
        exit 1
    fi
    sleep 1
done
key=homelab:synthetic:service-fixture
reply=$(redis_command SET "$key" fixture-redis EX 30 NX)
test "$reply" = OK
reply=$(redis_command GET "$key")
test "$reply" = fixture-redis
reply=$(redis_command DEL "$key")
test "$reply" = 1
"""


def render():
    """Build a fresh inert fragment without accepting operational inputs."""
    return {
        "if": "${{ false }}",
        "runs-on": "fixture-alpha",
        "timeout-minutes": 3,
        "container": {"image": f"{REGISTRY}/fixture/job@sha256:" + "a" * 64},
        "services": {
            "postgres": {
                "image": f"{REGISTRY}/fixture/postgres@sha256:" + "b" * 64,
                "env": {
                    "POSTGRES_DB": "fixture",
                    "POSTGRES_USER": "fixture",
                    "POSTGRES_PASSWORD": DB_INPUT,
                },
            },
            "redis": {"image": f"{REGISTRY}/fixture/redis@sha256:" + "c" * 64},
        },
        "steps": [
            {
                "name": "Synthetic checkout placeholder",
                "uses": f"https://forgejo.example.invalid/actions/checkout@{ACTION_SHA}",
                "with": {
                    "ref": FIXTURE_SHA,
                    "persist-credentials": False,
                    "fetch-depth": 1,
                    "github-server-url": "https://forgejo.example.invalid",
                },
            },
            {
                "name": "Exercise PostgreSQL fixture",
                "shell": "sh",
                "env": {"PGPASSWORD": DB_INPUT, "PGCONNECT_TIMEOUT": "3"},
                "run": POSTGRES,
            },
            {"name": "Exercise Redis fixture", "shell": "sh", "run": REDIS},
        ],
    }


if __name__ == "__main__":
    print(json.dumps(render(), indent=2))
