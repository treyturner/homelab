"""Allowlist for public verification and code scanning. The forge must enforce trust externally."""

import re
from pathlib import Path

import pytest
import yaml

WORKFLOW = Path(".github/workflows/verify.yml")
CODEQL = Path(".github/workflows/codeql.yml")
HEAD = "${{ github.event.pull_request.head.sha || github.sha }}"


def validate_workflow(text: str) -> None:
    # Keep "on" and boolean-like strings distinct without YAML 1.1 coercion.
    workflow = yaml.load(text, Loader=yaml.BaseLoader)  # noqa: S506
    assert set(workflow) == {"name", "on", "permissions", "jobs"}
    assert workflow["on"] == {"pull_request": "", "push": {"branches": ["main"]}}
    assert workflow["permissions"] == {"contents": "read"}
    assert set(workflow["jobs"]) == {"verify"}
    job = workflow["jobs"]["verify"]
    assert set(job) == {"runs-on", "timeout-minutes", "steps"}
    assert job["runs-on"] == "ubuntu-26.04"
    assert 0 < int(job["timeout-minutes"]) <= 15
    checkout, setup, verify = job["steps"]
    for step, name in [(checkout, "actions/checkout"), (setup, "astral-sh/setup-uv")]:
        assert set(step) == {"uses", "with"}
        assert re.fullmatch(name + "@[0-9a-f]{40}", step["uses"])
    assert checkout["with"] == {"persist-credentials": "false", "ref": HEAD}
    inputs = setup["with"]
    assert set(inputs) == {"version", "checksum", "enable-cache"}
    assert inputs["enable-cache"] == "false"
    assert re.fullmatch("[0-9a-f]{64}", inputs["checksum"])
    assert re.fullmatch(r"\d+\.\d+\.\d+", inputs["version"])
    assert set(verify) == {"name", "env", "run"}
    assert verify["env"] == {"EXPECTED_SHA": HEAD}
    assert verify["run"].splitlines() == [
        'test "$(git rev-parse HEAD)" = "$EXPECTED_SHA"',
        'echo "Testing $EXPECTED_SHA"',
        "WEBHOST_SMOKE=1 make check",
        "bash tools/gateway-service-smoke.sh",
        "bash tools/development-smoke.sh",
        "bash tools/events-storage-smoke.sh",
    ]


def validate_codeql(text: str) -> None:
    workflow = yaml.load(text, Loader=yaml.BaseLoader)  # noqa: S506
    assert set(workflow) == {"name", "on", "permissions", "jobs"}
    assert workflow["on"] == {
        "pull_request": {"branches": ["main"]},
        "push": {"branches": ["main"]},
        "schedule": [{"cron": "29 10 * * 2"}],
    }
    assert workflow["permissions"] == {}
    assert set(workflow["jobs"]) == {"analyze"}
    job = workflow["jobs"]["analyze"]
    assert set(job) == {"runs-on", "timeout-minutes", "permissions", "strategy", "env", "steps"}
    assert job["runs-on"] == "ubuntu-26.04"
    assert 0 < int(job["timeout-minutes"]) <= 15
    assert job["permissions"] == {"contents": "read", "security-events": "write"}
    assert job["strategy"] == {
        "fail-fast": "false",
        "matrix": {"language": ["python", "actions"]},
    }
    same_repo = "github.event.pull_request.head.repo.full_name == github.repository"
    assert job["env"] == {
        "ANALYSIS_SHA": "${{ "
        + same_repo
        + " && github.event.pull_request.head.sha || github.sha }}",
        "ANALYSIS_REF": "${{ "
        + same_repo
        + " && format('refs/pull/{0}/head', github.event.pull_request.number) || github.ref }}",
    }
    checkout, confirm, init, analyze = job["steps"]
    for step, action in [
        (checkout, "actions/checkout"),
        (init, "github/codeql-action/init"),
        (analyze, "github/codeql-action/analyze"),
    ]:
        assert set(step) == {"uses", "with"}
        assert re.fullmatch(action + "@[0-9a-f]{40}", step["uses"])
    assert init["uses"].split("@")[1] == analyze["uses"].split("@")[1]
    assert checkout["with"] == {"persist-credentials": "false", "ref": "${{ env.ANALYSIS_SHA }}"}
    assert set(confirm) == {"name", "run"}
    assert confirm["run"] == 'test "$(git rev-parse HEAD)" = "$ANALYSIS_SHA"'
    assert init["with"] == {
        "languages": "${{ matrix.language }}",
        "build-mode": "none",
        "queries": "security-extended",
    }
    assert analyze["with"] == {
        "category": "/language:${{ matrix.language }}",
        "ref": "${{ env.ANALYSIS_REF }}",
        "sha": "${{ env.ANALYSIS_SHA }}",
        "upload-database": "false",
    }


def test_hosted_only():
    workflows = Path(".github/workflows")
    assert set(workflows.iterdir()) == {WORKFLOW, CODEQL}
    for forge in (".forgejo", ".gitea"):
        assert not (Path(forge) / "workflows").exists()
    validate_workflow(WORKFLOW.read_text())
    validate_codeql(CODEQL.read_text())


@pytest.mark.parametrize(
    ("original", "unsafe"),
    [
        ("ubuntu-26.04", "self-hosted"),
        ("pull_request:", "pull_request_target:"),
        ("contents: read", "contents: write"),
        ("actions/checkout@", "actions/checkout@main #"),
        ("persist-credentials: false", "persist-credentials: true"),
        ("enable-cache: false", "enable-cache: true"),
        ("make check", "echo ${{ secrets.UNSAFE }}"),
    ],
)
def test_unsafe_workflow_is_rejected(original, unsafe):
    text = WORKFLOW.read_text()
    assert original in text
    with pytest.raises(AssertionError):
        validate_workflow(text.replace(original, unsafe))


@pytest.mark.parametrize(
    ("original", "unsafe"),
    [
        ("ubuntu-26.04", "self-hosted"),
        ("pull_request:", "pull_request_target:"),
        ("contents: read", "contents: write"),
        ("persist-credentials: false", "persist-credentials: true"),
        ("upload-database: false", "upload-database: true"),
    ],
)
def test_codeql_boundary_rejects_unsafe_changes(original, unsafe):
    text = CODEQL.read_text()
    assert original in text
    with pytest.raises(AssertionError):
        validate_codeql(text.replace(original, unsafe))
    validate_codeql(text)


def test_only_synthetic_inventory():
    inventory = Path("examples/inventory/synthetic.yml")
    assert list(inventory.parent.iterdir()) == [inventory]
    assert yaml.safe_load(inventory.read_text()) == {
        "all": {
            "children": {
                "fixtures": {
                    "hosts": {
                        "runner.example.invalid": {
                            "ansible_connection": "local",
                            "fixture_organizations": ["alpha", "beta"],
                        }
                    }
                }
            }
        }
    }
