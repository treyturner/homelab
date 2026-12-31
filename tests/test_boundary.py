"""Small allowlist for the one public job. The forge must enforce trust externally."""

import re
from pathlib import Path

import pytest
import yaml

WORKFLOW = Path(".github/workflows/verify.yml")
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
        "bash tools/development-smoke.sh",
    ]


def test_hosted_only():
    workflows = Path(".github/workflows")
    assert list(workflows.iterdir()) == [WORKFLOW]
    for forge in (".forgejo", ".gitea"):
        assert not (Path(forge) / "workflows").exists()
    validate_workflow(WORKFLOW.read_text())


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
