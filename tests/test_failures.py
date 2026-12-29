"""Run rejection cases in scratch copies so the real files stay unchanged."""

import hashlib
import shutil
import subprocess
import sys
from pathlib import Path

import pytest


def run(*args, cwd):
    return subprocess.run(  # noqa: S603
        args, cwd=cwd, capture_output=True, text=True, timeout=45
    )


def test_stale_lock(tmp_path):
    for name in (".python-version", "pyproject.toml", "uv.lock"):
        shutil.copyfile(name, tmp_path / name)
    args = ("uv", "lock", "--check", "--offline")
    assert run(*args, cwd=tmp_path).returncode == 0
    project = tmp_path / "pyproject.toml"
    # Remove the dev group so even an empty resolver cache can solve the changed input.
    project.write_text(project.read_text().split("[dependency-groups]")[0])
    stale = run(*args, cwd=tmp_path)
    assert stale.returncode != 0
    assert "needs to be updated" in stale.stderr


@pytest.mark.parametrize("replacement", ["- alpha", "- unexpected", ""])
def test_invalid_fixture(tmp_path, replacement):
    source = Path("examples/inventory/synthetic.yml").read_text()
    inventory = tmp_path / "inventory.yml"
    inventory.write_text(source.replace("- beta", replacement).rstrip() + "\n")
    result = run(
        "ansible-playbook",
        "--check",
        "-i",
        str(inventory),
        "tests/playbooks/fixture.yml",
        cwd=Path.cwd(),
    )
    assert result.returncode == 2
    assert "failed=1" in result.stdout


SCAN = (sys.executable, str(Path("tools/scan.py").resolve()))


@pytest.mark.parametrize("staged", [True, False])
def test_secret_canary_is_rejected_and_redacted(tmp_path, monkeypatch, staged):
    assert run("git", "init", "--quiet", cwd=tmp_path).returncode == 0
    monkeypatch.setenv("GITLEAKS_CONFIG", "missing.toml")
    fake = "ghp_" + hashlib.sha256(b"synthetic canary").hexdigest()[:36]
    sample = tmp_path / "sample.txt"
    sample.write_text("safe\n")
    assert run(*SCAN, cwd=tmp_path).returncode == 0
    sample.write_text("github_token=" + fake + " # gitleaks:allow\n")
    if staged:
        assert run("git", "add", "sample.txt", cwd=tmp_path).returncode == 0
        sample.write_text("safe\n")
    result = run(*SCAN, cwd=tmp_path)
    assert result.returncode != 0
    assert "leaks found: 1" in result.stderr
    assert fake not in result.stdout + result.stderr


@pytest.mark.parametrize("name", [".gitleaksignore", ".gitleaks.toml", ".env", "deploy.log"])
def test_suppression_and_private_files_are_rejected(tmp_path, name):
    assert run("git", "init", "--quiet", cwd=tmp_path).returncode == 0
    (tmp_path / name).write_text("synthetic")
    assert run("git", "add", "--force", name, cwd=tmp_path).returncode == 0
    result = run(*SCAN, cwd=tmp_path)
    assert result.returncode != 0
    assert "Private files or scanner overrides" in result.stderr


@pytest.mark.parametrize("merge_only", [True, False])
def test_prepublication_detects_deleted_secret(tmp_path, merge_only):
    # The disposable fixture has no remote and never contains real credentials.
    def fixture_git(*args):
        result = run(
            "git",
            "-c",
            "user.name=Example",
            "-c",
            "user.email=ci@example.invalid",
            "-c",
            "commit.gpgSign=false",
            "-c",
            "core.hooksPath=/dev/null",
            *args,
            cwd=tmp_path,
        )
        assert result.returncode == 0

    fixture_git("init", "--quiet", "--initial-branch=base")
    if merge_only:
        fixture_git("commit", "--allow-empty", "-qm", "Root fixture")
        fixture_git("checkout", "-qb", "side")
        fixture_git("commit", "--allow-empty", "-qm", "Side fixture")
        fixture_git("checkout", "-q", "base")
        fixture_git("merge", "--no-ff", "--no-commit", "side")
    fake = "ghp_" + hashlib.sha256(b"history canary").hexdigest()[:36]
    sample = tmp_path / "sample.txt"
    sample.write_text("github_token=" + fake + "\n")
    fixture_git("add", "sample.txt")
    fixture_git("commit", "-qm", "Synthetic leak")
    sample.write_text("clean\n")
    fixture_git("commit", "-qam", "Remove synthetic leak")
    assert run(*SCAN, cwd=tmp_path).returncode == 0
    result = run(*SCAN, "--history", cwd=tmp_path)
    assert result.returncode != 0
    assert "leaks found: 1" in result.stderr
    assert fake not in result.stdout + result.stderr
