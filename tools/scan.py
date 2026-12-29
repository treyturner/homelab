"""Scan the worktree and index separately, with optional full HEAD history."""

import argparse
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1] / ".tools/gitleaks"
DENIED = {"private", "inventories", ".gitleaks.toml", ".gitleaksignore"}


def git(*args: str) -> bytes:
    return subprocess.check_output(["git", *args])  # noqa: S603,S607


def validate(path: Path) -> None:
    if (
        DENIED.intersection(path.parts)
        or path.name.startswith(".env")
        or path.suffix in {".key", ".pem", ".log", ".kubeconfig"}
    ):
        raise SystemExit("Private files or scanner overrides in publication set")


def snapshots(root: Path) -> None:
    # Read the actual index blobs, including files staged on an unborn branch.
    for entry in git("ls-files", "--stage", "-z").split(b"\0"):
        if not entry:
            continue
        metadata, name = entry.split(b"\t", 1)
        mode, oid, stage = metadata.split()
        if mode not in (b"100644", b"100755") or stage != b"0":
            raise SystemExit("Non-regular file or unresolved index entry")
        path = Path(os.fsdecode(name))
        validate(path)
        target = root / "index" / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(git("cat-file", "blob", oid.decode()))

    for name in git("ls-files", "-co", "--exclude-standard", "-z").split(b"\0"):
        if not name:
            continue
        path = Path(os.fsdecode(name))
        validate(path)
        if path.resolve() != Path.cwd() / path or not path.is_file():
            raise SystemExit("Expected a regular working file without symlinks")
        target = root / "working" / path
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, target)


def scan(history: bool) -> None:
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        config = root / "defaults.toml"
        config.write_text("[extend]\nuseDefault = true\n")
        ignore = root / "empty-ignore"
        ignore.touch()
        files = root / "files"
        files.mkdir()
        snapshots(files)
        flags = [
            "--redact",
            "--no-banner",
            "--ignore-gitleaks-allow",
            "--config",
            str(config),
            "--gitleaks-ignore-path",
            str(ignore),
        ]
        env = {k: v for k, v in os.environ.items() if not k.startswith("GITLEAKS_")}
        subprocess.run([TOOL, "dir", *flags, files], check=True, env=env)  # noqa: S603
        if history:
            if git("rev-parse", "--is-shallow-repository").strip() != b"false":
                raise SystemExit("Full history required before publication")
            git("rev-parse", "--verify", "HEAD")
            subprocess.run(  # noqa: S603
                [TOOL, "git", *flags, "--log-opts=--diff-merges=first-parent HEAD", "."],
                check=True,
                env=env,
            )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--history", action="store_true")
    scan(parser.parse_args().history)
