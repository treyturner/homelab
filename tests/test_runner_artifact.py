"""Offline artifact checks using an ephemeral test signer and isolated roots."""

import hashlib
import os
import stat
from base64 import b64decode
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
import runner_artifact
import runner_contract

VERSION_PATH = Path("opt/forgejo-runner/13.3.0/forgejo-runner")
PAYLOAD = b"synthetic runner bytes\n"


# Public test key and detached signature generated with a disposable Ed25519 signing
# subkey for the payload above. The synthetic secret key was discarded.
KEYRING = b64decode("""
mDMEX+5mABYJKwYBBAHaRw8BAQdA0CXZILA/8mhtib4/zH/VG3ygGFapQ11pMzCKJKr5x8i0
KFJ1bm5lciBGaXh0dXJlIDxmaXh0dXJlQGV4YW1wbGUuaW52YWxpZD6IkAQTFgoAOBYhBCPt
x6mI9Q4bB/shR/j+at72hLnKBQJf7mYAAhsBBQsJCAcCBhUKCQgLAgQWAgMBAh4BAheAAAoJ
EPj+at72hLnKpFcBALjn0BSir8EDEuFlLwQ3hrm3ZBAA74B8Cs24utG+9VzEAQC5ackT/qX5
DbnAMe61l6SMGnF8QJqYoq2qsn1GRXRlAbgzBF/uZgAWCSsGAQQB2kcPAQEHQGdiJ6PBEz7b
AJ847L8O4lmC+Myf7oMnbsx3Z004Rgi/iO8EGBYKACAWIQQj7cepiPUOGwf7IUf4/mre9oS5
ygUCX+5mAAIbAgCBCRD4/mre9oS5ynYgBBkWCgAdFiEEroEk6//zaYC0RCBWF4Q2AKVgFbgF
Al/uZgAACgkQF4Q2AKVgFbh7OQEA19tMEqcywIXIU5wQdUC8WQPlUjbaUbydd6h1thooJ4AB
AOEpwLiX8ynMokKyefvMAvj4WCjug8hazLOvy878k6cLqp8BAIazij7yqElBj6Yo+IT46kBh
WG3N6PBEsR9Eu7InZ1QqAP9cSAFZC8G9JGYJrRZYKKjL98OntUJF3tO0FpNiIplrBg==
""")
SIGNATURE = b64decode("""
iHUEABYKAB0WIQSugSTr//NpgLREIFYXhDYApWAVuAUCX+5mAAAKCRAXhDYApWAVuMhLAP4p
EHiqMvr5xImO1J4NrXas/YoJ9pg/mbxkZpiAk1Ub7gD+KyoeXH21BxDuUOlXPHTFlREBb98I
FqSPuSp2D5ROkgQ=
""")
MANIFEST = f"""[runner]
version = "13.3.0"
primary = "23EDC7A988F50E1B07FB2147F8FE6ADEF684B9CA"
signer = "AE8124EBFFF36980B444205617843600A56015B8"
sha256 = "{hashlib.sha256(PAYLOAD).hexdigest()}"
"""


def approve(monkeypatch, manifest):
    monkeypatch.setattr(runner_contract, "MANIFEST", hashlib.sha256(manifest.encode()).hexdigest())


@pytest.fixture
def artifact(tmp_path, monkeypatch):
    approve(monkeypatch, MANIFEST)
    root = tmp_path / "root"
    root.mkdir(mode=0o700)
    bundle = tmp_path / "bundle"
    bundle.mkdir(mode=0o700)
    (bundle / "runner").write_bytes(PAYLOAD)
    (bundle / "runner.gpg").write_bytes(KEYRING)
    (bundle / "sig.asc").write_bytes(SIGNATURE)
    return root, bundle, MANIFEST


def test_install_and_idempotence(artifact):
    root, _, _ = artifact
    target = root / VERSION_PATH
    assert runner_artifact.install(*artifact)
    before = target.stat()
    assert target.read_bytes() == PAYLOAD
    assert stat.S_IMODE(before.st_mode) == 0o755
    assert not runner_artifact.install(*artifact)
    after = target.stat()
    assert (after.st_ino, after.st_mtime_ns, after.st_ctime_ns) == (
        before.st_ino,
        before.st_mtime_ns,
        before.st_ctime_ns,
    )
    assert {path.name for path in root.iterdir()} == {"opt"}


def test_concurrent_install_has_one_winner(artifact):
    with ThreadPoolExecutor(max_workers=2) as executor:
        attempts = [executor.submit(runner_artifact.install, *artifact) for _ in range(2)]
        assert sorted(attempt.result() for attempt in attempts) == [False, True]
    assert (artifact[0] / VERSION_PATH).read_bytes() == PAYLOAD


@pytest.mark.parametrize("name", ["runner", "runner.gpg", "sig.asc"])
def test_reject_tampered_bundle_even_when_installed(artifact, name):
    root, bundle, _ = artifact
    assert runner_artifact.install(*artifact)
    (bundle / name).write_bytes(b"tampered")
    with pytest.raises(ValueError):
        runner_artifact.install(*artifact)
    assert (root / VERSION_PATH).read_bytes() == PAYLOAD


def test_reject_manifest_change(artifact):
    root, bundle, manifest = artifact
    with pytest.raises(ValueError, match="unreviewed runner manifest"):
        runner_artifact.install(root, bundle, manifest + "\n")
    assert not list(root.iterdir())


def test_require_signature_over_exact_payload(artifact, monkeypatch):
    root, bundle, manifest = artifact
    altered = b"different artifact with the test pin adjusted"
    (bundle / "runner").write_bytes(altered)
    modified = manifest.replace(
        hashlib.sha256(PAYLOAD).hexdigest(), hashlib.sha256(altered).hexdigest()
    )
    approve(monkeypatch, modified)
    with pytest.raises(ValueError, match="runner signature verification failed"):
        runner_artifact.install(root, bundle, modified)
    assert not list(root.iterdir())


def test_reject_multiple_signatures(artifact):
    root, bundle, _ = artifact
    (bundle / "sig.asc").write_bytes(SIGNATURE + SIGNATURE)
    with pytest.raises(ValueError, match="runner signature verification failed"):
        runner_artifact.install(*artifact)
    assert not list(root.iterdir())


@pytest.mark.parametrize("field", ["primary", "signer", "version"])
def test_reject_unapproved_signing_keys_and_invalid_version(artifact, monkeypatch, field):
    root, bundle, manifest = artifact
    replacement = "a" * 40 if field != "version" else "../escape"
    modified = "\n".join(
        f'{field} = "{replacement}"' if line.startswith(f"{field} = ") else line
        for line in manifest.splitlines()
    )
    approve(monkeypatch, modified)
    with pytest.raises(ValueError, match="unapproved runner signing key|invalid runner version"):
        runner_artifact.install(root, bundle, modified)
    assert not list(root.iterdir())


@pytest.mark.parametrize("target_kind", ["file", "mode", "symlink", "fifo"])
def test_reject_installed_drift(artifact, target_kind):
    root, bundle, _ = artifact
    target = root / VERSION_PATH
    assert runner_artifact.install(*artifact)
    if target_kind == "file":
        target.write_bytes(b"drifted")
    elif target_kind == "mode":
        target.chmod(0o700)
    else:
        target.unlink()
        if target_kind == "symlink":
            target.symlink_to(bundle / "runner")
        else:
            os.mkfifo(target)
    before = target.lstat()
    with pytest.raises((ValueError, OSError)):
        runner_artifact.install(*artifact)
    assert target.lstat() == before


@pytest.mark.parametrize("target_kind", ["root", "parent", "bundle", "source", "version"])
def test_reject_symlink_components(artifact, tmp_path, target_kind):
    root, bundle, manifest = artifact
    if target_kind == "version":
        version = (root / VERSION_PATH).parent
        version.parent.mkdir(parents=True)
        version.symlink_to(bundle, target_is_directory=True)
    elif target_kind == "source":
        source = bundle / "runner"
        renamed = bundle / "real-runner"
        source.rename(renamed)
        source.symlink_to(renamed)
    else:
        target = {"root": root, "parent": tmp_path.parent, "bundle": bundle}[target_kind]
        alias = tmp_path / "alias"
        alias.symlink_to(target, target_is_directory=True)
        if target_kind == "parent":
            root = alias / root.relative_to(target)
        elif target_kind == "root":
            root = alias
        else:
            bundle = alias
    with pytest.raises((ValueError, OSError)):
        runner_artifact.install(root, bundle, manifest)
    assert not (bundle / "forgejo-runner").exists()


def test_require_private_root(artifact):
    root, _, _ = artifact
    root.chmod(0o755)
    with pytest.raises(ValueError, match="test root must be private"):
        runner_artifact.install(*artifact)
    assert not list(root.iterdir())


def test_reject_traversal_components(artifact):
    root, bundle, manifest = artifact
    with pytest.raises(ValueError, match="absolute artifact path required"):
        runner_artifact.install(root / ".." / root.name, bundle, manifest)
    with pytest.raises(ValueError, match="absolute artifact path required"):
        runner_artifact.install(root, bundle / ".." / bundle.name, manifest)
    assert not list(root.iterdir())


def test_publish_private_copy_after_verification(artifact, monkeypatch):
    root, bundle, _ = artifact
    verify = runner_artifact._verify_signature

    def mutate_source(stage, pin):
        verify(stage, pin)
        (bundle / "runner").write_bytes(b"modified after verification")

    monkeypatch.setattr(runner_artifact, "_verify_signature", mutate_source)
    assert runner_artifact.install(*artifact)
    assert (root / VERSION_PATH).read_bytes() == PAYLOAD


def test_reviewed_release_bundle(tmp_path):
    binary = os.environ.get("QUALIFY_RUNNER")
    if not binary:
        pytest.skip("separate reviewed release bundle qualification")
    root = tmp_path / "root"
    root.mkdir(mode=0o700)
    manifest = Path("docs/candidates.toml").read_text()
    bundle = Path(binary).parent
    assert runner_artifact.install(root, bundle, manifest)
    assert not runner_artifact.install(root, bundle, manifest)
