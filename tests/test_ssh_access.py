"""Exercise the SSH access entry point with inert public-format test data."""

import base64
import hashlib
import subprocess

import yaml


def fixture(value):
    blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + bytes([value]) * 32
    return "ssh-ed25519 " + base64.b64encode(blob).decode() + " example"


def test_grants(tmp_path):
    grant = tmp_path / "ssh-grants.yml"
    directory = tmp_path / "keys/ssh"
    directory.mkdir(parents=True)
    pub = directory / "operator.pub"
    pub.write_text(fixture(2) + "\n")
    inventory = tmp_path / "hosts.yml"
    inventory.write_text(
        "all:\n  hosts:\n    alpha: {ansible_connection: local}\n"
        "    beta: {ansible_connection: local}\n"
    )
    stage = tmp_path / "access-stage"
    auth = stage / "ops/.ssh/authorized_keys"
    auth.parent.mkdir(parents=True)
    old = fixture(1)
    fingerprint = base64.b64encode(hashlib.sha256(base64.b64decode(old.split()[1])).digest())
    retire = {"account": "ops", "fingerprint": "SHA256:" + fingerprint.decode().rstrip("=")}
    original = "# bootstrap\n" + old + "\n" + "restrict " + fixture(3) + "\n"
    auth.write_text(original)
    grant.write_text("alpha: {ops: [operator]}\n")

    def run(host="alpha", removal=None, check=False, success=True):
        args = {"access_root": str(tmp_path), "access_stage": str(stage)}
        if removal:
            args["access_retire"] = removal
        options = tmp_path / "options.yml"
        options.write_text(yaml.safe_dump(args))
        command = [
            "ansible-playbook",
            "-i",
            str(inventory),
            "ansible/ssh-access.yml",
            "--limit",
            host,
            "-e",
            "@" + str(options),
        ]
        if check:
            command.append("--check")
        result = subprocess.run(command, text=True, capture_output=True)  # noqa: S603
        assert (result.returncode == 0) == success, result.stdout + result.stderr
        return result.stdout

    run("beta")
    run(check=True)
    run(removal=retire, success=False)
    assert auth.read_text() == original
    run()
    assert auth.read_text() == original + fixture(2) + "\n"
    assert auth.stat().st_mode & 0o777 == 0o600
    assert "changed=0" in run()
    run(host="all", removal=retire, success=False)
    restricted = original.replace(old, "restrict " + old) + fixture(2) + "\n"
    auth.write_text(restricted)
    run(removal=retire, success=False)
    assert auth.read_text() == restricted
    auth.write_text(original + fixture(2) + "\n")
    run(removal=retire)
    assert auth.read_text() == original.replace(old + "\n", "") + fixture(2) + "\n"
    assert "changed=0" in run(removal=retire)
    saved = auth.read_bytes()
    pub.write_text(fixture(3))
    run(success=False)
    pub.write_text(fixture(2) + "\n" + fixture(1))
    run(success=False)
    grant.write_text("alpha: {ops: [../operator]}\n")
    run(success=False)
    assert auth.read_bytes() == saved
