"""Apply one trusted public grant set as the unprivileged account."""

import json
import os
import pwd
import subprocess
import sys
import tempfile
from pathlib import Path


def fingerprint(line):
    result = subprocess.run(  # noqa: S603
        ["/usr/bin/ssh-keygen", "-l", "-E", "sha256", "-f", "-"],
        input=line + "\n",
        text=True,
        capture_output=True,
        check=True,
    )
    return result.stdout.split()[1]


KEY_TYPES = {"ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256"}


def update(original, keys, retire):
    rows = original.splitlines(keepends=True)
    known = {
        row: fingerprint(row.strip())
        for row in rows
        if row.strip() and not row.lstrip().startswith("#")
    }
    additions = {}
    for line in keys:
        parts = line.split()
        if len(line.splitlines()) != 1 or len(parts) < 2 or parts[0] not in KEY_TYPES:
            raise ValueError("Expected a single plain OpenSSH public key")
        identity = fingerprint(line)
        if retire == identity:
            raise ValueError("Cannot retire a granted key")
        matches = [row for row, value in known.items() if value == identity]
        if any(row.split()[:2] != parts[:2] for row in matches):
            raise ValueError("Refusing to override an existing restricted entry")
        if not matches:
            additions[identity] = line
    if retire:
        if additions:
            raise ValueError("Add and verify the replacement before retiring an identity")
        selected = {row for row, identity in known.items() if identity == retire}
        if any(row.split()[0] not in KEY_TYPES for row in selected):
            raise ValueError("Cannot retire a restricted entry through this play")
        rows = [row for row in rows if row not in selected]
    result = "".join(rows)
    if additions:
        if result and not result.endswith("\n"):
            result += "\n"
        result += "\n".join(additions.values()) + "\n"
    return result


def apply(request):
    if not request["home"] and os.geteuid() == 0:
        raise ValueError("Root grants are outside this play")
    home = Path(request["home"] or pwd.getpwuid(os.getuid()).pw_dir)
    directory = home / ".ssh"
    target = directory / "authorized_keys"
    if directory.is_symlink() or target.is_symlink() or not home.is_dir():
        raise ValueError("Expected a real home and regular authorization file")
    if target.exists() and not target.is_file():
        raise ValueError("Expected regular authorized_keys")
    old = target.read_bytes().decode() if target.exists() else ""
    new = update(old, request["keys"], request["retire"])
    if old == new:
        return
    if not request["check"]:
        directory.mkdir(mode=0o700, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=directory, delete=False) as tmp:
            tmp.write(new.encode())
        os.replace(tmp.name, target)
    print("changed")


if __name__ == "__main__":
    apply(json.load(sys.stdin))
