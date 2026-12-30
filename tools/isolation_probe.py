"""Read synthetic host isolation markers and ping pinned per-UID Unix sockets."""

import errno
import hashlib
import json
import os
import re
import socket
import stat
import struct
import sys
import time
from collections import Counter
from pathlib import Path

KINDS = ("home", "credential", "workspace", "cache", "storage", "socket")
DIR = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW
TIMEOUT = 1
RESPONSE_LIMIT = 4096
PLAN_LIMIT = 4096


def _pools(plan):
    if not isinstance(plan, dict) or plan.keys() != {"challenge", "pools"}:
        raise ValueError("invalid probe plan")
    challenge, pools = plan["challenge"], plan["pools"]
    if not isinstance(challenge, str) or not re.fullmatch(r"[a-f0-9]{32}", challenge):
        raise ValueError("invalid probe challenge")
    if not isinstance(pools, list) or len(pools) != 4:
        raise ValueError("four reviewed pools required")
    for pool in pools:
        if (
            not isinstance(pool, dict)
            or pool.keys() != {"key", "uid", "purpose"}
            or not isinstance(pool["key"], str)
            or not re.fullmatch(r"[a-z][a-z0-9-]{1,22}", pool["key"])
            or type(pool["uid"]) is not int
            or not 2000 <= pool["uid"] <= 59999
            or pool["purpose"] not in ("ordinary", "general", "docker")
        ):
            raise ValueError("invalid probe identity")
    if (
        len({p["uid"] for p in pools}) != 4
        or len({p["key"] for p in pools}) != 4
        or Counter(p["purpose"] for p in pools) != {"ordinary": 2, "general": 1, "docker": 1}
    ):
        raise ValueError("four distinct identities and reviewed purposes required")
    return pools


def locations(root, pool):
    """Return fixed locations for a pool from a validated plan."""
    key, uid = pool["key"], pool["uid"]
    home = root / "var/lib" / f"ci-{key}"
    parents = (
        home,
        root / "etc/forgejo-runner" / key,
        home / ".local/share/forgejo-runner/workspace",
        home / ".cache/forgejo-runner",
        home / ".local/share/docker",
    )
    paths = {
        kind: parent / ".isolation-marker" for kind, parent in zip(KINDS[:-1], parents, strict=True)
    }
    return paths | {"socket": root / "run/user" / str(uid) / "docker.sock"}


def marker(challenge, uid, kind):
    return f"isolation-v1:{challenge}:{uid}:{kind}\n".encode("ascii")


def _file(directory, name, expected):
    fd = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=directory)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size != len(expected):
            return "error"
        with Path(f"/proc/self/fd/{fd}").open("rb") as stream:
            return "allowed" if stream.read(len(expected) + 1) == expected else "error"
    finally:
        os.close(fd)


def _timeout(client, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError
    client.settimeout(remaining)


def _ping(directory, name, uid):
    try:
        info = os.stat(name, dir_fd=directory, follow_symlinks=False)
    except PermissionError:
        info = None
    if info and (not stat.S_ISSOCK(info.st_mode) or info.st_uid != uid):
        return "error"
    deadline = time.monotonic() + TIMEOUT
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        _timeout(client, deadline)
        try:
            client.connect(f"/proc/self/fd/{directory}/{name}")
        except PermissionError:
            return "denied"
        if info is None:
            return "error"
        peer = client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("iII"))
        _, peer_uid, _ = struct.unpack("iII", peer)
        if peer_uid != uid:
            return "error"
        _timeout(client, deadline)
        client.sendall(b"GET /_ping HTTP/1.0\r\nHost: localhost\r\n\r\n")
        response = bytearray()
        while len(response) < RESPONSE_LIMIT:
            _timeout(client, deadline)
            chunk = client.recv(RESPONSE_LIMIT - len(response))
            if not chunk:
                break
            response.extend(chunk)
    header, divider, body = response.partition(b"\r\n\r\n")
    lines = header.split(b"\r\n")
    lengths = [
        line.partition(b":")[2].strip()
        for line in lines[1:]
        if line.lower().startswith(b"content-length:")
    ]
    if (
        len(response) < RESPONSE_LIMIT
        and divider
        and lines[0].split()[:2] in ([b"HTTP/1.0", b"200"], [b"HTTP/1.1", b"200"])
        and lengths == [b"2"]
        and body == b"OK"
    ):
        return "allowed"
    return "error"


def _probe(path, check, value):
    fd = os.open("/", DIR)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, DIR, dir_fd=fd)
            os.close(fd)
            fd = child
        try:
            return check(fd, path.name, value)
        except PermissionError:
            # Only traversal or connect denial demonstrates socket isolation.
            return "error" if check is _ping else "denied"
    except OSError as exc:
        if exc.errno in (errno.EACCES, errno.EPERM):
            return "denied"
        return "missing" if exc.errno == errno.ENOENT else "error"
    finally:
        os.close(fd)


def _actor(uid):
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())
    if (
        any(status[field].split() != [str(uid)] * 4 for field in ("Uid", "Gid"))
        or any(int(status[field], 16) for field in ("CapEff", "CapPrm"))
        or set(os.getgroups()) - {uid}
    ):
        raise ValueError("probe requires the exact unprivileged UID and GID")


def _row(plan, source, targets):
    digest = hashlib.sha256(json.dumps(plan, sort_keys=True).encode()).hexdigest()
    return {
        "plan_sha256": digest,
        "source": f"pool-{source}",
        "targets": targets,
        "docker_container_probe_required": plan["pools"][source]["purpose"] == "docker",
    }


def _expected(source):
    return [
        dict.fromkeys(KINDS, "allowed" if source == target else "denied") for target in range(4)
    ]


def run_row(plan, root=Path("/")):
    pools = _pools(plan)
    uid = os.geteuid()
    source = next((index for index, pool in enumerate(pools) if pool["uid"] == uid), None)
    if source is None or root.anchor != "/" or ".." in root.parts:
        raise ValueError("probe actor or root is outside the approved matrix")
    _actor(uid)
    targets = []
    for pool in pools:
        paths = locations(root, pool)
        endpoint = paths.pop("socket")
        results = {
            kind: _probe(path, _file, marker(plan["challenge"], pool["uid"], kind))
            for kind, path in paths.items()
        }
        results["socket"] = _probe(endpoint, _ping, pool["uid"])
        targets.append(results)
    return _row(plan, source, targets)


def host_matrix_passes(plan, rows):
    """Require one matching row per identity for all host ordered pairs."""
    _pools(plan)
    return len(rows) == 4 and all(_row(plan, i, _expected(i)) in rows for i in range(4))


def _unique(pairs):
    values = dict(pairs)
    if len(values) != len(pairs):
        raise ValueError("duplicate probe plan fields")
    return values


def main():
    try:
        raw = sys.stdin.buffer.read(PLAN_LIMIT + 1)
        if len(raw) > PLAN_LIMIT:
            raise ValueError("probe plan too large")
        plan = json.loads(raw, object_pairs_hook=_unique)
        row = run_row(plan)
    except KeyError, OSError, RecursionError, ValueError:
        print("Isolation probe refused input or actor.", file=sys.stderr)
        return 2
    print(json.dumps(row))
    return 0 if row["targets"] == _expected(int(row["source"].removeprefix("pool-"))) else 1


if __name__ == "__main__":
    raise SystemExit(main())
