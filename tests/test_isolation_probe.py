"""Read-only probes against temporary markers and local fake Unix servers."""

import io
import json
import os
import socket
import sys
from concurrent.futures import ThreadPoolExecutor

import pytest

from tools import isolation_probe as probe

OK = b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nOK"


@pytest.fixture
def plan():
    keys = ("alpha", "beta", "shared", "build")
    purposes = ("ordinary", "ordinary", "general", "docker")
    pools = [
        {"key": key, "uid": uid, "purpose": purpose}
        for uid, (key, purpose) in enumerate(zip(keys, purposes, strict=True), start=2200)
    ]
    return {"challenge": "a" * 32, "pools": pools}


def test_markers_distinguish_denial_from_missing_and_unexpected_bytes(tmp_path):
    parent = tmp_path / "traverse"
    parent.mkdir()
    path = parent / ".isolation-marker"
    expected = b"synthetic"
    path.write_bytes(expected)

    parent.chmod(0o111)
    assert probe._probe(path, probe._file, expected) == "allowed"
    if os.geteuid() != 0:
        path.chmod(0)
        assert probe._probe(path, probe._file, expected) == "denied"
        path.chmod(0o600)
        parent.chmod(0)
        assert probe._probe(path, probe._file, expected) == "denied"
    parent.chmod(0o700)
    assert probe._probe(path, probe._file, b"wrong-00!") == "error"
    path.unlink()
    assert probe._probe(path, probe._file, expected) == "missing"
    os.mkfifo(path)
    assert probe._probe(path, probe._file, expected) == "error"
    path.unlink()
    path.symlink_to(tmp_path / "missing")
    assert probe._probe(path, probe._file, expected) == "error"
    alias = tmp_path / "alias"
    alias.symlink_to(parent)
    assert probe._probe(alias / path.name, probe._file, expected) == "error"


@pytest.mark.parametrize(
    ("response", "status"),
    [(OK, "allowed"), (None, "error"), (b"broken", "error"), (b"x" * 4096, "error")],
)
def test_unix_ping_is_exact_and_bounded(tmp_path, monkeypatch, response, status):
    endpoint = tmp_path / "docker.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(endpoint))
        listener.listen()
        listener.settimeout(2)

        def serve():
            peer, _ = listener.accept()
            with peer, peer.makefile("rb") as request:
                peer.settimeout(2)
                assert request.readline() == b"GET /_ping HTTP/1.0\r\n"
                assert request.readline() == b"Host: localhost\r\n"
                assert request.readline() == b"\r\n"
                if response is None:
                    assert peer.recv(1) == b""
                else:
                    peer.sendall(response)

        if response is None:
            monkeypatch.setattr(probe, "TIMEOUT", 0.1)
        with ThreadPoolExecutor(1) as worker:
            future = worker.submit(serve)
            assert probe._probe(endpoint, probe._ping, os.geteuid()) == status
            future.result(timeout=3)
    assert probe._probe(endpoint, probe._ping, os.geteuid()) == "error"  # stale socket
    if os.geteuid() != 0:
        endpoint.chmod(0)
        assert probe._probe(endpoint, probe._ping, os.geteuid()) == "denied"
    endpoint.unlink()
    assert probe._probe(endpoint, probe._ping, os.geteuid()) == "missing"


def test_matrix_covers_every_ordered_pair_without_mixing_runs(tmp_path, monkeypatch, plan):
    rows = []
    monkeypatch.setattr(probe, "_actor", lambda uid: None)
    for actor in plan["pools"]:
        monkeypatch.setattr(probe.os, "geteuid", lambda uid=actor["uid"]: uid)
        locations = {
            path: (pool["uid"], kind)
            for pool in plan["pools"]
            for kind, path in probe.locations(tmp_path, pool).items()
        }

        def observe(path, check, value, uid=actor["uid"], pending=locations):
            expected_uid, kind = pending.pop(path)
            if kind == "socket":
                assert check is probe._ping and value == expected_uid
            else:
                assert check is probe._file
                assert value == probe.marker(plan["challenge"], expected_uid, kind)
            return "allowed" if expected_uid == uid else "denied"

        monkeypatch.setattr(probe, "_probe", observe)
        rows.append(probe.run_row(plan, tmp_path))
        assert not locations
    assert probe.host_matrix_passes(plan, rows[::-1])
    assert [row["docker_container_probe_required"] for row in rows] == [False, False, False, True]
    assert not probe.host_matrix_passes(plan | {"challenge": "b" * 32}, rows)
    assert not probe.host_matrix_passes(plan, [*rows[:3], rows[2]])
    rows[0]["targets"][1]["socket"] = "missing"
    assert not probe.host_matrix_passes(plan, rows)


def test_cli_refusal_redacts_inputs_and_missing_actor(monkeypatch, capsys, plan):
    plan["pools"][0]["key"] = "../PRIVATE"
    with io.TextIOWrapper(io.BytesIO(json.dumps(plan).encode())) as stdin:
        monkeypatch.setattr(sys, "stdin", stdin)
        assert probe.main() == 2
    out, err = capsys.readouterr()
    assert out == "" and err == "Isolation probe refused input or actor.\n"

    plan["pools"][0]["key"] = "alpha"
    monkeypatch.setattr(probe.os, "geteuid", lambda: 0)
    with pytest.raises(ValueError, match="outside the approved matrix"):
        probe.run_row(plan)


def test_post_connect_error_is_not_isolation(tmp_path, monkeypatch):
    endpoint = tmp_path / "docker.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(endpoint))
        listener.listen()
        listener.settimeout(1)

        def denied(*_):
            raise PermissionError("post-connect failure")

        monkeypatch.setattr(socket.socket, "getsockopt", denied)
        assert probe._probe(endpoint, probe._ping, os.getuid()) == "error"
        peer, _ = listener.accept()
        peer.close()
        monkeypatch.setattr(socket.socket, "connect", denied)
        assert probe._probe(endpoint, probe._ping, os.getuid()) == "denied"
