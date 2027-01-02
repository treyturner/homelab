"""No cloud, SSH, container engine, root or private fixtures needed."""

import ast
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, "ansible/roles/trusted_webhost/files")
import edge  # noqa: E402

BASE = {
    "apps": {
        "http": {
            "servers": {
                "https": {
                    "listen": [":443"],
                    "protocols": ["h1", "h2"],
                    "routes": [
                        {
                            "@id": "radio-transport",
                            "handle": [
                                {
                                    "handler": "headers",
                                    "response": {"set": {"Alt-Svc": ["clear"]}, "deferred": True},
                                }
                            ],
                        },
                        {
                            "@id": "radio",
                            "match": [{"host": ["radio.example.invalid"]}],
                            "handle": [{"handler": "static_response", "body": "on air"}],
                        },
                    ],
                }
            }
        }
    }
}


def archive(path, name="index.html", kind=tarfile.REGTYPE):
    with tarfile.open(path, "w") as bundle:
        item = tarfile.TarInfo(name)
        item.type = kind
        item.size = 5
        bundle.addfile(item, io.BytesIO(b"hello"))
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fixture(tmp):
    inventory = yaml.safe_load(Path("examples/webhost/hosts.yml").read_text())
    group = inventory["all"]
    group["vars"].update(
        ansible_connection="local",
        ansible_python_interpreter=sys.executable,
        webhost_stage="{{ inventory_dir }}/{{ inventory_hostname }}/webhost-stage",
    )
    web = group["children"]["webhosts"]["hosts"]["web.example.invalid"]
    kit = tmp / "kit"
    kit.mkdir()
    for name in (
        "helper bootstrap.py node restic profile.json backup.service backup.timer "
        "backup-alert.service backup-alert.py edge.env backup.env restic-password "
        "discord-webhook wg-private"
    ).split():
        (kit / name).write_text("synthetic-only")
    (kit / "SHA256SUMS").write_text(
        "".join(
            f"{hashlib.sha256((kit / name).read_bytes()).hexdigest()}  {name}\n"
            for name in (
                "bootstrap.py helper node restic backup.service backup.timer "
                "backup-alert.service backup-alert.py"
            ).split()
        )
    )
    (kit / "initial.json").write_text(json.dumps(BASE))
    for host in ("web.example.invalid", "logs.example.invalid"):
        certs = tmp / "certificates" / host
        certs.mkdir(parents=True)
        for name in ("peer.key", "peer.crt", "ca.crt"):
            (certs / name).write_text("synthetic-only")
    web["trusted_webhost_sites"][0]["sha256"] = archive(tmp / "birds.tar")
    (tmp / "hosts.yml").write_text(yaml.safe_dump(inventory))
    return tmp / "web.example.invalid/webhost-stage"


def play(tmp, *args, success=True):
    result = subprocess.run(  # noqa: S603
        [
            str(Path(sys.executable).with_name("ansible-playbook")),
            "-i",
            str(tmp / "hosts.yml"),
            "ansible/webhost.yml",
            *args,
        ],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=240,
        env={**os.environ, "ANSIBLE_NOCOLOR": "1", "ANSIBLE_FORKS": "1"},
    )
    assert "synthetic-only" not in result.stdout
    assert (result.returncode == 0) is success, result.stdout[-4000:]
    return result.stdout


def test_webhost(tmp_path):
    root = fixture(tmp_path)
    play(tmp_path)
    site = root / "srv/edge"
    routes = json.loads((site / "config/caddy.json").read_bytes())["apps"]["http"]["servers"][
        "https"
    ]["routes"]
    assert routes[:-1] == BASE["apps"]["http"]["servers"]["https"]["routes"]
    assert routes[-1]["match"] == [{"host": ["birds.example.invalid"]}]
    assert next((site / "static").rglob("index.html")).read_text() == "hello"
    assert (root / "etc/wireguard/wg-webci.conf").stat().st_mode & 0o777 == 0o600
    # Ubuntu confines nft when launched from wg-quick. systemd must load the rules first.
    assert "PreUp" not in (root / "etc/wireguard/wg-webci.conf").read_text()
    drop_in = root / "etc/systemd/system/wg-quick@wg-webci.service.d/firewall.conf"
    assert "ExecStartPre=/usr/sbin/nft -f /etc/webhost/ci.nft" in drop_in.read_text().splitlines()
    assert "restrict,command=" in (root / "etc/webhost/ci/.ssh/authorized_keys").read_text()
    for command, expected in [
        ("id -un", 0),
        ("bash", 64),
        ("radio-deploy --version;id", 64),
        ("radio-deploy production 1-2 3 " + "a" * 40 + " extra", 64),
    ]:
        p = subprocess.run(  # noqa: S603
            [str(root / "usr/local/sbin/webhost-dispatch")],
            env={"SSH_ORIGINAL_COMMAND": command},
            check=False,
        )
        assert p.returncode == expected
    for host in ("web.example.invalid", "logs.example.invalid"):
        project = tmp_path / host / "webhost-stage/etc/web-telemetry"
        config = yaml.safe_load((project / "vector.yaml").read_text())
        service = yaml.safe_load((project / "compose.yml").read_text())["services"]["telemetry"]
        assert service["mem_limit"] == service["memswap_limit"] == "128m"
        assert "docker.sock" not in str(service)
        if host.startswith("logs"):
            assert config["sources"]["web"]["tls"]["verify_certificate"]
            assert service["ports"] == ["192.0.2.7:6600:6000"]
            assert "/proc" not in str(service)
        else:
            assert config["sinks"]["upstream"]["tls"]["verify_hostname"]
            assert "ports" not in service
    assert play(tmp_path).count("changed=0 ") == 2
    if os.environ.get("WEBHOST_SMOKE") == "1":
        from webhost_smoke import events_path, exercise

        exercise(tmp_path, root)
        events_path(tmp_path, root)
    play(tmp_path, "--limit", "webhosts", "-e", '{"trusted_webhost_sites":[]}')
    current = json.loads((site / "config/caddy.json").read_bytes())
    names = current["apps"]["http"]["servers"]["https"]["logs"]["logger_names"]
    assert names == {
        "radio.example.invalid": ["webhost.radio"],
        "media.example.invalid": ["webhost.radio"],
    }
    assert edge.merge(current, {"app": "radio", "sites": {}, "digests": {}})
    assert current == BASE


def test_preserve_external_logging():
    config = json.loads(json.dumps(BASE))
    config["logging"] = {"logs": {"existing": {"level": "INFO"}}}
    previous = json.loads(json.dumps(config))
    plan = {"app": "radio", "domains": ["radio.example.invalid"], "sites": {}, "digests": {}}
    with pytest.raises(ValueError, match="existing Caddy logging"):
        edge.merge(config, plan)
    assert config == previous
    assert not edge.merge(config, dict(plan, domains=[]))
    assert config == previous


def test_request_query():
    ast.parse(Path("tools/web_requests.py").read_text(), feature_version=(3, 11))
    record = {
        "kind": "request",
        "site": "birds",
        "timestamp": "2026-01-01T00:00:00Z",
        "latency_ms": 100,
        "status": 200,
    }
    lines = [json.dumps(dict(record, latency_ms=i)) for i in range(1, 20)]
    lines += [
        json.dumps(dict(record, status=503, private="ignored")),
        json.dumps(dict(record, site="invalid/path")),
        json.dumps(dict(record, latency_ms=-1)),
        "unstructured line",
    ]
    result = subprocess.run(  # noqa: S603
        [sys.executable, "tools/web_requests.py", "--last", "0"],
        text=True,
        input="\n".join(lines),
        capture_output=True,
        check=True,
    )
    assert result.stdout.splitlines()[1:] == ["birds 20 0 1 10 19 100"]


def test_manifest_precedes_writes(tmp_path):
    root = fixture(tmp_path)
    manifest = tmp_path / "kit/SHA256SUMS"
    lines = manifest.read_text().splitlines(keepends=True)
    manifest.write_text("".join(lines[:-1] + [lines[0]]))
    assert "Verify all reviewed" in play(tmp_path, success=False)
    assert not root.exists()


def test_domain_conflict_before_writes(tmp_path):
    root = fixture(tmp_path)
    inventory = tmp_path / "hosts.yml"
    inventory.write_text(
        inventory.read_text().replace("birds.example.invalid", "radio.example.invalid")
    )
    assert "site_domains" in play(tmp_path, success=False)
    assert not root.exists()


@pytest.mark.parametrize(
    ("name", "kind"),
    [
        ("../bad", tarfile.REGTYPE),
        ("/bad", tarfile.REGTYPE),
        ("index.html", tarfile.SYMTYPE),
        ("link", tarfile.LNKTYPE),
    ],
)
def test_archive(tmp_path, name, kind):
    path = tmp_path / "site.tar"
    digest = archive(path, name, kind)
    with pytest.raises(ValueError, match="digest"):
        edge.unpack(path, tmp_path / "incorrect")
    with pytest.raises(ValueError, match="Unsafe"):
        edge.unpack(path, tmp_path / digest)
    assert not (tmp_path / digest).exists()


def test_refuse_conflicts():
    plan = {"app": "radio", "sites": {"bad": ["radio.example.invalid"]}, "digests": {}}
    with pytest.raises(ValueError, match="Overlapping"):
        edge.merge(BASE, plan)


def test_reload_failure_restores_prior_bytes(tmp_path, monkeypatch):
    path = tmp_path / "caddy.json"
    prior = json.dumps(BASE)
    path.write_text(prior)
    calls = []

    def simulate(*args):
        calls.append(args[3])
        if len(calls) == 2:
            raise RuntimeError("reload failed")
        return prior

    monkeypatch.setattr(edge, "docker", simulate)
    with pytest.raises(RuntimeError, match="reload failed"):
        edge.activate(path, {"apps": {}}, "edge")
    assert calls[:3] == ["validate", "reload", "reload"]
    assert path.read_text() == prior


def test_lock_and_pending_state(tmp_path):
    root = tmp_path
    plan = root / "etc/webhost/sites.json"
    plan.parent.mkdir(parents=True)
    plan.write_text('{"app":"radio","edge":"edge"}')
    lock = root / "srv/edge/config/deploy.lock"
    lock.mkdir(parents=True)
    with pytest.raises(FileExistsError):
        edge.main(root)
    assert lock.exists()
    lock.rmdir()
    journal = root / "srv/radio/state/production/pending.json"
    journal.parent.mkdir(parents=True)
    journal.write_text("{}")
    with pytest.raises(ValueError, match="unfinished"):
        edge.main(root)
    assert not lock.exists() and journal.exists()


def test_gateway_transition(tmp_path):
    root = fixture(tmp_path)
    path = tmp_path / "hosts.yml"
    data = yaml.safe_load(path.read_text())
    host = data["all"]["children"]["webhosts"]["hosts"]["web.example.invalid"]
    peer = host["trusted_webhost_peer"]
    auth = root / "etc/webhost/ci/.ssh/authorized_keys"
    auth.parent.mkdir(parents=True)
    tags = ("--limit", "webhosts", "--tags", "ci_access")
    play(tmp_path, *tags)
    original = auth.read_bytes()
    app = host["trusted_webhost_app"]
    name = app["name"]
    app["name"] = ""
    path.write_text(yaml.safe_dump(data))
    play(tmp_path, *tags, success=False)
    app["name"] = name
    peer["gateway"] = {"source": "10.60.0.2", "ssh_key": "ssh-ed25519 " + "C" * 68}
    path.write_text(yaml.safe_dump(data))
    play(tmp_path, *tags)
    extra = 'from="10.60.0.2",restrict,command="/usr/local/sbin/webhost-dispatch" '
    assert auth.read_text() == original.decode() + extra + peer["gateway"]["ssh_key"] + "\n"
    assert "changed=0" in play(tmp_path, *tags)
    assert not (root / "etc/wireguard").exists()
    for source in ("10.60.0.2/16", "192.0.2.3", peer["client"], '10.60.0.2",pty'):
        peer["gateway"]["source"] = source
        path.write_text(yaml.safe_dump(data))
        play(tmp_path, *tags, success=False)
    peer["gateway"]["source"] = "10.60.0.2"
    host["trusted_webhost_peer"] = {"gateway": peer["gateway"]}
    (tmp_path / "kit/wg-private").unlink()
    path.write_text(yaml.safe_dump(data))
    play(tmp_path, "--limit", "webhosts")
    assert auth.read_text() == extra + peer["gateway"]["ssh_key"] + "\n"
    assert not (root / "etc/wireguard/wg-webci.conf").exists()


def test_logging_only(tmp_path):
    root = fixture(tmp_path)
    args = ("--tags", "web_telemetry", "--limit", "webhosts")
    play(tmp_path, "--limit", "webhosts", "-e", '{"trusted_webhost_telemetry":{}}')
    path = root / "srv/edge/config/caddy.json"
    original = json.loads(path.read_bytes())
    keys = root / "etc/webhost/ci/.ssh/authorized_keys"
    before = keys.stat()
    (tmp_path / "kit").rename(tmp_path / "unused")
    play(tmp_path, *args, "-e", '{"trusted_webhost_sites":[]}', success=False)
    assert json.loads(path.read_bytes()) == original
    play(tmp_path, *args)
    assert "changed=0 " in play(tmp_path, *args)
    logged = json.loads(path.read_bytes())
    assert logged.pop("logging")
    assert logged["apps"]["http"]["servers"]["https"].pop("logs")
    assert logged == original and keys.stat().st_mtime_ns == before.st_mtime_ns
    assert (root / "etc/web-telemetry/vector.yaml").exists()
