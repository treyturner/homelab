#!/usr/bin/python3
"""Reconcile immutable site bundles and their routes inside the app's edge lock."""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path


def docker(*args):
    return subprocess.run(  # noqa: S603
        ["/usr/bin/docker", *args], capture_output=True, check=True, text=True, timeout=180
    ).stdout.strip()


def unpack(archive, dest):
    for path in (dest.parent.parent, dest.parent, dest):
        if path.is_symlink() or (path.exists() and path.stat().st_uid != os.geteuid()):
            raise ValueError("Untrusted static destination")
    if dest.is_dir():
        if not (dest / "index.html").is_file() or any(p.is_symlink() for p in dest.rglob("*")):
            raise ValueError("Damaged release")
        return False
    with archive.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != dest.name:
            raise ValueError("Static bundle digest mismatch")
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp, tarfile.open(archive) as bundle:
        for member in bundle:
            path = Path(member.name)
            if path.is_absolute() or ".." in path.parts or not (member.isfile() or member.isdir()):
                raise ValueError("Unsafe bundle member")
            target = Path(tmp) / path
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with target.open("xb") as output:
                    shutil.copyfileobj(bundle.extractfile(member), output)
                target.chmod(0o644)
        if not (Path(tmp) / "index.html").is_file():
            raise ValueError("Site lacks index.html")
        Path(tmp).chmod(0o755)
        Path(tmp).rename(dest)
    return True


def access_logging(config, server, plan):
    """Map only managed hosts to inventory names. Leave unrelated logging alone."""
    prefix = "http.log.access.webhost"
    logging = {
        "logs": {
            "default": {"exclude": [prefix, "http.log.error.webhost"]},
            "webhost": {
                "include": [prefix],
                "writer": {
                    "output": "file",
                    "filename": "/config/webhost-access/requests.log",
                    "roll_size_mb": 5,
                    "roll_keep": 2,
                    "roll_compression": "none",
                },
                "encoder": {
                    "format": "filter",
                    "wrap": {"format": "json"},
                    "fields": {
                        key: {"filter": "delete"}
                        for key in ("request", "resp_headers", "user_id", "err_id", "err_trace")
                    },
                },
            },
        }
    }
    previous = server.get("logs", {})
    owned = (
        config.get("logging") == logging
        and set(previous) == {"logger_names", "skip_unmapped_hosts"}
        and previous["skip_unmapped_hosts"] is True
        and all(
            len(names) == 1 and names[0].startswith("webhost.")
            for names in previous["logger_names"].values()
        )
    )
    if not plan.get("domains"):
        if owned:
            del config["logging"], server["logs"]
        return owned
    if not owned and ("logs" in server or "logging" in config):
        raise ValueError("Reconcile existing Caddy logging before enabling request telemetry")
    sites = {plan["app"]: plan["domains"], **plan["sites"]}
    logs = {
        "skip_unmapped_hosts": True,
        "logger_names": {
            host: ["webhost." + name] for name, hosts in sites.items() for host in hosts
        },
    }
    config["logging"] = logging
    server["logs"] = logs
    return previous != logs


def merge(config, plan):
    server = config["apps"]["http"]["servers"]["https"]
    if server.get("protocols") != ["h1", "h2"] or "listen_protocols" in server:
        raise ValueError("Reconcile the HTTPS protocol policy first")
    owned = {host for hosts in plan["sites"].values() for host in hosts}
    other = []
    for route in server["routes"]:
        name = route.get("@id", "")
        if name.startswith("webhost-static-"):
            continue
        if name != plan["app"] + "-transport":
            for match in route.get("match") or [{}]:
                if not match.get("host") or any(
                    "*" in host or host.lower() in owned for host in match["host"]
                ):
                    raise ValueError("Overlapping or catch-all route")
        other.append(route)
    for site, hosts in sorted(plan["sites"].items()):
        other.append(
            {
                "@id": "webhost-static-" + site,
                "match": [{"host": hosts}],
                "handle": [
                    {"handler": "file_server", "root": f"/sites/{site}/{plan['digests'][site]}"}
                ],
                "terminal": True,
            }
        )
    changed = other != server["routes"]
    changed |= access_logging(config, server, plan)
    server["routes"] = other
    return changed


def atomic(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        tmp.write(data)
        tmp.flush()
        os.fsync(tmp.fileno())
    os.chmod(tmp.name, 0o644)
    os.replace(tmp.name, path)


def check_loaded(edge, config):
    live = docker(
        "exec",
        edge,
        "wget",
        "-qO-",
        "--header=Host: localhost:2019",
        "http://127.0.0.1:2019/config/",
    )
    if json.loads(live) != config:
        raise ValueError("Live Caddy differs from disk, reconcile before continuing")


def activate(path, config, edge):
    old = path.read_bytes()
    candidate = path.with_name("webhost-candidate.json")
    atomic(candidate, json.dumps(config).encode())
    try:
        docker("exec", edge, "caddy", "validate", "--config", "/etc/caddy/" + candidate.name)
        os.replace(candidate, path)
        reload_args = ("exec", edge, "caddy", "reload", "--config", "/etc/caddy/caddy.json")
        try:
            docker(*reload_args)
            check_loaded(edge, config)
        except Exception:
            atomic(path, old)
            docker(*reload_args)
            check_loaded(edge, json.loads(old))
            raise
    finally:
        candidate.unlink(missing_ok=True)


def reconcile(root, plan, access=None):
    live = root == Path("/")
    app = plan["app"]
    edge = plan["edge"]
    state = root / "srv" / app / "state"
    if (
        (state / "deploy.lock").exists()
        or any(state.glob("*/pending.json"))
        or (state / "pending.json").exists()
    ):
        raise ValueError("Resolve the site's unfinished deployment first")
    path = root / "srv/edge/config/caddy.json"
    config = json.loads(path.read_bytes())
    if access is not None:
        return reconcile_logging(root, plan, access, path, config)
    changed = merge(config, plan)
    for site, digest in plan["digests"].items():
        changed |= unpack(
            root / "var/cache/webhost" / (digest + ".tar"), root / "srv/edge/static" / site / digest
        )
    if not live:
        if changed:
            atomic(path, json.dumps(config).encode())
        return changed

    projects = docker("ps", "-aq", "--filter", "label=com.docker.compose.project=webhost-edge")
    existing = docker("ps", "-aq", "--filter", f"name=^/{edge}$")
    if projects != existing or len(projects.splitlines()) > 1:
        raise ValueError("Existing edge needs a planned migration")
    before = docker("ps", "-q", "--no-trunc", "--filter", f"name=^/{edge}$")
    if existing and docker("inspect", "-f", "{{.Config.Image}}", existing) != plan["image"]:
        raise ValueError("Migrate the pinned edge image in a maintenance window")
    if before:
        check_loaded(edge, json.loads(path.read_bytes()))
    network = app + "-site"
    if network not in docker("network", "ls", "--format", "{{.Name}}").splitlines():
        docker("network", "create", network)
    docker(
        "compose",
        "-p",
        "webhost-edge",
        "-f",
        "/etc/webhost/compose.yml",
        "up",
        "-d",
        "--wait",
        "--no-build",
        "--no-recreate",
    )
    after = docker("inspect", "-f", "{{.Id}}", edge)
    if changed:
        activate(path, config, edge)
    else:
        check_loaded(edge, config)
    return changed or before != after


def reconcile_logging(root, plan, requested, path, config):
    if {**plan, "domains": requested["domains"]} != requested:
        raise ValueError("Reconcile the installed site inventory first")
    edge = plan["edge"]
    live = root == Path("/")
    if live:
        if (root / "etc/webhost/managed-app").read_text().strip() != plan["app"]:
            raise ValueError("Wrong managed application")
        info = json.loads(docker("inspect", edge))[0]
        mounts = {m["Destination"]: m["Source"] for m in info["Mounts"] if m["RW"]}
        if (
            not info["State"]["Running"]
            or info["Config"]["Image"] != plan["image"]
            or mounts.get("/config") != "/srv/edge/state"
            or not (root / "srv/edge/state/webhost-access").is_dir()
        ):
            raise ValueError("Check the running edge, image and writable state mount")
        check_loaded(edge, config)
    changed = access_logging(config, config["apps"]["http"]["servers"]["https"], requested)
    if changed:
        if live:
            activate(path, config, edge)
        else:
            atomic(path, json.dumps(config).encode())
    if requested != plan:
        atomic(root / "etc/webhost/sites.json", json.dumps(requested).encode())
        return True
    return changed


def main(root, access=None):
    lock = root / "srv/edge/config/deploy.lock"
    lock.mkdir()
    try:
        plan = json.loads((root / "etc/webhost/sites.json").read_bytes())
        if reconcile(root, plan, access):
            print("updated")
    finally:
        lock.rmdir()


if __name__ == "__main__":
    logging_only = sys.argv[2:] == ["--access-only"]
    main(Path(sys.argv[1]), json.loads(os.environ["WEBHOST_LOG_PLAN"]) if logging_only else None)
