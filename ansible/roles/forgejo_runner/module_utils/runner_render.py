"""Render the fixed Forgejo Runner profile and per-user service."""

import ipaddress
import json
import re
from urllib.parse import urlsplit
from uuid import UUID

try:
    from ansible.module_utils.runner_contract import FIELDS, candidate, identity, require, validate
except ModuleNotFoundError:
    from runner_contract import FIELDS, candidate, identity, require, validate

RUNNER = "/opt/forgejo-runner/13.3.0/forgejo-runner"
CONFIG_ROOT = "/etc/forgejo-runner"
ORIGIN = r"https://(?:[a-z0-9.-]+|\[[a-f0-9:]+\])(?::[1-9][0-9]{0,4})?/?"
DNS_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
IMAGE_COMPONENT = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"


def https_origin(url):
    require(isinstance(url, str) and re.fullmatch(ORIGIN, url), "HTTPS origin required")
    try:
        parsed = urlsplit(url)
        host = parsed.hostname
        port = parsed.port
        if ":" in host:
            valid_host = str(ipaddress.IPv6Address(host)) == host
        elif re.fullmatch(r"[0-9.]+", host):
            valid_host = str(ipaddress.IPv4Address(host)) == host
        else:
            valid_host = len(host) <= 253 and all(
                re.fullmatch(DNS_LABEL, label) for label in host.split(".")
            )
    except ValueError:
        raise ValueError("HTTPS origin required") from None
    require(valid_host and (port is None or port > 0), "HTTPS origin required")
    return url.rstrip("/") + "/"


def config_dir(key, secondary=False):
    # The first installation's parent is private to its group. Never widen it.
    return f"{CONFIG_ROOT}-{key}" if secondary else f"{CONFIG_ROOT}/{key}"


def render(pool, image, url, uuid, *, secondary=False):
    """Build a deterministic config and user unit for one preassigned registration."""
    require(type(pool) is dict and pool.keys() == FIELDS, "unsupported or missing pool field")
    cpu = pool["cpu_percent"]
    memory = pool["memory_mib"]
    require(type(cpu) is int and type(memory) is int, "invalid identity or limit")
    # Validate the standalone pool contract. The guest preflight checks aggregate capacity.
    validate([pool], (cpu + 99) // 100 + 1, memory + 1536)

    require(isinstance(image, str), "image digest required")
    repository = image.partition("@")[0]
    require(
        len(repository) <= 255
        and all(re.fullmatch(IMAGE_COMPONENT, part) for part in repository.split("/")),
        "invalid image repository",
    )
    config = candidate(pool, image)
    url = https_origin(url)
    require(
        isinstance(uuid, str)
        and re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", uuid)
        and UUID(uuid).int != 0,
        "canonical non-nil runner UUID required",
    )

    key = pool["key"]
    uid = pool["uid"]
    _, home = identity(pool)
    directory = config_dir(key, secondary)
    socket = f"/run/user/{uid}/docker.sock"
    docker_host = f"unix://{socket}"
    labels = config["runner"].pop("labels")
    config["runner"].update(
        file=f"{directory}/legacy-registration-disabled", shutdown_timeout="30s"
    )
    config["server"]["connections"][key] = {
        "url": url,
        "uuid": uuid,
        "token_url": "file:$CREDENTIALS_DIRECTORY/token",
        "labels": labels,
    }

    unit = f"""[Unit]
Description=Forgejo Runner ({key})
ConditionUser={uid}
BindsTo=docker.service
After=docker.service
StartLimitIntervalSec=120s
StartLimitBurst=3

[Service]
Type=exec
WorkingDirectory={home}
Environment=PATH=/usr/bin:/bin
Environment=DOCKER_HOST={docker_host}
UnsetEnvironment=GPG_AGENT_INFO SSH_AUTH_SOCK
UnsetEnvironment=DOCKER_CONTEXT DOCKER_API_VERSION DOCKER_TLS DOCKER_TLS_VERIFY DOCKER_CERT_PATH
LoadCredential=token:{directory}/token
ExecStartPre=/usr/bin/test -S {socket}
ExecStartPre=/usr/bin/bash -o pipefail -ec '/usr/bin/docker --host {docker_host} info \
--format "{{{{range .SecurityOptions}}}}{{{{println .}}}}{{{{end}}}}" \
| /usr/bin/grep -Fx name=rootless >/dev/null'
ExecStart={RUNNER} --config {directory}/config.json daemon
TimeoutStartSec=20s
TimeoutStopSec=40s
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=default.target docker.service
"""
    return (json.dumps(config, indent=2, sort_keys=True) + "\n").encode(), unit.encode()
