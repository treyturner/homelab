"""Synthetic service contracts. Only the disposable hosted VM provisions a host."""

import hashlib
import re
from pathlib import Path

import pytest
import yaml
from jinja2 import Environment, FileSystemLoader, StrictUndefined

ROLE = Path("ansible/roles/cloud_development")


def render(omni, paper):
    values = yaml.safe_load((ROLE / "defaults/main.yml").read_text())
    values.update(
        cloud_development_domain="dev.example.invalid",
        cloud_development_redirect="example.invalid",
        cloud_development_url="https://coder.dev.example.invalid",
        cloud_development_owner={"uid": 1003, "group": 1004},
        cloud_development_operator_ip="192.0.2.40",
        cloud_development_omni={"image": "router@sha256:" + "1" * 64} if omni else {},
        cloud_development_paper={"image": "board@sha256:" + "2" * 64} if paper else {},
    )
    env = Environment(
        loader=FileSystemLoader(ROLE / "templates"),
        undefined=StrictUndefined,
        autoescape=False,  # noqa: S701 - Compose and Caddyfile, no HTML
        trim_blocks=True,
    )
    env.filters["hash"] = lambda s, algo: hashlib.new(algo, s.encode()).hexdigest()
    edge = env.get_template("Caddyfile.j2").render(values)
    project = env.get_template("compose.yml.j2").render(values, lookup=lambda *_: edge)
    return yaml.safe_load(project), edge


REVIEWED_MOUNTS = {
    "db": ["pg:/var/lib/postgresql/data", "./init.sql:/docker-entrypoint-initdb.d/10-coder.sql:ro"],
    "coder": ["/home/devengine/api:/workspace-api:ro"],
    "edge": ["./Caddyfile:/etc/caddy/Caddyfile:ro", "certificates:/data", "caddy-config:/config"],
    "omniroute": ["router-data:/app/data"],
    "paperclip": ["board-data:/paperclip"],
}


def assert_project_isolation(project):
    assert all(config == {} for config in project["volumes"].values()), (
        "unexpected named volume configuration"
    )
    for name, service in project["services"].items():
        assert service["security_opt"] == ["no-new-privileges:true"]
        assert not service.get("privileged")
        assert {
            "network_mode",
            "pid",
            "ipc",
            "use_api_socket",
            "volumes_from",
            "devices",
        }.isdisjoint(service)
        assert "docker.sock" not in str(service), "unexpected Docker socket reference"
        mounts = service.get("volumes", [])
        assert all(isinstance(mount, str) for mount in mounts), "review new long-form mounts"
        assert sorted(mounts) == sorted(REVIEWED_MOUNTS[name]), "unexpected service mounts"


@pytest.mark.parametrize("mount", ["/fixture/host:/fixture/container:ro", "../fixture:/test:ro"])
def test_reject_unreviewed_host_mount(mount):
    project, _ = render(False, False)
    service = project["services"]["edge"]
    service["volumes"].append(mount)
    with pytest.raises(AssertionError, match="unexpected service mounts"):
        assert_project_isolation(project)
    service["volumes"].pop()
    assert_project_isolation(project)


def test_reject_docker_socket_reference_in_environment():
    project, _ = render(False, False)
    service = project["services"]["edge"]
    service["environment"] = {"DOCKER_HOST": "unix:///fixture/docker.sock"}
    with pytest.raises(AssertionError, match="unexpected Docker socket reference"):
        assert_project_isolation(project)
    del service["environment"]
    assert_project_isolation(project)


def test_reject_named_volume_host_bind():
    project, _ = render(False, False)
    project["volumes"]["pg"] = {
        "driver": "local",
        "driver_opts": {"type": "none", "o": "bind", "device": "/fixture/host"},
    }
    with pytest.raises(AssertionError, match="unexpected named volume configuration"):
        assert_project_isolation(project)
    project["volumes"]["pg"] = {}
    assert_project_isolation(project)


@pytest.mark.parametrize("omni", [False, True])
@pytest.mark.parametrize("paper", [False, True])
def test_independent_stages(omni, paper):
    project, edge = render(omni, paper)
    services = project["services"]
    assert set(services) == {"db", "coder", "edge"} | ({"omniroute"} if omni else set()) | (
        {"paperclip"} if paper else set()
    )
    assert "redir https://example.invalid/ 308" in edge
    assert edge.count("@operator remote_ip 192.0.2.40") == edge.count("respond 403") == omni + paper
    assert services["edge"]["ports"] == ["80:80", "443:443"]
    assert services["coder"]["user"] == "1000:1004"
    assert project["networks"]["database"]["internal"]
    assert_project_isolation(project)
    for name, service in services.items():
        assert re.fullmatch(r"[a-z0-9./_-]+@sha256:[a-f0-9]{64}", service["image"])
        if name != "edge":
            assert "ports" not in service
        if name in ("omniroute", "paperclip"):
            assert set(service["networks"]).isdisjoint(services["coder"]["networks"])
            assert service["mem_limit"] == "1g"
            assert f"reverse_proxy {name}:" in edge
    if omni:
        assert services["omniroute"]["environment"]["REQUIRE_API_KEY"] == "true"
    if paper:
        settings = services["paperclip"]["environment"]
        assert settings["PAPERCLIP_DEPLOYMENT_EXPOSURE"] == "private"
        assert settings["PAPERCLIP_DEPLOYMENT_MODE"] == "authenticated"
