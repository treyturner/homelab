"""Guard against accidental changes to the reviewed package family and platform."""

import re
import tomllib
from pathlib import Path


def test_candidate_set():
    manifest = tomllib.loads(Path("docs/candidates.toml").read_text())
    assert manifest["ubuntu"]["suite"] == "resolute"
    assert manifest["ubuntu"]["architecture"] == "amd64"
    docker = manifest["docker"]
    assert docker["uri"] == "https://download.docker.com/linux/ubuntu"
    assert docker["component"] == "stable"
    assert docker["signed_by"] == "/etc/apt/keyrings/docker.asc"
    packages = docker["packages"]
    engine = {"docker-ce", "docker-ce-cli", "docker-ce-rootless-extras"}
    assert {k for k, v in packages.items() if not v.get("optional")} == engine | {
        "containerd.io",
        "docker-buildx-plugin",
    }
    assert {k for k, v in packages.items() if v.get("optional")} == {"docker-compose-plugin"}
    assert len({packages[name]["version"] for name in engine}) == 1
    for package in packages.values():
        assert package["version"].endswith("~ubuntu.26.04~resolute")
    artifacts = [manifest["ubuntu"], manifest["runner"], *packages.values()]
    assert len({artifact["sha256"] for artifact in artifacts}) == len(artifacts)
    for artifact in artifacts:
        assert re.fullmatch("[0-9a-f]{64}", artifact["sha256"])
    for section in ("ubuntu", "runner", "docker"):
        assert re.fullmatch("[0-9A-F]{40}", manifest[section]["signer"])
