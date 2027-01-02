"""Render the complete private collector and check pressure decisions."""

import json
import os
import subprocess

import yaml


def test_collector(tmp_path):
    stage = tmp_path / "events-stage"
    marker = "synthetic-credential"
    files = ("admin-password", "ca.crt", "peer.crt", "peer.key")
    for name in files:
        (tmp_path / name).write_text(marker)

    web = tmp_path / "web"
    web.mkdir()
    for name in files[1:]:
        (web / name).write_text("web-" + marker)

    def apply():
        result = subprocess.run(  # noqa: S603
            [  # noqa: S607
                "ansible-playbook",  # noqa: S607
                "-i",
                "examples/events/collector.yml",
                "ansible/events.yml",
                "-e",
                f"events_stage={stage} events_kit={tmp_path} events_web_kit={web}",
            ],
            env={**os.environ, "ANSIBLE_NOCOLOR": "1"},
            capture_output=True,
            text=True,
        )
        assert marker not in result.stdout + result.stderr
        return result

    result = apply()
    assert result.returncode == 0, result.stdout
    assert "changed=0" in apply().stdout
    for name in files:
        assert (stage / name).stat().st_mode & 0o777 == 0o400
    services = yaml.safe_load((stage / "compose.yaml").read_text())["services"]
    assert len(services) == 7
    for name in files[1:]:
        assert (stage / f"web-{name}").read_text() == "web-" + marker
        assert f"{stage}/web-{name}:/{name}:ro" in services["vector"]["volumes"]
        assert f"{stage}/{name}:/{name}:ro" in services["alloy"]["volumes"]
    assert sum(round(float(s["cpus"]) * 100) for s in services.values()) <= 95
    caps = {name: int(s["mem_limit"][:-1]) for name, s in services.items()}
    assert sum(caps.values()) <= 1518
    for name, base in (("grafana", 350), ("alloy", 170)):
        assert caps[name] >= base + 192
        assert services[name]["environment"]["GOMEMLIMIT"] == f"{int(base * 0.7)}MiB"
    for service in services.values():
        assert service["memswap_limit"] == service["mem_limit"]
        assert "@sha256:" in service["image"]
        assert service["read_only"] and service["cap_drop"] == ["ALL"]
        assert not service["volumes"][0]["bind"]["create_host_path"]
    for path in stage.glob("*.yaml"):
        yaml.safe_load(path.read_text())
    throttle = yaml.safe_load((stage / "vector.yaml").read_text())["transforms"]["bounded"]
    assert throttle["threshold"] == 200 and throttle["window_secs"] == 1
    assert throttle["key_field"] == "{{ device }}"
    assert json.loads((stage / "fleet.json").read_text())["panels"]
    (tmp_path / "peer.key").unlink()
    assert apply().returncode != 0


def test_pressure():
    def check(values):
        return subprocess.run(  # noqa: S603
            ["bash", "ansible/roles/events/files/events-disk", "pressure", *values.split()],  # noqa: S607
            capture_output=True,
        )

    assert not check("74 20 20").stdout
    for values in ["75 20 20", "55 19 20", "60 20 19"]:
        result = check(values)
        assert result.returncode == 0 and b"WARNING" in result.stdout
    for values in ["90 20 20", "30 9 20", "30 20 9"]:
        assert check(values).returncode != 0


def test_image_cache(tmp_path):
    # Intercept every disk operation, including attempts to select another disk.
    for tool, script in {
        "findmnt": 'if [ "$5" = "$SPLIT" ]; then echo /dev/other1; else echo /dev/demo1; fi',
        "lsblk": 'case "$2:$3" in TYPE:/dev/demo1) echo part;; PKNAME:/dev/demo1) echo demo;; '
        "TYPE:/dev/demo) echo disk;; *) exit 1;; esac",
        "blockdev": 'if [ "$1" = --getra ]; then echo "$SECTORS"; else echo "$@"; fi',
    }.items():
        stub = tmp_path / tool
        stub.write_text("#!/bin/sh\n" + script + "\n")
        stub.chmod(0o700)

    def check(disk="demo", sectors="16384", split=""):
        return subprocess.run(  # noqa: S603
            ["bash", "ansible/roles/events/files/events-disk", "image-cache", disk],  # noqa: S607
            env={
                **os.environ,
                "PATH": f"{tmp_path}:{os.environ['PATH']}",
                "SECTORS": sectors,
                "SPLIT": split,
            },
            text=True,
            capture_output=True,
        )

    assert check().stdout.strip() == "--setra 256 /dev/demo"
    for sectors in ["128", "256"]:
        result = check(sectors=sectors)
        assert result.returncode == 0 and not result.stdout
    for result in [check("other"), check("../demo"), check(split="/var/lib/containerd")]:
        assert result.returncode != 0 and not result.stdout
