"""Small, isolated Compose exercise of the staged Caddy, sender and receiver."""

import json
import os
import subprocess
import sys
import time
import uuid

import pytest
import yaml

CADDY = "caddy@sha256:6aeddd44c3078b0f9a35206472a11420648a79c184603ef95957d0a20044cb2b"
VECTOR = "timberio/vector@sha256:7082f74b3b403057f75fdde4233a61e91c665b3c94106cd1792b86c2a5042a63"
MARKER = "private-canary"


def run(*args, stdin=None):
    return subprocess.run(  # noqa: S603
        args, check=True, input=stdin, text=True, stdout=subprocess.PIPE, timeout=120
    ).stdout


def certificates(tmp, web, receiver):
    ca = tmp / "ca.crt"
    key = tmp / "ca.key"
    run(
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
        "-subj",
        "/CN=fixture",
        "-days",
        "1",
        "-keyout",
        key,
        "-out",
        ca,
    )
    for root, host in [(web, "web.example.invalid"), (receiver, "logs.example.invalid")]:
        tls = root / "etc/web-telemetry/tls"
        (tls / "ca.crt").write_bytes(ca.read_bytes())
        ext = tmp / "ext"
        purpose = "clientAuth" if root == web else "serverAuth"
        ext.write_text(f"subjectAltName=DNS:{host},IP:127.0.0.1\nextendedKeyUsage={purpose}\n")
        run(
            "openssl",
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-subj",
            f"/CN={host}",
            "-keyout",
            tls / "peer.key",
            "-out",
            tmp / "peer.csr",
        )
        run(
            "openssl",
            "x509",
            "-req",
            "-in",
            tmp / "peer.csr",
            "-CA",
            ca,
            "-CAkey",
            key,
            "-days",
            "1",
            "-extfile",
            ext,
            "-out",
            tls / "peer.crt",
        )


def agent(root, name):
    conf = root / "etc/web-telemetry"
    service = yaml.safe_load((conf / "compose.yml").read_text())["services"]["telemetry"]
    service.update(image=VECTOR, restart="no", user=f"{os.getuid()}:{os.getgid()}")
    assert service["mem_limit"] == service["memswap_limit"] == "128m"
    assert service["cpus"] == 0.25 and service["pids_limit"] == 48
    assert service["logging"]["options"] == {"max-size": "10m", "max-file": "5"}
    volumes = []
    for mount in service["volumes"]:
        if mount.startswith(("/proc:", "/sys:")):
            continue
        if mount.startswith("data:"):
            (root / "data").mkdir()
            volumes.append(f"{root}/data:/var/lib/vector")
        else:
            volumes.append(str(root) + mount)
    service["volumes"] = volumes
    if name == "receiver":
        del service["ports"]
        service["networks"] = {"default": {"aliases": ["logs.example.invalid"]}}
    else:
        del service["environment"]
        path = conf / "vector.yaml"
        path.write_text(
            path.read_text().replace("logs.example.invalid:6600", "logs.example.invalid:6000")
        )
        assert yaml.safe_load(path.read_text())["sinks"]["upstream"]["buffer"] == {
            "type": "disk",
            "max_size": 268435488,
            "when_full": "drop_newest",
        }
    return service


def exercise(tmp, web):
    receiver = tmp / "logs.example.invalid/webhost-stage"
    certificates(tmp, web, receiver)
    config = web / "srv/edge/config/caddy.json"
    edge = json.loads(config.read_text())
    # Exercise the exact staged loggers over container-local HTTP without public ACME.
    edge["apps"]["http"]["servers"]["https"].update(
        listen=[":8080"], automatic_https={"disable": True}
    )
    # Exercise Caddy's separate error logger with a real refused upstream.
    edge["apps"]["http"]["servers"]["https"]["routes"].insert(
        0,
        {
            "match": [{"host": ["media.example.invalid"]}],
            "handle": [{"handler": "reverse_proxy", "upstreams": [{"dial": "127.0.0.1:1"}]}],
            "terminal": True,
        },
    )
    fixture = tmp / "edge.json"
    fixture.write_text(json.dumps(edge))
    project = tmp / "smoke.yml"
    project.write_text(
        yaml.safe_dump(
            {
                "networks": {"default": {"internal": True}},
                "services": {
                    "sender": agent(web, "sender"),
                    "receiver": agent(receiver, "receiver"),
                    "edge": {
                        "image": CADDY,
                        "user": f"{os.getuid()}:{os.getgid()}",
                        "command": ["caddy", "run", "--config", "/test.json"],
                        "mem_limit": "80m",
                        "cpus": 0.25,
                        "volumes": [
                            f"{fixture}:/test.json:ro",
                            f"{web}/srv/edge/state:/config",
                            f"{web}/srv/edge/data:/data",
                            f"{web}/srv/edge/static:/sites:ro",
                        ],
                    },
                },
            }
        )
    )
    name = "access-" + uuid.uuid4().hex[:10]

    def compose(*args):
        return run("docker", "compose", "-f", project, "-p", name, *args)

    def query(*args):
        history = compose("logs", "--no-color", "--no-log-prefix", "--tail", "10000", "receiver")
        assert MARKER not in history
        for line in history.splitlines():
            if line.startswith("{"):
                data = json.loads(line)
                if data.get("kind") == "request":
                    assert data.pop("source_type") == "vector"
                    assert set(data) == {"kind", "site", "status", "timestamp", "latency_ms"}
                    assert data["site"] in ("radio", "birds")
                    assert 100 <= data["status"] <= 599
        return run(sys.executable, "tools/web_requests.py", *args, stdin=history)

    def wait_for(text, *args):
        for _ in range(45):
            result = query(*args)
            if text in result:
                return result
            time.sleep(1)
        raise AssertionError(result[-500:])

    def hit(site, path):
        compose(
            "exec",
            "-T",
            "edge",
            "wget",
            "-qO-",
            "--header",
            f"Host: {site}.example.invalid",
            "--header",
            "Authorization: Bearer " + MARKER,
            "--header",
            "Cookie: k=" + MARKER,
            "--header",
            "X-Canary: " + MARKER,
            f"http://127.0.0.1:8080/{path}?key={MARKER}",
        )

    log = web / "srv/edge/state/webhost-access/requests.log"
    try:
        compose("up", "--wait", "-d")
        active = compose(
            "exec",
            "-T",
            "edge",
            "wget",
            "-qO-",
            "--header=Host: localhost:2019",
            "http://127.0.0.1:2019/config/",
        )
        assert json.loads(active) == edge
        hit("radio", MARKER)
        wait_for(" radio 200 ")
        with pytest.raises(subprocess.CalledProcessError):
            hit("media", MARKER)
        wait_for(" radio 502 ", "--errors")
        compose("stop", "receiver")
        hit("birds", "")
        assert MARKER not in compose("logs", "edge")
        assert MARKER not in log.read_text()
        record = json.loads(log.read_text().splitlines()[-1])
        assert record["logger"] == "http.log.access.webhost.birds"
        assert "request" not in record and "resp_headers" not in record
        record.update(status=503, duration=0.41234, extra=MARKER)
        with log.open("a") as stream:
            print(json.dumps(record), file=stream)
            print(json.dumps(dict(record, status=800)), file=stream)
            print(json.dumps(dict(record, logger="http.log.access.webhost.foreign")), file=stream)
        time.sleep(2)
        compose("start", "receiver")
        wait_for("birds 503 412.34", "--site", "birds", "--errors", "--min-ms", "400")
        result = wait_for(" birds 200 ")
        assert "birds 2 0 1 " in result and "foreign" not in result
        # A short burst over the burst allowance. Check a tail marker after refill.
        with log.open("a") as stream:
            stream.write((json.dumps(dict(record, status=202)) + "\n") * 600)
        wait_for(" birds 202 ")
        time.sleep(11)
        with log.open("a") as stream:
            print(json.dumps(dict(record, status=204)), file=stream)
        result = wait_for(" birds 204 ", "--site", "birds")
        sample = int(result.splitlines()[1].split()[1])
        assert 3 < sample < 603
        for service in ["sender", "receiver"]:
            container = compose("ps", "-q", service).strip()
            peak = compose("exec", "-T", service, "cat", "/sys/fs/cgroup/memory.peak")
            print(service, "peak bytes", peak.strip())
            assert (
                run(
                    "docker", "inspect", "-f", "{{.State.OOMKilled}} {{.RestartCount}}", container
                ).strip()
                == "false 0"
            )
        print("Recovered after receiver outage, bounded sample", sample)
    except Exception:
        print(compose("logs", "--tail", "6")[-2000:])
        raise
    finally:
        compose("down", "-v", "--timeout", "4")


def events_path(tmp, web):
    """Reuse the synthetic access records through a loopback-only collector."""
    stage = tmp / "events-stage"
    tls = tmp / "logs.example.invalid/webhost-stage/etc/web-telemetry/tls"
    kit = tmp / "kit"
    for filename in ("ca.crt", "peer.crt", "peer.key", "admin-password"):
        (kit / filename).write_text("fixture-only")
    run(
        "ansible-playbook",
        "-i",
        "examples/events/collector.yml",
        "ansible/events.yml",
        "-e",
        f"events_stage={stage} events_kit={kit} events_web_kit={tls} events_uid={os.getuid()}",
    )
    project = tmp / "smoke.yml"
    sender = yaml.safe_load(project.read_text())["services"]["sender"]
    agent_config = web / "etc/web-telemetry/vector.yaml"
    agent_config.write_text(
        agent_config.read_text().replace("logs.example.invalid:6000", "127.0.0.1:6514")
    )
    services = yaml.safe_load((stage / "compose.yaml").read_text())["services"]
    sender["image"] = services["vector"]["image"]
    services["sender"] = sender
    stack = {name: services[name] for name in ("loki", "grafana", "vector", "sender")}
    for name, service in stack.items():
        service["network_mode"] = "none" if name == "loki" else "service:loki"
    project.write_text(yaml.safe_dump({"services": stack}))
    name = "events-" + uuid.uuid4().hex[:10]

    def compose(*args):
        return run("docker", "compose", "-f", project, "-p", name, *args, stdin="")

    def query(expr):
        raw = compose(
            "exec",
            "-T",
            "grafana",
            "curl",
            "-fsS",
            "-G",
            "-u",
            "admin:fixture-only",
            "http://127.0.0.1:3000/api/datasources/proxy/uid/loki/loki/api/v1/query_range",
            "--data-urlencode",
            "query=" + expr,
            "--data-urlencode",
            "step=1",
            "--data-urlencode",
            "since=5m",
        )
        assert MARKER not in raw
        return json.loads(raw)["data"]["result"]

    try:
        compose("up", "-d", "--wait")
        compose(
            "exec",
            "-T",
            "grafana",
            "curl",
            "-fsS",
            "--retry-all-errors",
            "--retry",
            "45",
            "--retry-delay",
            "2",
            "http://127.0.0.1:3000/api/health",
        )
        # A valid client must pass the very same server verification as both denials.
        handshake = [
            "exec",
            "-T",
            "sender",
            "openssl",
            "s_client",
            "-tls1_2",
            "-brief",
            "-verify_ip",
            "127.0.0.1",
            "-verify_return_error",
            "-CAfile",
            "/etc/vector/tls/ca.crt",
            "-connect",
            "127.0.0.1:6514",
        ]
        compose(*handshake, "-cert", "/etc/vector/tls/peer.crt", "-key", "/etc/vector/tls/peer.key")
        compose(
            "exec",
            "-T",
            "sender",
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-subj",
            "/CN=other",
            "-days",
            "1",
            "-keyout",
            "/var/lib/vector/other.key",
            "-out",
            "/var/lib/vector/other.crt",
        )
        for extra in (
            [],
            ["-cert", "/var/lib/vector/other.crt", "-key", "/var/lib/vector/other.key"],
        ):
            with pytest.raises(subprocess.CalledProcessError):
                compose(*handshake, *extra)
        (web / "var/log/webhost/backup.log").write_text("backup success\n" + MARKER + "\n")
        with (web / "var/log/webhost/deploy.log").open("a") as stream:
            print("deploy", "a" * 40, "0", file=stream)
        access = web / "srv/edge/state/webhost-access/requests.log"
        record = json.loads(access.read_text().splitlines()[-1])
        with access.open("a") as stream:
            print(json.dumps(dict(record, status=503, duration=0.41234, extra=MARKER)), file=stream)
        panels = json.loads((stage / "fleet.json").read_text())["panels"]
        for _ in range(75):
            results = query('{device="web"}')
            events = [json.loads(line) for stream in results for _, line in stream["values"]]
            if {item["kind"] for item in events} == {
                "sample",
                "request",
                "deploy",
                "backup",
            } and any(item.get("status") == 503 for item in events):
                break
            time.sleep(1)
        else:
            pytest.fail("Missing web records")
        assert any(
            item.get("status") == 503 and item.get("latency_ms") == 412.34 for item in events
        )
        assert query(panels[-1]["targets"][0]["expr"])
        for target in panels[-2]["targets"]:
            assert any(s["metric"] == {"site": "birds"} for s in query(target["expr"]))
        metrics = compose("exec", "-T", "grafana", "curl", "-fsS", "http://127.0.0.1:9598/metrics")
        assert 'host_memory_available_bytes{host="web"}' in metrics
    finally:
        compose("down", "-v", "--timeout", "4")
