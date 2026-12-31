"""Synthetic user-manager and Docker responses. No privileged or service commands run."""

from pathlib import Path

import ansible.module_utils
import pytest

ansible.module_utils.__path__.append(
    str(Path("ansible/roles/forgejo_runner/module_utils").resolve())
)
from ansible.module_utils import runner_runtime as runtime  # noqa: E402

POOL = {"key": "alpha", "uid": 2200}
UNIT = "forgejo-runner-alpha.service"
MUTATIONS = {"daemon-reload", "enable", "start", "disable", "stop", "restart"}


class Manager:
    def __init__(self, root):
        self.root = root
        self.commands = []
        self.enabled = self.active = False
        self.failed = ""
        self.override = {}
        self.existing = ""
        self.environment = "HOME=/var/lib/ci-alpha\nPATH=/usr/bin:/bin"
        self.usage = "Images=0\nContainers=0\nLocal Volumes=0\nBuild Cache=0"

    def run(self, args):
        assert args[:5] == ["runuser", "-u", "ci-alpha", "--", "env"]
        assert "XDG_RUNTIME_DIR=/run/user/2200" in args
        command = args[12:]
        if "docker" in command:
            index = command.index("docker")
            assert command[index + 1 : index + 3] == ["--host", "unix:///run/user/2200/docker.sock"]
            return self.usage if "system" in command else "bridge\nhost\nnone"
        if "test" in command:
            assert command[-2] in ("-e", "-L")
            if command[-1] == self.existing:
                raise ValueError("existing state")
            return ""
        assert command[:6] == [
            "timeout",
            "--kill-after=2s",
            "30s",
            "systemctl",
            "--user",
            "--no-ask-password",
        ]
        action = command[6]
        self.commands.append(action)
        if action == "show-environment":
            return self.environment
        if action == "show":
            expected = f"{runtime.RUNNER} --config /etc/forgejo-runner/alpha/config.json daemon"
            fields = {
                "LoadState": "loaded",
                "FragmentPath": str(self.root / UNIT),
                "DropInPaths": "",
                "NeedDaemonReload": "no",
                "ActiveState": "active" if self.active else "inactive",
                "MainPID": "812" if self.active else "0",
                "UnitFileState": "enabled" if self.enabled else "disabled",
                "ExecStart": f"{{ path={runtime.RUNNER} ; argv[]={expected} ; ignore_errors=no }}",
            }
            return "\n".join(f"{k}={v}" for k, v in (fields | self.override).items())
        if action.startswith("list-"):
            assert command[7:] == ["--all", "--no-legend", "--plain", "--type=service"]
            if self.failed == action:
                return ""
            rows = "docker.service  enabled  enabled"
            return rows + ("\n" + UNIT + "  disabled  enabled" if self.existing == UNIT else "")
        assert action in MUTATIONS
        if action == self.failed:
            raise ValueError("synthetic failure")
        if action in {"enable", "disable"}:
            self.enabled = action == "enable"
        if action in {"start", "stop"}:
            self.active = action == "start"
        return ""


@pytest.fixture
def manager(monkeypatch, tmp_path):
    proc = tmp_path / "812"
    proc.mkdir()
    (proc / "status").write_text("Uid:\t2200\t2200\t2200\t2200\n")
    (proc / "exe").symlink_to(runtime.RUNNER)
    monkeypatch.setattr(runtime, "PROC", tmp_path)
    monkeypatch.setattr(runtime, "USER_UNITS", tmp_path)
    monkeypatch.setattr(runtime, "safe_file", lambda path: path == tmp_path / UNIT)

    def check_engine(run, pool, complete, *, readonly):
        assert complete and readonly and pool == POOL

    monkeypatch.setattr(runtime, "engine", check_engine)
    return Manager(tmp_path)


def test_first_start_and_read_only_repeat(manager):
    runtime.pilot_ready(manager.run, POOL, installed=False)
    assert not MUTATIONS.intersection(manager.commands)
    runtime.start_pilot(manager.run, POOL)
    assert manager.active and manager.enabled
    assert manager.commands[-4:] == ["start", "show", "enable", "show"]
    assert MUTATIONS.intersection(manager.commands) == {"daemon-reload", "enable", "start"}

    manager.commands.clear()
    manager.usage = "Images=1"  # The established pilot may have run jobs.
    runtime.pilot_ready(manager.run, POOL, installed=True)
    assert manager.commands == ["show-environment", "show"]


@pytest.mark.parametrize("existing", [UNIT, "/var/lib/ci-alpha/.runner", "/var/lib/ci-alpha/.env"])
def test_existing_state_refuses_before_activation(manager, existing):
    manager.existing = existing
    with pytest.raises(ValueError, match="existing"):
        runtime.pilot_ready(manager.run, POOL, installed=False)
    assert not MUTATIONS.intersection(manager.commands)


@pytest.mark.parametrize("override", ["LD_PRELOAD", "HTTPS_PROXY", "SSL_CERT_FILE", "PATH"])
def test_unreviewed_manager_environment(manager, override):
    manager.environment += f"\n{override}=/unexpected"
    with pytest.raises(ValueError, match="environment"):
        runtime.pilot_ready(manager.run, POOL, installed=False)
    assert not MUTATIONS.intersection(manager.commands)


@pytest.mark.parametrize("listing", ["list-unit-files", "list-units"])
def test_incomplete_service_inventory_is_not_absence(manager, listing):
    manager.failed = listing
    with pytest.raises(ValueError, match="missing engine"):
        runtime.pilot_ready(manager.run, POOL, installed=False)
    assert not MUTATIONS.intersection(manager.commands)


def test_ubuntu_manager_defaults(manager):
    manager.environment = """HOME=/var/lib/ci-alpha
LANG=C.UTF-8
LOGNAME=ci-alpha
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:\
/usr/games:/usr/local/games:/snap/bin:/snap/bin
USER=ci-alpha
XDG_RUNTIME_DIR=/run/user/2200
XDG_DATA_DIRS=/usr/local/share/:/usr/share/:/var/lib/snapd/desktop
DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/2200/bus
GPG_AGENT_INFO=/run/user/2200/gnupg/S.gpg-agent:0:1
SSH_AUTH_SOCK=/run/user/2200/openssh_agent"""
    runtime.pilot_ready(manager.run, POOL, installed=False)
    assert not MUTATIONS.intersection(manager.commands)


@pytest.mark.parametrize(
    "override",
    [
        "SSH_AUTH_SOCK=/run/user/2201/openssh_agent",
        "SSH_AUTH_SOCK=/run/user/2200/other",
        "GPG_AGENT_INFO=/run/user/2201/gnupg/S.gpg-agent:0:1",
        "GPG_AGENT_INFO=/run/user/2200/gnupg/S.gpg-agent:0:2",
        "PATH=/usr/bin:/usr/games/custom",
    ],
)
def test_unexpected_agent_or_path(manager, override):
    manager.environment += "\n" + override
    with pytest.raises(ValueError, match="environment"):
        runtime.pilot_ready(manager.run, POOL, installed=False)
    assert not MUTATIONS.intersection(manager.commands)


def test_fresh_requires_pristine_engine(manager):
    manager.usage = manager.usage.replace("Build Cache=0", "Build Cache=1")
    with pytest.raises(ValueError, match="workload state"):
        runtime.pilot_ready(manager.run, POOL, installed=False)


@pytest.mark.parametrize("field", ["ExecStart", "DropInPaths", "FragmentPath", "NeedDaemonReload"])
def test_unit_drift_refuses_before_enable(manager, field):
    manager.override[field] = "unexpected"
    with pytest.raises(ValueError, match="effective"):
        runtime.start_pilot(manager.run, POOL)
    assert not {"enable", "start"}.intersection(manager.commands)


def test_repeat_refuses_stopped_or_wrong_uid(manager):
    manager.enabled = True
    with pytest.raises(ValueError, match="not active"):
        runtime.pilot_ready(manager.run, POOL, installed=True)
    manager.active = True
    (manager.root / "812/status").write_text("Uid:\t2201\t2201\t2201\t2201\n")
    with pytest.raises(ValueError, match="identity"):
        runtime.pilot_ready(manager.run, POOL, installed=True)
    assert not MUTATIONS.intersection(manager.commands)


@pytest.mark.parametrize("operation", ["enable", "start"])
def test_failed_fresh_activation_disables_and_stops(manager, operation):
    manager.failed = operation
    with pytest.raises(ValueError, match="synthetic failure"):
        runtime.start_pilot(manager.run, POOL)
    assert manager.commands[-3:] == ["disable", "stop", "show"]
    assert not manager.active and not manager.enabled


@pytest.mark.parametrize(("linger", "message"), [(False, "lacks linger"), (True, "manager")])
def test_read_only_engine_refuses_without_repair(monkeypatch, linger, message):
    marker = runtime.STATE / "engine-2200"
    linger_path = Path("/var/lib/systemd/linger/ci-alpha")
    monkeypatch.setattr(
        Path, "exists", lambda path: path == marker or (linger and path == linger_path)
    )
    monkeypatch.setattr(runtime, "approved", lambda path, _: path == marker)

    def run(args):
        assert not MUTATIONS.intersection(args)
        if "realpath" in args:
            return "/var/lib/ci-alpha/.config/systemd/user/docker.service"
        if "sha256sum" in args:
            return runtime.UNIT_SHA256 + "  synthetic"
        if "systemctl" in args:
            assert "show" in args
            return "inactive"
        assert "test" in args
        return ""

    with pytest.raises(ValueError, match=message):
        runtime.engine(run, POOL, complete=True, readonly=True)


def test_secondary_requires_its_own_effective_config(manager):
    with pytest.raises(ValueError, match="effective"):
        runtime.start_pilot(manager.run, POOL, secondary=True)
    assert "start" not in manager.commands
    command = f"{runtime.RUNNER} --config /etc/forgejo-runner-alpha/config.json daemon"
    manager.override["ExecStart"] = (
        f"{{ path={runtime.RUNNER} ; argv[]={command} ; ignore_errors=no }}"
    )
    runtime.start_pilot(manager.run, POOL, secondary=True)
    runtime.pilot_ready(manager.run, POOL, installed=True, secondary=True)
