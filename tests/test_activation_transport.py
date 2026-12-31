"""Rehearse the activation action with no remote call or real credential."""

import json
from importlib import import_module
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from ansible.plugins.become.sudo import BecomeModule
from ansible.plugins.connection.ssh import Connection
from ansible.plugins.loader import action_loader, init_plugin_loader

from ansible import module_utils

ROLE = Path("ansible/roles/forgejo_runner").resolve()
SENTINEL = b"synthetic-do-not-emit"
REMOTE = "/home/operator/ansible-tmp-synthetic"


@pytest.fixture(scope="session")
def action_plugin():
    init_plugin_loader()
    action_loader.add_directory(str(ROLE / "action_plugins"))
    plugin = action_loader.get("runner_activate", class_only=True)
    assert plugin is not None
    return plugin


@pytest.fixture
def action(action_plugin, monkeypatch, tmp_path):
    task = SimpleNamespace(
        no_log=True,
        async_val=0,
        diff=False,
        check_mode=False,
        delegate_to=None,
        args={
            "pools": [],
            "manifest": "synthetic",
            "machine_sha256": "a" * 64,
            "binding": {
                "key": "alpha",
                "uid": 2200,
                "label": "ci-alpha",
                "image": "synthetic",
                "registration": {
                    "origin": "https://forgejo.example.invalid",
                    "scope": "org/alpha",
                    "owner_id": 1,
                    "repo_id": None,
                    "runner_id": 2,
                    "uuid": "11111111-2222-3333-4444-555555555555",
                    "generation": 1,
                },
            },
            "bundle": str(tmp_path / "bundle"),
            "credentials": str(tmp_path / "envelopes"),
        },
    )
    shell = SimpleNamespace(
        tmpdir=None, join_path=lambda *parts: "/".join(parts), remove=Mock(return_value="cleanup")
    )
    connection = object.__new__(Connection)
    connection._shell = shell
    sudo = BecomeModule()
    monkeypatch.setattr(sudo, "get_option", lambda name: {"become_user": "root"}[name])
    connection.become = sudo
    options = {
        "remote_user": "operator",
        "host_key_checking": True,
        "ssh_args": "-o StrictHostKeyChecking=yes -o ControlPath=none -o RequestTTY=no",
    }
    monkeypatch.setattr(connection, "get_option", options.__getitem__)
    monkeypatch.setattr(connection, "is_pipelining_enabled", lambda wrap_async=False: True)
    action = action_plugin(task, connection, None, None, None)
    action._display = SimpleNamespace(verbosity=0)

    def make_tmp():
        shell.tmpdir = REMOTE
        action._cleanup_remote_tmp = True
        return REMOTE

    monkeypatch.setattr(action, "_make_tmp_path", Mock(side_effect=make_tmp))
    monkeypatch.setattr(action, "_low_level_execute_command", Mock(return_value={"rc": 0}))
    monkeypatch.setattr(action, "_transfer_file", Mock())
    monkeypatch.setattr(action, "_execute_module", Mock())
    return action, options


@pytest.fixture
def helpers(monkeypatch):
    def load(name):
        directory = str(ROLE / "module_utils")
        module_utils.__path__.insert(0, directory)
        try:
            return import_module(f"ansible.module_utils.{name}")
        finally:
            module_utils.__path__.remove(directory)

    artifact = load("runner_artifact")
    lifecycle = load("runner_lifecycle")
    render = load("runner_render")

    def install(root, bundle, manifest):
        assert root.stat().st_mode & 0o777 == 0o700
        path = root / render.RUNNER.lstrip("/")
        path.parent.mkdir(parents=True)
        path.write_bytes(b"pinned runner fixture")
        return True

    monkeypatch.setattr(artifact, "install", Mock(side_effect=install))
    monkeypatch.setattr(lifecycle, "operator_file", Mock(return_value=SENTINEL))
    return artifact.install, lifecycle.operator_file


def test_preflight_precedes_transfer_and_only_activation_has_token(action, helpers):
    action, _ = action
    install, resolve = helpers
    seen = []

    def execute(name, args, task_vars):
        assert name == "runner_activate"
        seen.append(args)
        if len(seen) == 1:
            install.assert_not_called()
            resolve.assert_not_called()
            assert set(args) == {"pools", "manifest", "machine_sha256", "binding"}
            return {"changed": False, "ready": True, "diagnostic": SENTINEL}
        assert args["token"] == SENTINEL.decode()
        assert args["payload"] == REMOTE + "/forgejo-runner"
        source, destination = action._transfer_file.call_args.args
        assert Path(source).read_bytes() == b"pinned runner fixture"
        assert destination == args["payload"]
        return {"changed": True, "ready": True, "invocation": args, "stderr": SENTINEL}

    action._execute_module.side_effect = execute
    assert action.run() == {"changed": True}
    action._transfer_file.assert_called_once()
    action._connection._shell.remove.assert_called_once_with(REMOTE, recurse=True)
    assert vars(resolve.call_args.args[1]) == seen[0]["binding"]["registration"]
    assert "token" not in action._task.args
    assert not Path(action._transfer_file.call_args.args[0]).exists()


@pytest.mark.parametrize("setting", ["no_log", "diff", "check_mode", "async_val", "strict", "pipe"])
def test_unsafe_transport_stops_before_any_remote_call(action, monkeypatch, setting):
    action, options = action
    if setting == "strict":
        options["ssh_common_args"] = "-S /local/unreviewed.sock"
    elif setting == "pipe":
        monkeypatch.setattr(action._connection, "is_pipelining_enabled", lambda **kwargs: False)
    else:
        setattr(action._task, setting, setting != "no_log")
    assert action.run() == {
        "failed": True,
        "msg": "Runner activation failed during transport check.",
    }
    action._execute_module.assert_not_called()
    action._transfer_file.assert_not_called()


def test_preflight_refusal_stops_before_artifact_and_credential(action, helpers):
    action, _ = action
    action._execute_module.return_value = {"failed": True, "msg": SENTINEL}
    assert action.run() == {
        "failed": True,
        "msg": "Runner activation failed during guest preflight.",
    }
    action._transfer_file.assert_not_called()
    for helper in helpers:
        helper.assert_not_called()


def test_guest_exception_and_noisy_stdout_are_sanitized(action, helpers, capsys):
    action, _ = action
    action._execute_module.side_effect = [
        {"changed": False, "ready": True},
        RuntimeError(SENTINEL.decode()),
    ]
    assert action.run() == {
        "failed": True,
        "msg": "Runner activation failed during guest activation.",
    }
    action._connection._shell.remove.assert_called_once_with(REMOTE, recurse=True)
    result = action._parse_returned_data(
        {"rc": 0, "stdout": SENTINEL.decode() + "\n" + json.dumps({"changed": True})},
        "legacy",
    )
    assert result.failed
    out, err = capsys.readouterr()
    assert SENTINEL.decode() not in out + err


def test_actual_module_style_gate_rejects_file_transport(action):
    action, _ = action
    with pytest.raises(ValueError, match="must use pipelining"):
        action._is_pipelining_enabled("old")


def test_activation_requires_explicit_guest_readiness(action, helpers):
    action, _ = action
    action._execute_module.side_effect = [
        {"changed": False, "ready": True},
        {"changed": True},
    ]
    assert action.run()["failed"]
    action._connection._shell.remove.assert_called_once_with(REMOTE, recurse=True)


def test_failed_payload_cleanup_is_static(action, helpers):
    action, _ = action
    action._execute_module.side_effect = [{"changed": False, "ready": True}] * 2
    action._low_level_execute_command.return_value = {"rc": 1, "stderr": SENTINEL}
    assert action.run() == {
        "failed": True,
        "msg": "Runner activation failed during remote payload cleanup.",
    }


def test_only_target_registration_resolved(action, helpers):
    action, _ = action
    original = action._task.args["binding"]
    reg = original["registration"] | {
        "scope": "repo/beta/work",
        "owner_id": 3,
        "repo_id": 4,
        "runner_id": 5,
        "uuid": "22222222-2222-3333-4444-555555555555",
    }
    other = original | {"key": "beta", "uid": 2201, "label": "ci-beta", "registration": reg}
    action._task.args["binding"] = {"target": "beta", "bindings": [original, other]}
    action._execute_module.side_effect = [
        {"changed": False, "ready": True},
        {"changed": True, "ready": True},
    ]
    assert action.run() == {"changed": True}
    _, resolve = helpers
    resolve.assert_called_once()
    assert vars(resolve.call_args.args[1]) == reg
