"""Send activation data only via the pinned Ansible SSH stdin pipeline."""

import json
import shlex
from pathlib import Path
from tempfile import TemporaryDirectory

from ansible.plugins.action import ActionBase
from ansible.plugins.become.sudo import BecomeModule
from ansible.plugins.connection.ssh import Connection

from ansible import __version__, module_utils
from ansible import constants as C

ROLE = Path(__file__).resolve().parents[1]
INPUTS = {"pools", "manifest", "machine_sha256", "binding"}
SSH_ARGS = "-o StrictHostKeyChecking=yes -o ControlPath=none -o RequestTTY=no".split()


class ActionModule(ActionBase):
    def _guard(self, task_vars):
        connection = self._connection
        task = self._task
        if (
            __version__ != "2.22.1"
            or task.no_log is not True
            or any((task.async_val, task.diff, task.check_mode, task.delegate_to))
            or C.DEFAULT_DEBUG
            or C.DEFAULT_KEEP_REMOTE_FILES
            or self._display.verbosity
            or C.config.get_config_value("INJECT_INVOCATION", variables=task_vars)
            or type(connection) is not Connection
            or type(connection.become) is not BecomeModule
            or self.get_become_option("become_user") != "root"
            or self._get_remote_user() == "root"
            or self.get_connection_option("host_key_checking") is not True
            or connection._shell.tmpdir is not None
        ):
            raise ValueError("unsafe activation transport")
        args = shlex.split(self.get_connection_option("ssh_args"))
        extras = [
            arg
            for name in ("ssh_common_args", "ssh_extra_args", "sftp_extra_args", "scp_extra_args")
            for arg in shlex.split(self.get_connection_option(name) or "")
        ]
        if args[: len(SSH_ARGS)] != SSH_ARGS or any(arg.startswith("-S") for arg in args + extras):
            raise ValueError("strict SSH arguments required")
        self._is_pipelining_enabled("new")

    def _is_pipelining_enabled(self, module_style, wrap_async=False):
        if not super()._is_pipelining_enabled(module_style, wrap_async):
            raise ValueError("activation module must use pipelining")
        return True

    def _configure_module(self, module_name, module_args, task_vars):
        module, path = super()._configure_module(module_name, module_args, task_vars)
        if Path(path).resolve() != ROLE / "library/runner_activate.py":
            raise ValueError("unexpected activation module")
        return module, path

    def _parse_returned_data(self, res, profile):
        result = {"failed": True}
        try:
            response = json.loads(res["stdout"])
            if res["rc"] == 0 and type(response) is dict and response.get("failed", False) is False:
                result = {
                    k: response[k] for k in ("changed", "ready") if type(response.get(k)) is bool
                }
        except TypeError, ValueError, RecursionError:
            pass
        # The base parser can print non-JSON lines. Give it only allowlisted values.
        clean = {"rc": 0, "stdout": json.dumps(result), "stderr": ""}
        return super()._parse_returned_data(clean, profile)

    def _release_payload(self, remote):
        shell = self._connection._shell
        try:
            if (
                not self._should_remove_tmp_path(remote)
                or self._low_level_execute_command(
                    shell.remove(remote, recurse=True), sudoable=False
                )["rc"]
                != 0
            ):
                raise ValueError("remote payload cleanup failed")
        finally:
            shell.tmpdir = None

    def run(self, tmp=None, task_vars=None):
        phase = "transport check"
        try:
            task_vars = task_vars or {}
            self._guard(task_vars)
            args = self._task.args
            if args.keys() != INPUTS | {"bundle", "credentials"}:
                raise ValueError("unexpected activation arguments")
            base = {key: args[key] for key in INPUTS}
            binding = base["binding"]
            if not isinstance(binding, dict) or binding.keys() != {
                "key",
                "uid",
                "label",
                "image",
                "registration",
            }:
                raise ValueError("invalid activation binding")
            if not isinstance(binding["registration"], dict):
                raise ValueError("invalid activation registration")
            base["binding"] = binding = dict(binding)
            binding["registration"] = dict(binding["registration"])
            bundle, credentials = (Path(args[key]) for key in ("bundle", "credentials"))
            if any(path.anchor != "/" or ".." in path.parts for path in (bundle, credentials)):
                raise ValueError("absolute controller paths required")

            # Custom module_utils search paths apply to bundling, not Python imports.
            directory = str(ROLE / "module_utils")
            module_utils.__path__.insert(0, directory)
            try:
                from ansible.module_utils.runner_artifact import install
                from ansible.module_utils.runner_lifecycle import Registration, operator_file
                from ansible.module_utils.runner_render import RUNNER
            finally:
                module_utils.__path__.remove(directory)

            phase = "guest preflight"
            registration = Registration(**binding["registration"])
            response = self._execute_module("runner_activate", dict(base), task_vars=task_vars)
            if (
                response.get("failed")
                or response.get("ready") is not True
                or response.get("changed") is not False
            ):
                raise ValueError("guest preflight refused")

            phase = "artifact staging"
            with TemporaryDirectory(prefix="runner-activation-") as scratch:
                root = Path(scratch)
                install(root, bundle, base["manifest"])
                source = root / RUNNER.lstrip("/")
                remote = self._make_tmp_path()
                try:
                    payload = self._connection._shell.join_path(remote, "forgejo-runner")
                    self._transfer_file(str(source), payload)
                    phase = "controller credential lookup"
                    token = operator_file(credentials, registration).decode("ascii")
                    phase = "guest activation"
                    response = self._execute_module(
                        "runner_activate",
                        dict(base, payload=payload, token=token),
                        task_vars=task_vars,
                    )
                    if (
                        response.get("failed")
                        or response.get("ready") is not True
                        or type(response.get("changed")) is not bool
                    ):
                        raise ValueError("guest activation failed")
                finally:
                    try:
                        self._release_payload(remote)
                    except Exception:
                        phase = "remote payload cleanup"
                        raise
                return {"changed": response["changed"]}
        except Exception:
            # Transport diagnostics may contain arguments. Report only the fixed phase.
            return {"failed": True, "msg": f"Runner activation failed during {phase}."}
