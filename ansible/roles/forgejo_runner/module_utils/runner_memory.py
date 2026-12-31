"""Raise one installed pool's budget without restarting services or reading tokens."""

import os
import stat
from pathlib import Path
from tempfile import TemporaryDirectory

from ansible.module_utils.runner_activation import baseline, installation, receipt, select
from ansible.module_utils.runner_bootstrap import guest_lock
from ansible.module_utils.runner_contract import plan_id, require, validate
from ansible.module_utils.runner_packages import approved
from ansible.module_utils.runner_runtime import SYSTEM, check_budget, limits, pilot_ready, pool_user
from ansible.module_utils.runner_state import STATE


def replace(path, contents):
    with TemporaryDirectory(dir=path.parent) as temp:
        staged = Path(temp) / "new"
        with staged.open("xb") as tmp:
            tmp.write(contents)
            tmp.flush()
            os.fchown(tmp.fileno(), 0, 0)
            os.fchmod(tmp.fileno(), stat.S_IMODE(path.stat().st_mode))
            os.fsync(tmp.fileno())
        staged.replace(path)


def verify(module, run):
    pool, candidates = baseline(module, run)
    key = pool["key"]
    require(installation(candidates, key, module.params), "missing activation")
    pilot_ready(run, pool, True, secondary=key != next(iter(candidates)))
    return pool, candidates


def raise_memory(module, run):
    params = module.params
    params["token"] = None
    desired = params["pools"]
    memory = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") // 2**20
    validate(desired, os.cpu_count(), memory)
    target, candidates = select(desired, params["binding"])
    prior = params["previous_memory_mib"]
    require(type(prior) is int and prior < target["memory_mib"], "expected a memory increase")
    old = [p | {"memory_mib": prior} if p["key"] == target["key"] else p for p in desired]
    with guest_lock():
        plan = STATE / "plan"
        if approved(plan, plan_id(desired).encode()):
            verify(module, run)
            return False
        require(approved(plan, plan_id(old).encode()), "unexpected prior plan")
        params["pools"] = old
        try:
            before, _ = verify(module, run)
        finally:
            params["pools"] = desired
        socket = f"unix:///run/user/{before['uid']}/docker.sock"
        require(
            not pool_user(run, before, "timeout", "10", "docker", "--host", socket, "ps", "-q"),
            "target engine busy",
        )
        directory = SYSTEM / f"user-{before['uid']}.slice.d"
        updates = {directory / "50-homelab.conf": limits(target)[directory]}
        for key, candidate in candidates.items():
            name = "activation" if key == next(iter(candidates)) else f"activation-{key}"
            updates[STATE / name] = receipt(params, candidate)
        updates[plan] = plan_id(desired).encode()
        if module.check_mode:
            return True
        originals = {path: path.read_bytes() for path in updates}
        try:
            for path, data in updates.items():
                replace(path, data)
            run(["systemctl", "daemon-reload"])
            verify(module, run)
        except Exception:
            for path, data in originals.items():
                replace(path, data)
            run(["systemctl", "daemon-reload"])
            check_budget(before)
            raise
        return True
