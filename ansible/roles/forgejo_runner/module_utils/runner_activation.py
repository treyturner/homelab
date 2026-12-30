"""One ordinary repository runner on an already bootstrapped guest. No enrollment."""

import hashlib
import json
import os
import re
import stat
import tomllib
from pathlib import Path

from ansible.module_utils.runner_artifact import FILES, _directory, _read_regular
from ansible.module_utils.runner_bootstrap import DONE, NETFILTER, PACKAGED, guest_lock
from ansible.module_utils.runner_contract import check_packages, plan_id, require
from ansible.module_utils.runner_lifecycle import Registration, prepare
from ansible.module_utils.runner_packages import (
    apparmor,
    approved,
    validate_policy,
    verify_packages,
)
from ansible.module_utils.runner_render import CONFIG_ROOT, RUNNER
from ansible.module_utils.runner_runtime import (
    USER_UNITS,
    inspect_units,
    pilot_ready,
    start_pilot,
    verify_identities,
)
from ansible.module_utils.runner_state import STATE, inspect_base


def select(pools, binding):
    require(set(binding) == {"key", "uid", "label", "registration", "image"}, "unexpected input")
    reg = Registration(**binding["registration"])
    key = binding["key"]
    matches = [p for p in pools if p["key"] == key]
    require(len(matches) == 1, "unknown allocation")
    source = matches[0]
    require(
        source["purpose"] == "ordinary"
        and source["label"].startswith("fixture-")
        and type(binding["uid"]) is int
        and binding["uid"] == source["uid"]
        and binding["label"].startswith("ci-")
        and all(p["label"] != binding["label"] for p in pools)
        and reg.scope.startswith("repo/")
        and reg.generation == 1,
        "expected unused ordinary allocation and repository registration",
    )
    pool = source | {"label": binding["label"], "scope": reg.scope}
    memory = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") // 2**20
    candidate = prepare([pool], {key: (reg, binding["image"])}, os.cpu_count(), memory)[key]
    return pool, candidate


def baseline(module, run):
    docker, managed, installed = inspect_base(module)
    require(
        managed
        and approved(DONE, b"verified")
        and approved(PACKAGED, b"installed")
        and approved(NETFILTER, b"nf_tables\n")
        and not os.path.lexists(STATE / "guard"),
        "incomplete guest",
    )
    validate_policy(True)
    check_packages(installed, docker["packages"], True, complete=True)
    verify_packages(run, docker, installed)
    apparmor(run)
    pools = module.params["pools"]
    inspect_units(pools, True, True)
    verify_identities(run, pools)
    return select(pools, module.params["binding"])


def binary(path, digest):
    with _directory(path.parent) as directory:
        data, _ = _read_regular(directory, path.name, FILES["runner"])
    require(hashlib.sha256(data).hexdigest() == digest, "unexpected runner digest")
    return data


def metadata(path, kind, mode, gid):
    info = path.lstat()
    require(
        info.st_mode == kind | mode
        and info.st_uid == 0
        and info.st_gid == gid
        and (kind == stat.S_IFDIR or info.st_nlink == 1),
        "unsafe activation path",
    )


def installation(candidate, params, *, create=False):
    """Accept only absence or one exact managed generation. Never overwrite or adopt."""
    exe = Path(RUNNER)
    config = Path(CONFIG_ROOT)
    private = config / candidate.key
    unit = USER_UNITS / f"forgejo-runner-{candidate.key}.service"
    marker = STATE / "activation"
    for parent in (exe.parents[2], config.parent, USER_UNITS.parent, USER_UNITS, STATE):
        info = parent.stat()
        require(
            parent.resolve() == parent
            and parent.is_dir()
            and info.st_uid == 0
            and not info.st_mode & 0o022,
            "unsafe parent",
        )
    units = set(USER_UNITS.glob("forgejo-runner*"))
    present = bool(units) or any(os.path.lexists(p) for p in (exe.parents[1], config, marker))
    if not present and not create:
        return False
    require(not present if create else units == {unit}, "conflicting runner state")

    digest = tomllib.loads(params["manifest"])["runner"]["sha256"]
    receipt = json.dumps(
        [
            params["machine_sha256"],
            plan_id(params["pools"]),
            vars(candidate.registration),
            candidate.revision,
        ],
        sort_keys=True,
    ).encode()
    uid = candidate.uid
    token = params["token"]
    secret = token.encode("ascii") if token is not None else None
    directories = (
        (exe.parents[1], 0o755, 0, {exe.parent.name}),
        (exe.parent, 0o755, 0, {exe.name}),
        (config, 0o750, uid, {candidate.key}),
        (private, 0o750, uid, {"config.json", "token"}),
    )
    files = (
        (exe, 0o755, 0, binary(Path(params["payload"]), digest) if create else None),
        (private / "config.json", 0o640, uid, candidate.config),
        (private / "token", 0o640, uid, secret),
        (unit, 0o644, 0, candidate.unit),
        (marker, 0o600, 0, receipt),
    )
    for path, mode, gid, names in directories:
        if create:
            path.mkdir(mode=0o700)
            os.chown(path, 0, gid)
            path.chmod(mode)
        else:
            metadata(path, stat.S_IFDIR, mode, gid)
            require({p.name for p in path.iterdir()} == names, "unexpected runner contents")
    for path, mode, gid, data in files:
        if create:
            fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as dest:
                dest.write(data)
                dest.flush()
                os.fchown(fd, 0, gid)
                os.fchmod(fd, mode)
        else:
            metadata(path, stat.S_IFREG, mode, gid)
            if path == exe:
                binary(path, digest)
            elif data is None:
                require(32 <= path.stat().st_size <= 512, "invalid credential file")
            else:
                require(path.read_bytes() == data, "activation drift")
    return True


def activate(module, run):
    params = module.params
    token = params["token"]
    require(os.geteuid() == 0 and (token is None) == (params["payload"] is None), "bad request")
    with guest_lock():
        pool, candidate = baseline(module, run)
        installed = installation(candidate, params)
        pilot_ready(run, pool, installed)
        if token is None or installed:
            return False
        require(re.fullmatch(r"[A-Za-z0-9._~-]{32,512}", token), "invalid credential")
        installation(candidate, params, create=True)
        installation(candidate, params)
        start_pilot(run, pool, fresh=True)
        return True
