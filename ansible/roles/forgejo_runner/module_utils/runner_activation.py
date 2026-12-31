"""One preassigned identity at a time on an already bootstrapped guest. No enrollment."""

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
from ansible.module_utils.runner_lifecycle import bindings, prepare
from ansible.module_utils.runner_packages import (
    apparmor,
    approved,
    validate_policy,
    verify_packages,
)
from ansible.module_utils.runner_render import RUNNER, config_dir
from ansible.module_utils.runner_runtime import (
    USER_UNITS,
    inspect_units,
    pilot_ready,
    start_pilot,
    verify_identities,
)
from ansible.module_utils.runner_state import STATE, activation_paths, inspect_base


def select(pools, binding):
    target, inventory = bindings(binding)
    primary = next(iter(inventory))
    allocations = {p["key"]: p for p in pools}
    selected, connections = {}, {}
    for key, (row, reg) in inventory.items():
        require(key in allocations, "unknown allocation")
        source = allocations[key]
        require(
            (
                source["purpose"] in ("ordinary", "docker")
                or (source["purpose"] == "general" and reg.scope == "global")
            )
            and row.get("docker_access", False) is (source["purpose"] == "docker")
            and source["label"].startswith("fixture-")
            and type(row["uid"]) is int
            and row["uid"] == source["uid"]
            and row["label"].startswith("ci-")
            and all(p["label"] != row["label"] for p in pools)
            and reg.generation == 1,
            "wrong allocation, socket access or registration",
        )
        selected[key] = source | {"label": row["label"], "scope": reg.scope}
        connections[key] = (reg, row["image"])
    memory = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") // 2**20
    candidates = prepare(
        list(selected.values()), connections, os.cpu_count(), memory, primary=primary
    )
    return selected[target], candidates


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
        # A named peer ACL can grant the same access as the displayed group bits.
        and (not gid or "system.posix_acl_access" not in os.listxattr(path))
        and (kind == stat.S_IFDIR or info.st_nlink == 1),
        "unsafe activation path",
    )


def check_paths(directories, files, *, create, digest):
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
            if path == Path(RUNNER):
                binary(path, digest)
            elif data is None:
                require(32 <= path.stat().st_size <= 512, "invalid credential file")
            else:
                require(path.read_bytes() == data, "activation drift")


def receipt(params, candidate):
    return json.dumps(
        [
            params["machine_sha256"],
            plan_id(params["pools"]),
            vars(candidate.registration),
            candidate.revision,
        ],
        sort_keys=True,
    ).encode()


def installation(candidates, target, params, *, create=False):
    """Check all installed identities. Only the target may be absent or created."""
    exe = Path(RUNNER)
    primary = next(iter(candidates))
    config = Path(config_dir(primary)).parent
    for parent in (exe.parents[2], config.parent, USER_UNITS.parent, USER_UNITS, STATE):
        info = parent.stat()
        require(
            parent.resolve() == parent
            and parent.is_dir()
            and info.st_uid == 0
            and not info.st_mode & 0o022,
            "unsafe parent",
        )
    units = {key: USER_UNITS / f"forgejo-runner-{key}.service" for key in candidates}
    markers = {
        key: STATE / ("activation" if key == primary else f"activation-{key}") for key in candidates
    }
    roots = {key: config if key == primary else Path(config_dir(key, True)) for key in candidates}
    installed = os.path.lexists(units[target])
    if not installed:
        require("system.posix_acl_default" not in os.listxattr(config.parent), "inherited ACL")
    present = set(candidates) if installed else set(candidates) - {target}
    require(not present or primary in present, "missing original runner")
    require(
        (not create or not installed)
        and activation_paths(config.parent, STATE)
        == {paths[k] for paths in (units, markers, roots) for k in present}
        and os.path.lexists(exe.parents[1]) == bool(present),
        "conflicting runner state",
    )
    digest = tomllib.loads(params["manifest"])["runner"]["sha256"]
    if present or create:
        check_paths(
            [(exe.parents[1], 0o755, 0, {exe.parent.name}), (exe.parent, 0o755, 0, {exe.name})],
            [(exe, 0o755, 0, binary(Path(params["payload"]), digest) if not present else None)],
            create=not present,
            digest=digest,
        )
    for key, candidate in candidates.items():
        if key not in present and not create:
            continue
        uid = candidate.uid
        private = Path(config_dir(key, key != primary))
        directories = [(private, 0o750, uid, {"config.json", "token"})]
        if key == primary:
            directories.insert(0, (config, 0o750, uid, {key}))
        token = params["token"] if key == target else None
        files = [
            (private / "config.json", 0o640, uid, candidate.config),
            (private / "token", 0o640, uid, token.encode("ascii") if token is not None else None),
            (units[key], 0o644, 0, candidate.unit),
            (markers[key], 0o600, 0, receipt(params, candidate)),
        ]
        check_paths(directories, files, create=create and key == target, digest=digest)
    return installed


def activate(module, run):
    params = module.params
    token = params["token"]
    require(os.geteuid() == 0 and (token is None) == (params["payload"] is None), "bad request")
    with guest_lock():
        pool, candidates = baseline(module, run)
        target = pool["key"]
        secondary = target != next(iter(candidates))
        installed = installation(candidates, target, params)
        pilot_ready(run, pool, installed, secondary=secondary)
        if token is None or installed:
            return False
        require(re.fullmatch(r"[A-Za-z0-9._~-]{32,512}", token), "invalid credential")
        installation(candidates, target, params, create=True)
        installation(candidates, target, params)
        start_pilot(run, pool, secondary=secondary)
        return True
