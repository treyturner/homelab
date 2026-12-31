"""Read host state without probing a Docker socket or starting services."""

import grp
import hashlib
import os
import platform
import pwd
import re
import stat
from pathlib import Path

from ansible.module_utils.runner_contract import (
    check_packages,
    check_ranges,
    identity,
    package_set,
    plan_id,
    require,
    validate,
)

ETC = Path("/etc")
STATE = Path("/var/lib/homelab-runner")
SOURCE = Path("/etc/apt/sources.list.d/docker.sources")
KEY = Path("/etc/apt/keyrings/docker.asc")
REPOSITORY = """Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: resolute
Components: stable
Architectures: amd64
Signed-By: /etc/apt/keyrings/docker.asc
"""
SYSTEM_UNITS = ("docker.service", "docker.socket", "containerd.service")


DOCKER_ASC_SHA256 = "1500c1f56fa9e26b9b8f42452a553675796ade0807cdce11975eb98170b3a570"


DAMAGED = (
    "unhealthy dpkg state. Stop and inspect dpkg --audit and package statuses. "
    "See docs/guest-recovery.md for guarded operator repair or clean rebuild"
)


def package_inventory(module, pins):
    fields = "\t".join(("${Package}", "${Architecture}", "${db:Status-Abbrev}", "${Version}"))
    rc, out, _ = module.run_command(
        ["dpkg-query", "-W", "-f=" + fields + "\n"], expand_user_and_vars=False
    )
    require(rc == 0 and out, "package discovery failed")
    installed = {}
    seen = set()
    for line in out.splitlines():
        row = line.split("\t")
        require(len(row) == 4, DAMAGED)
        name, arch, status, version = row
        require(
            re.fullmatch("[a-z0-9][a-z0-9.+-]+", name)
            and status in ("ii ", "hi ", "rc ", "un ")
            and (not arch or re.fullmatch("[a-z0-9][a-z0-9-]*", arch)),
            DAMAGED,
        )
        require((name, arch) not in seen, DAMAGED)
        seen.add((name, arch))
        if status in ("rc ", "un "):
            continue
        require(arch and re.fullmatch("[a-zA-Z0-9.+:~-]+", version), DAMAGED)
        require(name not in pins or arch == "amd64", "unexpected engine architecture")
        # Unrelated multiarch packages cannot hide a native version.
        if arch in ("all", "amd64") or name not in installed:
            installed[name] = version
    return installed


def activation_paths(etc, state):
    """Include partial installations and dangling symlinks, even without the binary."""
    return (
        set(etc.glob("forgejo-runner*"))
        | set((etc / "systemd/user").glob("forgejo-runner*"))
        | set(state.glob("activation*"))
    )


def inspect_host(module):
    require(
        not activation_paths(ETC, STATE) and not os.path.lexists("/opt/forgejo-runner"),
        "existing runner state",
    )
    return inspect_base(module)


def inspect_base(module):
    """Shared checks. Activation separately checks the entire runner installation."""
    require(
        hashlib.sha256(Path("/etc/machine-id").read_bytes()).hexdigest()
        == module.params["machine_sha256"],
        "wrong target",
    )
    pools = module.params["pools"]
    docker = package_set(module.params["manifest"])
    release = platform.freedesktop_os_release()
    require(
        release["ID"] == "ubuntu"
        and release["VERSION_CODENAME"] == "resolute"
        and release["VERSION_ID"] == "26.04"
        and platform.machine() == "x86_64",
        "expected amd64 Ubuntu Resolute",
    )
    require(
        Path("/run/systemd/system").is_dir()
        and {"cpu", "memory", "pids", "io"}
        <= set(Path("/sys/fs/cgroup/cgroup.controllers").read_text().split()),
        "systemd with cgroup v2 required",
    )
    validate(
        pools, os.cpu_count(), os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") // 2**20
    )
    marker = STATE / "plan"
    managed = os.path.lexists(STATE)
    if managed:
        require(
            STATE.resolve() == STATE
            and STATE.stat().st_uid == 0
            and stat.S_IMODE(STATE.stat().st_mode) == 0o700
            and marker.is_file()
            and not marker.is_symlink()
            and marker.stat().st_uid == 0
            and marker.read_text().strip() == plan_id(pools),
            "unknown state or plan drift",
        )
    users = pwd.getpwall()
    groups = grp.getgrall()
    approved = {p["uid"] for p in pools} if managed else set()
    for proc in Path("/proc").glob("[0-9]*/comm"):
        try:
            if proc.read_text().strip() in ("dockerd", "containerd", "rootlesskit"):
                require(proc.stat().st_uid in approved, "unmanaged runtime process")
        except FileNotFoundError, ProcessLookupError:
            continue
    require(
        Path("/proc/sys/kernel/apparmor_restrict_unprivileged_userns").read_text().strip() == "1",
        "expected Ubuntu user namespace policy",
    )
    for pool in pools:
        name, home = identity(pool)
        uid = pool["uid"]
        runtime = Path(f"/run/user/{uid}")
        if os.path.lexists(runtime):
            require(
                managed
                and runtime.resolve() == runtime
                and runtime.stat().st_uid == uid
                and stat.S_IMODE(runtime.stat().st_mode) == 0o700,
                "runtime collision",
            )
        for user in users:
            if user.pw_name == name or uid in (user.pw_uid, user.pw_gid) or user.pw_dir == home:
                require(
                    managed
                    and (user.pw_name, user.pw_uid, user.pw_gid, user.pw_dir, user.pw_shell)
                    == (name, uid, uid, home, "/usr/sbin/nologin"),
                    "user collision",
                )
        for group in groups:
            if group.gr_gid == uid or group.gr_name == name:
                require(
                    managed and (group.gr_name, group.gr_gid) == (name, uid) and not group.gr_mem,
                    "group collision",
                )
            require(name not in group.gr_mem, "unexpected supplementary group")
        if os.path.lexists(home):
            h = Path(home)
            require(
                managed
                and h.resolve() == h
                and h.is_dir()
                and h.stat().st_uid == h.stat().st_gid == uid
                and stat.S_IMODE(h.stat().st_mode) == 0o700,
                "unsafe home or adoption",
            )
    for path in ("/etc/subuid", "/etc/subgid"):
        file = Path(path)
        require(
            file.resolve() == file and file.is_file() and file.stat().st_uid == 0,
            "unsafe mapping file",
        )
        check_ranges(
            file.read_text(),
            {u.pw_uid for u in users} | {u.pw_gid for u in users} | {g.gr_gid for g in groups},
            pools,
            managed,
        )
    installed = package_inventory(module, docker["packages"])
    check_packages(installed, docker["packages"], managed)
    require(not any(u.pw_name == "forgejo-runner" for u in users), "legacy identity")
    rc, diversions, _ = module.run_command(["dpkg-divert", "--list"])
    require(
        rc == 0
        and not any(
            token in diversions for token in ("docker", "containerd", "rootlesskit", "/runc")
        ),
        "diverted runtime",
    )
    if os.path.lexists(KEY):
        require(
            managed
            and KEY.resolve() == KEY
            and KEY.is_file()
            and KEY.stat().st_uid == 0
            and hashlib.sha256(KEY.read_bytes()).hexdigest() == DOCKER_ASC_SHA256,
            "untrusted keyring",
        )
    paths = [
        "/usr/local/bin/forgejo-runner",
        "/usr/bin/forgejo-runner",
        "/etc/systemd/system/forgejo-runner.service",
        "/etc/systemd/user/docker.service",
        "/usr/local/bin/rootlesskit",
        "/usr/share/docker.io/contrib/docker",
        "/run/docker.sock",
        "/run/containerd/containerd.sock",
        "/var/lib/docker",
        "/var/lib/containerd",
        "/var/lib/forgejo-runner",
        "/usr/local/bin/docker",
        "/usr/local/bin/dockerd",
    ]
    if not managed:
        for account in users:
            if account.pw_dir in ("/", "/nonexistent"):
                continue
            for suffix in (
                ".docker",
                ".local/share/docker",
                ".config/systemd/user/docker.service",
                ".runner",
            ):
                paths.append(Path(account.pw_dir) / suffix)
        paths.extend(
            [
                KEY,
                SOURCE,
                "/etc/docker",
                "/etc/containerd",
                "/usr/bin/docker",
                "/usr/bin/rootlesskit",
                "/usr/bin/dockerd",
                "/usr/bin/containerd",
            ]
        )
    require(not any(os.path.lexists(p) for p in paths), "existing engine or legacy state")
    for unit in SYSTEM_UNITS:
        rc, out, _ = module.run_command(
            ["systemctl", "show", unit, "-p", "LoadState", "-p", "ActiveState"]
        )
        require(
            "ActiveState=inactive" in out
            and ("LoadState=not-found" in out or managed and "LoadState=masked" in out),
            "existing system unit",
        )
    sources = Path("/etc/apt/sources.list.d")
    for src in [Path("/etc/apt/sources.list"), *sources.glob("*.sources"), *sources.glob("*.list")]:
        require(not src.is_symlink(), "refusing symlinked source")
        if not src.is_file():
            continue
        if src == SOURCE:
            require(
                managed and not src.is_symlink() and src.read_text() == REPOSITORY,
                "unexpected apt source",
            )
        else:
            require("download.docker.com" not in src.read_text().lower(), "duplicate Docker source")
    return docker, managed, installed
