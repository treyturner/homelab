"""Manage only dedicated, locked service users. Run all home operations as the UID."""

import grp
import json
import os
import pwd
import stat
import time
from pathlib import Path
from tempfile import TemporaryDirectory

from ansible.module_utils.runner_contract import SIZE, check_ranges, identity, require
from ansible.module_utils.runner_packages import approved, install_file, safe_file
from ansible.module_utils.runner_render import RUNNER, config_dir
from ansible.module_utils.runner_state import STATE

SYSTEM = Path("/etc/systemd/system")
USER_UNITS = Path("/etc/systemd/user")
PROC = Path("/proc")
SETUP = "/usr/bin/dockerd-rootless-setuptool.sh"


# Docker CE 29.10.2 setup tool output with the fixed PATH below and no daemon flags.
UNIT_SHA256 = "e0e7cc9da660df57b476a9e45db6756b739a1a2d381b92766bbf56eeeef6b93a"


def verify_processes(pool):
    uid = pool["uid"]
    path = f"/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/docker.service"
    base = Path("/sys/fs/cgroup" + path)
    require(
        {"cpu", "memory", "io", "pids"} <= set((base / "cgroup.controllers").read_text().split()),
        "daemon delegation",
    )
    needed = {"rootlesskit", "dockerd", "containerd", "slirp4netns"}
    for pid in (base / "cgroup.procs").read_text().split():
        proc = Path("/proc") / pid
        try:
            name = (proc / "comm").read_text().strip()
            if name not in needed:
                continue
            require(
                proc.stat().st_uid == uid and (proc / "cgroup").read_text().strip() == "0::" + path,
                "engine ownership or placement",
            )
            if name == "dockerd":
                for kind in ("uid", "gid"):
                    verify_map((proc / f"{kind}_map").read_text(), pool)
            needed.remove(name)
        except FileNotFoundError, ProcessLookupError:
            continue
    require(not needed, "missing engine process")


def verify_map(text, pool):
    expected = [0, pool["uid"], 1, 1, pool["subid_start"], SIZE]
    require([int(x) for x in text.split()] == expected, "unexpected live namespace map")


def limits(pool):
    uid = pool["uid"]
    memory = pool["memory_mib"]
    return {
        SYSTEM / f"user-{uid}.slice.d": f"""[Slice]
CPUWeight=100
CPUQuota={pool["cpu_percent"]}%
MemoryHigh={memory * 9 // 10}M
MemoryMax={memory}M
MemorySwapMax=0
TasksMax={pool["tasks"]}
IOWeight=100
IOReadBandwidthMax=/var/lib 64M
IOWriteBandwidthMax=/var/lib 32M
""".encode(),
        SYSTEM / f"user@{uid}.service.d": b"[Service]\nDelegate=cpu cpuset io memory pids\n",
    }


def inspect_units(pools, managed, complete):
    for pool in pools:
        name, _ = identity(pool)
        linger = Path("/var/lib/systemd/linger") / name
        if os.path.lexists(linger):
            require(
                managed and not linger.is_symlink() and linger.stat().st_uid == 0, "unknown linger"
            )
        for directory, contents in limits(pool).items():
            if not os.path.lexists(directory):
                require(not complete, "missing budget")
                continue
            require(
                managed
                and directory.resolve() == directory
                and directory.stat().st_uid == 0
                and not directory.stat().st_mode & 0o022,
                "untrusted drop-in",
            )
            path = directory / "50-homelab.conf"
            require(
                (not complete and not list(directory.iterdir()))
                or (list(directory.iterdir()) == [path] and approved(path, contents)),
                "unexpected systemd override",
            )


def create_user(run, pool):
    name, home = identity(pool)
    uid = str(pool["uid"])
    try:
        grp.getgrnam(name)
    except KeyError:
        run(["groupadd", "-g", uid, name])
    try:
        pwd.getpwnam(name)
    except KeyError:
        run(
            [
                "useradd",
                "--system",
                "--no-create-home",
                "--no-user-group",
                "--no-log-init",
                "-s",
                "/usr/sbin/nologin",
                "-u",
                uid,
                "-g",
                uid,
                "-d",
                home,
                name,
            ]
        )
    if not os.path.lexists(home):
        with TemporaryDirectory(dir=STATE) as temp:
            staging = Path(temp) / "home"
            staging.mkdir(mode=0o700)
            os.chown(staging, int(uid), int(uid), follow_symlinks=False)
            staging.rename(home)
    start = pool["subid_start"]
    for kind in ("uid", "gid"):
        records = Path("/etc/sub" + kind).read_text()
        check_ranges(records, set(), [pool], True)
        if not any(line.startswith((name + ":", uid + ":")) for line in records.splitlines()):
            run(["usermod", "--add-sub" + kind + "s", f"{start}-{start + SIZE - 1}", name])
    for directory, contents in limits(pool).items():
        directory.mkdir(mode=0o755, exist_ok=True)
        install_file(directory / "50-homelab.conf", contents)


def verify_identities(run, pools):
    for kind in ("uid", "gid"):
        check_ranges(Path("/etc/sub" + kind).read_text(), set(), pools, True, complete=True)
    for pool in pools:
        name, home = identity(pool)
        require(
            pwd.getpwnam(name).pw_uid == grp.getgrnam(name).gr_gid == pool["uid"]
            and Path(home).is_dir()
            and run(["passwd", "-S", name]).split()[1] == "L",
            "incomplete identity",
        )


def check_budget(pool):
    base = Path(f"/sys/fs/cgroup/user.slice/user-{pool['uid']}.slice")
    quota, period = (base / "cpu.max").read_text().split()
    require(int(quota) * 100 == pool["cpu_percent"] * int(period), "CPU quota")
    for key, value in {
        "memory.max": pool["memory_mib"] * 2**20,
        "memory.high": (pool["memory_mib"] * 9 // 10) * 2**20,
        "memory.swap.max": 0,
        "pids.max": pool["tasks"],
    }.items():
        require(int((base / key).read_text()) == value, "slice " + key)
    limits = (base / "io.max").read_text()
    require("wbps=32000000" in limits and "rbps=64000000" in limits, "I/O ceiling")
    parent = base / f"user@{pool['uid']}.service"
    require(
        {"cpu", "memory", "pids", "io"} <= set((parent / "cgroup.controllers").read_text().split()),
        "manager delegation",
    )


def pool_user(run, pool, *args):
    name, home = identity(pool)
    runtime = f"/run/user/{pool['uid']}"
    return run(
        [
            "runuser",
            "-u",
            name,
            "--",
            "env",
            "-i",
            "PATH=/usr/bin:/usr/sbin:/bin:/sbin",
            f"HOME={home}",
            f"USER={name}",
            f"LOGNAME={name}",
            f"XDG_RUNTIME_DIR={runtime}",
            f"DBUS_SESSION_BUS_ADDRESS=unix:path={runtime}/bus",
            *args,
        ]
    ).strip()


def engine(run, pool, complete, *, readonly=False):
    require(not readonly or complete, "read-only engine check requires an existing engine")
    name, home = identity(pool)
    uid = pool["uid"]
    runtime = Path(f"/run/user/{uid}")
    bus = runtime / "bus"
    socket = runtime / "docker.sock"
    manager = f"user@{uid}.service"

    def user(*args):
        if readonly:
            args = ("timeout", "--kill-after=2s", "25s", *args)
        return pool_user(run, pool, *args)

    def service(*args):
        return user("systemctl", "--user", *args)

    def ready(path):
        return path.exists() and stat.S_ISSOCK(path.lstat().st_mode) and path.lstat().st_uid == uid

    def wait_for(path):
        if readonly:
            require(ready(path), "existing user socket unavailable")
            return
        for _ in range(60):
            if ready(path):
                return
            time.sleep(0.5)
        raise ValueError("user socket deadline")

    try:
        for item in (home + "/.config/docker/daemon.json", home + "/.config/docker/daemon.d"):
            user("test", "!", "-e", item)
            user("test", "!", "-L", item)
    except ValueError as exc:
        raise ValueError("unexpected daemon configuration") from exc
    unit = home + "/.config/systemd/user/docker.service"
    flag = STATE / f"engine-{uid}"
    if flag.exists():
        require(approved(flag, UNIT_SHA256.encode()), "unapproved unit digest")
        require(
            user("realpath", "-e", unit) == unit
            and approved(flag, user("timeout", "5", "sha256sum", unit).split()[0].encode()),
            "unexpected user unit before startup",
        )
    else:
        require(not complete, "missing engine record")
        for item in (home + "/.config/systemd", home + "/.local/share/systemd", home + "/.docker"):
            user("test", "!", "-e", item)
            user("test", "!", "-L", item)
    for item in (
        unit + ".d",
        home + "/.config/systemd/user/service.d",
        home + "/.local/share/systemd/user/docker.service",
    ):
        user("test", "!", "-e", item)
        user("test", "!", "-L", item)
    changed = False
    if not (Path("/var/lib/systemd/linger") / name).exists():
        require(not readonly, "existing user lacks linger")
        run(["loginctl", "enable-linger", name])
        changed = True
    manager_state = ["systemctl", "show", manager, "-p", "ActiveState", "--value"]
    if readonly:
        manager_state[:0] = ["timeout", "--kill-after=2s", "8s"]
    if run(manager_state).strip() != "active":
        require(not readonly, "existing user manager is inactive")
        run(["systemctl", "start", manager])
        changed = True
    wait_for(bus)
    check_budget(pool)
    if not flag.exists():
        require(not readonly, "missing existing engine record")
        run(
            [
                "timeout",
                "90",
                "runuser",
                "-u",
                name,
                "--",
                "env",
                "-i",
                "PATH=/usr/bin:/usr/sbin:/bin:/sbin",
                f"HOME={home}",
                f"USER={name}",
                f"LOGNAME={name}",
                f"XDG_RUNTIME_DIR={runtime}",
                f"DBUS_SESSION_BUS_ADDRESS=unix:path={bus}",
                SETUP,
                "install",
            ]
        )
        changed = True
    require(
        service("show", "docker.service", "-p", "FragmentPath", "--value") == unit
        and not service("show", "docker.service", "-p", "DropInPaths", "--value")
        and "path=/usr/bin/dockerd-rootless.sh "
        in service("show", "docker.service", "-p", "ExecStart", "--value"),
        "unexpected engine unit",
    )
    digest = user("sha256sum", unit).split()[0].encode()
    require(digest == UNIT_SHA256.encode(), "generated unit mismatch")
    if flag.exists():
        require(approved(flag, digest), "engine unit drift")
    else:
        require(not readonly, "missing existing engine record")
        install_file(flag, digest)
    require(service("is-enabled", "docker.service") == "enabled", "user service disabled")
    if service("show", "docker.service", "-p", "ActiveState", "--value") != "active":
        require(not readonly, "existing engine is inactive")
        service("start", "docker.service")
        changed = True
    wait_for(socket)
    require(
        not socket.lstat().st_mode & 0o007
        and pool["subid_start"] <= socket.lstat().st_gid < pool["subid_start"] + SIZE,
        "socket permissions",
    )
    verify_processes(pool)
    require(
        user("docker", "context", "show") == "rootless"
        and user(
            "docker", "context", "inspect", "rootless", "--format", "{{.Endpoints.docker.Host}}"
        )
        == f"unix://{socket}",
        "wrong CLI context",
    )
    info = json.loads(
        user(
            "timeout",
            "20",
            "docker",
            "--host",
            f"unix://{socket}",
            "info",
            "--format",
            "{{json .}}",
        )
    )
    require(
        "name=rootless" in info["SecurityOptions"]
        and info["CgroupDriver"] == "systemd"
        and info["CgroupVersion"] == "2"
        and info["DockerRootDir"] == home + "/.local/share/docker",
        "rootless API verification",
    )
    return changed


def pilotctl(run, pool, *args):
    return pool_user(
        run,
        pool,
        "timeout",
        "--kill-after=2s",
        "30s",
        "systemctl",
        "--user",
        "--no-ask-password",
        *args,
    )


def pilot_environment(run, pool):
    """Refuse unreviewed manager overrides before the service can load its token."""
    name, home = identity(pool)
    runtime = f"/run/user/{pool['uid']}"
    expected = {
        "HOME": home,
        "USER": name,
        "LOGNAME": name,
        "SHELL": "/usr/sbin/nologin",
        "XDG_RUNTIME_DIR": runtime,
        "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime}/bus",
        # Ubuntu socket units export these to the manager. The runner strips both.
        "GPG_AGENT_INFO": f"{runtime}/gnupg/S.gpg-agent:0:1",
        "SSH_AUTH_SOCK": f"{runtime}/openssh_agent",
    }
    system_paths = {
        "/usr/local/sbin",
        "/usr/local/bin",
        "/usr/sbin",
        "/usr/bin",
        "/sbin",
        "/bin",
        "/usr/games",
        "/usr/local/games",
        "/snap/bin",
    }
    for line in pilotctl(run, pool, "show-environment").splitlines():
        key, sep, value = line.partition("=")
        require(
            sep
            and (
                (key in expected and value == expected[key])
                or (key == "PATH" and set(value.split(":")) <= system_paths)
                or key in {"LANG", "LANGUAGE", "XDG_DATA_DIRS"}
                or key.startswith("LC_")
            ),
            "unexpected pilot manager environment",
        )


def pilot_unit(run, pool, *, active, enabled=True, secondary=False):
    key = pool["key"]
    unit = f"forgejo-runner-{key}.service"
    path = USER_UNITS / unit
    require(safe_file(path), "unsafe pilot unit")
    fields = (
        "FragmentPath,DropInPaths,LoadState,ActiveState,MainPID,NeedDaemonReload,ExecStart,"
        "UnitFileState"
    )
    values = dict(
        line.split("=", 1)
        for line in pilotctl(run, pool, "show", "--all", "-p", fields, unit).splitlines()
    )
    command = f"{RUNNER} --config {config_dir(key, secondary)}/config.json daemon"
    require(
        values.get("FragmentPath") == str(path)
        and values.get("DropInPaths") == ""
        and values.get("LoadState") == "loaded"
        and values.get("NeedDaemonReload") == "no"
        and values.get("UnitFileState") == ("enabled" if enabled else "disabled")
        and f"path={RUNNER} ; argv[]={command} ;" in values.get("ExecStart", ""),
        "unexpected effective pilot unit",
    )
    if not active:
        require(
            values.get("ActiveState") == "inactive" and values.get("MainPID") == "0",
            "existing pilot process or failure",
        )
        return unit
    pid = values.get("MainPID", "")
    require(
        values.get("ActiveState") == "active" and pid.isdecimal() and int(pid) > 0,
        "pilot is not active",
    )
    proc = PROC / pid
    uidline = next(
        (line for line in (proc / "status").read_text().splitlines() if line.startswith("Uid:")), ""
    )
    require(
        uidline.split()[1:] == [str(pool["uid"])] * 4 and (proc / "exe").readlink() == Path(RUNNER),
        "unexpected pilot process identity",
    )
    return unit


def pilot_ready(run, pool, installed, *, secondary=False):
    """Check the existing engine and runner state without installing or repairing anything."""
    engine(run, pool, complete=True, readonly=True)
    pilot_environment(run, pool)
    _, home = identity(pool)
    for name in (".runner", ".env", ".config/forgejo-runner"):
        for check in ("-e", "-L"):
            pool_user(run, pool, "timeout", "5s", "test", "!", check, f"{home}/{name}")
    if installed:
        pilot_unit(run, pool, secondary=secondary, active=True)
        return
    unit = f"forgejo-runner-{pool['key']}.service"
    require(not os.path.lexists(USER_UNITS / unit), "existing pilot unit")
    # An exact list-unit-files miss exits 1 on Ubuntu. Check successful inventories.
    for listing in ("list-unit-files", "list-units"):
        rows = pilotctl(run, pool, listing, "--all", "--no-legend", "--plain", "--type=service")
        names = {row.split()[0] for row in rows.splitlines() if row.strip()}
        require(
            "docker.service" in names and unit not in names, "missing engine or existing pilot unit"
        )
    socket = f"unix:///run/user/{pool['uid']}/docker.sock"
    docker = ("timeout", "--kill-after=2s", "20s", "docker", "--host", socket)
    usage = pool_user(run, pool, *docker, "system", "df", "--format", "{{.Type}}={{.TotalCount}}")
    networks = pool_user(run, pool, *docker, "network", "ls", "--format", "{{.Name}}")
    require(
        set(usage.splitlines()) == {"Images=0", "Containers=0", "Local Volumes=0", "Build Cache=0"}
        and set(networks.splitlines()) == {"bridge", "host", "none"},
        "pilot engine contains existing workload state",
    )


def start_pilot(run, pool, *, secondary=False):
    """Verify a fresh process before enabling persistence. Never used on repeat."""
    pilotctl(run, pool, "daemon-reload")
    pilot_environment(run, pool)
    unit = pilot_unit(run, pool, secondary=secondary, active=False, enabled=False)
    try:
        pilotctl(run, pool, "start", unit)
        pilot_unit(run, pool, secondary=secondary, active=True, enabled=False)
        pilotctl(run, pool, "enable", unit)
        pilot_unit(run, pool, secondary=secondary, active=True)
    except OSError, ValueError:
        failed = False
        for action in ("disable", "stop"):
            try:
                pilotctl(run, pool, action, unit)
            except OSError, ValueError:
                failed = True
        if failed:
            raise ValueError("pilot activation failed; verify disable and stop manually") from None
        pilot_unit(run, pool, secondary=secondary, active=False, enabled=False)
        raise
