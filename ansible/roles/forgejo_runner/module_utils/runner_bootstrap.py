"""Converge a single pinned guest. Never enroll a runner or replace legacy state."""

import fcntl
import os
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

from ansible.module_utils.runner_contract import check_packages, plan_id, require
from ansible.module_utils.runner_packages import (
    PINS,
    apparmor,
    approved,
    guarded,
    install_file,
    preferences,
    restore,
    transaction,
    validate_policy,
    verify_packages,
)
from ansible.module_utils.runner_runtime import (
    create_user,
    engine,
    inspect_units,
    verify_identities,
)
from ansible.module_utils.runner_state import (
    KEY,
    REPOSITORY,
    SOURCE,
    STATE,
    SYSTEM_UNITS,
    inspect_host,
)

NETFILTER = Path("/etc/modules-load.d/homelab-runner.conf")
DONE = STATE / "complete"
PACKAGED = STATE / "packages"


def prerequisites(run, docker, managed, pools, complete):
    apparmor(run)
    run(["modprobe", "--show-depends", "nf_tables"])
    if os.path.lexists(NETFILTER):
        require(managed and approved(NETFILTER, b"nf_tables\n"), "unmanaged kernel module rule")
    validate_policy(managed)
    inspect_units(pools, managed, complete)
    space = os.statvfs("/var/lib")
    require(
        space.f_bavail * space.f_frsize >= 16 * 2**30 and space.f_favail >= 100000,
        "storage reserve",
    )
    require(run(["findmnt", "-no", "FSTYPE", "-T", "/var/lib"]).strip() == "ext4", "storage type")
    if os.path.lexists(PINS):
        require(managed and approved(PINS, preferences(docker).encode()), "existing preferences")
    for path in (
        NETFILTER.parent,
        KEY.parent,
        SOURCE.parent,
        PINS.parent,
        Path("/etc/systemd/system"),
    ):
        require(
            path.resolve() == path and path.stat().st_uid == 0 and not path.stat().st_mode & 0o022,
            "unsafe system directory",
        )
    if managed:
        restore()


def stage(run, docker, managed, pools, asc, request):
    if not managed:
        with TemporaryDirectory(dir=STATE.parent, prefix=".runner-state-") as temp:
            staging = Path(temp) / "state"
            staging.mkdir(mode=0o700)
            install_file(staging / "plan", plan_id(pools).encode())
            staging.rename(STATE)
    for unit in SYSTEM_UNITS:
        mask = Path("/etc/systemd/system") / unit
        if not os.path.lexists(mask):
            mask.symlink_to("/dev/null")
        require(mask.is_symlink() and mask.readlink() == Path("/dev/null"), "system mask")
    run(["systemctl", "daemon-reload"])
    for unit in SYSTEM_UNITS:
        require(
            run(["systemctl", "show", unit, "-p", "LoadState", "--value"]).strip() == "masked",
            "system unit not masked",
        )
    install_file(KEY, asc)
    install_file(SOURCE, REPOSITORY.encode())
    install_file(PINS, preferences(docker).encode())
    with guarded():
        run(request)
    run(["systemctl", "daemon-reload"])


def converge(module, run):
    pools = module.params["pools"]
    checkpoint = module.params["checkpoint"]
    docker, managed, installed = inspect_host(module)
    complete = managed and approved(DONE, b"verified")
    require(not complete or checkpoint == "none", "checkpoint requires incomplete lab")
    prerequisites(run, docker, managed, pools, complete)
    if not PACKAGED.exists():
        require(not complete, "missing package state")
        with transaction(run, docker, installed) as (asc, request):
            if checkpoint == "preconfigure":
                request[1:1] = ["-o", "DPkg::Pre-Install-Pkgs::=/bin/false"]
            stage(run, docker, managed, pools, asc, request)
        _, _, installed = inspect_host(module)
    check_packages(installed, docker["packages"], True, complete=True)
    verify_packages(run, docker, installed)
    if not PACKAGED.exists():
        install_file(PACKAGED, b"installed")
    changed = not complete
    if not NETFILTER.exists():
        install_file(NETFILTER, b"nf_tables\n")
        changed = True
    if not Path("/sys/module/nf_tables").exists():
        run(["modprobe", "nf_tables"])
        changed = True
    if not complete:
        for pool in pools:
            create_user(run, pool)
        run(["systemctl", "daemon-reload"])
        inspect_host(module)
    inspect_units(pools, True, True)
    verify_identities(run, pools)
    require(checkpoint != "identities", "qualification stop after identities")
    for pool in pools:
        changed = engine(run, pool, complete) or changed
        require(checkpoint != "engine", "qualification stop after engine")
    inspect_host(module)
    listeners = run(["ss", "-H", "-ltnp"])
    require(
        not any(f'"{name}"' in listeners for name in ("dockerd", "rootlesskit", "containerd")),
        "unexpected engine TCP listener on idle guest",
    )
    if not complete:
        install_file(DONE, b"verified")
    return changed


@contextmanager
def guest_lock():
    fd = os.open("/var/lib", os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def apply(module, run):
    with guest_lock():
        return converge(module, run)
