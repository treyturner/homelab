"""Stage signed, fully resolved packages before claiming a dedicated guest."""

import hashlib
import os
import re
import stat
from contextlib import contextmanager
from pathlib import Path
from tempfile import NamedTemporaryFile, TemporaryDirectory

from ansible.module_utils.runner_contract import check_transaction, require
from ansible.module_utils.runner_state import (
    DOCKER_ASC_SHA256,
    KEY,
    REPOSITORY,
    SOURCE,
    STATE,
    SYSTEM_UNITS,
)

PINS = Path("/etc/apt/preferences.d/homelab-docker")
POLICY = Path("/usr/sbin/policy-rc.d")
BACKUP = POLICY.with_name("policy-rc.d.homelab-original")
GUARD = """#!/bin/sh
case "$1" in
    docker|docker.service|docker.socket|containerd|containerd.service) exit 101 ;;
esac
if [ -x /usr/sbin/policy-rc.d.homelab-original ]; then
    exec /usr/sbin/policy-rc.d.homelab-original "$@"
fi
exit 0
"""
REQUIRED = (
    "uidmap",
    "dbus-user-session",
    "slirp4netns",
    "apparmor",
    "iptables",
    "qemu-guest-agent",
)
OWNERS = {
    "docker": "docker-ce-cli",
    "dockerd": "docker-ce",
    "containerd": "containerd.io",
    "rootlesskit": "docker-ce-rootless-extras",
    "dockerd-rootless.sh": "docker-ce-rootless-extras",
    "dockerd-rootless-setuptool.sh": "docker-ce-rootless-extras",
    "newuidmap": "uidmap",
    "newgidmap": "uidmap",
    "slirp4netns": "slirp4netns",
}


def versions(docker):
    return {k: v["version"] for k, v in docker["packages"].items() if not v.get("optional")}


def preferences(docker):
    return "".join(
        f"Package: {name}\nPin: version {version}\nPin-Priority: 999\n\n"
        for name, version in versions(docker).items()
    )


def safe_file(path):
    return (
        path.resolve() == path
        and path.is_file()
        and path.stat().st_uid == 0
        and not path.stat().st_mode & 0o022
    )


def approved(path, data):
    return safe_file(path) and path.read_bytes() == data


def install_file(path, data, mode=0o644):
    if os.path.lexists(path):
        require(
            approved(path, data) and stat.S_IMODE(path.stat().st_mode) == mode, "managed file drift"
        )
        return
    parent = path.parent.parent if path.name == "50-homelab.conf" else path.parent
    with NamedTemporaryFile(dir=parent, prefix=".runner-", delete=False) as out:
        out.write(data)
        os.fchmod(out.fileno(), mode)
    Path(out.name).replace(path)


def policy_receipt(path):
    if not os.path.lexists(path):
        return b"absent"
    require(safe_file(path) and os.access(path, os.X_OK), "unsafe prior policy")
    meta = path.stat()
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return (
        f"{meta.st_dev} {meta.st_ino} {meta.st_uid} {meta.st_gid} {meta.st_mode} {digest}"
    ).encode()


def validate_policy(managed):
    if os.path.lexists(POLICY):
        require(safe_file(POLICY) and os.access(POLICY, os.X_OK), "unsafe policy")
    marker = STATE / "guard"
    active = approved(POLICY, GUARD.encode())
    backup = os.path.lexists(BACKUP)
    if active or backup or os.path.lexists(marker):
        require(managed and safe_file(marker), "unknown guard")
        if backup:
            require(safe_file(BACKUP) and (active or POLICY.samefile(BACKUP)), "unexpected backup")
        original = BACKUP if active else POLICY
        require(approved(marker, policy_receipt(original)), "prior policy evidence mismatch")


def restore():
    validate_policy(True)
    if approved(POLICY, GUARD.encode()):
        if BACKUP.exists():
            BACKUP.replace(POLICY)
        else:
            POLICY.unlink()
    if BACKUP.exists():
        require(POLICY.samefile(BACKUP), "policy changed")
        BACKUP.unlink()
    (STATE / "guard").unlink(missing_ok=True)


@contextmanager
def guarded():
    validate_policy(True)
    restore()
    install_file(STATE / "guard", policy_receipt(POLICY))
    try:
        if POLICY.exists():
            os.link(POLICY, BACKUP)
        temp = POLICY.with_name(".homelab-guard")
        install_file(temp, GUARD.encode(), 0o755)
        temp.replace(POLICY)
        yield
    finally:
        restore()


def apparmor(run):
    path = Path("/etc/apparmor.d/rootlesskit")
    require(
        safe_file(path)
        and "profile rootlesskit /usr/bin/rootlesskit " in path.read_text()
        and "userns," in path.read_text()
        and "rootlesskit (unconfined)"
        in Path("/sys/kernel/security/apparmor/profiles").read_text().splitlines()
        and run(["dpkg-query", "-S", str(path)]).strip() == f"apparmor: {path}",
        "AppArmor rule",
    )


def verify_packages(run, docker, installed):
    require(not run(["dpkg", "--verify", *versions(docker)]).strip(), "engine file drift")
    require(set(REQUIRED) <= installed.keys(), "missing prerequisites")
    require(
        approved(SOURCE, REPOSITORY.encode())
        and approved(PINS, preferences(docker).encode())
        and safe_file(KEY)
        and hashlib.sha256(KEY.read_bytes()).hexdigest() == DOCKER_ASC_SHA256,
        "missing managed repository",
    )
    for binary, owner in OWNERS.items():
        path = Path("/usr/bin") / binary
        require(
            safe_file(path)
            and os.access(path, os.X_OK)
            and run(["dpkg-query", "-S", str(path)]).strip() == f"{owner}: {path}",
            f"binary ownership {binary}",
        )
    for unit in SYSTEM_UNITS:
        mask = Path("/etc/systemd/system") / unit
        require(
            mask.is_symlink() and mask.readlink() == Path("/dev/null"), "persistent mask missing"
        )


def verify_debs(root, docker, installed):
    expected = set(versions(docker)) - installed.keys()
    for path in (root / "archives").glob("*.deb"):
        name = path.name.split("_")[0]
        if name in docker["packages"]:
            require(
                name in expected
                and hashlib.sha256(path.read_bytes()).hexdigest()
                == docker["packages"][name]["sha256"],
                "unexpected Docker payload",
            )
            expected.remove(name)
    require(not expected, "incomplete package download")


@contextmanager
def transaction(run, docker, installed):
    """Use a private lists/cache tree. APT authenticates Ubuntu and Docker independently."""
    with TemporaryDirectory(prefix="runner-apt-", dir="/var/tmp") as tmp:
        root = Path(tmp)
        root.chmod(0o755)
        for item in ("lists", "archives", "sources"):
            (root / item).mkdir()
        asc = root / "docker.asc"
        run(
            [
                "curl",
                "--max-time",
                "45",
                "--fail",
                "--silent",
                "--show-error",
                "-o",
                str(asc),
                docker["uri"] + "/gpg",
            ]
        )
        require(
            hashlib.sha256(asc.read_bytes()).hexdigest() == DOCKER_ASC_SHA256, "archive key drift"
        )
        asc.chmod(0o644)
        (root / "sources/docker.sources").write_text(REPOSITORY.replace(str(KEY), str(asc)))
        (root / "sources/ubuntu.sources").write_text(
            "Types: deb\nURIs: https://archive.ubuntu.com/ubuntu/\n"
            "Suites: resolute resolute-updates resolute-security\nComponents: main universe\n"
            "Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n"
        )
        config = root / "apt.conf"
        config.write_text(f"""
Dir::State::lists "{root}/lists";
Dir::Cache "{root}";
Dir::Cache::archives "{root}/archives";
Dir::Etc::sourcelist "-";
Dir::Etc::sourceparts "{root}/sources";
Acquire::Languages "none";
Acquire::Retries "2";
APT::Update::Error-Mode "any";
#clear APT::Update::Post-Invoke;
#clear APT::Update::Post-Invoke-Success;
""")
        apt = ["apt-get", "-c", str(config)]
        run([*apt, "update"])
        release = root / "lists/download.docker.com_linux_ubuntu_dists_resolute_InRelease"
        ring = root / "docker.gpg"
        run(["gpg", "--batch", "--dearmor", "--output", str(ring), str(asc)])
        sig = run(["gpgv", "--status-fd", "1", "--keyring", str(ring), str(release)])
        require(
            any(
                line.startswith("[GNUPG:] VALIDSIG " + docker["signer"] + " ")
                and line.endswith(" " + docker["primary"])
                for line in sig.splitlines()
            ),
            "unexpected archive signer",
        )
        pins = versions(docker)
        request = [
            "--no-install-recommends",
            "--no-remove",
            "install",
            *(f"{k}={v}" for k, v in pins.items()),
            *REQUIRED,
        ]
        simulation = run([*apt, "-s", *request])
        check_transaction(simulation, pins, installed)
        require(
            all(
                name in installed
                or re.search("^Inst " + re.escape(name) + r"[: ]", simulation, re.M)
                for name in REQUIRED
            ),
            "missing dependency",
        )
        run([*apt, "-y", "--download-only", *request])
        verify_debs(root, docker, installed)
        yield asc.read_bytes(), [*apt, "-y", "--no-download", *request]
