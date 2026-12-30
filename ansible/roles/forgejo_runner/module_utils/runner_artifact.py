"""Verify and stage the pinned Runner in an already-private offline fixture root."""

import hashlib
import os
import re
import stat
import subprocess
import tempfile
import tomllib
from contextlib import contextmanager
from pathlib import Path

if __package__:
    from ansible.module_utils import runner_contract
else:
    import runner_contract

require = runner_contract.require

DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
FILES = {"runner": 64 * 2**20, "runner.gpg": 2**20, "sig.asc": 2**20}
BAD_SIGNATURE = {b"BADSIG", b"ERRSIG", b"EXPSIG", b"EXPKEYSIG", b"REVKEYSIG", b"NO_PUBKEY"}


@contextmanager
def _directory(path):
    require(path.anchor == "/" and ".." not in path.parts, "absolute artifact path required")
    fd = os.open("/", DIRECTORY)
    try:
        for name in path.parts[1:]:
            child = os.open(name, DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def _read_regular(directory, name, limit):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as handle:
        status = os.fstat(handle.fileno())
        require(stat.S_ISREG(status.st_mode), "artifact file must be regular")
        require(status.st_size <= limit, "artifact file exceeds size limit")
        content = handle.read(limit + 1)
        require(len(content) <= limit, "artifact file exceeds size limit")
        return content, status


def _verify_signature(stage, pin):
    try:
        result = subprocess.run(  # noqa: S603
            [
                "/usr/bin/gpgv",
                "--homedir",
                str(stage),
                "--status-fd",
                "1",
                "--keyring",
                str(stage / "runner.gpg"),
                "--",
                str(stage / "sig.asc"),
                str(stage / "runner"),
            ],
            capture_output=True,
            timeout=15,
            env={"LC_ALL": "C"},
        )
    except subprocess.TimeoutExpired:
        raise ValueError("runner signature verification timed out") from None
    statuses = [
        line.split()[1:] for line in result.stdout.splitlines() if line.startswith(b"[GNUPG:] ")
    ]
    signatures = [fields[1:] for fields in statuses if fields[:1] == [b"VALIDSIG"]]
    require(
        result.returncode == 0
        and not any(fields and fields[0] in BAD_SIGNATURE for fields in statuses)
        and len(signatures) == 1,
        "runner signature verification failed",
    )
    fields = signatures[0]
    require(
        len(fields) == 10
        and fields[0] == pin["signer"].encode("ascii")
        and fields[8] == b"00"
        and fields[9] == pin["primary"].encode("ascii"),
        "unapproved runner signing key or signature class",
    )


def _destination(root, version):
    path = root
    for name in ("opt", "forgejo-runner", version):
        path = path / name
        path.mkdir(mode=0o755, exist_ok=True)
        info = path.lstat()
        require(
            stat.S_ISDIR(info.st_mode)
            and info.st_uid == os.geteuid()
            and not info.st_mode & 0o7022,  # set-ID, sticky, group or other write bits
            "unsafe runner destination directory",
        )
    return path


def install(root: Path, bundle: Path, manifest: str) -> bool:
    """Verify the complete local bundle and install once without replacing drift."""
    require(
        hashlib.sha256(manifest.encode()).hexdigest() == runner_contract.MANIFEST,
        "unreviewed runner manifest",
    )
    pin = tomllib.loads(manifest)["runner"]
    version = pin["version"]
    require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version), "invalid runner version")
    require(root != Path("/"), "runner test root must be separate from the system root")

    with _directory(root) as root_fd:
        info = os.fstat(root_fd)
        require(
            info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
            "runner test root must be private and owned by the current user",
        )

    with tempfile.TemporaryDirectory(prefix=".runner-artifact-", dir=root) as temporary:
        stage = Path(temporary)
        with _directory(bundle) as source:
            for name, limit in FILES.items():
                data, _ = _read_regular(source, name, limit)
                if name == "runner":
                    require(
                        hashlib.sha256(data).hexdigest() == pin["sha256"], "wrong runner digest"
                    )
                (stage / name).write_bytes(data)
        _verify_signature(stage, pin)

        staged_runner = stage / "runner"
        staged_runner.chmod(0o755)
        destination = _destination(root, version)
        name = "forgejo-runner"
        with _directory(destination) as directory:
            changed = False
            try:
                # An atomic link promotes only the verified inode and cannot clobber a winner.
                os.link(staged_runner, name, dst_dir_fd=directory, follow_symlinks=False)
                changed = True
            except FileExistsError:
                pass
            data, info = _read_regular(directory, name, FILES["runner"])
            require(
                info.st_uid == os.geteuid()
                and stat.S_IMODE(info.st_mode) == 0o755
                and hashlib.sha256(data).hexdigest() == pin["sha256"],
                "installed runner drift; refusing replacement",
            )
            return changed
