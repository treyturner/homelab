"""Install verified Linux x86-64 lint tools in this checkout only."""

import hashlib
import io
import platform
import tarfile
import tempfile
import urllib.request
from pathlib import Path

# Release archives and SHA-256 digests from the corresponding GitHub release assets.
ARCHIVES = {
    "actionlint": (
        "rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_amd64.tar.gz",
        "8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8",
    ),
    "gitleaks": (
        "gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz",
        "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
    ),
}


def install(name: str, release: str, digest: str) -> None:
    directory = Path(".tools")
    directory.mkdir(exist_ok=True)
    cache = directory / digest
    if cache.exists():
        payload = cache.read_bytes()
    else:
        url = "https://github.com/" + release
        with urllib.request.urlopen(url, timeout=60) as response:  # noqa: S310
            payload = response.read()
    if hashlib.sha256(payload).hexdigest() != digest:
        raise SystemExit(f"{name} checksum mismatch. Remove {cache} and review the pin.")
    cache.write_bytes(payload)
    # Read only the expected regular file, never extract paths from the archive.
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
        member = archive.getmember(name)
        if not member.isfile():
            raise SystemExit(f"Invalid {name} archive")
        binary = archive.extractfile(member).read()
    with tempfile.NamedTemporaryFile(dir=directory, delete=False) as output:
        output.write(binary)
    temp = Path(output.name)
    temp.chmod(0o755)
    temp.replace(directory / name)


if __name__ == "__main__":
    if (platform.system(), platform.machine()) != ("Linux", "x86_64"):
        raise SystemExit("The verification toolchain targets Linux x86-64.")
    for tool, (path, sha256) in ARCHIVES.items():
        install(tool, path, sha256)
