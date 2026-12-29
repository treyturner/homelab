"""Measure independently identified storage paths in the same host mount namespace.

Available counts cannot establish per-UID quotas, container overlay backing,
transient high-water use, or workload cleanup. Keep plans and reports private.
"""

import argparse
import hashlib
import json
import os
import sys
import time

KINDS = {"engine", "containerd", "build_cache", "workspace"}
RESERVE = (16 * 2**30, 100_000)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def counts(values):
    require(
        isinstance(values, (list, tuple))
        and len(values) == 2
        and all(type(value) is int and value >= 0 for value in values),
        "expected non-negative byte and inode counts",
    )
    return values


def sample(path):
    require(isinstance(path, str) and path.startswith("/"), "absolute storage path required")
    parts = path.split("/")[1:]
    require(all(part and part not in {".", ".."} for part in parts), "noncanonical storage path")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags)
    try:
        for part in parts:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        metadata, space = os.fstat(fd), os.fstatvfs(fd)
    except OSError:
        raise ValueError("storage path missing, inaccessible or symlinked") from None
    finally:
        os.close(fd)
    require(space.f_frsize > 0 and space.f_files > 0, "unavailable filesystem accounting")
    device = f"{os.major(metadata.st_dev)}:{os.minor(metadata.st_dev)}"
    available = counts([space.f_bavail * space.f_frsize, space.f_favail])
    return device, metadata.st_ino, available


def reserve(filesystems, allowance=(0, 0)):
    require(isinstance(filesystems, dict) and filesystems, "missing filesystem evidence")
    min_bytes, min_inodes = map(sum, zip(RESERVE, counts(allowance), strict=True))
    for available in filesystems.values():
        free_bytes, free_inodes = counts(available)
        require(free_bytes >= min_bytes and free_inodes >= min_inodes, "filesystem below reserve")


def capture(targets, allowance=(0, 0)):
    require(isinstance(targets, dict) and targets, "missing approved storage targets")
    filesystems, binding, owners = {}, [], {}
    for pool, paths in sorted(targets.items()):
        require(isinstance(paths, dict) and paths.keys() == KINDS, "incomplete pool storage")
        for kind, target in sorted(paths.items()):
            require(isinstance(target, dict) and target.keys() == {"path", "device"}, "bad target")
            device, inode, available = sample(target["path"])
            require(device == target["device"], "unexpected storage device")
            require(owners.setdefault((device, inode), pool) == pool, "pools share a storage path")
            binding.append((pool, kind, target["path"], device, inode))
            previous = filesystems.get(device, available)
            filesystems[device] = list(map(min, previous, available, strict=True))
    reserve(filesystems, allowance)
    return {
        "binding": hashlib.sha256(json.dumps(binding).encode()).hexdigest(),
        "filesystems": filesystems,
        "sample_ns": time.monotonic_ns(),
    }


def verify(before, after, cleanup, max_growth, max_residue):
    reserve(before["filesystems"], max_growth)
    budgets = zip(counts(max_residue), max_growth, strict=True)
    require(all(residue <= growth for residue, growth in budgets), "cleanup allowance exceeds run")
    require(before["sample_ns"] < after["sample_ns"] < cleanup["sample_ns"], "sample order changed")
    for current, limit in ((after, max_growth), (cleanup, max_residue)):
        filesystems = current["filesystems"]
        reserve(filesystems)
        require(
            current["binding"] == before["binding"]
            and filesystems.keys() == before["filesystems"].keys(),
            "storage targets changed during run",
        )
        # Count declines once per filesystem without offsetting losses with free space elsewhere.
        usage = [0, 0]
        for dev, old in before["filesystems"].items():
            for index, free in enumerate(filesystems[dev]):
                usage[index] += max(0, old[index] - free)
        require(
            all(used <= cap for used, cap in zip(usage, counts(limit), strict=True)),
            "run exceeded growth or cleanup bound",
        )


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("operation", choices=["capture", "verify"])
    cli.add_argument("--allowance", type=int, nargs=2, metavar=("BYTES", "INODES"))
    args = cli.parse_args()
    if args.operation == "verify" and args.allowance is not None:
        cli.error("--allowance applies to capture only")
    try:
        data = json.load(sys.stdin)
        if args.operation == "capture":
            print(json.dumps(capture(data, args.allowance or (0, 0)), sort_keys=True))
        else:
            verify(**data)
    except ValueError as exc:
        cli.exit(1, f"storage probe: {exc}\n")
    except KeyError, TypeError:
        cli.exit(1, "storage probe: malformed input\n")


if __name__ == "__main__":
    main()
