"""Pure contracts shared by the read-only check and guest bootstrap."""

import hashlib
import json
import re
import tomllib

MANIFEST = "2482fe3805a99de35b61a3044cbcb2e30fdf115cdf92222c981b115c84d0d113"
FIELDS = {
    "key",
    "purpose",
    "scope",
    "uid",
    "subid_start",
    "label",
    "cpu_percent",
    "memory_mib",
    "tasks",
}
SLUG = r"[a-z][a-z0-9-]{1,22}"
SIZE = 65536
CONFLICTS = {
    "docker.io",
    "docker-cli",
    "docker-compose",
    "docker-compose-v2",
    "docker-buildx",
    "docker-doc",
    "podman-docker",
    "rootlesskit",
    "containerd",
    "runc",
    "forgejo-runner",
}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def package_set(text):
    require(
        hashlib.sha256(text.encode()).hexdigest() == MANIFEST,
        "unreviewed manifest, source, key, digest or version",
    )
    return tomllib.loads(text)["docker"]


def identity(pool):
    name = "ci-" + pool["key"]
    return name, "/var/lib/" + name


def validate(pools, cpus, memory_mib):
    require(isinstance(pools, list) and pools, "missing pools")
    for pool in pools:
        require(type(pool) is dict and pool.keys() == FIELDS, "unsupported or missing pool field")
        for key in ("key", "label"):
            require(
                isinstance(pool[key], str) and re.fullmatch(SLUG, pool[key]), "invalid key or label"
            )
        require(
            pool["label"].startswith("fixture-") or pool["label"].startswith("ci-"),
            "use a dedicated routing label",
        )
        scope = pool["scope"]
        require(isinstance(scope, str), "invalid scope")
        org = re.fullmatch("org/" + SLUG, scope)
        repo = re.fullmatch("repo/" + SLUG + "/" + SLUG, scope)
        require(
            (pool["purpose"] in ("ordinary", "docker") and (org or repo))
            or (pool["purpose"] == "general" and repo)
            or (scope == "global" and pool["purpose"] in ("general", "docker")),
            "unsafe registration scope",
        )
        for key, low, high in (
            ("uid", 2000, 59999),
            ("subid_start", 100000, 2**32 - SIZE - 1),
            ("memory_mib", 512, 2**20),
            ("cpu_percent", 10, 100 * cpus),
            ("tasks", 64, 4096),
        ):
            value = pool[key]
            require(type(value) is int and low <= value <= high, "invalid identity or limit")
    for key in ("key", "uid", "label"):
        require(len({p[key] for p in pools}) == len(pools), "duplicate identity or label")
    starts = sorted(p["subid_start"] for p in pools)
    require(
        all(b - a >= SIZE for a, b in zip(starts, starts[1:], strict=False)),
        "overlapping subordinate ranges",
    )
    require(sum(p["memory_mib"] for p in pools) + 1536 <= memory_mib, "memory reserve")
    require(sum(p["cpu_percent"] for p in pools) + 100 <= cpus * 100, "CPU reserve")


def check_ranges(records, accounts, pools, managed, complete=False):
    """Allow an exact, single, previously managed mapping per UID and namespace."""
    ranges = []
    for line in records.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        owner, start, count = line.split(":")
        start, count = int(start), int(count)
        require(0 < count and 0 <= start < start + count <= 2**32 - 1, "bad subordinate entry")
        ranges.append((owner, start, start + count))
    for pool in pools:
        name, _ = identity(pool)
        start = pool["subid_start"]
        end = start + SIZE
        require(all(not start <= n < end for n in accounts), "real account in range")
        found = False
        for owner, left, right in ranges:
            require(not left <= pool["uid"] < right, "identity inside existing range")
            if owner in (name, str(pool["uid"])):
                require(
                    managed and not found and (left, right) == (start, end),
                    "ambiguous existing allocation",
                )
                found = True
            else:
                require(right <= start or left >= end, "foreign subordinate range")
        require(found or not complete, "incomplete subordinate map")


def check_packages(installed, packages, managed, complete=False):
    if complete:
        require(
            all(name in installed or entry.get("optional") for name, entry in packages.items()),
            "incomplete engine",
        )
    require(not CONFLICTS.intersection(installed), "conflicting packages")
    for name in installed.keys() & packages.keys():
        require(
            managed
            and not packages[name].get("optional")
            and installed[name] == packages[name]["version"],
            "unmanaged package or pin drift",
        )


def check_transaction(output, versions, installed=()):
    seen = set()
    for line in output.splitlines():
        if line.startswith(("Remv ", "Purg ")):
            raise ValueError("unexpected removal")
        if line.startswith("Inst "):
            name = line.split()[1].split(":")[0]
            require(not line.split(" ", 2)[2].startswith("["), "unexpected upgrade")
            require(name not in CONFLICTS, "conflicting provider")
            require(name not in seen, "duplicate package")
            seen.add(name)
            if name in versions:
                require(
                    f"({versions[name]} " in line and "Docker CE:resolute" in line,
                    "wrong package source or version",
                )
            else:
                require(
                    re.fullmatch(
                        r"Inst \S+ \(\S+ Ubuntu:26\.04/resolute(?:-updates|-security)?"
                        r"(?:, Ubuntu:26\.04/resolute(?:-updates|-security)?)* \[(?:amd64|all)\]\)",
                        line,
                    ),
                    "untrusted dependency",
                )
    require(
        seen.intersection(versions) == set(versions).difference(installed), "incomplete transaction"
    )


def candidate(pool, image):
    """Offline candidate only. No connections or secrets for this stage."""
    require(re.fullmatch(r"[a-z0-9./_-]+@sha256:[a-f0-9]{64}", image), "image digest required")
    socket = f"unix:///run/user/{pool['uid']}/docker.sock"
    return {
        "runner": {
            "capacity": 1,
            "labels": [pool["label"] + ":docker://" + image],
            "env_file": "",
            "insecure": False,
        },
        "cache": {"enabled": False},
        "container": {
            "docker_host": socket if pool["purpose"] == "docker" else "-",
            "privileged": False,
            "valid_volumes": [],
            "network": "",
            "options": "",
        },
        "server": {"connections": {}},
    }


def plan_id(pools):
    data = json.dumps(sorted(pools, key=lambda p: p["key"]), sort_keys=True)
    return hashlib.sha256((MANIFEST + data).encode()).hexdigest()
