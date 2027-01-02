"""Update an active wg-quick interface without touching the server key."""

import json
import subprocess
import sys

WG = "/usr/bin/wg"
IP = "/usr/sbin/ip"
NFT = "/usr/sbin/nft"
DEV = "wg-events"
RULES = "/etc/wireguard/events.nft"


def run(*args):
    return subprocess.check_output(args, text=True).strip()  # noqa: S603


def bindings():
    result = {}
    for line in run(WG, "show", DEV, "allowed-ips").splitlines():
        key, *addresses = line.replace(",", " ").split()
        result[key] = set(addresses) - {"(none)"}
    return result


def set_addresses(key, addresses):
    run(WG, "set", DEV, "peer", key, "allowed-ips", ",".join(sorted(addresses)))


def policy():
    result = subprocess.run(  # noqa: S603
        [NFT, "-sn", "list", "table", "inet", "events"], capture_output=True, check=False
    )
    return result.stdout


def reconcile(gateway):
    if run(WG, "show", DEV, "public-key") != gateway["server_public_key"]:
        raise SystemExit("Unexpected live gateway identity")
    addresses = json.loads(run(IP, "-j", "-4", "address", "show", "dev", DEV))
    if run(WG, "show", DEV, "listen-port") != str(gateway["port"]) or not any(
        a["local"] == gateway["tunnel"] and a["prefixlen"] == 32 for a in addresses[0]["addr_info"]
    ):
        return "restart"

    peers = gateway["peers"]
    desired = {p["key"]: {p["ip"] + "/32"} for p in peers.values()}
    if "site" in gateway:
        desired[peers["relay"]["key"]].add(gateway["site"]["ip"] + "/32")
    current = bindings()
    routes = {
        route["dst"] + "/32"
        for route in json.loads(run(IP, "-j", "-4", "route", "show", "dev", DEV))
        if "/" not in route["dst"] and route["dst"] != "default"
    }
    wanted = set().union(*desired.values())
    # Reassert the dedicated table atomically, even after an interrupted template write.
    before = policy()

    # Never grant a reassigned address its new privileges while the old peer owns it.
    run(NFT, "-c", "-f", RULES)
    for key, previous in current.items():
        keep = previous & desired.get(key, set())
        if not keep:
            run(WG, "set", DEV, "peer", key, "remove")
        elif keep != previous:
            set_addresses(key, keep)
    run(NFT, "-f", RULES)
    for address in (routes - wanted) & set().union(*current.values()):
        run(IP, "route", "del", address, "dev", DEV)
    for address in wanted - routes:
        run(IP, "route", "add", address, "dev", DEV)
    for key, assigned in desired.items():
        if not assigned <= current.get(key, set()):
            set_addresses(key, assigned)
    if bindings() != desired:
        raise SystemExit("Peer reconciliation failed")
    if current == desired and wanted <= routes and before == policy():
        return "unchanged"
    return "updated"


if __name__ == "__main__":
    print(reconcile(json.load(sys.stdin)))
