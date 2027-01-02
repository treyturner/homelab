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
    return dict(line.split() for line in run(WG, "show", DEV, "allowed-ips").splitlines())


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

    desired = {p["key"]: p["ip"] + "/32" for p in gateway["peers"].values()}
    current = bindings()
    routes = {
        route["dst"] + "/32"
        for route in json.loads(run(IP, "-j", "-4", "route", "show", "dev", DEV))
        if "/" not in route["dst"] and route["dst"] != "default"
    }
    wanted = set(desired.values())
    # Reassert the dedicated table atomically, even after an interrupted template write.
    before = policy()

    # Never grant a reassigned address its new privileges while the old peer owns it.
    run(NFT, "-c", "-f", RULES)
    for key, address in current.items():
        if desired.get(key) != address:
            run(WG, "set", DEV, "peer", key, "remove")
    run(NFT, "-f", RULES)
    for address in (routes - wanted).intersection(current.values()):
        run(IP, "route", "del", address, "dev", DEV)
    for address in wanted - routes:
        run(IP, "route", "add", address, "dev", DEV)
    for key, address in desired.items():
        if current.get(key) != address:
            run(WG, "set", DEV, "peer", key, "allowed-ips", address)
    if bindings() != desired:
        raise SystemExit("Peer reconciliation failed")
    if current == desired and wanted <= routes and before == policy():
        return "unchanged"
    return "updated"


if __name__ == "__main__":
    print(reconcile(json.load(sys.stdin)))
