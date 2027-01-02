"""Validate inventory before interpolating any network policy."""

import base64
import ipaddress
import re


def private_ip(address):
    return isinstance(address, str) and ipaddress.IPv4Address(address) in ipaddress.ip_network(
        "10.0.0.0/8"
    )


def site_valid(site, reserved):
    if not isinstance(site, dict) or set(site) != {"ip", "ui_ports", "services"}:
        return False
    ports, services = site["ui_ports"], site["services"]
    if not isinstance(ports, list) or not isinstance(services, list) or not (ports or services):
        return False
    if any(not isinstance(p, int) or p not in (3000, 8080) for p in ports) or len(ports) != len(
        set(ports)
    ):
        return False
    seen = set()
    for item in services:
        if not isinstance(item, dict) or set(item) != {"host", "port"}:
            return False
        host, port = item["host"], item["port"]
        if (
            not private_ip(host)
            or host in reserved
            or not isinstance(port, int)
            or isinstance(port, bool)
            or not 1 <= port <= 65535
        ):
            return False
        if (host, port) in seen:
            return False
        seen.add((host, port))
    return True


def gateway_valid(g):
    peers = g["peers"]
    required = {"operator", "ci", "relay"}
    owners = set(peers) - required
    if not required.issubset(peers) or not owners:
        return False
    if owners != {"owner"} and not all(
        re.fullmatch(r"owner-[a-z0-9]+(?:-[a-z0-9]+)*", name) for name in owners
    ):
        return False
    addresses = [
        g["vpc"],
        g["web"],
        g["tunnel"],
        *g["other_admin_hosts"],
        *(p["ip"] for p in peers.values()),
    ]
    if "site" in g:
        site = g["site"]
        if not isinstance(site, dict) or not private_ip(site.get("ip")):
            return False
        addresses.append(site["ip"])
        reserved = {g["vpc"], g["tunnel"], site["ip"], *(p["ip"] for p in peers.values())}
        if not site_valid(site, reserved):
            return False
    if not all(private_ip(address) for address in addresses):
        return False
    keys = {base64.b64decode(p["key"], validate=True) for p in peers.values()}
    if {base64.b64encode(k).decode() for k in keys} != {p["key"] for p in peers.values()}:
        return False
    pin = g["server_public_key"]
    if pin is not None:
        raw = base64.b64decode(pin, validate=True)
        if len(raw) != 32 or not any(raw) or raw in keys or base64.b64encode(raw).decode() != pin:
            return False
    return bool(
        len(addresses) == len(set(addresses))
        and len(keys) == len(peers)
        and all(len(k) == 32 and any(k) for k in keys)
        and re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_.-]{0,14}", g["vpc_interface"])
        and g["vpc_interface"] != "wg-events"
        and isinstance(g["port"], int)
        and 1024 <= g["port"] <= 65535
        and g["port"] not in (1514, 4318, 6514)
    )


class FilterModule:
    def filters(self):
        return {"events_gateway_valid": gateway_valid}
