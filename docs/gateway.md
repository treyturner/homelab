# Dedicated private gateway

Use a clean Ubuntu 26.04 server in the same private network as the SSH
targets. This host owns IPv4 forwarding and denies all other transit.
Keep it off general routers, shared appliances and Docker bridge hosts.
Use host networking for local services, bind stores to loopback and check
all firewall base chains. A later drop can override an earlier accept.

Copy [the example](../examples/events/gateway.yml) outside the repository.
Use SSH, a pinned host key and sudo. Replace all synthetic keys with distinct
WireGuard public keys. Use distinct private IPv4 addresses
within 10/8. Check that the nominated interface has the VPC address and
none of the tunnel addresses overlap existing routes. Use [] when no other
administrator targets exist. Verify console recovery. Leave bootstrap SSH
and the existing recovery path in place.

## Server identity

Begin on one fresh target with `events_gateway.server_public_key: null`.
Remove the obsolete `gateway_key_file` variable. Run these steps from
a trusted controller with a pinned SSH login. No client or server private
key belongs in the inventory.

```sh
. .venv/bin/activate
ansible-playbook -i "$INVENTORY" ansible/gateway.yml --limit "$HOST" -e gateway_identity_action=initialize
```

Initialization installs dependencies and creates the server identity on
the target at `/etc/wireguard/wg-events.key` with mode 0600. It ends
before configuring the tunnel. A retry before configuration reports
the same public key. Verify it through the pinned channel, record just
that public value as `events_gateway.server_public_key` in the private
repository and distribute it to clients. A normal run requires the pin.

```sh
ansible-playbook -i "$INVENTORY" ansible/gateway.yml --limit "$HOST"
```

The target derives the public key locally. Missing or mismatched state
stops the apply. The private key stays outside the generated config.
At startup systemd checks the pin again before wg-quick loads the file via
its native wg set hook. Start only via the managed systemd unit.
The service override disables stock reload. A stripped config omits the
private key and raw syncconf can clear it. Apply peer changes through the
playbook. It verifies the pin, updates individual peers and their host
routes and atomically reapplies the dedicated firewall table. Changing
the tunnel address or listen port still requires a service restart.
Do not enable SaveConfig or replace a key during ordinary convergence.
After applying, compare `sudo wg show wg-events public-key` with the pin
and repeat the normal play. Verify each allowed and denied route.

## Owner recovery

The owner can escrow the server file once from an independent trusted
workstation over a pinned connection directly into protected storage.
Avoid terminal display, command arguments, history and shared logs.
Verify the recovered identity against the recorded public pin. Losing
the server without escrow requires a deliberate new identity and updating
every client. No controller key file or vault connection is needed for
ordinary operation.

For an explicitly approved restore, keep the pin, use console or
independent SSH and place the recovered key on the target as root at
`/etc/wireguard/wg-events.restore`, mode 0600. Leave the final key path
absent. This also supports adopting an existing controller-managed key
after verifying the existing server public identity. Preserve the old
configuration securely until verified. Never initialize a replacement.

```sh
ansible-playbook -i "$INVENTORY" ansible/gateway.yml --limit "$HOST" -e gateway_identity_action=restore
```

Recovery verifies the proposed key on the host and installs it without
overwriting an existing file. It stops before activation. On failure
inspect permissions and the expected public identity, preserving the
known-good state. Remove any leftover staging copy securely after
verification. Then run the ordinary play.

## Independent owner devices

Use a different client-generated public key and unique address for every
device. Each `owner-<device>` entry grants full owner network access. Use
lowercase letters, digits and hyphen-separated words. The original single
`owner` entry is still supported on its own. To migrate, rename that entry
to `owner-desktop` without changing either value and add a sibling under
`events_gateway.peers`. Leave operator, relay, CI and server pin unchanged.

```yaml
owner-laptop:
  ip: 10.61.0.6
  key: "<device public key>"
```

Apply the ordinary play from independent access. Verify both devices
simultaneously and check `sudo wg show wg-events allowed-ips`. Remove a
lost device's entry and reapply to revoke just that peer. Keep at least one
owner. Verify the revoked key is absent and the remaining device still
connects. SSH grants are independent of tunnel membership.

## Routing

Allow the configured UDP endpoint at the provider. The role owns only
wg-events and the inet events table. It starts the firewall before the
interface. Do not flush nftables while routing. After an interrupted update
verify the identity with the installed helper before restarting the unit.
Verify active peer addresses
and both forward and reverse denials before closing bootstrap.

| Peer | Client AllowedIPs, each /32 | Access |
| --- | --- | --- |
| Owner and operator | tunnel server and selected VPC targets | gateway SSH and private UI, target SSH |
| CI | web VPC address only | web SSH only |
| Relay | tunnel server and gateway VPC address | tunnel syslog 1514 and optional private NTP 123 |

Never transport client private keys to the gateway. No peer routes a LAN
or default. The firewall also rejects out-of-policy traffic from clients
that change their own routes. The relay must originate traffic at its tunnel
address. On the VPC side allow only the gateway source to the required ports.
Keep local service ports closed on the public firewall.

SSH forwarded to the VPC is source translated to the gateway's VPC address
so replies need no extra routes. The destination cannot identify a user
by that address. Use independent pinned end-to-end SSH keys, named admin
accounts and key-only authentication. The dedicated CI account must use
a source-restricted forced command with restrict and no forwarding.
Set the [web CI grant](webhost.md#via-a-private-gateway) to the gateway
VPC source before switching real CI. Test denial of
other commands, actual deployment and admin recovery before retiring prior
listeners. Web serving must continue without this gateway.

## Selected clients behind a site firewall

Optional. Leave `site` absent for the original relay-only policy. To add
selected clients, give the existing relay peer a second, unused tunnel /32.
Add this mapping alongside `peers` under `events_gateway`. The following
example uses the synthetic addresses above.

```yaml
site:
  ip: 10.61.0.7
  ui_ports: [3000, 8080]
  services:
    - {host: 10.60.0.3, port: 22}
```

The original relay address keeps its own rules. Both sources use one
WireGuard key. The gateway trusts the site firewall to select clients.
They do not gain owner SSH access to the gateway. Only the named tunnel
UI ports and exact VPC TCP pairs are allowed from the second address.
Use an empty list for either unneeded group. Each VPC service must be a
private host reached over the configured VPC interface. Adding a pair
does not authorize other ports or grant access to other peers. The VPC
target sees the gateway address. Keep end-to-end authentication and
restrict service access at the target. LAN access to the tunnel is not
end-to-end encryption. Use trusted segments or application TLS.

1. Check for address conflicts at both ends. Back up the site firewall
   rules and inventory. Start with a source alias of reserved client
   addresses and exact destination/port passes before general rules on
   **each** filtering interface. Block all other client traffic to the
   tunnel and VPC prefixes. Check earlier floating/group rules, default
   gateway and state handling. Guard against fallback through any WAN.
2. On the site firewall, add only required remote /32 destinations to the
   tunnel peer and routes. Translate permitted client flows on tunnel
   egress to the second /32 before automatic NAT. Do not translate local
   relay traffic. Do not add the client networks or a default route at
   the gateway. No reverse route to the LAN is needed.
3. During an approved window, apply from independent management access.
   Check both relay addresses in WireGuard and their exact host routes.
   Test selected and excluded clients on each segment, mismatched ports,
   gateway SSH denial, return traffic and no reverse initiation. Verify
   WAN isolation with the route unavailable. Confirm ongoing logging
   and independent admin access. Check the gateway firewall in addition
   to the site firewall. A shared source address hides individual clients.
4. For revocation, block the site paths and remove the affected states,
   then remove `site` and reapply. Verify the second /32 and routes are
   gone and the original relay still works. Undo only the corresponding
   site NAT and routes. Keep the original peer and recovery access.

## Reproduce the routing test

Use a disposable Linux Docker daemon with WireGuard support and an unused
example subnet. Build an Ubuntu 26.04 image containing wireguard-tools,
iproute2, nftables and netcat-openbsd. Run
`GATEWAY_IMAGE=your-local-image bash tools/gateway-smoke.sh` with the
project virtual environment active. It stages the playbook with fresh
keys and exercises real kernel tunnels on an internal network. It checks
TCP policy and peer revocation. Real provider routing, SSH accounts,
reboot, client configuration and resolver behavior need private verification.

See [fleet observability](events.md) for private services and storage.
