# Dedicated private gateway

Use a clean Ubuntu 26.04 server in the same private network as the SSH
targets. This host owns IPv4 forwarding and denies all other transit.
Keep it off general routers, shared appliances and Docker bridge hosts.
Use host networking for local services, bind stores to loopback and check
all firewall base chains. A later drop can override an earlier accept.

Copy [the example](../examples/events/gateway.yml) outside the repository.
Use SSH, a pinned host key and sudo. Replace all synthetic keys with distinct
WireGuard public keys. Set gateway_key_file to a protected controller file
containing only the server's private key. Use distinct private IPv4 addresses
within 10/8. Check that the nominated interface has the VPC address and
none of the tunnel addresses overlap existing routes. Use [] when no other
administrator targets exist. Verify console recovery. Leave bootstrap SSH
and the existing recovery path in place.

```sh
. .venv/bin/activate
ansible-playbook -i "$INVENTORY" ansible/gateway.yml --limit gateways
```

Allow the configured UDP endpoint at the provider. The role owns only
wg-events and the inet events table. It starts the firewall before the
interface. Do not flush nftables while routing. After an interrupted update
restart wg-quick@wg-events to pick up all files. Verify active peer addresses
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
The direct web role currently expects a local tunnel. Change its source
restriction and peer ownership before switching real CI. Test denial of
other commands, actual deployment and admin recovery before retiring prior
listeners. Web serving must continue without this gateway.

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
