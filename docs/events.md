# Private fleet observability

Use one dedicated Ubuntu 26.04 host and the [private gateway](gateway.md).
Website traffic and mail stay independent. Keep the old logging path until
the replacement works on real senders. Start fresh unless specific history
needs archival.

## Bring up the collector

1. Install the gateway with console recovery available. Verify its nftables
   policy, persistent WireGuard interface and private addresses. This role
   uses the Ubuntu Docker packages with bridge and firewall management
   disabled on a clean host. Do not reuse a Docker application host.
2. Copy [collector.yml](../examples/events/collector.yml) to a private
   inventory. Set SSH with pinned host verification and become. Set
   events_admin_ip to the gateway tunnel address and events_private_ip
   to its VPC address. Supply short stable device names and public or
   internal health checks. Do not put credentials in URLs.
3. Point events_kit to an absolute private directory on the controller.
   Supply admin-password (random initial Grafana login), ca.crt (dedicated
   client trust root), peer.crt (server chain with matching SAN), and
   peer.key (protected server key). Give each sender its own client key and
   certificate. Replace the kit and reapply for certificate changes. Rotate
   the initialized Grafana password through Grafana. Do not store inventory,
   secrets, captures or unredacted logs in the repository.

```sh
. .venv/bin/activate
ansible-playbook -i "$INVENTORY" ansible/events.yml --limit collectors
```

Apply again and verify no changes. Inspect systemctl status events and
events-pressure.timer, then reboot during an approved window and recheck
the tunnel, seven services, mount and real arrivals. For private staging
on a disposable Docker daemon, keep the local example addresses and pass
`-e "events_stage=$TMPDIR/events-stage events_kit=$KIT events_network=container:$DRIVER events_uid=$(id -u)"`
with absolute paths and an isolated container on an internal network.
Use synthetic certificates with a loopback IP SAN. Run Docker Compose
against the rendered compose.yaml. This bypasses host setup and shortens
Prometheus block durations for compaction tests. Stop with Compose down.
Never use the example against live destinations.

## Operate

Open Grafana on tunnel TCP 3000 and Gatus on tunnel TCP 8080 via the
administrative VPN. Keep the status name in private DNS. VPN membership
controls status access. Use Grafana login as well for dashboards and
Explore. No public UI, ingestion, or private endpoint list. Backends bind
loopback. Probe HTTPS health, media and certificate lifetime with Gatus
conditions such as `[CERTIFICATE_EXPIRATION] > 168h`. Use `tcp://`
targets and `[CONNECTED] == true` for service reachability. Verify public
DNS answers independently and assess ACME renewal with the issuer and
challenge path before expiry. Keep an independent outside witness for
mail and the gateway, for example an existing monitor checking SMTP STARTTLS,
MX, and a private heartbeat from this host. Keep existing uptime checks
until that witness and alert destination work. No alerts are sent by default.

* Fleet health charts real collector metrics, remote web measurements where
  available, internal scrape targets, discard counters and probe results.
  Host metrics see the container's mount namespace. Use the storage timer
  for root and inode pressure. Add device exporters only as needed.
* Point the [web sender](webhost.md) at the VPC certificate name on TCP
  6514 with mutual TLS. Check `avg_over_time({device="web"} | json | kind="request" | unwrap latency_ms [5m])`
  in Explore. Verify deploy revision, exit, backup,
  and `host_memory_available_bytes{host="web"}`. No raw HTTP log import.
* Use one exporter per router. Send sanitized OTLP/HTTP JSON with mutual TLS
  to the VPC TCP 4318 receiver from an allowed host. Give home and cloud
  distinct resource site values. Home export needs its own approved route,
  not a general LAN route. Only send bounded provider/outcome names and
  numeric/boolean retry, fallback and timing fields. Never send prompts,
  secrets, user identifiers or request bodies. Map process counters to
  omniroute_requests and omniroute_tokens cumulative sums at the sender.
  Check the deployed source schema first. Use rates for trends. Treat
  traces as best effort, ignore negative unknown timings, and do not
  correlate random trace IDs with original requests. Alloy drops linked
  spans, span events and exemplar points. Check a trace by ID in Tempo.
  One local Tempo process uses disk storage. No Kafka or second metrics path.

## Legacy devices

Start with the router, storage host and NAS. Check actual firmware and
syslog facilities first. Keep native logging intact. Select kernel and
service diagnostics. Exclude packet, DNS, DHCP, mail, HTTP access and model
streams at source. Unknown diagnostic text from selected facilities is
useful. Redaction is a second defense and cannot sanitize arbitrary payloads.

Use an existing always-on relay independent of the storage host.
Prefer the firewall if its supported syslog-ng package allows the
[example objects](../examples/events/relay.conf), a private SSD filesystem
or quota of 512 MiB, and persistent mapping and queue through reboot.
Keep the native daemon, forward selected messages to a distinct local
port and remove any duplicate catch-all destination in the package.
Otherwise use another independent device. Limit LAN TCP/UDP 5514 to
specific sender IPs. Keep the clean socket private. Adapt loopback
destination to TCP 1514 over the tunnel using the relay peer address.
Use the default 256 MiB reliable queue with 1 MiB memory target. Persist
the mapping in the same bounded directory. Check actual disk allocation
and memory on the installed version. UDP can lose messages before the
relay and TCP acknowledgment does not prove Loki persistence.

Sample [queue health](../examples/events/queue-health.sh) each minute
and send its numeric summary as a router daemon heartbeat. Backlog seconds
measures continuous nonempty samples. Use observed time versus receipt to
measure replay age. Check both d_clean and d_cloud drops in syslog-ng-ctl
stats. The relay throttles replay to 120/s and the receiver limits each
device to 200/s. Inspect `{device="router"} | json` in Explore. Compare
heartbeats to storage logs and an independent outside reachability check
to distinguish a single-host outage from an unavailable home path.
Loki indexes by receipt and preserves observed time in the body. Use
explicit ISO timestamps with year when sources support them. A legacy
yearless timestamp is inferred by the first parser.

For a synthetic outage stop Vector, send selected lines plus excluded
traffic and a unique fake token. Verify serialized queue bytes contain
neither token nor excluded traffic, restart the relay with the same map,
then restore Vector. Confirm queue recovery, Loki retrieval including a
late previous-year message and no new unintended discards. Test overflow
against an isolated small queue with the destination offline. Check drop
counts against submitted messages and the local storage ceiling.

## Capacity and recovery

Start on one core and 2 GiB. The seven memory ceilings sum to 1,518 MiB
and CPU quotas to 0.95 cores. Grafana (542 MiB) and Alloy (362 MiB)
each get 192 MiB beyond their original budgets for executable file cache.
Their Go memory targets stay unchanged. The remaining 614 MiB covers
Loki (192), Tempo and Prometheus (144 each), Vector (86) and Gatus (48).

Check cold readiness, replay, compaction and dashboard queries. Compare
two idle samples of container block reads, cgroup memory pressure and
OOM counters. Sustained rereads and slow responses can indicate cache
thrashing even with spare host RAM and no OOM kills. Check the smaller
services too before admitting real traffic.

On a dedicated host with unusually large root disk read-ahead, inspect
`findmnt -no SOURCE -T /var/lib/containerd` and `lsblk -o NAME,TYPE,RA`.
If file refaults drive sustained reads, set `events_image_disk` in private
inventory to the whole disk name (for example `vda`). This opts into a
**disk-wide** 128 KiB read-ahead ceiling before each collector start.
Record the original `blockdev --getra` sector count first. Smaller settings
are left alone. Only a simple root partition shared by Docker and containerd
is supported. The telemetry loop device keeps its own settings.

Omit the variable to leave disk settings unmanaged. For rollback, remove
the variable and restore the recorded sector count with
`sudo blockdev --setra "$ORIGINAL_SECTORS" "$DEVICE"` before applying.
Restart the collector for changed settings to affect existing mappings.
Verify idle reads and real queries after startup.

Data and WALs use one sparse 25 GiB ext4 image
on ext4. Keep at least 7 GiB inside for compaction and bursts. Start with
30 days for logs and traces, 90 for metrics. Prometheus also uses a 5 GiB
retention target. The 10 GiB log, 2 GiB trace and 1 GiB Grafana targets
are warnings. Only the shared filesystem is a hard disk limit.
Docker diagnostics rotate separately. Do not put other writers here.

Read `journalctl -u events-pressure.service` for minute checks. Alert on
WARNING or STOP using the external monitor. At 75% used or under 20%
root bytes or inodes free, shorten trace retention first, then tune noisy
inputs. At 90% used or under 10% free the local timer stops the stack,
including status. The gateway remains independent. Check the mount, backing
loop, store usage, inode usage and root space before restarting events.
Never format a damaged image or run Compose directly on the host.
For damaged state stop events and unmount before restoring a verified
offline image or repairing ext4. Restore the same private kit, inventory
and pinned revision. Reapply and verify actual queries. Keep any backup
off the constrained root filesystem.

## Optional private time

On an already synchronized chrony host with conf.d enabled, set
events_time_clients to the approved VPC host addresses and relay tunnel
address. Reapply to bind UDP 123 to the VPC address with individual allow
rules. Keep independent upstream pools on all clients. Check chronyc
tracking and sources, client offset, fallback when unavailable and
denial from WAN. Preserve LAN DHCP time settings. Omit this feature on
initial install to leave the existing clock alone. To retire an installed
override remove only events.conf under chrony conf.d and restart chrony.

## Connect an existing web host

Use the existing Vector listener instead of a second receiver. Route only the
web private address to the collector private address on TCP 6514. Do not
grant the web peer syslog or OTLP access. Use a dedicated trust pair with
distinct clientAuth and serverAuth leaves. The server certificate needs the
private listener IP as an IP SAN. Keep the signing key offline. Distribute
only the verifier CA, endpoint certificate and matching key as `ca.crt`,
`peer.crt` and `peer.key` in separate private directories. Set
`events_web_kit` to the controller directory for the server. Keep
`events_kit` unchanged for Grafana and Alloy. The bootstrap shared kit
is for isolated tests only. Once isolated, omitting the web kit fails closed.

Schedule receipt-side updates first. Config or key changes restart the
supervised collector group. Preserve the prior kit, revision and dashboard,
check relay buffering and verify recovery before starting any sender. Do
not restart individual containers under the attached supervisor. Recheck
the private bind, gateway rules and existing source freshness. Check that
no-client and unrelated client handshakes fail while the web pair succeeds.
Follow [sender activation](webhost.md#existing-managed-sender) next.

In the private Fleet dashboard inspect **Web request latency (5m)** and
**Web deployments and backups**. Use Explore with Logs and
`{device="web"} | json | kind="request" | status >= 500` for errors and
Metrics with `host_memory_available_bytes{host="web"}` for headroom.
Site is parsed at query time. No URL, status, revision or client becomes
a stream label. The percentiles use receipt time, so replay can move a
sample into a later window. Compare the request's observed time when
diagnosing a backlog. Check freshness, dropped events, container memory
and filesystem headroom before and after onboarding. If ingestion fails,
pause the sender first. Keep the existing relay and gateway running.
