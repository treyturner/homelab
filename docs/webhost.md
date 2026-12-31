# Trusted web host

The playbook targets one clean Ubuntu 26.04 x86-64 web host and, optionally,
an existing Docker host with room for a telemetry container. The latter may
already host mail. It gets no package, daemon, firewall or mail configuration
changes. Operators own DNS, cloud firewalls, backups, images and domain policy.
This is for mutually trusted projects. One privileged application operator
has Docker access, which is equivalent to root. Static sites have no account,
daemon, deployment key or access to that socket.

## Operator workflow

Use the pinned tools from `make setup`. Keep a reviewed copy of
[the inventory shape](../examples/webhost/hosts.yml) outside this checkout.
Replace all synthetic values, set private SSH connection variables and use
pinned known hosts. Check machine identity and addresses before use. Never
select a mail host as a web host. The groups must be disjoint. Supply
`trusted_webhost_docker` on the web host with exact version strings for
`engine` (CE and CLI), `containerd`, `buildx`, `compose` and the independently
verified SHA-256 of Docker's Ubuntu signing key in `key_sha256`. Select
Compose supporting raw env files and the containerd image store. Use a
plain image without conflicting packages or pre-existing site paths. Do
not apply this to an unmanaged running host to adopt it.

```sh
. .venv/bin/activate
ansible-playbook -i "$INVENTORY" ansible/webhost.yml --limit webhosts --check
# First installation only. Stage files without starting Caddy, backup, CI peer or telemetry.
ansible-playbook -i "$INVENTORY" ansible/webhost.yml --limit webhosts -e '{"trusted_webhost_prepare_only":true}'
# Restore first. Normal apply can request certificates and serve traffic.
ansible-playbook -i "$INVENTORY" ansible/webhost.yml --limit webhosts
ansible-playbook -i "$INVENTORY" ansible/webhost.yml --limit webhosts --tags status
```

Check mode validates inputs and ownership. It skips provisioning and cannot
simulate an engine or prove release readiness. Apply during a release freeze.
Repeat after restore. Use the app's normal release UI for promotion. Inspect
the read-only status report, service journal, scoped Compose logs and
external uptime checks privately. The status command reports release, backup
age, service state, disk, inodes and memory. Do not upload raw logs to CI.

## Release-managed app

The first adapter supports the existing protocol-3 Node app with an external
`<name>-site` network. It leaves app Compose, independent artifact and image
verification, media integrity, redirects, feeds and rollback to that project's
reviewed deployment tooling. A different dynamic app needs a matching
deployment adapter. Do not run arbitrary source checkouts on this host.

Supply a protected, owner-reviewed controller directory as `kit`. Keep
credentials separate from the development checkout. Materialize them just
before applying from a protected store. Use restrictive directory and file
permissions. Disable Ansible argument logging and persistent fact caches.

| File in kit | Source or contract |
| --- | --- |
| `bootstrap.py`, `helper` | Approved stable Python bootstrap and executable wrapper, renamed from `<name>-deploy` |
| `backup.service`, `backup.timer`, `backup-alert.service`, `backup-alert.py` | Same reviewed release, matching the app paths |
| `node`, `restic` | Linux executables from the verified, pinned runtime and backup distributions. Copy the resolved Node binary from the private mise installation. Restic must be 0.19.1 |
| `SHA256SUMS` | Reviewed sha256sum manifest for the above eight files. Use one standard sha256sum line per filename, no path prefixes. Verify upstream provenance first |
| `profile.json`, `initial.json` | Accepted production profile and first-start Caddy JSON. Use the private profile's measured limits. Keep every app hostname, including aliases, reserved in inventory |
| `edge.env` | Raw key=value DNS challenge environment for the pinned Caddy image. Use a narrowly scoped zone token and environment placeholders in JSON |
| `backup.env`, `restic-password`, `discord-webhook` | Existing backup and alert inputs, with absolute target paths under `/etc/<name>` and `/var/cache/<name>-restic` |
| `wg-private` | One WireGuard server private key, single line |

Review image digest, build-policy label and Caddy binary against the app's
release record. Pin the HTTPS server name to `https` and protocols to h1/h2,
without listener overrides. Preserve the first transport route that clears
Alt-Svc, unrelated routes, DNS challenges, CDN strict origin verification
and the separate DNS-only media host. Keep persistent config, state and ACME
data. The edge mounts the whole config directory so atomic replacement works.
Routine applies never recreate Caddy. For changed mounts, image or DNS
credentials, explicitly validate and recreate only the edge project in a
maintenance window. Never include that project in the app's Compose down.

## Add or remove a small site

Build only the public output in the project pipeline. Review the archive
contents. Create a tar with a top-level index.html and no links, secrets or
special files. Compute its SHA-256, store it in protected artifact storage
and add one entry to `trusted_webhost_sites` with name, lowercase exact domains,
controller archive path and digest. Plan DNS, certificate issuance and any
zone-specific challenges first. Reapply the full site list. The reserved
route ID prefix is `webhost-static-`. The role switches file-server roots by
validated Caddy reload under the app's shared lock. No edge restart is
needed. A failed reload restores prior JSON and attempts to reload it.

Revert a digest to roll back. Removing an entry retires its route, including
when the entire list becomes empty. Retain the previous archive and immutable
release until acceptance. During regular maintenance compare
`/srv/edge/static/<site>/<digest>` and `/var/cache/webhost/<digest>.tar`
against active and rollback inventories. Remove only verified superseded
copies, checking all sites for shared digests. Never prune the engine globally.

## Direct hosted deployment

Keep the current management and recovery tunnel intact. Choose a separate,
non-overlapping pair of private /32s. Allow the new UDP port at the web
endpoint without opening public SSH. Confirm local firewall ordering, Docker
forwarding denials, the SSH listener, and nftables rules after boot and after
firewall reloads. The peer may reach only SSH on the tunnel address. Its
source-restricted key can run identity, version and exact promotion commands.
The CI account can invoke only the existing helper as the release operator.

[The hosted step](../examples/webhost/direct-deploy.sh) is an integration
example for a separately reviewed production workflow. Keep the main and
source-run selection, digest checks, environment protections and serialization
in the application repository. Install wireguard-tools on the ephemeral
Linux runner. Replace the old transport validation, join, proxy and cleanup
steps together. Do not fall back to the home network. Supply these inputs
only after verification, never on PRs.

- Set APP to the adapter name, DEPLOY_HOST to the server tunnel IP, PEER_IP
  to the client IP, ENDPOINT to the direct public host:UDP-port, and
  WG_SERVER_KEY to the pinned public key.
- Supply WG_PRIVATE_KEY and SSH_PRIVATE_KEY from the protected environment,
  SSH_KNOWN_HOSTS pinned for DEPLOY_HOST, and a transient Actions-read GH_TOKEN.
- Pass RELEASE_COMMIT, VERIFY_RUN_ID and TRANSFER_ID from the trusted job.
  The token travels on stdin. The job removes its key files and interface on exit.

Before switching the job, try an authorized disposable destination. Verify
the pinned host, wrong-key denial, no forwarding, command restriction, cleanup
and artifact verification. Rotating a peer requires replacing both sides.

## Optional telemetry and mail priority

Use a separate Compose project named `web-telemetry`. Require an existing
Compose engine on the receiver. Set a pinned Vector image digest on both
hosts, a private receiver IPv4 bind address, unused port and matching internal
DNS name or IP SAN. Restrict inbound traffic to the web peer over the private
network. Supply per-host `ca.crt`, `peer.crt` and `peer.key` in `certs`.
Use a dedicated CA for this pair. Keep CA signing material off both hosts.
Apply with `--limit web_receivers` first, then the web host. To omit telemetry
from a fresh installation omit the receiver and set the telemetry mapping
to an empty dictionary. Omission does not tear down installed services.

### Request history and latency

With telemetry enabled, the shared HTTPS server maps configured domains
to short site names. Unmapped hosts are skipped. The role refuses to replace
foreign logging configuration. The reviewed Caddy 2.11.4 configuration drops
the request object, response headers and user identifier before writing to
`/config/webhost-access/requests.log` on the existing state mount. Rotation
keeps one active file and two backups of 5 MiB each. Keep this directory
private. For mapped sites, suppress Caddy's duplicate request-bearing error
logger on stderr. A failed upstream still appears as a sanitized access
event with HTTP status and duration. The sender reads only that subtree, operation events and host counters.
No Docker socket, application secrets or mail volumes are mounted.

Vector 0.64.0 rebuilds each request from an allowlist. The receiver gets
the event type, UTC event time, inventory site, HTTP status and total
duration in milliseconds, plus Vector's source type. No URL, query, IP,
headers, payload or raw application output is forwarded. Long media
transfers contribute their full duration. This measures completed requests,
including transfer time. Durations over 24 hours and invalid statuses are
discarded. Five one-minute host metrics and deployment and backup outcomes
share the authenticated connection.

From the operator's checkout set `RECEIVER` to the pinned SSH alias of
the collector. Use an authorized administrative connection. Keep the
Docker API private. The receiver streams a bounded slice of its local log.
Python runs on the workstation. The first command summarizes the last
hour by site and shows the latest 20 requests. The second narrows the
sample to slow HTTP errors on one site.

```bash
set -o pipefail
web_history() {
  ssh -T "$RECEIVER" 'sudo -n docker compose -p web-telemetry -f /etc/web-telemetry/compose.yml logs --no-color --no-log-prefix --tail 10000 --since 1h telemetry'
}
web_history | python3 tools/web_requests.py
web_history | python3 tools/web_requests.py --site birds --errors --min-ms 250 --last 10
```

Use Python 3.11 or newer. Counts, 4xx/5xx totals, nearest-rank p50, p95 and
max apply to the matching sample. `--last 0` hides individual requests.
Docker filters by receipt time. The displayed timestamps are request log
times, so a delayed batch can include older events. Inspect `web_history`
privately for host measurements and operation events. If an existing
private Grafana installation has a log backend, an optional collector-side
Vector sink can forward the same sanitized events there. Index only site
and status class, parse `latency_ms` at query time, and keep backend
credentials on the receiver. No dashboard or new listener is installed.

### Limits and failure behavior

Caddy writes locally independently of the receiver. Vector throttles the
combined access stream at 300 events per 10 seconds before the shared
256 MiB disk queue. The upstream batches at most 64 events per request,
one request per second and one in flight, so a backlog can drain faster
than new traffic. These settings bound event batches, not wire bytes or
disk I/O. Excess request events are dropped. A full queue can drop new
deploy, backup and metric events too. During a long outage rotation can also discard unread
records. The receiver uses five 10 MiB Docker local log segments. This is
a size budget with no guaranteed time window. A burst can bias percentiles.
Check receiver freshness, sender discard warnings and restarts after an
outage. Keep external uptime and backup alerts independent.

Use `WEBHOST_SMOKE=1 make check` with a disposable Docker Compose engine and
OpenSSL to exercise the staged configuration over an internal network with
synthetic certificates, request canaries, a stopped receiver and a short
burst. The test uses container-local HTTP for Caddy and real mTLS between
agents. It does not exercise public TLS, fill the disk or measure mail.

Both agents start capped at 128 MiB, no additional swap, 0.25 CPU and
48 tasks. Their CPU shares are 128 so other workloads have priority under
contention. Measure available RAM and disk, mail queue latency, CPU and I/O
during busy delivery, backups, a burst and backlog replay. Start on the existing
mail host only if the full cap and log rotation fit comfortably above its
observed working set. Stop the telemetry project first on pressure. No mail
resizing, global daemon tuning, shared volumes or public dashboard is required.

## Maintenance and recovery

1. Inventory DNS, TLS, private networking, owner access, versions, ports,
   current and previous release records, transfer and persistent data.
   Measure free memory during deployment and backup, and space for the
   archive, image exports, two releases and staging. Use disk-backed scratch.
   Aim for at least 20% free disk and inodes after staging.
2. Freeze promotions. Check the app and edge journals, take a recoverable
   snapshot, verify encrypted off-host backup and rehearse a restore. Keep
   private runtime and profile inputs, static archives and edge state outside
   the app backup too. Save the old host configuration and firewall.
3. Use prepare-only on the clean host with ingress closed. This mode does
   not stop an already running service. Closed ingress alone cannot prevent
   outgoing ACME DNS challenges. Restore compatible
   media, publications, release tooling, state, routes and certificate data
   while services are stopped. Preserve numeric ownership or remap it.
   Restore the production marker only with authorization. The role never
   creates it. Restore the exact current and previous images by digest,
   verify both image identities and keep the corresponding release bundles.
   Create the external app network and start the app's own Compose project
   with its recorded profile, media and publication mounts. Perform the
   normal apply only after checking DNS and certificate state. This starts
   the edge and enables the existing backup timer for a restored site.
4. Validate app and edge health, HTTPS, aliases, feed GUIDs and enclosures,
   media byte identity, HEAD/206/416, downloads, chapters and artwork.
   Verify a sibling site, reboot recovery, direct CI and encrypted backup.
   Back up after content changes and on the existing weekly schedule.
5. On failure restore the prior host or use the app's compatible release
   rollback. Reconcile any pending journal and stale lock before retrying.
   Never destructively revert a published catalog.

The public test runs the playbook in disposable filesystem trees with fake
credentials and no live SSH, systemd, package installation or cloud resources.
Do not point staging at a real inventory. Full host, boot, release, recovery
and transport checks require a separate authorized environment.
