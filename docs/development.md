# Independent development host

Use one dedicated x86-64 Ubuntu 26.04 host with systemd, a key-only SSH
administrator and sudo. Start with one trusted owner and one active workspace.
This is a host configuration playbook. Cloud purchases, host creation, SSH
policy, provider firewall, DNS and backups are operator responsibilities.

## First install

1. Verify the host key against the provider console. Restrict SSH to the
   operator. Keep login ingress restricted through first-owner setup. Point
   the development apex and the `coder` name directly at the development
   host, independent of any residential DNS or tunnel. Publish IPv6 only
   after testing it. Allow ACME HTTP validation on port 80. Limit 443 at
   the provider firewall to the operator during bootstrap. The apex returns
   a fixed HTTPS redirect. Caddy terminates TLS for the service.
2. Copy [the synthetic inventory](../examples/development/hosts.yml) outside
   the checkout. Set the domains and SSH destination. Supply two distinct
   random 32-byte hex values from a protected store through the environment
   lookups. Keep the database administrator and Coder database passwords separate. Preserve them for reapplication.
   Do not pass values as command arguments, enable shell tracing or log debug
   output. Use a clean host with no conflicting Docker installation.
3. Run `make setup` and the commands below from a reviewed checkout with
   `INVENTORY` set to the private inventory path. Check that the second run
   reports zero changes. Resolve package/version conflicts before proceeding.

```sh
.venv/bin/ansible-playbook -i "$INVENTORY" ansible/development.yml
.venv/bin/ansible-playbook -i "$INVENTORY" ansible/development.yml
```

Use a separate Coder CLI config directory and the matching v2.40.0 CLI.
Create the local
owner with an independent strong password and decline trial registration.
Coder ignores setup tokens when an access URL is set. Restrict HTTPS
ingress on both IP families at the provider before first apply and during
recovery. Confirm owner login and closed signup before widening ingress. Default GitHub signup and
path apps are off. Keep wildcard routes absent. Set `IMAGE` to the exact
non-secret tag in `/srv/cloud-development/image` on the target.

```sh
coder login https://coder.dev.example.invalid
coder templates push development --directory examples/development/template \
    --variable "workspace_image=$IMAGE" --yes
coder create demo -t development
coder ssh demo
coder port-forward demo --tcp 127.0.0.1:8080:8080
```

Use a separate Git key or limited Git authorization inside the workspace.
Sign in to Codex there independently. Never copy control-plane keys or
mount host credentials. No container socket or raw development port is
provided to workspaces. Use the built-in relay and loopback forwarding.
Keep templates administrator-controlled. The bundled Terraform provisioner
can manage all workspaces on the dedicated rootless engine. Compromise of
Coder therefore risks all workspace data. Treat this as one trust domain.
The host control engine is separate. The user slice bounds workspace and
engine memory to 4 GiB total with up to three CPUs. Each workspace requests
a 3 GiB ceiling. Plan at least 8 GiB RAM and four CPUs for serialized use.
Measure memory pressure, disk and swap before overlapping other services.

The workspace engine runs inside its slirp4netns network namespace so
BuildKit uses the same DNS forwarding as workspace processes. Its host UID has an output
filter for private, metadata and local SSH destinations, with a DNS stub
exception. Use a local resolver. Keep the public Coder endpoint reachable
from the host. Do not grant host networking or trust the filter to isolate
hostile tenants. The workspace image includes Node, Python, Git, Make, uv,
mise and Codex. Rebuild and push a new template version after a recipe change.
Back up the workspace before updating it.

## Optional stages

Start each independently after Coder works. Add the corresponding DNS name
and a single operator IPv4 address for restricted access. Set
`cloud_development_operator_ip` and either `cloud_development_omni` or
`cloud_development_paper` to a mapping with `image` (reviewed registry
reference by SHA-256 digest) and `env_file` (absolute protected file on
the controller). These inputs are privileged. Keep them outside Git.
Use a dedicated Compose project named `development` exclusively for this
role. Removing an opt-in removes that project's orphaned service on apply.
Named volumes and protected environment files persist for recovery.

* OmniRoute uses `omniroute` on HTTPS, internal port 20128, persistent
  `/app/data`, secure cookies and required API keys. Set unique initial
  dashboard, JWT, API and storage encryption secrets for the selected version.
  Verify anonymous rejection against actual persisted settings. Keep provider
  enrollment and spend disabled until deliberately configured.
* Paperclip uses `paperclip` on HTTPS, internal port 3100, private authenticated
  mode and persistent `/paperclip`. Choose a build supporting its embedded
  database there or provide an independent database and role. Supply distinct
  auth, signing and encryption keys. Set up the owner first. Verify anonymous
  denial, restart and recovery with schedules and external adapters disabled.
  Never pass a control socket or administrative token to a worker.

Both apps have separate networks and 1 GiB ceilings. Check application-specific
settings, volume permissions and real working sets before relying on them.
Keep the dashboard IP restriction in addition to app authentication.

An optional remote model provider needs separate private, authenticated
connectivity. Use dedicated userspace peers with one directional TCP grant
to the inference port, no subnet or exit routes and no overlapping grants.
Bind an authenticated proxy to the provider's loopback listener. Permit
only GET /v1/models and POST /v1/chat/completions at both endpoints. Keep
the client proxy internal to the router network and never expose management.
Test authorization, denied paths and loss of the peer before enrollment.
Keep other providers independent and require explicit fallback and billing
policy. This role does not enroll peers or configure providers.

## Recovery and evidence

Quiesce workspace builds and stop the workspace before taking a consistent
backup. Export the Coder database with pg_dump, the stopped home volume
with numeric ownership, templates, provider locks and protected inputs.
Save the application databases consistently with their files and encryption
keys. Keep encrypted off-host copies. A workspace stop preserves the home
volume. Deletion destroys it. Do not use Compose volume removal for recovery.

Rebuild on an isolated host with matching versions, block public ingress,
restore the database and volume identities before enabling work, reconcile
Terraform state against the restored engine and verify SSH and a saved file.
Restore optional services with integrations disabled. PostgreSQL initialization
runs only on empty storage. Rotate existing passwords in the database as well
as in protected inputs. Roll back migrations with the matching backup.

`make check` validates synthetic service combinations. The disposable hosted
VM runs [the smoke test](../tools/development-smoke.sh) with temporary SSH keys,
synthetic credentials and a local documentation address. It installs the signed
Docker repository, tests convergence, restarts the workspace daemon and exercises
a real Coder template, Git build, test, persistent home and port forward.
Public TLS, cloud firewall, paid resources, app credentials, live integrations
and full disaster recovery need separate deployment evidence.
