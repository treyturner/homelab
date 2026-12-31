# Single-guest runner bootstrap

Use a reviewed external inventory with exactly one SSH host in `runner_guest`.
Pin its host key independently, require strict verification and use a dedicated
operator key. Supply forgejo_runner_machine_sha256 from an independently
verified sha256sum of the guest's /etc/machine-id including its final newline.
Keep this pin in the private inventory. Run the whole play without a host limit. Never put addresses, SSH options, inventory, credentials or
deployment reports in this tree. Run from the repository root after `make setup`.

    .venv/bin/ansible-playbook -i "$INVENTORY" ansible/runner.yml --check

Supply `forgejo_runner_pools` as shown in [the synthetic fixture](../examples/pools.yml).
Keys derive a private ci-prefixed account, matching primary group and home
under /var/lib. Each UID receives the same unique 65,536-number interval in
both subordinate maps. CPU is a percentage of one logical CPU. Memory is in
MiB. The guest reserves at least one CPU and 1,536 MiB beyond the pool limits.
This stage accepts one scope per identity and capacity one. Ordinary and
Docker identities support repository or organization scope. A general allocation
can activate as a socket-free global runner. A separate Docker allocation can
also use global scope. Verify access control separately on the server.

Preflight rejects unmanaged installations, package or identity conflicts and
changes to the approved package manifest. Reconcile manually under a separate
review instead of deleting an account or changing its ranges. The manifest
digest in runner_contract.py must change with any reviewed package refresh.

To qualify the parser locally, first authenticate the signed binary using
[the package procedure](../docs/qualification.md). Set QUALIFY_RUNNER to its
absolute path and run `make test`. The isolated test checks the pinned hash,
renders each profile without any connections and expects the daemon's explicit
zero-connection exit. No registration, job or credential is involved.

## Opt-in installation

Use only on an authorized dedicated, pristine Ubuntu Server 26.04.1 amd64 guest.
Require ext4 on a block device, a working clock, DNS, CA roots, curl, GnuPG,
systemd, cgroup v2, AppArmor, the Ubuntu rootlesskit policy, Python 3, an SSH
operator with unattended sudo and a tested recovery path. This VM profile
includes the QEMU guest agent. Check the image and host identity separately.
Keep private inventory and evidence outside this checkout. Run the following
commands from a reviewed revision, with pools and the machine pin in inventory.

```sh
play=.venv/bin/ansible-playbook
"$play" -i "$INVENTORY" ansible/runner.yml --check
"$play" -i "$INVENTORY" ansible/runner.yml -e forgejo_runner_action=qualify
"$play" -i "$INVENTORY" ansible/runner.yml -e forgejo_runner_action=bootstrap
```

The default and check mode only inspect. On a clean guest, qualify resolves
the proposed transaction using isolated APT lists and downloads the packages
in temporary storage. Bootstrap repeats that verification before claiming the
guest. It records the pool and manifest digest under /var/lib/homelab-runner,
masks the three system units and uses a temporary service-start policy during
installation. Existing regular executable policies are preserved by hard link.
The signed repository and exact APT preferences remain for future review.
No unattended Docker upgrades are intended. Review distro update policy
separately. Sources are scoped to the archive keys. Compose is omitted.

The role requires the Ubuntu AppArmor exception for the packaged RootlessKit,
loads nf_tables for the nft backend, and installs drop-ins for the specific
UIDs. The slice caps the entire identity including the manager and container
scopes. MemoryHigh is 90% rounded down in MiB, swap is zero, and block
bandwidth is 64 MB/s read and 32 MB/s write in decimal units. Storage admission
requires 16 GiB and 100,000 inodes free on /var/lib. These are qualification
defaults. Free-space checks provide no ongoing filesystem quota.

As each locked UID the role invokes the packaged setup tool with a fixed PATH
and a ready user bus. It verifies unit provenance, the rootless context, live
namespace mappings, selected processes and controller placement. Keep the
expected generated unit digest synchronized with the reviewed package and PATH.
Use this qualification play only while idle. It rejects additional daemon
configuration and engine TCP listeners. A lingering service starts at boot
before any later role checks. User-owned services remain under the control of that UID. Anyone with the
engine socket can act with the identity's access. No connection to Forgejo
is configured and no real workload is authorized by a successful bootstrap.

## Recovery and independent checks

On a disposable guest only, add one `-e forgejo_runner_checkpoint=VALUE` to
the bootstrap invocation. Each checkpoint deliberately fails. Reuse identical
inputs, advance to the next checkpoint, then omit the option to finish.

| Value | Independent observation before resuming |
| --- | --- |
| preconfigure | APT pre-install hook fails before unpack. Check policy inode, owner, mode, digest or absence, masks, dpkg audit and system journal. |
| identities | Verify locked users, 0700 homes, matching unique subordinate maps and per-UID drop-ins. |
| engine | Verify the first user service and record its start time. Confirm the next apply preserves it. |

Run bootstrap twice, then reboot under operator control. Before invoking any
service UID, verify a new boot ID, manager sessions, user sockets, private
containerd processes and inactive masked system units. Compare process and
unit start times and hashes across the repeat. Inspect each real container
PID's cgroup and the enclosing user slice under bounded load. Compare
cpu.stat throttling and usage deltas, verify peer socket denial, and remove
only the probe resources. Recheck the full play for zero changes.

After a crash, inspect the package database, journal and policy before
continuing. A known guarded transaction can restore its prior policy on
a healthy rerun. When dpkg is unhealthy or ownership, unit bytes or mappings
are ambiguous, stop. Preserve private evidence, recover the original policy
under operator review and coordinate a clean rebuild. Never clear the state
directory to force adoption or revert a disk with live registrations.
This role does not upgrade, convert or retire a host.

See [guest recovery and isolation qualification](../docs/guest-recovery.md) for
operator inspection, guarded repair criteria and offline probe limits.

## One ordinary runner

`activate` is a separate, opt-in operation for a completed guest. It can
start polling immediately. Obtain [pilot approval](../docs/forgejo-qualification.md)
first. Before the first activation verify zero changes on the final
bootstrap, including the original pool list. Confirm an unused ordinary allocation, independent repository
ownership, exact server-issued registration, a fresh exclusive label, trusted
writers and no legacy pickup. Complete the offline queue and cancellation
check before activation. Block other intake on the new identity throughout.

Keep the original pools and machine pin. Add these variables only to the
private operator inventory. The following values are synthetic and unusable.

```yaml
forgejo_runner_binding:
  key: alpha
  uid: 2200
  label: ci-sample
  image: example.invalid/job@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
  registration:
    origin: https://forge.example.invalid
    scope: repo/example/sample
    owner_id: 10
    repo_id: 20
    runner_id: 30
    uuid: 12345678-abcd-1234-abcd-123456789abc
    generation: 1
forgejo_runner_bundle: /example/signed-bundle
forgejo_runner_credentials: /example/private-records
ansible_pipelining: true
ansible_ssh_args: "-o StrictHostKeyChecking=yes -o ControlPath=none -o RequestTTY=no"
```

### Adding another identity

Keep the first binding unchanged. For each addition supply all installed
bindings and just the one new binding. Select a single target by key. For
example, move the original mapping above to the private variable
`original_binding` and use the following for a trusted build repository.

```yaml
forgejo_runner_binding:
  target: alpha-build
  bindings:
    - "{{ original_binding }}"
    - key: alpha-build
      uid: 2203
      label: ci-build
      image: example.invalid/build@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
      docker_access: true
      registration:
        origin: https://forge.example.invalid
        scope: repo/example/sample
        owner_id: 10
        repo_id: 20
        runner_id: 31
        uuid: 22345678-abcd-1234-abcd-123456789abc
        generation: 1
```

Verify actual task assignment, socket mounts and engine identity on the job.
Omit `docker_access` for ordinary jobs. Only a separate preallocated Docker
identity with explicit `docker_access: true` exposes its own rootless socket.

For a trusted shared pool use an instance registration with `scope: global`,
`owner_id: 0` and `repo_id: 0` per [Forgejo's runner model](https://codeberg.org/forgejo/forgejo/src/tag/v17.0.5/models/actions/runner.go).
Keep the bootstrap allocations unchanged. Use a distinct registration and
label for each identity. Any eligible workflow on the instance can request
the Docker label, even if its repository normally uses a scoped runner.
Use global scope only when all such workflows are trusted.

For organization scope use an organization registration with `scope: org/example`,
the verified owner ID and `repo_id: null`. Never widen an installed registration
in place. Scope changes which repositories can route jobs to the identity.
It does not change the engine. **Every eligible repository, writer and trigger
must be trusted with that Docker UID.** Its jobs can control the same engine,
inspect persistent state and read files available to the UID, including its
credential. Exclude untrusted events. Use repository scope if trust differs
within an organization. Labels and capacity one cannot isolate engine clients.

The original identity stays first because its parent directory is private
to its group. Additional identities get separate /etc/forgejo-runner-KEY
directories and activation-KEY markers. Keep the full list on repeats.
The role checks installed files and registration metadata for peers but
does not read their token contents or control their services. Only the target
needs a controller credential. Verify new registrations and routing separately.
Do not re-bootstrap an activated guest.

### Running activation

Use the signed bundle and protected UUID record described in [lifecycle
rehearsal](../docs/runner-lifecycle.md). Use the locked Ansible version,
native SSH with a non-root operator and passwordless sudo to root. Independently
verify the effective host key, user, dedicated known-hosts file and identity.
Use a trusted controller and clean SSH configuration. Require no session or
stdin recording, sudo input logging, tracing, core dumps, extra callbacks or
untrusted plugins. Keep debug, verbosity, remote file retention, invocation
injection, check mode, diffs and async off. Verify private temporary storage
and exclude the credential source and destination from logs and backups.

```sh
export ANSIBLE_MODULE_UTILS="$PWD/ansible/roles/forgejo_runner/module_utils"
.venv/bin/ansible-playbook -i "$INVENTORY" ansible/runner.yml -e forgejo_runner_action=activate
```

The first pass checks target, bootstrap state, selected engine and user
manager environment before credential lookup. Review any unexpected variable
privately. Proxy, trust-store and loader overrides are unsupported.
Ubuntu's user manager may include the distro games directories and its own
SSH and GPG socket variables. The service pins PATH to /usr/bin:/bin and
removes both variables. The UID still controls its own sockets.
Only the authenticated binary is staged for file transfer.
The second module receives the token via pipelined stdin and rechecks the
guest under the bootstrap lock. Root owns the pinned executable, user unit,
configuration and token. The exclusive group can read the two private files.
The first start verifies the process before enabling it at boot.
The runner UID is trusted with its token and its own user manager. The
ordinary job profile omits daemon access. Confirm that on real containers.

Use the same activation command for repeats. Expect zero changes and unchanged
start times. Bootstrap and default inspection still refuse a runner installation.
The activation marker binds the original plan, target and one generation.
There is no enrollment, rotation, adoption or package repair. A started PID
proves neither assignment nor effective permissions.

On refusal or interrupted startup, freeze dispatch for the affected target.
If partially installed, verify whether its unit
is active or enabled, drain and disable it under operator control, revoke
the registration and confirm rejection. Account for any temporary transfer,
the shared versioned binary, target directory, user unit, enable links and
activation marker. Inspect ownership and compare against the approved inputs
privately before separately reviewed cleanup. Preserve peers and any binary
they use. Never delete the bootstrap
plan, force a restart, or restore a snapshot with a valid registration.

### Increasing an installed runner's memory

Use the complete private binding inventory. Select the target and change only
its pool's `memory_mib`. Keep both inventory versions for recovery. Drain that
target first. Check for conflicting runtime overrides and resolve them
separately. Set `forgejo_runner_action=raise_memory` and pass the previous
integer limit as `forgejo_runner_previous_memory_mib`. Run with `--check`
first, then apply and repeat. The role validates the full guest reserve,
installed bindings and old plan under the guest lock. It updates the managed
slice and refreshes the plan and all dependent receipts. No credential
lookup, service restart, enrollment or bootstrap is involved.

Verify the live slice and unchanged runner processes. On a failed reload or
verification the role attempts to restore the original files. After an
interruption keep the target idle and compare the managed slice, plan and
activation receipts with the saved originals. Restore the matching original
set and reload systemd before retrying if the files disagree. Never clear
the plan or receipts to bypass a refusal.
