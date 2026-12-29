# Staged runner contract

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
This stage accepts one scope per identity and capacity one. Organization scope
is limited to ordinary jobs. General and Docker-capable identities require a
specific repository. Labels select execution. Access control must be verified
separately on the server.

Preflight rejects unmanaged installations, package or identity conflicts and
changes to the approved package manifest. Reconcile manually under a separate
review instead of deleting an account or changing its ranges. The manifest
digest in runner_contract.py must change with any reviewed package refresh.

To qualify the parser locally, first authenticate the signed binary using
[the package procedure](../docs/qualification.md). Set QUALIFY_RUNNER to its
absolute path and run `make test`. The isolated test checks the pinned hash,
renders each profile without any connections and expects the daemon's explicit
zero-connection exit. No registration, job or credential is involved.
