# Qualifying an ordinary Forgejo runner

[The example](../examples/forgejo-job.yml) is a disabled job fragment with
synthetic pins and no trigger. `make test` checks its boundaries, runs
ShellCheck and exercises shell branches with stand-ins for Git and psql.
A passing test says nothing about live placement, isolation or SQL.

## One private pilot, once per trust boundary

Obtain approval for one private repository, reviewed workflow and source
commits, one dedicated ordinary UID and repo-scoped registration at capacity
one. Agree who may dispatch, cancel and revoke, and when access ends.
The [bootstrap](../ansible/README.md) stops at Docker. The [lifecycle
rehearsal](runner-lifecycle.md) cannot activate a runner. Review the live
installation path separately. Repeat bootstrap before staging the runner.
It currently refuses an existing /etc/forgejo-runner. Require a reviewed
way to recognize only the approved managed state before live use. Never
bypass an inventory or ownership refusal.

1. **Before dispatch**, verify all writers, refs, triggers, effective job-token
   rights and runner inheritance on the installed Forgejo version. Exclude
   untrusted events, production secrets and any matching legacy or global
   runner. Keep mirrors disabled. Pin real checkout and image revisions.
   Use a fresh database-only secret for the service example. Publish no ports.
2. **Check routing.** Confirm registration ownership and the advertised label.
   Hold the candidate offline. Queue a harmless manual job for a bounded
   interval, cancel it and verify no assignment through cancellation.
   Run the same approved revision online. Match the exact event, attempt,
   job and task to the assigned registration in authenticated server records
   and independently to the service UID and container on the host. Check the
   actual checkout SHA. A label, poll gap or job echo cannot prove placement.
3. **Check access.** Inspect the actual job, actions and services for extra
   mounts, privileges, host networking, daemon sockets, TLS material and TCP
   access. Test permitted paths and denied access to peers and protected
   networks using reachable synthetic controls for each address family.
   Verify disabled families are blocked. Confirm no persisted checkout
   credentials. Prove read-only access with effective ACLs and a separately
   approved disposable canary. Match a same-principal read and valid denied
   write to server audit and unchanged state. An expired token or missing
   object is inconclusive. Stop and revoke on unexpected access.
4. **Check recovery.** Prove real database connectivity for the path in use.
   For a service use its alias and a job-only network. Check cleanup after
   success and cancellation. Repeat the approved install and activation with
   zero changes, including unchanged unit start times and credentials. Cold start
   without a service-user login, verify the new boot, rootless socket and
   limits, then repeat the successful job. Block intake on any ambiguity.
5. **Close the pilot.** Stop intake, drain and stop polling, revoke temporary
   access and verify rejection. Remove only pilot-owned resources and check
   for residue. Continued operation requires explicit approval.

Keep one short private note with revisions, versions, run links, actual
assignment, outcomes and gaps. Use existing server and host records.
Keep credentials, raw inspect output and private logs out of this tree.
Normal CI checks the exact head, runs the workload and cleans up. Repeat
affected controls when identity, rights, runtime, network or routing changes.

## Expand only with separate approval

* **Another tenant or shared pool** — prove wrong-owner and unlisted-repo
  denials with a working in-scope control. Exercise simultaneous same-alias
  services, distinct markers, real write/read/uniqueness rollback, a second
  service, resource limits and cleanup after failure and timeout.
* **Docker access** — require a separate trusted UID and engine. Check
  build/run/remove, queueing, same-UID exposure and peer denial. Compare
  bridge and host networking, actual namespaces, RootlessKit drivers,
  loopback and IPv4/IPv6 controls. Verify a host-mode block directly at the
  same Docker API that permits a bridge launch. A wrapper refusal is insufficient.
* **Credential or package changes** — hold admission, drain and stop old
  polling before replacement. Prove assignment before planned revocation
  and old-token rejection afterwards. Keep interrupted installation and
  [rebuild qualification](guest-recovery.md) separate from routine CI.
