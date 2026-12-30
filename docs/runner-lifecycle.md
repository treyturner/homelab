# Runner lifecycle rehearsal

Run `make setup` in a reviewed checkout. Linux needs /usr/bin/gpgv.
`make test` uses synthetic connections and an offline signature fixture.
For release qualification supply `QUALIFY_RUNNER` as the absolute path to
a locally cached `runner` alongside `runner.gpg` and `sig.asc`. Run
`make rehearse` without privileges. It verifies the [pin set](candidates.toml),
stages the binary twice in a private temporary root, stages four synthetic
generations twice, exercises failure paths and checks Runner's token-file
parser against an absent Unix socket. The scratch directory is discarded.
No input inventory, token, guest, enrollment command or running daemon is needed.

## Control boundary

The offline controller in `runner_lifecycle.py` plans transitions. It cannot
apply them on the guest. The bootstrap play still ends at rootless Docker.

* `prepare` joins validated pools to explicit operator records and digest-pinned
  images. Use one HTTPS origin, owner ID, optional repository ID, runner ID,
  UUID and increasing generation per registration. Prove ownership independently.
  A label or a runner visible through a repository lookup cannot prove scope.
* `operator_file` resolves a UUID-named JSON file with a `.json` suffix.
  Require a trusted absolute controller directory (0700) on private temporary
  storage and one regular file (0600) per record. Both belong to the operator.
  The two fields are `registration` (the exact Registration object) and
  `token` (the opaque value). No symlinks, duplicate JSON keys, extra fields
  or shared links. The conservative character and length policy still needs
  qualification against the chosen server. Keep controller storage and its
  parents outside this checkout, under a single trusted writer.
* A future private Connect resolver must authenticate over verified TLS,
  read just the approved vault item and check the same identity binding.
  Keep resolver authority off the guest. Never pass secrets through inventory,
  arguments, environment, fact caches, diffs, logs, reports or backups.
  Suppress failures at the resolver boundary. Do not print tracebacks with locals.
* `stage` writes an immutable generation in the private rehearsal root. Failure
  leaves the previous generation usable. Changed bytes under an existing
  generation stop the run. A live adapter would need a root-owned versioned
  binary, root-managed user units, and an atomic directory switch under
  /etc/forgejo-runner after drain. Use root ownership with an exclusive
  per-identity group, directory 0750 and files 0640. Check group membership,
  service overrides, environment and effective unit contents independently.
  Test readability by exactly that user manager. Its UID can read its own
  credential and override its own services. Treat that UID and Docker-capable
  jobs as one trust domain. Do not trust a rootless daemon to isolate its clients.

## One observation per decision

Create a fresh `Review` from an independent approved candidate, durable
revocation ledger and any distinct incumbent. The challenge expires after
one decision. Collect fresh local process and server evidence together within
15 seconds. Keep an absolute monotonic deadline across retries (at most five
minutes). Bind the server origin, scope, IDs, UUID, revision, generation and
challenge to the evidence. An external trusted observer must check the exact
assignment and the absence of old polling. The planner has no persistent
ledger, observer or API authority. A job's own output cannot authorize rotation.

1. Hold staged generations offline. For activation verify binary, identity,
   manager, credential, effective unit, rootless API and exact per-UID socket.
   On lookup loss or drift, block the change. Never mint a replacement on retry.
2. Before planned rotation inhibit new admissions independently and drain.
   Wait through active or unknown job counts. Stop only when idle and empty.
   Confirm the local process has stopped and the server agrees. Keep admission
   held on the previous registration. Abort on timeout without killing a job.
3. After switching to the new identity, require a challenge-bound assignment
   before revoking the old one. Confirm actual rejection of the old credential,
   record its tombstone and prevent rollback. On compromise immediately revoke
   and isolate, inspect affected jobs and rebuild. Never restart suspect state.

Live service activation, pause enforcement, post-reboot polling, credential
rejection, canary searches in external logs and routing all require separate
private qualification. Never use public PR jobs for those checks.
