# Guest recovery and isolation qualification

These procedures require operator authorization on a disposable guest. The
public tests use synthetic receipts, temporary files and a local socket.
They cannot prove live recovery. No test enables a package fault on the role.

## Stop on damaged package state

1. Stop automation and preserve the failed exit and private state. Keep system
   Docker, its socket and system containerd masked. Keep the guest isolated.
   Confirm target, boot, checkpoint, console access and absence of other package
   writers. Never delete a lock. The role lock only excludes another apply.
2. Inspect `dpkg --audit` and `dpkg-query -W -f='${Package}\t${Architecture}\t${db:Status-Abbrev}\t${Version}\n'`
   privately. Compare every row against the reviewed transaction including
   dependencies, maintainer scripts, diversions and pending triggers. A package
   marked `iU ` is unpacked and still needs configuration. Check that the role
   refuses the damaged database with no change to the immediate post-fault state.
3. Verify masks, journal, package origin and hashes. Check the actual prior
   policy-rc.d device, inode, UID, GID, mode and digest or explicit absence.
   A normal failed command returns through the policy guard finalizer. Process
   death can leave an owned guard and original hard link. Inspect those and
   any temporary files before further action. An unhealthy database stops
   **before** stale guard recovery. An old marker without original identity,
   lost backup, unknown ownership or any mismatch needs operator review.
   Never treat a missing backup alone as proof that no prior policy existed.
4. If the target, prior policy and exact repair set have independent approval,
   coordinate exclusive access. Restore the verified original policy if needed.
   Reconfirm masks and reapply the reviewed temporary policy guard for repair.
   Under that guard use `dpkg --configure` with only the explicitly approved
   unpacked package names in reviewed dependency order. Include trigger effects
   in the authorization. Do not configure all pending packages, force changes,
   improvise dependency repairs or run the fault hook during repair.
   Restore the original policy in a finalizer and verify it independently.
5. Require empty audit, matching versions and no transient rootful services.
   Run the normal play and an unchanged repeat. Verify unchanged unit start
   times, registrations, credentials, storage and mappings. Repeat the boot and
   isolation checks. If any step is ambiguous, keep the guest isolated and
   coordinate a clean rebuild. Never restore revoked credentials or downgrade
   an engine against unproved storage formats. Rebuild does not prove repair.

## Evidence contract

`tools/recovery_evidence.py` compares trusted private observations from one
boot. Pass an independently approved Window, ordered Samples and a Watch to
`check` with the role module utilities on the Python path. A mismatch raises
an exception. Use canonical SHA-256 digests of full package vectors, target
and original policy records. Bind the approved image, inventory, harness,
role, exact signed manifest and package transaction into the target digest.
Use a fresh challenge, monotonic timestamps and an externally enforced
one-use deadline. The controller must authenticate the sources and persist
challenge consumption. The checker cannot establish authenticity.

The controlled test must observe one aborted configure after unpack with
the approved docker-ce version, apt failure, unchanged refusal, explicit
guarded repair and two successful applies. A pre-install hook or an isolated
package database cannot supply that evidence. Require positive controls for
continuous exec, Unix socket and systemd event capture. Reject lost events,
observer gaps, unexpected packages or mask changes. Repeat observation
independently across a cold boot with early capture before activation is
possible. Keep the private evidence even on failure.

## Host probes

* Run `python3 -I -B tools/isolation_probe.py` once under each of the four
  unprivileged identities with a reviewed JSON plan on stdin. Supply a fresh
  32-character lowercase hex challenge and a pools array of key, uid and
  purpose from the validated synthetic profile. In a separately authorized
  fixture prepare exactly the synthetic markers from `locations` and `marker`.
  Never use real credentials. Check ownership and modes before and after.
  Remove only owned fixtures before the next bootstrap, which refuses an
  existing runner config directory. Require successful per-UID exits and
  `host_matrix_passes` on all four rows with independent host attribution.
  Missing files, connection failures and timeouts do not prove isolation.
* Use `tools/storage_probe.py capture` with private JSON on stdin for each
  pool's actual engine, containerd, build_cache and workspace anchor, with
  expected path and device (major:minor). Compare before, after and cleanup
  with `verify` and preapproved max_growth and max_residue byte/inode pairs.
  Authenticate each report externally and bind all samples to the same
  guest, boot, approved target set, fresh challenge and time window. Never
  compare reports across boots. Use capture --allowance BYTES INODES before
  loading the volume. Only pressure small isolated test volumes. Confirm mount namespace, quotas
  and backing devices independently. Shared free space cannot prove a hard
  per-user limit.
* These host checks leave container reachability, actual UID/GID maps, network
  policy, crash cleanup, sibling availability and CPU, memory, task and I/O
  pressure for private qualification. Inspect effective cgroups, counters
  and process trees under bounded load. Compare owned resources and free
  space after failure or cancellation. Requalify each pin refresh and clean
  rebuild before running any real job.
