# Offline Forgejo qualification fixtures

`make test` exercises synthetic records and shell stubs. To inspect the
disabled job fragment, run `python tools/service_fixture.py`. It prints JSON
to stdout. Keep fixtures outside all workflow discovery paths. There is no
dispatch, real repository, valid action pin or registry connection here.

## Prove the job ran in the right place

Use a separately reviewed private controller. Verify the effective writers
and triggers on every ref, inherited runners, mirror execution policy and
the exact server build before submitting anything. A label alone does not
exclude a global runner. Stop if an unauthorized runner could take the job.
Never run public PR code on private runners. The only modeled trigger is
manual dispatch, subject to verification on the selected build.

`tools/routing_evidence.py` compares three independent inputs.

* The approved plan specifies the exact event, scope, candidate registration,
  Linux identity, boot, challenge and deadline. Hash the canonical HTTPS
  origin and build into the server field. Use independent SHA-256 bindings
  for boot and challenge. Record the reviewed workflow ref and SHA separately
  from the source SHA. Never derive expected values from the job.
* The authenticated server history must cover submission through terminal
  status, every attempt to assign this job, and effective matching runner IDs
  across all scopes, including offline registrations. Check continuous polling
  state and the candidate's actual advertised label independently. For a queued negative, wait the agreed interval and
  verify cancellation without any task. Keep the intended runner online for
  wrong-owner and unlisted-repository negatives. A polling gap fails the test.
* An independent host observer maps task and service process to registration,
  job, UID, cgroup, boot and actual checkout. Join authoritative task records
  when the job API omits runner ID. Reject a label, repository-visible runner
  or job echo as assignment proof.

Use `verify_batch` with aligned plans, histories and host records. For a
negative, pass no host assignment. Use one clock normalized by a trusted
controller and a fresh one-time challenge per job. Check source authenticity,
schema types, timing uncertainty and replay history before calling these
offline consistency checks. They do not authenticate input, prevent replay
between calls or prove completeness of the planned campaign.

`verify_denials` requires effective read-only ACLs and authorization denials
for Git, packages, releases and registry. A separate canary approval is
required. Use only valid disposable operations with a successful read under
the same live job principal and verified unchanged inventory and audit trail.
Bind each approved target digest, operation and request IDs to both the
observed requests and the audit trail. Use an opaque handle for the principal. Never store a token or
token digest. Missing objects, invalid requests, egress failure or a branch
rule alone cannot prove this. A surface that cannot be verified blocks
qualification. Stop and revoke on any unexpected write.

`verify_rotation` requires separate old, replacement and post-boot assignments,
a matched revocation, a successful replacement authentication control and
continuous evidence of no successful old polling. Prove the old credential
was actually rejected. Require independent evidence of an admission hold through revocation,
zero jobs and stopped polling before starting the replacement. Never restore a suspect registration.

## Service and Docker tests still required privately

Replace all synthetic references through independent review of a private
harness. Use immutable image digests and checkout revision, no persisted
credentials and no host-published service ports. The illustrative database
secret reference is inert. Use short-lived random database-only material,
keep it out of arguments, logs and inspection output, and never inject
registration or controller secrets. The PostgreSQL block checks write/read,
a uniqueness exception and subtransaction rollback. The Redis step uses
a short-lived marker. Shell stubs test control flow only. Private runs must
use distinct random markers and demonstrate real SQL and Redis isolation
with overlapping jobs, identical service aliases and separate networks,
across organizations and during a temporary capacity-two ordinary test.
Restore limits, inspect residue and recheck after cancellation and failure.

Inspect ordinary jobs, actions and services externally for default and
alternate sockets, TCP daemon reachability, TLS material, bind mounts,
capabilities and unsafe workflow options. Only the dedicated Docker identity
may build, run and remove a pinned test image. Show that its second job queues
and that the first can read a synthetic same-UID marker but cannot reach
another UID. Never probe real credentials. Check timeout, deliberate failure,
cold boot, builders, caches, scratch paths and network disposal independently.

## Dual-stack policy checks

`tools/network_evidence.py` enumerates synthetic controls for each actor,
namespace, family and path with `cases(plan)`. Join host and target evidence
using `verify`. Require independent reachability controls before and after
each observation. Exercise both bridge and Docker host mode. An independently
proved admission block can replace host-mode traffic evidence only for a direct
Docker API request on the same dedicated UID and engine with a working
bridge launch. A workflow or wrapper rejection cannot establish this. Missing IPv6,
family fallback, an unresponsive target or an unobserved policy decision
cannot count as denial. Use synthetic destinations representing management,
metadata, secret service and peer pools. Never target real protected services.
Confirm the exact RootlessKit network, port and namespace behavior and the
actual firewall path. Success on synthetic addresses alone cannot establish
coverage of the intended policy. No job or live network probe runs here.
