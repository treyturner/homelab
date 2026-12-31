# 0001 · Separate verification from deployment

The first target is one Ubuntu Server VM. Scale CPU and memory vertically.
Keep provisioning separate from configuration. Start with a narrow Ansible
role once the prerequisites are verified. Avoid creating a framework for
unrelated future hosts.

Each organization needs a Linux identity, subordinate IDs, user manager,
home, runner credentials and rootless engine. Ordinary jobs get no engine
access. They can use a database service on a job network. A general pool
uses a dedicated label for opt-in. Global registration makes that label
available instance-wide, so every eligible workflow must be trusted.

Give trusted Docker builds a separate identity and engine with its own
registration. A label routes work. It cannot establish authorization.
Socket access can expose that identity's files, credentials, other containers
and host networking. One concurrent job reduces overlap but leaves persistent
state. No hostile workloads belong on this shared kernel.

Use a separate private controller for immutable reviewed revisions. Prove
aggregate resource limits from live cgroups, verify denial cases and recover
from interruption on a disposable guest. Require a non-publishing equivalent
build before any migration. Keep the previous route available until a separate
cutover decision.
