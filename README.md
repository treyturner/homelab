# Homelab

This repository starts with a reproducible check suite for infrastructure changes.
Its first deployment target is a single Ubuntu VM running Forgejo jobs with
rootless Docker. The current tree verifies a synthetic example and candidate
package metadata. The [runner role](ansible/README.md) can bootstrap per-user engines on a
dedicated guest without registering runners. An explicit [activation](ansible/README.md#one-ordinary-runner)
starts one preassigned identity at a time. Ordinary jobs omit the daemon socket.
Docker jobs require a separate, explicitly opted-in runner for a trusted repository
or organization, or a fully trusted instance. The [lifecycle rehearsal](docs/runner-lifecycle.md)
checks offline staging and rotation decisions.

## Trusted web hosting

The [web host playbook](docs/webhost.md) stages one release-managed application,
additional static sites and optional containerized telemetry. Use the synthetic
example for orientation. Keep real inventories, release kits and keys private.

## Cloud development

The [development playbook](docs/development.md) installs a standalone Coder host
with rootless workspaces and optional OmniRoute and Paperclip services.

## Run the checks

On Linux x86-64, install Git, GNU Make, Bash and [uv 0.13.9](https://github.com/astral-sh/uv/releases/tag/0.13.9).
From a reviewed checkout run `make check`. Allow downloads from GitHub and PyPI.
uv selects the Python patch in `.python-version`, checks the lock and creates
`.venv`. Two checksum-verified tools live under `.tools`.

| Command | Evidence |
| --- | --- |
| `make lint` | Python style, YAML, Actions with ShellCheck, Ansible lint and play syntax |
| `make test` | Workflow restrictions, stale lock, fixture and secret rejection, version metadata and a local Ansible assertion |
| `make coverage` | First-party Python line/branch report from pytest and JSON in `.cache/coverage/` |
| `make secrets` | Redacted Gitleaks check on the Git index and tracked and non-ignored working files |
| `make audit` | Known vulnerabilities in the synchronized Python environment using the live advisory service |

The coverage report is part of `make test`. It measures Python executed inside
pytest. The separate Ansible runs and subprocess-only code paths can be tested
without appearing as covered. Use the report to identify missing boundary and
recovery cases. There is no percentage threshold.

The public CodeQL workflow analyzes Python and Actions on PRs, main pushes and
a weekly schedule. Source findings are advisory. Triage the first baseline and
review new high/critical findings as they appear. Ansible/YAML, shell and
rendered infrastructure keep their existing linters and synthetic checks.
This personal repository uses portable quality checks and coverage reporting.
GitHub Code Quality is available on organization-owned repositories.

Before publication, use `make prepublish` in a complete clone with a commit to
scan HEAD history as well. An unborn or shallow checkout cannot pass this gate.

A successful check requires a zero exit status. The example host is a reserved
name with a local connection and no fact gathering. No Docker daemon, SSH key,
cloud credential or private inventory is needed.

## What remains to prove

Only a clean guest and real scoped jobs can verify boot recovery, isolation,
capacity and workload parity. See the [architecture decision](docs/decisions/0001-runner-boundary.md),
[package qualification notes](docs/qualification.md) and [review procedure](CONTRIBUTING.md).
Read the [security boundary](SECURITY.md) before running or changing workflows.

The [private gateway](docs/gateway.md) separates operator, deployment and relay access on a dedicated host.

Manage [per-host SSH grants](docs/ssh-access.md) separately from network access.
