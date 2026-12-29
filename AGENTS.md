# Working in this repository

Read README.md, CONTRIBUTING.md and SECURITY.md first. Inspect the worktree and
preserve other people's changes. Keep one reviewed outcome per change.

Use `make check` on reviewed code. Inspect workflow, lockfile and installer
changes before execution. Use isolated hosted infrastructure for untrusted code.
Keep private configuration and evidence outside the checkout, even in ignored
files. Use synthetic examples and report the exact tested revision and gaps.

The current scope is local verification and candidate metadata. A passing
fixture grants no authority to deploy, register, publish, merge or cut over.
