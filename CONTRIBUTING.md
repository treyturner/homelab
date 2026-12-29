# Review procedure

Start from a verified main revision on a short-lived branch. Use a focused
imperative commit subject and link the issue privately when it contains
deployment details. Explain the failure being prevented, tradeoffs and tests.

1. Inspect the full diff, including workflow and dependency changes. Run
   `make check` and `git diff --check`. Check new files and staged content
   separately. The scanner checks both working files and staged bytes. Run
   `make prepublish` on the exact outgoing HEAD in a full clone before publication.
2. Use a GitHub PR for one outcome. Match its current head to the checkout and
   check logs. Record the event, run, checked SHA, results and limitations.
   A synthetic merge ref or previous green head alone is insufficient.
3. Require independent review and the hosted **verify** job. Resolve material
   findings and repeat the affected checks on changes. The owner controls merges.
   Any guest claim also needs private evidence for that revision.

For an empty repository, review the complete proposed seed locally. Confirm
the owner's licensing and publication decision, verify mirror execution is
disabled, and check hosted-runner and token settings before the first push.
Use the smallest approved bootstrap. Require a current PR base and the GitHub Actions check, then
verify a failed and corrected PR, branch parity and absence of mirror jobs.
No automatic deployment follows a push.

## Dependencies and releases

Review weekly updates in groups and address urgent security fixes sooner.
Pin actions by full commit and review the underlying release. Keep Python,
uv, archive digests and the lock synchronized. Regenerate with `uv lock`
only when intentionally updating dependencies. Review the lock diff and run
the suite in a fresh checkout. Update the candidate set using
[the qualification procedure](docs/qualification.md).

Only tag a reviewed, qualified revision with owner approval. Use signed
Semantic Versioning tags and record compatibility, migration and rollback
notes. Publication of any sanitized test summary needs a separate review.
