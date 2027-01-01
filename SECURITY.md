# Security boundary

Treat every pull request as untrusted. Public checks run on GitHub-hosted Linux
with read-only repository contents. The isolated CodeQL job can submit
security findings. Keep credentials, private network routes,
deployment environments and self-hosted runners unavailable to this repository.
Disable Actions on mirrors, including compatibility processing of GitHub
workflows. Never execute public PR code in the lab.

A PR can change its own checks. Repository and organization settings, restricted
workflow writers and independent review enforce the boundary. The local policy
tests catch drift in the proposed workflow. They cannot enforce forge settings.

Keep inventory, secret references, service addresses, deployment logs and real
job artifacts in a separate restricted store. Use only reserved names and
synthetic inputs here. Keep credentials out of arguments, output and build
contexts. On suspected exposure, stop the affected work, revoke access and
investigate before restarting.

Use private vulnerability reporting when enabled or an established private
maintainer channel. Never paste sensitive evidence into a public issue.
