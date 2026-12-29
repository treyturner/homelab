# Runtime candidates

[The manifest](candidates.toml) records a Linux amd64 qualification set.
It is a record of upstream inputs. It contains no guest configuration.
The metadata test checks consistency. It does not authenticate future downloads.

## Refresh procedure

1. Check the current support window and advisories for the server and runner.
   Verify the [Ubuntu image checksum manifest](https://releases.ubuntu.com/resolute/)
   against the Ubuntu image key, then hash the actual ISO before use.
   Follow the [Runner binary instructions](https://forgejo.org/docs/latest/admin/actions/installation/binary/).
   Check the primary fingerprint, signing subkey, detached signature and digest.
2. Follow [Docker's Ubuntu guide](https://docs.docker.com/engine/install/ubuntu/).
   Verify the Docker signing key independently. Scope it to the official HTTPS
   stable repository with Signed-By. Verify InRelease, the referenced
   stable/binary-amd64/Packages.gz digest and each package hash. Recheck the
   source and complete version including epoch. Never silently substitute
   a version when an exact pin disappears.
3. Simulate resolution with recommendations disabled and no removals. Include
   uidmap, dbus-user-session, AppArmor and slirp4netns. Test both the minimum set
   and optional Compose. Reject mixed providers, including distro Docker,
   standalone RootlessKit, containerd and runc. Preserve unmanaged state.
4. On a separately approved clean guest, observe system Docker and containerd
   during installation and upgrade. Verify the system units remain inactive
   while each user engine starts its own containerd. Check the packaged
   /usr/bin/rootlesskit AppArmor allowance and both rootless scripts in /usr/bin.
   Verify user services without login, after interruption and after cold boot.
   No compatibility links or global security exceptions are required.
5. Check actual network reachability with synthetic destinations. Since
   [Docker 29.5](https://docs.docker.com/engine/security/rootless/troubleshoot/),
   host networking may use the host namespace. Verify the job CLI and Buildx
   separately. The [docker-container driver](https://docs.docker.com/build/builders/drivers/docker-container/)
   also requires its own reviewed BuildKit image digest.

The live index changes. Record the replacement chain and review the diff.
Promote candidates only after real checkout, service, containment, recovery and
build evidence. A dependency simulation cannot establish guest compatibility.
