# Explicit SSH access

Use a trusted controller with the [project environment](../README.md).
No credential service or particular workspace is required. The owner
manages private credentials outside Git and supplies a usable copy or
authorized session. Keep independent console access during any rotation.

Use a private checkout as `access_root`. It contains a file per public
identity under `keys/ssh/` and a separate `ssh-grants.yml` keyed by exact
Ansible inventory alias, then existing Linux login, then a list of file
stems. Give each target a unique alias. This example uses two public files,
`keys/ssh/admin.pub` and `keys/ssh/operator.pub`.

```yaml
edge.example.invalid:
  manager: [admin]
  ops: [operator]
app.example.invalid:
  manager: [admin]
```

Use one plain OpenSSH public line per file (Ed25519, RSA or NIST P-256).
An optional comment is fine. Never include private material. Only named
logins on listed hosts receive grants. Removing a name from the plan
does not remove an authorized key. Keep forced-command CI users and
root outside this play. This does not provision accounts or sudoers.

## Replace an identity on one host

1. Confirm both public fingerprints with the owner. Keep the current login
   and console open. Put the replacement public file in the private catalog
   and list it for the target account. Stop listing the old identity.
   Check the target alias and use pinned SSH. The bootstrap login needs
   noninteractive sudo to the named user. The target needs Linux, Python 3
   and OpenSSH. The helper edits the user's standard authorized_keys file
   as that user. Serialize edits with other administrators.

```sh
access_root=$(realpath ../private-inventory)
ansible-playbook -i "$INVENTORY" ansible/ssh-access.yml --limit "$HOST" \
  -e "access_root=$access_root" --check
ansible-playbook -i "$INVENTORY" ansible/ssh-access.yml --limit "$HOST" \
  -e "access_root=$access_root"
```

2. Verify a **fresh** independent login with just the replacement identity.
   Confirm the expected user and required privileges. Close no recovery
   session. For an administrative login, one direct example is

```sh
ssh -F /dev/null -S none -o IdentitiesOnly=yes -o IdentityAgent=none \
  -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$PINS" \
  -i "$NEW_IDENTITY" "$LOGIN@$ADDRESS" 'id -un && sudo -n true'
```

3. After success, switch controller configuration to the verified identity.
   Use a separate one-host invocation with an explicit retirement request.
   Set the account and the old public fingerprint in a private variables file.

```yaml
access_retire:
  account: ops
  fingerprint: "SHA256:REPLACE_WITH_FULL_OLD_FINGERPRINT"
```

```sh
ansible-playbook -i "$INVENTORY" ansible/ssh-access.yml --limit "$HOST" \
  -e "access_root=$access_root" -e "@$RETIRE_FILE"
```

   The play refuses simultaneous add and retire on that login, removal
   of a granted key, and conversion or retirement of a restricted entry.
   It cannot attest to an external login. Verify new access again and
   check that the old identity fails authentication with the same pinned
   fresh-session options. Inspect any alternate key sources if it still
   works. If needed restore the previous public key from the retained session
   or console. Revoke the old private credential through its owner only.

The local test uses isolated directories with inert public-format fixtures
and the actual playbook. It exercises selection, check mode, repeat apply,
explicit retirement and rejection paths without logging into a host.
