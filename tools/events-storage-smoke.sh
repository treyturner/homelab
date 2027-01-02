#!/bin/bash
# Disposable hosted VM only. Nothing under /srv or /var/lib.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
tmp=$(mktemp -d "$HOME/events-test.XXXXXXXX")
store=$tmp/data
mkdir "$store"
cleanup() {
    if mountpoint -q "$store"; then sudo umount "$store" || return 1; fi
    rm -r -- "$tmp"
}
trap cleanup EXIT
guard() {
    sudo bash ansible/roles/events/files/events-disk "$1" "$tmp/image" "$store" 134217728
}
guard init
guard init
if guard check; then exit 1; fi
sudo mount -o loop,nodev,nosuid,noexec,discard "$tmp/image" "$store"
guard check
if sudo dd if=/dev/zero of="$store/full" bs=1M count=140 2>"$tmp/error"; then exit 1; fi
grep 'No space left' "$tmp/error"
if guard check; then exit 1; fi
echo alive > "$tmp/outside"
# Flush delayed allocation in both filesystems before measuring physical blocks.
sudo sync -f "$store"
sync -f "$tmp"
before=$(stat -c %b "$tmp/image")
sudo rm "$store/full"
sudo sync -f "$store"
sudo fstrim --verbose "$store"
sync -f "$tmp"
after=$(stat -c %b "$tmp/image")
echo "Backing blocks on full store $before and after trim $after"
(( after < before ))
guard check
sudo umount "$store"
if guard check; then exit 1; fi
test "$(cat "$tmp/outside")" = alive
