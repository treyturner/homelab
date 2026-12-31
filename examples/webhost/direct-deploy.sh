#!/usr/bin/env bash
# Use only in a protected hosted job after the app's main/source/artifact checks.
set -euo pipefail
umask 077
[[ $APP =~ ^[a-z][a-z0-9-]{0,19}$ ]]
[[ $RELEASE_COMMIT =~ ^[0-9a-f]{40}$ && $VERIFY_RUN_ID =~ ^[1-9][0-9]*$ ]]
[[ $TRANSFER_ID =~ ^[1-9][0-9]*-[1-9][0-9]*$ ]]
[[ $DEPLOY_HOST =~ ^10(\.[0-9]{1,3}){3}$ && $PEER_IP =~ ^10(\.[0-9]{1,3}){3}$ ]]
[[ $ENDPOINT =~ ^[a-zA-Z0-9.-]+:[0-9]{1,5}$ ]]
[[ $WG_SERVER_KEY =~ ^[a-zA-Z0-9+/]{43}=$ && $WG_PRIVATE_KEY =~ ^[a-zA-Z0-9+/]{43}=$ ]]
: "${SSH_PRIVATE_KEY:?}" "${SSH_KNOWN_HOSTS:?}" "${GH_TOKEN:?}"
export -n SSH_PRIVATE_KEY WG_PRIVATE_KEY GH_TOKEN
scratch=$(mktemp -d)
created=false
cleanup() {
  if $created; then sudo ip link del webci || echo 'Check webci teardown' >&2; fi
  rm -rf -- "$scratch"
}
trap cleanup EXIT
printf '%s\n' "$SSH_PRIVATE_KEY" > "$scratch/key"
printf '%s\n' "$SSH_KNOWN_HOSTS" > "$scratch/known_hosts"
printf '%s\n' "$WG_PRIVATE_KEY" > "$scratch/wg"
sudo ip link add webci type wireguard
created=true
sudo wg set webci private-key "$scratch/wg" peer "$WG_SERVER_KEY" \
  endpoint "$ENDPOINT" allowed-ips "$DEPLOY_HOST/32"
sudo ip addr add "$PEER_IP/32" dev webci
sudo ip link set webci mtu 1380 up
sudo ip route add "$DEPLOY_HOST/32" dev webci
remote() {
  ssh -F /dev/null -T -i "$scratch/key" -o IdentitiesOnly=yes -o BatchMode=yes \
    -o StrictHostKeyChecking=yes -o GlobalKnownHostsFile=/dev/null \
    -o "UserKnownHostsFile=$scratch/known_hosts" -o ConnectTimeout=15 \
    "ci-$APP@$DEPLOY_HOST" "$1"
}
test "$(remote 'id -un')" = "ci-$APP"
test "$(remote "$APP-deploy --version")" = "$APP-deploy 3"
printf '%s' "$GH_TOKEN" | remote "$APP-deploy production $TRANSFER_ID $VERIFY_RUN_ID $RELEASE_COMMIT"
