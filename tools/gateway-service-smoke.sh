#!/usr/bin/env bash
# Hosted disposable Ubuntu only. Fixed public RFC 7748 sections 5.2 and 6.1 test
# vectors, confined to isolated namespaces. No key generation.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
sudo apt-get update -qq
sudo apt-get install -y --no-install-recommends wireguard-tools nftables
umask 077
tmp=$(mktemp -d)
stage="$tmp/gateway-stage"
dir="$stage/etc/wireguard"
unit=wg-quick@wg-events.service
drop=/run/systemd/system/$unit.d
sudo test ! -e "$drop"
sudo test ! -e "/etc/systemd/system/$unit.d"
active=/etc/wireguard
for file in wg-events.conf wg-events.key wg-test-client.key wg-test-laptop.key events.nft; do
  sudo test ! -e "$active/$file"
done
sudo test ! -e /usr/local/sbin/events-identity
hub() { sudo ip netns exec wg-test-hub "$@"; }
client() { sudo ip netns exec wg-test-client "$@"; }
laptop() { sudo ip netns exec wg-test-laptop "$@"; }
cleanup() {
  if (( $? != 0 )); then
    sudo journalctl -u "$unit" -n 40 --no-pager || true
  fi
  sudo systemctl stop "$unit" || true
  sudo ip netns pids wg-test-hub | xargs -r sudo kill || true
  sudo ip netns del wg-test-laptop || true
  sudo ip netns del wg-test-client || true
  sudo ip netns del wg-test-hub || true
  sudo rm -f "$drop"/{00-test,policy}.conf
  sudo rmdir "$drop" || true
  sudo systemctl daemon-reload
  sudo rm -f /usr/local/sbin/events-identity "$active"/{wg-events.conf,wg-events.key,wg-test-client.key,wg-test-laptop.key,events.nft}
  rm -r "$tmp"
}
trap cleanup EXIT
sudo ip netns add wg-test-hub
sudo ip netns add wg-test-client
hub ip link set lo up
hub ip link add test0 type veth peer name test1 netns wg-test-client
hub ip address add 192.0.2.1/30 dev test0
client ip address add 192.0.2.2/30 dev test1
hub ip link set test0 up
client ip link set test1 up
mkdir -p "$dir" "$tmp/empty"
# Alice and Bob from https://www.rfc-editor.org/rfc/rfc7748#section-6.1
printf %s 77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a |
  perl -ne 'print pack "H*", $_' | base64 >"$dir/wg-events.restore"
printf %s 5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb |
  perl -ne 'print pack "H*", $_' | base64 >"$tmp/client"
pin=$(wg pubkey <"$dir/wg-events.restore")
peer=$(wg pubkey <"$tmp/client")
sed -e "s|server_public_key: null|server_public_key: $pin|" \
    -e "/owner:/,/key:/s|key: .*|key: $peer|" examples/events/gateway.yml >"$tmp/inventory.yml"
render() {
  .venv/bin/ansible-playbook -i "$tmp/inventory.yml" ansible/gateway.yml \
    -e "gateway_stage=$stage" "$@"
}
render -e gateway_identity_action=restore
render
sudo install -d -m 0700 "$active"
sudo install -m 0700 "$stage/usr/local/sbin/events-identity" /usr/local/sbin/events-identity
sudo install -m 0600 "$dir"/{wg-events.key,wg-events.conf,events.nft} "$active"/
sudo mkdir "$drop"
sudo tee "$drop/00-test.conf" >/dev/null <<EOF
[Service]
NetworkNamespacePath=/run/netns/wg-test-hub
ExecStartPre=/usr/bin/test /proc/self/ns/net -ef /run/netns/wg-test-hub
EOF
sudo install -m 0644 "$stage/etc/systemd/system/$unit.d/policy.conf" "$drop/policy.conf"
sudo systemctl daemon-reload
test "$(sudo systemctl show "$unit" -p CanReload --value)" = no
hub /usr/local/sbin/events-identity verify "$pin"
hub nft -c -f /etc/wireguard/events.nft
sudo systemctl start "$unit"
client ip link add client0 type wireguard
sudo install -m 0600 "$tmp/client" "$active/wg-test-client.key"
client wg set client0 private-key "$active/wg-test-client.key" peer "$pin" endpoint 192.0.2.1:51820 \
  allowed-ips 10.61.0.1/32
client ip address add 10.61.0.2/32 dev client0
client ip link set client0 up
client ip route add 10.61.0.1/32 dev client0
hub python3 -m http.server 8080 --directory "$tmp/empty" &
restart() {
  sudo systemctl restart "$unit"
  # Do not wait for a client session with the previous instance to expire.
  client wg set client0 peer "$pin" remove
  client wg set client0 peer "$pin" endpoint 192.0.2.1:51820 allowed-ips 10.61.0.1/32
}
probe() {
  test "$(hub wg show wg-events public-key)" = "$pin"
  client curl --noproxy '*' -fsS --max-time 5 --retry 2 --retry-connrefused http://10.61.0.1:8080/ >/dev/null
}
probe
render | grep 'changed=0'
probe
# A second published scalar from RFC 7748 section 5.2, never a deployable key.
printf %s a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4 |
  perl -ne 'print pack "H*", $_' | base64 >"$tmp/laptop"
second=$(wg pubkey <"$tmp/laptop")
sudo ip netns add wg-test-laptop
hub ip link add test2 type veth peer name test3 netns wg-test-laptop
hub ip address add 192.0.2.5/30 dev test2
hub ip link set test2 up
laptop ip address add 192.0.2.6/30 dev test3
laptop ip link set test3 up
laptop ip link add laptop0 type wireguard
sudo install -m 0600 "$tmp/laptop" "$active/wg-test-laptop.key"
laptop wg set laptop0 private-key "$active/wg-test-laptop.key" peer "$pin" endpoint 192.0.2.5:51820 \
  allowed-ips 10.61.0.1/32
laptop ip address add 10.61.0.6/32 dev laptop0
laptop ip link set laptop0 up
laptop ip route add 10.61.0.1/32 dev laptop0
apply_peers() {
  render
  sudo install -m 0600 "$dir"/{wg-events.conf,events.nft} "$active"/
  .venv/bin/python -c 'import json,sys,yaml
g = yaml.safe_load(open(sys.argv[1]))["gateways"]["hosts"]["hub.example.invalid"]["events_gateway"]
print(json.dumps(g))' "$tmp/inventory.yml" |
    hub python3 -I ansible/roles/events_gateway/files/peers.py | grep -x "${1:-updated}"
}
desktop_handshake() {
  hub wg show wg-events latest-handshakes | awk -v peer="$peer" '$1 == peer {print $2}'
}
before=$(desktop_handshake)
test "$before" -gt 0
sed -i 's/owner:/owner-desktop:/' "$tmp/inventory.yml"
cat >>"$tmp/inventory.yml" <<EOF
          owner-laptop:
            ip: 10.61.0.6
            key: $second
EOF
apply_peers
hub ip route add 10.61.0.9/32 dev wg-events
apply_peers unchanged
hub ip route show 10.61.0.9/32 | grep 'dev wg-events'
hub nft add rule inet events input tcp dport 1514 drop
apply_peers updated
probe &
desktop_pid=$!
laptop curl --noproxy '*' -fsS --max-time 5 http://10.61.0.1:8080/ >/dev/null
wait "$desktop_pid"
# Both clients can reach the UI, neither can send relay traffic.
hub python3 -m http.server 1514 --directory "$tmp/empty" &
hub curl --noproxy '*' -fsS --max-time 5 --retry 2 --retry-connrefused http://127.0.0.1:1514/ >/dev/null
for device in laptop client; do
  if "$device" curl --noproxy '*' -fsS --max-time 2 http://10.61.0.1:1514/ >/dev/null 2>&1; then exit 1; fi
done
sed -i '/owner-laptop:/,$d' "$tmp/inventory.yml"
apply_peers
if laptop curl --noproxy '*' -fsS --max-time 2 http://10.61.0.1:8080/ >/dev/null 2>&1; then exit 1; fi
if hub wg show wg-events peers | grep -Fx "$second"; then exit 1; fi
probe
test "$(desktop_handshake)" = "$before"
echo "Concurrent owner access passed. Laptop revoked without a desktop re-handshake."
# Reuse the revoked test laptop as a relay with a second, translated source.
# Change only the relay key before establishing the baseline session.
sed -i "/relay:/,/key:/s|key: .*|key: $second|" "$tmp/inventory.yml"
laptop wg set laptop0 peer "$pin" remove
laptop wg set laptop0 peer "$pin" endpoint 192.0.2.5:51820 allowed-ips 10.61.0.1/32
laptop ip address add 10.61.0.5/32 dev laptop0
laptop ip address add 10.61.0.7/32 dev laptop0
apply_peers
relay_get() {
  laptop curl --interface "10.61.0.$1" --noproxy '*' -fsS --max-time 3 "http://10.61.0.1:$2/" >/dev/null
}
relay_handshake() {
  hub wg show wg-events latest-handshakes | awk -v peer="$second" '$1 == peer {print $2}'
}
relay_get 5 1514
relay_before=$(relay_handshake)
test "$relay_before" -gt 0
if relay_get 7 8080 2>/dev/null; then exit 1; fi
cat >>"$tmp/inventory.yml" <<'EOF'
        site:
          ip: 10.61.0.7
          ui_ports: [8080]
          services: [{host: 10.60.0.3, port: 22}]
EOF
apply_peers
relay_get 7 8080
relay_get 5 1514
if relay_get 5 8080 2>/dev/null; then exit 1; fi
if relay_get 7 1514 2>/dev/null; then exit 1; fi
apply_peers unchanged
sed -i '/^        site:/,$d' "$tmp/inventory.yml"
apply_peers
relay_get 5 1514
if relay_get 7 8080 2>/dev/null; then exit 1; fi
test -z "$(hub ip route show 10.61.0.7/32)"
test "$(relay_handshake)" = "$relay_before"
probe
echo "Site access added and removed without resetting the relay"
# Failed candidate checks must leave the separately installed instance serving.
mv "$dir/wg-events.key" "$tmp/retained"
if render >"$tmp/missing" 2>&1; then exit 1; fi
grep -q "Expected a protected regular identity file" "$tmp/missing"
probe
cp "$tmp/client" "$dir/wg-events.key"
if render >"$tmp/mismatch" 2>&1; then exit 1; fi
grep -q "Gateway identity mismatch" "$tmp/mismatch"
probe
mv "$tmp/retained" "$dir/wg-events.key"
sed -i 's/10.61.0.2$/10.61.0.8/' "$tmp/inventory.yml"
render
sudo install -m 0600 "$dir"/{wg-events.conf,events.nft} "$active"/
restart
if client curl --noproxy '*' -fsS --max-time 2 http://10.61.0.1:8080/ >/dev/null 2>&1; then exit 1; fi
client ip address del 10.61.0.2/32 dev client0
client ip address add 10.61.0.8/32 dev client0
# Removing the last IPv4 address can flush the interface route.
client ip route replace 10.61.0.1/32 dev client0 src 10.61.0.8
client ip route get 10.61.0.1 | grep "dev client0 src 10.61.0.8"
probe
restart
probe
echo "Packaged gateway retained identity and enforced the peer change"
