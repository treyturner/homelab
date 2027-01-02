#!/usr/bin/env bash
# Disposable Linux Docker client, router and service. No host networking or mounts.
set -euo pipefail
umask 077
tmp=$(mktemp -d)
network="gateway-$RANDOM-$$"
ids=()
cleanup() {
  if (( ${#ids[@]} )); then docker rm -f "${ids[@]}" >/dev/null; fi
  docker network rm "$network" >/dev/null || true
  rm -rf -- "$tmp"
}
trap cleanup EXIT
docker network create --internal --subnet=10.60.0.0/24 "$network" >/dev/null
for n in 2 3 5 4; do
  ids+=("$(docker run -d --network "$network" --ip "10.60.0.$n" --cap-add NET_ADMIN \
    --sysctl net.ipv4.ip_forward=1 "${GATEWAY_IMAGE:?}" sleep 300)")
done
hub() { docker exec -i "${ids[0]}" "$@"; }
client() { docker exec -i "${ids[2]}" "$@"; }
# Run wg from the test container for the local staging directory.
export TEST_HUB="${ids[0]}"
cat > "$tmp/wg" <<'WRAPPER'
#!/bin/sh
exec docker exec -i "$TEST_HUB" wg "$@"
WRAPPER
chmod 700 "$tmp/wg"
export PATH="$tmp:$PATH"
for n in 2 3 4 5; do
  hub wg genkey >"$tmp/$n"
  hub wg pubkey <"$tmp/$n" >"$tmp/$n.pub"
done
awk -v dir="$tmp" '
  /vpc_interface:/ {sub("eth1", "eth0")}
  /^ +key:/ {file=dir "/" (++n+1) ".pub"; getline key < file; $0="            key: " key}
  {print}
' examples/events/gateway.yml >"$tmp/inventory.yml"
cat >>"$tmp/inventory.yml" <<'EOF'
        site:
          ip: 10.61.0.7
          ui_ports: [3000, 8080]
          services:
            - {host: 10.60.0.3, port: 22}
            - {host: 10.60.0.4, port: 80}
EOF
dir="$tmp/gateway-stage/etc/wireguard"
render() {
  ansible-playbook -i "$tmp/inventory.yml" ansible/gateway.yml -e "gateway_stage=$tmp/gateway-stage" "$@"
}
render -e gateway_identity_action=initialize
hub wg pubkey <"$dir/wg-events.key" >"$tmp/1.pub"
sed -i "s|server_public_key: null|server_public_key: $(cat "$tmp/1.pub")|" "$tmp/inventory.yml"
render
hub sh -c 'umask 077; cat >/etc/wireguard/wg-events.key' <"$dir/wg-events.key"
hub sh -c 'cat >/usr/local/sbin/events-identity && chmod 700 /usr/local/sbin/events-identity' \
  <"$tmp/gateway-stage/usr/local/sbin/events-identity"
hub nft -f - <"$dir/events.nft"
hub nft -f - <"$dir/events.nft"
hub sh -c 'umask 077; cat >/etc/wireguard/wg-events.conf; wg-quick up wg-events' <"$dir/wg-events.conf"
test "$(hub wg show wg-events public-key)" = "$(cat "$tmp/1.pub")"
docker exec -d "${ids[1]}" nc -lk 22
docker exec -d "${ids[1]}" nc -lk 80
docker exec -d "${ids[0]}" nc -lk 22
for port in 1514 3000 8080; do docker exec -d "${ids[0]}" nc -lk "$port"; done
for port in 22 80; do docker exec -d "${ids[3]}" nc -lk "$port"; done
client ip link add wg0 type wireguard
client ip link set wg0 up
# Deliberately give the test client routes beyond its authorization.
check() {
  local result=deny
  if client nc -s "$source_ip" -w 2 -z "$2" "$3"; then result=allow; fi
  echo "peer $n $2:$3 $result"
  test "$1" = "$result"
}
for n in 2 3 4 5; do
  client wg set wg0 peer "$(cat "$tmp/1.pub")" remove
  client ip address flush dev wg0
  source_ip="10.61.0.$n"
  client ip address add "$source_ip/32" dev wg0
  client wg set wg0 private-key /dev/stdin peer "$(cat "$tmp/1.pub")" \
    endpoint 10.60.0.2:51820 allowed-ips 10.61.0.1/32,10.60.0.3/32,10.60.0.4/32 <"$tmp/$n"
  client ip route replace 10.61.0.1/32 dev wg0
  client ip route replace 10.60.0.3/32 dev wg0
  client ip route replace 10.60.0.4/32 dev wg0
  case "$n" in
    2|3) check allow 10.61.0.1 22; check allow 10.60.0.3 22 ;;
    4) check allow 10.60.0.3 22; check deny 10.61.0.1 22; check deny 10.60.0.3 80 ;;
    5)
      check allow 10.61.0.1 1514
      check deny 10.60.0.3 22
      check deny 10.61.0.1 3000
      source_ip=10.61.0.7
      client ip address add "$source_ip/32" dev wg0
      check allow 10.61.0.1 3000
      check allow 10.61.0.1 8080
      check deny 10.61.0.1 22
      check deny 10.61.0.1 1514
      check allow 10.60.0.3 22
      check allow 10.60.0.4 80
      check deny 10.60.0.3 80
      check deny 10.60.0.4 22
      # A reachable VPC service cannot initiate a connection back through the hub.
      docker exec -d "${ids[2]}" nc -lk 3000
      docker exec "${ids[1]}" ip route add "$source_ip/32" via 10.60.0.2
      if docker exec "${ids[1]}" nc -w 2 -z "$source_ip" 3000; then exit 1; fi
      ;;
  esac
done
hub wg set wg-events peer "$(cat "$tmp/5.pub")" remove
check deny 10.61.0.1 3000
source_ip=10.61.0.5
check deny 10.61.0.1 1514
