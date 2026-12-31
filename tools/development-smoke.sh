#!/usr/bin/env bash
# Run only on the fresh, disposable hosted VM. It is destroyed with this job.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
umask 077
scratch=$(mktemp -d "$HOME"/development.XXXXXXXX)
cleanup() {
    if [[ -f $scratch/sshd.pid ]]; then sudo kill "$(sudo cat "$scratch/sshd.pid")" || true; fi
    rm -r -- "$scratch"
}
trap cleanup EXIT
export PATH="$PWD/.venv/bin:$PATH" ANSIBLE_NOCOLOR=1
sudo ip address add 192.0.2.78/32 dev lo
sudo install -d /run/sshd
for key in server client; do ssh-keygen -q -t ed25519 -N '' -f "$scratch/$key"; done
echo "[127.0.0.1]:22278 $(cat "$scratch/server.pub")" > "$scratch/known_hosts"
cat > "$scratch/sshd" <<EOF
ListenAddress 127.0.0.1:22278
HostKey $scratch/server
PidFile $scratch/sshd.pid
AuthorizedKeysFile $scratch/client.pub
AllowUsers $(id -un)
UsePAM yes
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
EOF
sudo /usr/sbin/sshd -f "$scratch/sshd"
export ANSIBLE_PIPELINING=true
export ANSIBLE_SSH_ARGS="-o ControlMaster=auto -o ControlPersist=60s -o ControlPath=$scratch/control -o IdentitiesOnly=yes -o UserKnownHostsFile=$scratch/known_hosts -o StrictHostKeyChecking=yes"
for name in DEVELOPMENT_ADMIN_PASSWORD DEVELOPMENT_DATABASE_PASSWORD CODER_FIRST_USER_PASSWORD; do
    value=$(openssl rand -hex 32)
    echo "::add-mask::$value"
    export "$name=$value"
done
apply() {
    ansible-playbook -i examples/development/hosts.yml ansible/development.yml \
        --private-key "$scratch/client" -u "$(id -un)" \
        -e '{"cloud_development_fixture":true,"ansible_host":"127.0.0.1","ansible_port":22278}'
}
# Hosted images may discard user journal records. Keep only the synthetic
# daemon's startup log, separate from application configuration and CLI state.
sudo install -d /etc/systemd/user/workspace.service.d
printf '%s\n' '[Service]' 'StandardOutput=append:%t/workspace-start.log' 'StandardError=inherit' \
    | sudo install -m 0644 /dev/stdin /etc/systemd/user/workspace.service.d/ci.conf
if ! apply; then
    if uid=$(id -u devengine); then
        sudo getfacl -pn /home/devengine/api{,/docker.sock} || true
        sudo docker compose -p development -f /srv/cloud-development/compose.yml exec -T coder \
            sh -c 'id; ls -ldn /workspace-api /workspace-api/docker.sock; cat /proc/self/attr/current' || true
        sudo journalctl -kb --grep='apparmor="DENIED".*(docker|rootless)' -n 3 --no-pager || true
        sudo tail -n 12 "/run/user/$uid/workspace-start.log" | cut -c1-450 || true
        sudo runuser -u devengine -- env XDG_RUNTIME_DIR="/run/user/$uid" \
            systemctl --user --no-pager status workspace.service || true
        sudo grep rootlesskit /sys/kernel/security/apparmor/profiles || true
    fi
    exit 1
fi
apply | tee "$scratch/repeat"
grep -E 'changed=0 +unreachable=0 +failed=0' "$scratch/repeat"

uid=$(id -u devengine)
test "$(systemctl show "user-$uid.slice" -p MemoryMax --value)" = 4294967296
sudo runuser -u devengine -- env XDG_RUNTIME_DIR="/run/user/$uid" systemctl --user restart workspace
sudo docker -H unix:///home/devengine/api/docker.sock info --format '{{.CgroupDriver}}' | grep -x systemd
sudo docker compose -p development -f /srv/cloud-development/compose.yml exec -T coder \
    sh -ec 'id; grep -E "^(Uid|Gid|Groups):" /proc/1/status; ls -ldn /workspace-api /workspace-api/docker.sock
            curl -fsS --unix-socket /workspace-api/docker.sock http://localhost/_ping' | tee "$scratch/ping"
grep -x OK "$scratch/ping"
sudo nft list table inet devengine | grep '169.254.0.0/16'
url=http://192.0.2.78:7080
export CODER_CONFIG_DIR="$scratch/config" CODER_FIRST_USER_TRIAL=false
export CODER_FIRST_USER_USERNAME=developer CODER_FIRST_USER_EMAIL=developer@example.invalid
curl -fsS "$url/bin/coder-linux-amd64" -o "$scratch/coder"
chmod 700 "$scratch/coder"
coder() { timeout 240 "$scratch/coder" "$@"; }
coder login "$url"
unset CODER_FIRST_USER_PASSWORD DEVELOPMENT_ADMIN_PASSWORD \
    DEVELOPMENT_DATABASE_PASSWORD
coder templates push development --directory examples/development/template \
    --variable "workspace_image=$(sudo cat /srv/cloud-development/image)" --yes
coder create demo -t development --yes
# shellcheck disable=SC2016  # expand in the remote shell
coder ssh --wait=yes demo 'set -eu
test "$(id -u)" -ne 0
test ! -e /var/run/docker.sock
test ! -e /workspace-api/docker.sock
test ! -e /dev/net/tun
codex --version
uv --version
mise --version
mkdir -p dev/source
cd dev/source
git init -q
echo "module.exports = 6 * 7" > index.js
echo "require(\"node:assert\").equal(require(\"./app\"), 42)" > test.js
printf "all:\n\tcp index.js app.js\n" > Makefile
git add .
git -c user.name=demo -c user.email=demo@example.invalid commit -qm fixture
git clone -q . ../clone
cd ../clone
make
node --test test.js
echo retained > marker'
coder stop demo --yes
coder start demo --yes
coder ssh --wait=yes demo 'cd dev/clone && grep -x retained marker && node --test test.js'
coder ssh demo 'cd dev/clone && python3 -m http.server 8787 --bind 127.0.0.1' &
server=$!
coder port-forward demo --tcp 127.0.0.1:18787:8787 &
forward=$!
curl -fsS --retry 10 --retry-all-errors --retry-delay 2 --max-time 5 http://127.0.0.1:18787/marker | grep -x retained
kill "$forward" "$server" || true
coder delete demo --yes
