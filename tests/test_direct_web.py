"""Exercise the hosted transport script with local SSH and network stand-ins."""

import subprocess
from pathlib import Path

import pytest


@pytest.mark.parametrize("deny", ["", "identity", "promotion"])
def test_direct(tmp_path, deny):
    for name, body in {
        "sudo": """
test -z "${GH_TOKEN:-}${WG_PRIVATE_KEY:-}${SSH_PRIVATE_KEY:-}"
echo "$*" >> "$TRACE"
""",
        "ssh": """
[[ "$*" == *"StrictHostKeyChecking=yes"* ]]
[[ "$*" != *"ProxyCommand"* ]]
[[ "$*" == *"ci-radio@10.77.0.1"* ]]
test -z "${GH_TOKEN:-}${WG_PRIVATE_KEY:-}${SSH_PRIVATE_KEY:-}"
case "${!#}" in
  'id -un') test "$DENY" != identity && echo ci-radio ;;
  'radio-deploy --version') echo 'radio-deploy 3' ;;
  "radio-deploy production 4-1 5 $RELEASE_COMMIT")
    test "$(cat)" = sentinel
    echo delivered >> "$TRACE"
    test "$DENY" != promotion ;;
  *) exit 68 ;;
esac
""",
    }.items():
        script = tmp_path / name
        script.write_text("#!/bin/bash\nset -eu\n" + body)
        script.chmod(0o700)
    trace = tmp_path / "trace"
    env = dict(
        PATH=f"{tmp_path}:/usr/bin:/bin",
        TRACE=str(trace),
        DENY=deny,
        TMPDIR=str(tmp_path),
        WG_SERVER_KEY="A" * 43 + "=",
        WG_PRIVATE_KEY="B" * 43 + "=",
        SSH_PRIVATE_KEY="dummy",
        VERIFY_RUN_ID="5",
        RELEASE_COMMIT="a" * 40,
        PEER_IP="10.77.0.2",
        DEPLOY_HOST="10.77.0.1",
        ENDPOINT="edge.example.invalid:51888",
        APP="radio",
        TRANSFER_ID="4-1",
        SSH_KNOWN_HOSTS="pinned",
        GH_TOKEN="sentinel",  # noqa: S106 - synthetic stdin marker
    )
    result = subprocess.run(  # noqa: S603
        [str(Path("examples/webhost/direct-deploy.sh").absolute())],
        env=env,
        capture_output=True,
        check=False,
    )
    assert (result.returncode == 0) is (not deny)
    assert b"sentinel" not in result.stdout + result.stderr
    events = trace.read_text()
    assert "allowed-ips 10.77.0.1/32" in events
    assert ("delivered" in events) is (deny != "identity")
    assert events.endswith("ip link del webci\n")
    assert not list(tmp_path.glob("tmp.*"))
