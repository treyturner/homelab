#!/usr/bin/python
"""Read-only handshake, then explicit activation on the same pinned guest."""

from ansible.module_utils.basic import AnsibleModule


def main():
    from ansible.module_utils.runner_activation import activate
    from ansible.module_utils.runner_contract import require

    module = AnsibleModule(
        argument_spec={
            "pools": {"type": "list", "elements": "dict", "required": True},
            "machine_sha256": {"type": "str", "required": True},
            "manifest": {"type": "str", "required": True},
            "binding": {"type": "dict", "required": True},
            "payload": {"type": "path"},
            "token": {"type": "str", "no_log": True},
        },
        no_log=True,
    )

    def run(argv):
        rc, out, _ = module.run_command(
            argv, expand_user_and_vars=False, cwd="/", environ_update={"LC_ALL": "C"}
        )
        require(rc == 0, "guest verification failed")
        return out

    try:
        changed = activate(module, run)
    except Exception:
        module.fail_json(changed=module.params["payload"] is not None, msg="activation refused")
    module.exit_json(ready=True, changed=changed)


if __name__ == "__main__":
    main()
