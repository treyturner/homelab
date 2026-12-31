#!/usr/bin/python
"""Check staged identities or bootstrap an explicitly selected guest."""

from ansible.module_utils.basic import AnsibleModule


def main():
    module = AnsibleModule(
        argument_spec={
            "operation": {
                "type": "str",
                "choices": ["inspect", "qualify", "bootstrap", "raise_memory"],
                "default": "inspect",
            },
            "binding": {"type": "dict", "no_log": True},
            "previous_memory_mib": {"type": "int"},
            "checkpoint": {
                "type": "str",
                "choices": ["none", "preconfigure", "identities", "engine"],
                "default": "none",
            },
            "pools": {"type": "list", "elements": "dict", "required": True, "no_log": True},
            "machine_sha256": {"type": "str", "required": True, "no_log": True},
            "manifest": {"type": "str", "required": True},
        },
        supports_check_mode=True,
    )
    from ansible.module_utils.runner_bootstrap import apply
    from ansible.module_utils.runner_contract import require
    from ansible.module_utils.runner_memory import raise_memory
    from ansible.module_utils.runner_packages import apparmor, transaction
    from ansible.module_utils.runner_state import inspect_host

    def run(argv):
        rc, out, _ = module.run_command(
            argv,
            expand_user_and_vars=False,
            cwd="/",
            environ_update={
                "LC_ALL": "C",
                "DEBIAN_FRONTEND": "noninteractive",
                "NEEDRESTART_MODE": "l",
            },
        )
        tool = argv[0]
        if tool == "runuser":
            tool = argv[12] if len(argv) > 12 else "user command"
        if tool == "apt-get":
            tool += " " + (
                "update"
                if "update" in argv
                else "simulate"
                if "-s" in argv
                else "stage"
                if "--download-only" in argv
                else "install"
            )
        require(rc == 0, f"{tool} failed ({rc})")
        return out

    changed = False
    applying = False
    try:
        if module.params["operation"] == "raise_memory":
            applying = not module.check_mode
            changed = raise_memory(module, run)
            managed = True
        else:
            docker, managed, installed = inspect_host(module)
        if not module.check_mode and module.params["operation"] == "qualify":
            apparmor(run)
            with transaction(run, docker, installed):
                pass
        if not module.check_mode and module.params["operation"] == "bootstrap":
            applying = True
            changed = apply(module, run)
    except (OSError, KeyError, TypeError, ValueError) as exc:
        module.fail_json(
            changed=applying,
            msg="Runner guest check failed: "
            + (str(exc) if isinstance(exc, ValueError) else type(exc).__name__),
        )
    module.exit_json(changed=changed, managed=managed or changed)


if __name__ == "__main__":
    main()
