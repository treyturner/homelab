#!/usr/bin/python
"""Check staged identities and package contract. Never mutate the target."""

from ansible.module_utils.basic import AnsibleModule


def main():
    module = AnsibleModule(
        argument_spec={
            "pools": {"type": "list", "elements": "dict", "required": True, "no_log": True},
            "machine_sha256": {"type": "str", "required": True, "no_log": True},
            "manifest": {"type": "str", "required": True},
        },
        supports_check_mode=True,
    )
    from ansible.module_utils.runner_state import inspect_host

    try:
        _, managed, _ = inspect_host(module)
    except (OSError, KeyError, TypeError, ValueError) as exc:
        module.fail_json(
            msg="Preflight rejected: "
            + (str(exc) if isinstance(exc, ValueError) else type(exc).__name__)
        )
    module.exit_json(changed=False, managed=managed)


if __name__ == "__main__":
    main()
