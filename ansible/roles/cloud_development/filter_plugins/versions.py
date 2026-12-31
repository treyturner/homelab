"""Use the same reviewed CE package set as the runner role."""

import tomllib


def development_packages(manifest):
    packages = tomllib.loads(manifest)["docker"]["packages"]
    return [f"{name}={package['version']}" for name, package in packages.items()]


class FilterModule:
    def filters(self):
        return {"development_packages": development_packages}
