"""Temporary static-analysis witness for TT-56. No caller executes this function."""

import requests


def report_only_probe():
    return requests.get("https://probe.example.invalid", verify=False, timeout=1)  # noqa: S501
