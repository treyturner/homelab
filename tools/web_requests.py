"""Read bounded, unprefixed receiver JSON lines on the operator workstation."""

import argparse
import json
import math
import re
import sys
from collections import Counter, defaultdict, deque
from datetime import UTC, datetime

INVALID_RECORD = (KeyError, TypeError, ValueError, OverflowError)


def request(line):
    try:
        event = json.loads(line)
        if not isinstance(event, dict) or event.get("kind") != "request":
            return None
        site, status, ms = event["site"], event["status"], event["latency_ms"]
        stamp = datetime.fromisoformat(event["timestamp"])
        if (
            not re.fullmatch("[a-z][a-z0-9-]{0,30}", site)
            or stamp.tzinfo is None
            or type(status) is not int
            or not 100 <= status <= 599
            or type(ms) not in (float, int)
            or not 0 <= ms <= 86_400_000
        ):
            return None
        return stamp.astimezone(UTC), site, status, ms
    except INVALID_RECORD:
        return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--site")
    parser.add_argument("--errors", action="store_true", help="Only HTTP 400 and above")
    parser.add_argument("--min-ms", type=float, default=0)
    parser.add_argument("--last", type=int, default=20, help="Matching lines to display (0–200)")
    args = parser.parse_args()
    if not 0 <= args.last <= 200:
        parser.error("--last must be between 0 and 200")
    requests = deque(maxlen=10000)
    for line in sys.stdin:
        row = request(line)
        if row is None:
            continue
        _, site, status, ms = row
        if args.site and site != args.site or args.errors and status < 400 or ms < args.min_ms:
            continue
        requests.append(row)
    if not requests:
        print("No matching requests in this sample. Check receiver freshness.")
        return
    groups = defaultdict(list)
    errors = Counter()
    for _, site, status, ms in requests:
        groups[site].append(ms)
        errors[site, status // 100] += 1
    print("site count 4xx 5xx p50_ms p95_ms max_ms")
    for site, times in sorted(groups.items()):
        times.sort()
        n = len(times)
        print(
            site,
            n,
            errors[site, 4],
            errors[site, 5],
            times[(n - 1) // 2],
            times[math.ceil(0.95 * n) - 1],
            times[-1],
        )
    if args.last:
        print("time_utc site status latency_ms")
        for stamp, site, status, ms in sorted(requests)[-args.last :]:
            print(stamp.isoformat(timespec="milliseconds"), site, status, ms)


if __name__ == "__main__":
    main()
