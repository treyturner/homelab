#!/bin/sh
# Run once per minute as the relay operator. Keep this state beside the
# persist file. The duration is backlog age, not the timestamp of the oldest log.
set -eu
umask 077
state=${1:-/var/lib/relay}/backlog-start
now=$(date +%s)
snapshot=$(syslog-ng-ctl stats prometheus)
sample() {
    printf '%s\n' "$snapshot" | awk -v key="syslogng_disk_queue_$1{" '
        index($1,key)==1 && /id="d_cloud#0"/ {value=$2}
        END {if (value=="") exit 1; print value}'
}
count=$(sample events)
used=$(sample disk_usage_bytes)
limit=$(sample capacity_bytes)
drops=$(syslog-ng-ctl stats | awk -F';' '$2=="d_cloud#0" && $5=="dropped" {print $6}')
test -n "$drops"
if [ "$count" -gt 0 ]; then
    test -s "$state" || echo "$now" >"$state"
    age=$((now - $(cat "$state")))
else
    rm -f "$state"
    age=0
fi
echo "queued=$count occupied_pct=$((100 * used / limit)) backlog_seconds=$age dropped_since_start=$drops"
