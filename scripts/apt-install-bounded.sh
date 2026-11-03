#!/bin/sh
# Install Debian packages with every network phase bounded in wall-clock time.
#
# Usage: sh apt-install-bounded.sh PACKAGE...
#
# apt's own Acquire::http::Timeout (30 s by default) did not end a CI stall in
# which apt-get update produced no output for an hour, so each network phase
# runs under timeout(1) and is retried a bounded number of times instead.
#
# Packages are downloaded first and unpacked afterwards with --no-download.
# Only the download phases are ever killed: interrupting dpkg could leave the
# package database half configured, while the unpack phase needs no network.
#
# APT_BOUNDED_SECONDS  limit for one attempt of one phase (default 180)
# APT_BOUNDED_ATTEMPTS attempts per phase before failing (default 3)
set -eu

seconds=${APT_BOUNDED_SECONDS:-180}
attempts=${APT_BOUNDED_ATTEMPTS:-3}

bounded() {
    attempt=1
    while :; do
        status=0
        started=$(date +%s)
        timeout -k 10 "$seconds" "$@" || status=$?
        if [ "$status" -eq 0 ]; then
            return 0
        fi
        # Exit codes for a timeout differ (coreutils 124, busybox 143), so
        # the elapsed time decides whether the limit ended the attempt.
        reason="exit $status"
        if [ $(($(date +%s) - started)) -ge "$seconds" ]; then
            reason="time limit of ${seconds} s"
        fi
        if [ "$attempt" -ge "$attempts" ]; then
            echo "apt-install-bounded: '$*' failed after $attempt attempts ($reason)" >&2
            exit 1
        fi
        echo "apt-install-bounded: '$*' attempt $attempt failed ($reason); retrying" >&2
        attempt=$((attempt + 1))
    done
}

bounded apt-get update
bounded apt-get install -y --no-install-recommends --download-only "$@"
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends --no-download "$@"
rm -rf /var/lib/apt/lists/*
