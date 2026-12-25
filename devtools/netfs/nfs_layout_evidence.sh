#!/bin/bash
# One run that answers two questions about xflock on NFS. Remove this script, the job that
# runs it, and devtools/netfs/evidence/ once the questions are decided.
#
#   devtools/netfs/nfs_layout_evidence.sh
#
# 1. What does one NFS mount see after another mount changed a lock, and what do the calls
#    that decide a lock answer meanwhile? nfs_view_probe.py shows it for two NFS clients
#    (as with two hosts) and for one client with two caches (NFS_LAYOUT=one-client).
# 2. Which rules that refresh a stale view does xflock need on two clients? The lock tests
#    run from copies of the Python tree with the patches in devtools/netfs/evidence/:
#      no-timestamp-refresh  a waiter no longer sets the timestamp of <parent>/, <lock>/ or
#                            .<name>.locktmp/ to refresh its view; it still lists <parent>/
#      keep-sidecar          .<name>.locktmp/ stays once it exists
#
# A `must` line has to pass: two clients, with both patches. An `info` line is only
# reported; it shows what a rule is for, and may fail. The search on one client without
# the timestamp refresh is expected to fail, because that layout is what the rule was made
# for. The run ends with a table of all lines and exits 1 if a `must` line failed or did
# not run, or if the probe saw a deciding call answer against the server's state.
#
# Needs what `loopback.sh nfs` needs. EVIDENCE_BUDGET_S (default 480) bounds the tests:
# an `info` line that no longer fits is skipped, and a command is stopped 60 s after the
# budget at the latest. EVIDENCE_FUZZ_SECONDS (default 30) is the length of a stale-cache
# search; the one that is expected to fail gets twice that.
set -euo pipefail

cd "$(dirname "$0")/../.."
export UV_CONFIG_FILE="$PWD/python/uv.toml"
export base=/var/tmp/xflock-loopback
export run="evidence-$$"
export layout=
work=$(mktemp -d)
export work
budget=${EVIDENCE_BUDGET_S:-480}
fuzz_seconds=${EVIDENCE_FUZZ_SECONDS:-30}
rows=()
failed=0
reserve=0 # Seconds of the budget that `info` lines must leave for later lines.

# Print the table, also when the run ends early, and then unmount.
finish() {
    local code=$? out
    {
        echo "## NFS evidence ($(uname -r))"
        echo
        echo '```'
        if [ "$code" != 0 ] && [ "$failed" = 0 ]; then echo "The run ended early (exit $code)."; fi
        printf '%s\n' "${rows[@]}"
        echo '```'
        for out in "$work"/probe-*.out; do
            if [ ! -e "$out" ]; then continue; fi
            echo
            echo "### $(basename "$out" .out)"
            echo
            echo '```'
            grep -e '^--' -e ' view: ' -e ' stage made: ' -e BLOCKED -e VIOLATION -e '^DONE' -e '^FAIL' "$out" || true
            echo '```'
        done
    } | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
    devtools/netfs/loopback.sh nfs down || true
    rm -rf "$work"
    exit "$code"
}
trap finish EXIT

# The commands below run in a child shell, under `timeout`.

# py TREE ARGUMENT...: run Python with xflock from a copy of the tree, or from `today`'s.
py() {
    local tree=$1
    shift
    if [ "$tree" = today ]; then
        uv run --project python --locked python "$@"
    else
        PYTHONPATH="$work/$tree/python/src" uv run --project python --locked python "$@"
    fi
}

# dirs V NAME: set $a and $b to a new directory, seen through both mounts.
dirs() {
    a="$base/nfs$1a/$run-$layout-$2"
    b="$base/nfs$1b/$run-$layout-$2"
    mkdir -p "$a"
}

lock_tests() { # lock_tests TREE V: no two holders, and recovery after SIGKILL.
    dirs "$2" "locks-$1"
    py "$1" devtools/verify_network_fs.py --impl python --expect-non-local \
        --processes 4 --holds 20 --sigkill-seconds 6 "$a" "$b"
}

search() { # search TREE V SECONDS: no step may get stuck on a stale view.
    dirs "$2" "search-$1"
    py "$1" devtools/netfs/stale_cache_fuzz.py --seconds "$3" "$a" "$b"
}

kill_rounds() { # kill_rounds TREE V
    local _
    dirs "$2" "kill-$1"
    for _ in 1 2 3; do
        py "$1" devtools/verify_network_fs.py --impl python --expect-non-local \
            --holds 1 --sigkill-seconds 6 "$a" "$b"
    done
}

probe() { # probe V [OPTION...]: what the other mount sees. Keeps its output for the table.
    local v=$1
    shift
    dirs "$v" probe
    py today devtools/netfs/nfs_view_probe.py --server-state --truth "$base/nfs-export/$(basename "$a")" \
        "$@" "$a" "$b" | tee "$work/probe-$layout-v$v.out"
}
export -f py dirs lock_tests search kill_rounds probe

# tree NAME PATCH...: copy the Python tree and apply the patches.
tree() {
    local name=$1 patch
    shift
    mkdir -p "$work/$name/python/src"
    cp -r python/src/xflock "$work/$name/python/src/"
    for patch in "$@"; do
        patch -s -p1 -d "$work/$name" <"devtools/netfs/evidence/$patch.patch"
    done
    if [ "$(py "$name" -c 'import xflock; print(xflock.__file__)')" != \
        "$work/$name/python/src/xflock/__init__.py" ]; then
        echo "error: Python does not import xflock from the copy $name" >&2
        exit 1
    fi
}

# line must|info SECONDS LABEL COMMAND...: run the command and note the result. SECONDS is
# what it should take; it is stopped after three times that, or when its time is used up.
# A `must` line may use the whole budget, an `info` line only what $reserve leaves.
line() {
    local kind=$1 seconds=$2 label="$layout: $3" code=0 room limit
    shift 3
    room=$((budget - SECONDS))
    if [ "$kind" = info ]; then room=$((room - reserve)); fi
    limit=$((room + 60))
    if [ "$limit" -gt $((seconds * 3)) ]; then limit=$((seconds * 3)); fi
    if [ "$limit" -lt 10 ] || { [ "$kind" = info ] && [ "$room" -lt "$seconds" ]; }; then
        rows+=("NOT RUN  $kind  $label (no time left)")
        if [ "$kind" = must ]; then failed=1; fi
        return
    fi
    echo "::group::$label"
    timeout -k 10 "$limit" bash -euo pipefail -c '"$@"' _ "$@" || code=$?
    echo "::endgroup::"
    if [ "$code" = 0 ]; then
        rows+=("PASS     $kind  $label")
        return
    fi
    if [ "$code" = 124 ] || [ "$code" = 137 ]; then
        rows+=("FAIL     $kind  $label (stopped after $limit s)")
    else
        rows+=("FAIL     $kind  $label (exit $code)")
    fi
    if [ "$kind" = must ]; then failed=1; fi
    # Which client holds a delegation on which directory, to read a stall.
    sudo bash -c 'grep -H "^name:" /proc/fs/nfsd/clients/*/info
        grep -H deleg /proc/fs/nfsd/clients/*/states | tail -n 30' || true
}

mount_layout() {
    layout=$1
    NFS_LAYOUT=$layout devtools/netfs/loopback.sh nfs down
    NFS_LAYOUT=$layout devtools/netfs/loopback.sh nfs up
}

uname -r
tree no-refresh no-timestamp-refresh
tree kept-sidecar no-timestamp-refresh keep-sidecar
both="kept sidecar, no timestamp refresh"

if mount_layout two-clients; then
    line info 60 "NFSv4.2, what the other mount sees" probe 4
    line must 60 "NFSv4.2, $both: lock tests" lock_tests kept-sidecar 4
    line must 45 "NFSv4.2, $both: stale-cache search" search kept-sidecar 4 "$fuzz_seconds"
    line must 60 "NFSv4.1, $both: lock tests" lock_tests kept-sidecar 41
    line must 45 "NFSv4.1, $both: stale-cache search" search kept-sidecar 41 "$fuzz_seconds"
    line must 60 "NFSv3, $both: lock tests" lock_tests kept-sidecar 3
    line must 60 "NFSv4.2, $both: three kill rounds" kill_rounds kept-sidecar 4
    reserve=200 # For the comparison with one client below, and the change of layout.
    line info 45 "NFSv4.2, today's tree: stale-cache search" search today 4 "$fuzz_seconds"
    line info 60 "NFSv4.2, no timestamp refresh, sidecar removed as today: lock tests" \
        lock_tests no-refresh 4
    line info 45 "NFSv4.2, no timestamp refresh, sidecar removed as today: stale-cache search" \
        search no-refresh 4 "$fuzz_seconds"
    line info 30 "NFSv4.1, what the other mount sees" probe 41 --one-direction
    line info 30 "NFSv3, what the other mount sees" probe 3 --one-direction
    reserve=0
else
    rows+=("FAIL     must  two-clients: could not set up the mounts")
    failed=1
fi

if mount_layout one-client; then
    line info 60 "NFSv4.2, what the other mount sees" probe 4
    line info 75 "NFSv4.2, $both: stale-cache search (expected to fail)" \
        search kept-sidecar 4 $((fuzz_seconds * 2))
    line info 45 "NFSv4.2, today's tree: stale-cache search" search today 4 "$fuzz_seconds"
else
    rows+=("FAIL     info  one-client: could not set up the mounts")
fi

# A call that decides a lock must never answer against the server's state.
if grep -q VIOLATION "$work"/probe-*.out 2>/dev/null; then
    rows+=("FAIL     must  a deciding call answered against the server's state (VIOLATION below)")
    failed=1
fi
exit "$failed"
