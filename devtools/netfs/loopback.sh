#!/bin/bash
# Test xflock on loopback NFS or SMB mounts, or on local disk formats, on this
# Linux machine.
#
#   devtools/netfs/loopback.sh nfs          # set up, test, and tear down
#   devtools/netfs/loopback.sh smb
#   devtools/netfs/loopback.sh disks        # btrfs, xfs, vfat, exfat, tmpfs, and overlayfs
#   devtools/netfs/loopback.sh nfs up       # or one step: up, test, down
#   XFLOCK_IMPL=mixed devtools/netfs/loopback.sh nfs # python|rust|ts|mixed (default python)
#   KILL_ROUNDS=50 devtools/netfs/loopback.sh nfs    # more NFSv4.2 kill rounds (default 6)
#   FUZZ_SECONDS=600 devtools/netfs/loopback.sh nfs  # longer stale-cache search (default 60)
#   SMB_BUG_SECONDS=600 devtools/netfs/loopback.sh smb  # try longer to trigger each known
#                                                       # SMB client bug (default 90)
#   DIR_DELEGATIONS=N devtools/netfs/loopback.sh nfs # turn off NFSv4 directory delegations
#                                                     (Linux 7.0; lasts until reboot)
#   NFS_LAYOUT=one-client devtools/netfs/loopback.sh nfs  # both NFS mounts from one client
#   SMB_DIR_LEASES=no devtools/netfs/loopback.sh smb # turn off SMB3 directory leases on the
#                                                    # server (Samba 4.22 and later)
#   SMB_MOUNT_OPTS=nohandlecache devtools/netfs/loopback.sh smb  # more client mount options
#   devtools/netfs/loopback.sh smb compare  # the two-mount tests with the server's default,
#                                           # without directory leases, and with nohandlecache
#   devtools/netfs/loopback.sh smb usage    # time and errors of ordinary use, for this source
#                                           # tree and for one with usage-variant.patch applied
#                                           # (USAGE_SECONDS for each of 10 runs, default 40)
#
# NFS and SMB are mounted twice with separate client caches. Both mounts are on one
# host; use multihost_lab.py for tests that need separate hosts.
#
# The second NFS mount is made from another network namespace and under another hostname,
# so the server sees two NFS clients, as it does with two hosts, and recalls what one of
# them caches when the other changes it. With NFS_LAYOUT=one-client both mounts belong to
# one client (the second with `nosharecache`), and the server recalls nothing between them.
# Users get that only by mounting one export twice on one host.
#
# Needs sudo, uv, kernel NFS or CIFS support, and these packages (Ubuntu or Debian):
#   nfs: nfs-kernel-server nfs-common iproute2     smb: samba cifs-utils
#   disks: btrfs-progs xfsprogs dosfstools exfatprogs
# When XFLOCK_IMPL is rust, ts, or mixed, also requires Cargo (rust) and/or pnpm + Node
# (ts) unless XFLOCK_DRIVER_RUST / XFLOCK_DRIVER_TS / XFLOCK_DRIVER_PYTHON are pre-set.
# `up` starts the system NFS server, or a private Samba server on port 1445. `down` removes
# only what `up` added; the NFS server is left running.
set -euo pipefail

cd "$(dirname "$0")/../.."
export UV_CONFIG_FILE="$PWD/python/uv.toml"
kind=${1:-}
step=${2:-all}
impl=${XFLOCK_IMPL:-python}
base=/var/tmp/xflock-loopback
exports=/etc/exports.d/xflock-loopback.exports
nfs_layout=${NFS_LAYOUT:-two-clients}
nfs_b=xflock-nfs-b   # The second NFS client: its network namespace, hostname, and link.
nfs_link=169.254.203 # A link-local /30 between this host (.1) and the second client (.2).
smb=$base/smb-server
drivers_ready=0

case "$impl" in
python | rust | ts | mixed) ;;
*)
    echo "error: unsupported XFLOCK_IMPL='$impl' (expected: python, rust, ts, or mixed)" >&2
    exit 2
    ;;
esac
case "$nfs_layout" in
two-clients | one-client) ;;
*)
    echo "error: unsupported NFS_LAYOUT='$nfs_layout' (expected: two-clients or one-client)" >&2
    exit 2
    ;;
esac

prepare_drivers() {
    if [ "$drivers_ready" -eq 1 ]; then
        return
    fi

    case "$impl" in
    python)
        echo "xflock netfs loopback: impl=python${XFLOCK_DRIVER_PYTHON:+ (driver=$XFLOCK_DRIVER_PYTHON)}"
        ;;
    rust)
        if [ -z "${XFLOCK_DRIVER_RUST:-}" ]; then
            cargo build --manifest-path rust/Cargo.toml --locked --example xflock-conformance-driver
            local rust_target="${CARGO_TARGET_DIR:-$PWD/rust/target}"
            printf -v XFLOCK_DRIVER_RUST '%q' "$rust_target/debug/examples/xflock-conformance-driver"
            export XFLOCK_DRIVER_RUST
        fi
        echo "xflock netfs loopback: impl=rust driver=$XFLOCK_DRIVER_RUST"
        ;;
    ts)
        if [ -z "${XFLOCK_DRIVER_TS:-}" ]; then
            pnpm --dir typescript run build
            local node_bin
            node_bin=$(command -v node)
            printf -v XFLOCK_DRIVER_TS '%q %q --module %q' \
                "$node_bin" \
                "$PWD/typescript/tests/conformance_driver.mjs" \
                "$PWD/typescript/dist/index.mjs"
            export XFLOCK_DRIVER_TS
        fi
        echo "xflock netfs loopback: impl=ts driver=$XFLOCK_DRIVER_TS"
        ;;
    mixed)
        if [ -z "${XFLOCK_DRIVER_PYTHON:-}" ]; then
            local py_bin
            py_bin=$(uv run --project python --locked python -c 'import os, sys; print(os.path.abspath(sys.executable))')
            printf -v XFLOCK_DRIVER_PYTHON '%q -I %q' \
                "$py_bin" \
                "$PWD/python/tests/conformance_driver.py"
            export XFLOCK_DRIVER_PYTHON
        fi
        if [ -z "${XFLOCK_DRIVER_RUST:-}" ]; then
            cargo build --manifest-path rust/Cargo.toml --locked --example xflock-conformance-driver
            local rust_target="${CARGO_TARGET_DIR:-$PWD/rust/target}"
            printf -v XFLOCK_DRIVER_RUST '%q' "$rust_target/debug/examples/xflock-conformance-driver"
            export XFLOCK_DRIVER_RUST
        fi
        if [ -z "${XFLOCK_DRIVER_TS:-}" ]; then
            pnpm --dir typescript run build
            local node_bin
            node_bin=$(command -v node)
            printf -v XFLOCK_DRIVER_TS '%q %q --module %q' \
                "$node_bin" \
                "$PWD/typescript/tests/conformance_driver.mjs" \
                "$PWD/typescript/dist/index.mjs"
            export XFLOCK_DRIVER_TS
        fi
        echo "xflock netfs loopback: impl=mixed"
        echo "  XFLOCK_DRIVER_PYTHON=$XFLOCK_DRIVER_PYTHON"
        echo "  XFLOCK_DRIVER_RUST=$XFLOCK_DRIVER_RUST"
        echo "  XFLOCK_DRIVER_TS=$XFLOCK_DRIVER_TS"
        ;;
    esac

    drivers_ready=1
}

harness() {
    prepare_drivers
    local extra=()
    if [ "$impl" = python ] && [ -n "${XFLOCK_DRIVER_PYTHON:-}" ]; then
        extra=(--driver-cmd "python=$XFLOCK_DRIVER_PYTHON")
    fi
    uv run --project python --locked python devtools/verify_network_fs.py --impl "$impl" "${extra[@]}" "$@"
}
separate_caches() { test "$(stat -c %d "$1")" != "$(stat -c %d "$2")"; }

# Run a command as the second NFS client: in its network namespace, and under its hostname,
# which is the name that an NFSv4 client gives the server. A mount made this way is still
# visible to every process here.
as_nfs_b() {
    sudo unshare --uts -- sh -c \
        'hostname "$1" && shift && exec nsenter --net="/run/netns/$0" -- "$@"' "$nfs_b" "$nfs_b" "$@"
}

nfs_clients() { sudo sh -c 'cat /proc/fs/nfsd/clients/*/info'; }

nfs_mount_pair() {
    local vers=$1 name=$2 m opts
    sudo mount -t nfs -o "vers=$vers" "127.0.0.1:$base/nfs-export" "$base/${name}a"
    if [ "$nfs_layout" = one-client ]; then
        sudo mount -t nfs -o "vers=$vers,nosharecache" "127.0.0.1:$base/nfs-export" "$base/${name}b"
    else
        opts="vers=$vers"
        # NFSv3 file locks need rpc.statd, which does not run in the namespace. xflock takes none.
        if [ "$vers" = 3 ]; then opts+=",nolock"; fi
        as_nfs_b mount -t nfs -o "$opts" "$nfs_link.1:$base/nfs-export" "$base/${name}b"
    fi
    separate_caches "$base/${name}a" "$base/${name}b"
    # The client may silently use another version than the one requested.
    for m in a b; do findmnt -n -o OPTIONS "$base/$name$m" | grep -qw "vers=$vers"; done
}

nfs_up() {
    local options="rw,sync,no_subtree_check,no_root_squash,insecure"
    sudo mkdir -p "$base/nfs-export" "$base"/{nfs4a,nfs4b,nfs41a,nfs41b,nfs3a,nfs3b} /etc/exports.d
    sudo chmod 1777 "$base/nfs-export"
    echo "$base/nfs-export 127.0.0.1($options) $nfs_link.2($options)" |
        sudo tee "$exports" >/dev/null
    sudo systemctl start rpcbind rpc-statd nfs-server
    sudo exportfs -ra
    if [ "$nfs_layout" = two-clients ]; then
        sudo ip netns add "$nfs_b"
        sudo ip link add xflock-nfs-a type veth peer name "$nfs_b" netns "$nfs_b"
        sudo ip addr add "$nfs_link.1/30" dev xflock-nfs-a
        sudo ip link set xflock-nfs-a up
        sudo ip -n "$nfs_b" addr add "$nfs_link.2/30" dev "$nfs_b"
        sudo ip -n "$nfs_b" link set "$nfs_b" up
        sudo ip -n "$nfs_b" link set lo up
        # A firewall on this host would otherwise show up as a mount that hangs.
        if ! as_nfs_b timeout 5 bash -c "exec 3<>/dev/tcp/$nfs_link.1/2049"; then
            echo "error: the second NFS client cannot reach the server at $nfs_link.1:2049" >&2
            exit 1
        fi
    fi
    if [ -n "${DIR_DELEGATIONS:-}" ]; then
        sudo modprobe nfsv4
        echo "$DIR_DELEGATIONS" | sudo tee /sys/module/nfsv4/parameters/directory_delegations
    fi
    # Default caching (not noac).
    nfs_mount_pair 4.2 nfs4
    nfs_mount_pair 4.1 nfs41 # What AWS EFS, Azure Files, and GCP Filestore offer.
    nfs_mount_pair 3 nfs3
    mount | grep "$base/nfs"
    # The NFSv4 clients that the server knows: two for each version, or one with one-client.
    # Only root can list them, so the glob is expanded under sudo.
    nfs_clients | grep -e '^address:' -e '^name:' -e '^minor version:'
    if [ "$nfs_layout" = two-clients ] &&
        [ "$(nfs_clients | grep -c "^name: .*[ /]$nfs_b\"\$")" -lt 2 ]; then
        echo "error: the server does not know the b mounts as a second NFS client" >&2
        exit 1
    fi
}

nfs_test() {
    local run="run-${impl}-$$" procs=4 holds=40
    if [ "$impl" = mixed ]; then
        # 6 mixed workers across 2 mounts puts all 3 languages (Python, Rust, TS) on both caches.
        procs=6
        holds=20
    fi
    prepare_drivers
    harness --self-test-broken-lock "$base/nfs4a/$run" "$base/nfs4b/$run"
    for v in 4 41 3; do
        mkdir -p "$base/nfs${v}a/$run-v$v"
        harness --expect-non-local --processes "$procs" --holds "$holds" --sigkill-seconds 6 \
            "$base/nfs${v}a/$run-v$v" "$base/nfs${v}b/$run-v$v"
    done
    if [ "$impl" = python ]; then
        for v in 4 41 3; do
            uv run --project python --locked python devtools/netfs/stale_cache_fuzz.py \
                --seconds "${FUZZ_SECONDS:-60}" "$base/nfs${v}a/$run-v$v" "$base/nfs${v}b/$run-v$v"
        done
    fi
    # Races with NFSv4 directory delegations are rare, so repeat the kill test.
    for _ in $(seq "${KILL_ROUNDS:-6}"); do
        harness --expect-non-local --holds 1 --sigkill-seconds 6 \
            "$base/nfs4a/$run-v4" "$base/nfs4b/$run-v4"
    done
    if [ "$impl" = python ]; then
        uv run --project python --locked pytest python/tests/test_xflock.py --basetemp="$base/nfs4a/$run-pytest" \
            -k "not real_namespace and not different_boot_id and not earlier_boot" -rs
    fi
}

smb_up() {
    sudo mkdir -p "$smb"/{share,state} "$base"/{smba,smbb,smb_noserverino}
    sudo chmod 1777 "$smb/share"
    sudo tee "$smb/smb.conf" >/dev/null <<CONF
[global]
   map to guest = Bad User
   server min protocol = SMB2
   smb ports = 1445
   bind interfaces only = yes
   interfaces = lo
   private dir = $smb/state
   lock directory = $smb/state
   state directory = $smb/state
   cache directory = $smb/state
   pid directory = $smb/state
   log file = $smb/log.%m
   log level = 1
${SMB_DIR_LEASES:+   smb3 directory leases = $SMB_DIR_LEASES}
[xflocktest]
   path = $smb/share
   writable = yes
   guest ok = yes
   create mask = 0666
   directory mask = 0777
CONF
    sudo smbd --daemon --configfile="$smb/smb.conf"
    for _ in $(seq 50); do
        if (exec 3<>/dev/tcp/127.0.0.1/1445) 2>/dev/null; then break; fi
        sleep 0.2
    done
    # From Samba 4.22 on the default is `auto`: on, unless the server is clustered. The Linux
    # client then keeps each directory that it lists open, with a lease on the handle.
    sudo smbd --version
    echo "smb3 directory leases = $(testparm -s --parameter-name='smb3 directory leases' "$smb/smb.conf" 2>/dev/null ||
        echo 'unknown to this server')"
    local opts
    opts="guest,port=1445,uid=$(id -u),gid=$(id -g),file_mode=0777,dir_mode=0777,vers=3.0"
    opts+=${SMB_MOUNT_OPTS:+,$SMB_MOUNT_OPTS}
    # nosharesock gives each further mount its own connection, session, and client cache.
    # noserverino makes the client invent inode numbers.
    sudo mount -t cifs //127.0.0.1/xflocktest "$base/smba" -o "$opts"
    sudo mount -t cifs //127.0.0.1/xflocktest "$base/smbb" -o "$opts,nosharesock"
    sudo mount -t cifs //127.0.0.1/xflocktest "$base/smb_noserverino" \
        -o "$opts,noserverino,nosharesock"
    separate_caches "$base/smba" "$base/smbb"
    mount | grep "$base/smb"
}

smb_test() {
    local run="run-${impl}-$$" procs=4 holds=40 noserverino_holds=25
    if [ "$impl" = mixed ]; then
        procs=6
        holds=20
        noserverino_holds=15
    fi
    prepare_drivers
    mkdir -p "$base/smba/$run" "$base/smb_noserverino/$run-ino"
    harness --self-test-broken-lock "$base/smba/$run" "$base/smbb/$run"
    harness --expect-non-local --processes "$procs" --holds "$holds" --sigkill-seconds 6 \
        "$base/smba/$run" "$base/smbb/$run"
    harness --expect-non-local --processes "$procs" --holds "$noserverino_holds" --sigkill-seconds 4 \
        "$base/smb_noserverino/$run-ino"
    if [ "$impl" = python ]; then
        uv run --project python --locked python devtools/netfs/smb_client_bugs.py --seconds "${SMB_BUG_SECONDS:-90}" \
            --server-dir "$smb/share/$run" --smb-conf "$smb/smb.conf" "$base/smba/$run" "$base/smbb/$run"
    fi
}

tracefs=/sys/kernel/tracing

# Record what the SMB client sees from here on: commands that fail, with the server's
# status; answers that take a second or more; and lease breaks, also those that it cannot
# match to anything it has open.
smb_client_trace_start() {
    sudo sh -c "
        cd $tracefs &&
        echo 8192 >buffer_size_kb &&
        for e in smb3_cmd_err smb3_slow_rsp smb3_lease_break_enter smb3_lease_not_found; do
            echo 1 >events/cifs/\$e/enable || true
        done &&
        echo >trace &&
        echo 0 >/proc/fs/cifs/Stats" || echo "  (no SMB client tracing on this machine)"
}

# SMB2 commands: 5 create (open, stat, mkdir), 6 close, 14 list, 16 query, 17 set info
# (rename, delete, set times), 18 lease break.
smb_client_trace_report() {
    local hz
    hz=$(sudo awk '/units are jiffies/ { gsub(/\(/, ""); print $(NF - 2); exit }' /proc/fs/cifs/Stats 2>/dev/null) || true
    sudo cat "$tracefs/trace" 2>/dev/null | awk -v hz="${hz:-0}" '
        function field(name,    i) {
            for (i = 1; i <= NF; i++) if (index($i, name "=") == 1) return substr($i, length(name) + 2)
            return ""
        }
        / smb3_cmd_err: / {
            cmd = field("cmd"); mid = field("mid") + 0
            key = "cmd=" cmd " status=" field("status") " rc=" field("rc")
            # The commands after a failed open in one compound request only repeat its status.
            if (cmd == 5) chain[$1] = mid
            else if ($1 in chain && mid == chain[$1] + 1) { chain[$1] = mid; key = key " after a failed open" }
            else delete chain[$1]
            failed[key]++
        }
        / smb3_slow_rsp: / {
            took = hz ? sprintf("%.1f s", (field("when_rcv") - field("when_sent")) / hz) : "?"
            pid = field("pid"); sub(/,/, "", pid)
            printf "  slow answer: cmd=%s pid=%s %s\n", field("cmd"), pid, took
        }
        / smb3_lease_break_enter: / { breaks++ }
        / smb3_lease_not_found: / { unmatched++ }
        END {
            if (!NR) exit
            printf "  lease breaks: %d, of which the client could not match %d\n", breaks, unmatched
            fflush()
            for (key in failed) printf "  failed %6d  %s\n", failed[key], key | "sort"
            close("sort")
        }' || true
    # The directories that the client still holds open with a lease, for each mount.
    sudo sed -n '/^#/d; /./s/^/  cached: /p' /proc/fs/cifs/open_dirs 2>/dev/null | head -n 30 || true
}

# One test of `smb compare`. A failure does not end the comparison.
smb_compare_run() {
    local label=$1 began code=0 out result
    shift
    smb_client_trace_start
    began=$(date +%s%N)
    out=$("$@" 2>&1) || code=$?
    printf '%s\n' "$out"
    result=$(grep -E '^sigkill-stress:' <<<"$out" || grep -E '^overlap-oracle:' <<<"$out" || echo 'no result')
    result=$(sed -E 's/ overlaps=0//; s/ recovery_ms=[0-9.]+//; s/(error=.{0,100}).*/\1/' <<<"$result")
    printf '%-22s %3ss exit=%s  %s\n' "$label" "$((($(date +%s%N) - began) / 1000000000))" "$code" "$result" |
        sudo tee -a "$base/compare.txt"
    smb_client_trace_report
}

# Compare the two-mount tests under three settings: the defaults of this server and client,
# no directory leases on the server, and no cached directory handles on the client.
smb_compare() {
    local arm round run
    prepare_drivers
    sudo rm -f "$base/compare.txt"
    for arm in default leases-off nohandlecache; do
        smb_down
        sudo rm -f "$smb"/log.*
        case $arm in
        default) SMB_DIR_LEASES='' SMB_MOUNT_OPTS='' ;;
        leases-off) SMB_DIR_LEASES=no SMB_MOUNT_OPTS='' ;;
        nohandlecache) SMB_DIR_LEASES='' SMB_MOUNT_OPTS=nohandlecache ;;
        esac
        echo "=== $arm"
        smb_up
        run="compare-$arm-$$"
        mkdir -p "$base/smba/$run"
        smb_compare_run "$arm oracle" harness --expect-non-local --sigkill-seconds 0 \
            "$base/smba/$run" "$base/smbb/$run"
        for round in $(seq "${KILL_ROUNDS:-6}"); do
            smb_compare_run "$arm kill-$round" harness --expect-non-local --holds 1 --sigkill-seconds 6 \
                "$base/smba/$run" "$base/smbb/$run"
        done
        # At log level 1 the server says which file or directory a client kept a lease on.
        echo "--- $arm: lease breaks that the server gave up waiting for"
        sudo sh -c "cat $smb/log.* 2>/dev/null" | grep -E 'timed out|IO_TIMEOUT' | sort | uniq -c | sort -rn |
            head -n 20 || true
    done
    echo "=== summary (kernel $(uname -r), $(sudo smbd --version), dir_cache_timeout=$(cat /sys/module/cifs/parameters/dir_cache_timeout 2>/dev/null)s)"
    cat "$base/compare.txt"
}

# One workload of `smb usage` for one source tree, with a server and mounts of its own.
smb_usage_run() {
    local workload=$1 label=$2 src=$3 run="usage-$1-$2-$$" out code=0
    smb_down
    sudo rm -f "$smb"/log.*
    smb_up >/dev/null
    mkdir -p "$base/smba/$run"
    smb_client_trace_start
    out=$(uv run --project python --locked python devtools/netfs/usage_profile.py --workload "$workload" \
        --label "$label" --src "$src" --seconds "${USAGE_SECONDS:-40}" "$base/smba/$run" "$base/smbb/$run" 2>&1) || code=$?
    printf '%s\n' "$out"
    { grep -E '^usage: label=' <<<"$out" || echo "usage: label=$label workload=$workload no result"; } |
        sed "s/\$/ exit=$code/" | sudo tee -a "$base/usage.txt" >/dev/null
    smb_client_trace_report
    sudo sh -c "cat $smb/log.* 2>/dev/null" | grep -E 'timed out|IO_TIMEOUT' | sort | uniq -c | sed 's/^/  server: /' || true
}

# Measure ordinary use with the settings that the environment gives (the defaults of the server
# and of the client if it gives none): each workload for this source tree, and for a copy of it
# with usage-variant.patch applied.
smb_usage() {
    local workload variant
    variant=$(mktemp -d)
    cp -r python/src/xflock "$variant/"
    git -C "$variant" apply -p3 "$PWD/devtools/netfs/usage-variant.patch"
    sudo rm -f "$base/usage.txt"
    for workload in a b c d e; do
        echo "=== workload $workload"
        smb_usage_run "$workload" head "$PWD/python/src"
        smb_usage_run "$workload" variant "$variant"
    done
    rm -rf "$variant"
    echo "=== summary (kernel $(uname -r), $(sudo smbd --version), smb3 directory leases = $(testparm -s \
        --parameter-name='smb3 directory leases' "$smb/smb.conf" 2>/dev/null), mount options: ${SMB_MOUNT_OPTS:-none added})"
    echo "times in ms: median/99th percentile/worst"
    sed -E 's/^usage: //; s/ (processes|mounts|seconds|killed_holding|crashed|stop_s)=[^ ]+//g' "$base/usage.txt"
    if grep -qvE ' overlaps=0 .* exit=0$' "$base/usage.txt"; then
        echo "error: a run had overlapping holds, a crashed worker, or no result" >&2
        return 1
    fi
}

disk_formats="btrfs xfs vfat exfat"

disks_up() {
    local t opts
    for t in $disk_formats; do
        sudo mkdir -p "$base/disk-$t"
        sudo rm -f "$base/$t.img"
        sudo truncate -s 512M "$base/$t.img"
        sudo "mkfs.$t" "$base/$t.img" >/dev/null
        opts=loop
        case $t in *fat) opts="loop,uid=$(id -u),gid=$(id -g)" ;; esac
        sudo mount -o "$opts" "$base/$t.img" "$base/disk-$t"
    done
    sudo mkdir -p "$base"/{disk-tmpfs,disk-overlay,overlay-store}
    sudo mount -t tmpfs tmpfs "$base/disk-tmpfs"
    # Overlay layers cannot be on every disk format, so keep them on a second tmpfs.
    sudo mount -t tmpfs tmpfs "$base/overlay-store"
    sudo mkdir "$base"/overlay-store/{lower,upper,work}
    sudo mount -t overlay overlay "$base/disk-overlay" \
        -o "lowerdir=$base/overlay-store/lower,upperdir=$base/overlay-store/upper,workdir=$base/overlay-store/work"
    sudo chmod 1777 "$base"/disk-{btrfs,xfs,tmpfs,overlay}
}

disks_test() {
    local t run="run-${impl}-$$" procs=4 holds=40
    if [ "$impl" = mixed ]; then
        procs=6
        holds=20
    fi
    prepare_drivers
    for t in $disk_formats tmpfs overlay; do
        harness --processes "$procs" --holds "$holds" --sigkill-seconds 6 "$base/disk-$t/$run"
    done
    if [ "$impl" = python ]; then
        # FAT has no symlinks, modes, or FIFOs, which much of the test suite needs.
        for t in btrfs xfs tmpfs overlay; do
            uv run --project python --locked pytest python/tests/test_xflock.py -q --basetemp="$base/disk-$t/$run-pytest"
        done
    fi
}

disks_down() {
    local t
    unmount disk-{btrfs,xfs,vfat,exfat,tmpfs,overlay} overlay-store
    for t in $disk_formats; do sudo rm -f "$base/$t.img"; done
}

unmount() {
    local m
    for m in "$@"; do
        if mountpoint -q "$base/$m"; then sudo umount "$base/$m"; fi
    done
}

nfs_down() {
    unmount nfs4a nfs4b nfs41a nfs41b nfs3a nfs3b
    # Only now, because the unmounts still talk to the server. This removes the link too.
    if [ -e "/run/netns/$nfs_b" ]; then sudo ip netns del "$nfs_b"; fi
    if [ -e "$exports" ]; then
        sudo rm "$exports"
        sudo exportfs -ra
    fi
}

smb_down() {
    unmount smba smbb smb_noserverino
    if [ ! -e "$smb/state/smbd.pid" ]; then return; fi
    local pid
    pid=$(sudo cat "$smb/state/smbd.pid")
    sudo kill "$pid" 2>/dev/null || true
    # Wait for it to exit, or the next `up` may mount from a server that is shutting down.
    for _ in $(seq 50); do
        if ! sudo kill -0 "$pid" 2>/dev/null; then break; fi
        sleep 0.2
    done
    sudo rm -f "$smb/state/smbd.pid"
}

diagnose() {
    echo "--- kernel messages"
    sudo dmesg | grep -iE 'nfs|rpc|lockd|cifs|smb' | tail -n 40 || true
    if [ "$kind" = smb ]; then sudo sh -c "tail -n 40 $smb/log.*" || true; fi
    if [ "$kind" = nfs ]; then
        sudo bash -c 'head -n 40 /proc/fs/nfsd/clients/*/{info,states}' || true
        nfsstat -c || true
    fi
}

case "$kind:$step" in
nfs:up | nfs:test | nfs:down | smb:up | smb:test | smb:down | disks:up | disks:test | disks:down) "${kind}_$step" ;;
smb:compare | smb:usage)
    trap smb_down EXIT
    uname -r
    "smb_$step"
    ;;
nfs:all | smb:all | disks:all)
    finish() {
        local code=$?
        if [ "$code" != 0 ]; then diagnose; fi
        "${kind}_down"
        exit "$code"
    }
    prepare_drivers
    trap finish EXIT
    "${kind}_down"
    uname -r
    "${kind}_up"
    "${kind}_test"
    ;;
*)
    sed -n '2,/^set /p' "$0" | sed '$d; s/^# \{0,1\}//'
    exit 2
    ;;
esac
