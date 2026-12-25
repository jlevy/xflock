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
# Root writes below $base, and anybody can create it in /var/tmp. So it must be root's own.
if [ -L "$base" ] || { [ -e "$base" ] && [ "$(stat -c %u "$base")" != 0 ]; }; then
    echo "error: $base exists and does not belong to root; look at it and remove it" >&2
    exit 1
fi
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
        --server-dir "$smb/share/$run" "$base/smba/$run" "$base/smbb/$run"
    harness --expect-non-local --processes "$procs" --holds "$noserverino_holds" --sigkill-seconds 4 \
        --server-dir "$smb/share/$run-ino" "$base/smb_noserverino/$run-ino"
    if [ "$impl" = python ]; then
        uv run --project python --locked python devtools/netfs/smb_client_bugs.py --seconds "${SMB_BUG_SECONDS:-90}" \
            --server-dir "$smb/share/$run" --smb-conf "$smb/smb.conf" "$base/smba/$run" "$base/smbb/$run"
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
