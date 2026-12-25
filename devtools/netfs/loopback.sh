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
#
# NFS and SMB are mounted twice with separate client caches. Both mounts are on one
# host; use multihost_lab.py for tests that need separate hosts.
#
# Needs sudo, uv, kernel NFS or CIFS support, and these packages (Ubuntu or Debian):
#   nfs: nfs-kernel-server nfs-common      smb: samba cifs-utils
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
smb=$base/smb-server
drivers_ready=0

case "$impl" in
python | rust | ts | mixed) ;;
*)
    echo "error: unsupported XFLOCK_IMPL='$impl' (expected: python, rust, ts, or mixed)" >&2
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

nfs_mount_pair() {
    local vers=$1 name=$2 m
    sudo mount -t nfs -o "vers=$vers" "127.0.0.1:$base/nfs-export" "$base/${name}a"
    sudo mount -t nfs -o "vers=$vers,nosharecache" "127.0.0.1:$base/nfs-export" "$base/${name}b"
    separate_caches "$base/${name}a" "$base/${name}b"
    # The client may silently use another version than the one requested.
    for m in a b; do findmnt -n -o OPTIONS "$base/$name$m" | grep -qw "vers=$vers"; done
}

nfs_up() {
    sudo mkdir -p "$base/nfs-export" "$base"/{nfs4a,nfs4b,nfs41a,nfs41b,nfs3a,nfs3b} /etc/exports.d
    sudo chmod 1777 "$base/nfs-export"
    echo "$base/nfs-export 127.0.0.1(rw,sync,no_subtree_check,no_root_squash,insecure)" |
        sudo tee "$exports" >/dev/null
    sudo systemctl start rpcbind rpc-statd nfs-server
    sudo exportfs -ra
    if [ -n "${DIR_DELEGATIONS:-}" ]; then
        sudo modprobe nfsv4
        echo "$DIR_DELEGATIONS" | sudo tee /sys/module/nfsv4/parameters/directory_delegations
    fi
    # Default caching (not noac). nosharecache gives the second mount its own client cache.
    nfs_mount_pair 4.2 nfs4
    nfs_mount_pair 4.1 nfs41 # What AWS EFS, Azure Files, and GCP Filestore offer.
    nfs_mount_pair 3 nfs3
    mount | grep "$base/nfs"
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
    local opts
    opts="guest,port=1445,uid=$(id -u),gid=$(id -g),file_mode=0777,dir_mode=0777,vers=3.0"
    # nosharesock gives each further mount its own connection, session, and client cache.
    # noserverino makes the client invent inode numbers.
    sudo mount -t cifs //127.0.0.1/xflocktest "$base/smba" -o "$opts"
    sudo mount -t cifs //127.0.0.1/xflocktest "$base/smbb" -o "$opts,nosharesock"
    sudo mount -t cifs //127.0.0.1/xflocktest "$base/smb_noserverino" \
        -o "$opts,noserverino,nosharesock"
    separate_caches "$base/smba" "$base/smbb"
    mount | grep "$base/smb"
}

# Print how the server stores a name with a colon, one reason for XF-NAM-02. Never fails.
smb_show_colon_name() {
    echo "SMB: the directory 'a:b', made through the mount, is on the server:"
    mkdir "$base/smba/$1/a:b" || true
    sudo find "$smb/share/$1" -mindepth 1 -printf '%f' | od -An -c || true
    rmdir "$base/smba/$1/a:b" || true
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
    smb_show_colon_name "$run"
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
