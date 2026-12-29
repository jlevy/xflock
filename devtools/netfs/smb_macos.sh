#!/bin/bash
# Test xflock on loopback SMB 3 mounts on macOS with two independent client sessions/caches.
#
#   devtools/netfs/smb_macos.sh              # set up, test, and tear down
#   devtools/netfs/smb_macos.sh up           # or one step: up, test, down
#   XFLOCK_IMPL=mixed devtools/netfs/smb_macos.sh  # python|rust|ts|mixed (default python)
#
# Starts a private Homebrew Samba (`samba-dot-org-smbd`) instance bound to 127.0.0.1:1445
# with a disposable per-run Samba user in a private passdb, then mounts the share twice via
# macOS's native kernel SMB client (`mount_smbfs -o forcenewsession`) so each mount has its
# own SMB session and client metadata cache.
#
# Needs: macOS, uv, Homebrew `samba` (`brew install samba`), and sudo (to start smbd cleanly).
# When XFLOCK_IMPL is rust, ts, or mixed, also requires Cargo and/or pnpm + Node unless
# XFLOCK_DRIVER_PYTHON / XFLOCK_DRIVER_RUST / XFLOCK_DRIVER_TS are pre-set.
set -euo pipefail

cd "$(dirname "$0")/../.."
export UV_CONFIG_FILE="$PWD/python/uv.toml"
unset UV_EXCLUDE_NEWER

step=${1:-all}
impl=${XFLOCK_IMPL:-python}
base=/var/tmp/xflock-smb-macos
smb="$base/smb-server"
port=${XFLOCK_SMB_PORT:-1445}
drivers_ready=0

case "$impl" in
python | rust | ts | mixed) ;;
*)
    echo "error: unsupported XFLOCK_IMPL='$impl' (expected: python, rust, ts, or mixed)" >&2
    exit 2
    ;;
esac

find_samba_bin() {
    local name=$1
    local prefix=""
    if command -v brew >/dev/null 2>&1; then
        prefix=$(brew --prefix samba 2>/dev/null || brew --prefix 2>/dev/null || true)
    fi
    for candidate in \
        "${prefix:+$prefix/sbin/$name}" \
        "${prefix:+$prefix/bin/$name}" \
        "/opt/homebrew/sbin/$name" \
        "/opt/homebrew/bin/$name" \
        "/usr/local/sbin/$name" \
        "/usr/local/bin/$name"; do
        if [ -n "$candidate" ] && [ -x "$candidate" ]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    command -v "$name" 2>/dev/null || return 1
}

prepare_drivers() {
    if [ "$drivers_ready" -eq 1 ]; then
        return
    fi

    case "$impl" in
    python)
        echo "xflock macOS SMB loopback: impl=python${XFLOCK_DRIVER_PYTHON:+ (driver=$XFLOCK_DRIVER_PYTHON)}"
        ;;
    rust)
        if [ -z "${XFLOCK_DRIVER_RUST:-}" ]; then
            cargo build --manifest-path rust/Cargo.toml --locked --example xflock-conformance-driver
            local rust_target="${CARGO_TARGET_DIR:-$PWD/rust/target}"
            printf -v XFLOCK_DRIVER_RUST '%q' "$rust_target/debug/examples/xflock-conformance-driver"
            export XFLOCK_DRIVER_RUST
        fi
        echo "xflock macOS SMB loopback: impl=rust driver=$XFLOCK_DRIVER_RUST"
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
        echo "xflock macOS SMB loopback: impl=ts driver=$XFLOCK_DRIVER_TS"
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
        echo "xflock macOS SMB loopback: impl=mixed"
        echo "  XFLOCK_DRIVER_PYTHON=$XFLOCK_DRIVER_PYTHON"
        echo "  XFLOCK_DRIVER_RUST=$XFLOCK_DRIVER_RUST"
        echo "  XFLOCK_DRIVER_TS=$XFLOCK_DRIVER_TS"
        ;;
    esac

    drivers_ready=1
}

harness() {
    prepare_drivers
    if [ "$impl" = python ] && [ -n "${XFLOCK_DRIVER_PYTHON:-}" ]; then
        uv run --project python --locked python devtools/verify_network_fs.py \
            --impl "$impl" --driver-cmd "python=$XFLOCK_DRIVER_PYTHON" "$@"
    else
        uv run --project python --locked python devtools/verify_network_fs.py \
            --impl "$impl" "$@"
    fi
}

is_mounted() {
    local target=$1
    mount | grep -Fq " on $target (" || mount | grep -Fq " on /private$target ("
}

ensure_safe_dir() {
    local dir=$1
    local uid
    uid=$(id -u)
    if [ -L "$dir" ]; then
        echo "error: $dir is a symlink; refusing to use it" >&2
        exit 1
    fi
    if [ -e "$dir" ]; then
        if [ ! -d "$dir" ]; then
            echo "error: $dir exists and is not a directory" >&2
            exit 1
        fi
        if [ "$(stat -f '%u' "$dir")" != "$uid" ]; then
            echo "error: $dir is not owned by uid $uid" >&2
            exit 1
        fi
    else
        mkdir "$dir"
    fi
}

smb_up() {
    local smbd_bin smbpasswd_bin smb_user smb_pass
    smbd_bin=$(find_samba_bin samba-dot-org-smbd || find_samba_bin smbd) || {
        echo "error: Homebrew Samba (samba-dot-org-smbd) not found; run 'brew install samba'" >&2
        exit 1
    }
    smbpasswd_bin=$(find_samba_bin smbpasswd) || {
        echo "error: smbpasswd not found; run 'brew install samba'" >&2
        exit 1
    }

    for dir in "$base" "$smb" "$smb/share" "$smb/state" "$base/smba" "$base/smbb"; do
        ensure_safe_dir "$dir"
    done
    if [ -L "$smb/smb.conf" ]; then
        echo "error: $smb/smb.conf is a symlink; refusing to use it" >&2
        exit 1
    fi

    smb_user=$(id -un)
    smb_pass=$(openssl rand -hex 16)

    chmod 0700 "$smb/state"
    chmod 0777 "$smb/share"

    cat >"$smb/smb.conf" <<CONF
[global]
   workgroup = WORKGROUP
   server min protocol = SMB3
   smb ports = $port
   bind interfaces only = yes
   interfaces = 127.0.0.1/8
   passdb backend = tdbsam
   security = user
   idmap config * : backend = tdb
   idmap config * : range = 100000-999999
   private dir = $smb/state
   lock directory = $smb/state
   state directory = $smb/state
   cache directory = $smb/state
   pid directory = $smb/state
   ncalrpc dir = $smb/state/ncalrpc
   log file = $smb/log.%m
   log level = 1
   load printers = no
   printing = bsd
   printcap name = /dev/null
   disable spoolss = yes
   nt acl support = no
   store dos attributes = no
   ea support = no
   map archive = no
   map hidden = no
   map system = no
[xflocktest]
   path = $smb/share
   read only = no
   writable = yes
   browsable = yes
   valid users = $smb_user
   force user = $smb_user
   create mask = 0666
   force create mode = 0666
   directory mask = 0777
   force directory mode = 0777
CONF

    printf '%s\n%s\n' "$smb_pass" "$smb_pass" | sudo "$smbpasswd_bin" -c "$smb/smb.conf" -a -s "$smb_user" >/dev/null
    sudo "$smbd_bin" --daemon --configfile="$smb/smb.conf"

    local ready=0
    for _ in $(seq 50); do
        if nc -z 127.0.0.1 "$port" 2>/dev/null; then
            ready=1
            break
        fi
        sleep 0.2
    done
    if [ "$ready" -ne 1 ]; then
        echo "error: smbd did not listen on 127.0.0.1:$port" >&2
        exit 1
    fi

    "$smbd_bin" --version
    mount_smbfs -N -f 0777 -d 0777 -o nobrowse,nopassprompt,forcenewsession \
        "//${smb_user}:${smb_pass}@127.0.0.1:${port}/xflocktest" "$base/smba"
    mount_smbfs -N -f 0777 -d 0777 -o nobrowse,nopassprompt,forcenewsession \
        "//${smb_user}:${smb_pass}@127.0.0.1:${port}/xflocktest" "$base/smbb"

    local dev_a dev_b
    dev_a=$(stat -f '%d' "$base/smba")
    dev_b=$(stat -f '%d' "$base/smbb")
    if [ "$dev_a" = "$dev_b" ]; then
        echo "error: expected distinct mount device IDs for $base/smba and $base/smbb (both $dev_a)" >&2
        exit 1
    fi

    ls -ld "$base" "$smb/share" "$base/smba" "$base/smbb"
    mount | grep "$base/smb"
    for m in smba smbb; do
        local share_info
        share_info=$(smbutil statshares -m "$base/$m")
        printf '%s\n' "$share_info"
        if ! printf '%s\n' "$share_info" | grep -Eq 'SMB_VERSION[[:space:]]+SMB_3\.'; then
            echo "error: expected SMB 3.x dialect on $base/$m" >&2
            exit 1
        fi
    done
}

smb_inspect_clean_probe() {
    local mount_a=$1 mount_b=$2
    uv run --project python --locked python - "$mount_a" "$mount_b" <<'PY'
import sys
import uuid
from pathlib import Path
import xflock

mount_a = Path(sys.argv[1])
mount_b = Path(sys.argv[2])
lock_name = f"xflock-macos-smb-probe-{uuid.uuid4().hex[:10]}.lock"
lock_a = mount_a / lock_name
lock_b = mount_b / lock_name

handle = xflock.acquire_xflock(lock_a, timeout=10.0)
try:
    held_info = xflock.inspect_xflock(lock_b)
    assert held_info.status == "unlisted", f"expected unlisted on macOS SMB, got {held_info!r}"
    assert held_info.token is None
    assert held_info.owner is None
finally:
    handle.release()

free_info = xflock.inspect_xflock(lock_b)
assert free_info.status == "unlocked", f"expected unlocked after release, got {free_info!r}"

# Offline clean_xflock removes an idle f02 container after all contenders have stopped.
assert xflock.clean_xflock(lock_a) is True
assert not lock_a.exists()
print("macos-smb-inspect-clean: PASS")
PY
}

smb_test() {
    local run="run-${impl}-$$" procs=4 holds=40
    if [ "$impl" = mixed ]; then
        procs=6
        holds=20
    fi
    prepare_drivers
    mkdir -p "$base/smba/$run"
    harness --self-test-broken-lock "$base/smba/$run" "$base/smbb/$run"
    harness --expect-non-local --time-limit 90 --processes "$procs" --holds "$holds" \
        --sigkill-seconds 15 --server-dir "$smb/share/$run" "$base/smba/$run" "$base/smbb/$run"
    if [ "$impl" = python ]; then
        smb_inspect_clean_probe "$base/smba/$run" "$base/smbb/$run"
    fi
}

smb_down() {
    local need_force_unmount=0
    for m in smba smbb; do
        if is_mounted "$base/$m"; then
            if ! umount "$base/$m" 2>/dev/null; then
                need_force_unmount=1
            fi
        fi
    done
    local pid_file=""
    for candidate in "$smb/state/smbd.pid" "$smb/state/samba-dot-org-smbd.pid"; do
        if [ -e "$candidate" ]; then
            pid_file=$candidate
            break
        fi
    done
    if [ -n "$pid_file" ]; then
        local pid
        pid=$(sudo cat "$pid_file" 2>/dev/null || true)
        if [ -n "$pid" ]; then
            sudo kill "$pid" 2>/dev/null || true
            for _ in $(seq 50); do
                if ! sudo kill -0 "$pid" 2>/dev/null; then
                    break
                fi
                sleep 0.2
            done
            if sudo kill -0 "$pid" 2>/dev/null; then
                sudo kill -9 "$pid" 2>/dev/null || true
                for _ in $(seq 10); do
                    if ! sudo kill -0 "$pid" 2>/dev/null; then
                        break
                    fi
                    sleep 0.2
                done
            fi
        fi
        sudo rm -f "$pid_file"
    fi
    if [ "$need_force_unmount" -eq 1 ]; then
        for m in smba smbb; do
            if is_mounted "$base/$m"; then
                sudo umount -f "$base/$m" 2>/dev/null || diskutil unmount force "$base/$m" 2>/dev/null || true
            fi
        done
    fi
    sudo rm -rf "$smb/state" "$smb/smb.conf"
    if ! is_mounted "$base/smba" && ! is_mounted "$base/smbb"; then
        sudo rm -rf "$smb/share" "$base/smba" "$base/smbb"
        sudo sh -c "rm -f $smb/log.*" 2>/dev/null || true
    fi
}

diagnose() {
    echo "--- macOS SMB diagnostics"
    mount | grep -i smb || true
    smbutil statshares -a || true
    local smbstatus_bin=""
    smbstatus_bin=$(find_samba_bin smbstatus 2>/dev/null || true)
    if [ -n "$smbstatus_bin" ] && [ -f "$smb/smb.conf" ]; then
        sudo "$smbstatus_bin" -L --configfile="$smb/smb.conf" || true
        sudo "$smbstatus_bin" -S --configfile="$smb/smb.conf" || true
    fi
    ps -axo pid,ppid,stat,wchan,command | grep -E 'python|xflock|smbd|node' | grep -v grep || true
    log show --last 3m --predicate 'sender == "smbfs" OR subsystem == "com.apple.smb"' --style compact 2>/dev/null | tail -n 80 || true
    if [ -d "$smb" ]; then
        sudo sh -c "tail -n 40 $smb/log.*" 2>/dev/null || true
    fi
}

case "$step" in
up | test | down) "smb_$step" ;;
all)
    completed=0
    finish() {
        local code=$?
        if [ "$completed" -ne 1 ] && [ "$code" -eq 0 ]; then
            code=1
        fi
        if [ "$code" != 0 ]; then diagnose; fi
        smb_down
        exit "$code"
    }
    prepare_drivers
    trap finish EXIT
    smb_down
    sw_vers
    uname -a
    smb_up
    smb_test
    completed=1
    ;;
*)
    sed -n '2,/^set /p' "$0" | sed '$d; s/^# \{0,1\}//'
    exit 2
    ;;
esac
