# Network Filesystem QA Runbook

How to test `xflock` on NFS, SMB, local disk formats, and real network drives.

Every test here is a command you can run yourself.
CI only calls the same commands, so nothing depends on it.
For what the lock guarantees, see the [lock reference](xflock-reference.md) and
[wire specification](xflock-spec.md).

## Choose a Test

| Command | What it covers | Needs |
| --- | --- | --- |
| `devtools/verify_network_fs.py DIR` | One host, any mounted directory (`--impl python\|rust\|ts\|mixed`) | Python and the mounted drive (plus explicit driver paths for `rust`, `ts`, or `mixed`) |
| `devtools/netfs/loopback.sh nfs` or `smb` | Real kernel NFS or SMB, one host, separate client caches (`XFLOCK_IMPL=python\|rust\|ts\|mixed` for overlap, `SIGKILL`, and invariants; stale-cache and SMB client-bug probes run Python) | Linux with sudo and NFS or CIFS support |
| `devtools/netfs/smb_macos.sh` | Real kernel SMB 3 on macOS with two independent client sessions (`mount_smbfs -o forcenewsession`; `XFLOCK_IMPL=python\|rust\|ts\|mixed`) | macOS with Homebrew `samba` and sudo |
| `devtools/netfs/smb_windows.ps1` | Real SMB 3 loopback UNC share on Windows (`New-SmbShare` + `\\127.0.0.1` / `\\localhost`, overlap oracle, invariants, abrupt `TerminateProcess` crash recovery; `XFLOCK_IMPL=python\|rust\|ts\|mixed`) | Windows with Administrator privileges |
| `devtools/netfs/loopback.sh disks` | btrfs, xfs, vfat, exfat, tmpfs, and overlayfs on this machine (`XFLOCK_IMPL=python\|rust\|ts\|mixed`) | Linux with sudo |
| `devtools/netfs/stale_cache_fuzz.py A B` | Python-specific stale-cache fuzzer (one process at a time on two mounts with crash-point hooks); part of `loopback.sh nfs` | Two mounts with separate caches |
| `devtools/netfs/multihost_lab.py run all` | Separate machines (Python implementation and independent TCP witness): remote holders, crashes, reboots, clones, server restarts, partitions | Linux with root and QEMU |
| `devtools/netfs/lock_witness.py` | Your own machines sharing a real network drive (`--impl python\|rust\|ts\|mixed`) | Two or more hosts and the drive |

A single host cannot show how one machine treats another machine’s lock, so run a
multi-host test before a release and for any change to liveness or reclaim rules.
In CI (`.github/workflows/verify-network-fs.yml`), loopback NFS, SMB, and disk-format
jobs run simultaneous 3-language `XFLOCK_IMPL=mixed` coverage (Python, Rust, and
TypeScript), while `stale_cache_fuzz.py`, `smb_client_bugs.py`, and the separate-host
QEMU VM lab (`multihost_lab.py`) exercise the Python implementation and independent
witness (cross-language QEMU VM matrices are deferred outside the current release
contract).

## Select Language Implementation (`--impl` and `XFLOCK_IMPL`)

Both `devtools/verify_network_fs.py` and `devtools/netfs/loopback.sh` can exercise the
Python, Rust, TypeScript, or simultaneous mixed-language implementations against live
mounts via the Tier 2 conformance drivers:

- **Direct harness (`devtools/verify_network_fs.py`):** Pass
  `--impl python|rust|ts|mixed` together with repeatable `--driver-cmd <cmd>` or
  `--driver-cmd <impl>=<cmd>` arguments (or export explicit executable paths in
  `XFLOCK_DRIVER_PYTHON`, `XFLOCK_DRIVER_RUST`, and `XFLOCK_DRIVER_TS`; there is no
  `PATH` fallback). Native `--impl python` runs in-process when no `--driver-cmd` is
  supplied.

  ```bash
  # Exercise the Rust driver on a mounted drive:
  uv run --project python --locked python devtools/verify_network_fs.py \
    --impl rust --driver-cmd "rust=$PWD/rust/target/release/examples/xflock-conformance-driver" \
    --expect-non-local --processes 6 --holds 40 --sigkill-seconds 10 "$DRIVE"

  # Simultaneous mixed-language contention (Python, Rust, and TypeScript):
  uv run --project python --locked python devtools/verify_network_fs.py \
    --impl mixed \
    --driver-cmd "python=$PWD/python/.venv/bin/python $PWD/python/tests/conformance_driver.py" \
    --driver-cmd "rust=$PWD/rust/target/release/examples/xflock-conformance-driver" \
    --driver-cmd "ts=$(which node) $PWD/typescript/tests/conformance_driver.mjs" \
    --expect-non-local --processes 6 --holds 40 --sigkill-seconds 10 "$DRIVE"
  ```

- **Loopback suites (`devtools/netfs/loopback.sh`):** Set
  `XFLOCK_IMPL=python|rust|ts|mixed` (default: `python`) to run the NFS, SMB, or disk
  suites against a specific language or a mixed-language pool:

  ```bash
  XFLOCK_IMPL=rust devtools/netfs/loopback.sh nfs
  XFLOCK_IMPL=ts devtools/netfs/loopback.sh smb
  XFLOCK_IMPL=mixed devtools/netfs/loopback.sh disks
  ```

## Test a Mounted Drive from One Host

First record what you are testing:

```bash
export UV_CONFIG_FILE="$PWD/python/uv.toml" DRIVE=/path/on/the/drive
uname -a
findmnt -T "$DRIVE" -o TARGET,SOURCE,FSTYPE,OPTIONS
stat -f "$DRIVE"
```

If `FSTYPE` is a local type such as `ext4`, the drive is not mounted there and the
results say nothing about it.

Then confirm the harness catches a broken lock, and run the real checks:

```bash
uv run --project python --locked python devtools/verify_network_fs.py --self-test-broken-lock "$DRIVE"
uv run --project python --locked python devtools/verify_network_fs.py --expect-non-local \
  --processes 6 --holds 40 --sigkill-seconds 10 --json-out netfs.json "$DRIVE"
uv run --project python --locked pytest python/tests/test_xflock.py --basetemp="$DRIVE/pytest-tmp"
```

Expected: `PASS` on every line, `overlaps=0`, and `local_fs=False`.

On a Linux SMB mount, nobody takes over the lock of a killed holder, and a look into a held
lock can hang the kernel.
So leave out the last command there, and pass the directory of the drive on the server as
`--server-dir` if it is on this machine: the harness then finds the lock of a killed holder
there and releases it by its token.
Otherwise pass `--sigkill-seconds 0`.

## Test Loopback NFS and SMB, and Local Disk Formats

```bash
sudo apt-get install -y nfs-kernel-server nfs-common samba cifs-utils \
  btrfs-progs xfsprogs dosfstools exfatprogs
devtools/netfs/loopback.sh nfs
devtools/netfs/loopback.sh smb
devtools/netfs/loopback.sh disks
```

On macOS (two independent `mount_smbfs -o forcenewsession` sessions against a private
Homebrew Samba server on port 1445):

```bash
brew install samba
devtools/netfs/smb_macos.sh
XFLOCK_IMPL=mixed devtools/netfs/smb_macos.sh
```

On Windows (elevated PowerShell; temporary SMB 3 loopback share via `New-SmbShare` and
UNC endpoints `\\127.0.0.1\xflocktest` / `\\localhost\xflocktest`):

```powershell
pwsh -File devtools/netfs/smb_windows.ps1
$env:XFLOCK_IMPL = "mixed"; pwsh -File devtools/netfs/smb_windows.ps1
```

Each command sets up its server and mounts, tests them, and cleans up.
The NFS command makes its second mount from another network namespace and under another
hostname.
The server then sees two NFS clients, as it does with two hosts, and recalls what one of
them caches when the other changes it.
With `NFS_LAYOUT=one-client` both mounts belong to one client (the second with
`nosharecache`), and the server recalls nothing between them; users get that only by
mounting one export twice on one host.
Set `KILL_ROUNDS` to repeat the NFSv4.2 kill test more often, for rare failures.
The SMB command also triggers a known bug of the Linux SMB client on purpose
(`smb_client_bugs.py`) and checks that locks survive it.
If the bug did not occur in time, it prints `NOT TESTED`; set `SMB_BUG_SECONDS=600` and
repeat.
To keep the mounts for manual work, run the steps separately: `up`, `test`, `down`.

## Test Separate Hosts with Virtual Machines

The lab boots an NFS server and two clients, `c1` and `c2`. Each has its own kernel,
clock, process table, and boot ID.
`multihost_lab.py` currently deploys the Python `xflock` package and the independent
TCP witness (`lock_witness.py`, including its negative broken-lock control); live
3-language mixed-implementation kernel evidence comes from the loopback NFS, SMB, and
disk-format suites (`XFLOCK_IMPL=mixed`), and cross-language VM images remain deferred
until a separate-host multi-runtime target is needed.

```bash
sudo apt-get install -y --no-install-recommends qemu-system-x86 debootstrap e2fsprogs
sudo python3 devtools/netfs/multihost_lab.py build
sudo python3 devtools/netfs/multihost_lab.py run all
```

`build` is needed once and takes a few minutes.
It installs Ubuntu 24.04 in the VMs, with its current hardware-enablement kernel.
NFS client behavior changes between kernels, so test another with
`build --kernel linux-image-virtual` and a separate `--lab-dir`. KVM is used when
`/dev/kvm` is available.
Without it the VMs are emulated: results are still valid, but timings are not
meaningful.

| Scenario | What happens | Expected |
| --- | --- | --- |
| `broken-lock` | Workers run with no lock at all | The witness reports violations |
| `contention-nfs4`, `contention-nfs41`, `contention-nfs3` | Both hosts contend while workers are killed, some during a hold | No violations, no errors |
| `live-remote-holder` | `c2` tries while `c1` holds | `c2` waits, then acquires after release |
| `dead-remote-holder` | `c1`’s holder is killed | `c2` times out with `unknown`; `c1` reclaims |
| `client-power-loss` | `c2` loses power while holding, then reboots | Both hosts time out with `unknown`; release by token works |
| `server-restart` | The NFS server restarts during a hold | The holder keeps the lock and releases it |
| `network-partition` | The holder is offline for longer than the NFSv4 lease | The holder keeps the lock and releases it |
| `stale-directory` | A second mount on the same host replaces a directory the first has cached | Acquire and release both recover |
| `cloned-host-nfs4` | A machine with the same hostname and machine ID boots during a hold | The clone times out |
| `cloned-host-9p`, `contention-9p` | Regression checks on `9p` (unsupported; verifies `mountinfo` rejects host `ext4` magic spoofing) | Clone times out; no overlaps |
| `snapshot-clone` | Two VMs restored from one memory snapshot, with the same boot ID | **Fails today**; see below |

Run one scenario by name, as often as you like:

```bash
sudo python3 devtools/netfs/multihost_lab.py run server-restart
```

To explore by hand, leave the VMs running:

```bash
sudo python3 devtools/netfs/multihost_lab.py up
sudo python3 devtools/netfs/multihost_lab.py shell c1 'cat /proc/mounts'
sudo python3 devtools/netfs/multihost_lab.py run --keep contention-nfs4
sudo python3 devtools/netfs/multihost_lab.py down
```

The drives are mounted at `/mnt/nfs4`, `/mnt/nfs3`, and `/mnt/9p`.

### Known Failure

- **`snapshot-clone`** is not part of `all`. VMs restored from one snapshot look like
  the same machine in the same boot, so one can reclaim the other’s live lock. The lock
  reference requires unique machine IDs or `reclaim_dead=False` there.

## Test Your Own Hosts on a Real Drive

Use this for AWS EFS, GCP Filestore, Azure Files, a NAS, or any shared mount.
Mount the drive on two or more Linux hosts, with this repository checked out on each.

1. On one host that the others can reach, start the witness.
   It has no authentication, so use a private network:

   ```bash
   uv run --project python --locked python devtools/netfs/lock_witness.py serve --port 7777
   ```

2. On every host at the same time, run workers against the same lock.
   Set `--fstype` to the type `findmnt` reports, so an unmounted drive fails the test:

   ```bash
   uv run --project python --locked python devtools/netfs/lock_witness.py work "$DRIVE/qa.lock" \
     --witness WITNESS_HOST:7777 --room run1 --procs 4 --seconds 60 --kill-every 3 --die-holding 0.1 --fstype nfs4
   ```

3. Wait 15 seconds, then read the result.
   It exits with an error if there was any violation:

   ```bash
   uv run --project python --locked python devtools/netfs/lock_witness.py stats \
     --witness WITNESS_HOST:7777 --room run1
   ```

   Check that `holds_on_<host>` is well above zero for every host, and that
   `killed_inside` is above zero.
   Otherwise little was tested.

4. Repeat with `--broken-lock` and a new `--room`. It must report violations.

5. Try the crash cases by hand with `hold`, `try`, `release`, and `info`:

   ```bash
   uv run --project python --locked python devtools/netfs/lock_witness.py hold "$DRIVE/manual.lock" --seconds 600
   uv run --project python --locked python devtools/netfs/lock_witness.py try "$DRIVE/manual.lock"
   uv run --project python --locked python devtools/netfs/lock_witness.py info "$DRIVE/manual.lock"
   ```

   Hold on one host, then kill the process, cut the network, or power the host off.
   From another host, `try` must time out until the holder’s own host reclaims the lock
   or an operator runs `release` with the token that `hold` printed.

## Optional Linux Power-Cut Durability Probe (`dm-flakey`)

On delayed-allocation local filesystems such as `ext4` and `xfs`, an abrupt power loss
can drop unflushed file data while preserving the directory entry, leaving a 0-byte
`owner-<token>.json` that fails closed as `"invalid"` and blocks automatic earlier-boot
recovery. This optional manual root QA recipe uses Linux Device Mapper `dm-flakey`
(`drop_writes`) over a scratch loopback image—never a real disk—to verify that
`fsync=True` leaves only absent locks or complete, reboot-recoverable
`owner-<token>.json` files after simulated power loss.

Requires Linux with root (`dmsetup`, `losetup`, `mkfs.ext4` or `mkfs.xfs`, and the
`dm_flakey` kernel module):

```bash
set -euo pipefail
export UV_CONFIG_FILE="$PWD/python/uv.toml"
FS_TYPE=ext4 # or xfs
WORK=/var/tmp/xflock-dm-flakey
IMG="$WORK/disk.img"
MNT="$WORK/mnt"
DM_NAME=xflock-flakey

sudo modprobe dm_flakey
sudo mkdir -p "$MNT"
sudo truncate -s 256M "$IMG"
LOOP=$(sudo losetup --find --show "$IMG")
SECTORS=$(sudo blockdev --getsz "$LOOP")

# 1. Start dm-flakey in healthy pass-through mode (up 3600 s, down 0 s) and format:
echo "0 $SECTORS flakey $LOOP 0 3600 0" | sudo dmsetup create "$DM_NAME"
sudo "mkfs.$FS_TYPE" -q "/dev/mapper/$DM_NAME"
sudo mount "/dev/mapper/$DM_NAME" "$MNT"
sudo chmod 1777 "$MNT"

# 2. Acquire 40 locks with fsync=True (leaving them held to simulate live locks at power cut):
uv run --project python --locked python - "$MNT" <<'PY'
import sys
from pathlib import Path
from xflock import acquire_xflock

root = Path(sys.argv[1])
for i in range(40):
    acquire_xflock(root / f"durability-{i}.lock", fsync=True)
PY

# 3. Cut power immediately: switch dm-flakey to drop_writes so dirty page-cache writes vanish:
echo "0 $SECTORS flakey $LOOP 0 0 3600 1 drop_writes" | sudo dmsetup load "$DM_NAME"
sudo dmsetup suspend --nolockfs "$DM_NAME"
sudo dmsetup resume "$DM_NAME"

# 4. Unmount (ignoring drop_writes I/O errors), restore healthy table, and remount:
sudo umount -f "$MNT" || sudo umount -l "$MNT"
echo "0 $SECTORS flakey $LOOP 0 3600 0" | sudo dmsetup load "$DM_NAME"
sudo dmsetup suspend "$DM_NAME"
sudo dmsetup resume "$DM_NAME"
sudo mount "/dev/mapper/$DM_NAME" "$MNT"

# 5. Inspect every surviving lock: each must have a valid, non-empty owner-<token>.json:
uv run --project python --locked python - "$MNT" <<'PY'
import json, sys
from pathlib import Path

root = Path(sys.argv[1])
locks = sorted(root.glob("durability-*.lock"))
bad = []
for lock_dir in locks:
    held_dir = lock_dir / "held"
    if not held_dir.is_dir():
        continue
    owners = list(held_dir.glob("owner-*.json"))
    if len(owners) != 1:
        bad.append((lock_dir.name, f"owner count={len(owners)}"))
        continue
    raw = owners[0].read_bytes()
    if not raw:
        bad.append((lock_dir.name, "0-byte owner file"))
        continue
    rec = json.loads(raw.decode("utf-8"))
    if rec.get("xflock") != "f02":
        bad.append((lock_dir.name, f"unexpected format={rec.get('xflock')!r}"))
print(f"checked={len(locks)} bad={len(bad)}")
assert not bad, f"Corrupt post-power-cut locks: {bad}"
PY

# 6. Clean up:
sudo umount "$MNT"
sudo dmsetup remove "$DM_NAME"
sudo losetup -d "$LOOP"
sudo rm -rf "$WORK"
```

Expected: `bad=0` with `fsync=True`. Repeating step 2 with `fsync=False` serves as a
negative control on `ext4`/`xfs`, typically producing 0-byte `owner-*.json` records.

## Report Results

Include the commit, `uname -a`, the `findmnt` line, the exact commands, and the hold,
kill, and violation counts for each host.
Record a new filesystem type in the implementation notes’
[Verification Boundary](xflock-notes.md#verification-boundary), listing only what was
run.

## Before a Release

Run these on the exact commit you will tag.
All must pass, and the SMB run must not print `NOT TESTED`:

```bash
make check
make conformance
make diff-fuzz
devtools/netfs/loopback.sh nfs
devtools/netfs/loopback.sh smb
devtools/netfs/loopback.sh disks
XFLOCK_IMPL=mixed devtools/netfs/loopback.sh nfs
XFLOCK_IMPL=mixed devtools/netfs/loopback.sh smb
XFLOCK_IMPL=mixed devtools/netfs/loopback.sh disks
sudo python3 devtools/netfs/multihost_lab.py build
sudo python3 devtools/netfs/multihost_lab.py run all
```

`release.yml` runs the same checks and does not publish if one fails.
Also test a real shared drive between your own hosts if one is available.
That step is manual, because CI has no such drive.

## Automation

[`verify-network-fs.yml`](../.github/workflows/verify-network-fs.yml) calls these
commands: the loopback and disk tests on lock-related pull requests, and all of them
weekly, on demand, and before each release.
Keep test logic in the scripts, never in the workflow.

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
