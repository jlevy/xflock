# Test xflock on a loopback SMB 3 share on Windows via UNC paths.
#
#   pwsh -File devtools/netfs/smb_windows.ps1            # set up, test, and tear down
#   pwsh -File devtools/netfs/smb_windows.ps1 up         # or one step: up, test, down
#   $env:XFLOCK_IMPL = "mixed"; pwsh -File devtools/netfs/smb_windows.ps1
#
# Creates a temporary local SMB share via `New-SmbShare` backed by C:\xflock-smb-share,
# connects over real SMB 3 loopback UNC paths (`\\127.0.0.1\<share>` and `\\localhost\<share>`),
# verifies active SMB connections via `Get-SmbConnection`, runs `devtools/verify_network_fs.py`
# (broken-lock negative probe, multi-process CLOCK_MONOTONIC overlap oracle, Q3 non-local /
# Q5 foreign-sibling / operator-release invariants), and runs an abrupt TerminateProcess
# crash-recovery + clean_xflock check.
#
# Needs: Windows with Administrator privileges (GitHub Actions windows-2025 runner has this),
# LanmanServer + LanmanWorkstation services, and uv (plus Cargo and Node/pnpm for rust/ts/mixed).

[CmdletBinding()]
param(
    [ValidateSet("all", "up", "test", "down")]
    [string]$Step = "all"
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
Push-Location $RepoRoot

$env:UV_CONFIG_FILE = Join-Path $RepoRoot "python\uv.toml"
Remove-Item Env:UV_EXCLUDE_NEWER -ErrorAction SilentlyContinue

$Impl = if ($env:XFLOCK_IMPL) { $env:XFLOCK_IMPL } else { "python" }
if ($Impl -notin @("python", "rust", "ts", "mixed")) {
    throw "unsupported XFLOCK_IMPL='$Impl' (expected: python, rust, ts, or mixed)"
}

$ShareName = "xflocktest"
$ShareDir = "C:\xflock-smb-share"
$MarkerFileName = ".xflock-smb-test-share"
$MarkerPath = Join-Path $ShareDir $MarkerFileName
$UncA = "\\127.0.0.1\$ShareName"
$UncB = "\\localhost\$ShareName"
$script:DriversReady = $false
$script:CreatedDir = $false
$script:CreatedShare = $false

function Invoke-Checked {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $false)][string[]]$Arguments = @()
    )
    & $FilePath @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "Command failed with exit code ${LASTEXITCODE}: $FilePath $($Arguments -join ' ')"
    }
}

function Prepare-Drivers {
    if ($script:DriversReady) {
        return
    }

    $needPython = ($Impl -eq "mixed")
    $needRust = ($Impl -in @("rust", "mixed"))
    $needTs = ($Impl -in @("ts", "mixed"))

    if ($needPython -and -not $env:XFLOCK_DRIVER_PYTHON) {
        $pyBin = (& uv run --project python --locked python -c "import os, sys; print(os.path.abspath(sys.executable))").Trim()
        if ($LASTEXITCODE -ne 0 -or -not $pyBin) {
            throw "Failed to resolve Python executable from uv"
        }
        $pyDriver = Join-Path $RepoRoot "python\tests\conformance_driver.py"
        $env:XFLOCK_DRIVER_PYTHON = "`"$pyBin`" -I `"$pyDriver`""
    }

    if ($needRust -and -not $env:XFLOCK_DRIVER_RUST) {
        Invoke-Checked -FilePath "cargo" -Arguments @(
            "build", "--manifest-path", "rust/Cargo.toml", "--locked", "--example", "xflock-conformance-driver"
        )
        $rustTarget = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $RepoRoot "rust\target" }
        $rustBin = Join-Path $rustTarget "debug\examples\xflock-conformance-driver.exe"
        $env:XFLOCK_DRIVER_RUST = "`"$rustBin`""
    }

    if ($needTs -and -not $env:XFLOCK_DRIVER_TS) {
        Invoke-Checked -FilePath "pnpm" -Arguments @("--dir", "typescript", "run", "build")
        $nodeBin = (Get-Command node -ErrorAction Stop).Source
        $tsDriver = Join-Path $RepoRoot "typescript\tests\conformance_driver.mjs"
        $tsModule = Join-Path $RepoRoot "typescript\dist\index.mjs"
        $env:XFLOCK_DRIVER_TS = "`"$nodeBin`" `"$tsDriver`" --module `"$tsModule`""
    }

    Write-Host "xflock Windows SMB loopback: impl=$Impl"
    if ($env:XFLOCK_DRIVER_PYTHON) { Write-Host "  XFLOCK_DRIVER_PYTHON=$env:XFLOCK_DRIVER_PYTHON" }
    if ($env:XFLOCK_DRIVER_RUST) { Write-Host "  XFLOCK_DRIVER_RUST=$env:XFLOCK_DRIVER_RUST" }
    if ($env:XFLOCK_DRIVER_TS) { Write-Host "  XFLOCK_DRIVER_TS=$env:XFLOCK_DRIVER_TS" }

    $script:DriversReady = $true
}

function Invoke-Harness {
    param([string[]]$HarnessArgs)
    Prepare-Drivers
    $cmdArgs = @("run", "--project", "python", "--locked", "python", "devtools/verify_network_fs.py", "--impl", $Impl)
    if ($Impl -eq "python" -and $env:XFLOCK_DRIVER_PYTHON) {
        $cmdArgs += @("--driver-cmd", "python=$env:XFLOCK_DRIVER_PYTHON")
    }
    $cmdArgs += $HarnessArgs
    Invoke-Checked -FilePath "uv" -Arguments $cmdArgs
}

function Smb-Down {
    param([switch]$OnlyCreated)

    # Verify share-path and marker ownership BEFORE closing any open SMB handles.
    $existing = Get-SmbShare -Name $ShareName -ErrorAction SilentlyContinue
    $shareMatches = $false
    if ($existing) {
        if ($existing.Path -ine $ShareDir) {
            if (-not $OnlyCreated) {
                throw "Refusing to remove SMB share '$ShareName': Path '$($existing.Path)' does not match expected '$ShareDir'"
            }
        } else {
            $shareMatches = $true
        }
    }

    $dirExists = Test-Path -LiteralPath $ShareDir
    $dirHasMarker = $false
    if ($dirExists) {
        if (-not (Test-Path -LiteralPath $MarkerPath -PathType Leaf)) {
            if (-not $OnlyCreated) {
                throw "Refusing to remove '$ShareDir': missing test marker '$MarkerFileName'"
            }
        } else {
            $dirHasMarker = $true
        }
    }

    $canRemoveShare = $shareMatches -and (-not $OnlyCreated -or $script:CreatedShare)
    $canRemoveDir = $dirExists -and $dirHasMarker -and (-not $OnlyCreated -or $script:CreatedDir)

    if ($canRemoveShare -or $canRemoveDir) {
        $sharePrefix = $ShareDir.TrimEnd('\') + '\'
        Get-SmbOpenFile -ErrorAction SilentlyContinue |
            Where-Object { $_.Path -ieq $ShareDir -or $_.Path -ilike "$sharePrefix*" } |
            Close-SmbOpenFile -Force -ErrorAction SilentlyContinue
    }

    if ($canRemoveShare) {
        Remove-SmbShare -Name $ShareName -Force -ErrorAction SilentlyContinue
        $script:CreatedShare = $false
    }

    if ($canRemoveDir) {
        Remove-Item -LiteralPath $ShareDir -Recurse -Force -ErrorAction SilentlyContinue
        $script:CreatedDir = $false
    }
}

function Smb-Up {
    foreach ($svcName in @("LanmanServer", "LanmanWorkstation")) {
        $svc = Get-Service -Name $svcName
        if ($svc.Status -ne "Running") {
            Start-Service -Name $svcName
        }
    }

    $existingShare = Get-SmbShare -Name $ShareName -ErrorAction SilentlyContinue
    if ($existingShare) {
        throw "Refusing to overwrite pre-existing SMB share '$ShareName' (Path=$($existingShare.Path)). Run 'pwsh -File devtools/netfs/smb_windows.ps1 down' first if it belongs to a previous test run."
    }
    if (Test-Path -LiteralPath $ShareDir) {
        throw "Refusing to overwrite pre-existing directory '$ShareDir'. Run 'pwsh -File devtools/netfs/smb_windows.ps1 down' first if it belongs to a previous test run."
    }

    New-Item -ItemType Directory -Path $ShareDir | Out-Null
    $script:CreatedDir = $true
    Set-Content -LiteralPath $MarkerPath -Value "xflock-windows-smb-test-share" -NoNewline

    $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    New-SmbShare -Name $ShareName -Path $ShareDir -FullAccess @($currentUser, "Administrators") -CachingMode None | Out-Null
    $script:CreatedShare = $true
    Get-SmbShare -Name $ShareName | Format-List Name, Path, CachingMode

    if (-not (Test-Path $UncA)) {
        throw "Loopback SMB share is not reachable at $UncA"
    }
    if (-not (Test-Path $UncB)) {
        throw "Second loopback SMB endpoint is not reachable at $UncB"
    }
    # Touch both UNC endpoints so Get-SmbConnection shows negotiated SMB 3.1.1 sessions.
    Get-ChildItem -Path $UncA | Out-Null
    Get-ChildItem -Path $UncB | Out-Null

    $conns = @(Get-SmbConnection -ErrorAction SilentlyContinue | Where-Object { $_.ShareName -eq $ShareName })
    if ($conns.Count -eq 0) {
        throw "No active SMB connection found in Get-SmbConnection for share '$ShareName'"
    }
    $conns | Format-Table ServerName, ShareName, Dialect, UserName, NumOpens -AutoSize
    foreach ($expectedServer in @("127.0.0.1", "localhost")) {
        $matched = @($conns | Where-Object { $_.ServerName -ieq $expectedServer -and $_.Dialect -eq "3.1.1" })
        if ($matched.Count -eq 0) {
            $seen = ($conns | ForEach-Object { "$($_.ServerName):$($_.Dialect)" }) -join ", "
            throw "Expected active SMB 3.1.1 connection to '$expectedServer\$ShareName', got: $seen"
        }
    }
}

function Test-WindowsCrashRecovery {
    param(
        [Parameter(Mandatory = $true)][string]$MountA,
        [Parameter(Mandatory = $true)][string]$MountB
    )
    Write-Host "Running Windows TerminateProcess crash-recovery and clean_xflock probe on SMB..."
    $pyCode = @'
import queue
import subprocess
import sys
import threading
import uuid
from pathlib import Path
import xflock

def readline_with_timeout(stream, timeout_s: float) -> str:
    q: queue.Queue[str] = queue.Queue(maxsize=1)
    def _reader() -> None:
        q.put(stream.readline())
    t = threading.Thread(target=_reader, daemon=True)
    t.start()
    try:
        return q.get(timeout=timeout_s)
    except queue.Empty as exc:
        raise TimeoutError(f"timed out after {timeout_s}s waiting for holder token") from exc

mount_a = Path(sys.argv[1])
mount_b = Path(sys.argv[2])
lock_name = f"xflock-win-crash-{uuid.uuid4().hex[:10]}.lock"
lock_a = mount_a / lock_name
lock_b = mount_b / lock_name

holder_script = (
    "import sys, time, xflock\n"
    "h = xflock.acquire_xflock(sys.argv[1], timeout=10.0)\n"
    "print(h.token, flush=True)\n"
    "time.sleep(300)\n"
)
proc = subprocess.Popen(
    [sys.executable, "-c", holder_script, str(lock_a)],
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True,
)
try:
    assert proc.stdout is not None
    token = readline_with_timeout(proc.stdout, 20.0).strip()
    assert token, f"holder did not print token (stderr={proc.stderr.read() if proc.stderr else ''})"

    # Live holder blocks contender via second UNC endpoint.
    try:
        xflock.acquire_xflock(lock_b, timeout=0.3)
    except xflock.LockTimeoutError as exc:
        assert exc.holder_state == "running", f"expected running, got {exc.holder_state!r}"
        assert exc.holder_token == token
    else:
        raise AssertionError("acquired lock while live Windows SMB holder was still running")

    # Abruptly terminate holder (TerminateProcess) and verify automatic dead-holder reclaim.
    proc.kill()
    proc.wait(timeout=10.0)

    with xflock.xflock(lock_b, timeout=15.0) as reclaimed:
        assert reclaimed.token != token
        info = xflock.inspect_xflock(lock_a)
        assert info.status == "locked", f"expected locked after reclaim, got {info!r}"
        assert info.token == reclaimed.token

    # Offline clean_xflock removes idle f02 container on SMB cleanly.
    assert xflock.clean_xflock(lock_a) is True
    assert not lock_a.exists()
    print(f"win-crash-recovery: PASS reclaimed_from={token}")
finally:
    if proc.poll() is None:
        proc.kill()
        proc.wait(timeout=5.0)
'@
    Invoke-Checked -FilePath "uv" -Arguments @(
        "run", "--project", "python", "--locked", "python", "-c", $pyCode, $MountA, $MountB
    )
}

function Test-WindowsMixedCrashRecovery {
    param(
        [Parameter(Mandatory = $true)][string]$MountA,
        [Parameter(Mandatory = $true)][string]$MountB
    )
    Write-Host "Running Windows 3-language TerminateProcess crash-recovery probe on SMB..."
    $pyCode = @'
import json
import os
import queue
import shlex
import subprocess
import sys
import threading
import uuid
from pathlib import Path
import xflock

def parse_driver(raw: str) -> list[str]:
    parts = shlex.split(raw, posix=False)
    return [
        tok[1:-1] if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in {'"', "'"} else tok
        for tok in parts
    ]

def readline_with_timeout(stream, timeout_s: float) -> str:
    q: queue.Queue[str] = queue.Queue(maxsize=1)
    def _reader() -> None:
        q.put(stream.readline())
    t = threading.Thread(target=_reader, daemon=True)
    t.start()
    try:
        return q.get(timeout=timeout_s)
    except queue.Empty as exc:
        raise TimeoutError(f"timed out after {timeout_s}s waiting for driver event") from exc

def run_driver(argv: list[str], extra: list[str], timeout_s: float = 30.0) -> tuple[int, dict]:
    res = subprocess.run(
        [*argv, *extra],
        capture_output=True,
        text=True,
        timeout=timeout_s,
        check=False,
    )
    lines = [ln for ln in res.stdout.splitlines() if ln.strip()]
    assert lines, f"driver produced no JSON stdout (rc={res.returncode}, stderr={res.stderr!r})"
    return res.returncode, json.loads(lines[-1])

mount_a = Path(sys.argv[1])
mount_b = Path(sys.argv[2])
py_drv = parse_driver(os.environ["XFLOCK_DRIVER_PYTHON"])
rs_drv = parse_driver(os.environ["XFLOCK_DRIVER_RUST"])
ts_drv = parse_driver(os.environ["XFLOCK_DRIVER_TS"])

lock_name = f"xflock-win-mixed-crash-{uuid.uuid4().hex[:10]}.lock"
lock_a = mount_a / lock_name
lock_b = mount_b / lock_name

holder = subprocess.Popen(
    [*py_drv, "hold", "--lock", str(lock_a), "--timeout", "10", "--fsync", "false"],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True,
)
try:
    assert holder.stdout is not None
    raw_ev = readline_with_timeout(holder.stdout, 20.0).strip()
    assert raw_ev, f"holder did not emit acquired event (stderr={holder.stderr.read() if holder.stderr else ''})"
    ev = json.loads(raw_ev)
    assert ev.get("event") == "acquired", f"unexpected holder event: {ev!r}"
    token = str(ev["token"])

    # Live holder: Rust observes running; pure-Node TS fails closed with unknown (XF-LIV-06).
    rc_rs_live, res_rs_live = run_driver(
        rs_drv,
        ["acquire", "--lock", str(lock_b), "--timeout", "0.3", "--reclaim-dead", "true", "--fsync", "false"],
    )
    assert rc_rs_live != 0 and res_rs_live.get("error_kind") == "timeout", res_rs_live
    assert res_rs_live.get("holder_state") == "running", res_rs_live
    assert res_rs_live.get("holder_token") == token, res_rs_live

    rc_ts_live, res_ts_live = run_driver(
        ts_drv,
        ["acquire", "--lock", str(lock_b), "--timeout", "0.3", "--reclaim-dead", "true", "--fsync", "false"],
    )
    assert rc_ts_live != 0 and res_ts_live.get("error_kind") == "timeout", res_ts_live
    assert res_ts_live.get("holder_state") == "unknown", res_ts_live
    assert res_ts_live.get("holder_token") == token, res_ts_live

    # Abruptly kill Python holder (TerminateProcess).
    holder.kill()
    holder.wait(timeout=10.0)

    # Pure-Node TS must still fail closed on Windows (XF-LIV-06).
    rc_ts_dead, res_ts_dead = run_driver(
        ts_drv,
        ["acquire", "--lock", str(lock_b), "--timeout", "0.3", "--reclaim-dead", "true", "--fsync", "false"],
    )
    assert rc_ts_dead != 0 and res_ts_dead.get("error_kind") == "timeout", res_ts_dead
    assert res_ts_dead.get("holder_state") == "unknown", res_ts_dead
    assert res_ts_dead.get("holder_token") == token, res_ts_dead

    # Rust automatically reclaims the dead Python holder across UNC endpoints.
    rc_rs_reclaim, res_rs_reclaim = run_driver(
        rs_drv,
        [
            "acquire",
            "--lock",
            str(lock_b),
            "--timeout",
            "15",
            "--reclaim-dead",
            "true",
            "--fsync",
            "false",
            "--release-after",
            "true",
        ],
    )
    assert rc_rs_reclaim == 0 and res_rs_reclaim.get("ok") is True, res_rs_reclaim
    assert res_rs_reclaim.get("token") != token, res_rs_reclaim
    assert res_rs_reclaim.get("released") is True, res_rs_reclaim

    # Offline clean_xflock removes idle f02 container cleanly.
    assert xflock.clean_xflock(lock_a) is True
    assert not lock_a.exists()
    print(f"win-mixed-crash-recovery: PASS rust_reclaimed_from={token} ts_fail_closed=unknown")
finally:
    if holder.poll() is None:
        holder.kill()
        holder.wait(timeout=5.0)
'@
    Invoke-Checked -FilePath "uv" -Arguments @(
        "run", "--project", "python", "--locked", "python", "-c", $pyCode, $MountA, $MountB
    )
}

function Smb-Test {
    $run = "run-$Impl-$PID"
    $procs = if ($Impl -eq "mixed") { 6 } else { 4 }
    $holds = if ($Impl -eq "mixed") { 20 } else { 30 }

    Prepare-Drivers

    $mountA = Join-Path $UncA $run
    New-Item -ItemType Directory -Path $mountA -Force | Out-Null

    $mountB = Join-Path $UncB $run
    if (-not (Test-Path $mountB)) {
        throw "Second Windows SMB endpoint directory is not reachable at $mountB"
    }
    $mounts = @($mountA, $mountB)
    Write-Host "Using Windows SMB endpoints: $($mounts -join ', ')"

    Invoke-Harness -HarnessArgs (@("--self-test-broken-lock") + $mounts)
    Invoke-Harness -HarnessArgs (@(
        "--expect-non-local",
        "--processes", "$procs",
        "--holds", "$holds",
        "--sigkill-seconds", "0"
    ) + $mounts)

    if ($Impl -eq "python") {
        Test-WindowsCrashRecovery -MountA $mounts[0] -MountB $mounts[1]
    } elseif ($Impl -eq "mixed") {
        Test-WindowsMixedCrashRecovery -MountA $mounts[0] -MountB $mounts[1]
    }
}

try {
    switch ($Step) {
        "up" {
            try {
                Smb-Up
            } catch {
                Smb-Down -OnlyCreated
                throw
            }
        }
        "test" { Smb-Test }
        "down" { Smb-Down }
        "all" {
            Prepare-Drivers
            $osInfo = [System.Environment]::OSVersion.VersionString
            Write-Host "Windows OS: $osInfo"
            try {
                Smb-Up
                Smb-Test
            } finally {
                Smb-Down -OnlyCreated
            }
        }
    }
} finally {
    Pop-Location
}
