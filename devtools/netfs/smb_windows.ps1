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
$UncA = "\\127.0.0.1\$ShareName"
$UncB = "\\localhost\$ShareName"
$script:DriversReady = $false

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
    $existing = Get-SmbShare -Name $ShareName -ErrorAction SilentlyContinue
    if ($existing) {
        Remove-SmbShare -Name $ShareName -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path $ShareDir) {
        Remove-Item -Path $ShareDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Smb-Up {
    foreach ($svcName in @("LanmanServer", "LanmanWorkstation")) {
        $svc = Get-Service -Name $svcName
        if ($svc.Status -ne "Running") {
            Start-Service -Name $svcName
        }
    }

    Smb-Down
    New-Item -ItemType Directory -Path $ShareDir -Force | Out-Null

    $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    New-SmbShare -Name $ShareName -Path $ShareDir -FullAccess @($currentUser, "Administrators") -CachingMode None | Out-Null
    Get-SmbShare -Name $ShareName | Format-List Name, Path, CachingMode

    if (-not (Test-Path $UncA)) {
        throw "Loopback SMB share is not reachable at $UncA"
    }
    # Touch both UNC endpoints so Get-SmbConnection shows negotiated SMB 3.x sessions.
    Get-ChildItem -Path $UncA | Out-Null
    if (Test-Path $UncB) {
        Get-ChildItem -Path $UncB | Out-Null
    }

    $conns = @(Get-SmbConnection -ErrorAction SilentlyContinue | Where-Object { $_.ShareName -eq $ShareName })
    if ($conns.Count -eq 0) {
        throw "No active SMB connection found in Get-SmbConnection for share '$ShareName'"
    }
    $conns | Format-Table ServerName, ShareName, Dialect, UserName, NumOpens -AutoSize
}

function Test-WindowsCrashRecovery {
    param(
        [Parameter(Mandatory = $true)][string]$MountA,
        [Parameter(Mandatory = $true)][string]$MountB
    )
    Write-Host "Running Windows TerminateProcess crash-recovery and clean_xflock probe on SMB..."
    $pyCode = @'
import os
import subprocess
import sys
import uuid
from pathlib import Path
import xflock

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
    token = proc.stdout.readline().strip()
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

function Smb-Test {
    $run = "run-$Impl-$PID"
    $procs = if ($Impl -eq "mixed") { 6 } else { 4 }
    $holds = if ($Impl -eq "mixed") { 20 } else { 30 }

    Prepare-Drivers

    $mountA = Join-Path $UncA $run
    New-Item -ItemType Directory -Path $mountA -Force | Out-Null

    $mounts = @($mountA)
    if (Test-Path $UncB) {
        $mountB = Join-Path $UncB $run
        if (Test-Path $mountB) {
            $mounts += $mountB
        }
    }
    Write-Host "Using Windows SMB endpoints: $($mounts -join ', ')"

    Invoke-Harness -HarnessArgs (@("--self-test-broken-lock") + $mounts)
    Invoke-Harness -HarnessArgs (@(
        "--expect-non-local",
        "--processes", "$procs",
        "--holds", "$holds",
        "--sigkill-seconds", "0"
    ) + $mounts)

    if ($Impl -eq "python") {
        $second = if ($mounts.Count -ge 2) { $mounts[1] } else { $mounts[0] }
        Test-WindowsCrashRecovery -MountA $mounts[0] -MountB $second
    }
}

try {
    switch ($Step) {
        "up" { Smb-Up }
        "test" { Smb-Test }
        "down" { Smb-Down }
        "all" {
            Prepare-Drivers
            $osInfo = [System.Environment]::OSVersion.VersionString
            Write-Host "Windows OS: $osInfo"
            Smb-Up
            try {
                Smb-Test
            } finally {
                Smb-Down
            }
        }
    }
} finally {
    Pop-Location
}
