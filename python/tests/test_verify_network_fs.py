"""Tests for devtools/verify_network_fs.py (including negative overlap-oracle probe)."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

import xflock

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from devtools import verify_network_fs  # noqa: E402


def test_count_overlaps_distinguishes_clean_handoff_from_violation():
    assert verify_network_fs.count_overlaps([]) == 0
    # Strict handoff between workers 0 and 1 (boundary equality is not overlap).
    assert verify_network_fs.count_overlaps([[(1.0, 2.0), (3.0, 4.0)], [(2.0, 3.0)]]) == 0
    # Genuine overlap between distinct workers.
    assert verify_network_fs.count_overlaps([[(1.0, 2.5)], [(2.0, 3.0)]]) == 1
    # Overlapping timestamps recorded by the same worker id do not count as cross-worker overlap.
    assert verify_network_fs.count_overlaps([[(1.0, 2.5), (2.0, 3.0)]]) == 0


def test_overlap_oracle_passes_real_lock_and_catches_broken_lock(tmp_path: Path):
    good = verify_network_fs.run_overlap_oracle(
        [tmp_path],
        processes=3,
        holds=8,
        hold_seconds=0.002,
        gap_max_seconds=0.002,
    )
    assert good.error is None
    assert good.overlaps == 0
    assert good.completed_holds == 24

    # Known-failure negative probe: a broken no-op lock MUST produce overlaps.
    bad = verify_network_fs.run_overlap_oracle(
        [tmp_path],
        processes=4,
        holds=12,
        hold_seconds=0.01,
        gap_max_seconds=0.0,
        broken_lock=True,
    )
    assert bad.overlaps > 0
    assert bad.completed_holds == 48


def test_overlap_oracle_reports_blocked_workers(tmp_path: Path):
    result = verify_network_fs.run_overlap_oracle(
        [tmp_path], processes=2, holds=1000, hold_seconds=0.05, time_limit=1.0
    )
    assert result.error == "workers did not finish within 1 s"
    assert result.completed_holds < result.expected_holds


def test_verify_network_fs_cli_negative_probe_and_json_summary(tmp_path: Path):
    assert verify_network_fs.main(["--self-test-broken-lock", str(tmp_path)]) == 0

    summary_path = tmp_path / "summary.json"
    exit_code = verify_network_fs.main(
        [
            str(tmp_path),
            "--processes",
            "2",
            "--holds",
            "5",
            "--sigkill-seconds",
            "0",
            "--json-out",
            str(summary_path),
        ]
    )
    assert exit_code == 0
    data = json.loads(summary_path.read_text(encoding="utf-8"))
    assert data["passed"] is True
    assert data["overlap_oracle"]["overlaps"] == 0
    assert data["invariants"]["foreign_sibling_retired"] is True
    assert data["invariants"]["operator_release_ok"] is True
    # The temporary directory of a macOS runner is on APFS. No path counts as local on Windows.
    if sys.platform in ("darwin", "win32"):
        assert data["invariants"]["is_verified_local_fs"] is (sys.platform == "darwin")


@pytest.mark.skipif(os.name == "nt", reason="SIGKILL stress requires POSIX")
def test_sigkill_stress_recovers_cleanly_with_zero_overlaps(tmp_path: Path):
    result = verify_network_fs.run_sigkill_stress(
        [tmp_path],
        workers=3,
        duration_seconds=1.5,
        kill_interval_min=0.1,
        kill_interval_max=0.2,
    )
    assert result.error is None
    assert result.overlaps == 0
    assert result.completed_holds > 0
    assert result.kills > 0


@pytest.mark.skipif(os.name == "nt", reason="SIGKILL stress requires POSIX")
def test_sigkill_stress_releases_dead_holders_as_an_operator(tmp_path: Path):
    """With --server-dir, the lock of a killed holder stays held until its release by token."""
    # Not every kill hits a holder, and on a busy machine few do, so repeat until one did.
    for _ in range(20):
        result = verify_network_fs.run_sigkill_stress(
            [tmp_path],
            workers=2,
            duration_seconds=2.0,
            kill_interval_min=0.2,
            kill_interval_max=0.6,
            server_dir=tmp_path,
            reclaim_dead=False,
        )
        assert result.error is None
        assert result.overlaps == 0
        if result.completed_holds > 0 and result.operator_releases > 0:
            return
    pytest.fail("no kill hit a holder")


def test_sigkill_logs_show_a_wrong_takeover_from_a_dead_holder(tmp_path: Path):
    (tmp_path / "worker-1.log").write_text("E 1 1.0 dead\n", encoding="utf-8")
    (tmp_path / "worker-2.log").write_text("E 2 3.0 live\nL 2 3.0 4.0\n", encoding="utf-8")
    parse = verify_network_fs._parse_sigkill_logs  # pyright: ignore[reportPrivateUsage]
    assert parse(tmp_path, {1: 2.0}) == (1, 0, None)
    assert parse(tmp_path, {1: 2.0}, {"dead": 2.5}) == (1, 0, None)
    assert parse(tmp_path, {1: 2.0}, {"dead": 5.0}) == (1, 1, None)
    # The record was gone when the operator looked for it.
    assert parse(tmp_path, {1: 2.0}, {})[2] is not None


@pytest.mark.skipif(os.name == "nt", reason="Linux SMB rule; the harness kills nothing on Windows")
def test_dead_holder_check_for_linux_smb(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    # Without the rule a waiter takes over the lock of a dead holder, and the check must fail.
    with pytest.raises(RuntimeError, match="was taken over"):
        verify_network_fs.check_dead_holder_keeps_lock([tmp_path])

    def on_linux_smb(_path: Path) -> bool:
        return True

    def may_look_into(_path: Path) -> bool:
        return False

    monkeypatch.setattr("xflock._fs._is_linux_smb_filesystem", on_linux_smb)
    monkeypatch.setattr("xflock._fs._may_look_into", may_look_into)
    verify_network_fs.check_dead_holder_keeps_lock([tmp_path, tmp_path])
    with pytest.raises(SystemExit):
        verify_network_fs.main([str(tmp_path), "--sigkill-seconds", "1"])


def test_check_two_mount_assert_owned_catches_release_and_rename_retire(tmp_path: Path):
    verify_network_fs.check_two_mount_assert_owned([tmp_path, tmp_path])
    with pytest.raises(ValueError, match="at least two mounts"):
        verify_network_fs.check_two_mount_assert_owned([tmp_path])


def test_resolve_driver_cmds_handles_flags_with_equals():
    driver_script = REPO_ROOT / "python" / "tests" / "conformance_driver.py"
    flag_cmd = f"{sys.executable} -W ignore::DeprecationWarning -X utf8=1 {driver_script}"
    resolved = verify_network_fs.resolve_driver_cmds(impl="python", driver_cmds=[flag_cmd])
    assert resolved is not None and len(resolved) == 1
    assert "-X" in resolved[0] and "utf8=1" in resolved[0]

    named = verify_network_fs.resolve_driver_cmds(
        impl="mixed",
        driver_cmds=[
            f"python={sys.executable} {driver_script}",
            f"rust={sys.executable} {driver_script}",
        ],
    )
    assert named is not None and len(named) == 2


def test_driver_mode_overlap_invariants_and_broken_lock(tmp_path: Path):
    driver_script = REPO_ROOT / "python" / "tests" / "conformance_driver.py"
    drv_cmd = f"{sys.executable} {driver_script}"

    good = verify_network_fs.run_overlap_oracle(
        [tmp_path],
        processes=2,
        holds=4,
        hold_seconds=0.005,
        gap_max_seconds=0.002,
        impl="python",
        driver_cmds=[drv_cmd],
    )
    assert good.error is None
    assert good.overlaps == 0
    assert good.completed_holds == 8

    bad = verify_network_fs.run_overlap_oracle(
        [tmp_path],
        processes=3,
        holds=6,
        hold_seconds=0.015,
        gap_max_seconds=0.0,
        broken_lock=True,
        impl="python",
        driver_cmds=[drv_cmd],
    )
    assert bad.overlaps > 0
    assert bad.completed_holds == 18

    inv = verify_network_fs.run_invariant_checks(
        tmp_path,
        impl="mixed",
        driver_cmds=[f"python={drv_cmd}", f"ts={drv_cmd}"],
    )
    assert inv.error is None
    assert inv.foreign_sibling_retired is True
    assert inv.operator_release_ok is True
    assert inv.offline_clean_ok is True


@pytest.mark.skipif(os.name == "nt", reason="SIGKILL stress requires POSIX")
def test_driver_mode_sigkill_stress_zero_overlaps(tmp_path: Path):
    driver_script = REPO_ROOT / "python" / "tests" / "conformance_driver.py"
    drv_cmd = f"{sys.executable} {driver_script}"
    result = verify_network_fs.run_sigkill_stress(
        [tmp_path],
        workers=2,
        duration_seconds=1.5,
        kill_interval_min=0.15,
        kill_interval_max=0.25,
        impl="python",
        driver_cmds=[drv_cmd],
    )
    assert result.error is None
    assert result.overlaps == 0
    assert result.completed_holds > 0
    assert result.kills > 0


@pytest.mark.skipif(os.name == "nt", reason="SIGKILL stress requires POSIX")
def test_sigkill_stress_reports_a_worker_that_never_stops(
    tmp_path: Path, capfd: pytest.CaptureFixture[str]
):
    driver = tmp_path / "driver_that_never_gets_the_lock.py"
    driver.write_text(
        "import sys, time\n"
        "if sys.argv[1] == 'hold':\n"
        "    time.sleep(60)\n"
        'print(\'{"ok": true, "released": true}\')\n',
        encoding="utf-8",
    )
    result = verify_network_fs.run_sigkill_stress(
        [tmp_path],
        workers=2,
        # No kill, and time for both workers to start.
        duration_seconds=2.0,
        kill_interval_min=3.0,
        kill_interval_max=3.0,
        stop_timeout=0.4,
        stall_seconds=0.1,
        driver_cmds=[f"{sys.executable} {driver}"],
    )
    assert result.error == "2 worker(s) still blocked 0.5 s after the stop signal"
    assert result.stop_ms >= 500
    if sys.platform == "linux":
        blocked = [ln for ln in capfd.readouterr().out.splitlines() if "wchan=" in ln]
        assert sum(driver.name in line for line in blocked) == 2


def test_driver_hold_and_release_enforce_bounded_timeouts_and_reap_children(tmp_path: Path):
    """Wedged drivers on start or release time out promptly and are killed and reaped."""
    wedged_start = tmp_path / "wedged_start.py"
    wedged_start.write_text("import time\ntime.sleep(60)\n", encoding="utf-8")

    spawned_start: list[subprocess.Popen[str]] = []
    with pytest.raises(TimeoutError, match="did not reply"):
        verify_network_fs.start_driver_hold(
            (sys.executable, str(wedged_start)),
            tmp_path / "a.lock",
            timeout=0.2,
            poll_interval=0.01,
            fsync=False,
            reply_timeout=0.25,
            on_spawn=spawned_start.append,
        )
    assert len(spawned_start) == 1
    assert spawned_start[0].poll() is not None

    # Oracle with a silently wedged driver registers children immediately and exits on time_limit.
    res = verify_network_fs.run_overlap_oracle(
        [tmp_path],
        processes=2,
        holds=1,
        hold_seconds=0.01,
        acquire_timeout=30.0,
        time_limit=0.5,
        impl="python",
        driver_cmds=[f"{sys.executable} {wedged_start}"],
    )
    assert res.error == "workers did not finish within 0.5 s"

    wedged_release = tmp_path / "wedged_release.py"
    wedged_release.write_text(
        'import json, sys, time\nprint(json.dumps({"event": "acquired", "token": "t"}), flush=True)\n'
        "sys.stdin.readline()\ntime.sleep(60)\n",
        encoding="utf-8",
    )
    proc_rel, ev = verify_network_fs.start_driver_hold(
        (sys.executable, str(wedged_release)),
        tmp_path / "b.lock",
        timeout=1.0,
        poll_interval=0.01,
        fsync=False,
        reply_timeout=2.0,
    )
    assert ev["event"] == "acquired"
    with pytest.raises(TimeoutError, match="did not reply"):
        verify_network_fs.release_driver_hold(proc_rel, timeout=0.25)
    assert proc_rel.poll() is not None


@pytest.mark.skipif(os.name == "nt", reason="loopback.sh is a Linux/POSIX bash script")
def test_loopback_script_syntax_and_impl_validation():
    loopback = REPO_ROOT / "devtools" / "netfs" / "loopback.sh"
    assert loopback.is_file()
    assert os.access(loopback, os.X_OK), "devtools/netfs/loopback.sh must stay executable"

    # Syntax check with bash -n.
    syntax = subprocess.run(
        ["bash", "-n", str(loopback)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert syntax.returncode == 0, f"bash -n failed: {syntax.stderr}"

    # Invalid XFLOCK_IMPL must fail fast with exit code 2 before touching mounts or sudo.
    env = dict(os.environ)
    env["XFLOCK_IMPL"] = "bogus"
    bad = subprocess.run(
        ["bash", str(loopback), "nfs", "test"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad.returncode == 2
    assert "unsupported XFLOCK_IMPL='bogus'" in bad.stderr

    # Valid XFLOCK_IMPL with missing/invalid subcommand prints usage and exits 2.
    for valid_impl in ("python", "rust", "ts", "mixed"):
        env["XFLOCK_IMPL"] = valid_impl
        usage = subprocess.run(
            ["bash", str(loopback)],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert usage.returncode == 2
        assert "XFLOCK_IMPL" in usage.stdout


@pytest.mark.skipif(os.name == "nt", reason="stale_cache_fuzz uses POSIX os.fork")
def test_stale_cache_fuzz_catches_xflock_errors_and_targets_held_publish(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Negative controls (A5): XfLockError failures are reported, and die-acquiring hits `held`."""
    fuzz_path = REPO_ROOT / "devtools" / "netfs" / "stale_cache_fuzz.py"
    spec = importlib.util.spec_from_file_location("stale_cache_fuzz_under_test", fuzz_path)
    assert spec is not None and spec.loader is not None
    fuzz: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fuzz)

    # 1. Foreign non-empty directory -> InvalidLockContainerError is caught and reported.
    d_foreign = tmp_path / "case_foreign"
    (d_foreign / "x").mkdir(parents=True)
    (d_foreign / "x" / "notes.txt").write_text("user data", encoding="utf-8")
    err_foreign = fuzz.run_in_child("cycle", d_foreign, [tmp_path, tmp_path])
    assert err_foreign is not None
    assert "InvalidLockContainerError" in err_foreign

    # 2. Live held lock -> LockTimeoutError is caught and reported (not silently swallowed).
    d_held = tmp_path / "case_held"
    d_held.mkdir()
    monkeypatch.setattr(fuzz, "TIMEOUT_S", 0.05)
    lease = xflock.acquire_xflock(d_held / "x", timeout=1.0, fsync=False)
    try:
        err_held = fuzz.run_in_child("cycle", d_held, [tmp_path, tmp_path])
    finally:
        assert lease.release() is True
    assert err_held is not None
    assert "LockTimeoutError" in err_held

    # 3. `die-acquiring` on a fresh container lets `.init-* -> .xflock-f02` succeed and crashes
    #    at the `held` publish rename with INJECTED_CRASH_EXIT_CODE.
    d_fresh = tmp_path / "case_fresh"
    d_fresh.mkdir()
    assert fuzz.run_in_child("die-acquiring", d_fresh, [tmp_path, tmp_path]) is None
    assert (d_fresh / "x" / ".xflock-f02").is_file()
    assert not (d_fresh / "x" / "held").exists()


def test_sigkill_stall_seconds_only_for_smb_or_linux_nfs4_with_dir_delegations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """S4: extend SIGKILL stall allowance only on SMB or Linux nfs4 with directory_delegations=Y."""
    param = tmp_path / "directory_delegations"
    monkeypatch.setattr(verify_network_fs, "_NFS4_DIR_DELEGATIONS_PARAM", param)
    monkeypatch.setattr(sys, "platform", "linux")

    nfs4_info = {"/mnt/a": "nfs4 rw,vers=4.2", "/mnt/b": "nfs4 rw,vers=4.2"}
    nfs3_info = {"/mnt/a": "nfs rw,vers=3", "/mnt/b": "nfs rw,vers=3"}
    ext4_info = {"/tmp/a": "ext4 rw"}

    # Param file missing -> 0.0 for NFSv4, SMB still gets its allowance.
    assert verify_network_fs._sigkill_stall_seconds(nfs4_info, on_smb=False) == 0.0  # pyright: ignore[reportPrivateUsage]
    assert (
        verify_network_fs._sigkill_stall_seconds(ext4_info, on_smb=True)  # pyright: ignore[reportPrivateUsage]
        == verify_network_fs._SMB_LEAKED_HANDLE_STALL_S  # pyright: ignore[reportPrivateUsage]
    )

    # directory_delegations == Y -> applies ONLY to nfs4, keeping nfs (v3) and ext4 strict.
    param.write_text("Y\n", encoding="utf-8")
    assert (
        verify_network_fs._sigkill_stall_seconds(nfs4_info, on_smb=False)  # pyright: ignore[reportPrivateUsage]
        == verify_network_fs._NFS_DIR_DELEGATION_STALL_S  # pyright: ignore[reportPrivateUsage]
    )
    assert verify_network_fs._sigkill_stall_seconds(nfs3_info, on_smb=False) == 0.0  # pyright: ignore[reportPrivateUsage]
    assert verify_network_fs._sigkill_stall_seconds(ext4_info, on_smb=False) == 0.0  # pyright: ignore[reportPrivateUsage]

    # directory_delegations == N -> strict 0.0 even on nfs4.
    param.write_text("N\n", encoding="utf-8")
    assert verify_network_fs._sigkill_stall_seconds(nfs4_info, on_smb=False) == 0.0  # pyright: ignore[reportPrivateUsage]

    # Non-Linux never applies the Linux NFSv4 directory-delegation stall allowance.
    param.write_text("Y\n", encoding="utf-8")
    monkeypatch.setattr(sys, "platform", "darwin")
    assert verify_network_fs._sigkill_stall_seconds(nfs4_info, on_smb=False) == 0.0  # pyright: ignore[reportPrivateUsage]


@pytest.mark.skipif(os.name == "nt", reason="SIGKILL stress requires POSIX")
def test_sigkill_stress_with_stall_allowance_recovers_cleanly(tmp_path: Path) -> None:
    """S4: SIGKILL stress with a non-zero stall_seconds completes with zero overlaps and no wedges."""
    res = verify_network_fs.run_sigkill_stress(
        [tmp_path],
        workers=2,
        duration_seconds=0.4,
        kill_interval_min=0.1,
        kill_interval_max=0.15,
        stall_seconds=1.0,
        fsync=False,
    )
    assert res.error is None
    assert res.overlaps == 0
    assert res.kills > 0
    assert res.completed_holds > 0
