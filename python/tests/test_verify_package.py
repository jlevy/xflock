import importlib.util
import tarfile
import zipfile
from pathlib import Path
from typing import Any

import pytest

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent
_SCRIPT_PATH = _REPO_ROOT / "devtools" / "verify_package.py"
_SPEC = importlib.util.spec_from_file_location("verify_package", _SCRIPT_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_VERIFY_PKG: Any = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_VERIFY_PKG)


def test_verify_sdist_accepts_clean_and_rejects_leaked_tooling(tmp_path: Path):
    src_file = tmp_path / "init.py"
    src_file.write_text("# ok\n")

    clean_tar = tmp_path / "xflock-0.1.0.tar.gz"
    with tarfile.open(clean_tar, "w:gz") as tf:
        tf.add(src_file, arcname="xflock-0.1.0/src/xflock/__init__.py")
    _VERIFY_PKG.verify_sdist(clean_tar)

    leaked_tar = tmp_path / "xflock-0.1.0-leaked.tar.gz"
    with tarfile.open(leaked_tar, "w:gz") as tf:
        tf.add(src_file, arcname="xflock-0.1.0/src/xflock/__init__.py")
        tf.add(src_file, arcname="xflock-0.1.0/.tbd/config.yml")
    with pytest.raises(ValueError, match=r"\.tbd"):
        _VERIFY_PKG.verify_sdist(leaked_tar)

    leaked_test_tar = tmp_path / "xflock-0.1.0-repo-test.tar.gz"
    with tarfile.open(leaked_test_tar, "w:gz") as tf:
        tf.add(src_file, arcname="xflock-0.1.0/src/xflock/__init__.py")
        tf.add(src_file, arcname="xflock-0.1.0/tests/test_verify_package.py")
    with pytest.raises(ValueError, match=r"test_verify_package\.py"):
        _VERIFY_PKG.verify_sdist(leaked_test_tar)

    # verify_sdist_pytest unpacks the tarball cleanly and runs pytest with no checkout access.
    runnable_tar = tmp_path / "xflock-0.1.0-runnable.tar.gz"
    ok_test = tmp_path / "test_smoke.py"
    ok_test.write_text("import sample_pkg\ndef test_ok(): assert sample_pkg.VAL == 1\n")
    pkg_init = tmp_path / "sample_init.py"
    pkg_init.write_text("VAL = 1\n")
    with tarfile.open(runnable_tar, "w:gz") as tf:
        tf.add(pkg_init, arcname="xflock-0.1.0/src/sample_pkg/__init__.py")
        tf.add(ok_test, arcname="xflock-0.1.0/tests/test_smoke.py")
    _VERIFY_PKG.verify_sdist_pytest(runnable_tar)


def test_verify_wheel_checks_contents_and_pep440_tag_match(tmp_path: Path):
    required_files = (
        "xflock/__init__.py",
        "xflock/__main__.py",
        "xflock/_cli.py",
        "xflock/locking.py",
        "xflock/_protocol.py",
        "xflock/_fs.py",
        "xflock/_liveness.py",
        "xflock/py.typed",
    )
    whl = tmp_path / "xflock-0.1.0rc1-py3-none-any.whl"
    with zipfile.ZipFile(whl, "w") as zf:
        for rel in required_files:
            zf.writestr(rel, "")
        zf.writestr("xflock-0.1.0rc1.dist-info/METADATA", "Name: xflock\nVersion: 0.1.0rc1\n")
        zf.writestr(
            "xflock-0.1.0rc1.dist-info/entry_points.txt",
            "[console_scripts]\nxflock = xflock._cli:main\n",
        )

    assert _VERIFY_PKG.verify_wheel(whl, expect_tag="v0.1.0-rc.1") == "0.1.0rc1"
    with pytest.raises(ValueError, match="expects version"):
        _VERIFY_PKG.verify_wheel(whl, expect_tag="v0.1.0")

    for omitted in (
        "xflock/py.typed",
        "xflock/__main__.py",
        "xflock/_cli.py",
        "xflock/_protocol.py",
        "xflock/_fs.py",
        "xflock/_liveness.py",
    ):
        missing = tmp_path / f"xflock-0.1.0-missing-{Path(omitted).name}.whl"
        with zipfile.ZipFile(missing, "w") as zf:
            for rel in required_files:
                if rel != omitted:
                    zf.writestr(rel, "")
            zf.writestr("xflock-0.1.0.dist-info/METADATA", "Name: xflock\nVersion: 0.1.0\n")
            zf.writestr(
                "xflock-0.1.0.dist-info/entry_points.txt",
                "[console_scripts]\nxflock = xflock._cli:main\n",
            )
        with pytest.raises(ValueError, match=omitted.replace(".", r"\.")):
            _VERIFY_PKG.verify_wheel(missing)

    # Missing, extra, or wrong-section entry_points.txt must be rejected.
    no_ep = tmp_path / "xflock-0.1.0-no-ep.whl"
    with zipfile.ZipFile(no_ep, "w") as zf:
        for rel in required_files:
            zf.writestr(rel, "")
        zf.writestr("xflock-0.1.0.dist-info/METADATA", "Name: xflock\nVersion: 0.1.0\n")
    with pytest.raises(ValueError, match="entry_points\\.txt"):
        _VERIFY_PKG.verify_wheel(no_ep)

    for label, bad_ep in (
        (
            "extra-script",
            "[console_scripts]\nxflock = xflock._cli:main\nextra = xflock._cli:main\n",
        ),
        ("wrong-section", "[gui_scripts]\nxflock = xflock._cli:main\n"),
    ):
        bad_whl = tmp_path / f"xflock-0.1.0-{label}.whl"
        with zipfile.ZipFile(bad_whl, "w") as zf:
            for rel in required_files:
                zf.writestr(rel, "")
            zf.writestr("xflock-0.1.0.dist-info/METADATA", "Name: xflock\nVersion: 0.1.0\n")
            zf.writestr("xflock-0.1.0.dist-info/entry_points.txt", bad_ep)
        with pytest.raises(ValueError, match="entry_points\\.txt mismatch"):
            _VERIFY_PKG.verify_wheel(bad_whl)


def test_resolved_uv_env_absolutizes_relative_config():
    resolved = _VERIFY_PKG._resolved_uv_env({"UV_CONFIG_FILE": "python/uv.toml"})
    assert Path(resolved["UV_CONFIG_FILE"]).is_absolute()
    assert Path(resolved["UV_CONFIG_FILE"]).name == "uv.toml"
