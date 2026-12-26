"""Shared fixtures of the conformance meta-tests."""

from __future__ import annotations

import os
from collections.abc import Iterator

import pytest


@pytest.fixture(autouse=True)
def sudo_is_never_called(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
) -> Iterator[None]:
    """`make check` runs these tests, and nobody expects that to use `sudo`."""
    bin_dir = tmp_path_factory.mktemp("bin")
    log = bin_dir / "calls"
    stub = bin_dir / "sudo"
    stub.write_text(f'#!/bin/sh\necho "sudo $*" >> "{log}"\nexit 1\n', encoding="utf-8")
    stub.chmod(0o755)
    monkeypatch.setenv("PATH", str(bin_dir), prepend=os.pathsep)
    monkeypatch.delenv("XFLOCK_CONFORMANCE_SUDO", raising=False)
    yield
    assert not log.exists(), log.read_text(encoding="utf-8")
