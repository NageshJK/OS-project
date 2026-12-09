"""Unit tests for path validation, traversal blocking, and broad-path protection."""

from __future__ import annotations

import os
import platform
from pathlib import Path

import pytest

import config as config_mod


def test_rejects_root_and_system_dirs():
    if platform.system() == "Windows":
        drive_root = Path(os.environ.get("SystemDrive", "C:") + "\\")
        with pytest.raises(config_mod.ConfigError):
            config_mod.validate_watch_path(str(drive_root), allow_broad=False)

        win_dir = os.environ.get("SystemRoot", "C:\\Windows")
        with pytest.raises(config_mod.ConfigError):
            config_mod.validate_watch_path(win_dir, allow_broad=False)

        # Explicitly allowing broad should permit root/system when it exists
        resolved = config_mod.validate_watch_path(str(drive_root), allow_broad=True)
        assert resolved == Path(os.path.realpath(drive_root))
    else:
        with pytest.raises(config_mod.ConfigError):
            config_mod.validate_watch_path("/", allow_broad=False)
        with pytest.raises(config_mod.ConfigError):
            config_mod.validate_watch_path("/etc", allow_broad=False)


def test_traversal_to_protected_dir_is_blocked(tmp_path: Path):
    # Traverse upward from tmp_path all the way to drive root / '/'
    upward = os.path.join(str(tmp_path), *([".."] * 20))
    with pytest.raises(config_mod.ConfigError):
        config_mod.validate_watch_path(upward, allow_broad=False)


def test_rejects_missing_or_file_path(tmp_path: Path):
    missing = tmp_path / "does_not_exist"
    with pytest.raises(config_mod.ConfigError):
        config_mod.validate_watch_path(missing)

    regular_file = tmp_path / "not_a_dir.txt"
    regular_file.write_text("hello", encoding="utf-8")
    with pytest.raises(config_mod.ConfigError):
        config_mod.validate_watch_path(regular_file)


def test_valid_sandbox_directory_normalizes_cleanly(tmp_path: Path):
    target = tmp_path / "sandbox"
    target.mkdir()
    nested = target / "sub" / ".."
    resolved = config_mod.validate_watch_path(nested)
    assert resolved == Path(os.path.realpath(target))
