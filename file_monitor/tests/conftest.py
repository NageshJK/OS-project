"""Shared pytest fixtures and path setup for file_monitor tests."""

from __future__ import annotations

import copy
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import config as config_mod
import database as db_mod


@pytest.fixture
def temp_env(tmp_path: Path):
    """Provide an isolated watch directory, DB path, state file, and config dict."""
    watch_dir = tmp_path / "watched"
    watch_dir.mkdir(parents=True, exist_ok=True)
    db_path = tmp_path / "test_monitor.db"
    state_file = tmp_path / "test_state.json"
    log_file = tmp_path / "test_monitor.log"
    cfg_path = tmp_path / "config.json"

    cfg = copy.deepcopy(config_mod.DEFAULT_CONFIG)
    cfg["watch_path"] = str(watch_dir)
    cfg["db_path"] = str(db_path)
    cfg["state_file"] = str(state_file)
    cfg["log_file"] = str(log_file)
    cfg["debounce_seconds"] = 0.2
    cfg["alerts"]["working_hours_enabled"] = False
    validated = config_mod.save_config(cfg, cfg_path)

    return {
        "tmp_path": tmp_path,
        "watch_dir": watch_dir,
        "db_path": db_path,
        "state_file": state_file,
        "log_file": log_file,
        "cfg_path": cfg_path,
        "cfg": validated,
    }


@pytest.fixture
def db(temp_env):
    """Provide an initialized SQLite Database instance cleaned up after each test."""
    database = db_mod.Database(temp_env["db_path"])
    yield database
    database.close_all()
