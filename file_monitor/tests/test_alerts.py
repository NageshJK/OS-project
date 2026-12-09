"""Unit tests for all five AlertEngine rules."""

from __future__ import annotations

from datetime import datetime

import alerts as alerts_mod


def _base_alert_cfg(**overrides):
    cfg = {
        "mass_delete_count": 3,
        "mass_delete_window_seconds": 10.0,
        "burst_modify_count": 4,
        "burst_modify_window_seconds": 5.0,
        "suspicious_extensions": [".exe", ".bat", ".ps1"],
        "ransomware_extensions": [".locked", ".encrypted"],
        "working_hours_enabled": False,
        "working_hours_start": "08:00",
        "working_hours_end": "18:00",
    }
    cfg.update(overrides)
    return cfg


def test_mass_deletion_rule():
    engine = alerts_mod.AlertEngine(_base_alert_cfg(mass_delete_count=3, mass_delete_window_seconds=10.0))

    t1, _ = engine.evaluate(event_type="deleted", src_path="/w/a.txt", now_monotonic=1.0)
    t2, _ = engine.evaluate(event_type="deleted", src_path="/w/b.txt", now_monotonic=2.0)
    t3, sev3 = engine.evaluate(event_type="deleted", src_path="/w/c.txt", now_monotonic=3.0)

    assert t1 == []
    assert t2 == []
    assert len(t3) == 1
    assert t3[0].rule_name == "mass_deletion"
    assert sev3 == "high"

    # Outside window should not combine with expired deletes
    t4, _ = engine.evaluate(event_type="deleted", src_path="/w/d.txt", now_monotonic=20.0)
    assert t4 == []


def test_burst_modification_rule():
    engine = alerts_mod.AlertEngine(_base_alert_cfg(burst_modify_count=3, burst_modify_window_seconds=5.0))
    for i in range(2):
        trigs, _ = engine.evaluate(event_type="modified", src_path=f"/w/f{i}.txt", now_monotonic=1.0 + i)
        assert trigs == []
    trigs, sev = engine.evaluate(event_type="modified", src_path="/w/f2.txt", now_monotonic=3.0)
    assert len(trigs) == 1
    assert trigs[0].rule_name == "burst_modification"
    assert sev == "medium"


def test_suspicious_and_ransomware_extensions():
    engine = alerts_mod.AlertEngine(_base_alert_cfg())

    sus, sev_sus = engine.evaluate(event_type="created", src_path="/w/payload.ps1")
    assert [t.rule_name for t in sus] == ["suspicious_extension"]
    assert sev_sus == "high"

    ran, sev_ran = engine.evaluate(
        event_type="moved",
        src_path="/w/budget.xlsx",
        dest_path="/w/budget.xlsx.locked",
    )
    assert [t.rule_name for t in ran] == ["ransomware_extension"]
    assert sev_ran == "critical"


def test_working_hours_rule():
    engine = alerts_mod.AlertEngine(
        _base_alert_cfg(
            working_hours_enabled=True,
            working_hours_start="09:00",
            working_hours_end="17:00",
        ),
        off_hours_cooldown_seconds=0.0,
    )

    inside, _ = engine.evaluate(
        event_type="created",
        src_path="/w/day.txt",
        local_dt=datetime(2026, 12, 6, 12, 30),
    )
    assert inside == []

    outside, sev = engine.evaluate(
        event_type="created",
        src_path="/w/night.txt",
        local_dt=datetime(2026, 12, 6, 23, 15),
    )
    assert len(outside) == 1
    assert outside[0].rule_name == "off_hours_activity"
    assert sev == "medium"
