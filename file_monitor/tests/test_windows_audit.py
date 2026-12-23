"""Unit tests for Windows Security Event Log parsing, grouping, linking, and access alerts."""

from __future__ import annotations

import alerts as alerts_mod
import database as db_mod
import windows_audit as win_audit


SAMPLE_SECURITY_XML = """
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4663</EventID>
    <EventRecordID>5001</EventRecordID>
    <TimeCreated SystemTime="2026-12-23T12:00:00.1234567Z"/>
    <Computer>WORKSTATION-1</Computer>
    <Keywords>0x8020000000000000</Keywords>
  </System>
  <EventData>
    <Data Name="SubjectUserSid">S-1-5-21-1001</Data>
    <Data Name="SubjectUserName">nagesh</Data>
    <Data Name="SubjectDomainName">WORKSTATION-1</Data>
    <Data Name="SubjectLogonId">0x12abc</Data>
    <Data Name="ObjectType">File</Data>
    <Data Name="ObjectName">C:\\monitored\\secret.txt</Data>
    <Data Name="HandleId">0x4f0</Data>
    <Data Name="AccessList">%%4416</Data>
    <Data Name="AccessMask">0x1</Data>
    <Data Name="ProcessId">0x1a2c</Data>
    <Data Name="ProcessName">C:\\Windows\\System32\\notepad.exe</Data>
  </EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4663</EventID>
    <EventRecordID>5002</EventRecordID>
    <TimeCreated SystemTime="2026-12-23T12:00:00.5000000Z"/>
    <Computer>WORKSTATION-1</Computer>
    <Keywords>0x8020000000000000</Keywords>
  </System>
  <EventData>
    <Data Name="SubjectUserSid">S-1-5-21-1001</Data>
    <Data Name="SubjectUserName">nagesh</Data>
    <Data Name="SubjectDomainName">WORKSTATION-1</Data>
    <Data Name="SubjectLogonId">0x12abc</Data>
    <Data Name="ObjectType">File</Data>
    <Data Name="ObjectName">C:\\monitored\\secret.txt</Data>
    <Data Name="HandleId">0x4f0</Data>
    <Data Name="AccessList">%%4423</Data>
    <Data Name="AccessMask">0x80</Data>
    <Data Name="ProcessId">0x1a2c</Data>
    <Data Name="ProcessName">C:\\Windows\\System32\\notepad.exe</Data>
  </EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4656</EventID>
    <EventRecordID>5003</EventRecordID>
    <TimeCreated SystemTime="2026-12-23T12:01:00.0000000Z"/>
    <Computer>WORKSTATION-1</Computer>
    <Keywords>0x8010000000000000</Keywords>
  </System>
  <EventData>
    <Data Name="SubjectUserSid">S-1-5-21-1002</Data>
    <Data Name="SubjectUserName">guest_user</Data>
    <Data Name="SubjectDomainName">WORKSTATION-1</Data>
    <Data Name="SubjectLogonId">0x9999</Data>
    <Data Name="ObjectType">File</Data>
    <Data Name="ObjectName">C:\\monitored\\secret.txt</Data>
    <Data Name="HandleId">0x0</Data>
    <Data Name="AccessList">%%4416</Data>
    <Data Name="AccessMask">0x1</Data>
    <Data Name="ProcessId">0x200</Data>
    <Data Name="ProcessName">C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data>
  </EventData>
</Event>
"""


def test_access_mask_decoder_and_hex_pid():
    decoded, cat = win_audit.decode_access_mask("0x10081")
    assert "ReadData" in decoded
    assert "ReadAttributes" in decoded
    assert "DELETE" in decoded
    assert cat == "Delete"

    decoded_r, cat_r = win_audit.decode_access_mask("0x1")
    assert decoded_r == "ReadData"
    assert cat_r == "Read"

    assert win_audit.parse_hex_pid("0x1a2c") == 6700
    assert win_audit.parse_hex_pid("") is None


def test_xml_parsing_grouping_dedup_and_4660_correlation(db: db_mod.Database):
    parsed = win_audit.parse_security_events_xml(SAMPLE_SECURITY_XML)
    assert len(parsed) == 3
    assert parsed[0].process_id == 6700
    assert parsed[0].result == "Success"
    assert parsed[2].event_id == 4656
    assert parsed[2].result == "Failure"

    # Insert all 3 raw events; first two should group into 1 file_accesses row
    for ev in parsed:
        db.record_raw_audit_and_group(
            event_id=ev.event_id,
            event_record_id=ev.event_record_id,
            computer_name=ev.computer_name,
            timestamp_utc=ev.timestamp_utc,
            user_sid=ev.user_sid,
            username=ev.username,
            domain=ev.domain,
            logon_id=ev.logon_id,
            object_type=ev.object_type,
            full_path=ev.full_path,
            file_name=ev.file_name,
            handle_id=ev.handle_id,
            access_list=ev.access_list,
            access_mask_raw=ev.access_mask_raw,
            access_mask_decoded=ev.access_mask_decoded,
            access_category=ev.access_category,
            process_name=ev.process_name,
            process_id=ev.process_id,
            result=ev.result,
            is_background_process=ev.is_background_process,
            grouping_window_seconds=3.0,
        )

    # Duplicate insertion of record 5001 must be ignored
    dup = db.record_raw_audit_and_group(
        event_id=parsed[0].event_id,
        event_record_id=parsed[0].event_record_id,
        computer_name=parsed[0].computer_name,
        timestamp_utc=parsed[0].timestamp_utc,
        user_sid=parsed[0].user_sid,
        username=parsed[0].username,
        domain=parsed[0].domain,
        logon_id=parsed[0].logon_id,
        object_type=parsed[0].object_type,
        full_path=parsed[0].full_path,
        file_name=parsed[0].file_name,
        handle_id=parsed[0].handle_id,
        access_list=parsed[0].access_list,
        access_mask_raw=parsed[0].access_mask_raw,
        access_mask_decoded=parsed[0].access_mask_decoded,
        access_category=parsed[0].access_category,
        process_name=parsed[0].process_name,
        process_id=parsed[0].process_id,
        result=parsed[0].result,
        is_background_process=parsed[0].is_background_process,
    )
    assert dup["duplicate"] is True

    logs = db.get_access_logs(per_page=20)
    assert logs["total"] == 2
    detail = db.get_access_log_detail(logs["items"][1]["id"])
    assert detail is not None
    assert detail["raw_count"] == 2
    assert len(detail["raw_events"]) == 2
    assert "ReadData" in detail["access_mask_decoded"]
    assert "ReadAttributes" in detail["access_mask_decoded"]

    # Event ID 4660 correlates with 4663 by HandleId + ProcessId + LogonId
    del_res = db.record_raw_audit_and_group(
        event_id=4660,
        event_record_id=5004,
        computer_name="WORKSTATION-1",
        timestamp_utc="2026-12-23T12:00:01.0000000Z",
        user_sid="S-1-5-21-1001",
        username="nagesh",
        domain="WORKSTATION-1",
        logon_id="0x12abc",
        object_type="File",
        full_path="Not available",
        file_name="Not available",
        handle_id="0x4f0",
        access_list="Not available",
        access_mask_raw="Not available",
        access_mask_decoded="ObjectDeleted",
        access_category="Delete",
        process_name="C:\\Windows\\System32\\notepad.exe",
        process_id=6700,
        result="Success",
        is_background_process=False,
    )
    assert del_res["confirmed_delete"] is True
    assert del_res["full_path"].endswith("secret.txt")


def test_access_alert_engine_rules(tmp_path):
    sens_dir = tmp_path / "sensitive"
    sens_dir.mkdir()
    engine = alerts_mod.AccessAlertEngine(
        {
            "many_files_count": 2,
            "many_files_window_seconds": 300,
            "burst_access_count": 3,
            "burst_access_window_seconds": 60,
            "sensitive_folder_count": 2,
            "sensitive_folder_window_seconds": 600,
            "denied_count": 2,
            "denied_window_seconds": 300,
            "unexpected_account_enabled": True,
            "sensitive_delete_enabled": True,
        },
        sensitive_folders=[str(sens_dir)],
        folder_allowed_accounts={str(sens_dir): ["alice"]},
    )

    # Unexpected account + sensitive delete
    trigs = engine.evaluate(
        event_id=4660,
        username="bob",
        domain="PC",
        full_path=str(sens_dir / "payroll.xlsx"),
        access_category="Delete",
        result="Success",
        confirmed_delete=True,
        access_row_id=10,
        now_monotonic=1.0,
    )
    rule_names = {t.rule_name for t in trigs}
    assert "unexpected_account" in rule_names
    assert "sensitive_folder_delete" in rule_names
    assert all("needs review" in t.message.lower() for t in trigs)

    # Denied attempts
    t1 = engine.evaluate(
        event_id=4656,
        username="bob",
        domain="PC",
        full_path=str(sens_dir / "a.txt"),
        access_category="Read",
        result="Failure",
        access_row_id=11,
        now_monotonic=2.0,
    )
    t2 = engine.evaluate(
        event_id=4656,
        username="bob",
        domain="PC",
        full_path=str(sens_dir / "b.txt"),
        access_category="Read",
        result="Failure",
        access_row_id=12,
        now_monotonic=3.0,
    )
    assert any(t.rule_name == "denied_access_attempts" for t in t2)

    # 1102 Log Cleared
    cleared = engine.evaluate(
        event_id=1102,
        username="admin",
        domain="PC",
        full_path="Not available",
        access_category="Other",
        result="Success",
        now_monotonic=4.0,
    )
    assert len(cleared) == 1
    assert cleared[0].rule_name == "security_log_cleared"
    assert cleared[0].severity == "critical"


def test_access_logs_api_csv_formula_neutralization_and_security(temp_env):
    import app as app_mod

    application = app_mod.create_app(config_path=temp_env["cfg_path"])
    client = application.test_client()
    db: db_mod.Database = application.extensions["monitor_db"]
    svc = application.extensions["monitor_service"]

    try:
        # Insert an access record with a spreadsheet-formula-like filename
        res = db.record_raw_audit_and_group(
            event_id=4663,
            event_record_id=9001,
            computer_name="PC-1",
            timestamp_utc="2026-12-23T12:00:00.0000000Z",
            user_sid="S-1-5-21-1",
            username="alice",
            domain="PC-1",
            logon_id="0x111",
            object_type="File",
            full_path=str(temp_env["watch_dir"] / "=cmd|' /C calc'!A0.txt"),
            file_name="=cmd|' /C calc'!A0.txt",
            handle_id="0x10",
            access_list="%%4416",
            access_mask_raw="0x1",
            access_mask_decoded="ReadData",
            access_category="Read",
            process_name="notepad.exe",
            process_id=1234,
            result="Success",
            is_background_process=False,
        )
        acc_id = res["access_id"]

        # Host header check
        bad_host = client.get("/api/status", headers={"Host": "evil.example.com"})
        assert bad_host.status_code == 403

        # Cross-site Origin check
        bad_origin = client.post(
            "/api/start",
            json={},
            headers={"Origin": "https://evil.example.com"},
        )
        assert bad_origin.status_code == 403

        # Browser POST without CSRF token blocked
        no_csrf = client.post(
            "/api/start",
            json={},
            headers={"User-Agent": "Mozilla/5.0"},
        )
        assert no_csrf.status_code == 403

        # Access logs list + detail + stats
        logs = client.get("/api/access-logs").get_json()
        assert logs["total"] == 1
        detail = client.get(f"/api/access-logs/{acc_id}").get_json()
        assert len(detail["raw_events"]) == 1

        stats = client.get("/api/access-stats").get_json()
        assert stats["total_accesses"] == 1
        assert stats["read_operations"] == 1

        # CSV formula injection neutralization
        csv_res = client.get("/api/access-logs/export")
        assert csv_res.status_code == 200
        csv_body = csv_res.get_data(as_text=True)
        assert "'=cmd|" in csv_body

        # Windows audit status endpoint
        wa_st = client.get("/api/windows-audit/status")
        assert wa_st.status_code == 200
        assert "auditpol_command" in wa_st.get_json()
    finally:
        svc.shutdown()

