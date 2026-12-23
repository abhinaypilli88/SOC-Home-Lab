from datetime import datetime, timedelta, timezone

from src.detection_engine import detect_alerts


def make_event(event_id, **kwargs):
    event = {
        "event_id": event_id,
        "timestamp": "2026-12-23T10:00:00Z",
        "source": "Synthetic-Test",
        "computer": "SOC-LAB-TEST",
        "record_id": "1001"
    }

    event.update(kwargs)
    return event


# Test 1: Single failed login
def test_failed_login():

    event = make_event(
        4625,
        TargetUserName="testuser",
        IpAddress="192.0.2.10"
    )

    alerts = detect_alerts([event])

    assert len(alerts) == 1
    assert alerts[0]["severity"] == "Low"
    assert alerts[0]["alert_name"] == "Failed Login Attempt"
    assert "T1110" in alerts[0]["mitre_attack"]


# Test 2: New user account creation
def test_account_creation():

    event = make_event(4720)

    alerts = detect_alerts([event])

    assert len(alerts) == 1
    assert alerts[0]["severity"] == "Medium"
    assert alerts[0]["alert_name"] == "New User Account Created"
    assert "T1136" in alerts[0]["mitre_attack"]


# Test 3: Security audit log cleared
def test_security_log_cleared():

    event = make_event(1102)

    alerts = detect_alerts([event])

    assert len(alerts) == 1
    assert alerts[0]["severity"] == "High"
    assert "T1070.001" in alerts[0]["mitre_attack"]


# Test 4: Normal PowerShell execution
def test_normal_powershell():

    event = make_event(
        1,
        Image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        CommandLine="powershell.exe -Command Write-Output Test"
    )

    alerts = detect_alerts([event])

    assert len(alerts) == 1
    assert alerts[0]["severity"] == "Informational"
    assert alerts[0]["alert_name"] == "PowerShell Process Detected"
    assert "T1059.001" in alerts[0]["mitre_attack"]


# Test 5: Encoded PowerShell detection
def test_encoded_powershell():

    event = make_event(
        1,
        Image="powershell.exe",
        CommandLine="powershell.exe -EncodedCommand SYNTHETIC_TEST"
    )

    alerts = detect_alerts([event])

    assert len(alerts) == 1
    assert alerts[0]["severity"] == "Medium"
    assert alerts[0]["alert_name"] == "Encoded PowerShell Command"


# Test 6: Command interpreter detection
def test_command_interpreter():

    event = make_event(
        1,
        Image=r"C:\Windows\System32\cmd.exe",
        CommandLine="cmd.exe /c echo Test"
    )

    alerts = detect_alerts([event])

    assert len(alerts) == 1
    assert alerts[0]["severity"] == "Informational"
    assert "T1059" in alerts[0]["mitre_attack"]


# Test 7: Repeated failed login detection
def test_brute_force_detection():

    start = datetime(
        2026, 12, 23, 10, 0,
        tzinfo=timezone.utc
    )

    events = []

    for i in range(5):

        event = make_event(
            4625,
            timestamp=(
                start + timedelta(seconds=i * 30)
            ).isoformat(),
            TargetUserName="testuser",
            IpAddress="192.0.2.10",
            record_id=str(2000 + i)
        )

        events.append(event)

    alerts = detect_alerts(events)

    high_alerts = [
        alert for alert in alerts
        if alert["severity"] == "High"
    ]

    assert len(alerts) == 6
    assert len(high_alerts) == 1
    assert high_alerts[0]["alert_name"] == "Possible Brute Force Activity"
    assert "T1110" in high_alerts[0]["mitre_attack"]


# Test 8: Failed logins outside the time window
def test_no_brute_force_outside_window():

    start = datetime(
        2026, 12, 23, 10, 0,
        tzinfo=timezone.utc
    )

    events = []

    for i in range(5):

        events.append(make_event(
            4625,
            timestamp=(
                start + timedelta(minutes=i * 6)
            ).isoformat(),
            TargetUserName="testuser",
            IpAddress="192.0.2.10"
        ))

    alerts = detect_alerts(events)

    assert len(alerts) == 5
    assert all(
        alert["severity"] == "Low"
        for alert in alerts
    )


# Test 9: Normal application activity
def test_normal_application():

    event = make_event(
        1,
        Image="chrome.exe",
        CommandLine="chrome.exe"
    )

    alerts = detect_alerts([event])

    assert len(alerts) == 0


# Test 10: Empty event input
def test_empty_events():

    alerts = detect_alerts([])

    assert alerts == []
