
from collections import defaultdict, deque
from datetime import datetime, timedelta
import ntpath


def create_alert(event, title, severity, technique, description):
    return {
        "timestamp": event.get("timestamp", ""),
        "event_id": event.get("event_id", 0),
        "alert_name": title,
        "severity": severity,
        "mitre_attack": technique,
        "description": description,
        "source": event.get("source", "Unknown"),
        "computer": event.get("computer", "Unknown"),
        "record_id": event.get("record_id", ""),
        "status": "Open"
    }


def detect_alerts(events):
    alerts = []
    failed_logins = defaultdict(list)

    for event in events:
        event_id = event.get("event_id")
        image = ntpath.basename(
            event.get("Image", "")
        ).lower()

        command = event.get("CommandLine", "").lower()

        # Rule 1: Failed login
        if event_id == 4625:
            user = event.get("TargetUserName", "Unknown")
            ip = event.get("IpAddress", "Unknown")

            alerts.append(create_alert(
                event,
                "Failed Login Attempt",
                "Low",
                "T1110 - Possible Brute Force",
                f"Failed authentication for {user} from {ip}. "
                "Investigate the authentication context."
            ))

            failed_logins[(user, ip)].append(event)

        # Rule 2: New user account
        elif event_id == 4720:
            alerts.append(create_alert(
                event,
                "New User Account Created",
                "Medium",
                "T1136 - Create Account",
                "Verify whether the account creation was authorized."
            ))

        # Rule 3: Security audit log cleared
        elif event_id == 1102:
            alerts.append(create_alert(
                event,
                "Security Audit Log Cleared",
                "High",
                "T1070.001 - Clear Windows Event Logs",
                "Investigate the reason for clearing security logs."
            ))

        # Rule 4: PowerShell process monitoring
        elif event_id == 1:

            if image in ["powershell.exe", "pwsh.exe"]:

                if "-encodedcommand" in command or "-enc " in command:
                    alerts.append(create_alert(
                        event,
                        "Encoded PowerShell Command",
                        "Medium",
                        "T1059.001 - PowerShell",
                        "Encoded command detected. Review the command "
                        "and parent process for legitimate usage."
                    ))

                else:
                    alerts.append(create_alert(
                        event,
                        "PowerShell Process Detected",
                        "Informational",
                        "T1059.001 - PowerShell",
                        "PowerShell execution observed. "
                        "This may be normal administrative activity."
                    ))

            elif image in ["cmd.exe", "wscript.exe", "cscript.exe"]:
                alerts.append(create_alert(
                    event,
                    "Command or Script Interpreter Detected",
                    "Informational",
                    "T1059 - Command and Scripting Interpreter",
                    f"{image} execution observed. Review context."
                ))

    # Rule 5: Multiple failed logins within five minutes
    for (user, ip), attempts in failed_logins.items():

        timed_attempts = []

        for event in attempts:
            try:
                timestamp = datetime.fromisoformat(
                    event["timestamp"].replace("Z", "+00:00")
                )
                timed_attempts.append((timestamp, event))
            except (ValueError, KeyError):
                continue

        timed_attempts.sort(key=lambda item: item[0])
        window = deque()

        for timestamp, event in timed_attempts:
            window.append(timestamp)

            while window and timestamp - window[0] > timedelta(minutes=5):
                window.popleft()

            if len(window) >= 5:
                alerts.append(create_alert(
                    event,
                    "Possible Brute Force Activity",
                    "High",
                    "T1110 - Brute Force",
                    f"At least 5 failed logins within 5 minutes "
                    f"for {user} from {ip}. Investigate immediately."
                ))
                break

    return alerts


if __name__ == "__main__":
    from src.log_collector import (
        collect_sysmon_logs,
        collect_security_logs
    )

    events = collect_sysmon_logs(200)

    try:
        events.extend(collect_security_logs(200))
    except Exception as error:
        print("Security log collection warning:", error)

    alerts = detect_alerts(events)

    print(f"\nTotal events analyzed: {len(events)}")
    print(f"Total alerts generated: {len(alerts)}\n")

    for alert in alerts[:15]:
        print("Alert:", alert["alert_name"])
        print("Severity:", alert["severity"])
        print("MITRE ATT&CK:", alert["mitre_attack"])
        print("Description:", alert["description"])
        print("-" * 60)
