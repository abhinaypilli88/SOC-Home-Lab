# SOC Home Lab – Security Monitoring & Incident Management

A Windows-based Security Operations Center (SOC) home lab
designed to demonstrate practical security monitoring,
automated alert detection, log analysis, incident investigation,
and case management.

## Project Overview

This project collects real Windows endpoint security events
using Microsoft Sysmon and Windows Security Event Logs.
A Python-based detection engine analyzes collected events,
classifies alerts by severity, and maps suspicious activity
to MITRE ATT&CK techniques.

An interactive Streamlit dashboard supports alert investigation,
incident tracking, classification, investigation documentation,
and downloadable incident reports.

## Key Features

- Windows endpoint security monitoring
- Sysmon and Windows Security Event Log collection
- Automated rule-based alert detection
- MITRE ATT&CK technique mapping
- Informational, Low, Medium and High severity classification
- Failed authentication monitoring
- Repeated failed login correlation
- PowerShell and command interpreter monitoring
- User account creation monitoring
- Security audit log clearing detection
- Interactive security visualization dashboard
- Incident creation and lifecycle management
- Investigation notes and activity history
- JSON incident report generation
- Automated detection rule testing

## Technologies Used

- Python
- Microsoft Sysmon
- Windows Event Logs
- PowerShell
- PyWin32
- Pandas
- Streamlit
- Plotly
- Pytest
- MITRE ATT&CK

## System Architecture

Windows Endpoint
    |
    v
Sysmon and Windows Security Event Logs
    |
    v
Python Log Collector
    |
    v
Rule-Based Detection Engine
    |
    v
Severity Classification and MITRE ATT&CK Mapping
    |
    v
Streamlit SOC Dashboard
    |
    v
Incident Management and Investigation Reports

## Detection Rules

| Detection | Severity | MITRE ATT&CK |
|---|---|---|
| Failed Login | Low | T1110 |
| New User Account | Medium | T1136 |
| Security Log Cleared | High | T1070.001 |
| PowerShell Execution | Informational | T1059.001 |
| Encoded PowerShell | Medium | T1059.001 |
| Command Interpreter | Informational | T1059 |
| Repeated Failed Logins | High | T1110 |

## Incident Management

The application supports the following incident statuses:

- Open
- Investigating
- Escalated
- Closed

Alert classifications include:

- Pending Review
- True Positive
- False Positive
- Benign Activity

Investigation notes, activity history and alert evidence
are stored locally. Incident reports can be exported
in JSON format.

## Practical Investigation

An authorized PowerShell test was performed to validate
live endpoint monitoring.

The generated alert was correlated with the original
Sysmon Event ID 1 using PowerShell Get-WinEvent.

The investigation included:

- Process creation analysis
- Command-line verification
- Parent process analysis
- Execution context review
- MITRE ATT&CK mapping
- Alert classification
- Investigation documentation
- Incident closure and report generation

The event was confirmed as benign test activity.

## Testing Results

- Total automated detection tests: 10
- Passed: 10
- Failed: 0
- Test suite pass rate: 100%

Synthetic events were used to safely validate detection
rules without performing actual attacks.

## Installation

Requirements:

- Windows 10 or Windows 11
- Python
- Microsoft Sysmon
- Administrator privileges for protected event log access

Create a virtual environment:

    python -m venv venv

Activate the environment:

    .\venv\Scripts\Activate.ps1

Install dependencies:

    pip install -r requirements.txt

Run the application:

    python -m streamlit run app.py --server.address 127.0.0.1

Run automated tests:

    python -m pytest tests/ -v

## Project Structure

    SOC-Home-Lab/
    |-- src/
    |   |-- __init__.py
    |   |-- log_collector.py
    |   |-- detection_engine.py
    |   |-- incident_manager.py
    |-- tests/
    |   |-- test_detection_engine.py
    |-- app.py
    |-- requirements.txt
    |-- README.md
    |-- .gitignore

## Skills Demonstrated

- Security Operations
- Endpoint Monitoring
- Security Log Analysis
- Alert Triage
- Threat Detection
- Incident Investigation
- Incident Documentation
- MITRE ATT&CK
- Python Automation
- Automated Software Testing

## Limitations

This project is a single-endpoint educational SOC home lab,
not an enterprise SIEM or EDR platform.

Detection rules are simplified and require additional
validation and tuning for production environments.

Real endpoint logs and incident reports are excluded
from the public repository to protect sensitive information.

## Author

Abhinay Pilli

B.Tech Computer Science and Engineering
(Cyber Security)

GitHub: https://github.com/abhinaypilli88

LinkedIn: https://www.linkedin.com/in/abhinay-pilli/

## Disclaimer

This project is intended for educational and authorized
defensive cybersecurity purposes only.
