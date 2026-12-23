import json
import uuid
from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent.parent
INCIDENT_FILE = BASE_DIR / "data" / "incidents.json"

VALID_STATUSES = [
    "Open",
    "Investigating",
    "Escalated",
    "Closed"
]

VALID_CLASSIFICATIONS = [
    "Pending Review",
    "True Positive",
    "False Positive",
    "Benign Activity"
]


def current_time():
    return datetime.now(timezone.utc).isoformat()


def load_incidents():
    if not INCIDENT_FILE.exists():
        return []

    with open(INCIDENT_FILE, "r", encoding="utf-8") as file:
        return json.load(file)


def save_incidents(incidents):
    INCIDENT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with open(INCIDENT_FILE, "w", encoding="utf-8") as file:
        json.dump(incidents, file, indent=4, default=str)


def create_incident(alert, analyst="SOC Analyst"):
    incidents = load_incidents()

    incident = {
        "incident_id": f"INC-{uuid.uuid4().hex[:8].upper()}",
        "created_at": current_time(),
        "updated_at": current_time(),
        "analyst": analyst,
        "status": "Open",
        "classification": "Pending Review",
        "alert": alert,
        "investigation_notes": [],
        "activity_history": [
            {
                "timestamp": current_time(),
                "action": "Incident created"
            }
        ]
    }

    incidents.append(incident)
    save_incidents(incidents)

    return incident


def update_incident(
    incident_id,
    status=None,
    classification=None,
    notes=None
):
    if status is not None and status not in VALID_STATUSES:
        raise ValueError("Invalid incident status")

    if (
        classification is not None
        and classification not in VALID_CLASSIFICATIONS
    ):
        raise ValueError("Invalid classification")

    incidents = load_incidents()

    for incident in incidents:
        if incident["incident_id"] == incident_id:

            if status:
                incident["status"] = status
                incident["activity_history"].append({
                    "timestamp": current_time(),
                    "action": f"Status changed to {status}"
                })

            if classification:
                incident["classification"] = classification
                incident["activity_history"].append({
                    "timestamp": current_time(),
                    "action": f"Classified as {classification}"
                })

            if notes:
                incident["investigation_notes"].append({
                    "timestamp": current_time(),
                    "note": notes
                })

            incident["updated_at"] = current_time()

            save_incidents(incidents)
            return incident

    return None


def generate_report(incident):
    return json.dumps(incident, indent=4, default=str)


if __name__ == "__main__":
    print("Incident Management System initialized.")
    print(f"Stored incidents: {len(load_incidents())}")
