import win32evtlog
import xml.etree.ElementTree as ET

NAMESPACE = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

SYSMON_LOG = "Microsoft-Windows-Sysmon/Operational"
SECURITY_LOG = "Security"


def parse_event(xml_data):
    root = ET.fromstring(xml_data)
    system = root.find("e:System", NAMESPACE)

    event = {
        "event_id": int(system.findtext("e:EventID", namespaces=NAMESPACE)),
        "timestamp": system.find("e:TimeCreated", NAMESPACE).attrib["SystemTime"],
        "source": system.find("e:Provider", NAMESPACE).attrib["Name"],
        "computer": system.findtext("e:Computer", namespaces=NAMESPACE),
        "record_id": system.findtext("e:EventRecordID", namespaces=NAMESPACE),
    }

    for item in root.findall("e:EventData/e:Data", NAMESPACE):
        name = item.attrib.get("Name")
        if name:
            event[name] = item.text or ""

    return event


def collect_logs(log_name, event_ids=None, limit=100):
    events = []

    query = "*"

    if event_ids:
        conditions = " or ".join(
            f"EventID={event_id}" for event_id in event_ids
        )
        query = f"*[System[({conditions})]]"

    flags = (
        win32evtlog.EvtQueryChannelPath
        | win32evtlog.EvtQueryReverseDirection
    )

    handle = win32evtlog.EvtQuery(log_name, flags, query)

    try:
        while len(events) < limit:
            try:
                batch = win32evtlog.EvtNext(
                    handle, min(20, limit - len(events))
                )
            except Exception as exc:
                if getattr(exc, "winerror", None) == 259:
                    break
                raise

            if not batch:
                break

            for record in batch:
                try:
                    xml_data = win32evtlog.EvtRender(
                        record, win32evtlog.EvtRenderEventXml
                    )
                    events.append(parse_event(xml_data))
                finally:
                    record.Close()
    finally:
        handle.Close()

    return events


def collect_sysmon_logs(limit=100):
    return collect_logs(
        SYSMON_LOG,
        event_ids=[1, 3, 11, 22],
        limit=limit
    )


def collect_security_logs(limit=100):
    return collect_logs(
        SECURITY_LOG,
        event_ids=[4624, 4625, 4720, 1102],
        limit=limit
    )


if __name__ == "__main__":
    events = collect_sysmon_logs(10)

    print(f"Collected {len(events)} Sysmon events\n")

    for event in events:
        print("Event ID:", event["event_id"])
        print("Timestamp:", event["timestamp"])
        print("Process:", event.get("Image", "N/A"))
        print("-" * 50)
