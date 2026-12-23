import streamlit as st
import pandas as pd
import plotly.express as px
import json

from src.log_collector import (
    collect_sysmon_logs,
    collect_security_logs
)

from src.detection_engine import detect_alerts

from src.incident_manager import (
    load_incidents,
    create_incident,
    update_incident,
    generate_report,
    VALID_STATUSES,
    VALID_CLASSIFICATIONS
)

st.set_page_config(
    page_title="SOC Operations Center",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ SOC Operations Center")

st.caption(
    "Windows Endpoint Security Monitoring "
    "| Sysmon | Python | MITRE ATT&CK"
)

st.sidebar.header("Monitoring Settings")

limit = st.sidebar.slider(
    "Events per log source",
    min_value=100,
    max_value=1000,
    value=200,
    step=100
)


@st.cache_data(ttl=60)
def load_events(limit):
    events = []
    warnings = []

    try:
        events.extend(collect_sysmon_logs(limit))
    except Exception as error:
        warnings.append(f"Sysmon: {error}")

    try:
        events.extend(collect_security_logs(limit))
    except Exception as error:
        warnings.append(f"Security logs: {error}")

    return events, warnings


if st.sidebar.button("Refresh Security Logs"):
    st.cache_data.clear()

events, warnings = load_events(limit)

for warning in warnings:
    st.warning(warning)

alerts = detect_alerts(events)

events_df = pd.DataFrame(events)
alerts_df = pd.DataFrame(alerts)

high = sum(a["severity"] == "High" for a in alerts)
medium = sum(a["severity"] == "Medium" for a in alerts)
low = sum(a["severity"] == "Low" for a in alerts)

incidents = load_incidents()

monitor_tab, incident_tab, events_tab = st.tabs([
    "Security Monitoring",
    "Incident Management",
    "Security Events"
])

# -----------------------------------------
# SECURITY MONITORING
# -----------------------------------------

with monitor_tab:

    c1, c2, c3, c4, c5 = st.columns(5)

    c1.metric("Total Events", len(events))
    c2.metric("Total Alerts", len(alerts))
    c3.metric("High Severity", high)
    c4.metric("Medium Severity", medium)
    c5.metric("Low Severity", low)

    st.divider()

    if not alerts_df.empty:

        left, right = st.columns(2)

        severity_colors = {
            "High": "#ef4444",
            "Medium": "#f97316",
            "Low": "#eab308",
            "Informational": "#38bdf8"
        }

        with left:

            st.subheader("Alert Severity Distribution")

            fig = px.pie(
                alerts_df,
                names="severity",
                hole=0.5,
                color="severity",
                color_discrete_map=severity_colors
            )

            st.plotly_chart(
                fig,
                use_container_width=True
            )

        with right:

            st.subheader("MITRE ATT&CK Techniques")

            techniques = (
                alerts_df["mitre_attack"]
                .value_counts()
                .rename_axis("Technique")
                .reset_index(name="Count")
            )

            fig = px.bar(
                techniques,
                x="Count",
                y="Technique",
                orientation="h"
            )

            st.plotly_chart(
                fig,
                use_container_width=True
            )

        st.subheader("Security Alert Investigation")

        severity_filter = st.multiselect(
            "Filter by severity",
            ["High", "Medium", "Low", "Informational"],
            default=[
                "High",
                "Medium",
                "Low",
                "Informational"
            ]
        )

        filtered = alerts_df[
            alerts_df["severity"].isin(severity_filter)
        ]

        st.dataframe(
            filtered[
                [
                    "timestamp",
                    "alert_name",
                    "severity",
                    "mitre_attack",
                    "status"
                ]
            ],
            use_container_width=True,
            hide_index=True
        )

        if not filtered.empty:

            selected = st.selectbox(
                "Select an alert to investigate",
                options=filtered.index.tolist(),
                format_func=lambda i: (
                    f"{filtered.loc[i, 'alert_name']} | "
                    f"{filtered.loc[i, 'timestamp']}"
                )
            )

            alert = filtered.loc[selected]

            # Convert pandas values into JSON-compatible data
            alert_data = json.loads(alert.to_json())

            st.subheader("Investigation Details")

            st.write("**Alert:**", alert["alert_name"])
            st.write("**Severity:**", alert["severity"])
            st.write("**Event ID:**", alert["event_id"])
            st.write("**MITRE ATT&CK:**", alert["mitre_attack"])
            st.write("**Description:**", alert["description"])

            st.info(
                "Review the original event, validate the "
                "activity and determine whether escalation "
                "is required."
            )

            with st.expander("Alert Evidence"):
                st.json(alert_data)

            st.divider()

            st.subheader("Create Investigation Case")

            analyst = st.text_input(
                "Assigned Analyst",
                value="Abhinay Pilli"
            )

            existing_case = next(
                (
                    incident
                    for incident in incidents
                    if incident["alert"] == alert_data
                ),
                None
            )

            if existing_case:

                st.info(
                    "Incident already exists: "
                    + existing_case["incident_id"]
                )

            else:

                if st.button(
                    "Create Incident",
                    type="primary"
                ):

                    incident = create_incident(
                        alert_data,
                        analyst=analyst.strip() or "SOC Analyst"
                    )

                    st.session_state["case_message"] = (
                        "Incident created successfully: "
                        + incident["incident_id"]
                    )

                    st.rerun()

            if "case_message" in st.session_state:

                st.success(
                    st.session_state.pop("case_message")
                )

    else:

        st.info(
            "No alerts matched the current detection rules."
        )

# -----------------------------------------
# INCIDENT MANAGEMENT
# -----------------------------------------

with incident_tab:

    st.header("Incident Management Center")

    incidents = load_incidents()

    total_incidents = len(incidents)

    open_incidents = sum(
        i["status"] == "Open" for i in incidents
    )

    investigating = sum(
        i["status"] == "Investigating" for i in incidents
    )

    escalated = sum(
        i["status"] == "Escalated" for i in incidents
    )

    closed = sum(
        i["status"] == "Closed" for i in incidents
    )

    m1, m2, m3, m4, m5 = st.columns(5)

    m1.metric("Total Incidents", total_incidents)
    m2.metric("Open", open_incidents)
    m3.metric("Investigating", investigating)
    m4.metric("Escalated", escalated)
    m5.metric("Closed", closed)

    st.divider()

    if incidents:

        incident_rows = []

        for incident in incidents:

            incident_rows.append({
                "Incident ID": incident["incident_id"],
                "Alert": incident["alert"].get(
                    "alert_name", "Unknown"
                ),
                "Severity": incident["alert"].get(
                    "severity", "Unknown"
                ),
                "Status": incident["status"],
                "Classification": incident["classification"],
                "Analyst": incident["analyst"],
                "Created": incident["created_at"]
            })

        incident_df = pd.DataFrame(incident_rows)

        status_filter = st.multiselect(
            "Filter incidents by status",
            VALID_STATUSES,
            default=VALID_STATUSES
        )

        filtered_incidents = incident_df[
            incident_df["Status"].isin(status_filter)
        ]

        st.dataframe(
            filtered_incidents,
            use_container_width=True,
            hide_index=True
        )

        if not filtered_incidents.empty:

            selected_id = st.selectbox(
                "Select Incident",
                filtered_incidents["Incident ID"].tolist()
            )

            case = next(
                i for i in incidents
                if i["incident_id"] == selected_id
            )

            st.subheader("Case Details")

            st.write("**Incident ID:**", case["incident_id"])
            st.write("**Analyst:**", case["analyst"])
            st.write("**Created:**", case["created_at"])
            st.write("**Last Updated:**", case["updated_at"])

            st.write(
                "**Alert:**",
                case["alert"].get("alert_name")
            )

            st.write(
                "**Severity:**",
                case["alert"].get("severity")
            )

            st.write(
                "**MITRE ATT&CK:**",
                case["alert"].get("mitre_attack")
            )

            st.write(
                "**Description:**",
                case["alert"].get("description")
            )

            with st.expander("Original Alert Evidence"):
                st.json(case["alert"])

            st.divider()

            st.subheader("Update Investigation")

            with st.form(
                key=f"update_{selected_id}",
                clear_on_submit=True
            ):

                new_status = st.selectbox(
                    "Incident Status",
                    VALID_STATUSES,
                    index=VALID_STATUSES.index(
                        case["status"]
                    )
                )

                new_classification = st.selectbox(
                    "Alert Classification",
                    VALID_CLASSIFICATIONS,
                    index=VALID_CLASSIFICATIONS.index(
                        case["classification"]
                    )
                )

                notes = st.text_area(
                    "Investigation Notes",
                    placeholder=(
                        "Document findings, evidence, "
                        "actions taken and escalation decisions."
                    )
                )

                submitted = st.form_submit_button(
                    "Save Investigation",
                    type="primary"
                )

                if submitted:

                    update_incident(
                        selected_id,
                        status=(
                            new_status
                            if new_status != case["status"]
                            else None
                        ),
                        classification=(
                            new_classification
                            if new_classification
                            != case["classification"]
                            else None
                        ),
                        notes=notes.strip() or None
                    )

                    st.session_state["update_message"] = (
                        "Investigation updated successfully."
                    )

                    st.rerun()

            if "update_message" in st.session_state:

                st.success(
                    st.session_state.pop("update_message")
                )

            st.subheader("Investigation Notes")

            if case["investigation_notes"]:

                for note in case["investigation_notes"]:

                    st.caption(note["timestamp"])
                    st.write(note["note"])
                    st.divider()

            else:

                st.info("No investigation notes added yet.")

            st.subheader("Incident Activity History")

            st.dataframe(
                pd.DataFrame(case["activity_history"]),
                use_container_width=True,
                hide_index=True
            )

            st.subheader("Download Investigation Report")

            st.download_button(
                label="Download Incident Report",
                data=generate_report(case),
                file_name=f"{selected_id}_report.json",
                mime="application/json"
            )

        else:

            st.info("No incidents match the selected statuses.")

    else:

        st.info(
            "No incidents created yet. "
            "Go to Security Monitoring and create "
            "an investigation case from an alert."
        )

# -----------------------------------------
# SECURITY EVENTS
# -----------------------------------------

with events_tab:

    st.subheader("Collected Security Events")

    if not events_df.empty:

        columns = [
            "timestamp",
            "event_id",
            "source",
            "Image"
        ]

        available = [
            c for c in columns if c in events_df.columns
        ]

        st.dataframe(
            events_df[available],
            use_container_width=True,
            hide_index=True
        )

        st.subheader("Event ID Distribution")

        counts = (
            events_df["event_id"]
            .astype(str)
            .value_counts()
            .rename_axis("Event ID")
            .reset_index(name="Count")
        )

        fig = px.bar(
            counts,
            x="Event ID",
            y="Count",
            color="Event ID"
        )

        st.plotly_chart(
            fig,
            use_container_width=True
        )

    else:

        st.warning("No security events collected.")

st.sidebar.divider()

st.sidebar.caption("SOC Home Lab | Abhinay Pilli")
st.sidebar.caption("Educational security monitoring project")
