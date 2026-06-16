import csv
import sys
from pathlib import Path
from collections import defaultdict
from datetime import datetime

REPORTS_FOLDER = Path("reports")
REPORT_FILE = REPORTS_FOLDER / "event_log_report.txt"

EVENT_DESCRIPTIONS = {
    "4624": "Successful Logon",
    "4625": "Failed Logon",
    "4720": "User Account Created",
    "4728": "User Added to Privileged Group",
    "4740": "Account Locked Out"
}

FAILED_LOGON_THRESHOLD = 3


def load_events(csv_file):
    events = []

    with open(csv_file, "r", encoding="utf-8") as file:
        reader = csv.DictReader(file)
        for row in reader:
            events.append(row)

    return events


def analyze_events(events):
    alerts = []
    failed_logons = defaultdict(int)
    successful_logons = 0
    account_lockouts = 0
    privileged_activity = []

    for event in events:
        event_id = event.get("event_id", "")
        username = event.get("username", "")
        source_ip = event.get("source_ip", "")
        description = EVENT_DESCRIPTIONS.get(event_id, "Unknown Event")

        if event_id == "4625":
            failed_logons[source_ip] += 1

        if event_id == "4624":
            successful_logons += 1

        if event_id == "4740":
            account_lockouts += 1
            alerts.append(
                f"ALERT: Account lockout detected for user {username} from {source_ip}"
            )

        if event_id == "4728":
            privileged_activity.append(
                f"Privileged group change detected: {username}"
            )
            alerts.append(
                f"ALERT: User added to privileged group: {username}"
            )

        event["description"] = description

    for source_ip, count in failed_logons.items():
        if count >= FAILED_LOGON_THRESHOLD:
            alerts.append(
                f"ALERT: Possible brute-force attack from {source_ip} "
                f"({count} failed logons)"
            )

    return alerts, failed_logons, successful_logons, account_lockouts, privileged_activity


def create_report(events, alerts, failed_logons,
                  successful_logons, account_lockouts,
                  privileged_activity):

    REPORTS_FOLDER.mkdir(exist_ok=True)

    lines = []
    lines.append("WINDOWS EVENT LOG ANALYZER REPORT")
    lines.append("=" * 40)
    lines.append(f"Report created: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append("")
    lines.append(f"Total events analyzed: {len(events)}")
    lines.append(f"Successful logons: {successful_logons}")
    lines.append(f"Account lockouts: {account_lockouts}")
    lines.append("")
    lines.append("FAILED LOGON SUMMARY")
    lines.append("-" * 40)

    for source_ip, count in failed_logons.items():
        lines.append(f"{source_ip}: {count} failed logons")

    lines.append("")
    lines.append("PRIVILEGED ACTIVITY")
    lines.append("-" * 40)

    if privileged_activity:
        lines.extend(privileged_activity)
    else:
        lines.append("No privileged activity detected.")

    lines.append("")
    lines.append("SECURITY ALERTS")
    lines.append("-" * 40)

    if alerts:
        lines.extend(alerts)
    else:
        lines.append("No suspicious activity detected.")

    report = "\n".join(lines)
    REPORT_FILE.write_text(report, encoding="utf-8")
    return report


def main():
    if len(sys.argv) != 2:
        print("Usage: python windows_event_log_analyzer.py sample_logs/security_events.csv")
        sys.exit(1)

    csv_file = Path(sys.argv[1])

    if not csv_file.exists():
        print(f"Error: File not found: {csv_file}")
        sys.exit(1)

    events = load_events(csv_file)

    alerts, failed_logons, successful_logons, \
        account_lockouts, privileged_activity = analyze_events(events)

    report = create_report(
        events,
        alerts,
        failed_logons,
        successful_logons,
        account_lockouts,
        privileged_activity
    )

    print(report)
    print(f"\nReport saved to: {REPORT_FILE}")


if __name__ == "__main__":
    main()
