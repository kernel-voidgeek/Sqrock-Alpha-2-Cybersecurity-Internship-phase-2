
import csv
import os
from flask import Flask
app = Flask(__name__)
from collections import Counter
from datetime import datetime

LOG_FILE = "security_logs.csv"
REPORT_FILE = "security_report.txt"

FAILED_LOGIN_THRESHOLD = 3

FIELDS = [
    "timestamp",
    "platform",
    "event_id",
    "event_type",
    "username",
    "source_ip",
    "message"
]


def create_sample_logs():

    sample_events = [
        ["2026-11-27 09:10:01", "Windows", "4625",
         "Failed Login", "admin", "192.168.1.50",
         "An account failed to log on"],

        ["2026-11-27 09:10:03", "Windows", "4625",
         "Failed Login", "admin", "192.168.1.50",
         "An account failed to log on"],

        ["2026-11-27 09:10:05", "Windows", "4625",
         "Failed Login", "admin", "192.168.1.50",
         "An account failed to log on"],

        ["2026-11-27 09:11:01", "Windows", "4624",
         "Successful Login", "adam", "192.168.1.20",
         "An account was successfully logged on"],

        ["2026-11-27 09:12:01", "Windows", "4740",
         "Account Lockout", "admin", "192.168.1.50",
         "A user account was locked out"],

        ["2026-11-27 09:13:01", "Linux", "SSH-FAIL",
         "Failed Login", "root", "10.0.0.25",
         "Failed password for root"],

        ["2026-11-27 09:14:01", "Linux", "SSH-ACCEPT",
         "Successful Login", "adam", "192.168.1.20",
         "Accepted password for adam"],

        ["2026-11-27 09:15:01", "Windows", "4720",
         "User Created", "newuser", "192.168.1.30",
         "A user account was created"],

        ["2026-11-27 09:16:01", "Windows", "4672",
         "Special Privileges Assigned", "admin",
         "192.168.1.20",
         "Special privileges assigned to new logon"],

        ["2026-11-27 09:17:01", "Linux", "SSH-FAIL",
         "Failed Login", "root", "10.0.0.25",
         "Failed password for root"]
    ]

    with open(
        LOG_FILE, "w", newline="", encoding="utf-8"
    ) as file:

        writer = csv.writer(file)
        writer.writerow(FIELDS)
        writer.writerows(sample_events)

    print("[+] Sample security logs created.")


def analyze_logs():

    failed_ips = Counter()
    event_counts = Counter()
    findings = []

    total_events = 0

    print("\n[*] Loading security logs...")
    print("[*] Analyzing security events...\n")

    with open(
        LOG_FILE, "r", newline="", encoding="utf-8"
    ) as file:

        reader = csv.DictReader(file)

        for line_number, event in enumerate(reader, start=2):

            total_events += 1

            event_type = event["event_type"].strip()
            username = event["username"].strip()
            source_ip = event["source_ip"].strip()
            event_id = event["event_id"].strip()

            event_counts[event_type] += 1

            severity = "INFO"
            alert = False

            if event_type == "Failed Login":

                severity = "MEDIUM"

                if source_ip:
                    failed_ips[source_ip] += 1

                print(
                    f"[!] Failed login | User: {username} "
                    f"| IP: {source_ip}"
                )

            elif event_type == "Successful Login":

                severity = "INFO"

                print(
                    f"[+] Successful login | "
                    f"User: {username} | IP: {source_ip}"
                )

            elif event_type == "Account Lockout":

                severity = "HIGH"
                alert = True

            elif event_type == "User Created":

                severity = "MEDIUM"
                alert = True

            elif event_type == "Special Privileges Assigned":

                severity = "HIGH"
                alert = True

            findings.append({
                "line": line_number,
                "timestamp": event["timestamp"],
                "platform": event["platform"],
                "event_id": event_id,
                "event_type": event_type,
                "username": username,
                "source_ip": source_ip,
                "severity": severity,
                "message": event["message"],
                "alert": alert
            })

    # Detect repeated failed login attempts
    for ip, count in failed_ips.items():

        if count >= FAILED_LOGIN_THRESHOLD:

            findings.append({
                "line": "Correlation",
                "timestamp": "Multiple events",
                "platform": "Multiple",
                "event_id": "N/A",
                "event_type": "Repeated Failed Logins",
                "username": "Multiple",
                "source_ip": ip,
                "severity": "HIGH",
                "message": (
                    f"{count} failed login attempts "
                    f"from the same IP address"
                ),
                "alert": True
            })

            print(
                f"\n[!] HIGH RISK: Repeated failed logins "
                f"from {ip} ({count} attempts)"
            )

    return total_events, event_counts, findings, failed_ips


def generate_report(
    total_events,
    event_counts,
    findings,
    failed_ips
):

    high = sum(
        1 for item in findings
        if item["severity"] == "HIGH"
    )

    medium = sum(
        1 for item in findings
        if item["severity"] == "MEDIUM"
    )

    low = sum(
        1 for item in findings
        if item["severity"] == "LOW"
    )

    print("\n" + "=" * 65)
    print("SQROCK CYBERSECURITY - DAY 28")
    print("WINDOWS/LINUX SECURITY LOG ANALYZER")
    print("=" * 65)

    print(f"Total Events Analyzed : {total_events}")

    print("\nEVENT SUMMARY")
    print("-" * 65)

    for event_type, count in event_counts.items():

        print(f"{event_type}: {count}")

    print("\nSECURITY FINDINGS")
    print("-" * 65)

    for item in findings:

        if item["alert"]:

            print(
                f"[!] {item['severity']} RISK | "
                f"{item['event_type']}"
            )

            print(f"    User: {item['username']}")
            print(f"    Source IP: {item['source_ip']}")
            print(f"    Details: {item['message']}\n")

    print("\nRISK SUMMARY")
    print("-" * 65)

    print(f"High Severity Findings: {high}")
    print(f"Medium Severity Findings: {medium}")
    print(f"Low Severity Findings: {low}")

    save_report(
        total_events,
        event_counts,
        findings,
        failed_ips,
        high,
        medium,
        low
    )


def save_report(
    total_events,
    event_counts,
    findings,
    failed_ips,
    high,
    medium,
    low
):

    with open(
        REPORT_FILE, "w", encoding="utf-8"
    ) as file:

        file.write("SQROCK CYBERSECURITY - DAY 28\n")
        file.write("WINDOWS/LINUX SECURITY LOG ANALYZER\n")
        file.write("=" * 65 + "\n")

        file.write(
            f"Analysis Time: {datetime.now()}\n"
        )

        file.write(
            f"Total Events Analyzed: {total_events}\n\n"
        )

        file.write("EVENT SUMMARY\n")
        file.write("-" * 65 + "\n")

        for event_type, count in event_counts.items():

            file.write(f"{event_type}: {count}\n")

        file.write("\nFAILED LOGIN IP SUMMARY\n")
        file.write("-" * 65 + "\n")

        for ip, count in failed_ips.items():

            file.write(
                f"IP: {ip} | Failed Attempts: {count}\n"
            )

        file.write("\nSECURITY FINDINGS\n")
        file.write("-" * 65 + "\n")

        for item in findings:

            if item["alert"]:

                file.write(
                    f"[{item['severity']}] "
                    f"{item['event_type']}\n"
                )

                file.write(
                    f"User: {item['username']}\n"
                )

                file.write(
                    f"Source IP: {item['source_ip']}\n"
                )

                file.write(
                    f"Details: {item['message']}\n\n"
                )

        file.write("\nRISK SUMMARY\n")
        file.write("-" * 65 + "\n")

        file.write(f"High Severity: {high}\n")
        file.write(f"Medium Severity: {medium}\n")
        file.write(f"Low Severity: {low}\n")

        file.write("=" * 65 + "\n")

    print(f"\n[+] Report saved to {REPORT_FILE}")


def main():

    print("=" * 65)
    print("SQROCK CYBERSECURITY - DAY 28")
    print("WINDOWS/LINUX SECURITY LOG ANALYZER")
    print("=" * 65)

    if not os.path.exists(LOG_FILE):

        create_sample_logs()

    results = analyze_logs()

    generate_report(*results)


if __name__ == "__main__":
    main()
