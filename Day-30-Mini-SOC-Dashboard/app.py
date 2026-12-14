
from flask import Flask, render_template, send_file
from datetime import datetime
import json
import os
import io

app = Flask(__name__)

DATA_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "soc_data.json")


def create_sample_data():

    data = {
        "project": "SQROCK Cybersecurity - Phase 2",
        "failed_logins": 8,
        "successful_logins": 3,
        "suspicious_ips": 3,
        "modified_files": 2,
        "new_files": 1,
        "deleted_files": 1,
        "security_events": [
            {
                "type": "Repeated Failed Logins",
                "source": "192.168.1.50",
                "severity": "HIGH",
                "description": "Multiple failed authentication attempts"
            },
            {
                "type": "Account Lockout",
                "source": "192.168.1.50",
                "severity": "HIGH",
                "description": "User account locked out"
            },
            {
                "type": "File Modification",
                "source": "sample.txt",
                "severity": "MEDIUM",
                "description": "File hash differs from trusted baseline"
            },
            {
                "type": "Threat Feed Match",
                "source": "203.0.113.45",
                "severity": "HIGH",
                "description": "Simulated training threat feed match"
            },
            {
                "type": "Successful Login",
                "source": "192.168.1.20",
                "severity": "INFO",
                "description": "Successful authentication event"
            }
        ]
    }

    with open(DATA_FILE, "w", encoding="utf-8") as file:
        json.dump(data, file, indent=4)

    print("[+] Sample SOC data created.")


def load_data():

    if not os.path.exists(DATA_FILE):
        create_sample_data()

    try:
        with open(DATA_FILE, "r", encoding="utf-8") as file:
            data = json.load(file)

        required = [
            "failed_logins",
            "successful_logins",
            "suspicious_ips",
            "modified_files",
            "new_files",
            "deleted_files",
            "security_events"
        ]

        for key in required:
            if key not in data:
                raise ValueError(f"Missing field: {key}")

        if not isinstance(data["security_events"], list):
            raise ValueError("security_events must be a list")

        return data

    except (json.JSONDecodeError, ValueError, OSError) as error:
        print(f"[!] Data loading error: {error}")
        raise


def calculate_statistics(data):

    events = data["security_events"]

    severity_counts = {
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "INFO": 0
    }

    for event in events:

        severity = str(event.get("severity", "INFO")).upper()

        if severity in severity_counts:
            severity_counts[severity] += 1

    total_alerts = (
        severity_counts["HIGH"]
        + severity_counts["MEDIUM"]
        + severity_counts["LOW"]
    )

    return {
        "total_events": len(events),
        "total_alerts": total_alerts,
        "severity_counts": severity_counts
    }


@app.route("/")
def dashboard():

    data = load_data()
    stats = calculate_statistics(data)

    return render_template(
        "index.html",
        data=data,
        stats=stats,
        current_time=datetime.now().strftime("%d-%m-%Y %H:%M:%S")
    )


@app.route("/download-report")
def download_report():

    data = load_data()
    stats = calculate_statistics(data)

    report = []

    report.append("SQROCK CYBERSECURITY - PHASE 2")
    report.append("MINI SOC DASHBOARD REPORT")
    report.append("=" * 55)

    report.append(f"Generated: {datetime.now()}")
    report.append(f"Total Security Events: {stats['total_events']}")
    report.append(f"Total Alerts: {stats['total_alerts']}")

    report.append("\nSECURITY STATISTICS")
    report.append("-" * 55)

    for key in [
        "failed_logins",
        "successful_logins",
        "suspicious_ips",
        "modified_files",
        "new_files",
        "deleted_files"
    ]:
        report.append(f"{key}: {data[key]}")

    report.append("\nSEVERITY SUMMARY")
    report.append("-" * 55)

    for severity, count in stats["severity_counts"].items():
        report.append(f"{severity}: {count}")

    report.append("\nSECURITY EVENTS")
    report.append("-" * 55)

    for event in data["security_events"]:

        report.append(
            f"\nEvent: {event.get('type', 'Unknown')}"
        )

        report.append(
            f"Source: {event.get('source', 'Unknown')}"
        )

        report.append(
            f"Severity: {event.get('severity', 'INFO')}"
        )

        report.append(
            f"Description: {event.get('description', '')}"
        )

    content = "\n".join(report)

    memory_file = io.BytesIO(content.encode("utf-8"))
    memory_file.seek(0)

    return send_file(
        memory_file,
        as_attachment=True,
        download_name="SOC_Security_Report.txt",
        mimetype="text/plain"
    )


if __name__ == "__main__":

    print("=" * 55)
    print("SQROCK CYBERSECURITY - DAY 30")
    print("MINI SOC DASHBOARD")
    print("=" * 55)

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
