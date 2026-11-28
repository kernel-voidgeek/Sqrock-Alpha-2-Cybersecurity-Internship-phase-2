
# Day 28 - Windows/Linux Security Log Analyzer

## SQROCK Cybersecurity Internship - Phase 2

### Objective

A Python-based security log analyzer designed to identify suspicious authentication events and security activities from structured Windows/Linux-style log records.

### Features

- Security log analysis
- Failed login detection
- Successful login identification
- Account lockout detection
- New user account detection
- Privileged account activity identification
- Source IP extraction
- IP-based event correlation
- Severity classification
- Automatic security report generation

### Technologies

- Python 3
- CSV module
- Collections (Counter)
- Datetime
- OS module

### Windows Event IDs

| Event ID | Description |
|---|---|
| 4624 | Successful login |
| 4625 | Failed login |
| 4740 | Account lockout |
| 4720 | User account created |
| 4672 | Special privileges assigned |

### How to Run

1. Open the project directory.
2. Run:

   python security_analyzer.py

3. The program creates sample security logs automatically.
4. The analyzer processes the events.
5. Security findings are displayed in the terminal.

### Detection Logic

The program identifies failed login attempts and groups them by source IP.

Three or more failed login attempts from the same IP trigger a high-severity correlation alert.

Other security events are classified using predefined rules.

### Output Files

- security_logs.csv
- security_report.txt

### Security Learning

This project demonstrates security event analysis, authentication monitoring, event correlation, IP-based detection, severity classification, and basic SOC monitoring.

### Limitations

This version analyzes structured CSV logs rather than directly collecting native Windows Event Viewer or Linux journal records.

### Disclaimer

This project is intended for educational purposes and authorized security monitoring only.
