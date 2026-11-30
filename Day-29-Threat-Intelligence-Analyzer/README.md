
# Day 29 - Threat Intelligence Analyzer

## SQROCK Cybersecurity Internship - Phase 2

### Objective

A Python-based Threat Intelligence Analyzer that validates IP addresses, checks them against a local threat intelligence database, identifies known indicators, and classifies potential security risks.

### Features

- IPv4 and IPv6 validation
- Private and public IP classification
- Local threat intelligence database
- Threat indicator matching
- Confidence score display
- Risk classification
- Invalid IP detection
- Automated security report generation

### Technologies

- Python 3
- ipaddress
- csv
- os
- datetime

### How to Run

Run the following command:

python threat_analyzer.py

### Input Files

- ip_list.txt
- threat_feed.csv

### Detection Logic

The analyzer validates each IP address and compares it against a local threat intelligence feed.

Matching indicators are classified as HIGH risk.

Unmatched public IP addresses are classified as UNKNOWN.

Invalid IP addresses are rejected.

### Output

Generated report:

threat_report.txt

### Security Learning

This project demonstrates IP validation, threat intelligence matching, indicator analysis, risk classification, and basic threat hunting concepts.

### Limitations

This version uses a simulated local threat intelligence feed.

It does not connect to live threat intelligence providers or independently verify the reputation of IP addresses.

### Disclaimer

This tool is intended for educational purposes and authorized security analysis only.
