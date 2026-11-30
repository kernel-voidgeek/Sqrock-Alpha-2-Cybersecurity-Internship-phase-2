
# Day 30 - Mini SOC Dashboard

## SQROCK Cybersecurity Internship - Phase 2

### Objective

A Python Flask-based Security Operations Center dashboard designed to display security monitoring statistics, authentication findings, file integrity alerts, and threat intelligence indicators.

### Features

- Security event monitoring
- Failed login statistics
- Successful login statistics
- Suspicious IP summaries
- File integrity monitoring statistics
- Security severity distribution
- Security event table
- Downloadable security report

### Technologies

- Python 3
- Flask
- HTML
- CSS
- JSON

### Installation

Install Flask:

pip install flask

### How to Run

Run:

python app.py

Open the following address in your browser:

http://127.0.0.1:5000

### Input

The dashboard reads security information from:

soc_data.json

### Output

The application generates a downloadable report:

SOC_Security_Report.txt

### Security Learning

This project demonstrates security monitoring, event visualization, risk classification, dashboard development, and consolidated security reporting.

### Limitations

The current implementation uses demonstration data stored in JSON.

It does not automatically collect live network packets, operating-system logs, or real-time threat intelligence.

### Disclaimer

This project is intended for educational purposes and authorized security monitoring only.
