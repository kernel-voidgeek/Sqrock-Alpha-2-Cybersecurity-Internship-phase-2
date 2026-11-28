
# Day 26 - Failed Login Attempt Detector

## SQROCK Cybersecurity Internship - Phase 2

### Objective

A Python-based security log analyzer designed to identify repeated failed login attempts and detect potential brute-force activity.

### Features

- Authentication log analysis
- Failed login detection
- Successful login detection
- Source IP extraction
- Failed attempt counting
- Potential brute-force detection
- Configurable alert threshold
- Automatic security report generation

### Technologies

- Python 3
- Regular Expressions (re)
- Collections (Counter)
- Datetime
- OS module

### How to Run

1. Open the project folder in your terminal.
2. Run:

   python login_detector.py

3. The program creates sample authentication logs automatically.
4. The analyzer processes the logs and displays security findings.

### Detection Logic

The default alert threshold is 5 failed login attempts from the same IP address.

An IP reaching this threshold is flagged for potential brute-force activity.

### Output

Generated files:

- sample_auth.log
- login_security_report.txt

### Security Learning

This project demonstrates authentication log monitoring, failed login detection, IP-based event correlation, brute-force detection, and basic SOC alerting.

### Real Log Usage

On Kali Linux, authentication logs are commonly located at:

/var/log/auth.log

To analyze an authorized real log file, change LOG_FILE in the Python script to the appropriate log file path.

### Disclaimer

This tool is intended for educational purposes and authorized security log analysis only. Detection alerts are indicators requiring further investigation.
