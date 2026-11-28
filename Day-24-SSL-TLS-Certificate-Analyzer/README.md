
# Day 24 - SSL/TLS Certificate Analyzer

## SQROCK Cybersecurity Internship - Phase 2

### Objective

A Python-based SSL/TLS certificate analyzer that retrieves certificate information from HTTPS websites and checks certificate validity and expiration.

### Features

- SSL/TLS connection establishment
- Certificate subject identification
- Certificate issuer identification
- Certificate validity date analysis
- Expiration countdown
- Certificate status classification
- TLS protocol identification
- Cipher suite information
- Subject Alternative Name extraction
- Automatic report generation

### Technologies

- Python 3
- ssl
- socket
- datetime

### How to Run

1. Download or clone the project.
2. Open the project directory in a terminal.
3. Run:

   python ssl_analyzer.py

4. Enter the domain name when prompted.

### Example

Input:

google.com

The tool establishes a TLS connection and retrieves certificate information.

### Output

The generated report is saved as:

ssl_report.txt

### Security Learning

This project demonstrates TLS connections, certificate validation, certificate expiration monitoring, encryption protocols, and certificate authority information.

### Disclaimer

This tool is intended for educational purposes and authorized security analysis.
