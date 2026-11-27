
# Day 22 - HTTP Security Headers Analyzer

## SQROCK Cybersecurity Internship - Phase 2

### Objective
Develop a Python-based security headers analyzer that checks HTTP response headers and identifies missing security configurations.

### Features
- HTTP response inspection
- Security header detection
- Missing header identification
- Security risk classification
- Automated security report generation

### Security Headers Checked

1. Content-Security-Policy (CSP)
2. X-Frame-Options
3. X-Content-Type-Options
4. Strict-Transport-Security (HSTS)
5. Referrer-Policy
6. Permissions-Policy

### Technologies
- Python 3
- HTTP Requests
- Web Security
- HTTP Response Headers

### How to Run

Run the Python script:

python security_headers.py

Enter the target URL when prompted.

The analyzer checks the response headers and generates a security report.

### Test Results

Target: http://127.0.0.1:8000

- HTTP Status Code: 404
- Security Headers Present: 0
- Missing Headers: 5
- Not Applicable: 1 (HSTS over HTTP)

### Output

security_report.txt

### Learning Outcomes
- Understanding HTTP security headers
- Learning web application security configurations
- Identifying missing security protections
- Understanding HTTPS and HSTS
- Automating security checks using Python

### Disclaimer
This project is intended for educational purposes and authorized security testing only.
