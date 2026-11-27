
# Day 20 - Web Directory Scanner

## SQROCK Cybersecurity Internship - Phase 2

### Objective
Develop a Python-based web directory scanner that checks whether specified directories and files are accessible on a target web server.

### Features
- Automated directory scanning
- Wordlist-based path discovery
- HTTP status code detection
- Response size identification
- Accessible directory detection
- 404 Not Found response identification
- Automatic scan result generation

### Technologies
- Python 3
- urllib
- HTTP
- Localhost HTTP Server

### Project Files
- scanner.py
- wordlist.txt
- target_site/
- scan_results.txt

### How to Run

1. Start the local HTTP server.
2. Run the Python scanner:

python scanner.py

3. The scanner checks paths from wordlist.txt.
4. Results are saved in scan_results.txt.

### Test Results
- Total paths checked: 10
- Accessible paths: 2
- Not found paths: 8
- Accessible directories: /admin and /login
- HTTP response for accessible paths: 200

### Learning Outcomes
- Understanding HTTP response codes
- Learning directory enumeration
- Understanding web server responses
- Automating security testing using Python

### Disclaimer
This project is intended for educational purposes and authorized security testing only.
