
# Day 25 - Network Traffic Analyzer

## SQROCK Cybersecurity Internship - Phase 2

### Objective

A Python-based network traffic analyzer that captures live packets and identifies network protocols, IP addresses, ports, TCP flags, and DNS queries.

### Features

- Live network packet capture
- TCP, UDP and ICMP identification
- IPv4 and IPv6 address extraction
- Source and destination port identification
- TCP flag detection
- DNS query detection
- Protocol distribution summary
- Automatic text report generation

### Technologies

- Python 3
- Scapy
- socket
- collections
- datetime

### Installation

Install Scapy on Kali Linux:

sudo apt update

sudo apt install python3-scapy -y

### How to Run

Navigate to the project folder:

cd Day-25-Network-Traffic-Analyzer

Run:

sudo python3 traffic_analyzer.py

### Testing

Generate network traffic using:

ping -c 4 google.com

curl https://example.com

### Output

The analyzer generates:

traffic_report.txt

### Security Learning

This project demonstrates packet capture, protocol identification, network monitoring, DNS analysis, and basic TCP connection analysis.

### Disclaimer

This tool is intended for educational purposes and authorized network monitoring only.
