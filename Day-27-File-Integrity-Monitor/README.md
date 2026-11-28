
# Day 27 - File Integrity Monitoring System

## SQROCK Cybersecurity Internship - Phase 2

### Objective

A Python-based File Integrity Monitoring (FIM) tool that uses SHA-256 hashing to detect unauthorized file modifications, additions, and deletions.

### Features

- SHA-256 file hashing
- Trusted baseline creation
- File modification detection
- New file detection
- Deleted file detection
- Baseline comparison
- Automatic security report generation

### Technologies

- Python 3
- hashlib
- os
- json
- datetime

### How to Run

Run the following command:

python integrity_monitor.py

### Usage

Option 1:
Create a trusted baseline of monitored files.

Option 2:
Compare current file hashes with the original baseline.

### Testing

1. Create the original baseline.
2. Verify unchanged files.
3. Modify sample.txt.
4. Create a new file.
5. Delete a monitored file.
6. Run integrity verification after each change.

### Output Files

- baseline.json
- integrity_results.txt

### Security Learning

This project demonstrates cryptographic hashing, file integrity verification, baseline comparison, file modification detection, and basic security monitoring.

### Security Note

The baseline should be stored securely with restricted write permissions. If an attacker can modify both monitored files and the baseline, the integrity checks can be bypassed.

### Disclaimer

This project is intended for educational purposes and authorized file integrity monitoring.
