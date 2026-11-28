
import re
import os
from collections import Counter
from datetime import datetime

LOG_FILE = "sample_auth.log"
OUTPUT_FILE = "login_security_report.txt"

# Alert threshold
THRESHOLD = 5


def create_sample_logs():

    sample_data = """Nov 27 10:10:01 kali sshd[1001]: Failed password for invalid user admin from 192.168.1.50 port 51234 ssh2
Nov 27 10:10:03 kali sshd[1002]: Failed password for root from 192.168.1.50 port 51235 ssh2
Nov 27 10:10:05 kali sshd[1003]: Failed password for admin from 192.168.1.50 port 51236 ssh2
Nov 27 10:10:07 kali sshd[1004]: Failed password for test from 192.168.1.50 port 51237 ssh2
Nov 27 10:10:09 kali sshd[1005]: Failed password for user from 192.168.1.50 port 51238 ssh2
Nov 27 10:10:11 kali sshd[1006]: Failed password for guest from 192.168.1.50 port 51239 ssh2
Nov 27 10:11:01 kali sshd[1007]: Failed password for invalid user support from 10.0.0.25 port 51240 ssh2
Nov 27 10:11:05 kali sshd[1008]: Failed password for test from 10.0.0.25 port 51241 ssh2
Nov 27 10:12:01 kali sshd[1009]: Accepted password for adam from 192.168.1.20 port 51242 ssh2
"""

    with open(LOG_FILE, "w", encoding="utf-8") as file:
        file.write(sample_data)

    print("[+] Sample authentication log created.")


def analyze_logs():

    failed_attempts = Counter()
    successful_attempts = Counter()

    total_failed = 0
    total_successful = 0

    failed_pattern = re.compile(
        r"Failed password for (?:invalid user )?.*? "
        r"from (\d{1,3}(?:\.\d{1,3}){3})"
    )

    success_pattern = re.compile(
        r"Accepted password for .*? "
        r"from (\d{1,3}(?:\.\d{1,3}){3})"
    )

    print("\n[*] Reading authentication logs...")
    print("[*] Analyzing login events...\n")

    with open(LOG_FILE, "r", encoding="utf-8") as file:

        for line_number, line in enumerate(file, start=1):

            failed_match = failed_pattern.search(line)
            success_match = success_pattern.search(line)

            if failed_match:

                ip = failed_match.group(1)

                failed_attempts[ip] += 1
                total_failed += 1

                print(
                    f"[!] Failed login | "
                    f"IP: {ip} | Line: {line_number}"
                )

            elif success_match:

                ip = success_match.group(1)

                successful_attempts[ip] += 1
                total_successful += 1

                print(
                    f"[+] Successful login | "
                    f"IP: {ip} | Line: {line_number}"
                )

    return (
        failed_attempts,
        successful_attempts,
        total_failed,
        total_successful
    )


def generate_report(
    failed_attempts,
    successful_attempts,
    total_failed,
    total_successful
):

    suspicious_ips = {
        ip: count
        for ip, count in failed_attempts.items()
        if count >= THRESHOLD
    }

    print("\n" + "=" * 65)
    print("       SQROCK CYBERSECURITY - DAY 26")
    print("       FAILED LOGIN ATTEMPT DETECTOR")
    print("=" * 65)

    print("\nAUTHENTICATION ANALYSIS")

    print("-" * 65)

    print(f"Total Failed Logins     : {total_failed}")
    print(f"Total Successful Logins : {total_successful}")
    print(f"Unique Source IPs       : {len(failed_attempts)}")
    print(f"Suspicious IPs          : {len(suspicious_ips)}")

    print("\nFAILED LOGIN SUMMARY")

    print("-" * 65)

    for ip, count in failed_attempts.items():

        print(f"IP: {ip} | Failed Attempts: {count}")

    print("\nSECURITY ALERTS")

    print("-" * 65)

    if suspicious_ips:

        for ip, count in suspicious_ips.items():

            print(
                f"[!] POTENTIAL BRUTE-FORCE ACTIVITY\n"
                f"    Source IP: {ip}\n"
                f"    Failed Attempts: {count}\n"
            )

    else:

        print("[+] No IP reached the alert threshold.")

    print("=" * 65)

    save_report(
        failed_attempts,
        successful_attempts,
        total_failed,
        total_successful,
        suspicious_ips
    )


def save_report(
    failed_attempts,
    successful_attempts,
    total_failed,
    total_successful,
    suspicious_ips
):

    with open(
        OUTPUT_FILE,
        "w",
        encoding="utf-8"
    ) as file:

        file.write("SQROCK CYBERSECURITY - DAY 26\n")
        file.write("FAILED LOGIN ATTEMPT DETECTOR\n")
        file.write("=" * 65 + "\n")

        file.write(
            f"Analysis Time: {datetime.now()}\n\n"
        )

        file.write("AUTHENTICATION SUMMARY\n")
        file.write("-" * 65 + "\n")

        file.write(
            f"Total Failed Logins: {total_failed}\n"
        )

        file.write(
            f"Total Successful Logins: {total_successful}\n"
        )

        file.write(
            f"Unique Source IPs: {len(failed_attempts)}\n"
        )

        file.write(
            f"Alert Threshold: {THRESHOLD}\n\n"
        )

        file.write("FAILED LOGIN DETAILS\n")
        file.write("-" * 65 + "\n")

        for ip, count in failed_attempts.items():

            file.write(
                f"IP Address: {ip}\n"
                f"Failed Attempts: {count}\n\n"
            )

        file.write("SUCCESSFUL LOGIN DETAILS\n")
        file.write("-" * 65 + "\n")

        for ip, count in successful_attempts.items():

            file.write(
                f"IP Address: {ip}\n"
                f"Successful Attempts: {count}\n\n"
            )

        file.write("SECURITY ALERTS\n")
        file.write("-" * 65 + "\n")

        if suspicious_ips:

            for ip, count in suspicious_ips.items():

                file.write(
                    "[!] POTENTIAL BRUTE-FORCE ACTIVITY\n"
                )

                file.write(
                    f"Source IP: {ip}\n"
                )

                file.write(
                    f"Failed Attempts: {count}\n\n"
                )

        else:

            file.write(
                "No IP reached the alert threshold.\n"
            )

        file.write("=" * 65 + "\n")

    print(f"\n[+] Report saved to {OUTPUT_FILE}")


def main():

    print("=" * 65)
    print("SQROCK CYBERSECURITY - DAY 26")
    print("FAILED LOGIN ATTEMPT DETECTOR")
    print("=" * 65)

    if not os.path.exists(LOG_FILE):

        create_sample_logs()

    results = analyze_logs()

    generate_report(*results)


if __name__ == "__main__":
    main()
