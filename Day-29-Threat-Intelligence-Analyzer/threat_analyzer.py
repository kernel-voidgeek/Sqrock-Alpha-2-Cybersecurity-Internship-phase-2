
import csv
import ipaddress
import os
from datetime import datetime

IP_FILE = "ip_list.txt"
FEED_FILE = "threat_feed.csv"
REPORT_FILE = "threat_report.txt"


def create_sample_files():

    if not os.path.exists(IP_FILE):

        sample_ips = [
            "192.168.1.50",
            "10.0.0.25",
            "8.8.8.8",
            "185.199.108.153",
            "203.0.113.45",
            "192.0.2.100",
            "999.999.999.999"
        ]

        with open(
            IP_FILE, "w", encoding="utf-8"
        ) as file:

            file.write("\n".join(sample_ips))

        print("[+] Sample IP list created.")

    if not os.path.exists(FEED_FILE):

        sample_feed = [
            {
                "ip_address": "192.168.1.50",
                "threat_type": "Simulated Brute Force",
                "confidence": "95",
                "source": "Training Feed"
            },
            {
                "ip_address": "10.0.0.25",
                "threat_type": "Simulated Suspicious Activity",
                "confidence": "80",
                "source": "Training Feed"
            },
            {
                "ip_address": "203.0.113.45",
                "threat_type": "Simulated Port Scanning",
                "confidence": "75",
                "source": "Training Feed"
            }
        ]

        with open(
            FEED_FILE, "w",
            newline="", encoding="utf-8"
        ) as file:

            writer = csv.DictWriter(
                file,
                fieldnames=[
                    "ip_address",
                    "threat_type",
                    "confidence",
                    "source"
                ]
            )

            writer.writeheader()
            writer.writerows(sample_feed)

        print("[+] Sample threat feed created.")


def load_threat_feed():

    threat_database = {}

    with open(
        FEED_FILE, "r",
        newline="", encoding="utf-8"
    ) as file:

        reader = csv.DictReader(file)

        for row in reader:

            try:

                ip = str(
                    ipaddress.ip_address(
                        row["ip_address"].strip()
                    )
                )

                confidence = int(row["confidence"])

                if not 0 <= confidence <= 100:
                    continue

                threat_database[ip] = {
                    "threat_type": row["threat_type"],
                    "confidence": confidence,
                    "source": row["source"]
                }

            except (ValueError, KeyError):
                print(
                    f"[!] Invalid threat feed entry: {row}"
                )

    return threat_database


def analyze_ip(ip, threat_database):

    try:

        address = ipaddress.ip_address(ip.strip())

    except ValueError:

        return {
            "ip": ip,
            "status": "INVALID",
            "category": "Invalid IP",
            "risk": "UNKNOWN",
            "details": "Invalid IP address format"
        }

    normalized_ip = str(address)

    if address.is_loopback:

        return {
            "ip": normalized_ip,
            "status": "VALID",
            "category": "Loopback",
            "risk": "INFO",
            "details": "Local loopback address"
        }

    if address.is_private:

        return {
            "ip": normalized_ip,
            "status": "VALID",
            "category": "Private IP",
            "risk": "INFO",
            "details": "Private network address"
        }

    if not address.is_global:

        return {
            "ip": normalized_ip,
            "status": "VALID",
            "category": "Special-purpose IP",
            "risk": "INFO",
            "details": "Non-global or reserved address"
        }

    if normalized_ip in threat_database:

        threat = threat_database[normalized_ip]

        return {
            "ip": normalized_ip,
            "status": "VALID",
            "category": "Threat Feed Match",
            "risk": "HIGH",
            "details": threat["threat_type"],
            "confidence": threat["confidence"],
            "source": threat["source"]
        }

    return {
        "ip": normalized_ip,
        "status": "VALID",
        "category": "Public IP",
        "risk": "UNKNOWN",
        "details": "Not found in local threat feed"
    }


def generate_report(results):

    high = sum(
        1 for item in results
        if item["risk"] == "HIGH"
    )

    invalid = sum(
        1 for item in results
        if item["status"] == "INVALID"
    )

    print("\n" + "=" * 65)
    print("SQROCK CYBERSECURITY - DAY 29")
    print("THREAT INTELLIGENCE ANALYZER")
    print("=" * 65)

    for item in results:

        print(
            f"\nIP Address: {item['ip']}"
        )

        print(
            f"Category: {item['category']}"
        )

        print(
            f"Risk: {item['risk']}"
        )

        print(
            f"Details: {item['details']}"
        )

        if "confidence" in item:

            print(
                f"Feed Confidence: {item['confidence']}%"
            )

            print(
                f"Feed Source: {item['source']}"
            )

    print("\n" + "=" * 65)
    print("THREAT ANALYSIS SUMMARY")
    print("=" * 65)

    print(f"Total IPs analyzed: {len(results)}")
    print(f"Threat feed matches: {high}")
    print(f"Invalid IP addresses: {invalid}")

    print(
        f"Unmatched/Unclassified: "
        f"{len(results) - high - invalid}"
    )

    save_report(results, high, invalid)


def save_report(results, high, invalid):

    with open(
        REPORT_FILE, "w", encoding="utf-8"
    ) as file:

        file.write(
            "SQROCK CYBERSECURITY - DAY 29\n"
        )

        file.write(
            "THREAT INTELLIGENCE ANALYZER\n"
        )

        file.write("=" * 65 + "\n")

        file.write(
            f"Analysis Time: {datetime.now()}\n\n"
        )

        file.write("IP ANALYSIS RESULTS\n")
        file.write("-" * 65 + "\n")

        for item in results:

            file.write(
                f"\nIP Address: {item['ip']}\n"
            )

            file.write(
                f"Status: {item['status']}\n"
            )

            file.write(
                f"Category: {item['category']}\n"
            )

            file.write(
                f"Risk: {item['risk']}\n"
            )

            file.write(
                f"Details: {item['details']}\n"
            )

            if "confidence" in item:

                file.write(
                    f"Feed Confidence: "
                    f"{item['confidence']}%\n"
                )

                file.write(
                    f"Feed Source: {item['source']}\n"
                )

        file.write("\nTHREAT SUMMARY\n")
        file.write("-" * 65 + "\n")

        file.write(
            f"Total IPs analyzed: {len(results)}\n"
        )

        file.write(
            f"Threat feed matches: {high}\n"
        )

        file.write(
            f"Invalid IP addresses: {invalid}\n"
        )

        file.write(
            "Note: Unmatched IPs are not verified safe.\n"
        )

        file.write("=" * 65 + "\n")

    print(
        f"\n[+] Report saved to {REPORT_FILE}"
    )


def main():

    print("=" * 65)
    print("SQROCK CYBERSECURITY - DAY 29")
    print("THREAT INTELLIGENCE ANALYZER")
    print("=" * 65)

    create_sample_files()

    threat_database = load_threat_feed()

    print(
        f"\n[*] Loaded {len(threat_database)} "
        f"threat intelligence indicators"
    )

    results = []

    with open(
        IP_FILE, "r", encoding="utf-8"
    ) as file:

        ips = [
            line.strip()
            for line in file
            if line.strip()
        ]

    print(f"[*] Loaded {len(ips)} IP addresses")
    print("[*] Analyzing IP addresses...\n")

    for ip in ips:

        result = analyze_ip(ip, threat_database)

        results.append(result)

        if result["risk"] == "HIGH":

            print(
                f"[!] THREAT MATCH | {result['ip']} "
                f"| {result['details']}"
            )

        elif result["status"] == "INVALID":

            print(
                f"[-] INVALID IP | {ip}"
            )

        else:

            print(
                f"[+] ANALYZED | {result['ip']} "
                f"| {result['category']}"
            )

    generate_report(results)


if __name__ == "__main__":
    main()
