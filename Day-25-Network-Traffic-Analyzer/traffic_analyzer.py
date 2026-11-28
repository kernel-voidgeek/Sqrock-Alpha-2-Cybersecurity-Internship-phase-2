
from scapy.all import (
    sniff,
    IP,
    IPv6,
    TCP,
    UDP,
    ICMP,
    DNS,
    DNSQR
)

from collections import Counter
from datetime import datetime
import socket

# SQROCK Cybersecurity - Day 25
# Network Traffic Analyzer

OUTPUT_FILE = "traffic_report.txt"
PACKET_LIMIT = 30
CAPTURE_TIMEOUT = 30

protocol_counts = Counter()
packet_records = []
dns_queries = []


def get_protocol(packet):

    if DNS in packet:
        return "DNS"

    elif TCP in packet:
        return "TCP"

    elif UDP in packet:
        return "UDP"

    elif ICMP in packet:
        return "ICMP"

    elif IPv6 in packet:
        return "IPv6"

    elif IP in packet:
        return "IP"

    return "OTHER"


def analyze_packet(packet):

    protocol = get_protocol(packet)
    protocol_counts[protocol] += 1

    source_ip = "Unknown"
    destination_ip = "Unknown"

    source_port = "-"
    destination_port = "-"

    tcp_flags = "-"

    if IP in packet:

        source_ip = packet[IP].src
        destination_ip = packet[IP].dst

    elif IPv6 in packet:

        source_ip = packet[IPv6].src
        destination_ip = packet[IPv6].dst

    if TCP in packet:

        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport

        tcp_flags = str(packet[TCP].flags)

    elif UDP in packet:

        source_port = packet[UDP].sport
        destination_port = packet[UDP].dport

    record = {
        "protocol": protocol,
        "source": source_ip,
        "destination": destination_ip,
        "source_port": source_port,
        "destination_port": destination_port,
        "tcp_flags": tcp_flags
    }

    packet_records.append(record)

    print(
        f"[{protocol}] "
        f"{source_ip}:{source_port} -> "
        f"{destination_ip}:{destination_port}"
    )

    if TCP in packet and tcp_flags != "-":

        print(f"    TCP Flags: {tcp_flags}")

    # Detect DNS queries

    if DNS in packet and DNSQR in packet:

        try:

            query = packet[DNSQR].qname.decode(
                "utf-8",
                errors="replace"
            ).rstrip(".")

            dns_queries.append(query)

            print(f"    DNS Query: {query}")

        except Exception:

            print("    DNS Query: Unable to decode")


def save_report():

    with open(
        OUTPUT_FILE,
        "w",
        encoding="utf-8"
    ) as file:

        file.write("SQROCK CYBERSECURITY - DAY 25\n")
        file.write("NETWORK TRAFFIC ANALYZER\n")
        file.write("=" * 70 + "\n")

        file.write(
            f"Capture Time: {datetime.now()}\n"
        )

        file.write(
            f"Total Packets: {len(packet_records)}\n\n"
        )

        file.write("PROTOCOL SUMMARY\n")
        file.write("-" * 70 + "\n")

        for protocol, count in protocol_counts.items():

            file.write(
                f"{protocol}: {count}\n"
            )

        file.write("\nPACKET DETAILS\n")
        file.write("-" * 70 + "\n")

        for index, record in enumerate(
            packet_records,
            start=1
        ):

            file.write(f"\nPacket {index}\n")

            file.write(
                f"Protocol: {record['protocol']}\n"
            )

            file.write(
                f"Source IP: {record['source']}\n"
            )

            file.write(
                f"Destination IP: {record['destination']}\n"
            )

            file.write(
                f"Source Port: {record['source_port']}\n"
            )

            file.write(
                f"Destination Port: {record['destination_port']}\n"
            )

            file.write(
                f"TCP Flags: {record['tcp_flags']}\n"
            )

        file.write("\nDNS QUERIES\n")
        file.write("-" * 70 + "\n")

        if dns_queries:

            for query in dns_queries:

                file.write(f"{query}\n")

        else:

            file.write("No DNS queries captured.\n")

        file.write("\nCAPTURE SUMMARY\n")
        file.write("-" * 70 + "\n")

        file.write(
            f"Total Packets: {len(packet_records)}\n"
        )

        file.write(
            f"Unique DNS Queries: {len(set(dns_queries))}\n"
        )

    print(f"\n[+] Report saved to {OUTPUT_FILE}")


def main():

    print("=" * 70)
    print("SQROCK CYBERSECURITY - DAY 25")
    print("NETWORK TRAFFIC ANALYZER")
    print("=" * 70)

    print(f"\nPacket Limit: {PACKET_LIMIT}")
    print(f"Capture Timeout: {CAPTURE_TIMEOUT} seconds")

    print("\n[*] Starting packet capture...")
    print("[*] Generate some traffic by browsing a website.")
    print("[*] Press CTRL+C to stop early.\n")

    try:

        sniff(
            filter="ip or ip6",
            prn=analyze_packet,
            count=PACKET_LIMIT,
            timeout=CAPTURE_TIMEOUT,
            store=False
        )

    except KeyboardInterrupt:

        print("\n[!] Capture stopped by user.")

    except Exception as error:

        print(f"\n[!] Capture error: {error}")

        print(
            "[!] Check permissions, interface availability "
            "and packet capture support."
        )

        return

    print("\n" + "=" * 70)
    print("NETWORK TRAFFIC ANALYSIS SUMMARY")
    print("=" * 70)

    print(f"Total packets captured: {len(packet_records)}")

    print("\nProtocol Distribution:")

    for protocol, count in protocol_counts.items():

        print(f"{protocol}: {count}")

    print(f"\nDNS queries detected: {len(dns_queries)}")

    save_report()


if __name__ == "__main__":
    main()
