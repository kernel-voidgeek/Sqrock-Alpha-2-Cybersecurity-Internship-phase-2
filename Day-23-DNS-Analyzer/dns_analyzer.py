
import socket
import re
from datetime import datetime

# SQROCK Cybersecurity - Day 23
# DNS Lookup and Domain Resolution Analyzer

OUTPUT_FILE = "dns_results.txt"


def validate_domain(domain):

    domain = domain.strip().lower()

    # Basic domain format validation
    pattern = r"^(?=.{1,253}$)(?:[a-zA-Z0-9-]{1,63}\.)*[a-zA-Z0-9-]{1,63}$"

    if re.match(pattern, domain):
        return True

    return False


def resolve_domain(domain):

    ipv4_addresses = set()
    ipv6_addresses = set()

    try:

        results = socket.getaddrinfo(
            domain,
            None,
            socket.AF_UNSPEC,
            socket.SOCK_STREAM
        )

        for result in results:

            address_family = result[0]
            ip_address = result[4][0]

            if address_family == socket.AF_INET:
                ipv4_addresses.add(ip_address)

            elif address_family == socket.AF_INET6:
                ipv6_addresses.add(ip_address)

    except socket.gaierror as error:

        print(f"[!] DNS resolution failed: {error}")

    return sorted(ipv4_addresses), sorted(ipv6_addresses)


def reverse_dns_lookup(ip_address):

    try:

        hostname = socket.gethostbyaddr(ip_address)

        return hostname[0]

    except socket.herror:

        return "No reverse DNS record found"

    except socket.gaierror:

        return "Reverse lookup failed"


def analyze_domain(domain):

    print("\n[*] Performing DNS resolution...")
    
    ipv4, ipv6 = resolve_domain(domain)

    print("\n" + "=" * 65)
    print("       SQROCK CYBERSECURITY - DAY 23")
    print("       DNS LOOKUP ANALYZER")
    print("=" * 65)

    print(f"\nTarget Domain : {domain}")

    print("-" * 65)

    if ipv4:

        print("[+] IPv4 Addresses Found")

        for ip in ipv4:

            print(f"    {ip}")

    else:

        print("[-] No IPv4 addresses found")

    print()

    if ipv6:

        print("[+] IPv6 Addresses Found")

        for ip in ipv6:

            print(f"    {ip}")

    else:

        print("[-] No IPv6 addresses found")

    print("-" * 65)

    all_ips = ipv4 + ipv6

    reverse_results = {}

    for ip in all_ips:

        print(f"[*] Reverse DNS lookup: {ip}")

        hostname = reverse_dns_lookup(ip)

        reverse_results[ip] = hostname

        print(f"    Hostname: {hostname}")

    print("-" * 65)

    print(f"Total IPv4 addresses: {len(ipv4)}")
    print(f"Total IPv6 addresses: {len(ipv6)}")
    print(f"Total IP addresses  : {len(all_ips)}")

    return {
        "domain": domain,
        "ipv4": ipv4,
        "ipv6": ipv6,
        "reverse": reverse_results
    }


def save_results(results):

    with open(OUTPUT_FILE, "w", encoding="utf-8") as file:

        file.write("SQROCK CYBERSECURITY - DAY 23\n")
        file.write("DNS LOOKUP ANALYZER REPORT\n")
        file.write("=" * 65 + "\n")

        file.write(
            f"Scan Time: {datetime.now()}\n"
        )

        file.write(
            f"Target Domain: {results['domain']}\n\n"
        )

        file.write("IPv4 ADDRESSES\n")
        file.write("-" * 65 + "\n")

        if results["ipv4"]:

            for ip in results["ipv4"]:
                file.write(f"{ip}\n")

        else:

            file.write("No IPv4 addresses found\n")

        file.write("\nIPv6 ADDRESSES\n")
        file.write("-" * 65 + "\n")

        if results["ipv6"]:

            for ip in results["ipv6"]:
                file.write(f"{ip}\n")

        else:

            file.write("No IPv6 addresses found\n")

        file.write("\nREVERSE DNS RESULTS\n")
        file.write("-" * 65 + "\n")

        for ip, hostname in results["reverse"].items():

            file.write(f"IP Address: {ip}\n")
            file.write(f"Hostname: {hostname}\n\n")

        file.write("=" * 65 + "\n")

        file.write(
            f"Total IPv4: {len(results['ipv4'])}\n"
        )

        file.write(
            f"Total IPv6: {len(results['ipv6'])}\n"
        )

        file.write(
            f"Total IPs: {len(results['ipv4']) + len(results['ipv6'])}\n"
        )

    print(f"\n[+] Results saved to {OUTPUT_FILE}")


def main():

    print("=" * 65)
    print("SQROCK CYBERSECURITY - DAY 23")
    print("DNS LOOKUP ANALYZER")
    print("=" * 65)

    domain = input("\nEnter domain name: ").strip()

    if not validate_domain(domain):

        print("[!] Invalid domain format.")
        return

    results = analyze_domain(domain)

    save_results(results)


if __name__ == "__main__":
    main()
