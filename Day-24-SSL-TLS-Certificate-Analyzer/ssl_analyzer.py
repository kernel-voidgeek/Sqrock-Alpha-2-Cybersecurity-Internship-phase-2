
import ssl
import socket
from datetime import datetime

# SQROCK Cybersecurity - Day 24
# SSL/TLS Certificate Analyzer

OUTPUT_FILE = "ssl_report.txt"
PORT = 443
TIMEOUT = 10


def analyze_certificate(domain):

    print("\n[*] Connecting to server...")
    print("[*] Performing TLS handshake...")

    context = ssl.create_default_context()

    try:

        with socket.create_connection(
            (domain, PORT),
            timeout=TIMEOUT
        ) as connection:

            with context.wrap_socket(
                connection,
                server_hostname=domain
            ) as secure_socket:

                certificate = secure_socket.getpeercert()

                protocol = secure_socket.version()
                cipher = secure_socket.cipher()

    except ssl.SSLCertVerificationError as error:

        print(f"\n[!] Certificate verification failed: {error}")
        return None

    except socket.gaierror as error:

        print(f"\n[!] DNS resolution failed: {error}")
        return None

    except socket.timeout:

        print("\n[!] Connection timed out.")
        return None

    except ConnectionRefusedError:

        print("\n[!] Connection refused.")
        return None

    except Exception as error:

        print(f"\n[!] Error: {error}")
        return None

    # Certificate information

    subject = certificate.get("subject", ())
    issuer = certificate.get("issuer", ())

    subject_name = "Unknown"
    issuer_name = "Unknown"

    for group in subject:

        for key, value in group:

            if key == "commonName":
                subject_name = value

    for group in issuer:

        for key, value in group:

            if key == "commonName":
                issuer_name = value

    valid_from = certificate.get("notBefore")
    valid_until = certificate.get("notAfter")

    # Convert certificate dates

    start_timestamp = ssl.cert_time_to_seconds(valid_from)
    expiry_timestamp = ssl.cert_time_to_seconds(valid_until)

    current_timestamp = datetime.now().timestamp()

    days_remaining = int(
        (expiry_timestamp - current_timestamp) / 86400
    )

    if days_remaining < 0:

        status = "EXPIRED"

    elif days_remaining <= 30:

        status = "EXPIRING SOON"

    else:

        status = "VALID"

    # Subject Alternative Names

    san_list = certificate.get("subjectAltName", [])

    domains = []

    for name_type, name in san_list:

        if name_type == "DNS":
            domains.append(name)

    # Display results

    print("\n" + "=" * 65)
    print("       SQROCK CYBERSECURITY - DAY 24")
    print("       SSL/TLS CERTIFICATE ANALYZER")
    print("=" * 65)

    print(f"\nTarget Domain : {domain}")
    print(f"Certificate  : {subject_name}")
    print(f"Issuer       : {issuer_name}")
    print(f"Valid From   : {valid_from}")
    print(f"Valid Until  : {valid_until}")
    print(f"Days Remaining: {days_remaining}")
    print(f"Status       : {status}")

    print("-" * 65)

    print(f"TLS Protocol : {protocol}")

    if cipher:

        print(f"Cipher Suite : {cipher[0]}")
        print(f"Encryption  : {cipher[1]} bits")

    print("-" * 65)

    print("[+] Subject Alternative Names")

    if domains:

        for name in domains:
            print(f"    {name}")

    else:

        print("    No DNS names found")

    print("=" * 65)

    return {
        "domain": domain,
        "subject": subject_name,
        "issuer": issuer_name,
        "valid_from": valid_from,
        "valid_until": valid_until,
        "days_remaining": days_remaining,
        "status": status,
        "protocol": protocol,
        "cipher": cipher,
        "domains": domains
    }


def save_report(results):

    if results is None:
        return

    with open(
        OUTPUT_FILE,
        "w",
        encoding="utf-8"
    ) as file:

        file.write("SQROCK CYBERSECURITY - DAY 24\n")
        file.write("SSL/TLS CERTIFICATE ANALYZER\n")
        file.write("=" * 65 + "\n")

        file.write(
            f"Scan Time: {datetime.now()}\n"
        )

        file.write(
            f"Target Domain: {results['domain']}\n\n"
        )

        file.write("CERTIFICATE INFORMATION\n")
        file.write("-" * 65 + "\n")

        file.write(
            f"Subject: {results['subject']}\n"
        )

        file.write(
            f"Issuer: {results['issuer']}\n"
        )

        file.write(
            f"Valid From: {results['valid_from']}\n"
        )

        file.write(
            f"Valid Until: {results['valid_until']}\n"
        )

        file.write(
            f"Days Remaining: {results['days_remaining']}\n"
        )

        file.write(
            f"Certificate Status: {results['status']}\n\n"
        )

        file.write("CONNECTION INFORMATION\n")
        file.write("-" * 65 + "\n")

        file.write(
            f"TLS Protocol: {results['protocol']}\n"
        )

        if results["cipher"]:

            file.write(
                f"Cipher Suite: {results['cipher'][0]}\n"
            )

            file.write(
                f"Encryption Bits: {results['cipher'][1]}\n"
            )

        file.write("\nSUBJECT ALTERNATIVE NAMES\n")
        file.write("-" * 65 + "\n")

        if results["domains"]:

            for domain in results["domains"]:

                file.write(f"{domain}\n")

        else:

            file.write("No DNS names found\n")

        file.write("=" * 65 + "\n")

    print(f"\n[+] Report saved to {OUTPUT_FILE}")


def main():

    print("=" * 65)
    print("SQROCK CYBERSECURITY - DAY 24")
    print("SSL/TLS CERTIFICATE ANALYZER")
    print("=" * 65)

    domain = input(
        "\nEnter domain name: "
    ).strip()

    if not domain:

        print("[!] Domain cannot be empty.")
        return

    results = analyze_certificate(domain)

    save_report(results)


if __name__ == "__main__":
    main()
