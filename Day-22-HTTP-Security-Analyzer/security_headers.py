
import urllib.request
import urllib.error
from urllib.parse import urlparse
from datetime import datetime


OUTPUT_FILE = "security_report.txt"
TIMEOUT = 10

SECURITY_HEADERS = {
    "Content-Security-Policy": {
        "risk": "HIGH",
        "description": "Helps prevent XSS and content injection."
    },
    "X-Frame-Options": {
        "risk": "MEDIUM",
        "description": "Helps prevent clickjacking."
    },
    "X-Content-Type-Options": {
        "risk": "MEDIUM",
        "description": "Prevents MIME-type sniffing."
    },
    "Strict-Transport-Security": {
        "risk": "HIGH",
        "description": "Enforces HTTPS connections."
    },
    "Referrer-Policy": {
        "risk": "LOW",
        "description": "Controls referrer information."
    },
    "Permissions-Policy": {
        "risk": "LOW",
        "description": "Controls browser feature permissions."
    }
}


def validate_url(url):

    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https"):
        return False

    if not parsed.hostname:
        return False

    return True


def analyze_headers(url):

    findings = []
    present_count = 0

    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "SQROCK-Security-Analyzer/1.0"
        }
    )

    print("\n[*] Connecting to target...")
    
    try:

        with urllib.request.urlopen(
            request,
            timeout=TIMEOUT
        ) as response:

            status_code = response.status
            headers = response.headers
            final_url = response.geturl()

    except urllib.error.HTTPError as error:

        status_code = error.code
        headers = error.headers
        final_url = error.geturl()

        print(f"[!] HTTP response: {status_code}")

    except urllib.error.URLError as error:

        print(f"[!] Connection failed: {error.reason}")
        return None

    except TimeoutError:

        print("[!] Request timed out.")
        return None

    print("\n" + "=" * 65)
    print("       SQROCK CYBERSECURITY - DAY 22")
    print("       HTTP SECURITY HEADERS ANALYZER")
    print("=" * 65)

    print(f"\nTarget URL : {final_url}")
    print(f"HTTP Status: {status_code}")
    print("-" * 65)

    is_https = urlparse(final_url).scheme == "https"

    for header, details in SECURITY_HEADERS.items():

        value = headers.get(header)

        # HSTS is meaningful only over HTTPS
        if header == "Strict-Transport-Security" and not is_https:

            status = "N/A - HTTPS REQUIRED"

            print(f"[-] {header}")
            print(f"    Status: {status}\n")

            findings.append({
                "header": header,
                "status": status,
                "risk": "N/A",
                "value": "Not evaluated over HTTP",
                "description": details["description"]
            })

            continue

        if value:

            status = "PRESENT"
            present_count += 1

            print(f"[+] {header}")
            print(f"    Status: PRESENT")
            print(f"    Value : {value}\n")

        else:

            status = "MISSING"

            print(f"[!] {header}")
            print(f"    Status: MISSING")
            print(f"    Risk  : {details['risk']}\n")

        findings.append({
            "header": header,
            "status": status,
            "risk": details["risk"],
            "value": value if value else "Not configured",
            "description": details["description"]
        })

    return {
        "url": final_url,
        "http_status": status_code,
        "findings": findings,
        "present": present_count
    }


def generate_report(results):

    if results is None:
        return

    findings = results["findings"]

    missing = sum(
        1 for item in findings
        if item["status"] == "MISSING"
    )

    not_applicable = sum(
        1 for item in findings
        if item["status"] == "N/A - HTTPS REQUIRED"
    )

    print("=" * 65)
    print("SECURITY ASSESSMENT SUMMARY")
    print("=" * 65)

    print(f"Headers checked : {len(findings)}")
    print(f"Headers present : {results['present']}")
    print(f"Headers missing : {missing}")
    print(f"Not applicable  : {not_applicable}")

    with open(OUTPUT_FILE, "w", encoding="utf-8") as file:

        file.write("SQROCK CYBERSECURITY - DAY 22\n")
        file.write("HTTP SECURITY HEADERS REPORT\n")
        file.write("=" * 65 + "\n")

        file.write(f"Scan Time: {datetime.now()}\n")
        file.write(f"Target: {results['url']}\n")
        file.write(f"HTTP Status: {results['http_status']}\n\n")

        for item in findings:

            file.write(f"Header: {item['header']}\n")
            file.write(f"Status: {item['status']}\n")
            file.write(f"Risk: {item['risk']}\n")
            file.write(f"Value: {item['value']}\n")
            file.write(
                f"Description: {item['description']}\n"
            )
            file.write("-" * 65 + "\n")

        file.write("\nSECURITY SUMMARY\n")
        file.write(f"Headers checked: {len(findings)}\n")
        file.write(f"Headers present: {results['present']}\n")
        file.write(f"Headers missing: {missing}\n")
        file.write(f"Not applicable: {not_applicable}\n")

    print(f"\n[+] Report saved to {OUTPUT_FILE}")


def main():

    print("=" * 65)
    print("SQROCK CYBERSECURITY - DAY 22")
    print("HTTP SECURITY HEADERS ANALYZER")
    print("=" * 65)

    target_url = input(
        "\nEnter target URL: "
    ).strip()

    if not validate_url(target_url):

        print("[!] Invalid URL. Use HTTP or HTTPS.")
        return

    results = analyze_headers(target_url)

    generate_report(results)


if __name__ == "__main__":
    main()
