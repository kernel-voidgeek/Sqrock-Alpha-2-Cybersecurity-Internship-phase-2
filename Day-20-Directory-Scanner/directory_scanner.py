
import urllib.request
import urllib.error
from urllib.parse import urljoin
from datetime import datetime


WORDLIST = "wordlist.txt"
OUTPUT_FILE = "scan_results.txt"

TIMEOUT = 5


def scan_directory(target_url, paths):

    discovered = []
    total_checked = 0

    print("=" * 60)
    print("       SQROCK CYBERSECURITY - DAY 20")
    print("           WEB DIRECTORY SCANNER")
    print("=" * 60)

    print(f"\nTarget URL: {target_url}")
    print(f"Start Time: {datetime.now()}")
    print("-" * 60)

    for path in paths:

        path = path.strip()

        if not path:
            continue

        full_url = urljoin(target_url, path)

        total_checked += 1

        try:

            request = urllib.request.Request(
                full_url,
                headers={
                    "User-Agent": "SQROCK-DirectoryScanner/1.0"
                }
            )

            with urllib.request.urlopen(
                request,
                timeout=TIMEOUT
            ) as response:

                status_code = response.status
                content_length = response.headers.get(
                    "Content-Length", "Unknown"
                )

                print(
                    f"[+] FOUND | {path:<20} "
                    f"Status: {status_code}"
                )

                discovered.append({
                    "path": path,
                    "url": full_url,
                    "status": status_code,
                    "size": content_length
                })

        except urllib.error.HTTPError as error:

            status_code = error.code

            if status_code == 403:

                print(
                    f"[!] FORBIDDEN | {path:<20} "
                    f"Status: {status_code}"
                )

                discovered.append({
                    "path": path,
                    "url": full_url,
                    "status": status_code,
                    "size": "Unknown"
                })

            elif status_code == 404:

                print(
                    f"[-] NOT FOUND | {path:<20} "
                    f"Status: {status_code}"
                )

            else:

                print(
                    f"[!] HTTP ERROR | {path:<20} "
                    f"Status: {status_code}"
                )

        except urllib.error.URLError as error:

            print(f"[!] Connection error: {error.reason}")

        except TimeoutError:

            print(f"[!] TIMEOUT | {path}")

        except Exception as error:

            print(f"[!] Unexpected error: {error}")

    print("-" * 60)
    print(f"Total paths checked: {total_checked}")
    print(f"Accessible paths: {len(discovered)}")

    return discovered, total_checked


def save_results(discovered, total_checked, target_url):

    with open(OUTPUT_FILE, "w", encoding="utf-8") as file:

        file.write("DAY 20 - WEB DIRECTORY SCAN REPORT\n")
        file.write(f"Scan Time: {datetime.now()}\n")
        file.write(f"Target: {target_url}\n")
        file.write("=" * 60 + "\n\n")

        for result in discovered:

            file.write(f"Path: {result['path']}\n")
            file.write(f"URL: {result['url']}\n")
            file.write(f"HTTP Status: {result['status']}\n")
            file.write(f"Response Size: {result['size']}\n")
            file.write("-" * 60 + "\n")

        file.write(f"\nTotal paths checked: {total_checked}\n")
        file.write(f"Accessible paths found: {len(discovered)}\n")

    print(f"\n[+] Results saved to {OUTPUT_FILE}")


def main():

    target_url = input(
        "Enter target URL (example: http://127.0.0.1:8000/): "
    ).strip()

    if not target_url.startswith(("http://", "https://")):

        print("[!] Invalid URL. Include http:// or https://")
        return

    if not target_url.endswith("/"):
        target_url += "/"

    try:

        with open(WORDLIST, "r", encoding="utf-8") as file:
            paths = file.readlines()

    except FileNotFoundError:

        print(f"[!] Error: {WORDLIST} not found.")
        return

    print(f"\n[*] Loaded {len(paths)} paths")
    print("[*] Starting directory scan...\n")

    discovered, total_checked = scan_directory(
        target_url,
        paths
    )

    save_results(
        discovered,
        total_checked,
        target_url
    )


if __name__ == "__main__":
    main()
