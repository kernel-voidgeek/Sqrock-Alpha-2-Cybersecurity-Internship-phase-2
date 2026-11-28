
import os
import json
import hashlib
from datetime import datetime


MONITOR_DIR = "monitored_files"
BASELINE_FILE = "baseline.json"
OUTPUT_FILE = "integrity_results.txt"


def calculate_hash(filepath):

    sha256 = hashlib.sha256()

    try:

        with open(filepath, "rb") as file:

            for chunk in iter(
                lambda: file.read(4096), b""
            ):
                sha256.update(chunk)

        return sha256.hexdigest()

    except OSError as error:

        print(f"[!] Could not read {filepath}: {error}")
        return None


def initialize_environment():

    os.makedirs(MONITOR_DIR, exist_ok=True)

    sample_file = os.path.join(
        MONITOR_DIR, "sample.txt"
    )

    if not os.path.exists(sample_file):

        with open(
            sample_file, "w", encoding="utf-8"
        ) as file:

            file.write(
                "This is an original trusted file.\n"
            )

        print("[+] Sample file created.")


def scan_files():

    current_hashes = {}

    for root, directories, files in os.walk(MONITOR_DIR):

        # Ignore symbolic links
        directories[:] = [
            directory for directory in directories
            if not os.path.islink(
                os.path.join(root, directory)
            )
        ]

        for filename in files:

            filepath = os.path.join(root, filename)

            if os.path.islink(filepath):
                continue

            relative_path = os.path.relpath(
                filepath, MONITOR_DIR
            )

            file_hash = calculate_hash(filepath)

            if file_hash is not None:

                current_hashes[relative_path] = file_hash

    return current_hashes


def create_baseline():

    print("\n[*] Scanning files...")
    
    hashes = scan_files()

    if not hashes:

        print("[!] No readable files found.")
        return

    baseline = {
        "created_at": str(datetime.now()),
        "files": hashes
    }

    with open(
        BASELINE_FILE, "w", encoding="utf-8"
    ) as file:

        json.dump(baseline, file, indent=4)

    print("\n" + "=" * 65)
    print("SQROCK CYBERSECURITY - DAY 27")
    print("FILE INTEGRITY MONITORING SYSTEM")
    print("=" * 65)

    print(f"\n[+] Baseline created successfully.")
    print(f"[+] Files recorded: {len(hashes)}")
    print(f"[+] Saved to: {BASELINE_FILE}")


def verify_integrity():

    if not os.path.exists(BASELINE_FILE):

        print("\n[!] Baseline not found.")
        print("[!] Create a baseline first.")
        return

    with open(
        BASELINE_FILE, "r", encoding="utf-8"
    ) as file:

        baseline = json.load(file)

    original_hashes = baseline.get("files", {})
    current_hashes = scan_files()

    original_files = set(original_hashes)
    current_files = set(current_hashes)

    new_files = current_files - original_files
    deleted_files = original_files - current_files

    modified_files = []

    for filepath in original_files & current_files:

        if original_hashes[filepath] != current_hashes[filepath]:

            modified_files.append(filepath)

    print("\n" + "=" * 65)
    print("SQROCK CYBERSECURITY - DAY 27")
    print("FILE INTEGRITY VERIFICATION")
    print("=" * 65)

    print("\n[*] Comparing current files with baseline...")

    findings = []

    for filepath in sorted(modified_files):

        message = f"MODIFIED: {filepath}"

        print(f"\n[!] {message}")
        findings.append(message)

    for filepath in sorted(new_files):

        message = f"NEW FILE: {filepath}"

        print(f"\n[!] {message}")
        findings.append(message)

    for filepath in sorted(deleted_files):

        message = f"DELETED: {filepath}"

        print(f"\n[!] {message}")
        findings.append(message)

    if not findings:

        print("\n[+] No file changes detected.")
        print("[+] All monitored files match the baseline.")

    print("\n" + "-" * 65)

    print(f"Original files : {len(original_files)}")
    print(f"Current files  : {len(current_files)}")
    print(f"Modified files : {len(modified_files)}")
    print(f"New files      : {len(new_files)}")
    print(f"Deleted files  : {len(deleted_files)}")

    save_results(
        findings,
        len(original_files),
        len(current_files),
        len(modified_files),
        len(new_files),
        len(deleted_files)
    )


def save_results(
    findings,
    original_count,
    current_count,
    modified_count,
    new_count,
    deleted_count
):

    with open(
        OUTPUT_FILE, "w", encoding="utf-8"
    ) as file:

        file.write(
            "SQROCK CYBERSECURITY - DAY 27\n"
        )

        file.write(
            "FILE INTEGRITY MONITORING REPORT\n"
        )

        file.write("=" * 65 + "\n")

        file.write(
            f"Scan Time: {datetime.now()}\n\n"
        )

        file.write("INTEGRITY FINDINGS\n")
        file.write("-" * 65 + "\n")

        if findings:

            for finding in findings:
                file.write(f"[!] {finding}\n")

        else:

            file.write(
                "[+] No file changes detected.\n"
            )

        file.write("\nSCAN SUMMARY\n")
        file.write("-" * 65 + "\n")

        file.write(
            f"Original files: {original_count}\n"
        )

        file.write(
            f"Current files: {current_count}\n"
        )

        file.write(
            f"Modified files: {modified_count}\n"
        )

        file.write(
            f"New files: {new_count}\n"
        )

        file.write(
            f"Deleted files: {deleted_count}\n"
        )

        file.write("=" * 65 + "\n")

    print(f"\n[+] Results saved to {OUTPUT_FILE}")


def main():

    initialize_environment()

    print("\n" + "=" * 65)
    print("SQROCK CYBERSECURITY - DAY 27")
    print("FILE INTEGRITY MONITORING SYSTEM")
    print("=" * 65)

    print("\n1. Create trusted baseline")
    print("2. Verify file integrity")

    choice = input("\nSelect option (1/2): ").strip()

    if choice == "1":

        create_baseline()

    elif choice == "2":

        verify_integrity()

    else:

        print("[!] Invalid option.")


if __name__ == "__main__":
    main()
