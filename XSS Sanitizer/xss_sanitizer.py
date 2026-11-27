
import re
import html
from datetime import datetime

# Day 21 - XSS Input Sanitization Tool

INPUT_FILE = "sample_inputs.txt"
OUTPUT_FILE = "sanitization_results.txt"

# Suspicious XSS-related patterns
XSS_PATTERNS = [
    r"<script\b",
    r"<iframe\b",
    r"<img\b",
    r"\bonerror\s*=",
    r"\bonload\s*=",
    r"javascript\s*:",
    r"<svg\b",
    r"<object\b",
    r"<embed\b"
]


def detect_xss(input_text):

    detected_patterns = []

    for pattern in XSS_PATTERNS:

        if re.search(pattern, input_text, re.IGNORECASE):
            detected_patterns.append(pattern)

    return detected_patterns


def sanitize_input(input_text):

    # Escape HTML special characters
    sanitized_text = html.escape(
        input_text,
        quote=True
    )

    return sanitized_text


def analyze_inputs(inputs):

    results = []

    print("=" * 60)
    print("       SQROCK CYBERSECURITY - DAY 21")
    print("           XSS SANITIZATION TOOL")
    print("=" * 60)

    print(f"[*] Loaded {len(inputs)} input entries")
    print("[*] Analyzing input patterns...\n")

    for index, input_text in enumerate(inputs, start=1):

        detected = detect_xss(input_text)

        sanitized = sanitize_input(input_text)

        if detected:

            status = "SUSPICIOUS"

            print(f"[!] Suspicious input detected | Line {index}")
            print(f"    Input: {input_text}")
            print(f"    Patterns: {len(detected)}")
            print(f"    Sanitized: {sanitized}\n")

        else:

            status = "NORMAL"

            print(f"[+] Normal input | Line {index}")
            print(f"    Input: {input_text}")
            print(f"    Sanitized: {sanitized}\n")

        results.append({
            "line": index,
            "original": input_text,
            "status": status,
            "patterns": detected,
            "sanitized": sanitized
        })

    return results


def save_results(results):

    suspicious_count = 0

    with open(OUTPUT_FILE, "w", encoding="utf-8") as file:

        file.write("DAY 21 - XSS SANITIZATION REPORT\n")
        file.write(f"Scan Time: {datetime.now()}\n")
        file.write("=" * 60 + "\n\n")

        for result in results:

            file.write(f"Line: {result['line']}\n")
            file.write(f"Status: {result['status']}\n")
            file.write(f"Original Input: {result['original']}\n")

            file.write(
                f"Sanitized Input: {result['sanitized']}\n"
            )

            if result["patterns"]:

                suspicious_count += 1

                file.write("Detected Patterns:\n")

                for pattern in result["patterns"]:
                    file.write(f"- {pattern}\n")

            else:

                file.write("Detected Patterns: None\n")

            file.write("-" * 60 + "\n")

        file.write("\n")
        file.write(f"Total inputs analyzed: {len(results)}\n")
        file.write(f"Suspicious inputs: {suspicious_count}\n")
        file.write(
            f"Normal inputs: {len(results) - suspicious_count}\n"
        )

    print("=" * 60)
    print(f"Total inputs analyzed: {len(results)}")
    print(f"Suspicious inputs: {suspicious_count}")
    print(f"Normal inputs: {len(results) - suspicious_count}")
    print("=" * 60)

    print(f"[+] Results saved to {OUTPUT_FILE}")


def main():

    try:

        with open(INPUT_FILE, "r", encoding="utf-8") as file:
            inputs = file.readlines()

    except FileNotFoundError:

        print(f"[!] Error: {INPUT_FILE} not found.")
        return

    inputs = [
        line.strip()
        for line in inputs
        if line.strip()
    ]

    results = analyze_inputs(inputs)

    save_results(results)


if __name__ == "__main__":
    main()
