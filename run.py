import requests
import csv
import json
from datetime import datetime
from src.core import traversal

def check_basic_headers(resp):
    """Check for missing security headers"""
    findings = []
    headers = resp.headers
    if "X-Frame-Options" not in headers:
        findings.append("Missing X-Frame-Options")
    if "Content-Security-Policy" not in headers:
        findings.append("Missing Content-Security-Policy")
    if "Strict-Transport-Security" not in headers:
        findings.append("Missing HSTS header")
    return findings

def write_csv_report(filename, results):
    with open(filename, "w", newline="", encoding="utf-8") as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow(["Section", "Finding", "Details"])
        for section, issues in results.items():
            if isinstance(issues, list):
                for issue in issues:
                    writer.writerow([section, issue, ""])
            elif isinstance(issues, dict):
                writer.writerow([section, json.dumps(issues)])
            else:
                writer.writerow([section, str(issues)])
    print(f"[+] Report saved as {filename}")

def main():
    print("[INFO] Starting PySec Auditor")
    target = input("Enter target URL: ").strip()
    if not target:
        print("No target URL provided.")
        return

    results = {"url": target}

    # --- Basic HTTP check ---
    print(f"Scanning: {target}")
    try:
        resp = requests.get(target, timeout=10)
        print(f"Status Code: {resp.status_code}")
        results["basic_headers"] = check_basic_headers(resp)
    except Exception as e:
        print(f"[ERROR] Could not fetch URL: {e}")
        results["error"] = str(e)
        write_csv_report("security_report.csv", results)
        return

    # --- Path Traversal Test ---
    print("[*] Running path traversal checks...")
    traversal_result = traversal.test_traversal(target)
    results["path_traversal"] = traversal_result

    # --- Save report ---
    filename = f"security_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    write_csv_report(filename, results)

    print("[DONE] Scan completed successfully.")
    print("Summary:")
    print(json.dumps(results, indent=2))

if __name__ == "__main__":
    main()
